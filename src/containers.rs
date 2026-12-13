//! Rootful local port publishing. A DNAT rule covers an external port on
//! all addresses, not a particular container, bridge, or destination.
use crate::*;
use ingress::Entry;
use std::{collections::BTreeSet, time::Instant};
#[derive(serde::Serialize, Eq, PartialEq, Ord, PartialOrd)]
struct Mapping {
    engine: String,
    id: String,
    inside: u16,
    addr: IpAddr,
    entry: Entry,
    scope: &'static str,
    coverage: &'static str,
}
fn parse(engine: &str, id: &str, line: &str, p: &Policy) -> Option<Mapping> {
    let (target, bind) = line.trim().split_once(" -> ")?;
    let (inside, proto) = target.split_once('/')?;
    let (address, port) = bind.rsplit_once(':')?;
    let addr = address.trim_matches(['[', ']']).parse::<IpAddr>().ok()?;
    let entry = Entry {
        forward: true,
        udp: match proto {
            "tcp" => false,
            "udp" => true,
            _ => return None,
        },
        port: port.parse().ok()?,
    };
    let inside = inside.parse().ok()?;
    if entry.port == 0 || inside == 0 {
        return None;
    }
    let scope = host::exposure(address);
    let coverage = if !entry.covered(p) {
        "missing"
    } else if p.observe || p.services.iter().any(|r| r.entry == entry && r.observe) {
        "observe"
    } else {
        "enforce"
    };
    Some(Mapping {
        engine: engine.into(),
        id: id.into(),
        inside,
        addr,
        entry,
        scope,
        coverage,
    })
}
fn query(engine: &str, args: &[&str]) -> Option<String> {
    let opts = if engine == "docker" {
        "--host=unix:///run/docker.sock"
    } else {
        "--remote=false"
    };
    let out = Command::new("timeout")
        .args(["-k", "1", "4", engine, opts])
        .args(args)
        .env_remove("DOCKER_CONTEXT")
        .env_remove("DOCKER_HOST")
        .env_remove("CONTAINER_HOST")
        .env("LC_ALL", "C")
        .output()
        .ok()?;
    (out.status.success() && out.stdout.len() <= 1024 * 1024)
        .then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}
fn scan(engine: &str, p: &Policy, rows: &mut BTreeSet<Mapping>) -> Result<()> {
    let start = Instant::now();
    let ids = query(engine, &["ps", "--format", "{{.ID}}"])
        .context("未安装、权限不足或本地引擎不可用")?;
    for (i, id) in ids.lines().enumerate() {
        ensure!(
            i < 128 && start.elapsed().as_secs() < 10 && rows.len() < 4096,
            "超出扫描预算，结果不完整"
        );
        ensure!(
            (6..=64).contains(&id.len()) && id.bytes().all(|v| v.is_ascii_hexdigit()),
            "unexpected ID"
        );
        let text = query(engine, &["port", id]).context("端口读取失败，请重新扫描")?;
        for line in text.lines().filter(|s| !s.is_empty()) {
            rows.insert(parse(engine, id, line, p).context("不支持的映射，停止自动补齐")?);
        }
    }
    Ok(())
}
pub fn run(
    db: &Db,
    engine: Option<String>,
    protect: bool,
    commit: bool,
    digest: Option<String>,
) -> Result<Value> {
    let old = db.state()?;
    let mut p = old.policy.clone();
    let mut rows = BTreeSet::new();
    let mut errors = serde_json::Map::new();
    for e in ["docker", "podman"] {
        if engine.as_ref().is_some_and(|x| x != e) {
            continue;
        }
        if let Err(err) = scan(e, &p, &mut rows) {
            errors.insert(e.into(), json!(err.to_string()));
        }
    }
    let missing = rows
        .iter()
        .filter(|r| r.coverage == "missing" && matches!(r.scope, "wildcard" | "external"))
        .map(|r| r.entry)
        .collect::<BTreeSet<_>>();
    let snapshot = hash(&serde_json::to_vec(&rows)?);
    let info = json!({"bindings":rows,"missing":missing,"unavailable":errors,"scope":"DNAT only · all addresses / 同协议外部端口的全部 DNAT 地址"});
    if !protect {
        return Ok(info);
    }
    let engine = engine.context("请选择 docker 或 podman")?;
    ensure!(errors.is_empty(), "扫描未完成，不修改 {errors:?}");
    ensure!(!missing.is_empty(), "没有需要补齐的公网或通配绑定");
    ensure!(
        p.mode == "host" || p.mode == engine,
        "已有其他引擎的转发范围，请先核对"
    );
    p.mode = engine;
    for e in missing {
        if e.udp {
            ingress::rule_mut(&mut p, e);
        } else {
            p.ports.push(e.port);
        }
    }
    p.normalize();
    p.validate()?;
    let state = State {
        policy: p,
        ..old.clone()
    };
    let token = hash(format!("{}:{snapshot}", state.digest(old.generation)?).as_bytes());
    if !commit {
        let mut doc = preview_change(db, Some(&old), &state, false)?;
        doc["discovery"] = info;
        doc["policy_digest"] = json!(token);
        return Ok(doc);
    }
    ensure!(digest == Some(token), "端口映射或策略有变化，请重新预览");
    policy::stage(db, state, old.generation, false, false)
}
#[test]
fn parsed_destinations() {
    let mut p = Policy::default();
    let row = |p: &Policy, line: &str| parse("docker", "123456", line, p).unwrap();
    assert_eq!(
        row(&p, "53/udp -> [::]:5353").entry.to_string(),
        "dnat/udp/5353"
    );
    assert_eq!(row(&p, "80/tcp -> 127.0.0.1:8080").scope, "local");
    assert_eq!(row(&p, "80/tcp -> 0.0.0.0:8080").coverage, "missing");
    p.mode = "podman".into();
    let e = row(&p, "53/udp -> :::5353").entry;
    ingress::rule_mut(&mut p, e);
    assert!(p.validate().is_ok());
    assert_ne!(row(&p, "53/udp -> :::5353").coverage, "missing");
    assert!(parse("docker", "abcd", "malformed", &p).is_none());
}
