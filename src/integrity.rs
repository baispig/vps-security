//! Full reviewed baselines, incremental scheduled inventory and isolated exports.
use crate::*;
use std::collections::BTreeSet;

pub fn review_token(old: &Option<Value>, current: &Value) -> Result<String> {
    Ok(hash(&serde_json::to_vec(&(old, current))?))
}
pub fn diff(before: &Value, after: &Value) -> Vec<Value> {
    let mut out = vec![];
    for key in ["listeners", "uid_zero", "permission_review", "unreadable"] {
        if before[key] != after[key] {
            if let (Some(a), Some(b)) = (before[key].as_array(), after[key].as_array()) {
                let values = |v: &Vec<Value>| {
                    v.iter()
                        .filter_map(Value::as_str)
                        .map(String::from)
                        .collect::<BTreeSet<_>>()
                };
                let old = values(a);
                let new = values(b);
                for name in old.symmetric_difference(&new) {
                    out.push(json!({"target":name,"type":key,"change":if old.contains(name){"removed"}else{"added"}}));
                }
            } else {
                out.push(json!({"target":key,"type":"coverage","change":"changed"}))
            }
        }
    }
    if let (Some(a), Some(b)) = (before["files"].as_object(), after["files"].as_object()) {
        for path in a.keys().chain(b.keys()).collect::<BTreeSet<_>>() {
            let change = match (a.get(path), b.get(path)) {
                (None, Some(_)) => "added",
                (Some(_), None) if after["unreadable"].get(path).is_some() => "unreadable",
                (Some(_), None) => "removed",
                (Some(x), Some(y))
                    if x["sha256"] != y["sha256"] || x["symlink"] != y["symlink"] =>
                {
                    "modified"
                }
                (Some(x), Some(y)) if ["uid", "gid", "mode"].iter().any(|k| x[*k] != y[*k]) => {
                    "metadata"
                }
                _ => continue,
            };
            out.push(json!({"type":if path.ends_with("/authorized_keys"){"ssh_key"}else if path=="/etc/passwd"||path=="/etc/group"||path.contains("/sudoers"){"identity"}else{"file"},"target":path,"change":change,
            "before":a.get(path),"after":b.get(path)}));
        }
    }
    out
}
pub fn keys(current: &Value) -> Value {
    let mut rows = Vec::new();
    if let Some(files) = current["files"].as_object() {
        for (name, file) in files {
            if name.ends_with("/authorized_keys") {
                rows.push(json!({"path":name,"fingerprints":file["keys"],"mode":file["mode"],"uid":file["uid"],"symlink":file["symlink"]}));
            }
        }
    }
    json!({"authorized_keys":rows,"permissions":current["permission_review"],"unreadable":current["unreadable"]})
}
pub fn baseline(
    db: &Db,
    export: Option<String>,
    verify: Option<String>,
    expected: Option<String>,
) -> Result<Value> {
    if let Some(path) = verify {
        use std::io::Read;
        let f = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)?;
        ensure!(f.metadata()?.is_file(), "regular file required");
        let mut raw = vec![];
        f.take(16777217).read_to_end(&mut raw)?;
        ensure!(
            raw.len() <= 16777216 && expected.as_deref() == Some(hash(&raw).as_str()),
            "请提供独立保存的 SHA-256，或检查基线文件是否被改动"
        );
        let v: Value = serde_json::from_slice(&raw)?;
        ensure!(
            v["schema"] == 5 && v["files"].is_object(),
            "invalid inventory"
        );
        return Ok(json!({"verified":true,"changes":diff(&v,&host::inventory(None))}));
    }
    let saved = db
        .get::<Value>("baseline")?
        .context("先审阅主机并保存基线")?;
    let digest = hash(&serde_json::to_vec_pretty(&saved)?);
    if let Some(path) = export {
        let mut receipt = incidents::save(&path, &saved)?;
        receipt["sha256"] = json!(digest);
        return Ok(receipt);
    }
    Ok(json!({"sha256":digest,"changes":diff(&saved,&host::inventory(None))}))
}
pub fn scan(db: &Db) -> Result<()> {
    let t = now();
    if t - db.get::<i64>("last-inventory")?.unwrap_or(0) < 300 {
        return Ok(());
    }
    let full = t - db.get::<i64>("last-full")?.unwrap_or(0) >= 86400;
    let previous = db.get::<Value>("inventory-cache")?;
    let current = host::inventory(if full { None } else { previous.as_ref() });
    let p = db.head()?.policy;
    let baseline = db.get::<Value>("baseline")?;
    if let Some(old) = previous.as_ref().or(baseline.as_ref()) {
        let changes = diff(old, &current);
        for row in changes.iter().take(100) {
            let subject = row["target"].as_str().unwrap_or_default();
            let detail = row["change"].as_str().unwrap_or_default();
            match row["type"].as_str().unwrap_or_default() {
                "listeners" => p.defense.listener.emit(
                    db,
                    if detail == "added" { 3 } else { 1 },
                    "listener",
                    subject,
                    detail,
                )?,
                "uid_zero" | "ssh_key" | "identity" | "permission_review" => p
                    .defense
                    .identity
                    .emit(db, 4, "identity", subject, detail)?,
                _ if subject.contains("/systemd/")
                    || subject.contains("/cron")
                    || subject.contains("/sshd_config")
                    || subject == "/etc/ld.so.preload" =>
                {
                    incidents::emit(db, 3, "integrity", subject, detail)?
                }
                _ => incidents::emit(db, 2, "integrity", subject, detail)?,
            }
        }
        if changes.len() > 100 {
            incidents::emit(
                db,
                3,
                "integrity",
                "host",
                &format!("{} 项变化，请运行完整审计", changes.len()),
            )?;
        }
    }
    if let Some(base) = baseline {
        let drift = !diff(&base, &current).is_empty();
        if !drift && db.get::<bool>("drift-key")? == Some(true) {
            incidents::emit(db, 1, "recovery", "baseline", "变动已恢复")?;
            db.alert("recovery", "Host matches the approved baseline again")?;
        }
        db.set("drift-key", &drift)?;
    }
    db.set("inventory-cache", &current)?;
    if full {
        db.set("last-full", &t)?;
    }
    db.set("last-inventory", &t)
}
#[test]
fn inventory_delta_and_review_token() -> Result<()> {
    let a = json!({"files":{"/x":{"uid":1},"/a/authorized_keys":{"sha256":"1"},"/old":{}},"listeners":["tcp/80 private 10.1.2.3"]});
    let b = json!({"files":{"/x":{"uid":2},"/a/authorized_keys":{"sha256":"2"},"/new":{}},"listeners":["tcp/80 wildcard 0.0.0.0"]});
    let d = diff(&a, &b);
    assert_eq!(d.len(), 6);
    for k in ["removed", "added", "metadata", "modified"] {
        assert!(d.iter().any(|v| v["change"] == k));
    }
    assert_ne!(review_token(&None, &a)?, review_token(&None, &b)?);
    assert!(diff(&a, &a).is_empty());
    Ok(())
}
