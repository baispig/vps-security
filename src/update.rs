//! Public releases only. Download as nobody, authenticate with the compiled
//! Sigstore trust root, then recheck the predecessor under the deployment lock.
use crate::*;
use base64::{Engine, engine::general_purpose::STANDARD};
use sigstore_trust_root::{SIGSTORE_PRODUCTION_TRUSTED_ROOT, TrustedRoot};
use sigstore_types::{Bundle, Sha256Hash};
use sigstore_verify::{IdentityMatcher, VerificationPolicy};
use std::io::Read;

const REPO: &str = "baispig/vps-security";
const API: &str = "https://api.github.com/repos/baispig/vps-security";
const WORKFLOW: &str = ".github/workflows/release.yml";
const BIN: &str = "/usr/local/sbin/vps-security";

fn version(tag: &str) -> Result<(u32, u32)> {
    let (minor, patch) = tag
        .strip_prefix("v5.")
        .and_then(|s| s.split_once('.'))
        .context("请指定 v5.x.y 正式版本")?;
    let v = (minor.parse()?, patch.parse()?);
    ensure!(tag == format!("v5.{}.{}", v.0, v.1), "invalid release tag");
    Ok(v)
}
fn hex(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|v| v.is_ascii_hexdigit())
}
fn asset() -> String {
    format!("vps-security-{}-linux-musl", std::env::consts::ARCH)
}

pub fn download(which: &str) -> Result<()> {
    ensure!(
        unsafe { libc::geteuid() } != 0,
        "unprivileged download required"
    );
    let (url, max) = match which {
        "versions" => (format!("{API}/releases?per_page=100"), 8 << 20),
        x if x.starts_with("attest-") && hex(&x[7..], 64) => {
            (format!("{API}/attestations/sha256:{}", &x[7..]), 4 << 20)
        }
        x if x.starts_with("commit-") && version(&x[7..]).is_ok() => {
            (format!("{API}/commits/{}", &x[7..]), 4 << 20)
        }
        tag => {
            version(tag)?;
            (
                format!(
                    "https://github.com/{REPO}/releases/download/{tag}/{}",
                    asset()
                ),
                32 << 20,
            )
        }
    };
    let client = reqwest::blocking::Client::builder()
        .https_only(true)
        .no_proxy()
        .user_agent(concat!("VPS-Security/", env!("CARGO_PKG_VERSION")))
        .timeout(std::time::Duration::from_secs(120))
        .redirect(reqwest::redirect::Policy::custom(|attempt| {
            let u = attempt.url();
            if attempt.previous().len() < 4
                && u.scheme() == "https"
                && matches!(
                    u.host_str(),
                    Some("release-assets.githubusercontent.com" | "objects.githubusercontent.com")
                )
            {
                attempt.follow()
            } else {
                attempt.stop()
            }
        }))
        .build()?;
    let response = client.get(url).send()?;
    ensure!(
        response.status() == 200,
        "GitHub HTTP {}",
        response.status()
    );
    let n = std::io::copy(&mut response.take(max + 1), &mut std::io::stdout())?;
    ensure!(n > 0 && n <= max, "unexpected download size");
    Ok(())
}
fn metadata(name: &str) -> Result<Value> {
    let bytes = feeds::http(&format!("update-{name}"), None)
        .context("无法获取 GitHub 发布信息，请检查网络或稍后重试。已保留当前版本")?;
    Ok(serde_json::from_slice(&bytes)?)
}

fn verify(bundle: &Value, tag: &str, sha: &str, file: &str, digest: &str) -> Result<()> {
    let root = TrustedRoot::from_json(SIGSTORE_PRODUCTION_TRUSTED_ROOT)?;
    let parsed: Bundle = serde_json::from_value(bundle.clone())?;
    let repo = format!("https://github.com/{REPO}");
    let reference = format!("refs/tags/{tag}");
    let policy = VerificationPolicy::new(
        IdentityMatcher::Uri(format!("{repo}/{WORKFLOW}@{reference}")),
        "https://token.actions.githubusercontent.com",
    );
    let result = sigstore_verify::verify(Sha256Hash::from_hex(digest)?, &parsed, &policy, &root)?;
    let ci = &result.certificate().context("missing signer")?.ci_claims;
    ensure!(
        ci.source_repository_digest.as_deref() == Some(sha)
            && ci.source_repository_uri.as_deref() == Some(&repo)
            && ci.source_repository_identifier.as_deref() == Some("1493550510")
            && ci.source_repository_ref.as_deref() == Some(&reference)
            && ci.runner_environment.as_deref() == Some("github-hosted")
            && ci.build_trigger.as_deref() == Some("push"),
        "unexpected signing context"
    );
    let raw = STANDARD.decode(
        bundle["dsseEnvelope"]["payload"]
            .as_str()
            .context("missing payload")?,
    )?;
    let statement: Value = serde_json::from_slice(&raw)?;
    ensure!(
        statement["predicateType"] == "https://slsa.dev/provenance/v1"
            && statement["subject"].as_array().is_some_and(|a| a
                .iter()
                .any(|s| s["name"] == file && s["digest"]["sha256"] == digest)),
        "unexpected build subject"
    );
    Ok(())
}

// Bind the exact staged executable to its workflow bundle before deployment.
pub fn verify_build(tag: &str, commit: &str) -> Result<()> {
    let base = concat!("v", env!("CARGO_PKG_VERSION"));
    let candidate = tag
        .strip_prefix(base)
        .and_then(|s| s.strip_prefix("-rc."))
        .is_some_and(|s| {
            !s.is_empty() && !s.starts_with('0') && s.bytes().all(|b| b.is_ascii_digit())
        });
    ensure!(
        (tag == base || candidate) && hex(commit, 40),
        "构建版本或提交不符"
    );
    let mut encoded = String::new();
    std::io::stdin().take(131073).read_to_string(&mut encoded)?;
    ensure!(encoded.len() <= 131072, "构建证明过大");
    let bundle: Value = serde_json::from_slice(&STANDARD.decode(encoded.trim())?)?;
    let digest = hash(&fs::read("/proc/self/exe")?);
    verify(&bundle, tag, commit, &asset(), &digest).context("当前程序的构建来源不符")
}

fn select<'a>(releases: &'a Value, requested: Option<&str>) -> Result<&'a Value> {
    if let Some(t) = requested {
        version(t)?;
    }
    let best = releases
        .as_array()
        .context("invalid release list")?
        .iter()
        .filter(|r| r["draft"] == false && r["prerelease"] == false)
        .filter_map(|r| {
            let tag = r["tag_name"].as_str()?;
            if requested.is_some_and(|t| t != tag) {
                return None;
            }
            Some((version(tag).ok()?, r))
        })
        .max_by_key(|(v, _)| *v)
        .context("没有可用的 v5 正式版")?
        .1;
    ensure!(best["immutable"] == true, "发布尚未锁定，已停止升级");
    Ok(best)
}
pub fn run(db: &Db, requested: Option<&str>, check: bool) -> Result<Value> {
    if let Some(tag) = requested {
        version(tag)?;
    }
    let current = concat!("v", env!("CARGO_PKG_VERSION"));
    let releases = metadata("versions")?;
    let release = select(&releases, requested)?;
    let tag = release["tag_name"].as_str().context("tag")?;
    let available = version(tag)? > version(current)?;
    ensure!(
        requested.is_none() || version(tag)? >= version(current)?,
        "禁止降级，恢复上一版请用 rollback"
    );
    if !available || check {
        return Ok(json!({"current":current,"latest":tag,"update_available":available}));
    }
    policy::ready(db)?;
    let before = hash(&fs::read(std::env::current_exe()?)?);
    ensure!(
        hash(&fs::read(BIN)?) == before && db.get::<String>("binary")?.as_ref() == Some(&before),
        "当前程序不属于本次安装，未替换"
    );
    let file = asset();
    let digest = release["assets"]
        .as_array()
        .and_then(|a| a.iter().find(|v| v["name"] == file))
        .and_then(|v| v["digest"].as_str())
        .and_then(|s| s.strip_prefix("sha256:"))
        .filter(|s| hex(s, 64))
        .context("缺少对应架构的 SHA-256")?;
    let revision = metadata(&format!("commit-{tag}"))?;
    let sha = revision["sha"]
        .as_str()
        .filter(|s| hex(s, 40))
        .context("unknown release commit")?;
    let records = metadata(&format!("attest-{digest}"))?;
    ensure!(
        records["attestations"]
            .as_array()
            .is_some_and(|a| a
                .iter()
                .any(|v| verify(&v["bundle"], tag, sha, &file, digest).is_ok())),
        "构建证明验证失败，未替换当前版本"
    );
    let data = feeds::http(&format!("update-{tag}"), None).context("下载中断，原版本仍保留")?;
    ensure!(hash(&data) == digest, "下载内容校验失败，未安装");
    let path = format!("{ROOT}/update-{}-{}", std::process::id(), now());
    atomic(&path, &data, 0o700)?;
    let result = (|| -> Result<Value> {
        ensure!(
            capture(&path, &["--version"])
                .is_some_and(|v| v.trim() == format!("vps-security {}", &tag[1..])),
            "unexpected update version"
        );
        ensure!(
            Command::new(&path)
                .args(["install", "--from-digest", &before])
                .stdout(std::process::Stdio::null())
                .status()?
                .success(),
            "升级失败，请检查上方信息与 health"
        );
        Ok(json!({"updated":tag,"previous_version":current}))
    })();
    let _ = fs::remove_file(path);
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reject_unsigned_bundles() {
        assert!(
            verify(
                &json!({}),
                "v5.0.0",
                &"a".repeat(40),
                "app",
                &"b".repeat(64)
            )
            .is_err()
        );
        assert!(version("v5.0.0-rc.1").is_err());
        assert!(version("v5.01.0").is_err());
    }
    #[test]
    fn stable_only() {
        let mut r = json!([{"tag_name":"v5.10.0","draft":false,"prerelease":false,"immutable":true},{"tag_name":"v5.9.0","draft":false,"prerelease":false,"immutable":true},{"tag_name":"v5.11.0","draft":false,"prerelease":true,"immutable":true},{"tag_name":"v6.0.0","draft":false,"prerelease":false,"immutable":true}]);
        assert_eq!(select(&r, None).unwrap()["tag_name"], "v5.10.0");
        assert!(select(&r, Some("v5.11.0")).is_err());
        r[0]["immutable"] = json!(false);
        assert!(select(&r, None).is_err());
    }
}
