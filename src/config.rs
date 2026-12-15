//! The only external policy format. DB records hold expanded effective policies.
use crate::*;
use std::io::Read;
const SWITCHES: [&str; 3] = ["rate", "guard", "heal"];
pub fn load(file: &str) -> Result<(Policy, u64)> {
    let f = fs::File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(file)?;
    ensure!(f.metadata()?.is_file(), "expected regular TOML file");
    let mut input = String::new();
    const MAX_TOML: u64 = 64 * 1024 * 1024;
    ensure!(f.metadata()?.len() <= MAX_TOML, "TOML exceeds 64 MiB");
    f.take(MAX_TOML + 1).read_to_string(&mut input)?;
    ensure!(input.len() as u64 <= MAX_TOML, "TOML too large");
    parse(&input)
}
pub(crate) fn parse(input: &str) -> Result<(Policy, u64)> {
    let mut t = toml::from_str::<toml::Table>(input)?;
    ensure!(
        t.remove("schema").and_then(|v| v.as_integer()) == Some(6),
        "expected schema = 6"
    );
    let base = t
        .remove("base_generation")
        .and_then(|v| v.as_integer())
        .context("base_generation required; export current policy")?;
    ensure!(!t.contains_key("admin"), "management exception is local");
    let profile = t
        .get("profile")
        .and_then(|v| v.as_str())
        .context("profile required")?
        .to_owned();
    for key in SWITCHES {
        ensure!(
            t.contains_key(key) == (profile == "custom"),
            "presets take no switches; custom requires all three ({key})"
        );
    }
    let mut policy: Policy = t.try_into()?;
    if profile != "custom" {
        policy.preset(&profile)?;
    }
    policy.normalize();
    policy.validate()?;
    Ok((policy, u64::try_from(base)?))
}
pub fn export(p: &Policy, generation: u64) -> Result<String> {
    let mut t = toml::Table::try_from(p)?;
    t.remove("admin");
    if p.defense == defense::Settings::default() {
        t.remove("defense");
    }
    // Keep the end of an exported file ready for a first [[services]] table.
    if p.services.is_empty() {
        t.remove("services");
    }
    if p.profile != "custom" {
        for key in SWITCHES {
            t.remove(key);
        }
    }
    t.insert("schema".into(), 6i64.into());
    t.insert("base_generation".into(), i64::try_from(generation)?.into());
    Ok(toml::to_string_pretty(&t)?)
}
#[test]
fn schema_and_presets() -> Result<()> {
    for level in ["light", "standard", "strict"] {
        let mut p = Policy::default();
        p.preset(level)?;
        let doc = export(&p, 42)?;
        assert_eq!(parse(&doc)?, (p, 42));
        let additional = format!("{doc}\n[[services]]\nentry = 'host/udp/443'\nobserve = true\n");
        let amended = parse(&additional)?.0;
        assert!(amended.services[0].observe);
        assert_eq!(parse(&export(&amended, 42)?)?.0, amended);
        assert!(parse(&(doc + "\nguard = false\n")).is_err());
    }
    assert!(parse("profile='light'").is_err());
    assert!(parse("schema=6\nbase_generation=1\nprofile='custom'").is_err());
    let p = parse("schema=6\nbase_generation=0\nprofile='strict'")?.0;
    assert!(p.guard && !p.harden && p.rate && p.heal && !p.observe);
    Ok(())
}
