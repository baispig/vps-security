//! The only external policy format. DB records hold expanded effective policies.
use crate::*;
use std::io::Read;
const SWITCHES: [&str; 5] = ["rate", "guard", "harden", "heal", "observe"];
pub fn load(file: &str) -> Result<(Policy, u64)> {
    let f = fs::File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(file)?;
    ensure!(f.metadata()?.is_file(), "expected regular TOML file");
    let mut input = String::new();
    f.take(8388609).read_to_string(&mut input)?;
    ensure!(input.len() <= 8388608, "TOML too large");
    parse(&input)
}
fn parse(input: &str) -> Result<(Policy, u64)> {
    let mut t = toml::from_str::<toml::Table>(input)?;
    ensure!(
        t.remove("schema").and_then(|v| v.as_integer()) == Some(3),
        "expected schema = 3"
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
            "presets take no switches; custom requires all five ({key})"
        );
    }
    let mut policy: Policy = t.try_into()?;
    if profile != "custom" {
        policy.preset(&profile)?;
    }
    policy.validate()?;
    Ok((policy, u64::try_from(base)?))
}
pub fn export(p: &Policy, generation: u64) -> Result<String> {
    let mut t = toml::Table::try_from(p)?;
    t.remove("admin");
    if p.profile != "custom" {
        for key in SWITCHES {
            t.remove(key);
        }
    }
    t.insert("schema".into(), 3i64.into());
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
        assert!(parse(&(doc + "\nguard = false\n")).is_err());
    }
    assert!(parse("profile='light'").is_err());
    assert!(parse("schema=3\nbase_generation=1\nprofile='custom'").is_err());
    let p = parse("schema=3\nbase_generation=0\nprofile='strict'")?.0;
    assert!(p.guard && p.harden && p.rate && p.heal && !p.observe);
    Ok(())
}
