//! Point edits keep the full policy immutable. The SQLite transaction changes
//! the journal, one address page, and the small active manifest together.
//! Full policy operations, boot and deep checks always reconstruct the policy.
use super::*;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

const PAGE: usize = 1024;
const MAX_EDITS: usize = 1024;

#[derive(Default, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Journal {
    pub base: String,
    start: u64,
    pub edits: Vec<(bool, IpAddr, bool)>,
}
impl Journal {
    pub fn generation(&self) -> u64 {
        self.start.saturating_add(self.edits.len() as u64)
    }
    pub fn apply(&self, mut s: State) -> Result<State> {
        ensure!(
            s.generation == self.start && self.edits.len() <= MAX_EDITS,
            "invalid policy journal"
        );
        if !self.edits.is_empty() {
            for (allow, list) in [(false, &mut s.policy.block), (true, &mut s.policy.allow)] {
                let mut changes = BTreeMap::new();
                for &(kind, ip, add) in &self.edits {
                    if kind != allow {
                        continue;
                    }
                    let net = IpNet::from(ip);
                    let before = changes
                        .insert(net, add)
                        .unwrap_or_else(|| list.binary_search(&net).is_ok());
                    ensure!(before != add, "inconsistent point journal");
                }
                if changes.is_empty() {
                    continue;
                }
                let mut additions = Vec::with_capacity(changes.len());
                for (n, add) in &changes {
                    if *add && list.binary_search(n).is_err() {
                        additions.push(*n);
                    }
                }
                list.retain(|n| changes.get(n) != Some(&false));
                if !additions.is_empty() {
                    list.extend(additions);
                    list.sort_unstable();
                }
            }
            s.generation = self.generation();
        }
        Ok(s)
    }
}

#[derive(Serialize, Deserialize, Debug, PartialEq, Eq)]
struct Manifest {
    generation: u64,
    partitions: BTreeMap<String, Vec<IpAddr>>,
    total: usize,
    // Only CIDR prefix lengths present in the index need to be probed.
    routes: Vec<(String, bool, u8)>,
    stale: Vec<String>,
}
type Key = (String, bool, u8);
fn grouped(s: &State) -> BTreeMap<Key, Vec<u8>> {
    let mut out = BTreeMap::new();
    for (name, nets) in [("allow", &s.policy.allow), ("block", &s.policy.block)]
        .into_iter()
        .chain(s.feeds.iter().map(|(k, f)| (k.as_str(), &f.nets)))
    {
        let mut lengths: BTreeMap<(bool, u8), Vec<u8>> = BTreeMap::new();
        let mut sorted = std::borrow::Cow::Borrowed(nets);
        if !nets.is_sorted() {
            sorted.to_mut().sort_unstable();
        }
        for n in sorted.iter() {
            let v = lengths
                .entry((n.addr().is_ipv4(), n.prefix_len()))
                .or_default();
            match n.addr() {
                IpAddr::V4(x) => v.extend_from_slice(&x.octets()),
                IpAddr::V6(x) => v.extend_from_slice(&x.octets()),
            }
        }
        for ((v4, p), data) in lengths {
            out.insert((name.to_owned(), v4, p), data);
        }
    }
    out
}
impl Manifest {
    fn new(s: &State, g: &BTreeMap<Key, Vec<u8>>) -> Self {
        let mut routes = g.keys().cloned().collect::<Vec<_>>();
        // Keep four stable slots even when the last host in a page is removed.
        for kind in ["allow", "block"] {
            routes.push((kind.into(), true, 32));
            routes.push((kind.into(), false, 128));
        }
        routes.sort_unstable();
        routes.dedup();
        Self {
            generation: s.generation,
            partitions: s.partitions.clone(),
            total: s.policy.block.len() + s.policy.allow.len(),
            routes,
            stale: s.stale.clone(),
        }
    }
}
fn width(v4: bool) -> usize {
    if v4 { 4 } else { 16 }
}
fn locate(data: &[u8], addr: &[u8]) -> std::result::Result<usize, usize> {
    let w = addr.len();
    let (mut lo, mut hi) = (0, data.len() / w);
    while lo < hi {
        let mid = (lo + hi) / 2;
        match data[mid * w..(mid + 1) * w].cmp(addr) {
            std::cmp::Ordering::Less => lo = mid + 1,
            std::cmp::Ordering::Greater => hi = mid,
            std::cmp::Ordering::Equal => return Ok(mid * w),
        }
    }
    Err(lo * w)
}

struct Page {
    lo: Vec<u8>,
    data: Vec<u8>,
}
impl Page {
    fn valid(data: &[u8], sha: &[u8], w: usize) -> bool {
        data.len().is_multiple_of(w)
            && data.len() <= 2 * PAGE * w
            && Sha256::digest(data)[..] == *sha
    }
    fn store(db: &Db, k: &str, v4: bool, p: u8, lo: &[u8], data: &[u8]) -> Result<()> {
        let mut q =
            db.0.prepare_cached("INSERT OR REPLACE INTO pages VALUES(?,?,?,?,?,?)")?;
        q.execute(params![k, v4, p, lo, data, &Sha256::digest(data)[..]])?;
        Ok(())
    }
    fn get(db: &Db, k: &str, n: IpNet) -> Result<Self> {
        let addr = address(n.addr());
        let mut q=db.0.prepare_cached("SELECT lo,data,sha FROM pages WHERE kind=? AND family=? AND prefix=? AND lo<=? ORDER BY lo DESC LIMIT 1")?;
        let mut rows = q.query(params![k, n.addr().is_ipv4(), n.prefix_len(), &addr])?;
        let row = rows
            .next()?
            .context("missing policy page; run health --repair")?;
        let lo: Vec<u8> = row.get(0)?;
        let data: Vec<u8> = row.get(1)?;
        ensure!(
            lo.len() == addr.len() && Self::valid(&data, row.get_ref(2)?.as_blob()?, addr.len()),
            "corrupt policy page"
        );
        Ok(Self { lo, data })
    }
    fn edit(db: &Db, k: &str, ip: IpAddr, add: bool) -> Result<()> {
        let n = IpNet::from(ip);
        let mut page = Self::get(db, k, n)?;
        let key = address(ip);
        let w = key.len();
        match (add, locate(&page.data, &key)) {
            (true, Err(i)) => {
                page.data.splice(i..i, key);
            }
            (false, Ok(i)) => {
                page.data.drain(i..i + w);
            }
            _ => bail!("point edit conflicts with policy index"),
        }
        let mut data = &page.data[..];
        if data.len() > 2 * PAGE * w {
            let (left, right) = data.split_at(PAGE * w);
            Self::store(db, k, ip.is_ipv4(), n.prefix_len(), &right[..w], right)?;
            data = left;
        }
        Self::store(db, k, ip.is_ipv4(), n.prefix_len(), &page.lo, data)
    }
}

impl Db {
    pub(super) fn points(&self) -> Result<Journal> {
        self.get("points")?.context("policy journal unavailable")
    }
    pub(super) fn reindex(&self, s: &State) -> Result<()> {
        self.0.execute("DELETE FROM pages", [])?;
        let g = grouped(s);
        let m = Manifest::new(s, &g);
        for key @ (k, v4, p) in &m.routes {
            let w = width(*v4);
            let zero = [0u8; 16];
            let data = g.get(key).map_or(&[][..], Vec::as_slice);
            Self::write_pages(self, k, *v4, *p, data, w, &zero[..w])?;
        }
        self.set("lookup", &m)?;
        let base = match self.get::<(u64, String)>("mirror")? {
            Some((_, sha)) => sha,
            None => hash(&serde_json::to_vec(s)?),
        };
        let journal = Journal {
            base,
            start: s.generation,
            edits: vec![],
        };
        self.set("points", &journal)?;
        self.set("points-backup", &journal)
    }
    fn write_pages(
        &self,
        k: &str,
        v4: bool,
        p: u8,
        data: &[u8],
        w: usize,
        zero: &[u8],
    ) -> Result<()> {
        if data.is_empty() {
            return Page::store(self, k, v4, p, zero, data);
        }
        for (i, chunk) in data.chunks(w * PAGE).enumerate() {
            Page::store(
                self,
                k,
                v4,
                p,
                if i == 0 { zero } else { &chunk[..w] },
                chunk,
            )?;
        }
        Ok(())
    }
    pub(super) fn pages_match(&self, s: &State) -> Result<bool> {
        let g = grouped(s);
        let m = Manifest::new(s, &g);
        if self.get::<Manifest>("lookup")?.as_ref() != Some(&m) {
            return Ok(false);
        }
        let mut q = self.0.prepare(
            "SELECT kind,family,prefix,lo,data,sha FROM pages ORDER BY kind,family,prefix,lo",
        )?;
        let mut rows = q.query([])?;
        let mut row = rows.next()?;
        for key @ (k, v4, p) in &m.routes {
            let w = width(*v4);
            let mut expected = g.get(key).map_or(&[][..], Vec::as_slice);
            let mut prior = None::<Vec<u8>>;
            let mut first = true;
            while let Some(r) = row {
                if r.get_ref(0)?.as_str()? != k
                    || r.get::<_, bool>(1)? != *v4
                    || r.get::<_, u8>(2)? != *p
                {
                    break;
                }
                let lo = r.get_ref(3)?.as_blob()?;
                let data = r.get_ref(4)?.as_blob()?;
                if lo.len() != w
                    || first && lo.iter().any(|&x| x != 0)
                    || prior.as_ref().is_some_and(|end| end.as_slice() >= lo)
                    || !Page::valid(data, r.get_ref(5)?.as_blob()?, w)
                    || !expected.starts_with(data)
                {
                    return Ok(false);
                }
                if !data.is_empty() {
                    if &data[..w] < lo {
                        return Ok(false);
                    }
                    prior = Some(data[data.len() - w..].to_vec());
                }
                expected = &expected[data.len()..];
                first = false;
                row = rows.next()?;
            }
            if first || !expected.is_empty() {
                return Ok(false);
            }
        }
        Ok(row.is_none())
    }
    pub(super) fn exact_match(&self, kind: &str, ip: IpAddr) -> Result<bool> {
        Ok(locate(&Page::get(self, kind, IpNet::from(ip))?.data, &address(ip)).is_ok())
    }
    pub fn active(&self) -> Result<Option<State>> {
        let read = || {
            let Some(s) = self.get::<State>("active")? else {
                return Ok(None);
            };
            let p = self.points()?;
            let sha: String =
                self.0
                    .query_row("SELECT sha FROM kv WHERE key='active'", [], |r| r.get(0))?;
            ensure!(p.base == sha, "wrong journal base");
            Ok(Some(p.apply(s)?))
        };
        if self.0.is_autocommit() {
            self.tx(read)
        } else {
            read()
        }
    }
    pub fn for_ip(&self, ip: IpAddr) -> Result<State> {
        let read = || {
            let h = self.head()?;
            let m: Manifest = self.get("lookup")?.context("missing policy manifest")?;
            ensure!(m.generation == h.generation, "stale policy manifest");
            let mut s = State {
                policy: h.policy,
                kernel: h.kernel,
                generation: h.generation,
                partitions: m.partitions,
                stale: m.stale,
                ..State::default()
            };
            for k in s.policy.sources() {
                s.feeds.insert(
                    k,
                    Feed {
                        nets: vec![],
                        credit: String::new(),
                        published: 0,
                        fetched: 0,
                    },
                );
            }
            for (k, v4, p) in m.routes {
                if ip.is_ipv4() != v4 {
                    continue;
                }
                let n = IpNet::new(ip, p)?.trunc();
                let page = Page::get(self, &k, n)?;
                if locate(&page.data, &address(n.addr())).is_ok() {
                    match k.as_str() {
                        "allow" => s.policy.allow.push(n),
                        "block" => s.policy.block.push(n),
                        _ => s
                            .feeds
                            .get_mut(&k)
                            .context("unknown indexed source")?
                            .nets
                            .push(n),
                    }
                }
            }
            s.policy.allow.sort_unstable();
            s.policy.block.sort_unstable();
            Ok(s)
        };
        if self.0.is_autocommit() {
            self.tx(read)
        } else {
            read()
        }
    }
    pub fn point_budget(&self, adding: bool) -> Result<bool> {
        let m: Manifest = self.get("lookup")?.context("missing policy manifest")?;
        ensure!(
            !adding || m.total < 1_000_000,
            "手工黑白名单合计上限 1,000,000 条"
        );
        Ok(self.points()?.edits.len() < MAX_EDITS)
    }
    pub fn commit_point(&self, kind: &str, ip: IpAddr, add: bool) -> Result<()> {
        self.tx(|| {
            let mut journal = self.points()?;
            let mut head = self.head()?;
            let mut m: Manifest = self.get("lookup")?.context("missing policy manifest")?;
            ensure!(
                journal.generation() == head.generation
                    && m.generation == head.generation
                    && self.get::<Journal>("points-backup")?.as_ref() == Some(&journal),
                "damaged index or journal"
            );
            self.archive_active()?;
            Page::edit(self, kind, ip, add)?;
            if kind == "allow" {
                defense::exempt(self, IpNet::from(ip))?;
            }
            head.generation += 1;
            m.generation = head.generation;
            m.total = if add {
                m.total + 1
            } else {
                m.total.checked_sub(1).context("invalid rule count")?
            };
            journal.edits.push((kind == "allow", ip, add));
            self.set("points", &journal)?;
            self.set("points-backup", &journal)?;
            self.set("lookup", &m)?;
            self.set("head", &head)?;
            self.set("generation", &head.generation)?;
            self.del("last-check")?;
            self.del("pending-clock")?;
            self.del("pending-summary")?;
            self.del("pending")?;
            self.del("pending-guard")?;
            incidents::emit(
                self,
                1,
                "policy",
                &head.generation.to_string(),
                &format!("{kind} {ip} {}", if add { "add" } else { "del" }),
            )?;
            self.set("receipt", &(head.generation, "committed", now()))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixture() -> Result<(Db, State)> {
        let db = Db::prepare(Connection::open_in_memory()?)?;
        let mut s = State {
            generation: 7,
            ..State::default()
        };
        s.policy.asns.clear();
        s.policy.drop_feed = false;
        s.policy.block = (0..3000)
            .map(|i| IpNet::from(IpAddr::V4((0xc000_0000u32 + 2 * i).into())))
            .collect();
        s.policy
            .block
            .extend([net("192.0.0.0/17")?, net("2001:db8::/48")?]);
        s.policy
            .allow
            .extend([net("192.0.0.0/24")?, net("2001:db8::2")?]);
        s.policy.normalize();
        db.set("active", &s)?;
        db.index(&s, true)?;
        Ok((db, s))
    }
    #[test]
    fn point_edits_preserve_history_and_coverage() -> Result<()> {
        let (db, before) = fixture()?;
        let target = "192.0.8.0".parse()?;
        assert_eq!(db.for_ip(target)?.policy.block.len(), 2);
        db.commit_point("block", target, false)?;
        let removed = db.state()?;
        assert!(db.index_matches(&removed)?);
        assert_eq!(db.for_ip(target)?.policy.block, vec![net("192.0.0.0/17")?]);
        db.commit_point("block", target, true)?;
        assert_eq!(db.state()?.policy, before.policy);
        assert_eq!(db.revision(1)?.policy, before.policy);
        assert_eq!(db.revision(2)?.policy, removed.policy);
        let trust = "2001:db8::2".parse()?;
        assert!(db.whitelisted(trust)?);
        db.commit_point("allow", trust, false)?;
        assert!(!db.whitelisted(trust)?);
        assert_eq!(db.for_ip(trust)?.policy.block, vec![net("2001:db8::/48")?]);
        db.detach()?;
        assert_eq!(db.revision(2)?.policy, removed.policy);
        Ok(())
    }
    #[test]
    fn point_transaction_failure_preserves_the_previous_generation() -> Result<()> {
        let (db, before) = fixture()?;
        let ip = "192.0.9.1".parse()?;
        db.0.execute_batch("CREATE TRIGGER test_abort BEFORE INSERT ON kv WHEN NEW.key='receipt' BEGIN SELECT RAISE(ABORT,'simulated commit failure'); END;")?;
        assert!(db.commit_point("block", ip, true).is_err());
        assert!(db.index_matches(&before)?);
        assert!(!db.exact_match("block", ip)?);
        assert_eq!(db.state()?.generation, before.generation);
        assert_eq!(db.history()?, json!([]));
        Ok(())
    }
    #[test]
    fn damaged_page_fails_closed_but_keeps_the_policy() -> Result<()> {
        let (db, before) = fixture()?;
        db.0.execute(
            "UPDATE pages SET data=zeroblob(8) WHERE kind='block' AND prefix=32",
            [],
        )?;
        assert!(db.for_ip("192.0.2.1".parse()?).is_err());
        assert!(!db.index_matches(&before)?);
        assert_eq!(db.state()?.policy, before.policy);
        Ok(())
    }
}
