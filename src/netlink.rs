//! Small, typed NETLINK_NETFILTER writer for point changes. No shell syntax or raw
//! user-specified attributes. Linux UAPI: nfnetlink.h and nf_tables.h.
use crate::*;
use std::{
    io,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
};

fn attr(kind: u16, value: &[u8]) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend(((value.len() + 4) as u16).to_ne_bytes());
    b.extend(kind.to_ne_bytes());
    b.extend(value);
    b.resize(b.len().next_multiple_of(4), 0);
    b
}
fn msg(t: u16, flags: u16, seq: u32, data: &[u8]) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend(((data.len() + 20) as u32).to_ne_bytes());
    b.extend(t.to_ne_bytes());
    b.extend(flags.to_ne_bytes());
    b.extend(seq.to_ne_bytes());
    b.extend([0u8; 4]);
    // nfgenmsg: inet for elements, NFNL_SUBSYS_NFTABLES in batch resource id.
    b.extend(if t < 256 { [0, 0, 0, 10] } else { [1, 0, 0, 0] });
    b.extend(data);
    b
}
fn batch(b: &Ban, exists: bool) -> Result<Vec<u8>> {
    let addr = b.network.addr();
    ensure!(IpNet::from(addr) == b.network, "point operations only");
    let ip = match addr {
        IpAddr::V4(a) => a.octets().to_vec(),
        IpAddr::V6(a) => a.octets().to_vec(),
    };
    let mut buf = msg(16, 1, 1, &[]); // NFNL_MSG_BATCH_BEGIN
    let set = b.set()?;
    for (seq, insert) in [(2, false), (3, true)] {
        if (!insert && !exists) || (insert && b.until <= now()) {
            continue;
        }
        let mut a = attr(1, b"vps_guard6\0");
        a.extend(attr(2, format!("{set}\0").as_bytes()));
        let mut item = attr(0x8001, &attr(1, &ip));
        if insert && !b.permanent() {
            let ms = ((b.until - now()).clamp(1, 2592000) * 1000) as u64;
            item.extend(attr(4, &ms.to_be_bytes()))
        }
        a.extend(attr(0x8003, &attr(0x8001, &item)));
        let (op, flags) = if insert { (12, 0x605) } else { (14, 5) };
        buf.extend(msg(0xa00 | op, flags, seq, &a));
    }
    buf.extend(msg(17, 1, 4, &[]));
    Ok(buf)
}
pub fn change(b: &Ban, exists: bool) -> Result<()> {
    let data = batch(b, exists)?;
    if data.len() == 40 {
        return Ok(());
    }
    let count = if exists
        && data.len() > 40
        && u16::from_ne_bytes(data[20 + 4..20 + 6].try_into()?) == 0xa0e
    {
        let first = u32::from_ne_bytes(data[20..24].try_into()?) as usize;
        if data.len() > 40 + first { 2 } else { 1 }
    } else {
        1
    };
    transaction(&data, count)
}
pub fn static_point(state: &State, name: &str, ip: IpAddr, add: bool) -> Result<()> {
    ensure!(matches!(name, "block" | "allow"), "invalid static set");
    let (_, raw) = match ip {
        IpAddr::V4(a) => (4, a.octets().to_vec()),
        IpAddr::V6(a) => (6, a.octets().to_vec()),
    };
    let mut attributes = attr(1, format!("{}\0", firewall::TABLE).as_bytes());
    attributes.extend(attr(
        2,
        format!("{}\0", firewall::point_set(state, name, ip)).as_bytes(),
    ));
    let key = attr(0x8001, &attr(1, &raw));
    attributes.extend(attr(0x8003, &attr(0x8001, &key)));
    let mut data = msg(16, 1, 1, &[]);
    data.extend(msg(
        if add { 0xa0c } else { 0xa0e },
        if add { 0x605 } else { 5 },
        2,
        &attributes,
    ));
    data.extend(msg(17, 1, 3, &[]));
    transaction(&data, 1)
}

// Fill an unhooked table a page at a time. Each page fits in one nested
// netlink attribute and both ends of every interval travel in the same batch.
pub fn populate(set: &str, v4: bool, interval: bool, items: &[(u128, u128)]) -> Result<()> {
    let max = if v4 { u32::MAX as u128 } else { u128::MAX };
    for chunk in items.chunks(512) {
        let mut outer = attr(1, format!("{}\0", firewall::TABLE).as_bytes());
        outer.extend(attr(2, format!("{set}\0").as_bytes()));
        let mut elems = Vec::with_capacity(chunk.len() * 64);
        let mut push = |x: u128, end: bool| {
            let bytes = x.to_be_bytes();
            let raw = if v4 { &bytes[12..] } else { &bytes[..] };
            let mut key = attr(0x8001, &attr(1, raw));
            if end {
                key.extend(attr(3, &1u32.to_be_bytes()));
            }
            elems.extend(attr(0x8001, &key));
        };
        for &(lo, hi) in chunk {
            ensure!(
                lo <= hi && hi <= max && (interval || lo == hi),
                "invalid address range"
            );
            push(lo, false);
            if interval && hi < max {
                push(hi + 1, true);
            }
        }
        ensure!(elems.len() + 4 <= u16::MAX as usize, "oversized page");
        outer.extend(attr(0x8003, &elems));
        let mut data = msg(16, 1, 1, &[]);
        data.extend(msg(0xa0c, 0x605, 2, &outer));
        data.extend(msg(17, 1, 3, &[]));
        transaction(&data, 1)?;
    }
    Ok(())
}
fn transaction(data: &[u8], mut remaining: usize) -> Result<()> {
    // SAFETY: owned descriptor, zero-initialized kernel address, and bounded I/O
    // buffers whose lifetimes cover each synchronous system call.
    unsafe {
        let fd = libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            libc::NETLINK_NETFILTER,
        );
        if fd < 0 {
            return Err(io::Error::last_os_error().into());
        }
        let sock = OwnedFd::from_raw_fd(fd);
        let fd = sock.as_raw_fd();
        let mut dst: libc::sockaddr_nl = std::mem::zeroed();
        dst.nl_family = libc::AF_NETLINK as _;
        if libc::sendto(
            fd,
            data.as_ptr().cast(),
            data.len(),
            0,
            (&dst as *const libc::sockaddr_nl).cast(),
            std::mem::size_of_val(&dst) as _,
        ) < 0
        {
            return Err(io::Error::last_os_error().into());
        }
        let mut poll = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let mut buf = [0u8; 4096];

        let mut seq = u32::from_ne_bytes(data[28..32].try_into()?);
        while remaining > 0 {
            ensure!(
                libc::poll(&mut poll, 1, 2000) > 0,
                "netlink acknowledgement timed out"
            );
            let mut sender: libc::sockaddr_nl = std::mem::zeroed();
            let mut slen = std::mem::size_of_val(&sender) as libc::socklen_t;
            let len = libc::recvfrom(
                fd,
                buf.as_mut_ptr().cast(),
                buf.len(),
                libc::MSG_TRUNC,
                (&mut sender as *mut libc::sockaddr_nl).cast(),
                &mut slen,
            );
            ensure!(
                sender.nl_pid == 0
                    && sender.nl_family == libc::AF_NETLINK as u16
                    && len <= buf.len() as isize,
                "invalid netlink sender or truncated reply"
            );
            ensure!(len >= 20, "short netlink reply");
            let mut off = 0;
            while off + 20 <= len as usize {
                let size = u32::from_ne_bytes(buf[off..off + 4].try_into()?) as usize;
                ensure!(
                    size >= 20 && off + size <= len as usize,
                    "bad netlink length"
                );
                ensure!(
                    u16::from_ne_bytes(buf[off + 4..off + 6].try_into()?) == 2,
                    "expected NLMSG_ERROR/ACK"
                );
                let err = i32::from_ne_bytes(buf[off + 16..off + 20].try_into()?);
                if err != 0 {
                    return Err(io::Error::from_raw_os_error(-err).into());
                }
                ensure!(
                    remaining > 0 && u32::from_ne_bytes(buf[off + 8..off + 12].try_into()?) == seq,
                    "unexpected ACK"
                );
                seq += 1;
                remaining -= 1;
                off += size.next_multiple_of(4);
            }
        }
    }
    Ok(())
}
#[test]
fn frame() -> Result<()> {
    let b = Ban {
        kind: "manual".into(),
        network: net("192.0.2.9")?,
        until: now() + 600,
    };
    let x = batch(&b, false)?;
    assert_eq!(x.len() % 4, 0);
    assert_eq!(x[24], 12);
    assert!(x.windows(4).any(|s| s == [192, 0, 2, 9]));
    Ok(())
}

// Linux nf_tables.h GETSETELEM. Keep a single bounded datagram in memory.
// A missing/malformed multipart terminator is never a successful empty dump.
fn walk(mut buf: &[u8], mut cb: impl FnMut(u16, &[u8]) -> Result<()>) -> Result<()> {
    while !buf.is_empty() {
        ensure!(buf.len() >= 4, "short attribute");
        let n = u16::from_ne_bytes(buf[..2].try_into()?) as usize;
        let padded = n.next_multiple_of(4);
        ensure!(n >= 4 && padded <= buf.len(), "invalid attribute length");
        cb(
            u16::from_ne_bytes(buf[2..4].try_into()?) & 0x3fff,
            &buf[4..n],
        )?;
        buf = &buf[padded..];
    }
    Ok(())
}
#[derive(Clone, Copy, Debug)]
pub struct Element {
    pub addr: u128,
    pub end: bool,
    pub remaining: Option<u64>,
}
fn element(data: &[u8]) -> Result<Element> {
    let (mut addr, mut end, mut remaining) = (None, false, None);
    walk(data, |tag, bytes| {
        match tag {
            1 => walk(bytes, |key, raw| {
                ensure!(key == 1, "unexpected key");
                addr = Some(match raw.len() {
                    4 => u32::from_be_bytes(raw.try_into()?) as u128,
                    16 => u128::from_be_bytes(raw.try_into()?),
                    _ => bail!("bad address length"),
                });
                Ok(())
            })?,
            3 => end = u32::from_be_bytes(bytes.try_into()?) & 1 != 0,
            5 => remaining = Some(u64::from_be_bytes(bytes.try_into()?)),
            10 => bail!("unsupported concatenated key"),
            _ => {}
        };
        Ok(())
    })?;
    Ok(Element {
        addr: addr.context("missing element key")?,
        end,
        remaining,
    })
}
// Kernel generation changes invalidate even dumps of unrelated sets. Discard
// the partial result. Only a retry of this one dump excludes timed writes.
fn snapshot<T>(mut read: impl FnMut() -> Result<T>) -> Result<T> {
    match read() {
        Err(e)
            if e.downcast_ref::<io::Error>()
                .is_some_and(|e| e.kind() == io::ErrorKind::Interrupted) =>
        {
            let _gate = db::named_lock("netlink")?;
            read()
        }
        result => result,
    }
}
pub fn dump<T: Default>(set: &str, visit: impl Fn(&mut T, Element)) -> Result<T> {
    snapshot(|| {
        let mut output = T::default();
        let mut a = attr(1, format!("{}\0", firewall::TABLE).as_bytes());
        a.extend(attr(2, format!("{set}\0").as_bytes()));
        request(13, &a, |packet| {
            walk(packet, |tag, value| {
                if tag == 3 {
                    walk(value, |_, e| {
                        visit(&mut output, element(e)?);
                        Ok(())
                    })?;
                }
                Ok(())
            })
        })?;
        Ok(output)
    })
}
fn request(op: u16, a: &[u8], mut visit: impl FnMut(&[u8]) -> Result<()>) -> Result<()> {
    query(op, a, true, &mut visit)
}
// A GETSETELEM lookup asks the kernel's hash/interval index about one
// address. Never infer absence from a timeout or a malformed response.
pub fn contains(set: &str, ip: IpAddr) -> Result<bool> {
    let mut a = attr(1, format!("{}\0", firewall::TABLE).as_bytes());
    a.extend(attr(2, format!("{set}\0").as_bytes()));
    let key = match ip {
        IpAddr::V4(x) => attr(1, &x.octets()),
        IpAddr::V6(x) => attr(1, &x.octets()),
    };
    a.extend(attr(0x8003, &attr(0x8001, &attr(0x8001, &key))));
    let mut found = false;
    let reply = query(13, &a, false, |packet| {
        walk(packet, |tag, value| {
            if tag == 3 {
                walk(value, |_, el| {
                    let entry = element(el)?;
                    ensure!(
                        !found && !entry.end && entry.addr <= firewall::scalar(ip),
                        "unexpected set lookup"
                    );
                    found = true;
                    Ok(())
                })?;
            }
            Ok(())
        })
    });
    match reply {
        Err(e)
            if e.downcast_ref::<io::Error>()
                .and_then(io::Error::raw_os_error)
                == Some(libc::ENOENT) =>
        {
            Ok(false)
        }
        Err(e) => Err(e),
        Ok(()) => {
            ensure!(found, "missing set lookup reply");
            Ok(true)
        }
    }
}
fn query(op: u16, a: &[u8], dump: bool, mut visit: impl FnMut(&[u8]) -> Result<()>) -> Result<()> {
    let req = msg(0x0a00 | op, if dump { 0x301 } else { 1 }, 11, a);
    // SAFETY: fd is owned for the entire loop. sendto/recvfrom receive exact buffer
    // lengths. The sender must be the kernel. All message slices are bounds-checked.
    unsafe {
        let fd = libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            libc::NETLINK_NETFILTER,
        );
        if fd < 0 {
            return Err(io::Error::last_os_error().into());
        }
        let _sock = OwnedFd::from_raw_fd(fd);
        let mut addr: libc::sockaddr_nl = std::mem::zeroed();
        addr.nl_family = libc::AF_NETLINK as _;
        let size = std::mem::size_of_val(&addr) as libc::socklen_t;
        if libc::sendto(
            fd,
            req.as_ptr().cast(),
            req.len(),
            0,
            (&addr as *const libc::sockaddr_nl).cast(),
            size,
        ) < 0
        {
            return Err(io::Error::last_os_error().into());
        }
        let mut buf = vec![0u8; if dump { 131072 } else { 4096 }];
        let mut poll = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        loop {
            ensure!(libc::poll(&mut poll, 1, 3000) > 0, "set dump timeout");
            let mut n = size;
            let len = libc::recvfrom(
                fd,
                buf.as_mut_ptr().cast(),
                buf.len(),
                libc::MSG_TRUNC,
                (&mut addr as *mut libc::sockaddr_nl).cast(),
                &mut n,
            );
            if len < 0 {
                return Err(io::Error::last_os_error().into());
            }
            ensure!(
                len >= 16 && len as usize <= buf.len() && n == size && addr.nl_pid == 0,
                "invalid kernel datagram"
            );
            let mut data = &buf[..len as usize];
            while !data.is_empty() {
                ensure!(data.len() >= 16, "short reply");
                let length = u32::from_ne_bytes(data[..4].try_into()?) as usize;
                let ty = u16::from_ne_bytes(data[4..6].try_into()?);
                let flags = u16::from_ne_bytes(data[6..8].try_into()?);
                ensure!(
                    length >= 16
                        && length.next_multiple_of(4) <= data.len()
                        && u32::from_ne_bytes(data[8..12].try_into()?) == 11,
                    "invalid netlink frame"
                );
                if flags & 16 != 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::Interrupted,
                        "netlink dump interrupted by a concurrent update",
                    )
                    .into());
                }
                if ty == 3 {
                    ensure!(
                        length == 16 || (length >= 20 && data[16..20] == [0; 4]),
                        "kernel dump failed"
                    );
                    return Ok(());
                }
                ensure!(length >= 20, "short nfgenmsg");
                if ty == 2 {
                    return Err(io::Error::from_raw_os_error(-i32::from_ne_bytes(
                        data[16..20].try_into()?,
                    ))
                    .into());
                }
                ensure!(ty == (0x0a00 | (op - 1)), "unexpected netlink reply");
                if data[16] == 1 {
                    visit(&data[20..length])?;
                    if !dump {
                        return Ok(());
                    }
                }
                data = &data[length.next_multiple_of(4)..];
            }
        }
    }
}
#[test]
fn truncated_attributes() {
    for b in [&[][..], &[1, 2], &[0, 0, 1, 0], &[6, 0, 1, 0, 0]] {
        assert!(element(b).is_err())
    }
}

fn own_table(bytes: &[u8]) -> bool {
    bytes.strip_suffix(&[0]) == Some(firewall::TABLE.as_bytes())
}
// Require BOTH identifiers in one inet chain record. Never combine attributes
// from different tables. request() validates family, sequence and completion.
fn marker(data: &[u8]) -> Result<bool> {
    let (mut table, mut name) = (None, None);
    walk(data, |tag, b| {
        match tag {
            1 => ensure!(
                table.replace(own_table(b)).is_none(),
                "duplicate chain table"
            ),
            3 => ensure!(
                name.replace(b == b"managed_by_vps_security\0").is_none(),
                "duplicate chain name"
            ),
            _ => {}
        }
        Ok(())
    })?;
    Ok(table == Some(true) && name == Some(true))
}

pub fn managed() -> Result<bool> {
    let mut found = false;
    let filter = attr(1, format!("{}\0", firewall::TABLE).as_bytes());
    // A timed write already owns the netlink lock. Never reacquire it here.
    request(4, &filter, |chain| {
        found |= marker(chain)?;
        Ok(())
    })?;
    Ok(found)
}

fn different_instance(data: &[u8]) -> Result<bool> {
    let (mut other, mut owned) = (false, false);
    walk(data, |tag, b| {
        match tag {
            1 => other = b.starts_with(b"vps_guard") && !own_table(b),
            3 => owned = b == b"managed_by_vps_security\0",
            _ => {}
        }
        Ok(())
    })?;
    Ok(other && owned)
}

// Detect another owner without loading its configuration or inferring
// ownership from unrelated panel chains with a similar name.
pub fn competing_instance() -> Result<bool> {
    let mut found = false;
    request(4, &[], |chain| {
        found |= different_instance(chain)?;
        Ok(())
    })?;
    Ok(found)
}

#[test]
fn exact_ownership_marker() -> Result<()> {
    let table = attr(1, b"vps_guard6\0");
    let name = attr(3, b"managed_by_vps_security\0");
    assert!(!different_instance(
        &[name.clone(), table.clone()].concat()
    )?);
    assert!(different_instance(
        &[name.clone(), attr(1, b"vps_guard_other\0")].concat()
    )?);
    assert!(!different_instance(
        &[name.clone(), attr(1, b"other_panel\0")].concat()
    )?);
    assert!(marker(&[name.clone(), table.clone()].concat())?);
    assert!(!marker(&table)?);
    assert!(!marker(&name)?);
    assert!(!marker(
        &[attr(1, b"someone_else\0"), name.clone()].concat()
    )?);
    assert!(!marker(
        &[table.clone(), attr(3, b"managed_by_vps_security_2\0")].concat()
    )?);
    assert!(marker(&[table, name.clone(), name].concat()).is_err());
    assert!(marker(&[0, 0, 0]).is_err());
    Ok(())
}
pub fn table() -> Result<Option<u32>> {
    let mut found = None;
    request(1, &[], |data| {
        let mut own = false;
        let mut flags = 0;
        walk(data, |t, b| {
            match t {
                1 => own = own_table(b),
                2 => flags = u32::from_be_bytes(b.try_into()?),
                _ => {}
            }
            Ok(())
        })?;
        if own {
            found = Some(flags)
        }
        Ok(())
    })?;
    Ok(found)
}
pub fn packet_counts() -> Result<std::collections::BTreeMap<String, i64>> {
    snapshot(|| {
        let mut counts = std::collections::BTreeMap::new();
        let filter = attr(1, format!("{}\0", firewall::TABLE).as_bytes());
        request(19, &filter, |data| {
            let mut own = false;
            let mut name = None;
            let mut value = None;
            walk(data, |tag, bytes| {
                match tag {
                    1 => own = own_table(bytes),
                    2 => {
                        name = Some(
                            std::str::from_utf8(bytes.strip_suffix(&[0]).context("counter name")?)?
                                .to_string(),
                        )
                    }
                    4 => walk(bytes, |k, b| {
                        if k == 2 {
                            value = Some(i64::try_from(u64::from_be_bytes(b.try_into()?))?);
                        }
                        Ok(())
                    })?,
                    _ => {}
                }
                Ok(())
            })?;
            if own && let (Some(n), Some(v)) = (name, value) {
                counts.insert(n, v);
            }
            Ok(())
        })?;
        Ok(counts)
    })
}
pub fn counters() -> Result<(i64, i64)> {
    let counts = packet_counts()?;
    Ok((
        *counts.get("dropped").context("missing drop counter")?,
        *counts
            .get("observed")
            .context("missing observation counter")?,
    ))
}
pub fn structure() -> Result<String> {
    snapshot(read_structure)
}
fn read_structure() -> Result<String> {
    let mut h = Sha256::new();
    h.update(table()?.context("table missing")?.to_be_bytes());
    let filter = attr(1, format!("{}\0", firewall::TABLE).as_bytes());
    for op in [4, 7, 10] {
        request(op, &filter, |data| {
            let mut own = false;
            walk(data, |tag, b| {
                if tag == 1 {
                    own = own_table(b);
                }
                if !own {
                    return Ok(());
                }
                // Only stable fields of chains, rule expressions and set definitions.
                let keep = match op {
                    4 => matches!(tag, 3 | 4 | 5 | 7 | 10 | 12),
                    7 => matches!(tag, 2 | 4 | 5 | 7),
                    10 => matches!(tag,2..=9|11..=13|15|17|18),
                    _ => false,
                };
                if keep {
                    h.update(op.to_be_bytes());
                    h.update(tag.to_be_bytes());
                    h.update((b.len() as u64).to_be_bytes());
                    h.update(b);
                }
                Ok(())
            })?;
            if own {
                h.update([255]);
            }
            Ok(())
        })?;
    }
    Ok(format!("{:x}", h.finalize()))
}
