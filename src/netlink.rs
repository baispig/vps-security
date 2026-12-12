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
        let mut a = attr(1, b"vps_guard\0");
        a.extend(attr(2, format!("{set}\0").as_bytes()));
        let mut item = attr(0x8001, &attr(1, &ip));
        if insert {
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
        let mut remaining = if exists && b.until > now() { 2 } else { 1 };
        while remaining > 0 {
            ensure!(
                libc::poll(&mut poll, 1, 2000) > 0,
                "netlink acknowledgement timed out"
            );
            let len = libc::recv(fd, buf.as_mut_ptr().cast(), buf.len(), 0);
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
