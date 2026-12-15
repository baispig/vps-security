//! HTTP/1.1 on a private AF_UNIX socket, exactly one request per connection.
use super::*;
use std::os::fd::AsRawFd;

const HEADER_LIMIT: usize = 8192;
const HTML: &str = include_str!("index.html");
const CSS: &str = include_str!("app.css");
const JS: &str = include_str!("app.js");

pub fn worker(port: u16) -> Result<()> {
    // SAFETY: the broker supplies a duplex RPC channel and a listening socket
    // instead of stdio. Never accept this entry point in a privileged process.
    // A direct invocation must never read a socket as a privileged process.
    ensure!(
        unsafe { libc::geteuid() } == 0
            && unsafe { libc::prctl(libc::PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) } == 1,
        "console child only"
    );
    ensure!(
        unsafe { libc::getgroups(0, std::ptr::null_mut()) } == 0
            && unsafe { libc::setresgid(65534, 65534, 65534) } == 0
            && unsafe { libc::setresuid(65534, 65534, 65534) } == 0
            && unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) } == 0,
        "drop privileges"
    );
    ensure!(
        unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } == 0,
        "worker privacy"
    );
    let mut channel = unsafe { UnixStream::from_raw_fd(0) };
    let listener = unsafe { UnixListener::from_raw_fd(1) };
    let mut peer = std::mem::MaybeUninit::<libc::ucred>::uninit();
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    ensure!(
        unsafe {
            libc::getsockopt(
                channel.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                peer.as_mut_ptr().cast(),
                &mut len,
            )
        } == 0
            && len as usize == std::mem::size_of::<libc::ucred>()
            && unsafe { peer.assume_init() }.uid == 0,
        "invalid broker"
    );
    channel.set_read_timeout(Some(Duration::from_secs(25)))?;
    channel.set_write_timeout(Some(Duration::from_secs(3)))?;
    send(&mut channel, b"ready")?;
    let host = format!("127.0.0.1:{port}");
    let mut last = Instant::now();
    for c in listener.incoming() {
        let mut conn = c?;
        conn.set_write_timeout(Some(Duration::from_secs(3)))?;
        let parsed = parse(&mut conn, &host);
        let response = match parsed {
            Ok(Route::Asset(media, data)) => respond(&mut conn, "200 OK", media, data.as_bytes()),
            Ok(Route::Api(bytes)) => {
                let wait = Duration::from_millis(120).saturating_sub(last.elapsed());
                std::thread::sleep(wait);
                last = Instant::now();
                send(&mut channel, &bytes)?;
                let reply = receive(&mut channel, MAX_REPLY)?;
                respond(&mut conn, "200 OK", "application/json", &reply)
            }
            Err(_) => respond(
                &mut conn,
                "400 Bad Request",
                "text/plain",
                b"Request rejected",
            ),
        };
        // Browser disconnects are harmless. An RPC error above fails closed.
        drop(response);
    }
    Ok(())
}

enum Route {
    Asset(&'static str, &'static str),
    Api(Vec<u8>),
}
fn parse(c: &mut UnixStream, host: &str) -> Result<Route> {
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut data = [0; HEADER_LIMIT + MAX_REQUEST];
    let mut n = 0;
    let mut want = None;
    loop {
        c.set_read_timeout(Some(
            deadline
                .checked_duration_since(Instant::now())
                .context("timeout")?,
        ))?;
        let size = c.read(&mut data[n..])?;
        ensure!(size > 0, "short request");
        n += size;
        if let Some((start, end)) = want {
            ensure!(n <= end, "excess data");
            if n == end {
                return Ok(Route::Api(data[start..end].to_vec()));
            }
            continue;
        }
        let mut headers = [httparse::EMPTY_HEADER; 48];
        let mut req = httparse::Request::new(&mut headers);
        let httparse::Status::Complete(start) = req.parse(&data[..n])? else {
            ensure!(n < HEADER_LIMIT, "headers too large");
            continue;
        };
        ensure!(
            start <= HEADER_LIMIT && req.version == Some(1),
            "invalid request"
        );
        let mut h = std::collections::BTreeMap::new();
        for v in req.headers.iter() {
            let k = v.name.to_ascii_lowercase();
            if matches!(
                k.as_str(),
                "host"
                    | "origin"
                    | "content-type"
                    | "content-length"
                    | "transfer-encoding"
                    | "expect"
                    | "x-vps"
                    | "sec-fetch-site"
            ) {
                ensure!(
                    h.insert(k, std::str::from_utf8(v.value)?).is_none(),
                    "duplicate"
                )
            }
        }
        ensure!(
            h.get("host") == Some(&host)
                && !h.contains_key("transfer-encoding")
                && !h.contains_key("expect"),
            "reject"
        );
        let size = h.get("content-length").unwrap_or(&"0").parse::<usize>()?;
        if req.method == Some("GET") && size == 0 && n == start {
            return match req.path {
                Some("/") => Ok(Route::Asset("text/html", HTML)),
                Some("/app.js") => Ok(Route::Asset("text/javascript", JS)),
                Some("/app.css") => Ok(Route::Asset("text/css", CSS)),
                _ => bail!("not found"),
            };
        }
        ensure!(
            req.method == Some("POST")
                && req.path == Some("/api")
                && (1..=MAX_REQUEST).contains(&size)
                && h.get("origin").copied() == Some(format!("http://{host}").as_str())
                && h.get("content-type") == Some(&"application/json")
                && h.get("x-vps") == Some(&"6")
                && h.get("sec-fetch-site").is_none_or(|v| *v == "same-origin"),
            "reject"
        );
        ensure!(n <= start + size, "excess data");
        if n == start + size {
            return Ok(Route::Api(data[start..n].to_vec()));
        }
        want = Some((start, start + size))
    }
}
fn respond(c: &mut UnixStream, status: &str, media: &str, body: &[u8]) -> Result<()> {
    write!(
        c,
        "HTTP/1.1 {status}\r\nContent-Type: {media}; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\nContent-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'\r\nCache-Control: no-store\r\nCross-Origin-Resource-Policy: same-origin\r\nReferrer-Policy: no-referrer\r\nX-Frame-Options: DENY\r\nX-Content-Type-Options: nosniff\r\n\r\n",
        body.len()
    )?;
    c.write_all(body)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reject_cross_origin_and_ambiguous_framing() -> Result<()> {
        let host = "127.0.0.1:18901";
        let parse_one = |header: &str| -> Result<Route> {
            let (mut a, mut b) = UnixStream::pair()?;
            write!(
                a,
                "POST /api HTTP/1.1\r\nHost: {host}\r\nContent-Length: 2\r\nContent-Type: application/json\r\nX-Vps: 6\r\n{header}\r\n\r\n{{}}"
            )?;
            drop(a);
            parse(&mut b, host)
        };
        let valid = format!("Origin: http://{host}");
        assert!(matches!(parse_one(&valid)?, Route::Api(_)));
        assert!(parse_one("Origin: null").is_err());
        assert!(parse_one("Origin: http://localhost:18901").is_err());
        for h in [
            "Host: example.org",
            "Content-Length: 2",
            "Sec-Fetch-Site: cross-site",
            "Transfer-Encoding: chunked",
        ] {
            assert!(parse_one(&format!("{valid}\r\n{h}")).is_err())
        }
        Ok(())
    }
}
