//! Bounded, unprivileged HTTPS retrieval. DNS is resolved and pinned per hop.
#![allow(dead_code)]
use std::net::{IpAddr, Ipv6Addr, ToSocketAddrs};
use std::time::{Duration, Instant};
use crate::core::{CoreError, Runner, SETPRIV, CURL};

#[derive(Debug)]
pub enum FetchError { Invalid, ForbiddenAddress, NotFound, Http, TooLarge, Timeout, Runner(CoreError) }
impl From<CoreError> for FetchError { fn from(e: CoreError) -> Self { Self::Runner(e) } }

struct Url { host: String, port: u16, authority: String, suffix: String }
fn parse_url(s: &str) -> Result<Url, FetchError> {
    if s.len() > 8192 || !s.is_ascii() || s.bytes().any(|c| c <= 32 || c == 127 || c == b'\\' || c == b'#') { return Err(FetchError::Invalid); }
    let rest = s.strip_prefix("https://").ok_or(FetchError::Invalid)?;
    let end = rest.find(['/', '?']).unwrap_or(rest.len());
    let authority = &rest[..end];
    if authority.is_empty() || authority.contains('@') || authority.contains('%') { return Err(FetchError::Invalid); }
    let (host, port) = if let Some(a) = authority.strip_prefix('[') {
        let (h, tail) = a.split_once(']').ok_or(FetchError::Invalid)?;
        h.parse::<Ipv6Addr>().map_err(|_| FetchError::Invalid)?;
        (h, if tail.is_empty() { 443 } else { parse_port(tail.strip_prefix(':').ok_or(FetchError::Invalid)?)? })
    } else {
        let (h, p) = match authority.split_once(':') { Some((h, p)) => (h, parse_port(p)?), None => (authority, 443) };
        if h.len() > 253 || h.is_empty() || h.split('.').any(|l| l.is_empty() || l.len() > 63 || l.starts_with('-') || l.ends_with('-') || !l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')) { return Err(FetchError::Invalid); }
        (h, p)
    };
    Ok(Url { host: host.to_owned(), port, authority: authority.to_owned(), suffix: rest[end..].to_owned() })
}
fn parse_port(s: &str) -> Result<u16, FetchError> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) { return Err(FetchError::Invalid); }
    let p = s.parse::<u16>().map_err(|_| FetchError::Invalid)?;
    if p == 0 { return Err(FetchError::Invalid); } Ok(p)
}
fn public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => {
            let [a,b,c,_] = a.octets();
            !(a == 0 || a == 10 || a == 127 || a >= 224 || (a == 100 && (64..=127).contains(&b)) || (a == 169 && b == 254) || (a == 172 && (16..=31).contains(&b)) || (a == 192 && (b == 168 || (b == 0 && (c == 0 || c == 2)))) || (a == 198 && (b == 18 || b == 19 || (b == 51 && c == 100))) || (a == 203 && b == 0 && c == 113))
        }
        IpAddr::V6(a) => {
            if let Some(v4) = a.to_ipv4_mapped() { return public(IpAddr::V4(v4)); }
            let s = a.segments();
            // Only global unicast; exclude documentation and special-purpose prefixes.
            (s[0] & 0xe000) == 0x2000 && !((s[0] == 0x2001 && (s[1] == 0xdb8 || s[1] < 0x0200)) || s[0] == 0x2002) && !(s[0] == 0x3fff && (s[1] & 0xf000) == 0)
        }
    }
}
fn location(base: &Url, value: &str) -> Result<String, FetchError> {
    if value.starts_with("https://") { parse_url(value)?; return Ok(value.to_owned()); }
    if value.starts_with("//") || value.contains(':') || value.is_empty() { return Err(FetchError::Invalid); }
    let path = if value.starts_with('/') { value.to_owned() } else if value.starts_with('?') {
        format!("{}{}", base.suffix.split('?').next().unwrap_or("/"), value)
    } else {
        let old = base.suffix.split('?').next().unwrap_or("");
        let dir = old.rsplit_once('/').map_or("/", |(d, _)| if d.is_empty() { "/" } else { d });
        format!("{}/{}", dir.trim_end_matches('/'), value)
    };
    let result = format!("https://{}{}", base.authority, path); parse_url(&result)?; Ok(result)
}
fn headers(bytes: &[u8]) -> Result<(u16, Option<String>), FetchError> {
    let s = std::str::from_utf8(bytes).map_err(|_| FetchError::Http)?;
    let mut lines = s.lines();
    let status = lines.next().ok_or(FetchError::Http)?.trim_end_matches('\r');
    let mut parts = status.split_whitespace();
    if !matches!(parts.next(), Some("HTTP/1.0" | "HTTP/1.1" | "HTTP/2" | "HTTP/3")) { return Err(FetchError::Http); }
    let code = parts.next().ok_or(FetchError::Http)?.parse::<u16>().map_err(|_| FetchError::Http)?;
    let mut loc = None; let mut ended = false;
    for line in lines {
        let line = line.trim_end_matches('\r');
        if line.is_empty() { ended = true; break; }
        let (name, value) = line.split_once(':').ok_or(FetchError::Http)?;
        if name.eq_ignore_ascii_case("location") { if loc.is_some() { return Err(FetchError::Http); } loc = Some(value.trim().to_owned()); }
    }
    if !ended { return Err(FetchError::Http); } Ok((code, loc))
}
pub fn fetch_https<R: Runner>(runner: &R, url: &str, max_bytes: usize, total_timeout: Duration) -> Result<Vec<u8>, FetchError> {
    fetch_with(runner, url, max_bytes, total_timeout, |h, p| (h, p).to_socket_addrs().map(|it| it.map(|a| a.ip()).collect()).map_err(|_| FetchError::Invalid))
}
fn fetch_with<R: Runner, F: Fn(&str, u16) -> Result<Vec<IpAddr>, FetchError>>(runner: &R, url: &str, max_bytes: usize, total_timeout: Duration, resolve: F) -> Result<Vec<u8>, FetchError> {
    let start = Instant::now(); let budget = total_timeout.min(Duration::from_secs(30)); let mut current = url.to_owned();
    for hop in 0..=5 {
        let u = parse_url(&current)?;
        let ips = resolve(&u.host, u.port)?;
        if ips.is_empty() || ips.iter().any(|ip| !public(*ip)) { return Err(FetchError::ForbiddenAddress); }
        let left = budget.checked_sub(start.elapsed()).ok_or(FetchError::Timeout)?;
        if left.is_zero() { return Err(FetchError::Timeout); }
        let addr = match ips[0] { IpAddr::V4(a) => a.to_string(), IpAddr::V6(a) => format!("[{a}]") };
        let host = if u.host.contains(':') { format!("[{}]", u.host) } else { u.host.clone() };
        let args = vec!["--reuid=65534".into(), "--regid=65534".into(), "--clear-groups".into(), "--no-new-privs".into(), "--".into(), CURL.into(), "--silent".into(), "--show-error".into(), "--proto".into(), "=https".into(), "--max-redirs".into(), "0".into(), "--noproxy".into(), "*".into(), "--max-filesize".into(), max_bytes.to_string(), "--max-time".into(), "15".into(), "--resolve".into(), format!("{host}:{}:{addr}", u.port), "--dump-header".into(), "/dev/stderr".into(), "--output".into(), "-".into(), "--".into(), current.clone()];
        let out = runner.run(SETPRIV, &args, None, left.min(Duration::from_secs(15)))?;
        if start.elapsed() >= budget { return Err(FetchError::Timeout); }
        if !out.status.success() { return Err(FetchError::Http); }
        if out.stdout.len() > max_bytes { return Err(FetchError::TooLarge); }
        let (status, loc) = headers(&out.stderr)?;
        match status {
            200 => return Ok(out.stdout), 404 | 410 => return Err(FetchError::NotFound),
            301 | 302 | 303 | 307 | 308 if hop < 5 => current = location(&u, &loc.ok_or(FetchError::Http)?)?,
            _ => return Err(FetchError::Http),
        }
    }
    Err(FetchError::Http)
}
pub fn probe_repomd_sig<R: Runner>(runner: &R, baseurl: &str) -> Result<Option<Vec<u8>>, FetchError> {
    parse_url(baseurl)?;
    if baseurl.contains('?') { return Err(FetchError::Invalid); }
    let url = format!("{}/repodata/repomd.xml.asc", baseurl.trim_end_matches('/'));
    match fetch_https(runner, &url, 1024 * 1024, Duration::from_secs(30)) { Ok(v) => Ok(Some(v)), Err(FetchError::NotFound) => Ok(None), Err(e) => Err(e) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::os::unix::process::ExitStatusExt;
    use std::process::Output;
    struct Fake { responses: RefCell<Vec<(u16, &'static str)>>, calls: RefCell<Vec<Vec<String>>> }
    impl Runner for Fake {
        fn run(&self, p: &'static str, args: &[String], _: Option<&[u8]>, _: Duration) -> Result<Output, CoreError> {
            assert_eq!(p, SETPRIV); self.calls.borrow_mut().push(args.to_vec());
            let (code, extra) = self.responses.borrow_mut().remove(0);
            Ok(Output { status: std::process::ExitStatus::from_raw(0), stdout: b"ok".to_vec(), stderr: format!("HTTP/1.1 {code} status\r\n{extra}\r\n").into_bytes() })
        }
    }
    fn fake(r: Vec<(u16, &'static str)>) -> Fake { Fake { responses: RefCell::new(r), calls: RefCell::new(vec![]) } }
    fn resolver(_: &str, _: u16) -> Result<Vec<IpAddr>, FetchError> { Ok(vec!["8.8.8.8".parse().unwrap()]) }
    #[test] fn address_classes() {
        for s in ["0.0.0.0", "10.1.2.3", "127.0.0.1", "172.16.0.1", "192.168.0.1", "100.64.0.1", "169.254.169.254", "224.0.0.1", "240.0.0.1", "255.255.255.255", "::", "::1", "fc00::1", "fd00:ec2::254", "fe80::1", "ff00::1", "::ffff:10.0.0.1", "2001:db8::1"] { assert!(!public(s.parse().unwrap()), "{s}"); }
        for s in ["8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"] { assert!(public(s.parse().unwrap()), "{s}"); }
    }
    #[test] fn redirects_and_pinning() {
        let f = fake(vec![(302, "Location: https://other.example/path\r\n"), (200, "")]);
        assert_eq!(fetch_with(&f, "https://example.com/", 10, Duration::from_secs(30), resolver).unwrap(), b"ok");
        assert!(f.calls.borrow()[0].contains(&"example.com:443:8.8.8.8".to_string()));
        let f = fake(vec![(302, "Location: http://evil/\r\n")]); assert!(fetch_with(&f, "https://example.com", 10, Duration::from_secs(30), resolver).is_err());
        let f = fake(vec![(302, "Location: /again\r\n"); 6]); assert!(fetch_with(&f, "https://example.com", 10, Duration::from_secs(30), resolver).is_err());
        let f = fake(vec![]); assert!(fetch_with(&f, "https://example.com", 10, Duration::from_secs(30), |_,_| Ok(vec!["8.8.8.8".parse().unwrap(), "127.0.0.1".parse().unwrap()])).is_err()); assert!(f.calls.borrow().is_empty());
        let f = fake(vec![(404, "")]); assert!(matches!(fetch_with(&f, "https://example.com", 10, Duration::from_secs(30), resolver), Err(FetchError::NotFound)));
    }
    #[test] fn strict_urls() { for s in ["http://example.com", "https://u@example.com", "https://example.com:0", "https://example.com/#x", "https://example.com\\@evil"] { assert!(parse_url(s).is_err()); } }
}
