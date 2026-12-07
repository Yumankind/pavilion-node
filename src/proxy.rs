//! A company web proxy (docs/PRIVATE-NETWORKS.md, phase 1): how this node reaches the pavilion from a network that only
//! lets traffic out through `HTTPS_PROXY`. Built here, with no proxy crate:
//!
//! - **The WebSocket to the Gate** (link.rs) and the broker's own WebSockets (SSH, a live session's doors) open a TCP
//!   connection to the proxy, send one `HTTP CONNECT host:443`, and run TLS to the Gate inside it. The proxy sees the
//!   Gate's name and the encrypted bytes; the Gate's certificate is checked as always.
//! - **Uploads and every other HTTP request** go through the reqwest clients made by `tls::builder()`, which takes its
//!   proxy from `apply` here: our rules decide, per request, whether it goes through the proxy or straight out.
//!
//! Where the settings come from, first match wins: the root-owned ceiling's `network: proxy:` (`none` means direct;
//! for a service with no environment), else `HTTPS_PROXY` / `https_proxy` (`HTTP_PROXY` for a plain http:// Gate in
//! development). `NO_PROXY` / `no_proxy`, or the ceiling's `no_proxy:`, lists hosts reached directly; loopback, private
//! and link-local addresses and `.local` names always are. A proxy that inspects TLS needs the company's root
//! certificate: only the ceiling can name one (`extra_ca:`, a root-owned PEM file), never the environment or the cloud.
//! Private destinations (private_net.rs) never go through the proxy: they are reached from this computer directly.
use rustls::pki_types::CertificateDer;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite;

pub type GateSocket = tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<TcpStream>>;

/// Hosts that never go through a proxy, whatever the settings say: this computer and the networks around it.
pub const ALWAYS_DIRECT: &str = "localhost, .localhost, .local, 127.0.0.0/8, ::1, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 100.64.0.0/10, fc00::/7, fe80::/10";
const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);
/// A proxy's answer to CONNECT is a status line and a few headers.
const ANSWER_MAX: usize = 16 * 1024;
/// An extra CA file is a handful of certificates.
const CA_MAX: u64 = 1024 * 1024;

/* ---------------------------------------------------------------- the proxy's address */

/// `http://[user:password@]host[:port]`. Only plain http to the proxy: the CONNECT tunnel carries TLS to the Gate.
#[derive(Clone, PartialEq, Eq)]
pub struct ProxyUrl { pub host: String, pub port: u16, pub user: Option<String>, pub password: Option<String> }

/// Never shows a password (status lines, logs, the inventory).
impl std::fmt::Debug for ProxyUrl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { write!(f, "{self}") }
}
impl std::fmt::Display for ProxyUrl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "http://{}{}:{}", if self.user.is_some() { "…@" } else { "" }, self.host_text(), self.port)
    }
}

fn pct_decode(s: &str) -> Result<String, String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let h = s.get(i + 1..i + 3).and_then(|h| u8::from_str_radix(h, 16).ok()).ok_or("a % in the login isn't followed by two hex digits")?;
            out.push(h); i += 3;
        } else { out.push(b[i]); i += 1; }
    }
    String::from_utf8(out).map_err(|_| "the login isn't UTF-8".to_string())
}

impl ProxyUrl {
    pub fn parse(s: &str) -> Result<ProxyUrl, String> {
        let s = s.trim();
        if s.len() > 500 { return Err("a proxy URL is at most 500 characters".into()); }
        let rest = if let Some(r) = s.strip_prefix("http://") { r }
            else if s.starts_with("https://") { return Err("an https:// proxy isn't supported; give its http:// address (the tunnel inside still carries TLS)".into()) }
            else if s.contains("://") { return Err("only http:// proxies are supported".into()) }
            else { s };
        let rest = rest.trim_end_matches('/');
        if rest.contains('/') || rest.contains('?') || rest.contains('#') { return Err("a proxy URL is http://host:port, with no path".into()); }
        let (login, hostport) = match rest.rsplit_once('@') { Some((l, h)) => (Some(l), h), None => (None, rest) };
        let (user, password) = match login {
            None => (None, None),
            Some(l) => { let (u, p) = l.split_once(':').unwrap_or((l, "")); (Some(pct_decode(u)?), Some(pct_decode(p)?)) }
        };
        let (host, port) = if let Some(r) = hostport.strip_prefix('[') {
            let (h, p) = r.split_once(']').ok_or("an IPv6 proxy address is written [address]:port")?;
            (h.to_string(), p.strip_prefix(':').unwrap_or(""))
        } else {
            match hostport.rsplit_once(':') { Some((h, p)) => (h.to_string(), p), None => (hostport.to_string(), "") }
        };
        let host = host.to_ascii_lowercase();
        let host_ok = !host.is_empty() && host.len() <= 253 && (host.parse::<IpAddr>().is_ok()
            || host.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.'));
        // Never the URL's own text in a reason: a mistyped URL can carry a password where the host or port should be, and
        // reasons reach `pavilion-node status`, the inventory and the console.
        if !host_ok { return Err("its host isn't a host name or an address (http://host:port)".into()); }
        let port: u16 = if port.is_empty() { 80 } else { port.parse().ok().filter(|p| *p > 0).ok_or("its port isn't a number from 1 to 65535 (http://host:port)")? };
        Ok(ProxyUrl { host, port, user, password })
    }
    fn host_text(&self) -> String { if self.host.contains(':') { format!("[{}]", self.host) } else { self.host.clone() } }
    /// The `Proxy-Authorization` value, when the URL has a login.
    fn basic(&self) -> Option<String> {
        use base64::{engine::general_purpose::STANDARD, Engine};
        self.user.as_ref().map(|u| format!("Basic {}", STANDARD.encode(format!("{u}:{}", self.password.as_deref().unwrap_or("")))))
    }
    /// The URL reqwest gets, without the login (that goes in `basic_auth`).
    fn bare(&self) -> String { format!("http://{}:{}", self.host_text(), self.port) }
}

/* ---------------------------------------------------------------- hosts reached directly */

#[derive(Clone, Debug, PartialEq, Eq)]
enum Rule { Domain(String), Ip(IpAddr), Net4(u32, u32), Net6(u128, u128) }

/// A `NO_PROXY` list: `*`, host names (`.corp.example` and `corp.example` both match it and its subdomains),
/// addresses and ranges (`10.0.0.0/8`, `fd00::/8`), separated by commas or spaces. A port after a name is ignored.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NoProxy { all: bool, rules: Vec<Rule> }

impl NoProxy {
    pub fn parse(s: &str) -> Result<NoProxy, String> {
        let mut n = NoProxy::default();
        for item in s.split(|c: char| c == ',' || c.is_whitespace()).map(str::trim).filter(|x| !x.is_empty()) {
            if n.rules.len() >= 200 { return Err("no_proxy lists more than 200 entries".into()); }
            if item == "*" { n.all = true; continue; }
            if let Some((ip, bits)) = item.split_once('/') {
                let bits: u32 = bits.parse().map_err(|_| format!("{item:?}: /{bits} isn't a prefix length"))?;
                match ip.trim_matches(|c| c == '[' || c == ']').parse::<IpAddr>().map_err(|_| format!("{item:?} isn't an address range"))? {
                    IpAddr::V4(a) if bits <= 32 => { let m = if bits == 0 { 0 } else { u32::MAX << (32 - bits) }; n.rules.push(Rule::Net4(u32::from(a) & m, m)); }
                    IpAddr::V6(a) if bits <= 128 => { let m = if bits == 0 { 0 } else { u128::MAX << (128 - bits) }; n.rules.push(Rule::Net6(u128::from(a) & m, m)); }
                    _ => return Err(format!("{item:?}: the prefix is too long")),
                }
                continue;
            }
            if let Ok(a) = item.trim_matches(|c| c == '[' || c == ']').parse::<IpAddr>() { n.rules.push(Rule::Ip(a)); continue; }
            let d = item.trim_start_matches("*.").trim_start_matches('.').to_ascii_lowercase();
            let d = match d.rsplit_once(':') { Some((h, p)) if p.bytes().all(|b| b.is_ascii_digit()) => h.to_string(), _ => d };
            if d.is_empty() || d.len() > 253 || !d.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.') { return Err(format!("{item:?} isn't a host, address or range")); }
            n.rules.push(Rule::Domain(d));
        }
        Ok(n)
    }
    fn join(mut self, other: NoProxy) -> NoProxy { self.all |= other.all; self.rules.extend(other.rules); self }
    /// Whether `host` (a name or an address, brackets allowed) is reached directly.
    pub fn matches(&self, host: &str) -> bool {
        if self.all { return true; }
        let h = host.trim_matches(|c| c == '[' || c == ']').trim_end_matches('.').to_ascii_lowercase();
        let ip = h.parse::<IpAddr>().ok();
        self.rules.iter().any(|r| match (r, ip) {
            (Rule::Ip(a), Some(b)) => *a == b,
            (Rule::Net4(net, m), Some(IpAddr::V4(b))) => u32::from(b) & m == *net,
            (Rule::Net6(net, m), Some(IpAddr::V6(b))) => u128::from(b) & m == *net,
            (Rule::Domain(d), None) => h == *d || h.ends_with(&format!(".{d}")),
            _ => false,
        })
    }
}

/* ---------------------------------------------------------------- the settings in force */

/// The proxy settings in force: for https/wss targets, for http/ws targets, the hosts reached directly, the ceiling's
/// extra CA, where they came from, and anything that was set aside (in words; never a password).
#[derive(Clone, Debug, Default)]
pub struct Conf {
    pub https: Option<ProxyUrl>,
    pub http: Option<ProxyUrl>,
    pub direct: NoProxy,
    pub extra_ca: Vec<CertificateDer<'static>>,
    pub source: &'static str,
    pub problems: Vec<String>,
}

/// The settings now: the ceiling as it is on disk and this process's environment.
pub fn conf() -> Conf {
    let (n, problem) = crate::ceiling::load_network();
    let mut c = from_parts(&n, |k| std::env::var(k).ok().filter(|v| !v.trim().is_empty()));
    if let Some(p) = problem { c.problems.insert(0, p); }
    c.extra_ca = match &n.extra_ca { Some(p) => match load_ca(p) { Ok(v) => v, Err(e) => { c.problems.push(e); vec![] } }, None => vec![] };
    c
}

/// The settings from a `network:` section and an environment (pure, for the tests; the CA file is read by `conf`).
pub fn from_parts(n: &crate::ceiling::Network, env: impl Fn(&str) -> Option<String>) -> Conf {
    let mut c = Conf { direct: NoProxy::parse(ALWAYS_DIRECT).unwrap_or_default(), ..Default::default() };
    let pick = |names: &[&'static str]| names.iter().find_map(|k| env(k).map(|v| (*k, v)));
    match n.proxy.as_deref() {
        Some("") => c.source = "the ceiling (proxy: none)",
        Some(u) => match ProxyUrl::parse(u) {
            Ok(p) => { c.https = Some(p.clone()); c.http = Some(p); c.source = "the ceiling"; }
            Err(e) => c.problems.push(format!("the ceiling's proxy: {e}")),
        },
        None => {
            for (names, slot) in [(&["HTTPS_PROXY", "https_proxy"][..], &mut c.https), (&["HTTP_PROXY", "http_proxy"][..], &mut c.http)] {
                if let Some((k, v)) = pick(names) {
                    match ProxyUrl::parse(&v) { Ok(p) => *slot = Some(p), Err(e) => c.problems.push(format!("{k}: {e} (ignored)")) }
                }
            }
            if c.https.is_some() || c.http.is_some() { c.source = "the environment"; }
        }
    }
    let extra = match (&n.no_proxy, n.proxy.is_some()) {
        (Some(s), _) => NoProxy::parse(s).map_err(|e| format!("the ceiling's no_proxy: {e}")),
        (None, false) => pick(&["NO_PROXY", "no_proxy"]).map(|(k, v)| NoProxy::parse(&v).map_err(|e| format!("{k}: {e} (ignored)"))).unwrap_or(Ok(NoProxy::default())),
        (None, true) => Ok(NoProxy::default()),
    };
    match extra { Ok(x) => c.direct = c.direct.clone().join(x), Err(e) => c.problems.push(e) }
    c
}

/// The certificates in the ceiling's `extra_ca:` file. Only a root-owned file that nobody else can change, like the
/// ceiling itself: a CA decides whom this node believes is the Gate.
pub fn load_ca(p: &std::path::Path) -> Result<Vec<CertificateDer<'static>>, String> {
    use rustls::pki_types::pem::PemObject;
    crate::ceiling::trusted(p).map_err(|e| format!("extra_ca: {e}; the certificate isn't used"))?;
    let meta = std::fs::metadata(p).map_err(|e| format!("extra_ca: can't read {} ({e})", p.display()))?;
    if meta.len() > CA_MAX { return Err(format!("extra_ca: {} is over 1 MB", p.display())); }
    let bytes = std::fs::read(p).map_err(|e| format!("extra_ca: can't read {} ({e})", p.display()))?;
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&bytes).filter_map(Result::ok).take(32).collect();
    if certs.is_empty() { return Err(format!("extra_ca: {} holds no PEM certificate", p.display())); }
    Ok(certs)
}

impl Conf {
    /// The proxy for a target, or None to connect directly.
    pub fn for_target(&self, tls: bool, host: &str) -> Option<&ProxyUrl> {
        if self.direct.matches(host) { return None; }
        if tls { self.https.as_ref() } else { self.http.as_ref() }
    }
    /// In words, for `pavilion-node status` and the inventory: where traffic to the pavilion goes. Never a password.
    pub fn describe(&self) -> String {
        let way = match (&self.https, &self.http) {
            (Some(p), _) => format!("through the proxy {p} (from {})", self.source),
            (None, Some(p)) => format!("direct for https, through {p} for http (from {})", self.source),
            (None, None) => "direct".to_string(),
        };
        let ca = if self.extra_ca.is_empty() { String::new() } else { format!(", trusting {} extra CA certificate(s) from the ceiling", self.extra_ca.len()) };
        let probs = if self.problems.is_empty() { String::new() } else { format!(" ({})", self.problems.join("; ")) };
        format!("to the pavilion: {way}{ca}{probs}")
    }
    /// A WebSocket connector that trusts the usual web roots and the ceiling's extra CA; None when there's no extra CA
    /// (tokio-tungstenite then builds the usual one, as `connect_async` does).
    fn ws_connector(&self) -> Result<Option<tokio_tungstenite::Connector>, tungstenite::Error> {
        if self.extra_ca.is_empty() { return Ok(None); }
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        for c in &self.extra_ca { let _ = roots.add(c.clone()); }
        let cfg = crate::tls::client_config(roots).map_err(|e| tungstenite::Error::Tls(tungstenite::error::TlsError::Rustls(e)))?;
        Ok(Some(tokio_tungstenite::Connector::Rustls(Arc::new(cfg))))
    }
}

/// Short, for the inventory's `network.proxy` (the machine page says whether this machine goes through a proxy).
pub fn describe_short() -> String { conf().describe() }

/* ---------------------------------------------------------------- CONNECT */

fn io_err(s: String) -> std::io::Error { std::io::Error::other(s) }

/// A TCP connection to `host:port` through `proxy`, by `CONNECT`. The proxy's answer is read byte by byte up to its
/// blank line, so nothing that follows (the server's first TLS bytes) is taken from the tunnel.
pub async fn tunnel(proxy: &ProxyUrl, host: &str, port: u16) -> std::io::Result<TcpStream> {
    let mut s = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect((proxy.host.as_str(), proxy.port))).await
        .map_err(|_| io_err(format!("the proxy {proxy} didn't answer in time")))?
        .map_err(|e| io_err(format!("couldn't reach the proxy {proxy}: {e}")))?;
    let _ = s.set_nodelay(true);
    let authority = if host.contains(':') { format!("[{host}]:{port}") } else { format!("{host}:{port}") };
    let mut req = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: pavilion-node/{}\r\n", env!("CARGO_PKG_VERSION"));
    if let Some(b) = proxy.basic() { req.push_str(&format!("Proxy-Authorization: {b}\r\n")); }
    req.push_str("\r\n");
    s.write_all(req.as_bytes()).await?;
    let mut head: Vec<u8> = Vec::with_capacity(256);
    let read = async {
        let mut b = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            if s.read(&mut b).await? == 0 { return Err(io_err(format!("the proxy {proxy} closed the connection before answering CONNECT"))); }
            head.push(b[0]);
            if head.len() > ANSWER_MAX { return Err(io_err(format!("the proxy {proxy} sent an answer over 16 KB"))); }
        }
        Ok(())
    };
    tokio::time::timeout(CONNECT_TIMEOUT, read).await.map_err(|_| io_err(format!("the proxy {proxy} didn't answer CONNECT in time")))??;
    let text = String::from_utf8_lossy(&head);
    let status = text.split_whitespace().nth(1).and_then(|c| c.parse::<u16>().ok()).unwrap_or(0);
    let line = text.lines().next().unwrap_or("").chars().take(120).collect::<String>();
    match status {
        200..=299 => Ok(s),
        407 if proxy.user.is_some() => Err(io_err(format!("the proxy {proxy} refused the login in its URL ({line})"))),
        407 => Err(io_err(format!("the proxy {proxy} asks for a login ({line}): put user:password@ in its URL"))),
        _ => Err(io_err(format!("the proxy {proxy} refused to connect to {authority} ({line})"))),
    }
}

/// A TCP connection to `host:port` the way the settings say: through the proxy, or directly.
pub async fn tcp(c: &Conf, tls: bool, host: &str, port: u16) -> std::io::Result<TcpStream> {
    match c.for_target(tls, host) {
        Some(p) => tunnel(p, host, port).await,
        None => {
            let s = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect((host.trim_matches(|c| c == '[' || c == ']'), port))).await
                .map_err(|_| io_err(format!("{host}:{port} didn't answer in time")))??;
            let _ = s.set_nodelay(true);
            Ok(s)
        }
    }
}

/// A WebSocket to the Gate (or anywhere), through the proxy when the settings say so, trusting the ceiling's extra CA.
/// With neither, exactly `connect_async`, as before.
pub async fn connect_ws(req: tungstenite::handshake::client::Request) -> Result<(GateSocket, tungstenite::handshake::client::Response), tungstenite::Error> {
    connect_ws_with(&conf(), req).await
}

pub async fn connect_ws_with(c: &Conf, req: tungstenite::handshake::client::Request) -> Result<(GateSocket, tungstenite::handshake::client::Response), tungstenite::Error> {
    let uri = req.uri().clone();
    let tls = match uri.scheme_str() { Some("wss") => true, Some("ws") => false, _ => return Err(tungstenite::Error::Url(tungstenite::error::UrlError::UnsupportedUrlScheme)) };
    let host = uri.host().ok_or(tungstenite::Error::Url(tungstenite::error::UrlError::NoHostName))?.to_string();
    let port = uri.port_u16().unwrap_or(if tls { 443 } else { 80 });
    if c.for_target(tls, &host).is_none() && c.extra_ca.is_empty() { return tokio_tungstenite::connect_async(req).await; }
    let stream = tcp(c, tls, &host, port).await.map_err(tungstenite::Error::Io)?;
    tokio_tungstenite::client_async_tls_with_config(req, stream, None, c.ws_connector()?).await
}

/// What `tls::builder()` adds to every reqwest client: our proxy rules (and only ours: reqwest's own reading of the
/// environment is switched off) and the ceiling's extra CA.
pub fn apply(b: reqwest::ClientBuilder) -> reqwest::ClientBuilder { apply_with(conf(), b) }

pub fn apply_with(c: Conf, b: reqwest::ClientBuilder) -> reqwest::ClientBuilder {
    let mut b = b.no_proxy();
    for der in &c.extra_ca { if let Ok(cert) = reqwest::Certificate::from_der(der) { b = b.add_root_certificate(cert); } }
    if c.https.is_none() && c.http.is_none() { return b; }
    let c = Arc::new(c);
    // One rule per kind of target, each with its own proxy's login: one login for both sent the https proxy's password to
    // a different http proxy (audit 7 Dec 2026).
    for tls in [true, false] {
        let Some(own) = (if tls { c.https.as_ref() } else { c.http.as_ref() }) else { continue };
        let login = own.user.clone().map(|u| (u, own.password.clone().unwrap_or_default()));
        let c = c.clone();
        let mut p = reqwest::Proxy::custom(move |url: &reqwest::Url| -> Option<String> {
            if (url.scheme() == "https" || url.scheme() == "wss") != tls { return None; }
            c.for_target(tls, url.host_str()?).map(|p| p.bare())
        });
        if let Some((u, pw)) = login { p = p.basic_auth(&u, &pw); }
        b = b.proxy(p);
    }
    b
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_mistyped_proxy_url_never_echoes_its_password() {
        for bad in ["http://alice:S3cret", "alice:S3cret@", "http://alice:S3cret@", "socks5://alice:S3cret@h:1", "http://alice:S3cret@bad_host!:8080", "http://u:S3cret@h:S3cret"] {
            let e = ProxyUrl::parse(bad).unwrap_err();
            assert!(!e.contains("S3cret") && !e.contains("alice"), "{bad} → {e}");
        }
    }
    use crate::ceiling::Network;
    use std::collections::HashMap;
    use std::sync::Mutex;

    #[test]
    fn proxy_urls() {
        let p = ProxyUrl::parse("http://proxy.corp.example:3128").unwrap();
        assert_eq!((p.host.as_str(), p.port, p.user.is_none()), ("proxy.corp.example", 3128, true));
        assert_eq!(ProxyUrl::parse("proxy.corp.example:8080").unwrap().port, 8080);
        assert_eq!(ProxyUrl::parse("http://proxy.corp.example/").unwrap().port, 80);
        assert_eq!(ProxyUrl::parse("http://[fd00::1]:3128").unwrap().host, "fd00::1");
        let a = ProxyUrl::parse("http://me%40corp:p%3Ass@10.0.0.1:3128").unwrap();
        assert_eq!((a.user.as_deref(), a.password.as_deref()), (Some("me@corp"), Some("p:ss")));
        assert_eq!(a.basic().unwrap(), "Basic bWVAY29ycDpwOnNz");
        // The password never shows.
        assert_eq!(format!("{a}"), "http://…@10.0.0.1:3128");
        assert!(!format!("{a:?}").contains("p:ss") && !format!("{a:?}").contains("me@corp"));
        for bad in ["https://proxy:3128", "socks5://proxy:1080", "http://proxy:3128/path", "http://proxy:http", "http://:3128", "http://pro xy:1", "http://proxy:0"] {
            assert!(ProxyUrl::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn hosts_reached_directly() {
        let n = NoProxy::parse("*.corp.example, intranet:8080 10.0.0.0/8,192.168.1.7 fd00::/8").unwrap();
        for h in ["corp.example", "git.corp.example", "a.b.corp.example", "intranet", "10.1.2.3", "192.168.1.7", "[fd00::5]", "GIT.Corp.Example."] { assert!(n.matches(h), "{h}"); }
        for h in ["notcorp.example", "corp.example.evil", "11.0.0.1", "192.168.1.8", "fe80::1", "pavilion.example"] { assert!(!n.matches(h), "{h}"); }
        assert!(NoProxy::parse("*").unwrap().matches("anything.example"));
        assert!(NoProxy::parse("10.0.0.0/33").is_err() && NoProxy::parse("bad_name").is_err());
        let always = NoProxy::parse(ALWAYS_DIRECT).unwrap();
        for h in ["localhost", "127.0.0.1", "::1", "10.2.0.15", "172.20.1.1", "192.168.64.1", "169.254.169.254", "printer.local", "100.101.102.103"] { assert!(always.matches(h), "{h}"); }
        assert!(!always.matches("cloudpavilion.net") && !always.matches("8.8.8.8"));
    }

    fn env_of(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let m: HashMap<String, String> = pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        move |k| m.get(k).cloned()
    }

    #[test]
    fn the_ceiling_wins_over_the_environment() {
        // Nothing set: direct.
        let c = from_parts(&Network::default(), env_of(&[]));
        assert!(c.for_target(true, "cloudpavilion.net").is_none() && c.describe() == "to the pavilion: direct");
        // HTTPS_PROXY, and NO_PROXY on top of the hosts that are always direct.
        let c = from_parts(&Network::default(), env_of(&[("HTTPS_PROXY", "http://proxy:3128"), ("NO_PROXY", ".corp.example")]));
        assert_eq!(c.for_target(true, "cloudpavilion.net").unwrap().port, 3128);
        assert!(c.for_target(false, "cloudpavilion.net").is_none(), "http:// targets use HTTP_PROXY");
        assert!(c.for_target(true, "git.corp.example").is_none() && c.for_target(true, "10.0.0.5").is_none());
        assert!(c.describe().contains("through the proxy http://proxy:3128 (from the environment)"));
        // The ceiling's proxy replaces the environment's, for both schemes; `proxy: none` means direct.
        let n = Network { proxy: Some("http://ceiling-proxy:8080".into()), ..Default::default() };
        let c = from_parts(&n, env_of(&[("HTTPS_PROXY", "http://env-proxy:3128"), ("NO_PROXY", "cloudpavilion.net")]));
        assert_eq!(c.for_target(true, "cloudpavilion.net").unwrap().host, "ceiling-proxy", "the env's NO_PROXY doesn't apply to the ceiling's proxy");
        assert_eq!(c.for_target(false, "x.example").unwrap().host, "ceiling-proxy");
        let n = Network { proxy: Some(String::new()), ..Default::default() };
        assert!(from_parts(&n, env_of(&[("HTTPS_PROXY", "http://env-proxy:3128")])).for_target(true, "cloudpavilion.net").is_none());
        let n = Network { proxy: Some("http://p:1".into()), no_proxy: Some("cloudpavilion.net".into()), ..Default::default() };
        assert!(from_parts(&n, env_of(&[])).for_target(true, "staging.cloudpavilion.net").is_none());
        // A bad environment value is set aside and said.
        let c = from_parts(&Network::default(), env_of(&[("https_proxy", "socks5://x:1")]));
        assert!(c.https.is_none() && c.problems[0].contains("https_proxy"));
    }

    /// A tiny proxy of our own: records each request line, checks the login when it wants one, tunnels CONNECT, and
    /// answers an absolute-form GET itself.
    async fn test_proxy(login: Option<&'static str>) -> (u16, Arc<Mutex<Vec<String>>>) {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let seen = Arc::new(Mutex::new(vec![]));
        let s2 = seen.clone();
        tokio::spawn(async move {
            while let Ok((mut c, _)) = l.accept().await {
                let seen = s2.clone();
                tokio::spawn(async move {
                    let mut head = vec![];
                    let mut b = [0u8; 1];
                    while !head.ends_with(b"\r\n\r\n") { if c.read(&mut b).await.unwrap_or(0) == 0 { return; } head.push(b[0]); }
                    let text = String::from_utf8_lossy(&head).to_string();
                    let first = text.lines().next().unwrap_or("").to_string();
                    seen.lock().unwrap().push(first.clone());
                    if let Some(want) = login {
                        let ok = text.lines().any(|l| l.to_ascii_lowercase().starts_with("proxy-authorization:") && l.ends_with(want));
                        if !ok { let _ = c.write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic\r\ncontent-length: 0\r\n\r\n").await; return; }
                    }
                    if let Some(target) = first.strip_prefix("CONNECT ").and_then(|r| r.split_whitespace().next()) {
                        let Ok(mut up) = TcpStream::connect(target).await else { let _ = c.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n").await; return; };
                        c.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n").await.unwrap();
                        let _ = tokio::io::copy_bidirectional(&mut c, &mut up).await;
                    } else {
                        let _ = c.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 9\r\nconnection: close\r\n\r\nvia-proxy").await;
                    }
                });
            }
        });
        (port, seen)
    }

    /// A WebSocket server that answers each text message with the same text.
    async fn echo_ws(tls: Option<tokio_rustls::TlsAcceptor>) -> u16 {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((c, _)) = l.accept().await {
                let tls = tls.clone();
                tokio::spawn(async move {
                    use futures_util::{SinkExt, StreamExt};
                    async fn echo<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(s: S) {
                        let Ok(mut ws) = tokio_tungstenite::accept_async(s).await else { return };
                        while let Some(Ok(m)) = ws.next().await { if m.is_text() && ws.send(m).await.is_err() { break; } }
                    }
                    match tls { Some(a) => { if let Ok(s) = a.accept(c).await { echo(s).await } } None => echo(c).await }
                });
            }
        });
        port
    }

    fn manual(proxy_port: Option<u16>, login: Option<(&str, &str)>) -> Conf {
        let p = proxy_port.map(|port| ProxyUrl { host: "127.0.0.1".into(), port, user: login.map(|l| l.0.into()), password: login.map(|l| l.1.into()) });
        // No "always direct" list here: the tests' servers are on 127.0.0.1.
        Conf { https: p.clone(), http: p, source: "test", ..Default::default() }
    }

    async fn say_hello(c: &Conf, url: &str) -> Result<String, String> {
        use futures_util::{SinkExt, StreamExt};
        use tungstenite::client::IntoClientRequest;
        let req = url.into_client_request().unwrap();
        let (mut ws, _) = connect_ws_with(c, req).await.map_err(|e| e.to_string())?;
        ws.send(tungstenite::Message::text("hello")).await.unwrap();
        Ok(ws.next().await.unwrap().unwrap().into_text().unwrap().to_string())
    }

    #[tokio::test]
    async fn the_websocket_goes_through_connect() {
        let (pport, seen) = test_proxy(None).await;
        let wport = echo_ws(None).await;
        assert_eq!(say_hello(&manual(Some(pport), None), &format!("ws://127.0.0.1:{wport}/p/pv/node/socket")).await.unwrap(), "hello");
        assert_eq!(seen.lock().unwrap().as_slice(), [format!("CONNECT 127.0.0.1:{wport} HTTP/1.1")]);
        // A host on the direct list skips the proxy.
        let mut direct = manual(Some(pport), None);
        direct.direct = NoProxy::parse("127.0.0.1").unwrap();
        assert_eq!(say_hello(&direct, &format!("ws://127.0.0.1:{wport}/")).await.unwrap(), "hello");
        assert_eq!(seen.lock().unwrap().len(), 1, "the proxy saw nothing more");
    }

    #[tokio::test]
    async fn a_proxy_login_is_sent_and_a_refusal_says_why() {
        let (pport, _) = test_proxy(Some("Basic bWU6czNjcmV0")).await; // me:s3cret
        let wport = echo_ws(None).await;
        let url = format!("ws://127.0.0.1:{wport}/");
        assert_eq!(say_hello(&manual(Some(pport), Some(("me", "s3cret"))), &url).await.unwrap(), "hello");
        let why = say_hello(&manual(Some(pport), None), &url).await.unwrap_err();
        assert!(why.contains("asks for a login") && why.contains("407"), "{why}");
        let why = say_hello(&manual(Some(pport), Some(("me", "wrong"))), &url).await.unwrap_err();
        assert!(why.contains("refused the login") && !why.contains("wrong"), "{why}");
        // A proxy that isn't there.
        let closed = { let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap(); l.local_addr().unwrap().port() };
        assert!(say_hello(&manual(Some(closed), None), &url).await.unwrap_err().contains("couldn't reach the proxy"));
    }

    /// A TLS-inspecting proxy's world: the Gate's certificate is signed by a company CA the web roots don't know. With
    /// that CA from the ceiling the WebSocket opens; without it, TLS refuses.
    #[tokio::test]
    async fn the_ceilings_extra_ca_is_trusted_for_wss() {
        crate::tls::install();
        let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let der = ck.cert.der().clone();
        let key = rustls::pki_types::PrivateKeyDer::Pkcs8(ck.signing_key.serialize_der().into());
        let sc = rustls::ServerConfig::builder_with_provider(crate::tls::provider()).with_safe_default_protocol_versions().unwrap()
            .with_no_client_auth().with_single_cert(vec![der.clone()], key).unwrap();
        let wport = echo_ws(Some(tokio_rustls::TlsAcceptor::from(Arc::new(sc)))).await;
        let (pport, seen) = test_proxy(None).await;
        let url = format!("wss://localhost:{wport}/p/pv/node/socket");
        let mut c = manual(Some(pport), None);
        assert!(say_hello(&c, &url).await.is_err(), "an unknown CA is refused");
        c.extra_ca = vec![der.clone()];
        assert_eq!(say_hello(&c, &url).await.unwrap(), "hello");
        assert!(seen.lock().unwrap().iter().all(|l| l == &format!("CONNECT localhost:{wport} HTTP/1.1")));
        // The same CA, given to a reqwest client, reaches an https server through the proxy.
        let pem = format!("-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n", {
            use base64::{engine::general_purpose::STANDARD, Engine};
            STANDARD.encode(&der).as_bytes().chunks(64).map(|ch| String::from_utf8_lossy(ch).to_string()).collect::<Vec<_>>().join("\n")
        });
        let dir = std::env::temp_dir().join(format!("pn-ca-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("corp.pem"), pem).unwrap();
        assert_eq!(load_ca(&dir.join("corp.pem")).unwrap(), vec![der]);
        std::fs::write(dir.join("empty.pem"), "nothing here").unwrap();
        assert!(load_ca(&dir.join("empty.pem")).unwrap_err().contains("no PEM certificate"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn http_clients_follow_the_same_rules() {
        let (pport, seen) = test_proxy(Some("Basic bWU6czNjcmV0")).await;
        crate::tls::install();
        let c = apply_with(manual(Some(pport), Some(("me", "s3cret"))), crate::tls::bare_builder()).build().unwrap();
        // A plain http target: the proxy gets the absolute form, with the login.
        let r = c.get("http://uploads.example:9/x").send().await.unwrap();
        assert_eq!(r.text().await.unwrap(), "via-proxy");
        assert_eq!(seen.lock().unwrap().last().unwrap(), "GET http://uploads.example:9/x HTTP/1.1");
        // A host on the direct list never reaches the proxy (here: nothing listens, so it fails, but not via the proxy).
        let mut d = manual(Some(pport), Some(("me", "s3cret")));
        d.direct = NoProxy::parse(".direct.example").unwrap();
        let n = seen.lock().unwrap().len();
        let _ = apply_with(d, crate::tls::bare_builder()).timeout(Duration::from_secs(2)).build().unwrap().get("http://a.direct.example:9/").send().await;
        assert_eq!(seen.lock().unwrap().len(), n);
        // No proxy at all, and the environment ignored: reqwest doesn't pick HTTPS_PROXY up by itself.
        let plain = apply_with(Conf::default(), crate::tls::bare_builder()).timeout(Duration::from_secs(2)).build().unwrap();
        let _ = plain.get("http://uploads.example:9/").send().await;
        assert_eq!(seen.lock().unwrap().len(), n);
    }

    /// Audit 7 Dec 2026: with two proxies in the environment, each gets its own login or none.
    #[tokio::test]
    async fn one_proxys_login_never_goes_to_the_other() {
        async fn first_request(l: tokio::net::TcpListener) -> String {
            let (mut c, _) = l.accept().await.unwrap();
            let (mut got, mut b) = (vec![], [0u8; 1024]);
            while !got.windows(4).any(|w| w == b"\r\n\r\n") { let n = c.read(&mut b).await.unwrap(); if n == 0 { break; } got.extend_from_slice(&b[..n]); }
            let _ = c.write_all(b"HTTP/1.1 502 no\r\ncontent-length: 0\r\nconnection: close\r\n\r\n").await;
            String::from_utf8_lossy(&got).to_lowercase()
        }
        let (a, b) = (tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap(), tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap());
        let url = |l: &tokio::net::TcpListener, login: &str| ProxyUrl::parse(&format!("http://{login}127.0.0.1:{}", l.local_addr().unwrap().port())).unwrap();
        let c = Conf { https: Some(url(&a, "user:secret@")), http: Some(url(&b, "")), ..Default::default() };
        let (a, b) = (tokio::spawn(first_request(a)), tokio::spawn(first_request(b)));
        let client = apply_with(c, crate::tls::bare_builder()).build().unwrap();
        let _ = client.get("http://pavilion.test/").send().await;
        let _ = client.get("https://pavilion.test/").send().await;
        let (https, http) = (a.await.unwrap(), b.await.unwrap());
        assert!(http.starts_with("get http://pavilion.test/") && !http.contains("proxy-authorization"), "{http}");
        assert!(https.starts_with("connect pavilion.test:443") && https.contains("proxy-authorization: basic"), "{https}");
    }
}
