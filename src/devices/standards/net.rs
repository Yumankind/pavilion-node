//! The local network, for adapters: an adopted device's address is resolved once, checked to be on the LAN (never this
//! computer, never the internet: caps::lan::lan_ip) and pinned, so a name can't be pointed elsewhere between the check
//! and the call.
use serde_json::{Map, Value};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

/// A device address: `[scheme://]host[:port][/path]`.
#[derive(Clone, Debug, PartialEq)]
pub struct Addr { pub scheme: String, pub host: String, pub port: u16, pub path: String }

/// Parses an adopted address. `default_scheme` and `default_port` fill what's missing; schemes outside `schemes` are
/// refused. No user info (`user@`), no query, no fragment.
pub fn parse_addr(a: &str, schemes: &[&str], default_scheme: &str, default_port: impl Fn(&str) -> u16) -> Result<Addr, String> {
    let a = a.trim();
    let (scheme, rest) = match a.split_once("://") { Some((s, r)) => (s.to_ascii_lowercase(), r), None => (default_scheme.to_string(), a) };
    if !schemes.contains(&scheme.as_str()) { return Err(format!("{a:?}: {scheme} isn't an address this kind of device can have ({})", schemes.join(", "))); }
    let (hostport, path) = match rest.find('/') { Some(i) => (&rest[..i], &rest[i..]), None => (rest, "") };
    if hostport.is_empty() || hostport.contains('@') || path.contains('?') || path.contains('#') || a.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(format!("{a:?} isn't a device address"));
    }
    let (host, port) = if let Some(r) = hostport.strip_prefix('[') {
        let (h, p) = r.split_once(']').ok_or("bad IPv6 address")?;
        (h.to_string(), p.strip_prefix(':').map(|p| p.parse::<u16>().map_err(|_| "bad port")).transpose()?)
    } else if let Some((h, p)) = hostport.rsplit_once(':').filter(|_| hostport.matches(':').count() == 1) {
        (h.to_string(), Some(p.parse::<u16>().map_err(|_| "bad port")?))
    } else { (hostport.to_string(), None) };
    let port = port.unwrap_or_else(|| default_port(&scheme));
    Ok(Addr { scheme, host, port, path: path.to_string() })
}

/// Only private, link-local and unique-local addresses of another device: never this computer's own or a job network's
/// (caps.rs `device_ip_ok`). Tests also reach their simulators on loopback.
pub fn allowed_ip(ip: &IpAddr) -> bool {
    (cfg!(test) && ip.is_loopback()) || crate::devices::caps::lan::device_ip_ok(ip, &crate::sandbox::own_ips())
}

/// Resolves `host:port` once and checks every answer is on the local network.
pub async fn resolve(host: &str, port: u16) -> Result<SocketAddr, String> {
    let addrs: Vec<SocketAddr> = tokio::time::timeout(Duration::from_secs(5), tokio::net::lookup_host((host, port))).await
        .map_err(|_| format!("finding {host} took too long"))?.map_err(|e| format!("can't find {host}: {e}"))?.collect();
    let first = *addrs.first().ok_or_else(|| format!("{host} has no address"))?;
    if !addrs.iter().all(|a| allowed_ip(&a.ip())) { return Err(format!("{host} isn't on the local network ({}); only devices on the LAN can be reached", first.ip())); }
    Ok(first)
}

/// An HTTP client pinned to `addr` for `host`: no proxy, no redirects. `insecure_tls` for LAN devices with their own
/// self-signed certificates (printers over IPPS; a hub that gets a token goes through `hub_client`); the address is already pinned to the LAN.
pub fn client(host: &str, addr: SocketAddr, timeout: Duration, insecure_tls: bool) -> Result<reqwest::Client, String> {
    crate::tls::builder().no_proxy().redirect(reqwest::redirect::Policy::none()).timeout(timeout).connect_timeout(Duration::from_secs(5))
        .danger_accept_invalid_certs(insecure_tls).resolve(host, addr).build().map_err(|e| e.to_string())
}

/// The certificates hubs showed first (`hub-certs.json` in the devices folder): `<hub> <host>:<port>` → SHA-256.
pub const CERTS: &str = "hub-certs.json";
fn kept(path: &Path) -> Result<Map<String, Value>, String> {
    match std::fs::read(path) {
        Ok(b) => serde_json::from_slice(&b).map_err(|e| format!("{} is damaged ({e})", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Map::new()),
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}
/// `pavilion-node devices forget-certificate <hub>`: for a hub whose certificate was renewed. Whether one was kept.
pub fn forget_certificate(path: &Path, hub: &str) -> anyhow::Result<bool> {
    let mut m = kept(path).map_err(|e| anyhow::anyhow!(e))?;
    let n = m.len();
    m.retain(|k, _| k.split(' ').next() != Some(hub));
    if m.len() == n { return Ok(false); }
    crate::state::write_private(&path.to_path_buf(), &serde_json::to_vec_pretty(&m)?)?;
    Ok(true)
}

/// A client for a hub that gets a token (Home Assistant over https). A certificate the web's authorities signed, or the
/// ceiling's `extra_ca`, is checked as anywhere. A hub with one of its own making shows it once and it is kept; from then
/// on only that one gets the token, so another machine on the network that takes the hub's address doesn't (audit of
/// 21 Dec 2026: any certificate did).
pub fn hub_client(hub: &str, host: &str, addr: SocketAddr, timeout: Duration) -> Result<reqwest::Client, String> {
    pinned_client(crate::devices::dir().join(CERTS), hub, host, addr, timeout)
}
fn pinned_client(file: PathBuf, hub: &str, host: &str, addr: SocketAddr, timeout: Duration) -> Result<reqwest::Client, String> {
    let provider = crate::tls::provider();
    let mut roots = rustls::RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() };
    for c in &crate::proxy::conf().extra_ca { let _ = roots.add(c.clone()); }
    let web = rustls::client::WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone()).build().map_err(|e| e.to_string())?;
    let v = FirstSeen { web, file, key: format!("{hub} {host}:{}", addr.port()), hub: hub.to_string() };
    let cfg = rustls::ClientConfig::builder_with_provider(provider).with_safe_default_protocol_versions().map_err(|e| e.to_string())?
        .dangerous().with_custom_certificate_verifier(Arc::new(v)).with_no_client_auth();
    crate::tls::builder().no_proxy().redirect(reqwest::redirect::Policy::none()).timeout(timeout).connect_timeout(Duration::from_secs(5))
        .use_preconfigured_tls(cfg).resolve(host, addr).build().map_err(|e| e.to_string())
}
#[derive(Debug)]
struct FirstSeen { web: Arc<rustls::client::WebPkiServerVerifier>, file: PathBuf, key: String, hub: String }
impl FirstSeen {
    fn own(&self, cert: &[u8]) -> Result<(), String> {
        static ONE: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let _g = ONE.lock().unwrap_or_else(|p| p.into_inner());
        let shown = crate::signing::sha256(cert).iter().map(|b| format!("{b:02x}")).collect::<String>();
        let mut m = kept(&self.file)?;
        match m.get(&self.key).and_then(Value::as_str) {
            Some(k) if k == shown => Ok(()),
            Some(_) => Err(format!("{0} shows another certificate than before, so it didn't get the token. If it was renewed, type on this computer: pavilion-node devices forget-certificate {0}", self.hub)),
            None => {
                m.insert(self.key.clone(), Value::from(shown));
                crate::state::write_private(&self.file, &serde_json::to_vec_pretty(&m).unwrap_or_default()).map_err(|e| format!("the certificate of {} couldn't be kept: {e}", self.hub))
            }
        }
    }
}
impl rustls::client::danger::ServerCertVerifier for FirstSeen {
    fn verify_server_cert(&self, e: &rustls::pki_types::CertificateDer<'_>, i: &[rustls::pki_types::CertificateDer<'_>], n: &rustls::pki_types::ServerName<'_>, o: &[u8], t: rustls::pki_types::UnixTime) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        if let Ok(ok) = self.web.verify_server_cert(e, i, n, o, t) { return Ok(ok); }
        self.own(e).map(|_| rustls::client::danger::ServerCertVerified::assertion()).map_err(rustls::Error::General)
    }
    fn verify_tls12_signature(&self, m: &[u8], c: &rustls::pki_types::CertificateDer<'_>, d: &rustls::DigitallySignedStruct) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> { self.web.verify_tls12_signature(m, c, d) }
    fn verify_tls13_signature(&self, m: &[u8], c: &rustls::pki_types::CertificateDer<'_>, d: &rustls::DigitallySignedStruct) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> { self.web.verify_tls13_signature(m, c, d) }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> { self.web.supported_verify_schemes() }
}
/// An error down to its cause ("another certificate than before"), which reqwest's own words leave out.
pub fn cause(e: &reqwest::Error) -> String {
    let mut out = e.to_string();
    let mut s = std::error::Error::source(e);
    while let Some(x) = s { if s.is_some() { out = x.to_string(); } s = x.source(); }
    out
}

/// `http://host:port` as a URL prefix (IPv6 hosts bracketed).
pub fn origin(scheme: &str, host: &str, port: u16) -> String {
    let h = if host.contains(':') { format!("[{host}]") } else { host.to_string() };
    format!("{scheme}://{h}:{port}")
}

/// Reads a response body up to `max` bytes; more is an error (`what` names it).
pub async fn body_capped(r: reqwest::Response, max: usize, what: &str) -> Result<Vec<u8>, String> {
    use futures_util::StreamExt;
    let mut out = vec![];
    let mut s = r.bytes_stream();
    while let Some(c) = s.next().await {
        let c = c.map_err(|e| format!("reading {what}: {e}"))?;
        if out.len() + c.len() > max { return Err(format!("{what} is over {} KB", max / 1024)); }
        out.extend_from_slice(&c);
    }
    Ok(out)
}

/// Text from a device, cleaned for an agent: no control characters, at most `n` characters.
pub use pavilion_standards::text::clean;

/// Unix seconds of an ISO 8601 / RFC 3339 time (`2026-11-13T09:30:00.123+00:00`, `…Z`). None if it isn't one.
pub fn unix_time(s: &str) -> Option<u64> {
    let s = s.trim();
    let (date, rest) = s.split_once('T').or_else(|| s.split_once(' '))?;
    let mut d = date.split('-').map(|x| x.parse::<i64>().ok());
    let (y, m, dd) = (d.next()??, d.next()??, d.next()??);
    let (time, offset) = match rest.find(|c| c == 'Z' || c == '+' || (c == '-')) { Some(i) => (&rest[..i], &rest[i..]), None => (rest, "Z") };
    let mut t = time.split(':');
    let (h, mi) = (t.next()?.parse::<i64>().ok()?, t.next()?.parse::<i64>().ok()?);
    let sec = t.next().map(|x| x.split('.').next().unwrap_or("0").parse::<i64>().ok()).unwrap_or(Some(0))?;
    let off = if offset == "Z" || offset.is_empty() { 0 } else {
        let sign = if offset.starts_with('-') { -1 } else { 1 };
        let o = offset[1..].replace(':', "");
        // `get`: a device may send anything here, and a cut inside a letter would stop the action without an answer.
        sign * (o.get(..2)?.parse::<i64>().ok()? * 3600 + o.get(2..4)?.parse::<i64>().ok()? * 60)
    };
    // Days from civil (Howard Hinnant's algorithm).
    let y2 = if m <= 2 { y - 1 } else { y };
    let era = if y2 >= 0 { y2 } else { y2 - 399 } / 400;
    let yoe = y2 - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + dd - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    let t = days * 86_400 + h * 3600 + mi * 60 + sec - off;
    u64::try_from(t).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_hubs_token_goes_only_to_the_certificate_it_showed_first() {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        // A hub with a certificate of its own making; says how many tokens it got.
        async fn hub(got: Arc<std::sync::atomic::AtomicUsize>) -> SocketAddr {
            let made = rcgen::generate_simple_self_signed(vec!["hub.local".to_string()]).unwrap();
            let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(made.signing_key.serialize_der()));
            let cfg = rustls::ServerConfig::builder_with_provider(crate::tls::provider()).with_safe_default_protocol_versions().unwrap()
                .with_no_client_auth().with_single_cert(vec![CertificateDer::from(made.cert.der().to_vec())], key).unwrap();
            let (acceptor, l) = (tokio_rustls::TlsAcceptor::from(Arc::new(cfg)), tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap());
            let at = l.local_addr().unwrap();
            tokio::spawn(async move {
                while let Ok((tcp, _)) = l.accept().await {
                    let Ok(mut s) = acceptor.accept(tcp).await else { continue };
                    let mut buf = vec![0u8; 8192];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    if String::from_utf8_lossy(&buf[..n]).contains("Bearer secret") { got.fetch_add(1, std::sync::atomic::Ordering::SeqCst); }
                    let _ = s.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\n{}").await;
                    let _ = s.shutdown().await;
                }
            });
            at
        }
        let d = std::env::temp_dir().join(format!("pav-hubcert-{}", rand::random::<u32>()));
        std::fs::create_dir_all(&d).unwrap();
        let f = d.join(CERTS);
        let (a, b): (Arc<std::sync::atomic::AtomicUsize>, Arc<std::sync::atomic::AtomicUsize>) = Default::default();
        let (real, other) = (hub(a.clone()).await, hub(b.clone()).await);
        // The same name and port, as this computer sees them; only what answers there differs.
        let ask = async |at: SocketAddr| {
            let v = pinned_client(f.clone(), "hub_1", "hub.local", at, Duration::from_secs(10)).unwrap();
            v.get(format!("https://hub.local:{}/api/states", at.port())).bearer_auth("secret").send().await.map(|r| r.status().as_u16()).map_err(|e| cause(&e))
        };
        assert_eq!(ask(real).await.unwrap(), 200);
        assert_eq!(ask(real).await.unwrap(), 200);
        // Another machine at that address: rewrite the key as if the port were the same.
        let m = std::fs::read_to_string(&f).unwrap().replace(&format!(":{}", real.port()), &format!(":{}", other.port()));
        std::fs::write(&f, m).unwrap();
        let why = ask(other).await.unwrap_err();
        assert!(why.contains("another certificate") && why.contains("forget-certificate hub_1"), "{why}");
        assert_eq!((a.load(std::sync::atomic::Ordering::SeqCst), b.load(std::sync::atomic::Ordering::SeqCst)), (2, 0));
        // A person says it was renewed.
        assert!(!forget_certificate(&f, "hub_2").unwrap() && forget_certificate(&f, "hub_1").unwrap());
        assert_eq!(ask(other).await.unwrap(), 200);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn addresses() {
        let d = |s: &str| if s == "https" || s == "ipps" { 443 } else { 80 };
        assert_eq!(parse_addr("homeassistant.local:8123", &["http", "https"], "http", d).unwrap(), Addr { scheme: "http".into(), host: "homeassistant.local".into(), port: 8123, path: "".into() });
        assert_eq!(parse_addr("ipp://192.168.1.9:631/ipp/print", &["ipp", "ipps", "http"], "ipp", |_| 631).unwrap().path, "/ipp/print");
        assert_eq!(parse_addr("[fe80::1]", &["http"], "http", d).unwrap().host, "fe80::1");
        assert!(parse_addr("ftp://x", &["http"], "http", d).is_err());
        assert!(parse_addr("http://user@evil.com/", &["http"], "http", d).is_err());
        assert!(parse_addr("http://x/a?b", &["http"], "http", d).is_err());
    }

    #[test]
    fn times() {
        assert_eq!(unix_time("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(unix_time("2026-11-13T09:30:00.123456+00:00"), Some(1_794_562_200));
        assert_eq!(unix_time("2026-11-13T10:30:00+01:00"), Some(1_794_562_200));
        assert_eq!(unix_time("nonsense"), None);
        assert_eq!(unix_time("2026-11-13T10:30:00+ééé"), None);
        assert_eq!(unix_time("2026-11-13T10:30:00+1é1"), None);
    }
}
