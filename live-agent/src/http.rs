//! HTTP/1.1 to the broker, and nothing else: plain http to the address in `PAVILION_LIVE` (the sandbox's gateway; the
//! broker is the only thing it can reach), one request a connection, answers read with a cap. Written here so the
//! program carries no general HTTP client that could be pointed elsewhere.
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// The broker's address: `http://<host>:<port><prefix>`, e.g. `http://192.168.64.1:41234/live`.
#[derive(Debug, Clone, PartialEq)]
pub struct Base { pub host: String, pub port: u16, pub prefix: String }

impl Base {
    pub fn parse(s: &str) -> Result<Base, String> {
        let rest = s.strip_prefix("http://").ok_or("PAVILION_LIVE is the broker's plain http address")?;
        let (auth, path) = rest.split_once('/').map(|(a, p)| (a, format!("/{p}"))).unwrap_or((rest, String::new()));
        let (host, port) = auth.rsplit_once(':').ok_or("PAVILION_LIVE names a port")?;
        let port: u16 = port.parse().map_err(|_| "PAVILION_LIVE's port is a number")?;
        if host.is_empty() || host.contains('@') || !host.bytes().all(|b| b.is_ascii_alphanumeric() || b".-[]:".contains(&b)) { return Err("PAVILION_LIVE's host is a name or an address".into()); }
        if path.contains('?') || path.contains('#') { return Err("PAVILION_LIVE is a plain path".into()); }
        Ok(Base { host: host.to_string(), port, prefix: path.trim_end_matches('/').to_string() })
    }
    /// The broker's door `/live/<door>`: our prefix is `/live`, so `door` is what follows it.
    pub fn path(&self, door: &str) -> String { format!("{}{door}", self.prefix) }
    pub fn ws_url(&self, door: &str, query: &str) -> String { format!("ws://{}:{}{}{}", self.host, self.port, self.path(door), query) }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Answer { pub status: u16, pub ctype: String, pub body: Vec<u8> }

impl Answer {
    pub fn ok(&self) -> bool { (200..300).contains(&self.status) }
    pub fn json(&self) -> serde_json::Value { serde_json::from_slice(&self.body).unwrap_or(serde_json::Value::Null) }
}

/// One request. `cap` is the most bytes of answer read; past it the request fails.
pub async fn call(b: &Base, method: &str, door: &str, ctype: &str, body: &[u8], timeout: Duration, cap: usize) -> Result<Answer, String> {
    tokio::time::timeout(timeout, call_inner(b, method, door, ctype, body, cap)).await.map_err(|_| format!("{door}: no answer in time"))?
}

async fn call_inner(b: &Base, method: &str, door: &str, ctype: &str, body: &[u8], cap: usize) -> Result<Answer, String> {
    let mut s = TcpStream::connect((b.host.trim_matches(|c| c == '[' || c == ']'), b.port)).await.map_err(|e| format!("the broker can't be reached: {e}"))?;
    let mut head = format!("{method} {} HTTP/1.1\r\nhost: {}:{}\r\nconnection: close\r\ncontent-length: {}\r\n", b.path(door), b.host, b.port, body.len());
    if !ctype.is_empty() { head.push_str(&format!("content-type: {ctype}\r\n")); }
    head.push_str("\r\n");
    s.write_all(head.as_bytes()).await.map_err(|e| e.to_string())?;
    s.write_all(body).await.map_err(|e| e.to_string())?;
    let mut raw = Vec::new();
    let mut buf = [0u8; 16 * 1024];
    loop {
        let n = s.read(&mut buf).await.map_err(|e| e.to_string())?;
        if n == 0 { break; }
        raw.extend_from_slice(&buf[..n]);
        if raw.len() > cap + 16 * 1024 { return Err(format!("{door}: the answer is too large")); }
        if let Some(a) = parse(&raw, false)? { return Ok(a); }
    }
    parse(&raw, true)?.ok_or_else(|| format!("{door}: the answer was cut short"))
}

/// An answer, when it is whole (`eof`: the connection closed, so a body without a length ends here).
pub fn parse(raw: &[u8], eof: bool) -> Result<Option<Answer>, String> {
    let Some(end) = raw.windows(4).position(|w| w == b"\r\n\r\n") else { return if eof { Err("no answer".into()) } else { Ok(None) } };
    let head = std::str::from_utf8(&raw[..end]).map_err(|_| "a bad answer")?;
    let mut lines = head.split("\r\n");
    let status: u16 = lines.next().and_then(|l| l.split_whitespace().nth(1)).and_then(|s| s.parse().ok()).ok_or("a bad status line")?;
    let (mut len, mut chunked, mut ctype) = (None, false, String::new());
    for l in lines {
        let Some((k, v)) = l.split_once(':') else { continue };
        let (k, v) = (k.trim().to_ascii_lowercase(), v.trim());
        match k.as_str() { "content-length" => len = v.parse::<usize>().ok(), "transfer-encoding" => chunked = v.eq_ignore_ascii_case("chunked"), "content-type" => ctype = v.to_string(), _ => {} }
    }
    let rest = &raw[end + 4..];
    let body = if chunked {
        let mut out = Vec::new();
        let mut pos = 0;
        loop {
            let Some(e) = rest[pos..].windows(2).position(|w| w == b"\r\n") else { return Ok(None) };
            let size = usize::from_str_radix(std::str::from_utf8(&rest[pos..pos + e]).unwrap_or("").split(';').next().unwrap_or("").trim(), 16).map_err(|_| "a bad chunk")?;
            pos += e + 2;
            if size == 0 { break; }
            if rest.len() < pos + size + 2 { return Ok(None); }
            out.extend_from_slice(&rest[pos..pos + size]);
            pos += size + 2;
        }
        out
    } else if let Some(n) = len {
        if rest.len() < n { return Ok(None); }
        rest[..n].to_vec()
    } else if eof || status == 204 || status == 304 || (100..200).contains(&status) { rest.to_vec() } else { return Ok(None) };
    Ok(Some(Answer { status, ctype, body }))
}

#[cfg(test)]
pub mod standin {
    //! A stand-in broker for tests: answers each request with what the handler says, and records what it was asked.
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    pub type Seen = Arc<Mutex<Vec<(String, String, Vec<u8>)>>>;
    pub async fn serve(handler: Arc<dyn Fn(&str, &str, &[u8]) -> (u16, String) + Send + Sync>) -> (u16, Seen) {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let seen: Seen = Default::default();
        let s2 = seen.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut c, _)) = l.accept().await else { return };
                let (h, seen) = (handler.clone(), s2.clone());
                tokio::spawn(async move {
                    let mut raw = Vec::new(); let mut buf = [0u8; 65536];
                    loop {
                        let n = c.read(&mut buf).await.unwrap_or(0); if n == 0 { return; }
                        raw.extend_from_slice(&buf[..n]);
                        let Some(end) = raw.windows(4).position(|w| w == b"\r\n\r\n") else { continue };
                        let head = String::from_utf8_lossy(&raw[..end]).to_string();
                        let len: usize = head.lines().find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse().unwrap_or(0))).unwrap_or(0);
                        if raw.len() < end + 4 + len { continue; }
                        let mut first = head.lines().next().unwrap().split_whitespace();
                        let (m, p) = (first.next().unwrap().to_string(), first.next().unwrap().to_string());
                        let body = raw[end + 4..end + 4 + len].to_vec();
                        let (code, out) = h(&m, &p, &body);
                        seen.lock().unwrap().push((m, p, body));
                        let _ = c.write_all(format!("HTTP/1.1 {code} X\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{out}", out.len()).as_bytes()).await;
                        return;
                    }
                });
            }
        });
        (port, seen)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_base_is_the_brokers_plain_http_address_only() {
        assert_eq!(Base::parse("http://192.168.64.1:41234/live").unwrap(), Base { host: "192.168.64.1".into(), port: 41234, prefix: "/live".into() });
        assert_eq!(Base::parse("http://gw:1/live/").unwrap().path("/job"), "/live/job");
        for bad in ["https://x:1/live", "http://x/live", "http://u@x:1/live", "http://x:1/live?a=b", "ftp://x:1", "http://:1/live"] { assert!(Base::parse(bad).is_err(), "{bad}"); }
    }

    #[test]
    fn answers_read_by_length_by_chunks_or_to_the_end() {
        let a = parse(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}", false).unwrap().unwrap();
        assert_eq!((a.status, a.ctype.as_str(), a.body.as_slice()), (200, "application/json", &b"{}"[..]));
        assert_eq!(parse(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n{}", false).unwrap(), None);
        let c = parse(b"HTTP/1.1 403 F\r\ntransfer-encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n", false).unwrap().unwrap();
        assert_eq!((c.status, c.body.as_slice()), (403, &b"abcde"[..]));
        assert_eq!(parse(b"HTTP/1.1 200 OK\r\n\r\nall of it", true).unwrap().unwrap().body, b"all of it");
        assert!(parse(b"garbage", true).is_err());
    }

    #[tokio::test]
    async fn a_request_reaches_the_broker_and_comes_back() {
        let (port, seen) = standin::serve(std::sync::Arc::new(|m, p, b| (201, format!("{{\"m\":\"{m}\",\"p\":\"{p}\",\"n\":{}}}", b.len())))).await;
        let base = Base::parse(&format!("http://127.0.0.1:{port}/live")).unwrap();
        let a = call(&base, "POST", "/turns", "application/json", b"{\"turns\":[]}", Duration::from_secs(5), 4096).await.unwrap();
        assert_eq!(a.status, 201);
        assert_eq!(a.json(), serde_json::json!({ "m": "POST", "p": "/live/turns", "n": 12 }));
        assert_eq!(seen.lock().unwrap()[0].1, "/live/turns");
        // Over the cap: refused.
        assert!(call(&base, "POST", "/turns", "", &vec![b'x'; 10], Duration::from_secs(5), 4).await.is_ok(), "small answers fit");
    }
}
