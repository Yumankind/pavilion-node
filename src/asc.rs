//! App Store Connect, through the pavilion (docs/MACHINES.md §13c): an `ios-release` job sends the signed `.ipa` to
//! TestFlight with Apple's Build Uploads API (App Store Connect API 4.1), and every API call goes through the Gate's
//! egress for the job's grant, where the `asc-jwt` adapter makes a 20-minute ES256 token from the vault's `.p8` key
//! (gate/src/adapters.ts). The key never reaches this Mac; this file never sees a token.
//!
//! The file's bytes go straight from this Mac to the upload URLs Apple's answer lists (presigned and time-limited: no
//! token), only over HTTPS, with exactly the headers Apple named. Those URLs are never logged.
//!
//! Steps: the app's id by bundle id → `POST /v1/buildUploads` → `POST /v1/buildUploadFiles` (its upload operations) →
//! each part → `PATCH /v1/buildUploadFiles/{id}` `uploaded: true` → `GET /v1/buildUploads/{id}` until COMPLETE or
//! FAILED → the build's "What to Test" (`betaBuildLocalizations`) → into the beta group the release names, which gives
//! testers the build (and, for a group with a public link, the link the client's page shows).
use anyhow::{anyhow, Result};
use serde_json::{json, Value};
use std::time::Duration;

pub const HOST: &str = "api.appstoreconnect.apple.com";

/// The job's way to App Store Connect: the Gate's egress for one grant, signed with this machine's key.
#[derive(Clone)]
pub struct Asc { pub gate: String, pub pavilion: String, pub key: ed25519_dalek::SigningKey, pub grant: String, pub http: reqwest::Client }

impl Asc {
    pub fn new(gate: &str, pavilion: &str, key: ed25519_dalek::SigningKey, grant: &str) -> Result<Asc> {
        Ok(Asc { gate: gate.into(), pavilion: pavilion.into(), key, grant: grant.into(),
            http: reqwest::Client::builder().redirect(reqwest::redirect::Policy::none()).timeout(Duration::from_secs(120)).build()? })
    }

    /// One API call. `path` is Apple's (`/v1/apps?filter[bundleId]=…`). Returns the status and the JSON answer.
    pub async fn call(&self, method: &str, path: &str, body: Option<&Value>) -> Result<(u16, Value)> {
        if !path.starts_with("/v1/") || path.contains("..") || path.contains('#') { return Err(anyhow!("not an App Store Connect API path")); }
        let url = reqwest::Url::parse(&self.gate)?;
        let host = url.host_str().unwrap_or_default().to_string() + &url.port().map(|p| format!(":{p}")).unwrap_or_default();
        let gate_path = format!("/p/{}/node/egress/{}/{HOST}{path}", self.pavilion, self.grant);
        let bytes = body.map(|b| b.to_string().into_bytes()).unwrap_or_default();
        let mut rb = self.http.request(method.parse()?, format!("{}{gate_path}", self.gate.trim_end_matches('/')));
        for (k, v) in crate::signing::signed_headers(&self.key, &host, method, &gate_path, &bytes) { rb = rb.header(k, v); }
        if body.is_some() { rb = rb.header("content-type", "application/json").body(bytes); }
        let r = rb.send().await.map_err(|e| anyhow!("the pavilion didn't answer: {e}"))?;
        let st = r.status().as_u16();
        let v: Value = r.json().await.unwrap_or(Value::Null);
        Ok((st, v))
    }
    async fn ok(&self, method: &str, path: &str, body: Option<&Value>, what: &str) -> Result<Value> {
        // App Store Connect sometimes answers a false 404 or a 429 for a moment: tried up to 3 times.
        let mut last = (0, Value::Null);
        for i in 0..3 {
            let (st, v) = self.call(method, path, body).await?;
            if (200..300).contains(&st) { return Ok(v); }
            last = (st, v);
            if !(st == 404 || st == 429 || st >= 500) || method == "POST" && st != 429 { break; }
            tokio::time::sleep(Duration::from_secs(3 << i)).await;
        }
        Err(anyhow!("App Store Connect refused {what} ({}): {}", last.0, errors(&last.1)))
    }
}

/// Apple's error answer in words: each error's title and detail, short.
pub fn errors(v: &Value) -> String {
    let e: Vec<String> = v["errors"].as_array().map(|a| a.iter().take(3).map(|e| format!("{} {}", e["title"].as_str().unwrap_or(""), e["detail"].as_str().unwrap_or("")).trim().chars().take(300).collect()).collect()).unwrap_or_default();
    if e.is_empty() { v["error"].as_str().unwrap_or("no reason given").chars().take(300).collect() } else { e.join("; ") }
}

/// The text TestFlight accepts for "What to Test": no `<`, nothing outside the Basic Multilingual Plane (emoji),
/// no variation selectors; at most 4000 characters.
pub fn whats_new_clean(s: &str) -> String {
    s.chars().filter(|c| *c != '<' && (*c as u32) < 0x10000 && !(0xFE00..=0xFE0F).contains(&(*c as u32)) && (!c.is_control() || *c == '\n')).take(4000).collect::<String>().trim().to_string()
}

/// An upload operation from Apple's answer, checked: HTTPS only, a range inside the file.
#[derive(Debug, PartialEq)]
pub struct Part { pub method: String, pub url: String, pub offset: u64, pub length: u64, pub headers: Vec<(String, String)> }

pub fn parts(file: &Value, size: u64) -> Result<Vec<Part>> {
    let ops = file["data"]["attributes"]["uploadOperations"].as_array().ok_or_else(|| anyhow!("App Store Connect gave no upload operations"))?;
    if ops.is_empty() || ops.len() > 10_000 { return Err(anyhow!("App Store Connect gave {} upload operations", ops.len())); }
    let mut out = vec![];
    for o in ops {
        let url = o["url"].as_str().unwrap_or("");
        let u = reqwest::Url::parse(url).map_err(|_| anyhow!("an upload operation has no usable address"))?;
        if u.scheme() != "https" || u.host_str().is_none() { return Err(anyhow!("an upload operation isn't HTTPS")); }
        // Apple's own storage only (review #8): the file goes nowhere else, whatever the answer says.
        let h = u.host_str().unwrap_or_default().to_ascii_lowercase();
        if h != "apple.com" && !h.ends_with(".apple.com") { return Err(anyhow!("an upload operation points away from Apple ({h})")); }
        if u.port().is_some_and(|p| p != 443) { return Err(anyhow!("an upload operation names a port")); }
        let method = o["method"].as_str().filter(|m| !m.is_empty()).unwrap_or("PUT").to_uppercase();
        if !["PUT", "POST"].contains(&method.as_str()) { return Err(anyhow!("an upload operation asks for {method}")); }
        let (offset, length) = (o["offset"].as_u64().unwrap_or(0), o["length"].as_u64().unwrap_or(0));
        if length == 0 || offset.checked_add(length).map_or(true, |e| e > size) { return Err(anyhow!("an upload operation's range is outside the file")); }
        // Apple's headers as given, but never ones that would change where the bytes go or who they're from.
        let headers = o["requestHeaders"].as_array().map(|a| a.iter().filter_map(|h| Some((h["name"].as_str()?.to_string(), h["value"].as_str()?.to_string())))
            .filter(|(k, v)| !["host", "authorization", "cookie", "proxy-authorization", "connection", "transfer-encoding"].contains(&k.to_ascii_lowercase().as_str()) && !v.contains(['\r', '\n']))
            .take(20).collect()).unwrap_or_default();
        out.push(Part { method, url: url.to_string(), offset, length, headers });
    }
    Ok(out)
}

#[derive(Debug, Default)]
pub struct Sent { pub app: String, pub upload: String, pub state: String, pub build: Option<String>, pub problems: Vec<String>, pub public_link: Option<String> }

pub struct Release<'a> { pub ipa: &'a std::path::Path, pub bundle_id: &'a str, pub version: &'a str, pub build_number: &'a str, pub app_id: Option<&'a str>,
    pub whats_new: Option<&'a str>, pub locale: &'a str, pub group: Option<&'a str> }

/// Sends the signed file and waits (up to `wait`) for App Store Connect to process it.
pub async fn send(a: &Asc, r: Release<'_>, wait: Duration) -> Result<Sent> {
    use sha2::Digest;
    let mut s = Sent::default();
    // The app record: the one whose bundle id is this build's (an upload checked against another record was reported).
    s.app = match r.app_id {
        Some(id) => id.to_string(),
        None => {
            let v = a.ok("GET", &format!("/v1/apps?filter[bundleId]={}&limit=2", r.bundle_id), None, "finding the app").await?;
            let d = v["data"].as_array().cloned().unwrap_or_default();
            let app = d.iter().find(|x| x["attributes"]["bundleId"] == r.bundle_id).ok_or_else(|| anyhow!("App Store Connect has no app with bundle id {}: make it there first", r.bundle_id))?;
            app["id"].as_str().unwrap_or("").to_string()
        }
    };
    if s.app.is_empty() || !s.app.bytes().all(|b| b.is_ascii_digit()) { return Err(anyhow!("App Store Connect's app id is unusual")); }
    // The file is read a part at a time (an .ipa can be GBs on a 16 GB Mac): its hash first, then each part as sent.
    let size = tokio::fs::metadata(r.ipa).await?.len();
    let sha: String = {
        use tokio::io::AsyncReadExt;
        let mut f = tokio::fs::File::open(r.ipa).await?;
        let (mut h, mut buf) = (sha2::Sha256::new(), vec![0u8; 1 << 20]);
        loop { let n = f.read(&mut buf).await?; if n == 0 { break; } h.update(&buf[..n]); }
        h.finalize().iter().map(|b| format!("{b:02x}")).collect()
    };
    let up = a.ok("POST", "/v1/buildUploads", Some(&json!({ "data": { "type": "buildUploads",
        "attributes": { "cfBundleShortVersionString": r.version, "cfBundleVersion": r.build_number, "platform": "IOS" },
        "relationships": { "app": { "data": { "type": "apps", "id": s.app } } } } })), "the build upload").await?;
    s.upload = up["data"]["id"].as_str().ok_or_else(|| anyhow!("App Store Connect gave the upload no id"))?.to_string();
    let file = a.ok("POST", "/v1/buildUploadFiles", Some(&json!({ "data": { "type": "buildUploadFiles",
        "attributes": { "assetType": "ASSET", "fileName": "App.ipa", "fileSize": size, "uti": "com.apple.ipa" },
        "relationships": { "buildUpload": { "data": { "type": "buildUploads", "id": s.upload } } } } })), "reserving the file").await?;
    let file_id = file["data"]["id"].as_str().ok_or_else(|| anyhow!("App Store Connect gave the file no id"))?.to_string();
    let direct = reqwest::Client::builder().redirect(reqwest::redirect::Policy::none()).timeout(Duration::from_secs(600)).build()?;
    for (i, p) in parts(&file, size)?.into_iter().enumerate() {
        if p.length > 512 << 20 { return Err(anyhow!("an upload operation asks for a part over 512 MB")); }
        let chunk = {
            use tokio::io::{AsyncReadExt, AsyncSeekExt};
            let mut f = tokio::fs::File::open(r.ipa).await?;
            f.seek(std::io::SeekFrom::Start(p.offset)).await?;
            let mut c = vec![0u8; p.length as usize];
            f.read_exact(&mut c).await?;
            bytes::Bytes::from(c)
        };
        let mut done = false;
        for attempt in 0..4 {
            let chunk = chunk.clone(); // a cheap reference count
            let mut rb = direct.request(p.method.parse()?, &p.url);
            for (k, v) in &p.headers { rb = rb.header(k.as_str(), v.as_str()); }
            match rb.body(chunk).send().await {
                Ok(res) if res.status().is_success() => { done = true; break; }
                Ok(res) if ![408, 429, 500, 502, 503, 504].contains(&res.status().as_u16()) => return Err(anyhow!("part {} of the file was refused ({})", i + 1, res.status().as_u16())),
                _ => tokio::time::sleep(Duration::from_secs(2 << attempt)).await,
            }
        }
        if !done { return Err(anyhow!("part {} of the file couldn't be sent", i + 1)); }
    }
    a.ok("PATCH", &format!("/v1/buildUploadFiles/{file_id}"), Some(&json!({ "data": { "type": "buildUploadFiles", "id": file_id,
        "attributes": { "uploaded": true, "sourceFileChecksums": { "file": { "algorithm": "SHA_256", "hash": sha } } } } })), "committing the file").await?;
    // Processing: the upload's state, then the build it made.
    let t0 = std::time::Instant::now();
    loop {
        let v = a.ok("GET", &format!("/v1/buildUploads/{}?include=build", s.upload), None, "the upload's state").await?;
        let st = &v["data"]["attributes"]["state"];
        s.state = st["state"].as_str().unwrap_or("PROCESSING").to_string();
        s.build = v["data"]["relationships"]["build"]["data"]["id"].as_str().map(String::from);
        s.problems = ["errors", "warnings"].iter().flat_map(|k| st[k].as_array().cloned().unwrap_or_default()).take(6)
            .map(|e| format!("{} {}", e["code"].as_str().unwrap_or(""), e["description"].as_str().unwrap_or("")).trim().chars().take(300).collect()).collect();
        if s.state == "FAILED" || (s.state == "COMPLETE" && s.build.is_some()) || t0.elapsed() > wait { break; }
        tokio::time::sleep(Duration::from_secs(20)).await;
    }
    if s.state == "FAILED" { return Err(anyhow!("App Store Connect didn't take the build: {}", if s.problems.is_empty() { "no reason given".into() } else { s.problems.join("; ") })); }
    let Some(build) = s.build.clone() else { return Ok(s) };
    if let Some(text) = r.whats_new.map(whats_new_clean).filter(|t| !t.is_empty()) {
        let made = a.call("POST", "/v1/betaBuildLocalizations", Some(&json!({ "data": { "type": "betaBuildLocalizations", "attributes": { "locale": r.locale, "whatsNew": text },
            "relationships": { "build": { "data": { "type": "builds", "id": build } } } } }))).await?;
        if made.0 == 409 {
            if let Ok(l) = a.ok("GET", &format!("/v1/builds/{build}/betaBuildLocalizations"), None, "the build's notes").await {
                if let Some(id) = l["data"].as_array().and_then(|d| d.iter().find(|x| x["attributes"]["locale"] == r.locale)).and_then(|x| x["id"].as_str()) {
                    let _ = a.ok("PATCH", &format!("/v1/betaBuildLocalizations/{id}"), Some(&json!({ "data": { "type": "betaBuildLocalizations", "id": id, "attributes": { "whatsNew": text } } })), "the build's notes").await;
                }
            }
        } else if !(200..300).contains(&made.0) { s.problems.push(format!("What to Test wasn't set: {}", errors(&made.1))); }
    }
    if let Some(g) = r.group {
        // Apple accepts a build into a group only once it is VALID; it was COMPLETE above, which usually is.
        match a.call("POST", &format!("/v1/betaGroups/{g}/relationships/builds"), Some(&json!({ "data": [{ "type": "builds", "id": build }] }))).await? {
            (st, _) if (200..300).contains(&st) => {
                if let Ok(gv) = a.ok("GET", &format!("/v1/betaGroups/{g}"), None, "the beta group").await {
                    let at = &gv["data"]["attributes"];
                    if at["publicLinkEnabled"] == true { s.public_link = at["publicLink"].as_str().filter(|l| l.starts_with("https://testflight.apple.com/")).map(String::from); }
                    // An external group's testers get a build only after Apple's beta review.
                    if at["isInternalGroup"] == false {
                        let (st, v) = a.call("POST", "/v1/betaAppReviewSubmissions", Some(&json!({ "data": { "type": "betaAppReviewSubmissions", "relationships": { "build": { "data": { "type": "builds", "id": build } } } } }))).await?;
                        if !(200..300).contains(&st) && st != 409 { s.problems.push(format!("beta review wasn't asked for: {}", errors(&v))); }
                    }
                }
            }
            (_, v) => s.problems.push(format!("the build wasn't added to the beta group: {}", errors(&v))),
        }
    }
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn whats_new_is_cleaned() {
        assert_eq!(whats_new_clean("New <b>login</b> 🎉 screen\u{FE0F}\u{7}\n"), "New b>login/b>  screen");
        assert_eq!(whats_new_clean(&"a".repeat(5000)).len(), 4000);
    }
    #[test]
    fn upload_operations_are_checked() {
        let f = |ops: Value| json!({ "data": { "attributes": { "uploadOperations": ops } } });
        let ok = f(json!([{ "method": "PUT", "url": "https://store-030.blobstore.apple.com/x?Signature=s", "offset": 0, "length": 10, "requestHeaders": [{ "name": "Content-Type", "value": "application/octet-stream" }] },
            { "url": "https://store-030.blobstore.apple.com/y", "offset": 10, "length": 5 }]));
        let p = parts(&ok, 15).unwrap();
        assert_eq!(p.len(), 2);
        assert_eq!(p[1].method, "PUT", "an empty method is a PUT");
        assert_eq!(p[0].headers, vec![("Content-Type".to_string(), "application/octet-stream".to_string())]);
        assert!(parts(&ok, 14).is_err(), "a range past the end");
        assert!(parts(&f(json!([{ "url": "http://plain.example/x", "offset": 0, "length": 1 }])), 1).is_err());
        assert!(parts(&f(json!([{ "url": "file:///etc/passwd", "offset": 0, "length": 1 }])), 1).is_err());
        assert!(parts(&f(json!([{ "method": "DELETE", "url": "https://a.apple.com/x", "offset": 0, "length": 1 }])), 1).is_err());
        assert!(parts(&f(json!([])), 1).is_err());
        assert!(parts(&f(json!([{ "url": "https://evil.example/x", "offset": 0, "length": 1 }])), 1).unwrap_err().to_string().contains("away from Apple"));
        assert!(parts(&f(json!([{ "url": "https://apple.com.evil.example/x", "offset": 0, "length": 1 }])), 1).is_err());
        assert!(parts(&f(json!([{ "url": "https://a.apple.com:8443/x", "offset": 0, "length": 1 }])), 1).is_err());
        let h = parts(&f(json!([{ "url": "https://a.apple.com/x", "offset": 0, "length": 1, "requestHeaders": [{ "name": "Host", "value": "evil" }, { "name": "Authorization", "value": "x" }, { "name": "X-Ok", "value": "a\r\nb" }, { "name": "Content-Type", "value": "x" }] }])), 1).unwrap();
        assert_eq!(h[0].headers, vec![("Content-Type".to_string(), "x".to_string())]);
        assert!(parts(&f(json!([{ "url": "https://a.apple.com/x", "offset": u64::MAX, "length": 2 }])), 1).is_err(), "no overflow");
    }
    #[test]
    fn apple_errors_in_words() {
        assert_eq!(errors(&json!({ "errors": [{ "title": "Conflict", "detail": "bundle version must be higher" }] })), "Conflict bundle version must be higher");
        assert_eq!(errors(&json!({ "error": "no grant" })), "no grant");
    }
    #[tokio::test]
    async fn only_api_paths_go_through_the_gate() {
        let a = Asc::new("http://127.0.0.1:9", "pv", ed25519_dalek::SigningKey::from_bytes(&[1u8; 32]), "grt_x").unwrap();
        for p in ["/v2/x", "https://evil/v1/x", "/v1/../../egress", "/v1/x#y"] { assert!(a.call("GET", p, None).await.is_err(), "{p}"); }
    }
}
