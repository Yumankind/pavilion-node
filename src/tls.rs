//! TLS for every connection this node makes (docs/POST-QUANTUM.md §2): to the Gate, to the relay, to model and package
//! hosts, to a LAN broker or Cast device. One crypto provider, aws-lc-rs, whose key exchange starts with the hybrid
//! X25519MLKEM768 (X25519 + ML-KEM-768, FIPS 203; draft-ietf-tls-ecdhe-mlkem). Classic X25519, P-256 and P-384 follow
//! for servers that don't speak it yet. Someone who records the traffic today and gets a quantum computer later still
//! has to break ML-KEM as well as X25519.
//!
//! Why this can't fall back to ring quietly: rustls, tokio-rustls and reqwest are built without their `ring` feature
//! (Cargo.toml), so no other rustls provider is compiled in at all. `install` puts ours in as the process default first
//! thing in `main`; reqwest and tokio-tungstenite build their client configs from that default, and the two configs we
//! build by hand (mqtt_ws.rs, cast.rs) take `provider()`. reqwest without a provider of its own panics rather than
//! choosing one, so every reqwest client is made through `builder()` / `client()` here, which install it first (tests
//! don't run `main`). The `pq_guards` test below keeps it that way.
//!
//! A peer can't make us drop to classic-only: the server picks from what we offer, and in TLS 1.3 the whole offer is
//! covered by the server's signature over the transcript, so an attacker in the middle who strips the hybrid group
//! breaks the handshake. TLS 1.2 (still allowed, for old LAN devices) has no hybrid group, and a TLS 1.3 server's
//! downgrade sentinel stops an attacker from pushing a 1.3 server down to 1.2.
use rustls::crypto::{aws_lc_rs, CryptoProvider};
use std::sync::{Arc, OnceLock};

/// Key exchange groups we offer, in our order of preference. The first is also the key share sent in the ClientHello
/// (rustls adds the X25519 half as a second share, so a classic-only server needs no extra round trip).
pub fn kx_groups() -> Vec<&'static dyn rustls::crypto::SupportedKxGroup> {
    use aws_lc_rs::kx_group::{SECP256R1, SECP384R1, X25519, X25519MLKEM768};
    vec![X25519MLKEM768, X25519, SECP256R1, SECP384R1]
}

/// The one provider: aws-lc-rs, hybrid post-quantum key exchange first.
pub fn provider() -> Arc<CryptoProvider> {
    static P: OnceLock<Arc<CryptoProvider>> = OnceLock::new();
    P.get_or_init(|| Arc::new(CryptoProvider { kx_groups: kx_groups(), ..aws_lc_rs::default_provider() })).clone()
}

/// Makes `provider()` the process default, once. If something got there first, it must be ours (same first group):
/// anything else is a bug that would quietly drop the hybrid, so it stops here.
pub fn install() {
    static DONE: OnceLock<()> = OnceLock::new();
    DONE.get_or_init(|| {
        let _ = CryptoProvider::install_default((*provider()).clone());
        let first = CryptoProvider::get_default().and_then(|p| p.kx_groups.first().map(|g| g.name()));
        assert_eq!(first, Some(rustls::NamedGroup::X25519MLKEM768), "the TLS provider in use doesn't offer X25519MLKEM768 first");
    });
}

/// A reqwest client builder whose TLS is ours, and whose proxy rules are ours (proxy.rs: the ceiling's `network:`
/// proxy or HTTPS_PROXY, NO_PROXY, the ceiling's extra CA). Use this, never `reqwest::Client::builder()`.
pub fn builder() -> reqwest::ClientBuilder {
    install();
    crate::proxy::apply(reqwest::Client::builder())
}

/// Tests only: a reqwest builder with our TLS and without our proxy rules, for checking those rules on their own.
#[cfg(test)]
pub fn bare_builder() -> reqwest::ClientBuilder {
    install();
    reqwest::Client::builder()
}

/// A plain reqwest client whose TLS is ours. Use this, never `reqwest::Client::new()`.
pub fn client() -> reqwest::Client {
    builder().build().expect("a TLS client")
}

/// A client config with our provider and the given roots, for the connections we set up by hand.
pub fn client_config(roots: rustls::RootCertStore) -> Result<rustls::ClientConfig, rustls::Error> {
    Ok(rustls::ClientConfig::builder_with_provider(provider()).with_safe_default_protocol_versions()?.with_root_certificates(roots).with_no_client_auth())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::NamedGroup;
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn offers_x25519mlkem768_first() {
        let names: Vec<NamedGroup> = provider().kx_groups.iter().map(|g| g.name()).collect();
        assert_eq!(names, [NamedGroup::X25519MLKEM768, NamedGroup::X25519, NamedGroup::secp256r1, NamedGroup::secp384r1]);
        install();
        assert_eq!(CryptoProvider::get_default().unwrap().kx_groups[0].name(), NamedGroup::X25519MLKEM768);
        let cfg = client_config(rustls::RootCertStore::empty()).unwrap();
        assert_eq!(cfg.crypto_provider().kx_groups[0].name(), NamedGroup::X25519MLKEM768);
        // The config tokio-tungstenite builds for wss:// (ClientConfig::builder() takes the process default).
        let tt = rustls::ClientConfig::builder().with_root_certificates(rustls::RootCertStore::empty()).with_no_client_auth();
        assert_eq!(tt.crypto_provider().kx_groups[0].name(), NamedGroup::X25519MLKEM768);
    }

    /// A local TLS 1.3 server that offers only `groups`; says which group each handshake used.
    async fn serve(groups: Vec<&'static dyn rustls::crypto::SupportedKxGroup>) -> (u16, rustls::pki_types::CertificateDer<'static>, tokio::sync::mpsc::UnboundedReceiver<Option<NamedGroup>>) {
        let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let der = ck.cert.der().clone();
        let key = rustls::pki_types::PrivateKeyDer::Pkcs8(ck.signing_key.serialize_der().into());
        let p = Arc::new(CryptoProvider { kx_groups: groups, ..aws_lc_rs::default_provider() });
        let sc = rustls::ServerConfig::builder_with_provider(p).with_protocol_versions(&[&rustls::version::TLS13]).unwrap()
            .with_no_client_auth().with_single_cert(vec![der.clone()], key).unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(sc));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let (acceptor, tx) = (acceptor.clone(), tx.clone());
                tokio::spawn(async move {
                    let Ok(mut s) = acceptor.accept(tcp).await else { return };
                    let _ = tx.send(s.get_ref().1.negotiated_key_exchange_group().map(|g| g.name()));
                    let mut buf = [0u8; 2048];
                    let _ = s.read(&mut buf).await;
                    let _ = s.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok").await;
                    let _ = s.shutdown().await;
                });
            }
        });
        (port, der, rx)
    }

    /// A server that speaks only X25519MLKEM768: our hand-made config and a reqwest client from `builder()` both get
    /// through (so neither is on another provider or a classic-only list), on the hybrid group. A server that only has
    /// X25519 still works, on X25519 (rustls sends that share too, so no extra round trip).
    #[tokio::test]
    async fn reqwest_and_rustls_negotiate_the_hybrid() {
        use super::aws_lc_rs::kx_group::{X25519, X25519MLKEM768};
        for (offer, want) in [(X25519MLKEM768, NamedGroup::X25519MLKEM768), (X25519, NamedGroup::X25519)] {
            let (port, der, mut groups) = serve(vec![offer]).await;
            let mut roots = rustls::RootCertStore::empty();
            roots.add(der.clone()).unwrap();
            let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
            let s = tokio_rustls::TlsConnector::from(Arc::new(client_config(roots).unwrap())).connect(name, tcp).await.unwrap();
            assert_eq!(s.get_ref().1.negotiated_key_exchange_group().map(|g| g.name()), Some(want));
            assert_eq!(groups.recv().await.unwrap(), Some(want));
            drop(s);

            let http = builder().add_root_certificate(reqwest::Certificate::from_der(&der).unwrap()).no_proxy().build().unwrap();
            let r = http.get(format!("https://localhost:{port}/")).send().await.unwrap();
            assert_eq!(r.text().await.unwrap(), "ok");
            assert_eq!(groups.recv().await.unwrap(), Some(want));
        }
    }

    async fn group_with(host: &str) -> Option<NamedGroup> {
        let roots = rustls::RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() };
        let tcp = tokio::net::TcpStream::connect((host, 443)).await.unwrap();
        let name = rustls::pki_types::ServerName::try_from(host.to_string()).unwrap();
        let s = tokio_rustls::TlsConnector::from(Arc::new(client_config(roots).unwrap())).connect(name, tcp).await.unwrap();
        s.get_ref().1.negotiated_key_exchange_group().map(|g| g.name())
    }

    /// Network: real servers known to speak X25519MLKEM768 pick it with us. `cargo test -- --ignored tls::`
    #[tokio::test]
    #[ignore = "network"]
    async fn public_servers_pick_the_hybrid() {
        for host in ["pq.cloudflareresearch.com", "cloudflare.com", "staging.cloudpavilion.net", "cloudpavilion.net"] {
            let g = group_with(host).await;
            eprintln!("{host}: {g:?}");
            assert_eq!(g, Some(NamedGroup::X25519MLKEM768), "{host}");
        }
    }

    /// Nothing builds a TLS client around `install`: no reqwest client made directly, no ring provider named.
    #[test]
    fn pq_guards() {
        fn walk(dir: &std::path::Path, out: &mut Vec<(String, String)>) {
            for e in std::fs::read_dir(dir).unwrap().flatten() {
                let p = e.path();
                if p.is_dir() { walk(&p, out) } else if p.extension().is_some_and(|x| x == "rs") { out.push((p.display().to_string(), std::fs::read_to_string(&p).unwrap())) }
            }
        }
        let mut files = vec![];
        walk(&std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src"), &mut files);
        let banned = [concat!("reqwest::Client::", "new()"), concat!("reqwest::Client::", "builder()"), concat!("crypto::", "ring::"), concat!("reqwest::", "ClientBuilder::new()"), concat!("reqwest::", "get(")];
        for (path, text) in &files {
            if path.ends_with("src/tls.rs") { continue; }
            for b in banned { assert!(!text.contains(b), "{path} uses {b}: go through crate::tls (docs/POST-QUANTUM.md)"); }
        }
        let toml = std::fs::read_to_string(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml")).unwrap();
        for dep in ["rustls = ", "tokio-rustls = ", "reqwest = "] {
            let line = toml.lines().find(|l| l.starts_with(dep)).unwrap();
            assert!(!line.contains("\"ring\"") && line.contains("default-features = false"), "{line}: no ring provider for TLS");
        }
        let reqwest = toml.lines().find(|l| l.starts_with("reqwest = ")).unwrap();
        assert!(reqwest.contains("rustls-tls-webpki-roots-no-provider") && !reqwest.contains("\"rustls-tls\""), "{reqwest}: reqwest's rustls-tls brings ring");
    }
}
