//! One sealed answer (docs/STREAMS.md §2e): a small still of a sandbox's screen, or the list of this computer's windows,
//! encrypted to the viewer who asked, so the pavilion carries it and can't read it. It is a stream of exactly one
//! message, with the streams' own cryptography (stream.rs `agree`, `seal`): the viewer picks an id `one_<20 hex>` and a
//! one-time key, this machine answers with its own one-time key signed by its machine key, and the sealed bytes. The id
//! is not a stream's (`str_`), so neither a signature nor a viewer's proof made for one counts for the other.
//!
//! ```text
//! plain = u32 big-endian (length of the header) + header JSON + the picture's bytes
//! header: {k: "still", at, mime, w, h} or {k: "sources", at, displays, windows}
//! ```
//! Free, so never more than the stills were: one new picture per sandbox every 2 s, whoever asks and however
//! (screen.rs `shared_still`), and at most 640 × 400.
use crate::{screen, stream, viewer};
use serde_json::{json, Value};

/// The Gate reads messages up to 256 kB.
const MAX_SEALED: usize = 180_000;

fn one_id(s: &str) -> bool { s.len() == 24 && s.starts_with("one_") && s[4..].bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) }

pub fn pack(header: &Value, body: &[u8]) -> Vec<u8> {
    let h = header.to_string();
    let mut out = (h.len() as u32).to_be_bytes().to_vec();
    out.extend_from_slice(h.as_bytes());
    out.extend_from_slice(body);
    out
}

/// The answer to `still.sealed` or `screen.sealed`. None for a message that isn't one.
pub async fn answer(v: &Value) -> Option<Value> {
    let t = v["t"].as_str().filter(|t| matches!(*t, "still.sealed" | "screen.sealed"))?;
    let id = v["id"].as_str().filter(|s| one_id(s))?;
    Some(match run(t, id, v).await {
        Ok((key, sig, d)) => json!({ "t": t, "id": id, "key": { "pub": key, "sig": sig }, "d": d }),
        Err(why) => json!({ "t": t, "id": id, "none": why.chars().take(300).collect::<String>() }),
    })
}
/// The same answer with only a reason in it (link.rs, a message refused for its signature).
pub fn none(v: &Value, why: &str) -> Option<Value> { Some(json!({ "t": v["t"], "id": v["id"].as_str().filter(|s| one_id(s))?, "none": why })) }

async fn run(t: &str, id: &str, v: &Value) -> Result<(String, String, String), String> {
    let own = t == "screen.sealed";
    // The viewer first (viewer.rs): under this computer's rule only a person's signed device is shown anything.
    viewer::check_now(own, false, id, v)?;
    let plain = if own {
        let mut h = stream::own_sources().await?;
        h["k"] = json!("sources");
        h["at"] = json!(crate::orders::now_ms());
        pack(&h, &[])
    } else {
        let turn = v["turn"].as_str().filter(|s| (1..=80).contains(&s.len())).ok_or("the request names no turn, so this machine can't tell which sandbox to show")?;
        let (at, jpg) = screen::shared_still(turn).await?;
        let (w, h) = screen::jpeg_size(&jpg).unwrap_or((0, 0));
        pack(&json!({ "k": "still", "at": at, "mime": "image/jpeg", "w": w, "h": h }), &jpg)
    };
    if plain.len() > MAX_SEALED { return Err("it is too big to send this way".into()); }
    stream::seal_once(id, v["pub"].as_str().unwrap_or_default(), plain).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_plain_layout() {
        let p = pack(&json!({ "k": "still" }), &[9, 8]);
        assert_eq!(p, [&[0, 0, 0, 13][..], br#"{"k":"still"}"#, &[9, 8]].concat());
    }

    #[tokio::test]
    async fn only_its_own_ids_and_kinds_are_answered() {
        for bad in [json!({ "t": "still.sealed", "id": "str_0123456789abcdef0123" }), json!({ "t": "still.sealed", "id": "one_0123456789ABCDEF0123" }), json!({ "t": "still.sealed" }), json!({ "t": "still.lease", "id": "one_0123456789abcdef0123" })] {
            assert_eq!(answer(&bad).await, None, "{bad}");
        }
        let a = answer(&json!({ "t": "still.sealed", "id": "one_0123456789abcdef0123", "turn": "turn_nobody", "pub": "x" })).await.unwrap();
        assert!(a["none"].as_str().unwrap().contains("didn't run in a sandbox") && a["d"].is_null(), "{a}");
        assert!(none(&json!({ "t": "still.sealed", "id": "x" }), "why").is_none());
    }
}
