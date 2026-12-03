//! Pavilion Accounts for Linux and Windows (docs/ACCOUNTS-APP.md): your own model plans and API keys on this computer,
//! their usage, and the order your work uses them in. On macOS the app is SwiftUI (node/macos/accounts).
//!
//!   pavilion-accounts                         the window (GTK 4 on Linux, Win32 on Windows)
//!   pavilion-accounts --text [local] [order]  what the window would show, as text (from the node, or from files)
//!   pavilion-accounts --snapshot out.png [--width 560] [--dark] [--from local.json [--order order.json]]
//!                                             the window drawn to a picture (screenshots in docs; Linux and Windows)
#![cfg_attr(windows, windows_subsystem = "windows")]
// On a Mac only `--text` is built here (the window is SwiftUI): the rest is for the Linux and Windows windows.
#![cfg_attr(not(any(target_os = "linux", windows)), allow(dead_code))]
mod model;
mod node;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(windows)]
mod windows;

pub fn now_ms() -> u64 { std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0) }

/// Seconds east of UTC on this computer now, for local clock times: `date +%z` on Unix (no bindings needed), the time
/// zone information on Windows.
pub fn utc_offset_s() -> i64 {
    #[cfg(unix)]
    {
        let out = std::process::Command::new("date").arg("+%z").output().ok().map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string()).unwrap_or_default();
        parse_offset(&out)
    }
    #[cfg(windows)]
    { windows::utc_offset_s() }
}
/// `+0100` → 3600, `-0530` → -19800.
pub fn parse_offset(s: &str) -> i64 {
    let b = s.as_bytes();
    if b.len() != 5 || !(b[0] == b'+' || b[0] == b'-') { return 0; }
    let (h, m) = (s[1..3].parse::<i64>().unwrap_or(0), s[3..5].parse::<i64>().unwrap_or(0));
    (h * 3600 + m * 60) * if b[0] == b'-' { -1 } else { 1 }
}

/// The view as plain text: the same rows, words and meters as the window.
pub fn text(v: &model::View) -> String {
    use model::Place;
    let mut o = String::new();
    o.push_str(&format!("Accounts — {}\n", v.where_line));
    o.push_str(&match &v.person { Some((n, r)) => format!("Signed in as {n} ({r})\n"), None => "Not signed in here: sign in to set your order\n".into() });
    o.push_str(&format!("{}{}\n\n", v.summary, if v.ordered { if v.order_set { " · your order" } else { " · the usual order" } } else { "" }));
    for (i, p) in v.places.iter().enumerate() {
        match p {
            Place::Credits => o.push_str(&format!("{:>2}. Then pavilion credits\n", i + 1)),
            Place::Account(r) => {
                o.push_str(&format!("{:>2}. {:<24} {:<28} {}{}\n", i + 1, r.title(), r.words, r.kind_line(), if r.unseen { " · not seen by the pavilion yet" } else { "" }));
                for m in &r.meters {
                    let bar = |p: f64| { let n = (p / 5.0).round() as usize; format!("{}{}", "█".repeat(n), "·".repeat(20 - n.min(20))) };
                    match m.pct { Some(p) => o.push_str(&format!("      {:<14} {} {:>5.1}%  {}\n", m.name, bar(p), p, m.resets)), None => o.push_str(&format!("      {:<14} {}\n", m.name, m.resets)) }
                }
                if !r.detail.is_empty() { o.push_str(&format!("      {}\n", r.detail)); }
            }
        }
    }
    o.push_str(&format!("\n{}\n", v.terms));
    o
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let file = |p: &String| -> serde_json::Value { serde_json::from_str(&std::fs::read_to_string(p).unwrap_or_else(|e| { eprintln!("{p}: {e}"); std::process::exit(2) })).unwrap_or_else(|e| { eprintln!("{p}: {e}"); std::process::exit(2) }) };
    if args.first().map(String::as_str) == Some("--text") {
        let local = match args.get(1) { Some(p) => file(p), None => node::list().unwrap_or_else(|e| { eprintln!("{e}"); std::process::exit(1) }) };
        let order = match args.get(2) { Some(p) => Some(file(p)), None if args.get(1).is_none() && !local["person"].is_null() => node::order().ok(), None => None };
        print!("{}", text(&model::build(&local, order.as_ref(), now_ms(), utc_offset_s())));
        return;
    }
    #[cfg(any(target_os = "linux", windows))]
    {
        #[cfg(target_os = "linux")]
        std::process::exit(linux::main(&args));
        #[cfg(windows)]
        std::process::exit(windows::main(&args));
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        eprintln!("On a Mac, Pavilion Accounts is the SwiftUI app (pavilion-node accounts-app). Here: pavilion-accounts --text");
        std::process::exit(2);
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn offsets() {
        assert_eq!(super::parse_offset("+0100"), 3600);
        assert_eq!(super::parse_offset("-0530"), -19800);
        assert_eq!(super::parse_offset("bad"), 0);
    }
}
