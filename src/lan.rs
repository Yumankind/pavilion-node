//! Devices on the same local network (docs/MACHINES.md §4c). A LAN map is an attack map with other people's devices on
//! it, so this is **passive only** and **off** until switched on here, at the machine: `"lan_discovery": "on"` in the
//! node's config.json. It reads the neighbour (ARP) table the computer already keeps, and listens to Bonjour / mDNS
//! announcements for a few seconds (the same browser `devices scan lan` uses, devices/caps.rs). It never scans ports,
//! pings ranges, logs in or asks a device anything. SSDP/UPnP is not read yet.
//!
//! What leaves: each device's kind, maker and model as it announces them, the service types it announces, and an id
//! hashed with this node's own secret (from its MAC address when the table has one). Never a MAC address, never a
//! device's instance name (often its owner's: "Ana's iPhone"), and its IP address only with `"lan_discovery_addresses":
//! "on"` as well. At most 200 devices, every 15 minutes at most. Sent as `{t: "lan"}`; the console shows it to owners.
use crate::probe::{clean, hashed_id, read_small, run};
use serde_json::{json, Value};

pub const MAX_DEVICES: usize = 200;
/// The service types listened for (DNS-SD names, RFC 6763), each with the kind it suggests.
pub const SERVICES: &[(&str, &str)] = &[
    ("_ipp._tcp", "printer"), ("_ipps._tcp", "printer"), ("_printer._tcp", "printer"), ("_pdl-datastream._tcp", "printer"), ("_uscan._tcp", "printer"),
    ("_googlecast._tcp", "tv"), ("_airplay._tcp", "tv"), ("_raop._tcp", "speaker"), ("_spotify-connect._tcp", "speaker"), ("_sonos._tcp", "speaker"),
    ("_hap._tcp", "iot-hub"), ("_home-assistant._tcp", "iot-hub"), ("_matter._tcp", "iot-hub"), ("_hue._tcp", "iot-hub"), ("_mqtt._tcp", "iot-hub"),
    ("_smb._tcp", "nas"), ("_afpovertcp._tcp", "nas"), ("_nfs._tcp", "nas"), ("_adisk._tcp", "nas"),
    ("_onvif._tcp", "camera"), ("_rtsp._tcp", "camera"), ("_companion-link._tcp", "phone-computer"), ("_device-info._tcp", "phone-computer"), ("_ssh._tcp", "phone-computer"),
];

/// `arp -an` (macOS) → (ip, mac) of complete entries.
pub fn parse_arp_macos(t: &str) -> Vec<(String, String)> {
    t.lines().filter_map(|l| {
        let ip = l.split('(').nth(1)?.split(')').next()?;
        let mac = l.split(" at ").nth(1)?.split_whitespace().next()?;
        (mac.contains(':') && mac != "(incomplete)" && mac != "ff:ff:ff:ff:ff:ff").then(|| (ip.to_string(), mac.to_lowercase()))
    }).collect()
}
/// `/proc/net/arp` (Linux) → (ip, mac) of complete entries (flags 0x2).
pub fn parse_arp_linux(t: &str) -> Vec<(String, String)> {
    t.lines().skip(1).filter_map(|l| {
        let f: Vec<&str> = l.split_whitespace().collect();
        (f.len() >= 4 && f[2] == "0x2" && f[3] != "00:00:00:00:00:00").then(|| (f[0].to_string(), f[3].to_lowercase()))
    }).collect()
}

/// One announcement, as the node's mDNS browser gives it: service type, addresses, TXT record.
pub struct Seen { pub ty: String, pub addresses: Vec<String>, pub txt: serde_json::Map<String, Value> }

/// Maker and model from a TXT record's usual keys: `ty` (printers, "HP LaserJet Pro M404"), `md` (Cast), `model`
/// (AirPlay, device-info), `usb_MFG`/`mfg`/`manufacturer`.
pub fn maker_model(txt: &serde_json::Map<String, Value>) -> (Option<String>, Option<String>) {
    let get = |ks: &[&str]| ks.iter().find_map(|k| txt.iter().find(|(kk, _)| kk.eq_ignore_ascii_case(k)).and_then(|(_, v)| v.as_str()).map(|v| clean(v, 60)).filter(|v| !v.is_empty()));
    (get(&["usb_MFG", "mfg", "manufacturer", "mf"]), get(&["ty", "md", "model", "usb_MDL", "product"]))
}

/// The devices: one per address, merged from the neighbour table and the announcements.
pub fn merge(arp: &[(String, String)], seen: &[Seen], addresses: bool) -> Vec<Value> {
    let mut by: std::collections::BTreeMap<String, (Option<String>, Vec<String>, Option<String>, Option<String>, &'static str)> = Default::default();
    for (ip, mac) in arp { by.entry(ip.clone()).or_insert((Some(mac.clone()), vec![], None, None, "unknown")); }
    for s in seen {
        let kind = SERVICES.iter().find(|(t, _)| *t == s.ty).map(|(_, k)| *k).unwrap_or("unknown");
        let (maker, model) = maker_model(&s.txt);
        for ip in s.addresses.iter().filter(|a| !a.contains(':')).take(1) {
            let e = by.entry(ip.clone()).or_insert((None, vec![], None, None, "unknown"));
            if !e.1.contains(&s.ty) { e.1.push(s.ty.clone()); }
            if e.2.is_none() { e.2 = maker.clone(); }
            if e.3.is_none() { e.3 = model.clone(); }
            // The most telling kind wins: a printer that also offers SSH is a printer.
            if e.4 == "unknown" || e.4 == "phone-computer" { e.4 = kind; }
        }
    }
    by.into_iter().take(MAX_DEVICES).map(|(ip, (mac, mut services, maker, model, kind))| {
        services.sort();
        json!({ "id": hashed_id("lan", mac.as_deref().unwrap_or(&ip)), "kind": kind, "maker": maker, "model": model, "services": services, "ip": if addresses { json!(ip) } else { Value::Null } })
    }).collect()
}

/// Whether the owner switched it on at this machine.
pub fn on() -> bool { crate::state::config()["lan_discovery"] == "on" }

/// What `{t: "lan"}` carries, or None when it is off. Listens for 6 seconds.
pub async fn collect() -> Option<Value> {
    if !on() { return None; }
    let addresses = crate::state::config()["lan_discovery_addresses"] == "on";
    let arp = tokio::task::spawn_blocking(|| {
        #[cfg(target_os = "macos")]
        return parse_arp_macos(&run("arp", &["-an"], 10, 400_000).unwrap_or_default());
        #[allow(unreachable_code)]
        parse_arp_linux(&read_small(std::path::Path::new("/proc/net/arp"), 400_000).unwrap_or_default())
    }).await.unwrap_or_default();
    let types: Vec<String> = SERVICES.iter().map(|(t, _)| t.to_string()).collect();
    let seen: Vec<Seen> = crate::devices::caps::lan::discover(&types, 6).await.unwrap_or_default().into_iter()
        .map(|i| Seen { ty: i.ty, addresses: i.addresses.iter().map(|a| a.to_string()).collect(), txt: i.txt }).collect();
    let devices = merge(&arp, &seen, addresses);
    Some(json!({ "devices": devices, "addresses": addresses, "ssdp": false }))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn neighbour_tables() {
        let m = "? (192.168.1.1) at a4:2b:b0:11:22:33 on en0 ifscope [ethernet]\n? (192.168.1.9) at (incomplete) on en0 ifscope [ethernet]\n? (192.168.1.255) at ff:ff:ff:ff:ff:ff on en0 ifscope [ethernet]\n";
        assert_eq!(parse_arp_macos(m), vec![("192.168.1.1".to_string(), "a4:2b:b0:11:22:33".to_string())]);
        let l = "IP address       HW type     Flags       HW address            Mask     Device\n192.168.1.1      0x1         0x2         a4:2b:b0:11:22:33     *        eth0\n192.168.1.7      0x1         0x0         00:00:00:00:00:00     *        eth0\n";
        assert_eq!(parse_arp_linux(l), vec![("192.168.1.1".to_string(), "a4:2b:b0:11:22:33".to_string())]);
    }
    #[test]
    fn devices_by_kind_without_names_macs_or_addresses() {
        let txt = |pairs: &[(&str, &str)]| pairs.iter().map(|(k, v)| (k.to_string(), json!(v))).collect::<serde_json::Map<_, _>>();
        let seen = vec![
            Seen { ty: "_ssh._tcp".into(), addresses: vec!["192.168.1.30".into()], txt: txt(&[]) },
            Seen { ty: "_ipp._tcp".into(), addresses: vec!["192.168.1.30".into(), "fe80::1".into()], txt: txt(&[("ty", "HP LaserJet Pro M404"), ("usb_MFG", "HP"), ("note", "Ana's office")]) },
            Seen { ty: "_googlecast._tcp".into(), addresses: vec!["192.168.1.40".into()], txt: txt(&[("md", "Chromecast"), ("fn", "Ana's living room")]) },
        ];
        let v = merge(&[("192.168.1.30".into(), "a4:2b:b0:11:22:33".into()), ("192.168.1.2".into(), "00:11:22:33:44:55".into())], &seen, false);
        let s = serde_json::to_string(&v).unwrap();
        assert!(!s.contains("Ana") && !s.contains("a4:2b") && !s.contains("192.168"), "{s}");
        let kinds: Vec<String> = v.iter().map(|d| format!("{}/{}/{}", d["kind"].as_str().unwrap(), d["model"].as_str().unwrap_or("-"), d["services"].as_array().unwrap().len())).collect();
        assert_eq!(kinds, vec!["unknown/-/0", "printer/HP LaserJet Pro M404/2", "tv/Chromecast/1"]);
        assert_eq!(merge(&[("10.0.0.1".into(), "aa:bb:cc:dd:ee:ff".into())], &[], true)[0]["ip"], "10.0.0.1");
        assert!(merge(&(0..300).map(|i| (format!("10.0.{}.{}", i / 250, i % 250), "aa:bb:cc:dd:ee:ff".to_string())).collect::<Vec<_>>(), &[], false).len() == MAX_DEVICES);
    }
}
