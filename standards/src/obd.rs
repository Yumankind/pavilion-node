//! OBD-II (SAE J1979) through an ELM327-type adapter: the Mode 01 values with their formulas, what an adapter's
//! answers mean, trouble codes and their standard meanings, the VIN. No input or output here: the node and the phone
//! apps open the adapter and send the requests; this reads what comes back. Shared by the node and both phone apps
//! (docs/DEVICES.md §4c, apps/standards-ffi).
use std::collections::BTreeSet;

/* ---------- Mode 01 values ---------- */

pub struct Pid { pub code: u8, pub name: &'static str, pub unit: &'static str, pub len: usize, pub f: fn(&[u8]) -> f64 }

fn ab(d: &[u8]) -> f64 { 256.0 * d[0] as f64 + d[1] as f64 }
/// Mode 01 PIDs the node knows, with the SAE J1979 formulas (A, B = the data bytes).
pub const PIDS: &[Pid] = &[
    Pid { code: 0x04, name: "engine_load", unit: "%", len: 1, f: |d| d[0] as f64 * 100.0 / 255.0 },
    Pid { code: 0x05, name: "coolant_temp", unit: "°C", len: 1, f: |d| d[0] as f64 - 40.0 },
    Pid { code: 0x06, name: "short_fuel_trim_1", unit: "%", len: 1, f: |d| (d[0] as f64 - 128.0) * 100.0 / 128.0 },
    Pid { code: 0x07, name: "long_fuel_trim_1", unit: "%", len: 1, f: |d| (d[0] as f64 - 128.0) * 100.0 / 128.0 },
    Pid { code: 0x08, name: "short_fuel_trim_2", unit: "%", len: 1, f: |d| (d[0] as f64 - 128.0) * 100.0 / 128.0 },
    Pid { code: 0x09, name: "long_fuel_trim_2", unit: "%", len: 1, f: |d| (d[0] as f64 - 128.0) * 100.0 / 128.0 },
    Pid { code: 0x0A, name: "fuel_pressure", unit: "kPa", len: 1, f: |d| d[0] as f64 * 3.0 },
    Pid { code: 0x0B, name: "intake_pressure", unit: "kPa", len: 1, f: |d| d[0] as f64 },
    Pid { code: 0x0C, name: "rpm", unit: "rpm", len: 2, f: |d| ab(d) / 4.0 },
    Pid { code: 0x0D, name: "speed", unit: "km/h", len: 1, f: |d| d[0] as f64 },
    Pid { code: 0x0E, name: "timing_advance", unit: "°", len: 1, f: |d| d[0] as f64 / 2.0 - 64.0 },
    Pid { code: 0x0F, name: "intake_temp", unit: "°C", len: 1, f: |d| d[0] as f64 - 40.0 },
    Pid { code: 0x10, name: "maf", unit: "g/s", len: 2, f: |d| ab(d) / 100.0 },
    Pid { code: 0x11, name: "throttle", unit: "%", len: 1, f: |d| d[0] as f64 * 100.0 / 255.0 },
    Pid { code: 0x1F, name: "run_time", unit: "s", len: 2, f: ab },
    Pid { code: 0x21, name: "distance_with_mil", unit: "km", len: 2, f: ab },
    Pid { code: 0x2C, name: "egr_commanded", unit: "%", len: 1, f: |d| d[0] as f64 * 100.0 / 255.0 },
    Pid { code: 0x2F, name: "fuel_level", unit: "%", len: 1, f: |d| d[0] as f64 * 100.0 / 255.0 },
    Pid { code: 0x30, name: "warmups_since_clear", unit: "count", len: 1, f: |d| d[0] as f64 },
    Pid { code: 0x31, name: "distance_since_clear", unit: "km", len: 2, f: ab },
    Pid { code: 0x33, name: "barometric_pressure", unit: "kPa", len: 1, f: |d| d[0] as f64 },
    Pid { code: 0x42, name: "module_voltage", unit: "V", len: 2, f: |d| ab(d) / 1000.0 },
    Pid { code: 0x43, name: "absolute_load", unit: "%", len: 2, f: |d| ab(d) * 100.0 / 255.0 },
    Pid { code: 0x45, name: "relative_throttle", unit: "%", len: 1, f: |d| d[0] as f64 * 100.0 / 255.0 },
    Pid { code: 0x46, name: "ambient_temp", unit: "°C", len: 1, f: |d| d[0] as f64 - 40.0 },
    Pid { code: 0x49, name: "accelerator_pedal_d", unit: "%", len: 1, f: |d| d[0] as f64 * 100.0 / 255.0 },
    Pid { code: 0x4D, name: "time_with_mil", unit: "min", len: 2, f: ab },
    Pid { code: 0x4E, name: "time_since_clear", unit: "min", len: 2, f: ab },
    Pid { code: 0x5C, name: "oil_temp", unit: "°C", len: 1, f: |d| d[0] as f64 - 40.0 },
    Pid { code: 0x5E, name: "fuel_rate", unit: "L/h", len: 2, f: |d| ab(d) / 20.0 },
];
pub const SPEED: u8 = 0x0D;

pub fn pid(code: u8) -> Option<&'static Pid> { PIDS.iter().find(|p| p.code == code) }
/// `"0C"`, `"0x0c"`, `"010C"` or a name (`"rpm"`) → the PID.
pub fn pid_arg(s: &str) -> Option<&'static Pid> {
    let t = s.trim().to_ascii_lowercase();
    if let Some(p) = PIDS.iter().find(|p| p.name == t) { return Some(p); }
    let h = t.strip_prefix("0x").unwrap_or(&t);
    let h = if h.len() == 4 && h.starts_with("01") { &h[2..] } else { h };
    if h.len() != 2 { return None; }
    u8::from_str_radix(h, 16).ok().and_then(pid)
}
pub fn decode(p: &Pid, data: &[u8]) -> Option<f64> {
    if data.len() < p.len { return None; }
    let v = (p.f)(&data[..p.len]);
    Some((v * 100.0).round() / 100.0)
}

/* ---------- what the adapter says ---------- */

/// One answer from the adapter as lines of hex (spaces removed), or why there's none.
#[derive(Debug, PartialEq)]
pub enum Answer { Lines(Vec<String>), NoData }

/// Cleans a raw answer (everything before the `>` prompt): drops the echo, `SEARCHING...`, `BUS INIT: ...OK`; turns
/// the adapter's error words into reasons.
pub fn answer(cmd: &str, raw: &str) -> Result<Answer, String> {
    let mut lines = vec![];
    for l in raw.split(['\r', '\n']) {
        let l = l.trim().trim_end_matches('>').trim();
        if l.is_empty() || l.eq_ignore_ascii_case(cmd) || l.starts_with("SEARCHING") || (l.starts_with("BUS INIT") && l.ends_with("OK")) { continue; }
        let u = l.to_ascii_uppercase();
        if u == "NO DATA" { return Ok(Answer::NoData); }
        if u == "?" { return Err(format!("the adapter didn't understand {cmd}")); }
        if u.contains("UNABLE TO CONNECT") { return Err("the adapter can't reach the car (is the ignition on?)".into()); }
        if u.contains("ERROR") || u == "STOPPED" || u.contains("BUFFER FULL") || u.contains("LV RESET") || u.contains("ACT ALERT") {
            return Err(format!("the adapter said {:?}", crate::text::clean(l, 60)));
        }
        lines.push(l.replace(' ', ""));
    }
    Ok(Answer::Lines(lines))
}

fn hex_bytes(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 || s.is_empty() || !s.bytes().all(|b| b.is_ascii_hexdigit()) { return None; }
    Some((0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect())
}

/// The frames in an answer: one per line, and CAN multi-frame answers (ISO 15765-2) put back together. With headers
/// off an ELM327 prints those as a byte count (`014`) and then numbered lines (`0:…`, `1:…`).
pub fn frames(lines: &[String]) -> Vec<Vec<u8>> {
    let mut out = vec![];
    let mut i = 0;
    while i < lines.len() {
        let l = &lines[i];
        let is_len = l.len() == 3 && l.bytes().all(|b| b.is_ascii_hexdigit());
        if is_len && lines.get(i + 1).map_or(false, |n| n.starts_with("0:")) {
            let total = usize::from_str_radix(l, 16).unwrap_or(0);
            let mut data = vec![];
            i += 1;
            while i < lines.len() {
                let Some((n, rest)) = lines[i].split_once(':') else { break };
                if n.is_empty() || !n.bytes().all(|b| b.is_ascii_hexdigit()) { break; }
                data.extend(hex_bytes(rest).unwrap_or_default());
                i += 1;
            }
            data.truncate(total);
            out.push(data);
            continue;
        }
        if let Some(b) = hex_bytes(l) { out.push(b); }
        i += 1;
    }
    out
}

/// The data bytes of the first frame answering `mode` (`0x41` for mode 01) and `pid`.
pub fn data_for(frames: &[Vec<u8>], mode: u8, pid: u8) -> Option<Vec<u8>> {
    frames.iter().find(|f| f.len() >= 2 && f[0] == mode && f[1] == pid).map(|f| f[2..].to_vec())
}

/// Which mode 01 PIDs the car reports, from the answers to `0100`, `0120`, … (each a bitmask of the next 32 PIDs).
pub fn supported(base: u8, frames: &[Vec<u8>]) -> BTreeSet<u8> {
    let mut s = BTreeSet::new();
    for f in frames.iter().filter(|f| f.len() >= 6 && f[0] == 0x41 && f[1] == base) {
        // checked_add: a base past 0xDF names PIDs beyond 0xFF, which don't exist (and a panic here would cross into
        // the phone apps, which treat it as a crash).
        for i in 0..32u8 { if f[2 + (i / 8) as usize] & (0x80 >> (i % 8)) != 0 { if let Some(p) = base.checked_add(i + 1) { s.insert(p); } } }
    }
    s
}

/// A trouble code from its two bytes: `01 33` → `P0133`.
pub fn dtc(a: u8, b: u8) -> String {
    let letter = ['P', 'C', 'B', 'U'][(a >> 6) as usize];
    format!("{letter}{}{:X}{:X}{:X}", (a >> 4) & 0x03, a & 0x0F, b >> 4, b & 0x0F)
}

/// Codes from a mode 03 / 07 / 0A answer (`0x43`, `0x47`, `0x4A`). CAN answers start with a count, so their data has
/// an odd length; older protocols send pairs padded with `0000`.
pub fn dtcs(resp_mode: u8, frames: &[Vec<u8>]) -> Vec<String> {
    let mut out = vec![];
    for f in frames.iter().filter(|f| f.first() == Some(&resp_mode)) {
        let d = &f[1..];
        let (count, pairs) = if d.len() % 2 == 1 { (Some(d[0] as usize), &d[1..]) } else { (None, d) };
        for (n, p) in pairs.chunks_exact(2).enumerate() {
            if count.map_or(false, |c| n >= c) { break; }
            if p[0] == 0 && p[1] == 0 { continue; }
            let c = dtc(p[0], p[1]);
            if !out.contains(&c) { out.push(c); }
        }
    }
    out
}

/// The VIN from a mode 09 PID 02 answer: CAN sends one message (a count byte, then 17 characters); older protocols
/// send five numbered frames of four bytes.
pub fn vin(frames: &[Vec<u8>]) -> Option<String> {
    let mut parts: Vec<&Vec<u8>> = frames.iter().filter(|f| f.len() >= 3 && f[0] == 0x49 && f[1] == 0x02).collect();
    let bytes: Vec<u8> = if parts.iter().any(|f| f.len() > 7) {
        parts.iter().find(|f| f.len() > 7).map(|f| f[3..].to_vec())?
    } else {
        parts.sort_by_key(|f| f[2]);
        parts.iter().flat_map(|f| f[3..].to_vec()).collect()
    };
    let s: String = bytes.iter().filter(|b| b.is_ascii_alphanumeric()).map(|b| *b as char).collect();
    let v = s.get(s.len().saturating_sub(17)..)?.to_string();
    (v.len() == 17 && !v.contains(['I', 'O', 'Q'])).then_some(v)
}

pub fn protocol_name(dpn: &str) -> &'static str {
    match dpn.trim().trim_start_matches('A') {
        "1" => "SAE J1850 PWM", "2" => "SAE J1850 VPW", "3" => "ISO 9141-2", "4" => "ISO 14230-4 KWP (5 baud init)", "5" => "ISO 14230-4 KWP (fast init)",
        "6" => "ISO 15765-4 CAN (11 bit ID, 500 kbaud)", "7" => "ISO 15765-4 CAN (29 bit ID, 500 kbaud)", "8" => "ISO 15765-4 CAN (11 bit ID, 250 kbaud)",
        "9" => "ISO 15765-4 CAN (29 bit ID, 250 kbaud)", "A" => "SAE J1939 CAN", _ => "unknown",
    }
}

/// The standard (SAE J2012 generic) meaning of common codes. Codes not here get no meaning: the node never guesses,
/// and manufacturer codes (P1xxx, …) mean different things in different cars.
pub fn meaning(code: &str) -> Option<&'static str> {
    if let Some(n) = code.strip_prefix("P030").and_then(|d| d.parse::<u8>().ok()).filter(|n| (1..=8).contains(n)) {
        return Some(["", "Cylinder 1 misfire detected", "Cylinder 2 misfire detected", "Cylinder 3 misfire detected", "Cylinder 4 misfire detected",
            "Cylinder 5 misfire detected", "Cylinder 6 misfire detected", "Cylinder 7 misfire detected", "Cylinder 8 misfire detected"][n as usize]);
    }
    if let Some(n) = code.strip_prefix("P020").and_then(|d| d.parse::<u8>().ok()).filter(|n| (1..=8).contains(n)) {
        return Some(["", "Injector circuit malfunction, cylinder 1", "Injector circuit malfunction, cylinder 2", "Injector circuit malfunction, cylinder 3",
            "Injector circuit malfunction, cylinder 4", "Injector circuit malfunction, cylinder 5", "Injector circuit malfunction, cylinder 6",
            "Injector circuit malfunction, cylinder 7", "Injector circuit malfunction, cylinder 8"][n as usize]);
    }
    Some(match code {
        "P0010" => "Intake camshaft position actuator circuit (bank 1)",
        "P0011" => "Intake camshaft position timing over-advanced or system performance (bank 1)",
        "P0016" => "Crankshaft position / camshaft position correlation (bank 1, sensor A)",
        "P0087" => "Fuel rail / system pressure too low",
        "P0100" => "Mass or volume air flow circuit malfunction",
        "P0101" => "Mass or volume air flow circuit range/performance problem",
        "P0102" => "Mass or volume air flow circuit low input",
        "P0103" => "Mass or volume air flow circuit high input",
        "P0106" => "Manifold absolute pressure / barometric pressure circuit range/performance problem",
        "P0107" => "Manifold absolute pressure / barometric pressure circuit low input",
        "P0108" => "Manifold absolute pressure / barometric pressure circuit high input",
        "P0110" => "Intake air temperature circuit malfunction",
        "P0112" => "Intake air temperature circuit low input",
        "P0113" => "Intake air temperature circuit high input",
        "P0115" => "Engine coolant temperature circuit malfunction",
        "P0116" => "Engine coolant temperature circuit range/performance problem",
        "P0117" => "Engine coolant temperature circuit low input",
        "P0118" => "Engine coolant temperature circuit high input",
        "P0120" => "Throttle / pedal position sensor A circuit malfunction",
        "P0121" => "Throttle / pedal position sensor A circuit range/performance problem",
        "P0122" => "Throttle / pedal position sensor A circuit low input",
        "P0123" => "Throttle / pedal position sensor A circuit high input",
        "P0125" => "Insufficient coolant temperature for closed loop fuel control",
        "P0128" => "Coolant thermostat (coolant temperature below thermostat regulating temperature)",
        "P0130" => "O2 sensor circuit malfunction (bank 1, sensor 1)",
        "P0131" => "O2 sensor circuit low voltage (bank 1, sensor 1)",
        "P0132" => "O2 sensor circuit high voltage (bank 1, sensor 1)",
        "P0133" => "O2 sensor circuit slow response (bank 1, sensor 1)",
        "P0134" => "O2 sensor circuit no activity detected (bank 1, sensor 1)",
        "P0135" => "O2 sensor heater circuit malfunction (bank 1, sensor 1)",
        "P0136" => "O2 sensor circuit malfunction (bank 1, sensor 2)",
        "P0137" => "O2 sensor circuit low voltage (bank 1, sensor 2)",
        "P0138" => "O2 sensor circuit high voltage (bank 1, sensor 2)",
        "P0140" => "O2 sensor circuit no activity detected (bank 1, sensor 2)",
        "P0141" => "O2 sensor heater circuit malfunction (bank 1, sensor 2)",
        "P0150" => "O2 sensor circuit malfunction (bank 2, sensor 1)",
        "P0155" => "O2 sensor heater circuit malfunction (bank 2, sensor 1)",
        "P0171" => "System too lean (bank 1)",
        "P0172" => "System too rich (bank 1)",
        "P0174" => "System too lean (bank 2)",
        "P0175" => "System too rich (bank 2)",
        "P0191" => "Fuel rail pressure sensor circuit range/performance",
        "P0200" => "Injector circuit malfunction",
        "P0217" => "Engine over temperature condition",
        "P0230" => "Fuel pump primary circuit malfunction",
        "P0234" => "Turbocharger / supercharger overboost condition",
        "P0299" => "Turbocharger / supercharger underboost",
        "P0300" => "Random / multiple cylinder misfire detected",
        "P0325" => "Knock sensor 1 circuit malfunction (bank 1 or single sensor)",
        "P0335" => "Crankshaft position sensor A circuit malfunction",
        "P0336" => "Crankshaft position sensor A circuit range/performance",
        "P0340" => "Camshaft position sensor circuit malfunction",
        "P0380" => "Glow plug / heater circuit A malfunction",
        "P0400" => "Exhaust gas recirculation flow malfunction",
        "P0401" => "Exhaust gas recirculation flow insufficient detected",
        "P0402" => "Exhaust gas recirculation flow excessive detected",
        "P0403" => "Exhaust gas recirculation circuit malfunction",
        "P0411" => "Secondary air injection system incorrect flow detected",
        "P0420" => "Catalyst system efficiency below threshold (bank 1)",
        "P0430" => "Catalyst system efficiency below threshold (bank 2)",
        "P0440" => "Evaporative emission control system malfunction",
        "P0441" => "Evaporative emission control system incorrect purge flow",
        "P0442" => "Evaporative emission control system leak detected (small leak)",
        "P0443" => "Evaporative emission control system purge control valve circuit malfunction",
        "P0446" => "Evaporative emission control system vent control circuit malfunction",
        "P0455" => "Evaporative emission control system leak detected (gross leak)",
        "P0456" => "Evaporative emission control system leak detected (very small leak)",
        "P0500" => "Vehicle speed sensor malfunction",
        "P0505" => "Idle control system malfunction",
        "P0506" => "Idle control system RPM lower than expected",
        "P0507" => "Idle control system RPM higher than expected",
        "P0560" => "System voltage malfunction",
        "P0562" => "System voltage low",
        "P0563" => "System voltage high",
        "P0600" => "Serial communication link malfunction",
        "P0601" => "Internal control module memory check sum error",
        "P0700" => "Transmission control system malfunction",
        "P0705" => "Transmission range sensor circuit malfunction (PRNDL input)",
        "P0715" => "Input / turbine speed sensor circuit malfunction",
        "P0720" => "Output speed sensor circuit malfunction",
        "P0740" => "Torque converter clutch circuit malfunction",
        "P0750" => "Shift solenoid A malfunction",
        "U0100" => "Lost communication with ECM/PCM A",
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lines(s: &str) -> Vec<String> { match answer("X", s).unwrap() { Answer::Lines(l) => l, _ => panic!() } }

    #[test]
    fn formulas() {
        let d = |code: u8, b: &[u8]| decode(pid(code).unwrap(), b).unwrap();
        assert_eq!(d(0x0C, &[0x1A, 0xF8]), 1726.0); // (26·256 + 248) / 4
        assert_eq!(d(0x0D, &[0x32]), 50.0);
        assert_eq!(d(0x05, &[0x7B]), 83.0); // 123 − 40
        assert_eq!(d(0x0F, &[0x3C]), 20.0);
        assert_eq!(d(0x10, &[0x01, 0x90]), 4.0); // 400 / 100 g/s
        assert_eq!(d(0x11, &[0xFF]), 100.0);
        assert_eq!(d(0x04, &[0x80]), 50.2);
        assert_eq!(d(0x2F, &[0x40]), 25.1);
        assert_eq!(d(0x42, &[0x36, 0xB0]), 14.0); // 14 000 mV
        assert_eq!(d(0x1F, &[0x01, 0x2C]), 300.0);
        assert!(decode(pid(0x0C).unwrap(), &[0x1A]).is_none());
        assert_eq!(pid_arg("rpm").unwrap().code, 0x0C);
        assert_eq!(pid_arg("0x0d").unwrap().code, 0x0D);
        assert_eq!(pid_arg("010C").unwrap().code, 0x0C);
        assert!(pid_arg("ATZ").is_none() && pid_arg("0C;ATZ").is_none());
    }

    #[test]
    fn real_adapter_answers() {
        // As an ELM327 v1.5 prints them with ATS0/ATH0, after a protocol search.
        assert_eq!(frames(&lines("SEARCHING...\r410C1AF8\r\r>")), vec![vec![0x41, 0x0C, 0x1A, 0xF8]]);
        // Spaces left on by a clone that ignores ATS0.
        assert_eq!(frames(&lines("41 0D 32 \r\r>")), vec![vec![0x41, 0x0D, 0x32]]);
        assert_eq!(answer("010C", "NO DATA\r\r>").unwrap(), Answer::NoData);
        assert!(answer("010C", "UNABLE TO CONNECT\r\r>").unwrap_err().contains("ignition"));
        assert!(answer("010C", "CAN ERROR\r\r>").is_err());
        assert!(answer("01ZZ", "?\r\r>").is_err());
        // Two ECUs answering 0100 (engine and gearbox): both masks count.
        let f = frames(&lines("4100BE3FA813\r410098180001\r\r>"));
        let s = supported(0x00, &f);
        assert!(s.contains(&0x0C) && s.contains(&0x0D) && s.contains(&0x05) && s.contains(&0x20) && !s.contains(&0x02));
        // A base near the end never overflows: only PIDs up to 0xFF.
        assert_eq!(supported(0xE0, &[vec![0x41, 0xE0, 0xFF, 0xFF, 0xFF, 0xFF]]).len(), 31);
    }

    #[test]
    fn vin_over_can_and_older_protocols() {
        // CAN, multi-frame (ISO 15765-2): 20 bytes in three numbered lines.
        let f = frames(&lines("014\r0:490201314434\r1:47503030523535\r2:42313233343536\r\r>"));
        assert_eq!(vin(&f).as_deref(), Some("1D4GP00R55B123456"));
        // ISO 9141-2: five frames of four bytes, numbered 1 to 5 (a stray space, as some clones print).
        let f = frames(&lines("49020100000031\r49020244344750\r490203303052 35\r49020435423132\r49020533343536\r\r>"));
        assert_eq!(f.len(), 5);
        assert_eq!(vin(&f).as_deref(), Some("1D4GP00R55B123456"));
        // A VIN with I, O or Q isn't one.
        assert_eq!(vin(&frames(&lines("014\r0:4902014F4434\r1:47503030523535\r2:42313233343536\r>"))), None);
    }

    #[test]
    fn trouble_codes() {
        assert_eq!(dtc(0x01, 0x33), "P0133");
        assert_eq!(dtc(0x41, 0x23), "C0123");
        assert_eq!(dtc(0x93, 0x00), "B1300");
        assert_eq!(dtc(0xC1, 0x00), "U0100");
        // CAN: a count, then pairs.
        assert_eq!(dtcs(0x43, &frames(&lines("430201330420\r>"))), vec!["P0133", "P0420"]);
        assert_eq!(dtcs(0x43, &frames(&lines("4300\r>"))), Vec::<String>::new());
        // Older protocols: three pairs a line, padded.
        assert_eq!(dtcs(0x43, &frames(&lines("43030000000000\r>"))), vec!["P0300"]);
        // Many codes over CAN arrive as a multi-frame answer.
        assert_eq!(dtcs(0x43, &frames(&lines("00A\r0:430401330301\r1:02010171000000\r>"))), vec!["P0133", "P0301", "P0201", "P0171"]);
        assert_eq!(meaning("P0420"), Some("Catalyst system efficiency below threshold (bank 1)"));
        assert_eq!(meaning("P0304"), Some("Cylinder 4 misfire detected"));
        assert_eq!(meaning("P1234"), None); // manufacturer-specific: never guessed
        assert_eq!(meaning("P0309"), None);
    }
}
