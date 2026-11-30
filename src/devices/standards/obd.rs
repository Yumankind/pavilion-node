//! OBD-II through an ELM327-type adapter (DEVICES.md §4c): the node talks to the adapter; agents ask for values by
//! name and get numbers, codes and their standard meanings. Agents never send `AT` commands or raw OBD requests: the
//! only things sent to an adapter are the fixed set-up below and the requests built here from typed arguments.
//!
//! Transports: a serial port (USB, or Bluetooth Classic once paired, which shows up as `/dev/cu.*` or a COM port),
//! BLE (the common serial-over-GATT services FFF0, FFE0 and 18F0), and Wi-Fi (TCP, usually `192.168.0.10:35000`).
//!
//! Set-up: `ATZ` (reset), `ATE0` (no echo), `ATL0` (no line feeds), `ATS0` (no spaces), `ATH0` (no headers),
//! `ATSP0` (find the car's protocol by itself), then `ATDPN` / `ATDP` once the car has answered.
use super::super::envelope::External;
use super::super::BoxFut;
use serde_json::{json, Map, Value};
use std::collections::BTreeSet;
use std::time::Duration;

/// The values, formulas and answer parsing are shared with the phone apps (node/standards).
pub use pavilion_standards::obd::*;

/// The adoption's `allow.pids`: `"standard"` (or `["standard"]`) is every PID above; otherwise only those listed.
pub fn allowed(ext: &External) -> Result<BTreeSet<u8>, String> {
    let all = || PIDS.iter().map(|p| p.code).collect();
    match &ext.allow.pids {
        Value::String(s) if s == "standard" || s == "all" => Ok(all()),
        Value::Array(a) if a.iter().any(|x| x == "standard" || x == "all") => Ok(all()),
        Value::Array(a) => a.iter().map(|x| x.as_str().and_then(pid_arg).map(|p| p.code).ok_or_else(|| format!("the adoption of {} lists {x}, which isn't an OBD-II value the node knows", ext.id))).collect(),
        Value::Null => Err(format!("the adoption of {} doesn't list which values agents may read (allow.pids)", ext.id)),
        _ => Err(format!("allow.pids of {} should be \"standard\" or a list", ext.id)),
    }
}

/// Typed `pids` from an agent: up to `max`, each known and allowed by the adoption.
pub fn pids_arg(v: &Value, ext: &External, max: usize) -> Result<Vec<u8>, String> {
    let ok = allowed(ext)?;
    let a = v.as_array().filter(|a| !a.is_empty() && a.len() <= max).ok_or_else(|| format!("pids must be a list of 1 to {max} values"))?;
    let mut out = vec![];
    for x in a {
        let s = x.as_str().ok_or("each pid is a string: a name like \"rpm\" or a PID like \"0C\"")?;
        let p = pid_arg(s).ok_or_else(|| format!("{s:?} isn't an OBD-II value the node knows ({})", PIDS.iter().map(|p| p.name).collect::<Vec<_>>().join(", ")))?;
        if !ok.contains(&p.code) { return Err(format!("{} isn't a value the adoption of {} allows", p.name, ext.id)); }
        if !out.contains(&p.code) { out.push(p.code); }
    }
    Ok(out)
}

/* ---------- talking to the adapter ---------- */

/// One command out, everything up to the `>` prompt back.
pub trait Io: Send {
    fn exchange<'a>(&'a mut self, cmd: &'a str, timeout: Duration) -> BoxFut<'a, Result<String, String>>;
}

/// Any byte stream: TCP (Wi-Fi adapters), and the simulators in tests.
pub struct StreamIo<S>(pub S);
impl<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send> Io for StreamIo<S> {
    fn exchange<'a>(&'a mut self, cmd: &'a str, timeout: Duration) -> BoxFut<'a, Result<String, String>> {
        Box::pin(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            self.0.write_all(format!("{cmd}\r").as_bytes()).await.map_err(|e| format!("the adapter: {e}"))?;
            let mut out = vec![];
            let read = async {
                let mut buf = [0u8; 512];
                loop {
                    let n = self.0.read(&mut buf).await.map_err(|e| format!("the adapter: {e}"))?;
                    if n == 0 { return Err("the adapter closed the connection".to_string()); }
                    out.extend_from_slice(&buf[..n]);
                    if out.contains(&b'>') || out.len() > 16 * 1024 { return Ok(()); }
                }
            };
            tokio::time::timeout(timeout, read).await.map_err(|_| format!("the adapter didn't answer {cmd} within {} s", timeout.as_secs()))??;
            Ok(String::from_utf8_lossy(&out).to_string())
        })
    }
}

/// A serial port (USB adapters, and Bluetooth Classic ones once paired). Blocking reads run on a blocking thread.
pub struct SerialIo { port: Option<Box<dyn serialport::SerialPort>> }
impl SerialIo {
    /// `/dev/cu.OBDII`, `/dev/ttyUSB0` or `COM5`, optionally `@115200` (38400 by default, the ELM327 default).
    pub fn open(address: &str) -> Result<SerialIo, String> {
        let (path, baud) = match address.rsplit_once('@') { Some((p, b)) => (p, b.parse::<u32>().map_err(|_| "the baud rate isn't a number")?), None => (address, 38_400) };
        let ok = path.starts_with("/dev/cu.") || path.starts_with("/dev/tty") || (path.len() <= 6 && path.to_ascii_uppercase().starts_with("COM") && path[3..].bytes().all(|b| b.is_ascii_digit()) && path.len() > 3);
        if !ok || path.contains("..") { return Err(format!("{path:?} isn't a serial port")); }
        let port = serialport::new(path, baud).timeout(Duration::from_millis(200)).open().map_err(|e| format!("can't open {path}: {e}"))?;
        Ok(SerialIo { port: Some(port) })
    }
}
impl Io for SerialIo {
    fn exchange<'a>(&'a mut self, cmd: &'a str, timeout: Duration) -> BoxFut<'a, Result<String, String>> {
        Box::pin(async move {
            let mut port = self.port.take().ok_or("the serial port is gone")?;
            let cmd = cmd.to_string();
            let (port, r) = tokio::task::spawn_blocking(move || {
                let r = (|| {
                    port.write_all(format!("{cmd}\r").as_bytes()).map_err(|e| format!("the adapter: {e}"))?;
                    let end = std::time::Instant::now() + timeout;
                    let mut out = vec![];
                    let mut buf = [0u8; 256];
                    while std::time::Instant::now() < end {
                        match port.read(&mut buf) {
                            Ok(n) => { out.extend_from_slice(&buf[..n]); if out.contains(&b'>') { return Ok(String::from_utf8_lossy(&out).to_string()); } }
                            Err(e) if e.kind() == std::io::ErrorKind::TimedOut => {}
                            Err(e) => return Err(format!("the adapter: {e}")),
                        }
                    }
                    Err(format!("the adapter didn't answer {cmd} within {} s", timeout.as_secs()))
                })();
                (port, r)
            }).await.map_err(|e| e.to_string())?;
            self.port = Some(port);
            r
        })
    }
}

#[cfg(any(target_os = "macos", windows))]
pub mod ble_io {
    //! BLE adapters: most cheap ones are a serial line over GATT: write commands to one characteristic, answers come
    //! as notifications on another. Known pairs: FFF0 (notify FFF1, write FFF2), FFE0 (FFE1 both), 18F0 (notify
    //! 2AF0, write 2AF1).
    use super::{BoxFut, Duration, External, Io};
    use btleplug::api::{Central, CharPropFlags, Characteristic, Manager as _, Peripheral as _, ScanFilter, ValueNotification, WriteType};
    use btleplug::platform::{Manager, Peripheral};
    use futures_util::{Stream, StreamExt};
    use std::pin::Pin;

    const PAIRS: &[(&str, &str, &str)] = &[("fff0", "fff1", "fff2"), ("ffe0", "ffe1", "ffe1"), ("18f0", "2af0", "2af1")];
    fn short(u: &uuid::Uuid) -> String { u.to_string()[4..8].to_string() }

    pub struct BleIo { p: Peripheral, notify: Characteristic, write: Characteristic, stream: Pin<Box<dyn Stream<Item = ValueNotification> + Send>> }

    impl BleIo {
        pub async fn open(e: &External) -> Result<BleIo, String> {
            let m = Manager::new().await.map_err(|e| format!("Bluetooth: {e}"))?;
            let a = m.adapters().await.map_err(|e| format!("Bluetooth: {e}"))?.into_iter().next().ok_or("this computer has no Bluetooth adapter")?;
            a.start_scan(ScanFilter::default()).await.map_err(|e| format!("Bluetooth: {e}"))?;
            let mut found = None;
            for _ in 0..16 {
                tokio::time::sleep(Duration::from_millis(500)).await;
                if let Some(p) = a.peripherals().await.map_err(|e| e.to_string())?.into_iter().find(|p| p.id().to_string().eq_ignore_ascii_case(e.address.trim()) || p.address().to_string().eq_ignore_ascii_case(e.address.trim())) { found = Some(p); break; }
            }
            let _ = a.stop_scan().await;
            let p = found.ok_or_else(|| format!("the adapter {} isn't in range (looked for 8 s)", e.id))?;
            if !p.is_connected().await.unwrap_or(false) { tokio::time::timeout(Duration::from_secs(10), p.connect()).await.map_err(|_| "the adapter didn't accept a connection".to_string())?.map_err(|e| e.to_string())?; }
            tokio::time::timeout(Duration::from_secs(10), p.discover_services()).await.map_err(|_| "discovering the adapter's services timed out".to_string())?.map_err(|e| e.to_string())?;
            let chars = p.characteristics();
            let find = |svc: &str, c: &str| chars.iter().find(|x| short(&x.service_uuid) == svc && short(&x.uuid) == c).cloned();
            let (notify, write) = PAIRS.iter().find_map(|(s, n, w)| Some((find(s, n)?, find(s, w)?)))
                .ok_or("the adapter has none of the known OBD serial services (FFF0, FFE0, 18F0)")?;
            if !notify.properties.intersects(CharPropFlags::NOTIFY | CharPropFlags::INDICATE) { return Err("the adapter's answer characteristic can't notify".into()); }
            let stream = p.notifications().await.map_err(|e| e.to_string())?;
            p.subscribe(&notify).await.map_err(|e| e.to_string())?;
            Ok(BleIo { p, notify, write, stream })
        }
    }

    /// The adapter is let go when the action ends.
    impl Drop for BleIo {
        fn drop(&mut self) {
            let (p, n) = (self.p.clone(), self.notify.clone());
            tokio::spawn(async move { let _ = p.unsubscribe(&n).await; let _ = p.disconnect().await; });
        }
    }

    impl Io for BleIo {
        fn exchange<'a>(&'a mut self, cmd: &'a str, timeout: Duration) -> BoxFut<'a, Result<String, String>> {
            Box::pin(async move {
                let wt = if self.write.properties.contains(CharPropFlags::WRITE_WITHOUT_RESPONSE) { WriteType::WithoutResponse } else { WriteType::WithResponse };
                for chunk in format!("{cmd}\r").as_bytes().chunks(20) { self.p.write(&self.write, chunk, wt).await.map_err(|e| format!("the adapter: {e}"))?; }
                let mut out = vec![];
                let end = tokio::time::Instant::now() + timeout;
                while !out.contains(&b'>') && out.len() < 16 * 1024 {
                    match tokio::time::timeout_at(end, self.stream.next()).await {
                        Ok(Some(n)) if n.uuid == self.notify.uuid => out.extend_from_slice(&n.value),
                        Ok(Some(_)) => {}
                        Ok(None) => return Err("the adapter disconnected".into()),
                        Err(_) => return Err(format!("the adapter didn't answer {cmd} within {} s", timeout.as_secs())),
                    }
                }
                Ok(String::from_utf8_lossy(&out).to_string())
            })
        }
    }
}

/// A set-up adapter, talking to one car.
pub struct Elm { io: Box<dyn Io>, pub adapter: String, pub protocol: String }

const SHORT: Duration = Duration::from_secs(3);
/// The first request after `ATSP0` makes the adapter try each protocol in turn.
const SEARCH: Duration = Duration::from_secs(15);

impl Elm {
    /// Opens the adopted adapter by its transport.
    pub async fn open(e: &External) -> Result<Elm, String> {
        let t = e.transport.as_deref().unwrap_or(if e.address.starts_with("/dev/") || e.address.to_ascii_uppercase().starts_with("COM") { "usb" } else { "wifi" });
        let io: Box<dyn Io> = match t {
            "wifi" => {
                let a = super::net::parse_addr(&e.address, &["tcp"], "tcp", |_| 35000)?;
                let addr = super::net::resolve(&a.host, a.port).await?;
                let s = tokio::time::timeout(Duration::from_secs(5), tokio::net::TcpStream::connect(addr)).await
                    .map_err(|_| format!("the adapter at {addr} didn't answer (is this computer on its Wi-Fi?)"))?.map_err(|err| format!("can't reach the adapter at {addr}: {err}"))?;
                let _ = s.set_nodelay(true);
                Box::new(StreamIo(s))
            }
            "usb" | "classic" => { let a = e.address.clone(); Box::new(tokio::task::spawn_blocking(move || SerialIo::open(&a)).await.map_err(|e| e.to_string())??) }
            #[cfg(any(target_os = "macos", windows))]
            "ble" => Box::new(ble_io::BleIo::open(e).await?),
            other => return Err(format!("{other} isn't an OBD-II adapter transport this computer can use")),
        };
        Elm::init(io).await
    }

    /// The fixed set-up. Nothing an agent sends ever reaches the adapter as a command.
    pub async fn init(mut io: Box<dyn Io>) -> Result<Elm, String> {
        let z = io.exchange("ATZ", Duration::from_secs(5)).await?;
        let adapter = z.split(['\r', '\n']).map(|l| l.trim().trim_end_matches('>').trim()).find(|l| l.to_ascii_uppercase().contains("ELM327"))
            .map(|l| super::net::clean(l, 40)).ok_or("the device didn't say it's an ELM327 adapter")?;
        for c in ["ATE0", "ATL0", "ATS0", "ATH0", "ATSP0"] {
            let r = io.exchange(c, SHORT).await?;
            if !r.to_ascii_uppercase().contains("OK") { return Err(format!("the adapter refused {c}")); }
        }
        let mut elm = Elm { io, adapter, protocol: String::new() };
        // Wakes the car's computer and settles the protocol.
        match elm.raw("0100", SEARCH).await? {
            Answer::NoData => return Err("the car didn't answer (is the ignition on?)".into()),
            Answer::Lines(_) => {}
        }
        let dpn = elm.io.exchange("ATDPN", SHORT).await.unwrap_or_default();
        let dpn = dpn.split(['\r', '\n']).map(|l| l.trim().trim_end_matches('>').trim()).find(|l| !l.is_empty() && l.len() <= 3).unwrap_or("").to_string();
        elm.protocol = protocol_name(&dpn).to_string();
        Ok(elm)
    }

    async fn raw(&mut self, cmd: &str, timeout: Duration) -> Result<Answer, String> { answer(cmd, &self.io.exchange(cmd, timeout).await?) }
    async fn frames(&mut self, cmd: &str) -> Result<Vec<Vec<u8>>, String> {
        Ok(match self.raw(cmd, SHORT).await? { Answer::NoData => vec![], Answer::Lines(l) => frames(&l) })
    }

    /// Mode 01 values, by PID. A PID the car doesn't report is None.
    pub async fn values(&mut self, pids: &[u8]) -> Result<Vec<(u8, Option<f64>)>, String> {
        let mut out = vec![];
        for &p in pids {
            let f = self.frames(&format!("01{p:02X}")).await?;
            out.push((p, data_for(&f, 0x41, p).and_then(|d| pid(p).and_then(|x| decode(x, &d)))));
        }
        Ok(out)
    }
    pub async fn supported(&mut self) -> Result<BTreeSet<u8>, String> {
        let mut all = BTreeSet::new();
        let mut base = 0u8;
        loop {
            let s = supported(base, &self.frames(&format!("01{base:02X}")).await?);
            let more = s.contains(&(base + 0x20));
            all.extend(s);
            if !more || base >= 0xA0 { break; }
            base += 0x20;
        }
        Ok(all)
    }
    pub async fn vin(&mut self) -> Result<Option<String>, String> { Ok(vin(&self.frames("0902").await?)) }
    pub async fn codes(&mut self, mode: u8) -> Result<Vec<String>, String> { Ok(dtcs(mode + 0x40, &self.frames(&format!("{mode:02X}")).await?)) }
    /// Mode 02, frame 0: the code that stored the freeze frame and the values in it (only allowed PIDs).
    pub async fn freeze_frame(&mut self, allowed: &BTreeSet<u8>) -> Result<Option<Value>, String> {
        let f = self.frames("020200").await?;
        let Some(d) = data_for(&f, 0x42, 0x02).filter(|d| d.len() >= 3 && (d[1] != 0 || d[2] != 0)) else { return Ok(None) };
        let mut values = Map::new();
        for p in [0x04, 0x05, 0x0B, 0x0C, 0x0D, 0x0F, 0x11, 0x06, 0x07].into_iter().filter(|p| allowed.contains(p)) {
            let fr = self.frames(&format!("02{p:02X}00")).await?;
            if let Some(v) = data_for(&fr, 0x42, p).filter(|d| d.len() > 1).and_then(|d| pid(p).and_then(|x| decode(x, &d[1..]))) {
                let x = pid(p).unwrap();
                values.insert(x.name.into(), json!({ "value": v, "unit": x.unit }));
            }
        }
        Ok(Some(json!({ "code": dtc(d[1], d[2]), "values": values })))
    }
    /// The car's speed now. None if the car doesn't say.
    pub async fn speed(&mut self) -> Result<Option<f64>, String> { Ok(self.values(&[SPEED]).await?[0].1) }
    /// Mode 04. The caller has checked the speed just before.
    async fn clear(&mut self) -> Result<(), String> {
        let f = self.frames("04").await?;
        if f.iter().any(|x| x.first() == Some(&0x44)) { Ok(()) } else { Err("the car didn't confirm the codes were cleared".into()) }
    }
}

fn values_json(v: &[(u8, Option<f64>)]) -> Value {
    let mut m = Map::new();
    for (p, x) in v { let d = pid(*p).unwrap(); m.insert(d.name.into(), json!({ "value": x, "unit": d.unit })); }
    Value::Object(m)
}

/* ---------- the tools ---------- */

pub async fn info(mut elm: Elm, e: &External) -> Result<Value, String> {
    let ok = allowed(e)?;
    let vin = elm.vin().await?;
    let sup = elm.supported().await?;
    let status = elm.frames("0101").await?;
    let mil = data_for(&status, 0x41, 0x01).filter(|d| !d.is_empty()).map(|d| json!({ "check_engine_light": d[0] & 0x80 != 0, "codes_stored": d[0] & 0x7F }));
    let pids: Vec<&str> = PIDS.iter().filter(|p| sup.contains(&p.code) && ok.contains(&p.code)).map(|p| p.name).collect();
    Ok(json!({ "vin": vin, "protocol": elm.protocol, "adapter": elm.adapter, "pids": pids, "status": mil }))
}

pub async fn read(mut elm: Elm, pids: &[u8]) -> Result<Value, String> {
    let v = elm.values(pids).await?;
    Ok(json!({ "values": values_json(&v), "at": super::super::now() }))
}

pub async fn codes(mut elm: Elm, e: &External, which: &[String]) -> Result<Value, String> {
    let mut list = vec![];
    for w in which {
        let mode = match w.as_str() { "stored" => 0x03, "pending" => 0x07, "permanent" => 0x0A, _ => continue };
        for c in elm.codes(mode).await? { list.push(json!({ "code": c, "meaning": meaning(&c), "status": w })); }
    }
    let ff = if which.iter().any(|w| w == "stored") { elm.freeze_frame(&allowed(e).unwrap_or_default()).await? } else { None };
    let mut out = json!({ "codes": list });
    if let Some(f) = ff { out["freeze_frame"] = f; }
    Ok(out)
}

pub async fn monitor(mut elm: Elm, pids: &[u8], every_s: u32, seconds: u32) -> Result<Value, String> {
    let start = tokio::time::Instant::now();
    let end = start + Duration::from_secs(seconds as u64);
    let mut readings = vec![];
    let mut next = start;
    while tokio::time::Instant::now() < end && readings.len() < 300 {
        let v = elm.values(pids).await?;
        readings.push(json!({ "values": values_json(&v), "at": super::super::now() }));
        next += Duration::from_secs(every_s as u64);
        if next >= end { break; }
        tokio::time::sleep_until(next).await;
    }
    Ok(json!({ "readings": readings }))
}

/// Refused unless the car says it's standing still, read just before the request. Not knowing the speed is a refusal
/// too.
pub async fn standing_still(elm: &mut Elm) -> Result<(), String> {
    match elm.speed().await? {
        Some(s) if s > 0.0 => Err(format!("the car is moving ({s} km/h): fault codes are only cleared while it stands still")),
        Some(_) => Ok(()),
        None => Err("the car didn't report its speed, so the codes weren't cleared".into()),
    }
}

pub async fn clear_codes(mut elm: Elm) -> Result<Value, String> {
    standing_still(&mut elm).await?;
    elm.clear().await?;
    Ok(json!({ "done": true }))
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
    use std::sync::Arc;


    #[test]
    fn only_allowed_pids() {
        let mut e = External { id: "ext_car".into(), kind: "obd".into(), address: "192.168.0.10:35000".into(), ..Default::default() };
        assert!(pids_arg(&json!(["rpm"]), &e, 10).unwrap_err().contains("allow.pids"));
        e.allow.pids = json!(["speed", "0C"]);
        assert_eq!(pids_arg(&json!(["rpm", "0D", "speed"]), &e, 10).unwrap(), vec![0x0C, 0x0D]);
        assert!(pids_arg(&json!(["coolant_temp"]), &e, 10).unwrap_err().contains("allows"));
        assert!(pids_arg(&json!(["ATZ"]), &e, 10).is_err());
        assert!(pids_arg(&json!(["rpm", "speed"]), &e, 1).is_err());
        e.allow.pids = json!("standard");
        assert_eq!(pids_arg(&json!(["coolant_temp"]), &e, 10).unwrap(), vec![0x05]);
        e.allow.pids = json!(["warp_drive"]);
        assert!(allowed(&e).is_err());
    }

    /* ---------- an ELM327 simulator, over TCP ---------- */

    /// A car behind an ELM327 v1.5 on CAN 11/500: two stored codes (P0133, P0420), one pending (P0171), a freeze
    /// frame, a VIN over three CAN frames. `speed` is what PID 0D reads; clearing empties the codes.
    pub struct Car { pub speed: AtomicU8, pub cleared: AtomicBool, pub commands: std::sync::Mutex<Vec<String>> }
    impl Car { pub fn new(speed: u8) -> Arc<Car> { Arc::new(Car { speed: AtomicU8::new(speed), cleared: AtomicBool::new(false), commands: Default::default() }) } }

    fn reply(car: &Car, cmd: &str, echo: &mut bool, searched: &mut bool) -> String {
        let c = cmd.to_ascii_uppercase().replace(' ', "");
        let body = match c.as_str() {
            "ATZ" => { *echo = true; "\r\rELM327 v1.5".to_string() }
            "ATE0" => { *echo = false; "OK".into() }
            "ATL0" | "ATS0" | "ATH0" | "ATSP0" => "OK".into(),
            "ATDPN" => "A6".into(),
            "0100" => { let s = if *searched { "" } else { "SEARCHING...\r" }; *searched = true; format!("{s}4100BE3FA813") }
            "0101" => if car.cleared.load(Ordering::SeqCst) { "410100076100".into() } else { "410182076100".into() },
            "0120" => "4120A007B011".into(),
            "0140" => "4140FED00400".into(),
            "010C" => "410C1AF8".into(),
            "010D" => format!("410D{:02X}", car.speed.load(Ordering::SeqCst)),
            "0105" => "41057B".into(),
            "012F" => "412F40".into(),
            "0142" => "414236B0".into(),
            "015C" => "NO DATA".into(),
            "0902" => "014\r0:490201314434\r1:47503030523535\r2:42313233343536".into(),
            "03" => if car.cleared.load(Ordering::SeqCst) { "4300".into() } else { "430201330420".into() },
            "07" => if car.cleared.load(Ordering::SeqCst) { "4700".into() } else { "47010171".into() },
            "0A" => "4A00".into(),
            "020200" => if car.cleared.load(Ordering::SeqCst) { "4202000000".into() } else { "4202000133".into() },
            "020C00" => "420C001AF8".into(),
            "020D00" => "420D0000".into(),
            "020500" => "4205007B".into(),
            "04" => { car.cleared.store(true, Ordering::SeqCst); "44".into() }
            _ if c.starts_with("01") || c.starts_with("02") => "NO DATA".into(),
            _ => "?".into(),
        };
        format!("{}{body}\r\r>", if *echo { format!("{cmd}\r") } else { String::new() })
    }

    /// Serves one connection at a time on a local port; returns `127.0.0.1:port`.
    pub async fn simulator(car: Arc<Car>) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap().to_string();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = l.accept().await else { return };
                let car = car.clone();
                tokio::spawn(async move {
                    let (mut echo, mut searched, mut buf) = (true, false, String::new());
                    let mut b = [0u8; 256];
                    while let Ok(n) = s.read(&mut b).await {
                        if n == 0 { return; }
                        buf.push_str(&String::from_utf8_lossy(&b[..n]));
                        while let Some(i) = buf.find('\r') {
                            let cmd: String = buf.drain(..=i).collect();
                            let cmd = cmd.trim().to_string();
                            car.commands.lock().unwrap().push(cmd.clone());
                            let r = reply(&car, &cmd, &mut echo, &mut searched);
                            if s.write_all(r.as_bytes()).await.is_err() { return; }
                        }
                    }
                });
            }
        });
        addr
    }

    pub fn adapter(addr: &str, pids: Value) -> External {
        External { id: "ext_car".into(), name: "Car".into(), kind: "obd".into(), address: addr.into(), transport: Some("wifi".into()), allow: crate::devices::envelope::Allow { pids, ..Default::default() }, ..Default::default() }
    }

    #[tokio::test]
    async fn a_whole_session_with_the_simulator() {
        let car = Car::new(0);
        let e = adapter(&simulator(car.clone()).await, json!(["rpm", "speed", "coolant_temp", "fuel_level", "module_voltage", "oil_temp"]));
        let i = info(Elm::open(&e).await.unwrap(), &e).await.unwrap();
        assert_eq!(i["vin"], "1D4GP00R55B123456");
        assert_eq!(i["protocol"], "ISO 15765-4 CAN (11 bit ID, 500 kbaud)");
        assert_eq!(i["adapter"], "ELM327 v1.5");
        assert_eq!(i["status"], json!({ "check_engine_light": true, "codes_stored": 2 }));
        assert!(i["pids"].as_array().unwrap().contains(&json!("rpm")));
        let r = read(Elm::open(&e).await.unwrap(), &[0x0C, 0x0D, 0x05, 0x5C]).await.unwrap();
        assert_eq!(r["values"]["rpm"], json!({ "value": 1726.0, "unit": "rpm" }));
        assert_eq!(r["values"]["coolant_temp"]["value"], 83.0);
        assert_eq!(r["values"]["oil_temp"]["value"], Value::Null); // NO DATA: this car doesn't say
        let c = codes(Elm::open(&e).await.unwrap(), &e, &["stored".into(), "pending".into(), "permanent".into()]).await.unwrap();
        assert_eq!(c["codes"], json!([
            { "code": "P0133", "meaning": "O2 sensor circuit slow response (bank 1, sensor 1)", "status": "stored" },
            { "code": "P0420", "meaning": "Catalyst system efficiency below threshold (bank 1)", "status": "stored" },
            { "code": "P0171", "meaning": "System too lean (bank 1)", "status": "pending" }]));
        assert_eq!(c["freeze_frame"]["code"], "P0133");
        assert_eq!(c["freeze_frame"]["values"]["rpm"]["value"], 1726.0);
        assert!(c["freeze_frame"]["values"].get("engine_load").is_none()); // not allowed by the adoption
        let m = monitor(Elm::open(&e).await.unwrap(), &[0x0C, 0x0D], 1, 2).await.unwrap();
        assert_eq!(m["readings"].as_array().unwrap().len(), 2);
        // Only the fixed set-up and typed requests ever reached the adapter.
        let sent = car.commands.lock().unwrap().clone();
        assert!(sent.iter().all(|c| c.starts_with("AT") && ["ATZ", "ATE0", "ATL0", "ATS0", "ATH0", "ATSP0", "ATDPN"].contains(&c.as_str()) || c.bytes().all(|b| b.is_ascii_hexdigit())), "{sent:?}");
    }

    /// Against the independent `ELM327-emulator` (Python, `uv run --with ELM327-emulator elm -n 35001 -s car`):
    /// `ELM327_EMULATOR=127.0.0.1:35001 cargo test emulator -- --ignored --nocapture`.
    #[tokio::test]
    #[ignore = "needs ELM327-emulator running; set ELM327_EMULATOR=host:port"]
    async fn against_the_elm327_emulator() {
        let addr = std::env::var("ELM327_EMULATOR").expect("ELM327_EMULATOR=host:port");
        let e = adapter(&addr, json!("standard"));
        let i = info(Elm::open(&e).await.unwrap(), &e).await.unwrap();
        eprintln!("obd_info: {i}");
        assert_eq!(i["vin"].as_str().map(|v| v.len()), Some(17));
        assert!(i["protocol"].as_str().unwrap().contains("CAN"));
        let r = read(Elm::open(&e).await.unwrap(), &[0x0C, 0x0D, 0x05, 0x0F, 0x10, 0x11, 0x04, 0x2F, 0x42, 0x1F]).await.unwrap();
        eprintln!("obd_read: {r}");
        assert!(r["values"]["rpm"]["value"].is_number() && r["values"]["coolant_temp"]["value"].is_number());
        let c = codes(Elm::open(&e).await.unwrap(), &e, &["stored".into(), "pending".into(), "permanent".into()]).await.unwrap();
        eprintln!("obd_codes: {c}");
        let m = monitor(Elm::open(&e).await.unwrap(), &[0x0C, 0x0D], 1, 3).await.unwrap();
        eprintln!("obd_monitor: {m}");
        let mut elm = Elm::open(&e).await.unwrap();
        eprintln!("clearing codes now: {:?}", standing_still(&mut elm).await.map(|_| "allowed (standing still)"));
    }

    #[tokio::test]
    async fn codes_are_cleared_only_standing_still() {
        let car = Car::new(37);
        let e = adapter(&simulator(car.clone()).await, json!("standard"));
        let err = clear_codes(Elm::open(&e).await.unwrap()).await.unwrap_err();
        assert!(err.contains("moving (37 km/h)"), "{err}");
        assert!(!car.cleared.load(Ordering::SeqCst));
        assert!(!car.commands.lock().unwrap().iter().any(|c| c == "04"));
        car.speed.store(0, Ordering::SeqCst);
        assert_eq!(clear_codes(Elm::open(&e).await.unwrap()).await.unwrap(), json!({ "done": true }));
        assert!(car.cleared.load(Ordering::SeqCst));
    }
}
