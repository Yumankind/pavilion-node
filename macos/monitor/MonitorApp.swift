// Pavilion Monitor: what this Mac does for the pavilion, live (docs/MACHINES.md §5d, node/src/monitor.rs).
//
// It only reads. It runs the node it came with, `pavilion-node status --json --follow`, and draws each line: the
// guard, the Gate link, VMs, work, CPU, memory, drives, network, account slots and the ceiling. It opens no port, sends
// nothing anywhere, and changes nothing: stopping work is `pavilion-node pause`, in a terminal, on purpose.
//
// It lives inside Pavilion Node.app (Contents/Helpers/Pavilion Monitor.app) and finds the node two folders up.
// `--snapshot <out.png> [--width <pt>] [--dark]` renders one reading to a picture and quits (for docs and checks).
import AppKit
import SwiftUI

// MARK: - JSON, loosely

/// A JSON value read without a schema: any missing key is just nil.
struct J {
    let v: Any?
    init(_ v: Any?) { self.v = v is NSNull ? nil : v }
    subscript(_ k: String) -> J { J((v as? [String: Any])?[k]) }
    var str: String? { v as? String }
    var num: Double? { (v as? NSNumber).map { $0.doubleValue } }
    var int: Int? { (v as? NSNumber).map { $0.intValue } }
    var bool: Bool { (v as? NSNumber)?.boolValue ?? false }
    var arr: [J] { ((v as? [Any]) ?? []).map(J.init) }
    var isNil: Bool { v == nil }
}

// MARK: - Reading the node

final class Feed: ObservableObject {
    @Published var status: J? = nil
    @Published var problem: String? = nil
    private var proc: Process?
    private var buffer = Data()

    /// The node beside this app: Pavilion Node.app/Contents/MacOS/pavilion-node, else an installed one.
    static func nodeBinary() -> URL? {
        #if DEBUG
        if let p = ProcessInfo.processInfo.environment["PAVILION_NODE_BIN"] { return URL(fileURLWithPath: p) }
        #endif
        let fm = FileManager.default
        let beside = Bundle.main.bundleURL.deletingLastPathComponent().deletingLastPathComponent().appendingPathComponent("MacOS/pavilion-node")
        let candidates = [beside.path,
                          NSHomeDirectory() + "/Applications/Pavilion Node.app/Contents/MacOS/pavilion-node",
                          "/Applications/Pavilion Node.app/Contents/MacOS/pavilion-node",
                          "/usr/local/bin/pavilion-node", "/opt/homebrew/bin/pavilion-node"]
        return candidates.first { fm.isExecutableFile(atPath: $0) }.map(URL.init(fileURLWithPath:))
    }

    func start() {
        guard proc == nil else { return }
        guard let bin = Feed.nodeBinary() else { problem = "Pavilion Node isn't installed here."; return }
        let p = Process()
        p.executableURL = bin
        p.arguments = ["status", "--json", "--follow"]
        let out = Pipe()
        p.standardOutput = out
        p.standardError = FileHandle.nullDevice
        out.fileHandleForReading.readabilityHandler = { [weak self] h in
            let d = h.availableData
            guard !d.isEmpty else { return }
            DispatchQueue.main.async { self?.take(d) }
        }
        p.terminationHandler = { [weak self] _ in
            DispatchQueue.main.async {
                self?.proc = nil
                self?.problem = "The node stopped answering. Trying again…"
                DispatchQueue.main.asyncAfter(deadline: .now() + 3) { self?.start() }
            }
        }
        do { try p.run(); proc = p } catch { problem = "Couldn't start \(bin.path): \(error.localizedDescription)" }
    }

    func stop() { proc?.terminationHandler = nil; proc?.terminate(); proc = nil }

    private func take(_ d: Data) {
        buffer.append(d)
        while let nl = buffer.firstIndex(of: 0x0A) {
            let line = buffer.subdata(in: buffer.startIndex..<nl)
            buffer.removeSubrange(buffer.startIndex...nl)
            if let obj = try? JSONSerialization.jsonObject(with: line) { status = J(obj); problem = nil }
        }
        if buffer.count > 4 << 20 { buffer.removeAll() } // never grow without end
    }
}

// MARK: - Words and numbers

enum Fmt {
    static func mib(_ n: Double?) -> String {
        guard let n else { return "—" }
        if n >= 1024 * 100 { return String(format: "%.0f GiB", n / 1024) }
        if n >= 1024 { return String(format: "%.1f GiB", n / 1024) }
        return String(format: "%.0f MiB", n)
    }
    static func rate(_ b: Double?) -> String {
        guard let b else { return "—" }
        if b >= 1_048_576 { return String(format: "%.1f MiB/s", b / 1_048_576) }
        if b >= 1024 { return String(format: "%.0f KiB/s", b / 1024) }
        return String(format: "%.0f B/s", b)
    }
    static func dur(_ s: Int?) -> String {
        guard let s else { return "—" }
        if s >= 86_400 { return "\(s / 86_400)d \(s % 86_400 / 3600)h" }
        if s >= 3600 { return String(format: "%dh %02dm", s / 3600, s % 3600 / 60) }
        if s >= 60 { return String(format: "%dm %02ds", s / 60, s % 60) }
        return "\(s)s"
    }
    private static let iso = ISO8601DateFormatter()
    private static let clock: DateFormatter = { let f = DateFormatter(); f.dateFormat = "HH:mm:ss"; return f }()
    /// An ISO 8601 time from the node, as this Mac's local clock time (24 h).
    static func time(_ s: String?) -> String { s.flatMap(iso.date(from:)).map(clock.string(from:)) ?? "—" }
    static func pct(_ p: Double?) -> String { p.map { String(format: "%.0f%%", $0) } ?? "—" }
}

// MARK: - Look

enum Tone { case ok, warn, bad, off
    var color: Color {
        switch self {
        case .ok: return Color(red: 0.18, green: 0.62, blue: 0.36)
        case .warn: return Color(red: 0.85, green: 0.62, blue: 0.10)
        case .bad: return Color(red: 0.82, green: 0.26, blue: 0.26)
        case .off: return Color.secondary.opacity(0.5)
        }
    }
    static func level(_ l: String?) -> Tone { switch l { case "green": return .ok; case "amber": return .warn; case nil: return .off; default: return .bad } }
    static func used(_ pct: Double) -> Tone { pct >= 90 ? .bad : pct >= 75 ? .warn : .ok }
}

struct Hairline: View {
    var body: some View { Rectangle().fill(Color(nsColor: .separatorColor)).frame(height: 1 / (NSScreen.main?.backingScaleFactor ?? 2)) }
}

/// A thin flat bar, `pct` full, with an optional mark (a drive's floor).
struct Bar: View {
    let pct: Double
    var mark: Double? = nil
    var tone: Tone
    var body: some View {
        GeometryReader { g in
            ZStack(alignment: .leading) {
                Rectangle().fill(Color.secondary.opacity(0.15))
                Rectangle().fill(tone.color).frame(width: g.size.width * min(max(pct, 0), 100) / 100)
            }
            .overlay(alignment: .leading) {
                // The floor: a tick across the bar that doesn't change its height.
                if let m = mark { Rectangle().fill(Color.primary.opacity(0.75)).frame(width: 1.5, height: 10).offset(x: g.size.width * min(max(m, 0), 100) / 100 - 0.75) }
            }
        }
        .frame(height: 4)
        .padding(.vertical, mark == nil ? 0 : 3)
    }
}

struct SectionTitle: View {
    let title: String
    var detail: String? = nil
    var body: some View {
        HStack(alignment: .firstTextBaseline) {
            Text(title).font(.system(size: 13, weight: .semibold))
            if let d = detail { Text(d).font(.system(size: 12)).foregroundStyle(.secondary) }
            Spacer()
        }
        .padding(.top, 14).padding(.bottom, 6)
    }
}

/// One measured thing: a label, a bar, and its numbers under it.
struct Meter: View {
    let label: String
    let pct: Double?
    var mark: Double? = nil
    var tone: Tone? = nil
    let value: String
    var sub: String? = nil
    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack(alignment: .firstTextBaseline) {
                Text(label).font(.system(size: 12, weight: .medium))
                Spacer()
                Text(value).font(.system(size: 12).monospacedDigit()).foregroundStyle(.secondary)
            }
            if let p = pct { Bar(pct: p, mark: mark, tone: tone ?? Tone.used(p)) }
            if let s = sub { Text(s).font(.system(size: 11)).foregroundStyle(.secondary).lineLimit(2) }
        }
        .padding(.vertical, 6)
    }
}

// MARK: - The page

struct StatusView: View {
    let s: J?
    let problem: String?
    let width: CGFloat

    var wide: Bool { width >= 720 }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            header
            Hairline()
            if let s {
                if wide {
                    HStack(alignment: .top, spacing: 28) {
                        VStack(alignment: .leading, spacing: 0) { health(s); Hairline(); setup(s) }.frame(width: min(360, width * 0.38))
                        VStack(alignment: .leading, spacing: 0) { vms(s); Hairline(); work(s) }
                    }
                } else {
                    health(s); Hairline(); vms(s); Hairline(); work(s); Hairline(); setup(s)
                }
                Text("Read only. Pause this computer with pavilion-node pause.").font(.system(size: 11)).foregroundStyle(.tertiary).padding(.vertical, 12)
            } else {
                Text(problem ?? "Reading…").font(.system(size: 13)).foregroundStyle(.secondary).padding(.vertical, 24)
            }
        }
        .padding(.horizontal, 16)
    }

    // The machine, the guard, the Gate.
    var header: some View {
        let node = s?["node"] ?? J(nil)
        let level = s?["guard"]["level"].str
        let gate = s?["gate"] ?? J(nil)
        let running = node["running"].bool
        let state = node["paused"].bool ? "Paused" : running ? "Running since \(Fmt.time(node["since"].str))" : "Not running"
        return VStack(alignment: .leading, spacing: 6) {
            HStack(alignment: .firstTextBaseline) {
                Text(node["name"].str ?? "This Mac").font(.system(size: 17, weight: .semibold))
                Text(state).font(.system(size: 12)).foregroundStyle(running ? Color.secondary : Tone.bad.color)
                Spacer()
                if let v = node["version"].str { Text("v\(v)").font(.system(size: 11).monospacedDigit()).foregroundStyle(.tertiary) }
            }
            HStack(alignment: .top, spacing: 8) {
                Circle().fill(Tone.level(level).color).frame(width: 9, height: 9).padding(.top, 3)
                VStack(alignment: .leading, spacing: 2) {
                    Text("Guard \(level ?? "—")").font(.system(size: 13, weight: .medium))
                    if let why = s?["guard"]["why"].str { Text(why).font(.system(size: 12)).foregroundStyle(.secondary).lineLimit(3).fixedSize(horizontal: false, vertical: true) }
                }
            }
            HStack(alignment: .top, spacing: 8) {
                Circle().fill(gate.isNil ? Tone.off.color : gate["connected"].bool ? Tone.ok.color : Tone.bad.color).frame(width: 9, height: 9).padding(.top, 3)
                VStack(alignment: .leading, spacing: 2) {
                    Text(gate.isNil ? "Gate —" : gate["connected"].bool ? "Gate connected" : "Gate offline").font(.system(size: 13, weight: .medium))
                    let detail = gate.isNil ? "" : gate["connected"].bool ? "\(gate["host"].str ?? "") since \(Fmt.time(gate["since"].str))" : (gate["error"].str ?? "")
                    if !detail.isEmpty { Text(detail).font(.system(size: 12)).foregroundStyle(.secondary).lineLimit(2).fixedSize(horizontal: false, vertical: true) }
                }
            }
            if let note = node["live_note"].str { Text(note).font(.system(size: 12)).foregroundStyle(Tone.warn.color).fixedSize(horizontal: false, vertical: true) }
        }
        .padding(.vertical, 14)
    }

    func health(_ s: J) -> some View {
        let h = s["host"], m = h["memory"], cpu = h["cpu"]
        let memUsed = 100 - (m["free_pct"].num ?? 0)
        let swapPct = (m["swap_total_mib"].num ?? 0) > 0 ? (m["swap_used_mib"].num ?? 0) * 100 / (m["swap_total_mib"].num ?? 1) : 0
        let node = s["node"]
        return VStack(alignment: .leading, spacing: 0) {
            SectionTitle(title: "Health")
            Meter(label: "CPU", pct: cpu["used_pct"].num, value: "\(Fmt.pct(cpu["used_pct"].num)) of \(cpu["cores"].int.map(String.init) ?? "—") cores")
            Meter(label: "Memory", pct: memUsed, value: "\(Fmt.pct(memUsed)) of \(Fmt.mib(m["total_mib"].num))",
                  sub: "Pressure \(m["pressure"].str ?? "—") · swap \(Fmt.mib(m["swap_used_mib"].num)) of \(Fmt.mib(m["swap_total_mib"].num)) (\(Fmt.pct(swapPct)))")
            ForEach(Array(h["drives"].arr.enumerated()), id: \.offset) { _, d in
                let total = d["total_mib"].num ?? 0, free = d["free_mib"].num ?? 0
                let used = total > 0 ? 100 - free * 100 / total : 0
                let floor = d["floor_mib"].num
                let margin = d["margin_mib"].num
                let uses = d["uses"].arr.compactMap { $0.str }.joined(separator: ", ")
                let tone: Tone = d["missing"].bool ? .bad : (margin ?? 1) < 0 ? .bad : (margin ?? .infinity) < 4096 ? .warn : Tone.used(used)
                Meter(label: uses.prefix(1).uppercased() + uses.dropFirst(), pct: used, mark: floor.map { total > 0 ? 100 - $0 * 100 / total : 0 }, tone: tone,
                      value: d["missing"].bool ? "not mounted" : "\(Fmt.mib(free)) free of \(Fmt.mib(total))",
                      sub: floor.map { f in "Floor \(Fmt.mib(f)) (\(d["floor_for"].str ?? "")) · margin \((margin ?? 0) < 0 ? "−" : "")\(Fmt.mib(abs(margin ?? 0)))" } ?? d["path"].str)
            }
            let n = h["network"]
            row("Network", n.isNil ? "—" : "↓ \(Fmt.rate(n["rx_bytes_per_s"].num))  ↑ \(Fmt.rate(n["tx_bytes_per_s"].num))")
            row("The node", node["cpu_pct"].isNil ? "—" : "\(String(format: "%.1f", node["cpu_pct"].num ?? 0))% CPU · \(Fmt.mib(node["memory_mib"].num))")
        }
        .padding(.bottom, 8)
    }

    func row(_ k: String, _ v: String, tone: Tone? = nil) -> some View {
        HStack(alignment: .firstTextBaseline) {
            Text(k).font(.system(size: 12, weight: .medium))
            Spacer(minLength: 12)
            Text(v).font(.system(size: 12).monospacedDigit()).foregroundStyle(tone?.color ?? .secondary).lineLimit(1).truncationMode(.middle)
        }
        .padding(.vertical, 5)
    }

    func vmName(_ vm: J) -> String {
        let serves = vm["serves"].str ?? ""
        switch vm["kind"].str {
        case "role": return serves == "steward" ? "Steward" : "Role \(serves)"
        case "job": return "Job \(serves)"
        case "warm": return serves.isEmpty ? "Warm sandbox" : "Warm · \(serves)"
        case "media": return "Media \(serves)"
        case "talk": return "Talk mode"
        case "probe": return "Exposure check"
        default: return vm["name"].str ?? "—"
        }
    }

    func vms(_ s: J) -> some View {
        let all = s["vms"].arr
        let running = all.filter { $0["state"].str == "running" }.count
        return VStack(alignment: .leading, spacing: 0) {
            SectionTitle(title: "VMs", detail: "\(running) running · budget \(Fmt.mib(s["host"]["memory"]["vm_budget_mib"].num))")
            if all.isEmpty { Text("None").font(.system(size: 12)).foregroundStyle(.secondary).padding(.vertical, 6) }
            ForEach(Array(all.enumerated()), id: \.offset) { i, vm in
                let on = vm["state"].str == "running"
                let used = vm["memory_used_mib"].num, limit = vm["memory_limit_mib"].num
                VStack(alignment: .leading, spacing: 4) {
                    HStack(alignment: .firstTextBaseline, spacing: 8) {
                        Circle().fill(on ? Tone.ok.color : Tone.off.color).frame(width: 7, height: 7)
                        Text(vmName(vm)).font(.system(size: 12, weight: .medium)).lineLimit(1).truncationMode(.middle)
                        Spacer(minLength: 8)
                        Text(on ? Fmt.dur(vm["uptime_s"].int) : (vm["state"].str ?? "")).font(.system(size: 12).monospacedDigit()).foregroundStyle(.secondary)
                    }
                    HStack(spacing: 12) {
                        Text("CPU \(Fmt.pct(vm["cpu_pct"].num))\(vm["cpus"].int.map { " of \($0)" } ?? "")")
                        Text("Mem \(Fmt.mib(used)) / \(Fmt.mib(limit))")
                        Spacer()
                    }
                    .font(.system(size: 11).monospacedDigit()).foregroundStyle(.secondary).padding(.leading, 15)
                    if let u = used, let l = limit, l > 0 { Bar(pct: u * 100 / l, tone: Tone.used(u * 100 / l)).padding(.leading, 15) }
                }
                .padding(.vertical, 7)
                if i < all.count - 1 { Hairline().padding(.leading, 15) }
            }
        }
        .padding(.bottom, 8)
    }

    func work(_ s: J) -> some View {
        let w = s["work"]
        let run = w["running"].arr, wait = w["waiting"].arr, recent = Array(w["recent"].arr.prefix(12))
        let live = s["node"]["live"].bool
        return VStack(alignment: .leading, spacing: 0) {
            SectionTitle(title: "Work", detail: "\(run.count) running · \(wait.count) waiting · streams \(s["streams"].int.map(String.init) ?? "—") · model calls \(s["model_calls"].int.map(String.init) ?? "—")")
            if run.isEmpty && wait.isEmpty && recent.isEmpty {
                Text(live ? "Nothing yet." : "Shown while the node runs.").font(.system(size: 12)).foregroundStyle(.secondary).padding(.vertical, 6)
            }
            ForEach(Array((run + wait).enumerated()), id: \.offset) { _, x in workRow(x) }
            if !recent.isEmpty {
                Text("Recent").font(.system(size: 11, weight: .medium)).foregroundStyle(.secondary).padding(.top, 8).padding(.bottom, 2)
                ForEach(Array(recent.enumerated()), id: \.offset) { _, x in workRow(x) }
            }
        }
        .padding(.bottom, 8)
    }

    func workRow(_ x: J) -> some View {
        let st = x["state"].str ?? ""
        let tone: Tone = ["running", "done"].contains(st) ? .ok : st == "waiting" || st == "requeued" ? .warn : ["failed", "refused"].contains(st) ? .bad : .off
        let open = st == "running" || st == "waiting"
        let when = open ? "\(Fmt.time(x["started"].str)) · \(Fmt.dur(x["seconds"].int))" : "\(Fmt.time(x["ended"].str)) · \(Fmt.dur(x["seconds"].int))"
        let detail = [x["what"].str, x["note"].str].compactMap { $0 }.filter { !$0.isEmpty }.joined(separator: " · ")
        return VStack(alignment: .leading, spacing: 2) {
            HStack(alignment: .firstTextBaseline, spacing: 8) {
                Circle().fill(tone.color).frame(width: 7, height: 7)
                Text(x["id"].str ?? "").font(.system(size: 12, weight: .medium).monospaced()).lineLimit(1).truncationMode(.middle)
                Spacer(minLength: 8)
                Text(when).font(.system(size: 11).monospacedDigit()).foregroundStyle(.secondary)
            }
            (Text(st).foregroundColor(tone.color) + Text(" · \(x["kind"].str ?? "")\(detail.isEmpty ? "" : " · " + detail)").foregroundColor(.secondary))
                .font(.system(size: 11)).lineLimit(2).fixedSize(horizontal: false, vertical: true).padding(.leading, 15)
        }
        .padding(.vertical, 4)
    }

    // Account slots and the ceiling's switches.
    func setup(_ s: J) -> some View {
        let ce = s["ceiling"], sc = ce["screen"]
        let devices = ce["devices"].arr.compactMap { $0.str }
        return VStack(alignment: .leading, spacing: 0) {
            SectionTitle(title: "Accounts")
            let acc = s["accounts"].arr
            if acc.isEmpty { Text("None on this Mac").font(.system(size: 12)).foregroundStyle(.secondary).padding(.vertical, 5) }
            ForEach(Array(acc.enumerated()), id: \.offset) { _, a in
                let st = a["state"].str ?? ""
                row("\(a["label"].str ?? "") · \(a["harness"].str ?? "")", st, tone: st == "ready" ? .ok : st == "in-use" ? .ok : st == "limited" ? .warn : .off)
            }
            SectionTitle(title: "Ceiling", detail: ce["present"].bool ? nil : "no file")
            row("Jobs", ce["jobs"]["ok"].bool ? "allowed" : "all refused", tone: ce["jobs"]["ok"].bool ? nil : .bad)
            if let t = ce["jobs"]["text"].str { Text(t).font(.system(size: 11)).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true).padding(.bottom, 4) }
            row("Devices", devices.isEmpty ? "off" : devices.joined(separator: ", "))
            row("Screen", sc["control"].bool ? "watch and control" : sc["watch"].bool ? "watch" : "off")
        }
        .padding(.bottom, 8)
    }
}

// MARK: - App

struct MonitorWindow: View {
    @ObservedObject var feed: Feed
    var body: some View {
        GeometryReader { g in
            ScrollView { StatusView(s: feed.status, problem: feed.problem, width: g.size.width) }
        }
        .frame(minWidth: 340, idealWidth: 400, minHeight: 420, idealHeight: 760)
        .background(Color(nsColor: .windowBackgroundColor))
    }
}

final class AppDelegate: NSObject, NSApplicationDelegate {
    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { false }
}

@main
struct PavilionMonitor: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) var delegate
    @StateObject private var feed: Feed = {
        if let i = CommandLine.arguments.firstIndex(of: "--snapshot") { MainActor.assumeIsolated { Snapshot.run(CommandLine.arguments, at: i) } }
        let f = Feed(); f.start(); return f
    }()

    var body: some Scene {
        Window("Pavilion Monitor", id: "main") { MonitorWindow(feed: feed) }
            .defaultSize(width: 400, height: 760)
        MenuBarExtra {
            MenuContent(feed: feed)
        } label: {
            let level = feed.status?["guard"]["level"].str
            let n = feed.status?["vms"].arr.filter { $0["state"].str == "running" }.count ?? 0
            Image(systemName: level == nil ? "circle.dashed" : level == "green" ? "circle.fill" : "exclamationmark.circle.fill")
            if n > 0 { Text("\(n)") }
        }
    }
}

struct MenuContent: View {
    @ObservedObject var feed: Feed
    @Environment(\.openWindow) private var openWindow
    var body: some View {
        let s = feed.status
        Text("Guard \(s?["guard"]["level"].str ?? "—")")
        Text("\(s?["vms"].arr.filter { $0["state"].str == "running" }.count ?? 0) VMs running · \(s?["work"]["running"].arr.count ?? 0) jobs")
        Text(s?["gate"]["connected"].bool == true ? "Gate connected" : "Gate offline")
        Divider()
        Button("Open Monitor") { openWindow(id: "main"); NSApp.activate(ignoringOtherApps: true) }
        Button("Quit") { feed.stop(); NSApp.terminate(nil) }.keyboardShortcut("q")
    }
}

// MARK: - Snapshot (for docs and checks)

@MainActor
enum Snapshot {
    /// Reads one status (from the node, or `--from <file.json>`), renders the page at `--width` points, writes a PNG.
    static func run(_ args: [String], at i: Int) -> Never {
        func arg(_ k: String) -> String? { args.firstIndex(of: k).flatMap { $0 + 1 < args.count ? args[$0 + 1] : nil } }
        guard i + 1 < args.count else { FileHandle.standardError.write(Data("--snapshot <out.png>\n".utf8)); exit(2) }
        let out = URL(fileURLWithPath: args[i + 1])
        let width = CGFloat(Double(arg("--width") ?? "400") ?? 400)
        var data: Data? = arg("--from").flatMap { FileManager.default.contents(atPath: $0) }
        if data == nil, let bin = Feed.nodeBinary() {
            let p = Process(); p.executableURL = bin; p.arguments = ["status", "--json"]
            let pipe = Pipe(); p.standardOutput = pipe; p.standardError = FileHandle.nullDevice
            try? p.run(); data = pipe.fileHandleForReading.readDataToEndOfFile(); p.waitUntilExit()
        }
        let status = data.flatMap { try? JSONSerialization.jsonObject(with: $0) }.map(J.init)
        let dark = args.contains("--dark")
        let view = StatusView(s: status, problem: status == nil ? "No reading." : nil, width: width)
            .frame(width: width)
            .background(Color(nsColor: .windowBackgroundColor))
            .environment(\.colorScheme, dark ? .dark : .light)
        let app = NSApplication.shared
        app.appearance = NSAppearance(named: dark ? .darkAqua : .aqua)
        var png: Data?
        NSAppearance(named: dark ? .darkAqua : .aqua)!.performAsCurrentDrawingAppearance {
            let r = ImageRenderer(content: view)
            r.scale = 2
            if let img = r.nsImage, let tiff = img.tiffRepresentation, let rep = NSBitmapImageRep(data: tiff) { png = rep.representation(using: .png, properties: [:]) }
        }
        guard let png else { FileHandle.standardError.write(Data("couldn't render\n".utf8)); exit(1) }
        do { try png.write(to: out) } catch { FileHandle.standardError.write(Data("\(error)\n".utf8)); exit(1) }
        exit(0)
    }
}
