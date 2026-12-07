// Pavilion Monitor: what this Mac does for the pavilion, live (docs/MACHINES.md §5d, node/src/monitor.rs).
//
// It runs the node it came with, `pavilion-node status --json --follow`, and draws each line: the guard, the Gate link,
// VMs, work, CPU, memory, drives, network, account slots and the ceiling. It opens no port and sends nothing anywhere.
// Its one button fits the node's state (NodeAction): Start (`service start`), Resume (`resume`), or a quiet Pause
// (`pause`, asked first) with Restart (`service restart`) beside it. Those four fixed argument lists of that same node
// are all it runs besides the status, `setup terminal` and `setup terminal add` (the Terminal command's button), and
// opening Pavilion Node's window to join or add the firewall rule: never words anyone typed, nothing as root or as an
// administrator.
//
// It lives inside Pavilion Node.app (Contents/Helpers/Pavilion Monitor.app) and finds the node two folders up.
// `--snapshot <out.png> [--width <pt>] [--dark] [--from <status.json>] [--busy <action>] [--failed <words>] [--terminal missing|adding|added|ready|<error>]` renders
// one reading to a picture and quits (for docs and checks).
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

/// What the node's button does. The Linux and Windows windows choose the same way (node/desktop/src/model.rs).
enum NodeAction: String {
    case start, resume, pause, restart
    var label: String { switch self { case .start: return "Start"; case .resume: return "Resume"; case .pause: return "Pause"; case .restart: return "Restart" } }
    var busy: String { switch self { case .start: return "Starting…"; case .resume: return "Resuming…"; case .pause: return "Pausing…"; case .restart: return "Restarting…" } }
    var failed: String { switch self { case .start: return "Couldn't start"; case .resume: return "Couldn't resume"; case .pause: return "Couldn't pause"; case .restart: return "Couldn't restart" } }
    /// The commands, in order: these argument lists only. Resuming a Mac whose node isn't running also starts it.
    func steps(running: Bool) -> [[String]] {
        switch self {
        case .start: return [["service", "start"]]
        case .resume: return running ? [["resume"]] : [["resume"], ["service", "start"]]
        case .pause: return [["pause"]]
        case .restart: return [["service", "restart"]]
        }
    }
    /// Whether a status shows it done.
    func done(_ node: J) -> Bool {
        switch self {
        case .start, .restart, .resume: return node["running"].bool && !node["paused"].bool
        case .pause: return node["paused"].bool
        }
    }
    /// The main button for the node's state and the quiet one beside it. Not joined: none.
    static func choose(_ node: J) -> (main: NodeAction?, beside: NodeAction?) {
        let joined = node["joined"].isNil ? node["pavilion"].str != nil : node["joined"].bool
        if !joined { return (nil, nil) }
        if node["paused"].bool { return (.resume, nil) }
        if !node["running"].bool { return (.start, nil) }
        return (.pause, .restart)
    }
    static let pauseBody = "Agents can't use it until you resume."
    /// Pause and Restart stop what agents are doing here: they ask first, with these words.
    var question: (title: String, body: String)? {
        switch self {
        case .pause: return ("Pause this computer?", NodeAction.pauseBody)
        case .restart: return ("Restart the node?", "Work running on this computer stops and is reported as cut short.")
        default: return nil
        }
    }
}

/// Whether `pavilion-node` works in a new Terminal window (node/src/terminal.rs).
enum TerminalCommand: Equatable { case unknown, missing, adding, added, ready, failed(String) }

final class Feed: ObservableObject {
    @Published var status: J? = nil
    @Published var problem: String? = nil
    /// The node's button: the action running now, and why the last one failed.
    @Published var busy: NodeAction? = nil
    @Published var actionError: String? = nil
    @Published var terminal: TerminalCommand = .unknown
    private var proc: Process?
    private var buffer = Data()
    private var doneBy: Date? = nil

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

    /// The Terminal command: looked at once when this app opens, and added when its button is pressed.
    func terminal(add: Bool) {
        guard terminal != .adding, let bin = Feed.nodeBinary() else { return }
        if add { terminal = .adding }
        DispatchQueue.global(qos: .userInitiated).async {
            let (ok, text) = Feed.output(bin, ["setup", "terminal"] + (add ? ["add"] : []))
            let j = J(text.split(whereSeparator: \.isNewline).last.flatMap { try? JSONSerialization.jsonObject(with: Data($0.utf8)) })
            DispatchQueue.main.async {
                if ok, j["terminal"].str == "ready" { self.terminal = add ? .added : .ready }
                else if add { self.terminal = .failed(j["error"].str ?? "Couldn’t add it. Try again.") }
                else { self.terminal = ok && j["terminal"].str == "missing" ? .missing : .unknown }
            }
        }
    }

    func stop() { proc?.terminationHandler = nil; proc?.terminate(); proc = nil }

    /// Runs an action's commands, one after another, off the main thread. Pause asks first.
    func perform(_ a: NodeAction) { perform(a, ask: true) }
    func perform(_ a: NodeAction, ask: Bool) {
        guard busy == nil, let bin = Feed.nodeBinary() else { return }
        if ask, let q = a.question, !Feed.confirm(q, yes: a.label) { return }
        let running = status?["node"]["running"].bool ?? false
        busy = a
        actionError = nil
        DispatchQueue.global(qos: .userInitiated).async {
            var failure: String? = nil
            for args in a.steps(running: running) {
                if let e = Feed.run(bin, args) { failure = e; break }
            }
            DispatchQueue.main.async {
                if let f = failure { self.busy = nil; self.actionError = Feed.failureWords(a, f); return }
                // Done: the button waits for a reading that shows it (at most 6 s), so it doesn't flick back.
                if let s = self.status?["node"], a.done(s) { self.busy = nil; return }
                self.doneBy = Date().addingTimeInterval(6)
                DispatchQueue.main.asyncAfter(deadline: .now() + 6.2) { if self.doneBy != nil && Date() >= self.doneBy! { self.doneBy = nil; self.busy = nil } }
            }
        }
    }

    static func confirm(_ q: (title: String, body: String), yes: String) -> Bool {
        NSApp.activate(ignoringOtherApps: true)
        let alert = NSAlert()
        alert.icon = NSImage(systemSymbolName: yes == "Pause" ? "pause.circle" : "arrow.clockwise.circle", accessibilityDescription: nil)
        alert.messageText = q.title
        alert.informativeText = q.body
        alert.addButton(withTitle: yes)
        alert.addButton(withTitle: "Cancel")
        return alert.runModal() == .alertFirstButtonReturn
    }

    /// One command of the node, by argument list. Returns nil when it worked, else why not in its own words.
    static func run(_ bin: URL, _ args: [String]) -> String? { let (ok, text) = output(bin, args); return ok ? nil : plainError(text) }
    /// Whether it worked, and what it said (its errors first, when it failed).
    static func output(_ bin: URL, _ args: [String]) -> (Bool, String) {
        let p = Process()
        p.executableURL = bin
        p.arguments = args
        p.standardInput = FileHandle.nullDevice
        let out = Pipe(), err = Pipe()
        p.standardOutput = out
        p.standardError = err
        do { try p.run() } catch { return (false, "Couldn't run \(bin.path): \(error.localizedDescription)") }
        // `service start` waits up to 15 s for the node; past a minute something is wrong.
        let killer = DispatchWorkItem { if p.isRunning { p.terminate() } }
        DispatchQueue.global().asyncAfter(deadline: .now() + 60, execute: killer)
        // Both pipes are read at once, so neither can fill up and hold the other.
        var o = Data()
        let g = DispatchGroup()
        g.enter()
        DispatchQueue.global().async { o = out.fileHandleForReading.readDataToEndOfFile(); g.leave() }
        let said = err.fileHandleForReading.readDataToEndOfFile()
        g.wait()
        p.waitUntilExit()
        killer.cancel()
        let ok = p.terminationStatus == 0
        return (ok, String(decoding: ok || said.isEmpty ? o : said, as: UTF8.self))
    }

    /// Its last `error: …` line, else the last line it said; one line, no control characters, capitalised.
    static func plainError(_ text: String) -> String {
        let lines = text.split(whereSeparator: \.isNewline).map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
        var l = lines.last(where: { $0.hasPrefix("error:") }) ?? lines.last ?? ""
        if l.hasPrefix("error:") { l = String(l.dropFirst(6)).trimmingCharacters(in: .whitespaces) }
        l = String(String(l.unicodeScalars.map { CharacterSet.controlCharacters.contains($0) ? " " : Character($0) }).prefix(300))
        return l.isEmpty ? "pavilion-node said nothing" : l.prefix(1).uppercased() + l.dropFirst()
    }
    static func failureWords(_ a: NodeAction, _ said: String) -> String {
        var why = said
        for p in ["It didn't start: ", "it didn't start: "] where why.hasPrefix(p) { why = String(why.dropFirst(p.count)) }
        return "\(a.failed): \(why.prefix(1).uppercased() + why.dropFirst())"
    }

    private func take(_ d: Data) {
        buffer.append(d)
        while let nl = buffer.firstIndex(of: 0x0A) {
            let line = buffer.subdata(in: buffer.startIndex..<nl)
            buffer.removeSubrange(buffer.startIndex...nl)
            if let obj = try? JSONSerialization.jsonObject(with: line) {
                status = J(obj); problem = nil
                if let a = busy, doneBy != nil, a.done(J(obj)["node"]) { busy = nil; doneBy = nil }
            }
        }
        if buffer.count > 4 << 20 { buffer.removeAll() } // never grow without end
    }
}

// MARK: - Joining and the firewall rule

/// Pavilion Node's window does both (node/macos/setup, docs/MAC-INSTALL.md). This app only opens it.
enum SetupWindow {
    /// The file the rule's installer leaves, so it comes back after a restart.
    static var firewallThere: Bool { FileManager.default.fileExists(atPath: "/Library/LaunchDaemons/com.cloudpavilion.pf.plist") }
    static func open() {
        guard let bin = Feed.nodeBinary() else { return }
        let c = NSWorkspace.OpenConfiguration()
        c.createsNewApplicationInstance = true
        c.arguments = ["setup", "window"]
        NSWorkspace.shared.openApplication(at: bin.resolvingSymlinksInPath().deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent(), configuration: c)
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
    var busy: NodeAction? = nil
    var actionError: String? = nil
    var act: (NodeAction) -> Void = { _ in }
    var terminal: TerminalCommand = .unknown
    var addTerminal: () -> Void = {}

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
                Text("Buttons run pavilion-node on this Mac: service start, pause, resume, service restart, setup terminal.\(s["node"]["version"].str.map { " v\($0)" } ?? "")")
                    .font(.system(size: 11)).foregroundStyle(.tertiary).fixedSize(horizontal: false, vertical: true).padding(.vertical, 12)
            } else {
                Text(problem ?? "Reading…").font(.system(size: 13)).foregroundStyle(.secondary).padding(.vertical, 24)
            }
        }
        .padding(.horizontal, 16)
    }

    // The machine, its button, the guard, the Gate.
    var header: some View {
        let node = s?["node"] ?? J(nil)
        let level = s?["guard"]["level"].str
        let gate = s?["gate"] ?? J(nil)
        let running = node["running"].bool, paused = node["paused"].bool
        let (main, beside) = s == nil ? (nil, nil) : NodeAction.choose(node)
        let joined = main != nil || beside != nil
        let state = s == nil ? "" : !joined ? "Not joined" : paused ? "Paused" : running ? "Running since \(Fmt.time(node["since"].str))" : "Not running"
        let tone: Color = paused ? Tone.warn.color : running || !joined ? Color.secondary : Tone.bad.color
        return VStack(alignment: .leading, spacing: 6) {
            HStack(alignment: .center, spacing: 8) {
                VStack(alignment: .leading, spacing: 1) {
                    Text(node["name"].str ?? "This Mac").font(.system(size: 17, weight: .semibold)).lineLimit(1)
                    if !state.isEmpty { Text(state).font(.system(size: 12)).foregroundStyle(tone) }
                }
                Spacer(minLength: 8)
                control(main, beside)
            }
            if s != nil && !joined {
                setupRow("This Mac hasn't joined a pavilion.", "Join a pavilion")
            }
            if joined && !SetupWindow.firewallThere { setupRow("Jobs wait for the firewall rule.", "Add it") }
            if paused && busy == nil { Text("Agents can't use this Mac until you resume.").font(.system(size: 12)).foregroundStyle(.secondary) }
            if let e = actionError { Text(e).font(.system(size: 12)).foregroundStyle(Tone.bad.color).fixedSize(horizontal: false, vertical: true).textSelection(.enabled) }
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
            // An older node that runs but doesn't share its work says so; "not running" and "not joined" are said above.
            if running, let note = node["live_note"].str { Text(note).font(.system(size: 12)).foregroundStyle(Tone.warn.color).fixedSize(horizontal: false, vertical: true) }
        }
        .padding(.vertical, 14)
    }

    /// Something left for later, and the button that opens Pavilion Node's own window at it (macos/setup).
    func setupRow(_ words: String, _ button: String) -> some View {
        HStack(spacing: 8) { Text(words).font(.system(size: 12)).foregroundStyle(.secondary); Spacer(minLength: 8); Button(button) { SetupWindow.open() }.controlSize(.small) }
    }

    /// The node's button: Start or Resume (prominent), or a quiet Pause with Restart in its menu; while one runs, its words.
    @ViewBuilder func control(_ main: NodeAction?, _ beside: NodeAction?) -> some View {
        if let b = busy {
            HStack(spacing: 6) { ProgressView().controlSize(.small); Text(b.busy).font(.system(size: 12)).foregroundStyle(.secondary) }
        } else if let m = main, m == .pause {
            Menu {
                if let r = beside { Button(r.label) { act(r) } }
            } label: { Text(m.label) } primaryAction: { act(m) }
            .menuStyle(.borderlessButton).fixedSize().help(NodeAction.pauseBody)
        } else if let m = main {
            Button(m.label) { act(m) }.buttonStyle(.borderedProminent).controlSize(.regular)
        }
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
            if terminal != .unknown { SectionTitle(title: "Terminal"); command }
        }
        .padding(.bottom, 8)
    }

    /// The Terminal command: its button, then what came of it.
    @ViewBuilder var command: some View {
        let failed: String? = { if case .failed(let e) = terminal { return e }; return nil }()
        HStack(spacing: 8) {
            Text("pavilion-node").font(.system(size: 12, design: .monospaced))
            Spacer(minLength: 8)
            switch terminal {
            case .adding: ProgressView().controlSize(.small); Text("Adding…").font(.system(size: 12)).foregroundStyle(.secondary)
            case .added, .ready: Text("ready").font(.system(size: 12)).foregroundStyle(Tone.ok.color)
            default: Button(failed == nil ? "Add the Terminal command" : "Try again", action: addTerminal).controlSize(.small)
            }
        }
        .padding(.vertical, 5)
        if terminal == .added { Text("Open a new Terminal window and type pavilion-node status.").font(.system(size: 12)).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true).textSelection(.enabled) }
        if let e = failed { Text(e).font(.system(size: 12)).foregroundStyle(Tone.bad.color).fixedSize(horizontal: false, vertical: true).textSelection(.enabled) }
    }
}

// MARK: - App

struct MonitorWindow: View {
    @ObservedObject var feed: Feed
    var body: some View {
        GeometryReader { g in
            ScrollView { StatusView(s: feed.status, problem: feed.problem, width: g.size.width, busy: feed.busy, actionError: feed.actionError, act: feed.perform, terminal: feed.terminal, addTerminal: { feed.terminal(add: true) }) }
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
    init() {
        // A snapshot is drawn and written before SwiftUI starts the app (AppKit can't lay out a view during its update).
        if let i = CommandLine.arguments.firstIndex(of: "--snapshot") { MainActor.assumeIsolated { Snapshot.run(CommandLine.arguments, at: i) } }
    }
    @StateObject private var feed: Feed = {
        let f = Feed(); f.start(); f.terminal(add: false)
        #if DEBUG
        MainActor.assumeIsolated { DebugDrive.attach(f) }
        #endif
        return f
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
        let node = s?["node"] ?? J(nil)
        let (main, beside) = s == nil ? (nil, nil) : NodeAction.choose(node)
        if let b = feed.busy { Text(b.busy) }
        else if s != nil && main == nil { Text("Not joined to a pavilion") }
        else if node["paused"].bool { Text("Paused") }
        else if s != nil && !node["running"].bool { Text("Not running") }
        if feed.busy == nil, let m = main { Button(m.question == nil ? m.label : "\(m.label)…") { feed.perform(m) } }
        if feed.busy == nil, let b = beside { Button(b.question == nil ? b.label : "\(b.label)…") { feed.perform(b) } }
        if let e = feed.actionError { Text(e) }
        Divider()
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
        // The button mid-action, or after one failed: `--busy start|resume|pause|restart`, `--failed "<what it said>"`.
        let busy = arg("--busy").flatMap(NodeAction.init(rawValue:))
        let failed = arg("--failed").map { Feed.failureWords(.start, Feed.plainError($0)) }
        let command: TerminalCommand = { switch arg("--terminal") { case nil: return .unknown; case "missing": return .missing; case "adding": return .adding; case "added": return .added; case "ready": return .ready; case let e?: return .failed(e) } }()
        let view = StatusView(s: status, problem: status == nil ? "No reading." : nil, width: width, busy: busy, actionError: failed, terminal: command)
            .frame(width: width)
            .background(Color(nsColor: .windowBackgroundColor))
            .environment(\.colorScheme, dark ? .dark : .light)
        let app = NSApplication.shared
        app.appearance = NSAppearance(named: dark ? .darkAqua : .aqua)
        // Drawn by AppKit in an offscreen window, so buttons and menus look as they do on screen (ImageRenderer draws
        // AppKit controls as placeholders).
        let host = NSHostingView(rootView: view)
        host.appearance = NSAppearance(named: dark ? .darkAqua : .aqua)
        let win = NSWindow(contentRect: NSRect(x: 0, y: 0, width: width, height: 100), styleMask: [.borderless], backing: .buffered, defer: false)
        win.contentView = host
        host.frame = NSRect(origin: .zero, size: NSSize(width: width, height: host.fittingSize.height))
        win.setContentSize(host.frame.size)
        host.layoutSubtreeIfNeeded()
        let png = Snapshot.png(of: host)
        guard let png else { FileHandle.standardError.write(Data("couldn't render\n".utf8)); exit(1) }
        do { try png.write(to: out) } catch { FileHandle.standardError.write(Data("\(error)\n".utf8)); exit(1) }
        exit(0)
    }

    /// A view as AppKit draws it, at 2x, as PNG.
    static func png(of v: NSView) -> Data? {
        let (w, h) = (Int(v.bounds.width * 2), Int(v.bounds.height * 2))
        guard w > 0, h > 0, let rep = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: w, pixelsHigh: h, bitsPerSample: 8, samplesPerPixel: 4,
                                                      hasAlpha: true, isPlanar: false, colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0) else { return nil }
        rep.size = v.bounds.size
        v.cacheDisplay(in: v.bounds, to: rep)
        return rep.representation(using: .png, properties: [:])
    }
}

#if DEBUG
/// Debug builds only, for checking the buttons end to end against a test node (its own PAVILION_NODE_HOME and
/// PAVILION_NODE_BIN): `--do start|resume|pause|restart` presses that button once the first reading is in (Pause
/// without asking; `pause-ask`, `restart-ask` ask, draw the question and answer Cancel), `--shots <folder>` saves the window each time what the header shows changes, `--quit-after <s>`.
@MainActor
enum DebugDrive {
    static func arg(_ k: String) -> String? { let a = CommandLine.arguments; return a.firstIndex(of: k).flatMap { $0 + 1 < a.count ? a[$0 + 1] : nil } }
    static func attach(_ feed: Feed) {
        let act = arg("--do").flatMap(NodeAction.init(rawValue:))
        let dir = arg("--shots")
        if let q = arg("--quit-after").flatMap(Double.init) { DispatchQueue.main.asyncAfter(deadline: .now() + q) { exit(0) } }
        guard act != nil || dir != nil || arg("--do") != nil else { return }
        var pressed = false, last = "", n = 0
        Timer.scheduledTimer(withTimeInterval: 0.25, repeats: true) { _ in
            MainActor.assumeIsolated {
                let node = feed.status?["node"] ?? J(nil)
                if let a = act, !pressed, feed.status != nil { pressed = true; feed.perform(a, ask: false) }
                // `--do pause-ask|restart-ask`: as a click does it, the question drawn to <shots>/question.png, then Cancel.
                if let d = arg("--do"), d.hasSuffix("-ask"), let a = NodeAction(rawValue: String(d.dropLast(4))), !pressed, feed.status != nil {
                    pressed = true
                    DispatchQueue.main.asyncAfter(deadline: .now() + 1) {
                        if let d = dir, let v = NSApp.modalWindow?.contentView, let png = Snapshot.png(of: v) { try? png.write(to: URL(fileURLWithPath: "\(d)/question.png")); print("\(d)/question.png") }
                        NSApp.abortModal()
                    }
                    feed.perform(a)
                }
                let key = "\(feed.busy?.rawValue ?? "-") \(node["running"].bool) \(node["paused"].bool) \(feed.actionError ?? "")"
                guard let dir, key != last, feed.status != nil else { return }
                last = key
                n += 1
                let name = "\(dir)/\(String(format: "%02d", n))-\(feed.busy.map { "busy-\($0.rawValue)" } ?? (feed.actionError != nil ? "failed" : node["paused"].bool ? "paused" : node["running"].bool ? "running" : "not-running")).png"
                DispatchQueue.main.asyncAfter(deadline: .now() + 0.5) {
                    guard let v = NSApp.windows.first(where: { $0.title == "Pavilion Monitor" })?.contentView, let png = Snapshot.png(of: v) else { return }
                    try? png.write(to: URL(fileURLWithPath: name))
                    print(name)
                }
            }
        }
    }
}
#endif
