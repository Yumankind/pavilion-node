// Pavilion Monitor: what this Mac does for the pavilion, live (docs/MACHINES.md §5d, node/src/monitor.rs).
//
// It runs the node it came with, `pavilion-node status --json --follow`, and draws each line. The menu-bar item opens a
// short summary; the window has the pages: who may use this Mac, work, VMs, devices, models, health, AI accounts, limits
// and settings. It opens no port and sends nothing anywhere.
// The node's one button fits its state (NodeAction): Start (`service start`), Resume (`resume`), or a quiet Pause
// (`pause`, asked first) with Restart (`service restart`) beside it. "Pause here" (docs/MACHINE-ACCESS.md §7b) runs
// `access pause` / `access resume`, which only narrow who may use this Mac. Settings, Models and Devices run other fixed
// commands of that same node, by argument list, never through a shell; Limits saves the ceiling through macOS's own
// administrator prompt (Admin). Pavilions lists the pavilions this Mac works for, with a pause for each (`pause
// --pavilion`), what it may use here (`pavilions allow|deny`) and Leave (`leave <pavilion> --yes`). `setup terminal add` is the Terminal command's button, and Pavilion Node's window opens
// to join or add the firewall rule.
//
// It lives inside Pavilion Node.app (Contents/Helpers/Pavilion Monitor.app) and finds the node two folders up.
// `--snapshot <out.png> [--width <pt>] [--dark] [--from <status.json>] [--page <page>] [--settings|--devices|--models <file.json>]
// [--busy <action>] [--failed <words>] [--terminal missing|adding|added|ready|<error>]` renders one reading to a picture
// and quits (for docs and checks). `--snapshot-menu <out.png> [--from <file.json>] [--dark]` does the same for the menu.
import AppKit
import CryptoKit
import Combine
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

/// Who can see this Mac's own screen: the words of `pavilion-node screen` (node/src/screen_here.rs).
struct ScreenWho {
    let word: String, title: String, about: String
    static let all = [
        ScreenWho(word: "nobody", title: "Nobody", about: "While you use this Mac"),
        ScreenWho(word: "ask", title: "Ask me each time", about: "You press Allow here first"),
        ScreenWho(word: "let", title: "Owners, without asking", about: "For when you are away"),
    ]
}

/// What the node's button does. The Linux and Windows windows choose the same way (node/desktop/src/model.rs).
enum NodeAction: String {
    case start, resume, pause, restart
    var label: String { switch self { case .start: return "Start"; case .resume: return "Resume"; case .pause: return "Pause all work"; case .restart: return "Restart" } }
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
    /// The running node is older than this app and doesn't mind Pause here (with all work paused it takes none anyway).
    static func deaf(_ node: J) -> Bool { node["running"].bool && node["run_older"].bool && !node["paused"].bool }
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
    /// A page the menu asks the window for.
    @Published var goTo: Page? = nil
    /// The graphs: the node's last hour with the newest reading, or what this app has seen.
    @Published var hist = Hist()
    private var local = Hist()
    private var proc: Process?
    private var buffer = Data()
    private var doneBy: Date? = nil

    /// The node beside this app: Pavilion Node.app/Contents/MacOS/pavilion-node, else an installed one.
    static func nodeBinary() -> URL? {
        #if DEBUG
        if let p = AdminStep.given["PAVILION_NODE_BIN"] { return URL(fileURLWithPath: p) }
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
        p.environment = AdminStep.given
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
        alert.icon = NSImage(systemSymbolName: yes.hasPrefix("Pause") ? "pause.circle" : "arrow.clockwise.circle", accessibilityDescription: nil)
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
        p.environment = AdminStep.given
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

    /// What the last Pause or Resume said, for a few seconds.
    @Published var said: String? = nil
    @Published var pausing = false
    /// Pauses (true) or resumes (false) this Mac for people's work: one of two fixed commands of the node beside it.
    func setPausedHere(_ on: Bool) { switchHere(on ? ["access", "pause", "paused from Pavilion Monitor"] : ["access", "resume"]) }
    /// Who can see this Mac's own screen: nobody, ask, let; never past its limits (docs/MACHINE-ACCESS.md §7c).
    func setScreen(_ who: String) { switchHere(["screen", who]) }
    private func switchHere(_ arguments: [String]) {
        guard !pausing, let bin = Feed.nodeBinary() else { return }
        pausing = true
        let p = Process()
        p.executableURL = bin
        p.environment = AdminStep.given
        p.arguments = arguments
        let out = Pipe()
        p.standardOutput = out
        p.standardError = out
        p.terminationHandler = { [weak self] proc in
            let text = String(decoding: out.fileHandleForReading.readDataToEndOfFile().prefix(600), as: UTF8.self)
            let line = text.split(separator: "\n").first.map(String.init) ?? ""
            DispatchQueue.main.async {
                self?.pausing = false
                self?.said = proc.terminationStatus == 0 ? line : "Couldn't: \(line)"
                DispatchQueue.main.asyncAfter(deadline: .now() + 6) { self?.said = nil }
            }
        }
        do { try p.run() } catch { pausing = false; said = "Couldn't start the node: \(error.localizedDescription)" }
    }

    // MARK: Settings, and the commands that change them

    /// `pavilion-node settings --json`: what the Settings page shows. Read when the page opens and after each change.
    @Published var settings: J? = nil
    /// One running or finished command per control: its output (the last 8 000 characters) and whether it worked.
    struct Job { var running = true; var out = ""; var ok: Bool? = nil }
    @Published var jobs: [String: Job] = [:]

    /// `pavilion-node devices status --json`: the Devices page (asks macOS what the app may use, without prompts).
    @Published var devices: J? = nil
    /// `pavilion-node models catalog --json`: the Models page (every model, its engine and state; Ollama's chat models).
    @Published var models: J? = nil
    func loadModels() { capture(["models", "catalog", "--json"]) { [weak self] code, out in
        if code == 0, let d = out.data(using: .utf8), let v = try? JSONSerialization.jsonObject(with: d) { self?.models = J(v) } } }
    /// `pavilion-node space --json`: the Storage page (StorageView.swift).
    @Published var space: J? = nil
    @Published var spaceBusy = false
    @Published var spaceProblem: String? = nil
    func loadSpace() {
        if spaceBusy { return }
        spaceBusy = true
        capture(["space", "--json"]) { [weak self] code, out in
            guard let self else { return }
            self.spaceBusy = false
            if code == 0, let d = out.data(using: .utf8), let v = try? JSONSerialization.jsonObject(with: d) { self.space = J(v); self.spaceProblem = nil }
            else if self.space == nil { self.spaceProblem = "This couldn’t be measured now: \(Feed.plainError(out))" }
        }
    }
    func loadDevices() { capture(["devices", "status", "--json"]) { [weak self] code, out in
        if code == 0, let d = out.data(using: .utf8), let v = try? JSONSerialization.jsonObject(with: d) { self?.devices = J(v) } } }

    /// Runs one of the node's commands and hands its output (stdout, else stderr) to `done` on the main queue.
    func capture(_ args: [String], _ done: @escaping (Int32, String) -> Void) {
        guard let bin = Feed.nodeBinary() else { done(-1, "Pavilion Node isn't installed beside this app."); return }
        DispatchQueue.global(qos: .userInitiated).async {
            let p = Process(); p.executableURL = bin; p.environment = AdminStep.given; p.arguments = args
            let out = Pipe(), err = Pipe(); p.standardOutput = out; p.standardError = err; p.standardInput = FileHandle.nullDevice
            guard (try? p.run()) != nil else { DispatchQueue.main.async { done(-1, "Couldn't start the node.") }; return }
            var o = Data(), e = Data()
            let g = DispatchGroup()
            g.enter(); DispatchQueue.global().async { o = out.fileHandleForReading.readDataToEndOfFile(); g.leave() }
            g.enter(); DispatchQueue.global().async { e = err.fileHandleForReading.readDataToEndOfFile(); g.leave() }
            g.wait(); p.waitUntilExit()
            let text = p.terminationStatus == 0 ? String(decoding: o, as: UTF8.self) : String(decoding: e.isEmpty ? o : e, as: UTF8.self)
            DispatchQueue.main.async { done(p.terminationStatus, String(text.suffix(400_000))) }
        }
    }

    func loadSettings() { capture(["settings", "--json"]) { [weak self] code, out in
        if code == 0, let d = out.data(using: .utf8), let v = try? JSONSerialization.jsonObject(with: d) { self?.settings = J(v) } } }

    /// Runs one of the node's own commands for the control `id`: words this app fixes, plus at most a folder the person
    /// picked or fields they typed, each one argument. No shell. A command that asks [y/N] reads end of file: no.
    func run(_ id: String, _ args: [String]) {
        guard jobs[id]?.running != true, let bin = Feed.nodeBinary() else { return }
        jobs[id] = Job()
        let p = Process()
        p.executableURL = bin
        p.environment = AdminStep.given
        p.arguments = args
        let pipe = Pipe()
        p.standardOutput = pipe
        p.standardError = pipe
        p.standardInput = FileHandle.nullDevice
        let add: (String) -> Void = { [weak self] t in
            DispatchQueue.main.async { guard let self, var j = self.jobs[id] else { return }; j.out = String((j.out + t).suffix(8000)); self.jobs[id] = j }
        }
        pipe.fileHandleForReading.readabilityHandler = { h in let d = h.availableData; if !d.isEmpty { add(String(decoding: d, as: UTF8.self)) } }
        p.terminationHandler = { [weak self] proc in
            pipe.fileHandleForReading.readabilityHandler = nil
            let rest = pipe.fileHandleForReading.readDataToEndOfFile()
            if !rest.isEmpty { add(String(decoding: rest, as: UTF8.self)) }
            DispatchQueue.main.async {
                if var j = self?.jobs[id] { j.running = false; j.ok = proc.terminationStatus == 0; self?.jobs[id] = j }
                self?.loadSettings()
                if id.hasPrefix("perm-") || id.hasPrefix("scan-") { self?.loadDevices() }
                if id.hasPrefix("model-") || id.hasPrefix("ollama-") { self?.loadModels() }
                if id.hasPrefix("space-") || id.hasSuffix("storage") { self?.loadSpace() }
            }
        }
        do { try p.run() } catch { jobs[id] = Job(running: false, out: "Couldn't start the node: \(error.localizedDescription)", ok: false) }
    }

    private func take(_ d: Data) {
        buffer.append(d)
        while let nl = buffer.firstIndex(of: 0x0A) {
            let line = buffer.subdata(in: buffer.startIndex..<nl)
            buffer.removeSubrange(buffer.startIndex...nl)
            if let obj = try? JSONSerialization.jsonObject(with: line) {
                hist = Hist.of(J(obj), local: &local)
                status = J(obj); problem = nil
                if let a = busy, doneBy != nil, a.done(J(obj)["node"]) { busy = nil; doneBy = nil }
            }
        }
        if buffer.count > 4 << 20 { buffer.removeAll() } // never grow without end
        if Date().timeIntervalSince(looked) > 60 { looked = Date(); Fresh.reopenIfReplaced() }
    }
    private var looked = Date.distantPast
}

/// An update replaces this app on disk, not the copy already running in the menu bar, and its feed (`status --follow`)
/// is a process of its own that outlives the node's restarts. 11 Dec 2026: the copy opened on 10 Dec kept showing 0.4.0's
/// screens, graphs missing, through two updates. So once a minute: when the app on disk says another version than this
/// copy, this opens that one and quits (its feed stops with it). Once per run, so a failed open never loops.
enum Fresh {
    static let running = Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String
    static var onDisk: String? {
        (NSDictionary(contentsOf: Bundle.main.bundleURL.appendingPathComponent("Contents/Info.plist")) as? [String: Any])?["CFBundleShortVersionString"] as? String
    }
    private static var tried = false
    static func reopenIfReplaced() {
        guard !tried, let r = running, let d = onDisk, d != r else { return }
        tried = true
        let c = NSWorkspace.OpenConfiguration()
        c.createsNewApplicationInstance = true
        NSWorkspace.shared.openApplication(at: Bundle.main.bundleURL, configuration: c) { app, err in
            DispatchQueue.main.async { if app != nil && err == nil { NSApp.terminate(nil) } }
        }
    }
}

// MARK: - Joining and the firewall rule

/// Pavilion Node's window does both (node/macos/setup, docs/MAC-INSTALL.md). This app only opens it.
enum SetupWindow {
    /// The file the rule's installer leaves, so it comes back after a restart.
    static var firewallThere: Bool { FileManager.default.fileExists(atPath: "/Library/LaunchDaemons/com.cloudpavilion.pf.plist") }
    /// `add`: to join another pavilion beside the ones this Mac works for.
    static func open(add: Bool = false) {
        guard let bin = Feed.nodeBinary() else { return }
        let c = NSWorkspace.OpenConfiguration()
        c.createsNewApplicationInstance = true
        c.arguments = ["setup", "window"] + (add ? ["--add"] : [])
        NSWorkspace.shared.openApplication(at: bin.resolvingSymlinksInPath().deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent(), configuration: c)
    }
}

// MARK: - Words and numbers

enum Fmt {
    /// A number as this Mac's owner writes them.
    static func num(_ n: Double, _ digits: Int = 0) -> String { n.formatted(.number.precision(.fractionLength(digits))) }
    static func mib(_ n: Double?) -> String {
        guard let n else { return "—" }
        if n >= 1024 * 100 { return "\(num(n / 1024)) GiB" }
        if n >= 1024 { return "\(num(n / 1024, 1)) GiB" }
        return "\(num(n)) MiB"
    }
    static func rate(_ b: Double?) -> String {
        guard let b else { return "—" }
        if b >= 1_048_576 { return "\(num(b / 1_048_576, 1)) MiB/s" }
        if b >= 1024 { return "\(num(b / 1024)) KiB/s" }
        return "\(num(b)) B/s"
    }
    static func dur(_ s: Int?) -> String {
        guard let s else { return "—" }
        if s >= 86_400 { return "\(s / 86_400)d \(s % 86_400 / 3600)h" }
        if s >= 3600 { return String(format: "%dh %02dm", s / 3600, s % 3600 / 60) }
        if s >= 60 { return String(format: "%dm %02ds", s / 60, s % 60) }
        return "\(s)s"
    }
    private static let iso = ISO8601DateFormatter()
    private static let clock: DateFormatter = { let f = DateFormatter(); f.dateStyle = .none; f.timeStyle = .medium; return f }()
    /// An ISO 8601 time from the node, as this Mac shows the time.
    static func time(_ s: String?) -> String { s.flatMap(iso.date(from:)).map(clock.string(from:)) ?? "—" }
    private static let day: DateFormatter = { let f = DateFormatter(); f.setLocalizedDateFormatFromTemplate("dMMMjmm"); return f }()
    /// A clock time today, else the day and the time (a list signed last week, an old use).
    static func when(_ s: String?) -> String {
        guard let d = s.flatMap(iso.date(from:)) else { return "—" }
        return Calendar.current.isDateInToday(d) ? clock.string(from: d) : day.string(from: d)
    }
    private static let hm: DateFormatter = { let f = DateFormatter(); f.dateStyle = .none; f.timeStyle = .short; return f }()
    /// Like `when`, without seconds (the menu).
    static func short(_ s: String?) -> String {
        guard let d = s.flatMap(iso.date(from:)) else { return "—" }
        return Calendar.current.isDateInToday(d) ? hm.string(from: d) : day.string(from: d)
    }
    static func pct(_ p: Double?) -> String { p.map { ($0 / 100).formatted(.percent.precision(.fractionLength(0))) } ?? "—" }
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

// MARK: - Graphs

/// The last hour of health, for graphs: the node's own record (`history`, one sample every 10 s, kept by `run`), with
/// this reading as the newest point; or, from a node that doesn't keep one, the readings this app has seen (every 2 s).
struct Hist {
    static let names = ["cpu_pct", "memory_used_pct", "swap_used_mib", "rx_bytes_per_s", "tx_bytes_per_s", "vms_running", "vm_memory_mib", "vm_disk_free_mib"]
    var every: Double = 2
    var s: [String: [Double?]] = [:]
    subscript(_ k: String) -> [Double?] { s[k] ?? [] }
    var count: Int { self["cpu_pct"].count }
    var fromNode = false
    /// Where the numbers come from, in words.
    var fromNodeWord: String { fromNode ? "sampled by the node every \(Int(every)) s" : "since this window opened" }
    /// "last 60 min", "last 4 min": how far back the graphs go.
    var span: String {
        let sec = Double(max(count - 1, 0)) * every
        return sec < 60 ? "collecting…" : "last \(Int((sec / 60).rounded())) min"
    }

    /// The same numbers from one reading.
    static func point(_ r: J) -> [String: Double?] {
        let h = r["host"], m = h["memory"], net = h["network"]
        let running = r["vms"].arr.filter { $0["state"].str == "running" }
        let vmDrive = h["drives"].arr.first { d in d["uses"].arr.contains { $0.str == "VM storage" } }
        return ["cpu_pct": h["cpu"]["used_pct"].num, "memory_used_pct": m["free_pct"].num.map { 100 - $0 }, "swap_used_mib": m["swap_used_mib"].num,
                "rx_bytes_per_s": net["rx_bytes_per_s"].num, "tx_bytes_per_s": net["tx_bytes_per_s"].num, "vms_running": Double(running.count),
                "vm_memory_mib": running.compactMap { $0["memory_used_mib"].num }.reduce(0, +), "vm_disk_free_mib": vmDrive?["free_mib"].num]
    }

    mutating func append(_ p: [String: Double?], keep: Int) {
        for n in Hist.names {
            var a = s[n] ?? []
            a.append(p[n] ?? nil)
            if a.count > keep { a.removeFirst(a.count - keep) }
            s[n] = a
        }
    }

    /// The graphs for a reading; `local` is this app's own record, used when the node keeps none.
    static func of(_ r: J, local: inout Hist) -> Hist {
        let p = point(r), h = r["history"]
        if let every = h["every_s"].num, every > 0 {
            var out = Hist()
            out.every = every
            out.fromNode = true
            for n in names { out.s[n] = Array(h[n].arr.map { $0.num }.suffix(720)) }
            out.append(p, keep: 721)
            return out
        }
        local.every = 2
        local.append(p, keep: 1800)
        return local
    }
}

/// A flat line graph: a line over a light fill, no axes; `second` is a dashed second line on the same scale.
struct Sparkline: View {
    let values: [Double?]
    var second: [Double?]? = nil
    /// A fixed top (100 for a share); else a little over the highest value.
    var top: Double? = nil
    var color: Color

    var body: some View {
        GeometryReader { g in
            let all = (values + (second ?? [])).compactMap { $0 }
            let hi = max(top ?? (all.max() ?? 0) * 1.15, 1e-9)
            ZStack(alignment: .bottomLeading) {
                Rectangle().fill(Color.secondary.opacity(0.18)).frame(height: 1)
                Sparkline.path(values, hi, g.size, closed: true).fill(color.opacity(0.13))
                Sparkline.path(values, hi, g.size, closed: false).stroke(color, style: StrokeStyle(lineWidth: 1.5, lineJoin: .round))
                if let s = second { Sparkline.path(s, hi, g.size, closed: false).stroke(color.opacity(0.6), style: StrokeStyle(lineWidth: 1.2, dash: [3, 2])) }
            }
        }
    }

    /// The line, broken where a value is missing; `closed` fills each piece down to the bottom.
    static func path(_ v: [Double?], _ hi: Double, _ size: CGSize, closed: Bool) -> Path {
        var p = Path()
        guard v.count > 1 else { return p }
        let dx = size.width / CGFloat(v.count - 1)
        var piece: [CGPoint] = []
        func flush() {
            guard piece.count > 1 else { piece = []; return }
            if closed {
                p.move(to: CGPoint(x: piece[0].x, y: size.height))
                piece.forEach { p.addLine(to: $0) }
                p.addLine(to: CGPoint(x: piece[piece.count - 1].x, y: size.height))
                p.closeSubpath()
            } else {
                p.move(to: piece[0])
                piece.dropFirst().forEach { p.addLine(to: $0) }
            }
            piece = []
        }
        for (i, x) in v.enumerated() {
            if let x { piece.append(CGPoint(x: CGFloat(i) * dx, y: size.height - CGFloat(min(max(x / hi, 0), 1)) * size.height)) } else { flush() }
        }
        flush()
        return p
    }
}

/// One graph with its name, the value now, and what it shows.
struct Graph: View {
    let title: String
    let value: String
    let values: [Double?]
    var second: [Double?]? = nil
    var top: Double? = nil
    var color: Color = Tone.ok.color
    var note: String? = nil
    var span = ""
    var height: CGFloat = 56
    var body: some View {
        VStack(alignment: .leading, spacing: 5) {
            HStack(alignment: .firstTextBaseline) {
                Text(title).font(.system(size: 12, weight: .medium))
                Spacer(minLength: 8)
                Text(value).font(.system(size: 12).monospacedDigit()).foregroundStyle(.secondary).lineLimit(1)
            }
            Sparkline(values: values, second: second, top: top, color: color).frame(height: height)
            HStack(alignment: .firstTextBaseline) {
                Text(span).foregroundStyle(.secondary)
                Spacer(minLength: 8)
                if let note { Text(note).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle) }
            }
            .font(.system(size: 10).monospacedDigit())
        }
        .padding(.vertical, 8)
    }
}

extension Color { static let net = Color(red: 0.24, green: 0.48, blue: 0.86) }

/// Pavilion Accounts, beside this app in Pavilion Node.app.
func openAccounts() {
    let app = Bundle.main.bundleURL.deletingLastPathComponent().appendingPathComponent("Pavilion Accounts.app")
    if FileManager.default.fileExists(atPath: app.path) { NSWorkspace.shared.open(app) }
}

// MARK: - Pages

/// The window's pages: all about this Mac. A member's own things (tasks, projects, their Steward) are on the web.
enum Page: String, CaseIterable, Identifiable {
    case overview = "Overview", pavilions = "Pavilions", access = "Who may use it", work = "Work", vms = "VMs", storage = "Storage", devices = "Devices", models = "Models", health = "Health", accounts = "AI accounts", limits = "Limits", settings = "Settings"
    var id: String { rawValue }
    var symbol: String {
        switch self {
        case .overview: return "square.grid.2x2"
        case .pavilions: return "building.columns"
        case .access: return "person.2"
        case .work: return "list.bullet"
        case .vms: return "shippingbox"
        case .storage: return "internaldrive"
        case .devices: return "dot.radiowaves.left.and.right"
        case .models: return "cpu"
        case .health: return "waveform.path.ecg"
        case .accounts: return "key"
        case .limits: return "lock.shield"
        case .settings: return "gearshape"
        }
    }
}

/// One pavilion this Mac works for, as `pavilion-node status --json` lists it (node/src/pavilions.rs).
struct Pavilion: Identifiable {
    let id: String, name: String, host: String, state: String, why: String?
    /// The one this Mac joined first: it uses the Mac as its limits say, and the node's own settings are with it.
    let first: Bool
    /// Paused by itself; "Pause all work" is another thing.
    let paused: Bool
    let running: Int, waiting: Int
    let shares: [String: Bool]
    /// What a second pavilion may use only when the person here says so: the node's word, its title, what it means.
    static let mayUse: [(word: String, title: String, about: String)] = [
        ("plans", "Your AI plans", "Your Claude and Codex sign-ins. Its work counts against your plan."),
        ("devices", "Devices", "Cameras, lights and the other devices your limits allow."),
        ("network", "Your home network", "The addresses on it your limits allow."),
    ]
    static func all(_ s: J?) -> [Pavilion] {
        (s?["pavilions"].arr ?? []).compactMap { p in
            guard let id = p["id"].str else { return nil }
            return Pavilion(id: id, name: p["label"].str ?? p["name"].str ?? "Pavilion", host: p["host"].str ?? "", state: p["state"].str ?? "", why: p["why"].str, first: p["first"].bool,
                            paused: p["paused"].bool, running: p["running"].int ?? 0, waiting: p["waiting"].int ?? 0,
                            shares: Dictionary(uniqueKeysWithValues: mayUse.map { ($0.word, p["shares"][$0.word].bool) }))
        }
    }
    var words: String {
        switch state {
        case "connected": return "Connected"
        case "paused": return "Paused"
        case "removed": return "It removed this Mac"
        case "stopped": return "Not running"
        default: return "Connecting…"
        }
    }
    var work: String? {
        let w = [running > 0 ? "\(running) running" : nil, waiting > 0 ? "\(waiting) waiting" : nil].compactMap { $0 }
        return w.isEmpty ? nil : w.joined(separator: ", ")
    }
    var tone: Tone { switch state { case "connected": return .ok; case "paused", "connecting": return .warn; case "removed": return .bad; default: return .off } }
    var web: URL? { webAt(host) }
    static let leaveBody = "Its work here stops, and this Mac's key, sandboxes and files for it are deleted. Your other pavilions go on. To come back, join it again with a new code."
}

/// The pavilion's web console, where a member's own things are: the Gate's address (it serves the console).
func webURL(_ s: J?) -> URL? { webAt(s?["gate"]["host"].str) ?? Pavilion.all(s).lazy.compactMap(\.web).first }
func webAt(_ host: String?) -> URL? {
    guard let host, !host.isEmpty,
          host.unicodeScalars.allSatisfy({ CharacterSet.alphanumerics.contains($0) || $0 == "." || $0 == "-" || $0 == ":" }) else { return nil }
    return URL(string: "https://\(host)/")
}

struct Sidebar: View {
    let page: Page
    var choose: ((Page) -> Void)? = nil
    var web: URL? = nil
    var body: some View {
        VStack(alignment: .leading, spacing: 2) {
            ForEach(Page.allCases) { p in
                Button { choose?(p) } label: {
                    HStack(spacing: 8) {
                        Image(systemName: p.symbol).font(.system(size: 12)).frame(width: 16)
                        Text(p.rawValue).font(.system(size: 13))
                        Spacer(minLength: 0)
                    }
                    .padding(.horizontal, 8).padding(.vertical, 5)
                    .background(RoundedRectangle(cornerRadius: 6).fill(p == page ? Color.primary.opacity(0.08) : .clear))
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .foregroundStyle(p == page ? Color.primary : Color.secondary)
            }
            Spacer(minLength: 24)
            Hairline().padding(.bottom, 8)
            Button { if let web { NSWorkspace.shared.open(web) } } label: {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Your pavilion ↗").font(.system(size: 13))
                    Text("Tasks, projects and your Steward are on the web.").font(.system(size: 11)).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                }
                .padding(.horizontal, 8).contentShape(Rectangle())
            }
            .buttonStyle(.plain).disabled(web == nil)
        }
        .padding(.vertical, 14).padding(.horizontal, 8)
    }
}

/// The narrow window's page picker: the pages as a wrapped row of words.
struct PageRow: View {
    let page: Page
    var choose: ((Page) -> Void)? = nil
    var body: some View {
        let all = Page.allCases, rows = stride(from: 0, to: all.count, by: 4).map { Array(all[$0..<min($0 + 4, all.count)]) }
        VStack(alignment: .leading, spacing: 6) {
            ForEach(0..<rows.count, id: \.self) { i in
                HStack(spacing: 14) {
                    ForEach(rows[i]) { p in
                        Button { choose?(p) } label: {
                            Text(p.rawValue).font(.system(size: 12, weight: p == page ? .semibold : .regular))
                                .foregroundStyle(p == page ? Color.primary : Color.secondary)
                        }
                        .buttonStyle(.plain)
                    }
                }
            }
        }
        .padding(.vertical, 10)
    }
}

// MARK: - Settings

/// Asks before a change that stops work, downloads a lot or moves files.
@MainActor func confirm(_ title: String, _ text: String, _ ok: String) -> Bool {
    let a = NSAlert()
    a.messageText = title
    a.informativeText = text
    a.addButton(withTitle: ok)
    a.addButton(withTitle: "Cancel")
    NSApp.activate(ignoringOtherApps: true)
    return a.runModal() == .alertFirstButtonReturn
}

/// A folder the person picks; nil when they cancel.
@MainActor func pickFolder(_ prompt: String) -> String? {
    let p = NSOpenPanel()
    p.canChooseDirectories = true
    p.canChooseFiles = false
    p.canCreateDirectories = true
    p.allowsMultipleSelection = false
    p.prompt = prompt
    NSApp.activate(ignoringOtherApps: true)
    return p.runModal() == .OK ? p.url?.path : nil
}

/// One setting: its name and control on a line, its state, one line on what it does, and what its command said.
struct Setting<Controls: View>: View {
    let title: String
    let state: String
    var tone: Tone? = nil
    let detail: String
    var job: Feed.Job? = nil
    var tall = false
    @ViewBuilder var controls: Controls
    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack(alignment: .firstTextBaseline, spacing: 8) {
                Text(title).font(.system(size: 13, weight: .semibold))
                Spacer(minLength: 8)
                controls
            }
            HStack(alignment: .firstTextBaseline, spacing: 6) {
                if let tone { Circle().fill(tone.color).frame(width: 7, height: 7) }
                Text(state).font(.system(size: 12)).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
            Text(detail).font(.system(size: 11)).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            if let job { JobOutput(job: job, tall: tall) }
        }
        .padding(.vertical, 12)
    }
}

/// What a command said: its last lines, or all of it in a box that scrolls.
struct JobOutput: View {
    let job: Feed.Job
    var tall = false
    var body: some View {
        let lines = job.out.split(separator: "\n", omittingEmptySubsequences: false).map(String.init)
        let text = Text(tall ? job.out : lines.suffix(8).joined(separator: "\n"))
            .font(.system(size: 11).monospaced()).foregroundStyle(.secondary).textSelection(.enabled)
            .frame(maxWidth: .infinity, alignment: .leading).fixedSize(horizontal: false, vertical: true)
        VStack(alignment: .leading, spacing: 4) {
            if job.running { Text("Working…").font(.system(size: 11)).foregroundStyle(.secondary) }
            else if job.ok == false { Text("Didn't work").font(.system(size: 11, weight: .medium)).foregroundStyle(Tone.bad.color) }
            if !job.out.isEmpty {
                if tall { ScrollView { text }.frame(maxHeight: 240) } else { text }
            }
        }
        .padding(.leading, 10)
        .overlay(alignment: .leading) { Rectangle().fill(Color.secondary.opacity(0.25)).frame(width: 2) }
        .padding(.top, 4)
    }
}

/// The pavilions this Mac works for: each one's state, its pause, and what it may use here. They never see each other;
/// they take turns for this Mac's room.
struct PavilionsPage: View {
    let s: J
    let feed: Feed?
    var body: some View {
        let all = Pavilion.all(s), pausedAll = s["node"]["paused"].bool, screen = s["ceiling"]["screen"]
        VStack(alignment: .leading, spacing: 0) {
            HStack(alignment: .firstTextBaseline) {
                SectionTitle(title: "Pavilions", detail: all.count > 1 ? "they take turns, and never see each other" : nil)
                if !all.isEmpty { Button("Add a pavilion…") { SetupWindow.open(add: true) }.controlSize(.small) }
            }
            if s["pavilions"].isNil {
                Text("The node running now is older and doesn't say. Restart it to see them.").font(.system(size: 12)).foregroundStyle(.secondary).padding(.vertical, 8)
            } else if all.isEmpty {
                // The button to join is in the header above.
                Text("The pavilions this Mac works for show here.").font(.system(size: 12)).foregroundStyle(.secondary).padding(.vertical, 8)
            }
            ForEach(all) { p in one(p, all.count, pausedAll); Hairline() }
            if !all.isEmpty, screen["watch"].bool, let who = screen["who"].str {
                let choice = Choice(options: ScreenWho.all.map { ($0.word, $0.title) }, value: Binding(get: { who }, set: { if $0 != who { feed?.setScreen($0) } }), enabled: feed?.pausing != true)
                let title = Text("Who can see this screen").font(.system(size: 13, weight: .semibold)).fixedSize()
                VStack(alignment: .leading, spacing: 4) {
                    ViewThatFits(in: .horizontal) {
                        HStack(alignment: .firstTextBaseline, spacing: 8) { title; Spacer(minLength: 8); choice }
                        VStack(alignment: .leading, spacing: 4) { title; choice }
                    }
                    Text(ScreenWho.all.first { $0.word == who }?.about ?? "Nobody").font(.system(size: 12)).foregroundStyle(.secondary)
                    Text(all.count > 1 ? "One answer for this Mac: it holds for every pavilion." : "Only this Mac's screen, mouse and keyboard. Work goes on.")
                        .font(.system(size: 11)).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                }
                .padding(.vertical, 12)
                if let said = feed?.said { Text(said).font(.system(size: 11)).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true).padding(.bottom, 4) }
            }
        }
    }
    @ViewBuilder func one(_ p: Pavilion, _ count: Int, _ pausedAll: Bool) -> some View {
        let id = "pavilion-\(p.id)", job = feed?.jobs[id], busy = job?.running == true
        VStack(alignment: .leading, spacing: 4) {
            HStack(alignment: .firstTextBaseline, spacing: 8) {
                Text(p.name).font(.system(size: 13, weight: .semibold)).lineLimit(1).truncationMode(.middle)
                Spacer(minLength: 8)
                if let u = p.web { Button("Open ↗") { NSWorkspace.shared.open(u) }.buttonStyle(.plain).font(.system(size: 11)).foregroundStyle(.secondary).accessibilityLabel("Open \(p.name) on the web") }
                if p.state != "removed" {
                    Button(p.paused ? "Resume" : "Pause") { feed?.run(id, [p.paused ? "resume" : "pause", "--pavilion", p.id]) }
                        .controlSize(.small).disabled(busy || (pausedAll && !p.paused))
                        .help(pausedAll && !p.paused ? "All work on this Mac is paused already." : p.paused ? "It may use this Mac again." : "Its work here stops, and it gets no more until you resume.")
                        .accessibilityLabel("\(p.paused ? "Resume" : "Pause") \(p.name)")
                }
                Button("Leave…") { if confirm("Leave \(p.name)?", Pavilion.leaveBody, "Leave") { feed?.run(id, ["leave", p.id, "--yes"]) } }
                    .controlSize(.small).disabled(busy).accessibilityLabel("Leave \(p.name)")
            }
            HStack(alignment: .firstTextBaseline, spacing: 6) {
                Circle().fill(p.tone.color).frame(width: 7, height: 7)
                Text([p.words, p.work, p.host].compactMap { $0 }.filter { !$0.isEmpty }.joined(separator: " · ")).font(.system(size: 12)).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
            if let why = p.why, p.state != "paused" { Text(why.prefix(1).uppercased() + why.dropFirst()).font(.system(size: 11)).foregroundStyle(p.state == "removed" ? Tone.bad.color : .secondary).fixedSize(horizontal: false, vertical: true) }
            if p.first && count > 1 { Text("Your first one here: it uses this Mac as its limits say.").font(.system(size: 11)).foregroundStyle(.secondary) }
            if !p.first && p.state != "removed" {
                Text("It may use").font(.system(size: 11, weight: .medium)).foregroundStyle(.secondary).padding(.top, 6)
                ForEach(Pavilion.mayUse, id: \.word) { u in
                    Check(title: u.title, detail: u.about, on: Binding(get: { p.shares[u.word] == true }, set: { feed?.run(id, ["pavilions", $0 ? "allow" : "deny", p.id, u.word]) }), enabled: !busy)
                }
            }
            // What went wrong; a change that worked shows in the lines above.
            if let job, job.ok != true { JobOutput(job: job) }
        }
        .padding(.vertical, 12)
    }
}

/// Settings this Mac's person can change without an administrator. Each control runs one of the node's commands.
struct SettingsPage: View {
    let s: J
    let feed: Feed?
    var live = true
    var choose: ((Page) -> Void)? = nil
    @State private var cmd = ""
    @State private var image = ""
    @State private var version = ""

    var body: some View {
        let st = feed?.settings ?? J(nil)
        let job = { (id: String) in feed?.jobs[id] }
        let run: (String, [String]) -> Void = { id, args in feed?.run(id, args) }
        let busy = { (id: String) in feed?.jobs[id]?.running == true }
        VStack(alignment: .leading, spacing: 0) {
            SectionTitle(title: "Settings", detail: "this Mac only")
            if st.isNil { Text(feed == nil ? "—" : "Reading…").font(.system(size: 12)).foregroundStyle(.secondary).padding(.vertical, 8) }
            else {
                // Starts by itself
                let svc = st["service"], installed = svc["installed"].bool
                Setting(title: "Start at login", state: installed ? "Starts by itself when you log in" : "Doesn't start by itself", tone: installed ? .ok : .off,
                        detail: "Runs pavilion-node as you, in the background, and starts it again if it stops.", job: job("service")) {
                    Button(installed ? "Turn off" : "Turn on") {
                        if !installed { run("service", ["service", "install"]) }
                        else if confirm("Stop starting Pavilion Node at login?", "The node stops and won't start again by itself. `pavilion-node run` still works.", "Turn off") { run("service", ["service", "uninstall"]) }
                    }.controlSize(.small).disabled(busy("service"))
                }
                Hairline()
                startup(st, job, run, busy)
                // Updates
                let up = st["updates"], checked = job("update-check")
                let out = (checked?.out ?? "").contains(" is out") || (up["latest"].str.map { $0 != (st["version"].str ?? "") && up["error"].isNil } ?? false)
                let justInstalled = job("update")?.ok == true && (job("update")?.out ?? "").contains("Installed")
                Setting(title: "Updates", state: Self.updateState(st), tone: up["held_back"].isNil ? (out ? .warn : nil) : .warn,
                        detail: "\(Self.autoWords(up["level"].str))\(Self.packageWords(up["packages"]))\(up["problem"].str.map { " (\($0))" } ?? "") Each release is checked against the release keys built into the node before it is installed.",
                        job: job("update") ?? checked) {
                    Button("Check") { run("update-check", ["update", "--check"]) }.controlSize(.small).disabled(busy("update-check"))
                    if out && !justInstalled { Button("Install…") { if confirm("Install the new version?", "The node installs it now and runs it when it next starts.", "Install") { run("update", ["update"]) } }.controlSize(.small).disabled(busy("update")) }
                    if justInstalled { Text("Restart the node to use it").font(.system(size: 11)).foregroundStyle(.secondary) }
                    Button("Change…") { choose?(.limits) }.controlSize(.small)
                }
                Hairline()
                // VM storage
                let vs = st["vm_storage"]
                Setting(title: "VM storage", state: "\(vs["path"].str ?? "—") · \(Fmt.mib(vs["free_mib"].num)) free of \(Fmt.mib(vs["total_mib"].num))\(vs["missing"].bool ? " · not mounted" : "")",
                        tone: vs["missing"].bool ? .bad : nil,
                        detail: "Where VM images and disks live. Storage shows what fills it, and how to free it, move it or get more.") {
                    Button("Open Storage") { choose?(.storage) }.controlSize(.small)
                }
                Hairline()
                if let feed, feed.terminal != .unknown { command(feed); Hairline() }
                models(st, job, run, busy)
                Hairline()
                h264(st, job, run, busy)
                Hairline()
                tools(st, job, run, busy)
                Hairline()
                Setting(title: "Safety check", state: "Can a sandbox reach the services this Mac offers?",
                        detail: "Starts a small sandbox and tries each port this Mac listens on beyond itself. None should answer.", job: job("exposure")) {
                    Button("Check") { run("exposure", ["exposure"]) }.controlSize(.small).disabled(busy("exposure"))
                }
                Hairline()
                Setting(title: "What the pavilion sees", state: "This Mac's inventory, as the node sends it",
                        detail: "Hardware, sandbox runtime, models and tools; the software list is sent on its own.", job: job("inventory"), tall: true) {
                    Button("This Mac") { run("inventory", ["inventory"]) }.controlSize(.small).disabled(busy("inventory"))
                    Button("Software") { run("inventory", ["inventory", "software"]) }.controlSize(.small).disabled(busy("inventory"))
                }
            }
        }
        .onAppear { if feed?.settings == nil { feed?.loadSettings() } }
    }

    /// The Terminal command: its button, then what came of it.
    func command(_ feed: Feed) -> some View {
        let t = feed.terminal
        let failed: String? = { if case .failed(let e) = t { return e }; return nil }()
        let ready = t == .added || t == .ready
        return Setting(title: "Terminal command", state: failed ?? (t == .adding ? "Adding…" : ready ? "Ready" : "Not added"), tone: failed != nil ? .bad : ready ? .ok : .off,
                       detail: t == .added ? "Open a new Terminal window and type pavilion-node status." : "Lets you type pavilion-node in a Terminal window.") {
            if !ready { Button(failed == nil ? "Add the Terminal command" : "Try again") { feed.terminal(add: true) }.controlSize(.small).disabled(t == .adding) }
        }
    }

    func models(_ st: J, _ job: @escaping (String) -> Feed.Job?, _ run: @escaping (String, [String]) -> Void, _ busy: @escaping (String) -> Bool) -> some View {
        let m = st["models"], sto = m["storage"]
        let list = m["list"].arr.filter { ($0["size_gb"].num ?? 0) > 0 || $0["missing"].str != nil }
        return VStack(alignment: .leading, spacing: 0) {
            Setting(title: "Models", state: "\(sto["path"].str ?? "—") · \(Fmt.mib(sto["free_mib"].num)) free\(sto["missing"].bool ? " · not mounted" : "")",
                    tone: sto["missing"].bool ? .bad : nil,
                    detail: "Media models this Mac can run for the pavilion's media jobs. Moving them takes the ones already here along.", job: job("models-storage")) {
                Button("Move…") {
                    if let f = pickFolder("Use for models"), confirm("Keep models in \(f)?", "The models already here are moved there. On a drive that isn't APFS, a disk image is made for them.", "Move") {
                        run("models-storage", ["models", "storage", f, "--move", "--yes"])
                    }
                }.controlSize(.small).disabled(busy("models-storage"))
            }
            let ready = list.filter { $0["available"].bool }.count
            HStack(spacing: 8) {
                Text("\(ready) of \(list.count) media models ready here").font(.system(size: 12)).foregroundStyle(.secondary)
                Spacer()
                Button("Open Models") { choose?(.models) }.controlSize(.small)
            }.padding(.bottom, 4)
        }
        .padding(.bottom, 8)
    }

    func h264(_ st: J, _ job: @escaping (String) -> Feed.Job?, _ run: @escaping (String, [String]) -> Void, _ busy: @escaping (String) -> Bool) -> some View {
        let h = st["h264"], on = h["on"].bool
        return Setting(title: "Video streams (H.264)", state: on ? (h["usable"].bool ? "On" : "On, but \(h["why"].str ?? "not usable")") : "Off: streams are sent as pictures",
                       tone: on ? (h["usable"].bool ? .ok : .warn) : .off,
                       detail: "\(h["notice"].str ?? "OpenH264 Video Codec provided by Cisco Systems, Inc.") Switching on downloads Cisco's library, checked against Cisco's SHA-256.",
                       job: job("h264"), tall: job("h264")?.out.contains("Patent") == true) {
            Button("Licence") { run("h264", ["h264", "license"]) }.controlSize(.small).disabled(busy("h264"))
            Button(on ? "Switch off" : "Switch on…") {
                if on { run("h264", ["h264", "off"]) }
                else if confirm("Switch on H.264 for streams?", "Cisco's openh264 is downloaded from Cisco. By switching it on you accept Cisco's licence (the Licence button shows it).", "Switch on") { run("h264", ["h264", "on"]) }
            }.controlSize(.small).disabled(busy("h264"))
        }
    }

    func tools(_ st: J, _ job: @escaping (String) -> Feed.Job?, _ run: @escaping (String, [String]) -> Void, _ busy: @escaping (String) -> Bool) -> some View {
        let list = st["cli_tools"].arr
        let ok = { (t: String) in !t.isEmpty && !t.hasPrefix("-") && t.count <= 200 && !t.contains(where: { $0.isWhitespace || $0.isNewline }) }
        return VStack(alignment: .leading, spacing: 0) {
            Setting(title: "CLI tools", state: list.isEmpty ? "None offered" : "\(list.count) offered to the pavilion",
                    detail: "Programs this Mac offers for cli jobs, each in its own image. Shells, interpreters and package managers are never offered.", job: job("cli-tools")) { EmptyView() }
            ForEach(Array(list.enumerated()), id: \.offset) { _, t in
                let c = t["command"].str ?? ""
                HStack(alignment: .firstTextBaseline, spacing: 8) {
                    Text(c).font(.system(size: 12, weight: .medium))
                    Text("\(t["version"].str ?? "?") · \(t["image"].str ?? "")").font(.system(size: 11)).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
                    Spacer(minLength: 8)
                    Button("Remove") { if confirm("Stop offering \(c)?", "Jobs can't use it here any more.", "Remove") { run("cli-tools", ["cli-tools", "remove", c]) } }
                        .controlSize(.mini).disabled(busy("cli-tools") || !ok(c))
                }
                .padding(.vertical, 3)
            }
            HStack(spacing: 8) {
                field("program", $cmd).frame(width: 110)
                field("image", $image)
                field("version", $version).frame(width: 80)
                Button("Offer") { run("cli-tools", ["cli-tools", "add", cmd, image, version]); cmd = ""; image = ""; version = "" }
                    .controlSize(.small).disabled(busy("cli-tools") || !ok(cmd) || !ok(image) || !ok(version))
            }
            .padding(.vertical, 6)
        }
        .padding(.bottom, 8)
    }

    /// The version, and what the running node last found.
    static func updateState(_ st: J) -> String {
        let up = st["updates"], v = st["version"].str ?? "—"
        if let h = up["held_back"]["version"].str { return "Version \(v) · \(h) was rolled back here and won't be installed again" }
        if let t = up["trial"]["to"].str { return "Version \(v) · \(t) on trial: it goes back by itself if it doesn't start" }
        if let e = up["error"].str { return "Version \(v) · the last check failed: \(e)" }
        if let l = up["latest"].str, l != v { return "Version \(v) · \(l) is out" }
        let when = up["checked_at"].num.map { " (checked \(Fmt.when(ISO8601DateFormatter().string(from: Date(timeIntervalSince1970: $0)))))" } ?? ""
        return up["latest"].isNil ? "Version \(v)" : "Version \(v) · up to date\(when)"
    }
    /// Whether updates install by themselves: the ceiling's `updates:` (changed in Limits).
    static func autoWords(_ level: String?) -> String {
        switch level {
        case "node-only", "security-packages", "all": return "Installs new node versions by itself, once no work runs."
        default: return "Doesn't install by itself: it says when a new version is out."
        }
    }
    /// What happens to this Mac's own packages, in the node's words (docs/MACHINES.md §4b point 7).
    static func packageWords(_ p: J) -> String { p["what"].str.map { " \($0)" } ?? "" }

    /// Whether the node is back after a restart or a power cut, and whether this Mac stays awake for it.
    @ViewBuilder func startup(_ st: J, _ job: @escaping (String) -> Feed.Job?, _ run: @escaping (String, [String]) -> Void, _ busy: @escaping (String) -> Bool) -> some View {
        let up = st["startup"]
        if !up.isNil {
            let fv = up["filevault"].bool, al = up["auto_login"].bool
            let state: (String, Tone) = al ? ("This Mac logs you in by itself, so the node is back after a restart", .ok)
                : up["auto_login_other"].bool ? ("This Mac logs in another user by itself: the node waits until you log in", .warn)
                : fv ? ("FileVault is on: after a restart someone unlocks this Mac, then the node starts", .warn)
                : ("After a restart the node waits until you log in", .warn)
            Setting(title: "After a restart", state: state.0, tone: state.1,
                    detail: fv ? "That keeps this Mac's data safe if it is stolen, so it stays. macOS logs in by itself only with FileVault off."
                               : "To come back by itself: Users & Groups › Automatically log in as (macOS allows it only with FileVault off).") {
                Button("Open Users & Groups") { if let u = URL(string: "x-apple.systempreferences:com.apple.Users-Groups-Settings.extension") { NSWorkspace.shared.open(u) } }.controlSize(.small)
            }
            Hairline()
            if !up["autorestart"].isNil {
                let ar = up["autorestart"].bool
                Setting(title: "After a power cut", state: ar ? "Starts again by itself when power is back" : "Stays off until someone presses the power button", tone: ar ? .ok : .off,
                        detail: "Changing it asks for an administrator's password.", job: job("autorestart")) {
                    Button(ar ? "Turn off…" : "Turn on…") {
                        let why = Admin.autorestart(!ar)
                        if why != "" { feed?.jobs["autorestart"] = Feed.Job(running: false, out: why.map { "Not changed: \($0)" } ?? "Changed.", ok: why == nil) }
                        feed?.loadSettings()
                    }.controlSize(.small)
                }
                Hairline()
            }
        }
        let ka = st["keep_awake"], mode = ka["mode"].str ?? "off", holding = ka["holding"].bool
        Setting(title: "Keep awake", state: holding ? "Keeping this Mac awake now" : mode == "always" ? "Always, on mains power (not holding now: on battery, or the node isn't running)"
                    : mode == "working" ? "While work runs (nothing running now)" : "Off: this Mac sleeps as usual",
                tone: holding ? .ok : .off,
                detail: "On mains power only; on battery this Mac sleeps as usual, and the display still sleeps. Only you, here, can set it; the pavilion can't.", job: job("awake")) {
            Choice(options: [("off", "Off"), ("working", "While work runs"), ("always", "Always")], value: Binding(get: { mode }, set: { if $0 != mode { run("awake", ["keep-awake", $0]) } }), enabled: !busy("awake"))
        }
        Hairline()
    }

    @ViewBuilder func field(_ hint: String, _ b: Binding<String>) -> some View {
        if live { TextField(hint, text: b).textFieldStyle(.roundedBorder).controlSize(.small) }
        else { Text(hint).font(.system(size: 12)).foregroundStyle(.secondary).frame(maxWidth: .infinity, alignment: .leading).padding(.vertical, 3).overlay(alignment: .bottom) { Hairline() } }
    }
}

// MARK: - Phase 3: the administrator prompt, the ceiling editor, devices

/// Changes only root may make, through macOS's own administrator prompt (shared/AdminStep.swift: an emptied environment,
/// and only from an app that is signed and unchanged). Two fixed scripts and nothing else: install a new ceiling file, or
/// set `pmset autorestart`. The only values in them are the new file as base64 and two SHA-256 in hex, each checked to be
/// plain characters first, so nothing typed on a page reaches the shell.
enum Admin {
    static let dir = "/Library/Application Support/pavilion-node"

    /// Returns nil when it worked, else why not ("" when the person cancelled the prompt).
    @MainActor static func run(_ script: String, prompt: String) -> String? {
        NSApp.activate(ignoringOtherApps: true)
        // Pavilion Node.app/Contents/Helpers/Pavilion Monitor.app
        let app = Bundle.main.bundleURL.deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        switch AdminStep.run(script, prompt: prompt, app: app, changed: "this copy of Pavilion Monitor was changed or updated while it ran. Quit it and open it again; if that doesn't help, download Pavilion Node again.") {
        case .done: return nil
        case .cancelled: return ""
        case .failed(let why): return why
        }
    }

    static func sha256(_ d: Data) -> String { SHA256.hash(data: d).map { String(format: "%02x", $0) }.joined() }
    /// The text in the very bytes root will install, for the person to read; nil when they aren't the ones `hash` names or
    /// aren't text. Characters that don't show, or turn the line round, are written out.
    static func shown(_ bytes: String, hash: String) -> String? {
        guard let d = Data(base64Encoded: bytes), sha256(d) == hash else { return nil }
        let text = d.starts(with: [0xFF, 0xFE]) ? String(data: d.dropFirst(2), encoding: .utf16LittleEndian) : d.starts(with: [0xFE, 0xFF]) ? String(data: d.dropFirst(2), encoding: .utf16BigEndian)
            : String(data: d.starts(with: [0xEF, 0xBB, 0xBF]) ? d.dropFirst(3) : d, encoding: .utf8)
        return text.map { t in
            t.replacingOccurrences(of: "\r\n", with: "\n").unicodeScalars.map { c in
                let hidden = c != "\n" && c != "\t" && ([.control, .format, .lineSeparator, .paragraphSeparator, .privateUse, .unassigned].contains(c.properties.generalCategory) || c.properties.isDefaultIgnorableCodePoint)
                return hidden ? "‹U+\(String(format: "%04X", c.value))›" : String(c)
            }.joined()
        }
    }
    /// How root's script says that the file isn't the one the new limits were made from.
    static let elsewhere = "the limits were changed elsewhere"

    /// The script root runs to save the ceiling, or nil when a value isn't plain. The new file's bytes are in the script
    /// itself, so there is no file anyone could swap on the way: root writes them into its own folder, checks their
    /// SHA-256 and that the ceiling is still the one they were made from (`was`, "" for none), and moves them into place.
    static func ceilingScript(bytes: String, hash: String, was: String, dir: String = Admin.dir) -> String? {
        let hex = { (s: String) in s.utf8.count == 64 && s.utf8.allSatisfy { (48...57).contains($0) || (97...102).contains($0) } }
        guard bytes.utf8.count <= 90_000, bytes.utf8.allSatisfy({ (48...57).contains($0) || (65...90).contains($0) || (97...122).contains($0) || $0 == 43 || $0 == 47 || $0 == 61 }), hex(hash), was.isEmpty || hex(was) else { return nil }
        return [
            "set -e; umask 077",
            "D='\(dir)'; C=\"$D/ceiling\"; N=\"$D/.ceiling.new\"",
            "sum() { /usr/bin/shasum -a 256 \"$1\" | /usr/bin/cut -c1-64; }",
            "no() { /bin/rm -f \"$N\"; echo \"$1\" >&2; exit 3; }",
            "/usr/bin/install -d -o root -g wheel -m 0755 \"$D\"; /usr/sbin/chown root:wheel \"$D\"; /bin/chmod 0755 \"$D\"",
            "/bin/rm -f \"$N\"",
            "printf %s '\(bytes)' | /usr/bin/base64 -D > \"$N\"",
            "[ \"$(sum \"$N\")\" = '\(hash)' ] || no 'the new limits did not arrive whole'",
            "W=; if [ -e \"$C\" ]; then W=$(sum \"$C\"); fi",
            "[ \"$W\" = '\(was)' ] || no '\(elsewhere)'",
            "/usr/sbin/chown root:wheel \"$N\"; /bin/chmod 0644 \"$N\"; /bin/mv -fh \"$N\" \"$C\"",
        ].joined(separator: "\n")
    }

    @MainActor static func autorestart(_ on: Bool) -> String? {
        run("/usr/bin/pmset -a autorestart \(on ? 1 : 0)", prompt: "Pavilion Monitor wants to \(on ? "start this Mac by itself" : "stop starting this Mac by itself") after a power failure.")
    }
}

/// A flat check box that draws the same in the window and in a snapshot.
struct Check: View {
    let title: String
    var detail: String? = nil
    @Binding var on: Bool
    var enabled = true
    var body: some View {
        Button { on.toggle() } label: {
            HStack(alignment: .firstTextBaseline, spacing: 7) {
                Image(systemName: on ? "checkmark.square.fill" : "square").font(.system(size: 12)).foregroundStyle(on ? Color.accentColor : Color.secondary)
                VStack(alignment: .leading, spacing: 1) {
                    Text(title).font(.system(size: 12)).foregroundStyle(.primary)
                    if let detail { Text(detail).font(.system(size: 11)).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true) }
                }
            }
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain).disabled(!enabled).opacity(enabled ? 1 : 0.45)
    }
}

/// A flat choice of a few words, one picked.
struct Choice: View {
    let options: [(String, String)]
    @Binding var value: String
    var enabled = true
    var body: some View {
        HStack(spacing: 0) {
            ForEach(Array(options.enumerated()), id: \.offset) { i, o in
                Button { value = o.0 } label: {
                    Text(o.1).font(.system(size: 11, weight: value == o.0 ? .semibold : .regular)).lineLimit(1).fixedSize()
                        .foregroundStyle(value == o.0 ? Color.primary : Color.secondary)
                        .padding(.horizontal, 8).padding(.vertical, 3)
                        .background(value == o.0 ? Color.secondary.opacity(0.16) : Color.clear, in: RoundedRectangle(cornerRadius: 4))
                        .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                if i < options.count - 1 { Rectangle().fill(Color(nsColor: .separatorColor)).frame(width: 1, height: 12) }
            }
        }
        .disabled(!enabled).opacity(enabled ? 1 : 0.45)
    }
}

/// The editor's copy of the ceiling: what `pavilion-node ceiling show` read, changed on the page, written back with
/// `pavilion-node ceiling draft` (which refuses anything the node itself wouldn't take).
struct CeilingDraft: Equatable {
    var caps: Set<String> = [], agents: [String] = [], quietOn = false, quietFrom = "22:00", quietTo = "07:00", unattended: Set<String> = []
    var jobsLimit = false, kindsUsual = true, kinds: Set<String> = [], imagesFrom = "node", images: [String] = []
    var watch = false, control = "off"
    var nobodyHere = false, autoApprove = "", mediaOnHost = false, autoApproveMedia = ""
    var h264Local = false, updates = "notify", signedOnly = false
    /// The SHA-256 of the file it was read from ("" for none): the node refuses changes made from an older one.
    var from = ""

    init() {}
    init(_ e: J) {
        from = e["sha256"].str ?? ""
        let d = e["devices"], j = e["jobs"], r = e["remote"]
        caps = Set(d["capabilities"].arr.compactMap { $0.str }); agents = d["agents"].arr.compactMap { $0.str }
        if let q = d["quiet"].str, let i = q.firstIndex(of: "-") { quietOn = true; quietFrom = String(q[..<i]); quietTo = String(q[q.index(after: i)...]) }
        unattended = Set(d["unattended"].arr.compactMap { $0.str })
        jobsLimit = j["limit"].bool
        kindsUsual = j["kinds"].str == "default"; kinds = Set(j["kinds"].arr.compactMap { $0.str })
        imagesFrom = j["images"].str ?? "list"; images = j["images"].arr.compactMap { $0.str }
        watch = e["screen"]["watch"].bool; control = e["screen"]["control"].str ?? "off"
        nobodyHere = r["unattended"].bool; autoApprove = r["auto_approve"].str ?? ""; mediaOnHost = r["media_on_host"].bool; autoApproveMedia = r["auto_approve_media_on_host"].str ?? ""
        h264Local = e["h264_local_only"].bool; updates = e["updates"].str ?? "notify"; signedOnly = e["commands_signed"].bool
    }

    /// The fields that changed since `was`, and the file `was` came from: the node leaves everything else as the file has it.
    func changes(since was: CeilingDraft) -> [String: Any] {
        func changed(_ a: [String: Any], _ b: [String: Any]) -> [String: Any] {
            a.filter { k, v in !(v as AnyObject).isEqual(b[k] as AnyObject) }.reduce(into: [:]) { out, x in
                if let v = x.value as? [String: Any], let w = b[x.key] as? [String: Any] { out[x.key] = changed(v, w) } else { out[x.key] = x.value }
            }
        }
        return changed(json, was.json).merging(["from": was.from]) { _, f in f }
    }

    private var json: [String: Any] {
        [
            "devices": ["capabilities": Array(caps).sorted(), "agents": agents, "quiet": quietOn ? "\(quietFrom)-\(quietTo)" : "", "unattended": Array(unattended).sorted()] as [String: Any],
            "jobs": ["limit": jobsLimit, "kinds": kindsUsual ? "default" : Array(kinds).sorted() as Any, "images": imagesFrom == "list" ? images as Any : imagesFrom] as [String: Any],
            "screen": ["watch": watch, "control": watch ? control : "off"] as [String: Any],
            "remote": ["unattended": nobodyHere, "auto_approve": nobodyHere ? autoApprove : "", "media_on_host": mediaOnHost,
                       "auto_approve_media_on_host": nobodyHere && mediaOnHost ? autoApproveMedia : ""] as [String: Any],
            "h264_local_only": h264Local, "updates": updates, "commands_signed": signedOnly,
        ]
    }
}

/// Words for the ceiling's names.
enum Words {
    static let caps: [(String, String)] = [("camera", "Camera"), ("mic", "Microphone"), ("speaker", "Speaker"), ("screen", "Screen capture"), ("ble", "Bluetooth"),
        ("lan", "Local network"), ("location", "Location"), ("home", "Smart home (MQTT)"), ("cast", "Cast"), ("print", "Printers"), ("obd", "Car (OBD-II)"),
        ("industrial", "Industrial (Modbus)"), ("serial", "Serial"), ("usb", "USB"), ("midi", "MIDI"), ("sensors", "Sensors"), ("nfc", "NFC"), ("health", "Health")]
    /// Phones' capabilities, or later ones: shown on a Mac only when the file already lists them.
    static let notOnMac: Set<String> = ["serial", "usb", "midi", "sensors", "nfc", "health"]
    static let kinds: [(String, String)] = [("command", "Commands"), ("agent", "Agent jobs"), ("cli", "CLI tools"), ("media", "Media"), ("host", "Hosted roles (Stewards)"),
        ("remote", "Members' own agents"), ("ios-build", "iOS builds"), ("ios-release", "iOS releases"), ("live", "Live sessions")]
    static let harness = ["claude-code": "Claude", "codex": "Codex", "gemini-cli": "Gemini", "grok": "Grok", "pi": "Pi", "prson": "Prson"]
    static let after: [(String, String)] = [("", "Never"), ("15m", "15 min"), ("1h", "1 h"), ("4h", "4 h"), ("24h", "24 h")]
    static let updates: [(String, String)] = [("notify", "Tell me"), ("node-only", "The node"), ("security-packages", "The node (security fixes)"), ("all", "The node (all)")]
    /// On a Mac `security-packages` and `all` update only the node too: shown only where the file says them.
    static func updatesFor(_ now: String) -> [(String, String)] { updates.filter { ["notify", "node-only", now].contains($0.0) } }
}

/// The Limits page: this Mac's ceiling, changed here and saved through the administrator prompt. The pavilion can't
/// raise any of it; only someone who can unlock this Mac as an administrator can.
struct LimitsPage: View {
    let s: J
    let feed: Feed?
    var live = true
    @State private var draft = CeilingDraft()
    @State private var loaded: CeilingDraft? = nil
    @State private var newAgent = ""
    @State private var newImage = ""
    @State private var said: (String, Bool)? = nil
    @State private var saving = false

    init(s: J, feed: Feed?, live: Bool = true) {
        self.s = s; self.feed = feed; self.live = live
        // Filled from the reading at once, so the first frame (and a snapshot) shows the ceiling, not empty boxes.
        let e = feed?.settings?["ceiling"] ?? J(nil)
        if !e.isNil { let d = CeilingDraft(e); _draft = State(initialValue: d); _loaded = State(initialValue: d) }
    }

    var body: some View {
        let e = feed?.settings?["ceiling"] ?? J(nil)
        VStack(alignment: .leading, spacing: 0) {
            SectionTitle(title: "Limits", detail: e["present"].bool ? "this Mac's ceiling" : "no ceiling file yet")
            Text("What this Mac allows at all, whatever the pavilion asks. The pavilion can never raise it; saving asks for an administrator's password.")
                .font(.system(size: 12)).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true).padding(.bottom, 6)
            if let p = e["problem"].str { problem(p) }
            if e.isNil { Text(feed == nil ? "—" : "Reading…").font(.system(size: 12)).foregroundStyle(.secondary).padding(.vertical, 8) }
            else { editor(e) }
        }
        .onAppear { if live { feed?.loadSettings() } }
        .onReceive(feed?.$settings.eraseToAnyPublisher() ?? Empty<J?, Never>().eraseToAnyPublisher()) { v in take(v?["ceiling"] ?? J(nil)) }
    }

    /// A fresh reading is taken only while nothing is changed on the page: unsaved changes keep the file they were made from,
    /// and the node refuses them if it isn't that one any more.
    func take(_ e: J) {
        guard !e.isNil else { return }
        if let loaded, draft != loaded { return }
        let d = CeilingDraft(e)
        draft = d; loaded = d
    }

    func problem(_ p: String) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 6) {
            Circle().fill(Tone.bad.color).frame(width: 7, height: 7)
            Text(p).font(.system(size: 11)).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
        }.padding(.vertical, 3)
    }

    func group<C: View>(_ title: String, _ detail: String, @ViewBuilder _ c: () -> C) -> some View {
        VStack(alignment: .leading, spacing: 7) {
            Text(title).font(.system(size: 13, weight: .semibold))
            Text(detail).font(.system(size: 11)).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            c()
        }
        .padding(.vertical, 12)
    }

    /// A choice beside its label, or under it where the window is narrow.
    func labelled(_ label: String, _ c: Choice) -> some View {
        let t = Text(label).font(.system(size: 12)).foregroundStyle(.secondary).fixedSize()
        return ViewThatFits(in: .horizontal) { HStack(spacing: 8) { t; c }; VStack(alignment: .leading, spacing: 4) { t; c } }
    }

    @ViewBuilder func editor(_ e: J) -> some View {
        let changed = loaded != nil && draft != loaded
        // Devices
        group("Devices", "What agents may use on this Mac, each one only after the person here allows it. Off unless ticked.") {
            if let p = e["devices"]["problem"].str { problem(p) }
            LazyVGrid(columns: [GridItem(.adaptive(minimum: 170), alignment: .leading)], alignment: .leading, spacing: 6) {
                ForEach(Words.caps.filter { !Words.notOnMac.contains($0.0) || draft.caps.contains($0.0) }, id: \.0) { c in
                    Check(title: c.1, on: Binding(get: { draft.caps.contains(c.0) }, set: { if $0 { draft.caps.insert(c.0) } else { draft.caps.remove(c.0) } }))
                }
            }
            if !draft.caps.isEmpty {
                Text("Agents that may ask").font(.system(size: 12, weight: .medium)).padding(.top, 4)
                if draft.agents.isEmpty { Text("None yet, so every agent is refused. Its id is on its page in the console.").font(.system(size: 11)).foregroundStyle(.secondary) }
                ForEach(draft.agents, id: \.self) { a in
                    HStack { Text(a).font(.system(size: 12).monospaced()); Spacer(); Button("Remove") { draft.agents.removeAll { $0 == a } }.controlSize(.small) }
                }
                HStack(spacing: 8) {
                    field("agent id, like agt_doorwatch", $newAgent)
                    Button("Add") { draft.agents.append(newAgent); newAgent = "" }.controlSize(.small)
                        .disabled(newAgent.isEmpty || newAgent.count > 64 || draft.agents.contains(newAgent) || !newAgent.unicodeScalars.allSatisfy { CharacterSet.alphanumerics.contains($0) || $0 == "_" || $0 == "-" })
                }
                HStack(spacing: 8) {
                    Check(title: "Quiet hours", on: $draft.quietOn)
                    if draft.quietOn { field("22:00", $draft.quietFrom).frame(width: 60); Text("to").font(.system(size: 12)).foregroundStyle(.secondary); field("07:00", $draft.quietTo).frame(width: 60) }
                }.padding(.top, 4)
                Check(title: "Scans with nobody here", detail: "Looking for devices may go ahead by itself. Captures and actions always ask the person here.",
                      on: Binding(get: { draft.unattended.contains("look") }, set: { if $0 { draft.unattended.insert("look") } else { draft.unattended.remove("look") } }))
                Check(title: "Readings from adopted devices with nobody here",
                      on: Binding(get: { draft.unattended.contains("read") }, set: { if $0 { draft.unattended.insert("read") } else { draft.unattended.remove("read") } }))
            }
        }
        Hairline()
        // Jobs
        let usual = e["options"]["default_kinds"].arr.compactMap { $0.str }
        let usualWords = usual.isEmpty ? "every kind" : usual.map { k in Words.kinds.first { $0.0 == k }?.1.lowercased() ?? k }.joined(separator: ", ").replacingOccurrences(of: "cli ", with: "CLI ")
        group("Jobs", "Without limits, this Mac runs the usual jobs (\(usualWords)) in the node's own images only.") {
            if let p = e["jobs"]["problem"].str { problem(p) }
            Check(title: "Choose the jobs this Mac runs", on: $draft.jobsLimit)
            if draft.jobsLimit {
                Check(title: "The usual jobs", detail: usualWords.prefix(1).uppercased() + usualWords.dropFirst(), on: Binding(get: { draft.kindsUsual }, set: { on in
                    if !on && draft.kinds.isEmpty { draft.kinds = Set(usual.isEmpty ? Words.kinds.map(\.0) : usual) }
                    draft.kindsUsual = on
                }))
                if !draft.kindsUsual {
                    LazyVGrid(columns: [GridItem(.adaptive(minimum: 170), alignment: .leading)], alignment: .leading, spacing: 6) {
                        ForEach(Words.kinds, id: \.0) { k in
                            Check(title: k.1, on: Binding(get: { draft.kinds.contains(k.0) }, set: { if $0 { draft.kinds.insert(k.0) } else { draft.kinds.remove(k.0) } }))
                        }
                    }.padding(.leading, 19)
                    if draft.kinds.isEmpty { Text("Nothing ticked: this Mac runs no jobs at all.").font(.system(size: 11)).foregroundStyle(Tone.warn.color).padding(.leading, 19) }
                }
                HStack(spacing: 8) {
                    Text("Images").font(.system(size: 12)).foregroundStyle(.secondary)
                    Choice(options: [("node", "The node's own"), ("list", "Only these"), ("any", "Any")], value: Binding(get: { draft.imagesFrom }, set: { v in
                        if v == "list" && draft.images.isEmpty { draft.images = e["options"]["node_images"].arr.compactMap { $0.str } }
                        draft.imagesFrom = v
                    }))
                }
                if draft.imagesFrom == "list" {
                    VStack(alignment: .leading, spacing: 4) {
                        if draft.images.isEmpty { Text("None: no job that needs an image can run.").font(.system(size: 11)).foregroundStyle(Tone.warn.color) }
                        ForEach(draft.images, id: \.self) { i in
                            HStack { Text(i).font(.system(size: 11).monospaced()).lineLimit(1).truncationMode(.middle); Spacer(); Button("Remove") { draft.images.removeAll { $0 == i } }.controlSize(.small) }
                        }
                        HStack(spacing: 8) {
                            field("image, best name@sha256:…", $newImage)
                            Button("Add") { draft.images.append(newImage); newImage = "" }.controlSize(.small)
                                .disabled(newImage.count < 3 || newImage.count > 200 || draft.images.contains(newImage) || !newImage.unicodeScalars.allSatisfy { CharacterSet.lowercaseLetters.contains($0) || CharacterSet.decimalDigits.contains($0) || "./_:@-".unicodeScalars.contains($0) })
                        }
                    }.padding(.leading, 19)
                }
            }
        }
        Hairline()
        // Screen
        group("This Mac's screen", "Whether the pavilion's owners may watch it live from the console. macOS shows its recording sign, and Stop is in the menu bar.") {
            if let p = e["screen"]["problem"].str { problem(p) }
            Check(title: "Owners may watch it", on: $draft.watch)
            Check(title: "And drive it with the mouse and keys", detail: "The person here allows it first. Needs Accessibility for Pavilion Node.",
                  on: Binding(get: { draft.watch && draft.control != "off" }, set: { draft.control = $0 ? "on" : "off" }), enabled: draft.watch)
            if draft.watch && draft.control != "off" {
                Check(title: "Without asking", detail: "For a Mac nobody sits at.", on: Binding(get: { draft.control == "without-asking" }, set: { draft.control = $0 ? "without-asking" : "on" })).padding(.leading, 19)
            }
        }
        Hairline()
        // Remote
        group("Work from members' own agents", "Their agents' requests go to this Mac's owner. Only here can they be approved by themselves.") {
            if let p = e["remote"]["problem"].str { problem(p) }
            Check(title: "Nobody operates this Mac", detail: "Then a request nobody answers may be approved by itself.", on: $draft.nobodyHere)
            if draft.nobodyHere {
                labelled("Approve sandboxed work after", Choice(options: Words.after, value: $draft.autoApprove)).padding(.leading, 19)
            }
            Check(title: "Their media work may run its model on this Mac", detail: "Outside a sandbox. Its owner must allow it in the console too.", on: $draft.mediaOnHost)
            if draft.nobodyHere && draft.mediaOnHost {
                labelled("Approve media work after", Choice(options: Words.after, value: $draft.autoApproveMedia)).padding(.leading, 19)
            }
        }
        Hairline()
        // Updates, commands, H.264
        group("Updates and orders", "How far updates go by themselves, and what the pavilion may switch from afar.") {
            if let p = e["updates_problem"].str { problem(p) }
            labelled("Install by itself", Choice(options: Words.updatesFor(draft.updates), value: $draft.updates))
            if ["security-packages", "all"].contains(draft.updates) { Text("On a Mac this updates only the node. Homebrew, apps and macOS are yours to update.").font(.system(size: 11)).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true) }
            Check(title: "Only commands signed by an owner's key", on: $draft.signedOnly)
            Check(title: "H.264 is switched on only here", detail: "Not from the console.", on: $draft.h264Local)
        }
        Hairline()
        HStack(spacing: 8) {
            if let said { Text(said.0).font(.system(size: 11)).foregroundStyle(said.1 ? Tone.ok.color : Tone.bad.color).fixedSize(horizontal: false, vertical: true) }
            else if e["other_lines"].bool { Text("Lines this page doesn't edit, and every comment, are kept.").font(.system(size: 11)).foregroundStyle(.secondary) }
            Spacer()
            if changed { Button("Undo changes") { if let loaded { draft = loaded }; said = nil }.controlSize(.small) }
            Button("Save…") { save() }.controlSize(.small).disabled(!changed || saving || e["problem"].str != nil)
        }
        .padding(.vertical, 10)
        Text(e["file"].str ?? Admin.dir + "/ceiling").font(.system(size: 11).monospaced()).foregroundStyle(.secondary)
    }

    @ViewBuilder func field(_ hint: String, _ b: Binding<String>) -> some View {
        if live { TextField(hint, text: b).textFieldStyle(.roundedBorder).controlSize(.small).font(.system(size: 12)) }
        else { Text(b.wrappedValue.isEmpty ? hint : b.wrappedValue).font(.system(size: 12)).foregroundStyle(b.wrappedValue.isEmpty ? .tertiary : .primary).frame(maxWidth: .infinity, alignment: .leading).padding(.vertical, 3).overlay(alignment: .bottom) { Hairline() } }
    }

    /// The node writes the new file from what changed (and refuses a mistake); the person sees it; macOS asks for an
    /// administrator; root installs exactly those bytes, if the file is still the one they were made from.
    func save() {
        guard let feed, let was = loaded, let data = try? JSONSerialization.data(withJSONObject: draft.changes(since: was)), let arg = String(data: data, encoding: .utf8) else { return }
        saving = true; said = nil
        let reload = { loaded = nil; feed.loadSettings() }
        let old = { said = ("Not saved: the limits were changed elsewhere meanwhile. This is how they are now; make your change again.", false); reload() }
        feed.capture(["ceiling", "draft", arg]) { code, out in
            defer { saving = false }
            if code != 0 { if out.contains("the limits changed since") { old() } else { said = (Feed.plainError(out), false) }; return }
            guard let d = out.data(using: .utf8), let v = (try? JSONSerialization.jsonObject(with: d)).map(J.init), let b64 = v["bytes"].str, let hash = v["sha256"].str, let from = v["was"].str,
                  from == was.from, let text = Admin.shown(b64, hash: hash), let script = Admin.ceilingScript(bytes: b64, hash: hash, was: from)
            else { said = ("The node couldn't write the limits.", false); return }
            guard v["changed"].bool else { said = ("These limits are already saved.", true); reload(); return }
            guard confirmText("Save these limits?", "This is the whole file. Next, macOS asks for an administrator's password.", text, "Continue") else { return }
            switch Admin.run(script, prompt: "Pavilion Monitor wants to save this Mac's limits.") {
            case nil: said = ("Saved. The node uses the new limits from its next check.", true); reload()
            case ""?: said = ("Not saved: the administrator prompt was cancelled.", false)
            case let why? where why.contains(Admin.elsewhere): old()
            case let why?: said = ("Not saved: \(why)", false)
            }
        }
    }
}

/// A confirmation that shows a text in full (the new ceiling), scrollable.
@MainActor func confirmText(_ title: String, _ info: String, _ body: String, _ ok: String) -> Bool {
    let a = NSAlert()
    a.messageText = title
    a.informativeText = info
    let tv = NSTextView(frame: NSRect(x: 0, y: 0, width: 460, height: 220))
    tv.string = body; tv.isEditable = false; tv.font = .monospacedSystemFont(ofSize: 11, weight: .regular)
    let sv = NSScrollView(frame: NSRect(x: 0, y: 0, width: 460, height: 220))
    sv.documentView = tv; sv.hasVerticalScroller = true; sv.borderType = .lineBorder
    a.accessoryView = sv
    a.addButton(withTitle: ok)
    a.addButton(withTitle: "Cancel")
    NSApp.activate(ignoringOtherApps: true)
    return a.runModal() == .alertFirstButtonReturn
}

/// The Devices page: what this Mac lets agents use, the permissions macOS gave the app, finding devices to adopt, and
/// the last device actions. Adopting a device happens in the pavilion on the web.
struct DevicesPage: View {
    let s: J
    let feed: Feed?
    var choose: ((Page) -> Void)? = nil

    static let perms: [(key: String, title: String, pane: String, ask: [String]?, what: String)] = [
        ("camera", "Camera", "Privacy_Camera", ["devices", "test", "camera_snapshot"], "Takes one photo, kept only in the node's folder on this Mac."),
        ("microphone", "Microphone", "Privacy_Microphone", ["devices", "test", "record_audio"], "Records a few seconds, kept only in the node's folder on this Mac."),
        ("screen", "Screen recording", "Privacy_ScreenCapture", ["devices", "test", "screen_capture"], "Takes one screenshot, kept only in the node's folder on this Mac."),
        ("location", "Location", "Privacy_LocationServices", ["devices", "test", "location"], "Reads this Mac's location once; nothing is sent."),
        ("bluetooth", "Bluetooth", "Privacy_Bluetooth", ["devices", "scan", "ble", "3", "--no-send"], "Looks for Bluetooth devices for 3 seconds; nothing is sent."),
        ("local network", "Local network", "Privacy_LocalNetwork", nil, ""),
    ]
    static let scans: [(kind: String, title: String, detail: String)] = [
        ("ble", "Bluetooth", "Sensors, tags and other Bluetooth LE devices nearby."),
        ("lan", "Local network", "What announces itself on this network (Bonjour)."),
        ("home", "Home", "Home Assistant and MQTT brokers."),
        ("cast", "Cast", "Speakers and screens that take a stream."),
        ("printers", "Printers", "Printers on this network."),
        ("cameras", "Cameras", "Network cameras (ONVIF)."),
        ("obd", "Car (OBD-II)", "A car's diagnostics adapter, over Bluetooth or serial."),
    ]

    var body: some View {
        let d = feed?.devices ?? J(nil)
        let job = { (id: String) in feed?.jobs[id] }
        let busy = { (id: String) in feed?.jobs[id]?.running == true }
        let run: (String, [String]) -> Void = { id, args in feed?.run(id, args) }
        VStack(alignment: .leading, spacing: 0) {
            SectionTitle(title: "Devices", detail: "on this Mac")
            if d.isNil { Text(feed == nil ? "—" : "Reading… (macOS is asked what the app may use)").font(.system(size: 12)).foregroundStyle(.secondary).padding(.vertical, 8) }
            else {
                // What the ceiling allows
                let ce = d["ceiling"], caps = ce["capabilities"].arr.compactMap { $0.str }
                let names = caps.map { c in Words.caps.first { $0.0 == c }?.1 ?? c }
                Setting(title: "What agents may use", state: caps.isEmpty ? "Nothing: every device action is refused" : names.joined(separator: ", "),
                        tone: caps.isEmpty ? .off : .ok,
                        detail: caps.isEmpty ? "Set in Limits, with an administrator's password." :
                            "\(ce["agents"].arr.count) agent\(ce["agents"].arr.count == 1 ? "" : "s") may ask\(ce["quiet"].str.map { ", quiet \($0.replacingOccurrences(of: "-", with: "–"))" } ?? ""). Each request asks the person here first.") {
                    Button("Change…") { choose?(.limits) }.controlSize(.small)
                }
                if let p = ce["problem"].str { Text(p).font(.system(size: 11)).foregroundStyle(Tone.bad.color).fixedSize(horizontal: false, vertical: true) }
                Hairline()
                // macOS permissions
                SectionTitle(title: "What macOS lets Pavilion Node use")
                if let err = d["permissions"]["error"].str { Text(err).font(.system(size: 11)).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true) }
                ForEach(DevicesPage.perms, id: \.key) { p in
                    let st = d["permissions"][p.key].str ?? "—"
                    let tone: Tone = st == "granted" ? .ok : st == "denied" || st == "not granted" ? .bad : .off
                    VStack(alignment: .leading, spacing: 2) {
                        HStack(alignment: .firstTextBaseline, spacing: 8) {
                            Circle().fill(tone.color).frame(width: 7, height: 7)
                            Text(p.title).font(.system(size: 12, weight: .medium))
                            Text(st).font(.system(size: 11)).foregroundStyle(.secondary).lineLimit(1)
                            Spacer(minLength: 8)
                            if let ask = p.ask, st == "not asked yet" {
                                Button("Ask…") { if ask[1] == "test" /* the node asks in a window of its own */ || confirm("Let macOS ask about \(p.title.lowercased())?", p.what, "Ask") { run("perm-\(p.key)", ask) } }.controlSize(.small).disabled(busy("perm-\(p.key)"))
                            }
                            Button("Open Settings") { openPrivacy(p.pane) }.controlSize(.small)
                        }
                        if let j = job("perm-\(p.key)") { JobOutput(job: j) }
                    }.padding(.vertical, 4)
                }
                Hairline()
                // Find devices
                SectionTitle(title: "Find devices", detail: "adopt one in your pavilion on the web")
                ForEach(DevicesPage.scans, id: \.kind) { k in
                    let id = "scan-\(k.kind)", j = job(id)
                    let found = j.flatMap { $0.running ? nil : Int($0.out.components(separatedBy: "\n").last { $0.hasSuffix(" found.") }?.split(separator: " ").first ?? "") } ?? 0
                    VStack(alignment: .leading, spacing: 2) {
                        HStack(alignment: .firstTextBaseline, spacing: 8) {
                            Text(k.title).font(.system(size: 12, weight: .medium))
                            Text(k.detail).font(.system(size: 11)).foregroundStyle(.secondary).lineLimit(1)
                            Spacer(minLength: 8)
                            if found > 0 && d["joined"].bool {
                                Button("Send to pavilion…") {
                                    if confirm("Send what this Mac finds to your pavilion?", "It looks again and sends the names and addresses it finds. An owner can then adopt a device on the web; nothing is used until then.", "Send") {
                                        run(id, ["devices", "scan", k.kind, "5"])
                                    }
                                }.controlSize(.small).disabled(busy(id))
                            }
                            Button("Look") { run(id, ["devices", "scan", k.kind, "5", "--no-send"]) }.controlSize(.small).disabled(busy(id))
                        }
                        if let j { JobOutput(job: j) }
                    }.padding(.vertical, 4)
                }
                Hairline()
                // History
                SectionTitle(title: "Last device actions")
                let h = d["history"].arr
                if h.isEmpty { Text("None yet.").font(.system(size: 12)).foregroundStyle(.secondary).padding(.bottom, 8) }
                ForEach(Array(h.enumerated()), id: \.offset) { _, e in
                    HStack(alignment: .firstTextBaseline, spacing: 8) {
                        let ok = e["status"].str == "done" || e["status"].str == "sent"
                        Circle().fill((ok ? Tone.ok : e["status"].str == "denied" ? Tone.off : Tone.warn).color).frame(width: 7, height: 7)
                        Text(e["agent"].str ?? "?").font(.system(size: 12, weight: .medium)).lineLimit(1)
                        Text([e["tool"].str, e["text"].str, e["error"].str].compactMap { $0 }.filter { !$0.isEmpty }.joined(separator: " · "))
                            .font(.system(size: 11)).foregroundStyle(.secondary).lineLimit(1)
                        Spacer(minLength: 8)
                        Text(e["at"].num.map { Fmt.when(ISO8601DateFormatter().string(from: Date(timeIntervalSince1970: $0))) } ?? "").font(.system(size: 11)).foregroundStyle(.secondary)
                    }.padding(.vertical, 2)
                }
            }
        }
        .onAppear { if feed?.devices == nil { feed?.loadDevices() } }
    }
}

/// One choice in a searchable dropdown.
struct Pick: Identifiable, Equatable { let id, title, detail: String }

/// A dropdown with a search box: the choice is always one of `items` (nothing typed is ever taken as a value).
struct SearchPicker: View {
    let placeholder: String
    let items: [Pick]
    @Binding var selection: String
    @State private var open = false
    @State private var query = ""
    var shown: [Pick] {
        let q = query.lowercased().split(separator: " ").map(String.init)
        return items.filter { p in q.allSatisfy { p.title.lowercased().contains($0) || p.detail.lowercased().contains($0) } }
    }
    var body: some View {
        Button { if !items.isEmpty { open.toggle() } } label: {
            HStack(spacing: 6) {
                Text(items.first { $0.id == selection }?.title ?? placeholder).foregroundStyle(selection.isEmpty ? Color.secondary : Color.primary).lineLimit(1)
                Spacer(minLength: 4)
                Image(systemName: "chevron.up.chevron.down").font(.system(size: 10)).foregroundStyle(.secondary)
            }
            .font(.system(size: 12)).padding(.horizontal, 8).padding(.vertical, 4)
            .background(RoundedRectangle(cornerRadius: 6).fill(Color.primary.opacity(0.05))).contentShape(Rectangle())
        }
        .buttonStyle(.plain).disabled(items.isEmpty)
        .popover(isPresented: $open, arrowEdge: .bottom) {
            VStack(alignment: .leading, spacing: 6) {
                TextField("Search \(items.count)", text: $query).textFieldStyle(.roundedBorder)
                ScrollView {
                    LazyVStack(alignment: .leading, spacing: 0) {
                        ForEach(shown) { p in
                            Button { selection = p.id; open = false; query = "" } label: {
                                VStack(alignment: .leading, spacing: 1) {
                                    Text(p.title).font(.system(size: 12, weight: p.id == selection ? .semibold : .regular)).lineLimit(1)
                                    Text(p.detail).font(.system(size: 10)).foregroundStyle(.secondary).lineLimit(1)
                                }
                                .frame(maxWidth: .infinity, alignment: .leading).padding(.vertical, 4).padding(.horizontal, 6)
                                .background(p.id == selection ? Color.accentColor.opacity(0.12) : .clear).contentShape(Rectangle())
                            }.buttonStyle(.plain)
                        }
                        if shown.isEmpty { Text("Nothing matches.").font(.system(size: 12)).foregroundStyle(.secondary).padding(6) }
                    }
                }.frame(height: 260)
            }
            .padding(10).frame(width: 340)
        }
    }
}

/// Every model this Mac can run, searchable and filtered by kind, with the engines that run them (`models catalog`).
/// Choosing is always from a list: a media model from the shipped catalogue, a chat model from Ollama's list.
struct ModelsPage: View {
    let feed: Feed?
    var live = true
    @State private var query = ""
    @State private var kind = "all"
    @State private var pick = ""
    @State private var showAll = false
    static let kinds: [(String, String)] = [("all", "All"), ("ready", "Ready"), ("chat", "Chat"), ("image", "Image"), ("video", "Video"), ("voice", "Voice"), ("music", "Music"), ("transcription", "Transcription")]
    static let engineName = ["mlx": "MLX", "ollama": "Ollama", "comfy": "ComfyUI", "python": "PyTorch", "cpp": "whisper.cpp", "ffmpeg": "FFmpeg"]

    /// One line of the list: a media model or one of Ollama's.
    struct Line: Identifiable { let id, name, kind, engine, state: String; let gb: Double; let tone: Tone; let x: J; let ollama: Bool }

    func lines(_ m: J) -> [Line] {
        var out: [Line] = m["models"].arr.compactMap { x in
            guard let id = x["id"].str else { return nil }
            let st = x["state"].str ?? "—"
            let tone: Tone = st == "ready" ? .ok : st == "needs a test run" ? .warn : st == "off" ? .off : .off
            return Line(id: id, name: id, kind: x["kind"].str ?? "other", engine: x["engine"].str ?? "", state: st, gb: x["size_gb"].num ?? 0, tone: tone, x: x, ollama: false)
        }
        out += m["ollama"]["models"].arr.compactMap { x in
            guard let n = x["name"].str else { return nil }
            return Line(id: "ollama:\(n)", name: n, kind: "chat", engine: "ollama", state: "ready", gb: x["size_gb"].num ?? 0, tone: .ok, x: x, ollama: true)
        }
        // The test models (FFmpeg stand-ins for checks) go last.
        return out.filter { !$0.id.hasPrefix("test-") } + out.filter { $0.id.hasPrefix("test-") }
    }
    func shown(_ all: [Line]) -> [Line] {
        let q = query.lowercased().split(separator: " ").map(String.init)
        return all.filter { l in
            (showAll || l.state != "not for this computer")
            && (kind == "all" || (kind == "ready" ? l.state == "ready" : l.kind == kind))
            && q.allSatisfy { l.name.lowercased().contains($0) || l.kind.contains($0) || (Self.engineName[l.engine] ?? l.engine).lowercased().contains($0) }
        }
    }
    static func gb(_ g: Double) -> String { g <= 0 ? "" : "\(Fmt.num(g, g < 10 ? 1 : 0)) GB" }

    var body: some View {
        let m = feed?.models ?? J(nil)
        let job = { (id: String) in feed?.jobs[id] }
        let busy = { (id: String) in feed?.jobs[id]?.running == true }
        let run: (String, [String]) -> Void = { id, args in feed?.run(id, args) }
        VStack(alignment: .leading, spacing: 0) {
            let p = m["platform"], sto = m["storage"]
            SectionTitle(title: "Models", detail: m.isNil ? "on this Mac" : "\(Fmt.num(p["ram_gb"].num ?? 0)) GiB memory · \(Fmt.mib(sto["free_mib"].num)) free for models")
            if m.isNil { Text(feed == nil ? "—" : "Reading…").font(.system(size: 12)).foregroundStyle(.secondary).padding(.vertical, 8) }
            else {
                let all = lines(m)
                // Search and kind
                HStack(spacing: 8) {
                    Image(systemName: "magnifyingglass").font(.system(size: 11)).foregroundStyle(.secondary)
                    if live { TextField("Search models and engines", text: $query).textFieldStyle(.plain).font(.system(size: 12)) }
                    else { Text("Search models and engines").font(.system(size: 12)).foregroundStyle(.secondary) }
                    Spacer()
                }
                .padding(.horizontal, 8).padding(.vertical, 6).background(RoundedRectangle(cornerRadius: 6).fill(Color.primary.opacity(0.05)))
                // The kinds on one line where they fit, else on two.
                let chip = { (k: (String, String)) -> AnyView in
                    let n = k.0 == "all" ? all.count : all.filter { k.0 == "ready" ? $0.state == "ready" : $0.kind == k.0 }.count
                    return AnyView(Button { kind = k.0 } label: {
                        Text("\(k.1) \(n)").font(.system(size: 12, weight: kind == k.0 ? .semibold : .regular)).foregroundStyle(kind == k.0 ? Color.primary : Color.secondary)
                    }.buttonStyle(.plain))
                }
                ViewThatFits(in: .horizontal) {
                    HStack(spacing: 14) { ForEach(Self.kinds, id: \.0) { chip($0) }; Spacer(minLength: 0) }
                    VStack(alignment: .leading, spacing: 6) {
                        HStack(spacing: 14) { ForEach(Self.kinds.prefix(4), id: \.0) { chip($0) } }
                        HStack(spacing: 14) { ForEach(Self.kinds.dropFirst(4), id: \.0) { chip($0) } }
                    }
                }.padding(.vertical, 8)
                Hairline()
                let list = shown(all)
                if list.isEmpty { Text("No model matches.").font(.system(size: 12)).foregroundStyle(.secondary).padding(.vertical, 10) }
                ForEach(list) { l in
                    let jid = l.ollama ? "ollama-\(l.name)" : "model-\(l.id)"
                    let safe = !l.name.hasPrefix("-") && l.id.unicodeScalars.allSatisfy { CharacterSet.alphanumerics.contains($0) || ".-_:/".unicodeScalars.contains($0) }
                    VStack(alignment: .leading, spacing: 2) {
                        HStack(alignment: .firstTextBaseline, spacing: 8) {
                            Circle().fill(l.tone.color).frame(width: 7, height: 7)
                            Text(l.name).font(.system(size: 12, weight: .medium)).lineLimit(1).truncationMode(.middle)
                            Spacer(minLength: 8)
                            if safe && !l.ollama {
                                switch l.state {
                                case "not downloaded":
                                    Button("Download…") {
                                        let lic = "\(l.x["license"].str ?? "?")\(l.x["commercial"].bool ? "" : " (not for commercial use)")"
                                        if confirm("Download \(l.name)?", "About \(Self.gb(l.gb)), checked file by file, into the models folder. Its runner is installed with uv if it isn't here. Licence: \(lic).", "Download") {
                                            run(jid, ["models", "add", l.id])
                                        }
                                    }.controlSize(.small).disabled(busy(jid) || l.x["manual"].bool)
                                case "needs a test run": Button("Test") { run(jid, ["models", "verify", l.id]) }.controlSize(.small).disabled(busy(jid))
                                case "off": Button("Turn on") { run(jid, ["models", "on", l.id]) }.controlSize(.small).disabled(busy(jid))
                                default: EmptyView()
                                }
                                if l.state == "ready" || l.state == "needs a test run" { Button("Turn off") { run(jid, ["models", "off", l.id]) }.controlSize(.small).disabled(busy(jid)) }
                            }
                            if l.ollama && safe {
                                Button("Remove…") { if confirm("Remove \(l.name) from Ollama?", "Its \(Self.gb(l.gb)) are deleted from this Mac. You can download it again from the list.", "Remove") { run(jid, ["models", "ollama", "rm", l.name]) } }
                                    .controlSize(.small).disabled(busy(jid))
                            }
                        }
                        Text([l.kind, Self.engineName[l.engine] ?? l.engine, Self.gb(l.gb), l.state].filter { !$0.isEmpty }.joined(separator: " · "))
                            .font(.system(size: 11)).foregroundStyle(.secondary).padding(.leading, 15)
                        if !l.ollama && l.state == "not downloaded" && l.x["manual"].bool {
                            Text("Has a step done by hand: see pavilion-node models add \(l.id) --dry-run.").font(.system(size: 11)).foregroundStyle(.secondary)
                        }
                        if let j = job(jid) { JobOutput(job: j) }
                    }.padding(.vertical, 5)
                }
                let hidden = all.filter { $0.state == "not for this computer" }.count
                if hidden > 0 {
                    Button { showAll.toggle() } label: { Text(showAll ? "Hide the ones not for this Mac" : "Show \(hidden) not for this Mac").font(.system(size: 11)).foregroundStyle(Color.accentColor) }
                        .buttonStyle(.plain).padding(.vertical, 6)
                }
                Hairline()
                // Chat models from Ollama, picked from a list
                let ol = m["ollama"]
                SectionTitle(title: "Add a chat model", detail: "from Ollama")
                let picks = ol["picks"].arr.filter { !$0["here"].bool }.compactMap { x -> Pick? in
                    guard let n = x["name"].str else { return nil }
                    return Pick(id: n, title: x["title"].str ?? n, detail: "\(n) · \(x["kind"].str ?? "") · about \(Self.gb(x["about_gb"].num ?? 0))\(x["fits"].bool ? "" : " · too big for this Mac's memory")")
                }
                HStack(spacing: 8) {
                    SearchPicker(placeholder: ol["installed"].bool ? "Choose a model" : "Get Ollama first", items: ol["running"].bool ? picks : [], selection: $pick)
                    Button("Download…") {
                        let x = ol["picks"].arr.first { $0["name"].str == pick }
                        if let x, confirm("Download \(x["title"].str ?? pick)?", "About \(Self.gb(x["about_gb"].num ?? 0)), from Ollama's library, kept by Ollama on this Mac.", "Download") {
                            run("ollama-\(pick)", ["models", "ollama", "pull", pick])
                        }
                    }.controlSize(.small).disabled(pick.isEmpty || busy("ollama-\(pick)"))
                }.padding(.bottom, 4)
                Text(!ol["installed"].bool ? "Ollama isn't installed: get it below, then come back." : !ol["running"].bool ? "Ollama is installed but not running: open it, then come back." : "Chat and coding models that run on this Mac, offline once downloaded.")
                    .font(.system(size: 11)).foregroundStyle(.secondary)
                if !pick.isEmpty, let j = job("ollama-\(pick)") { JobOutput(job: j) }
                Hairline().padding(.top, 10)
                // Engines
                SectionTitle(title: "Engines", detail: "what runs the models")
                ForEach(Array(m["engines"].arr.enumerated()), id: \.offset) { _, e in
                    let on = e["installed"].bool, id = e["id"].str ?? ""
                    let count: String = id == "ollama" ? (e["running"].bool ? "\(Int(e["ready"].num ?? 0)) model\(e["ready"].num == 1 ? "" : "s")" : on ? "not running" : "") : id == "uv" ? "" : "\(Int(e["ready"].num ?? 0)) of \(Int(e["models"].num ?? 0)) ready"
                    VStack(alignment: .leading, spacing: 2) {
                        HStack(alignment: .firstTextBaseline, spacing: 8) {
                            Circle().fill((on ? Tone.ok : Tone.off).color).frame(width: 7, height: 7)
                            Text(e["name"].str ?? id).font(.system(size: 12, weight: .medium))
                            if !count.isEmpty { Text(count).font(.system(size: 11)).foregroundStyle(.secondary) }
                            Spacer(minLength: 8)
                            if !on, let u = e["url"].str, u.hasPrefix("https://"), let url = URL(string: u) {
                                Button("Get…") { NSWorkspace.shared.open(url) }.controlSize(.small)
                            }
                        }
                        Text(e["what"].str ?? "").font(.system(size: 11)).foregroundStyle(.secondary).padding(.leading, 15)
                    }.padding(.vertical, 4)
                }
            }
        }
        .onAppear { if feed?.models == nil { feed?.loadModels() } }
    }
}

/// System Settings › Privacy & Security, at one pane (a fixed list).
func openPrivacy(_ pane: String) {
    if let u = URL(string: "x-apple.systempreferences:com.apple.preference.security?\(pane)") { NSWorkspace.shared.open(u) }
}

// MARK: - The page

struct StatusView: View {
    let s: J?
    let problem: String?
    let width: CGFloat
    var busy: NodeAction? = nil
    var actionError: String? = nil
    var act: (NodeAction) -> Void = { _ in }
    /// Pause (true) or Resume (false) here; nil draws the buttons inert (snapshots).
    var pauseHere: ((Bool) -> Void)? = nil
    var said: String? = nil
    var pausing = false
    var page: Page = .overview
    var hist = Hist()
    /// The narrow window shows the page picker inside the page (the wide one has the sidebar beside it).
    var choose: ((Page) -> Void)? = nil
    var picker = false
    /// Settings and the commands that change them (a snapshot passes one that runs nothing).
    var feed: Feed? = nil
    /// False in a snapshot: text fields drawn as text.
    var live = true

    /// Two columns of graphs from this width.
    var wide: Bool { width >= 620 }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            if picker { PageRow(page: page, choose: choose); Hairline() }
            header
            Hairline()
            if let s {
                switch page {
                case .overview: overview(s)
                case .pavilions: PavilionsPage(s: s, feed: feed)
                case .access: access(s)
                case .work: work(s)
                case .vms: vms(s)
                case .health: healthPage(s)
                case .accounts: accounts(s)
                case .devices: DevicesPage(s: s, feed: feed, choose: choose)
                case .models: ModelsPage(feed: feed, live: live)
                case .storage: StoragePage(feed: feed, live: live)
                case .limits: LimitsPage(s: s, feed: feed, live: live)
                case .settings: SettingsPage(s: s, feed: feed, live: live, choose: choose)
                }
            } else {
                Text(problem ?? "Reading…").font(.system(size: 13)).foregroundStyle(.secondary).padding(.vertical, 24)
            }
        }
        .padding(.horizontal, 18)
        .padding(.bottom, 16)
    }

    /// Two views side by side when wide, one under the other when not.
    @ViewBuilder func pair<A: View, B: View>(_ a: A, _ b: B) -> some View {
        if wide { HStack(alignment: .top, spacing: 28) { a.frame(maxWidth: .infinity); b.frame(maxWidth: .infinity) } } else { VStack(spacing: 0) { a; b } }
    }

    func pctText(_ p: Double?) -> String { Fmt.pct(p) }
    var last: [String: Double?] { s.map(Hist.point) ?? [:] }
    func now(_ k: String) -> Double? { last[k] ?? nil }

    func cpuGraph(_ s: J) -> some View {
        let p = now("cpu_pct")
        return Graph(title: "CPU", value: "\(Fmt.pct(p)) of \(s["host"]["cpu"]["cores"].int.map(String.init) ?? "—") cores", values: hist["cpu_pct"], top: 100,
                     color: Tone.used(p ?? 0).color, note: s["host"]["cpu"]["load"].arr.first?.num.map { "load \(Fmt.num($0, 2))" }, span: hist.span)
    }
    func memoryGraph(_ s: J) -> some View {
        let m = s["host"]["memory"], p = now("memory_used_pct")
        return Graph(title: "Memory", value: "\(Fmt.pct(p)) of \(Fmt.mib(m["total_mib"].num))", values: hist["memory_used_pct"], top: 100, color: Tone.used(p ?? 0).color,
                     note: "pressure \(m["pressure"].str ?? "—") · swap \(Fmt.mib(m["swap_used_mib"].num))", span: hist.span)
    }
    func networkGraph(_ s: J) -> some View {
        Graph(title: "Network", value: "↓ \(Fmt.rate(now("rx_bytes_per_s")))  ↑ \(Fmt.rate(now("tx_bytes_per_s")))", values: hist["rx_bytes_per_s"], second: hist["tx_bytes_per_s"],
              color: .net, note: "in, out dashed", span: hist.span)
    }
    func vmGraph(_ s: J) -> some View {
        let n = Int(now("vms_running") ?? 0)
        return Graph(title: "VMs", value: "\(n) running · \(Fmt.mib(now("vm_memory_mib")))", values: hist["vm_memory_mib"], top: s["host"]["memory"]["vm_budget_mib"].num,
                     color: .net, note: "memory of \(Fmt.mib(s["host"]["memory"]["vm_budget_mib"].num)) budget", span: hist.span)
    }

    // At a glance: the graphs, what runs now, who may use it.
    func overview(_ s: J) -> some View {
        let sum = Summary(s, problem: nil)
        let a = s["access"], pausedHere = !a["paused_here"].isNil, deaf = NodeAction.deaf(s["node"])
        let run = s["work"]["running"].arr
        return VStack(alignment: .leading, spacing: 0) {
            SectionTitle(title: "Health", detail: hist.span)
            pair(cpuGraph(s), memoryGraph(s))
            pair(networkGraph(s), vmGraph(s))
            Hairline().padding(.top, 6)
            pair(
                VStack(alignment: .leading, spacing: 0) {
                    SectionTitle(title: "Now", detail: "\(run.count) running · \(s["work"]["waiting"].arr.count) waiting")
                    if run.isEmpty { Text(s["node"]["running"].bool ? "Nothing running" : "Shown while the node runs").font(.system(size: 12)).foregroundStyle(.secondary).padding(.vertical, 5) }
                    ForEach(Array(run.prefix(6).enumerated()), id: \.offset) { _, x in
                        HStack(alignment: .firstTextBaseline, spacing: 8) {
                            Circle().fill(Tone.ok.color).frame(width: 7, height: 7)
                            Text(Summary.what(x)).font(.system(size: 12, weight: .medium)).lineLimit(1)
                            Spacer(minLength: 8)
                            Text(Fmt.dur(x["seconds"].int)).font(.system(size: 11).monospacedDigit()).foregroundStyle(.secondary)
                        }
                        .padding(.vertical, 4)
                    }
                },
                VStack(alignment: .leading, spacing: 0) {
                    SectionTitle(title: "Who may use it")
                    ForEach(Array(sum.access.enumerated()), id: \.offset) { _, l in Text(l).font(.system(size: 12)).foregroundStyle(.secondary).padding(.vertical, 3) }
                    if !a.isNil {
                        HStack(spacing: 8) {
                            Circle().fill(pausedHere ? (deaf ? Tone.bad : Tone.warn).color : Tone.ok.color).frame(width: 8, height: 8)
                            Text(pausedHere ? (deaf ? "Pause here has no effect yet" : "Paused here") : "Not paused here").font(.system(size: 12, weight: .medium))
                            Spacer(minLength: 8)
                            Button("Change…") { choose?(.access) }.controlSize(.small)
                        }
                        .padding(.top, 6)
                    }
                })
        }
    }

    // Each graph larger, then each drive and the numbers behind the guard.
    func healthPage(_ s: J) -> some View {
        let vmDrive = s["host"]["drives"].arr.first { d in d["uses"].arr.contains { $0.str == "VM storage" } }
        return VStack(alignment: .leading, spacing: 0) {
            SectionTitle(title: "The last hour", detail: hist.fromNodeWord)
            pair(cpuGraph(s), memoryGraph(s))
            pair(networkGraph(s), vmGraph(s))
            pair(Graph(title: "Swap", value: Fmt.mib(now("swap_used_mib")), values: hist["swap_used_mib"], top: s["host"]["memory"]["swap_total_mib"].num.flatMap { $0 > 0 ? $0 : nil },
                       color: Tone.warn.color, note: "of \(Fmt.mib(s["host"]["memory"]["swap_total_mib"].num))", span: hist.span),
                 Graph(title: "VM storage free", value: Fmt.mib(now("vm_disk_free_mib")), values: hist["vm_disk_free_mib"], top: vmDrive?["total_mib"].num,
                       color: (vmDrive?["margin_mib"].num ?? 1) < 0 ? Tone.bad.color : Tone.ok.color,
                       note: vmDrive?["floor_mib"].num.map { "floor \(Fmt.mib($0))" }, span: hist.span))
            Hairline().padding(.top, 6)
            health(s)
        }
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
            let several = Pavilion.all(s)
            if several.count > 1 {
                let up = several.filter { $0.state == "connected" }.count, off = several.filter { $0.state == "connecting" || $0.state == "removed" }
                HStack(alignment: .top, spacing: 8) {
                    Circle().fill(!off.isEmpty ? Tone.bad.color : up > 0 ? Tone.ok.color : Tone.off.color).frame(width: 9, height: 9).padding(.top, 3)
                    VStack(alignment: .leading, spacing: 2) {
                        Text("\(up) of \(several.count) pavilions connected").font(.system(size: 13, weight: .medium))
                        Text(several.map { "\($0.name): \($0.words.prefix(1).lowercased() + $0.words.dropFirst())" }.joined(separator: " · ")).font(.system(size: 12)).foregroundStyle(.secondary).lineLimit(2).fixedSize(horizontal: false, vertical: true)
                    }
                }
            } else { HStack(alignment: .top, spacing: 8) {
                Circle().fill(gate.isNil ? Tone.off.color : gate["connected"].bool ? Tone.ok.color : Tone.bad.color).frame(width: 9, height: 9).padding(.top, 3)
                VStack(alignment: .leading, spacing: 2) {
                    Text(gate.isNil ? "Gate —" : gate["connected"].bool ? "Gate connected" : "Gate offline").font(.system(size: 13, weight: .medium))
                    let detail = gate.isNil ? "" : gate["connected"].bool ? "\(gate["host"].str ?? "") since \(Fmt.time(gate["since"].str))" : (gate["error"].str ?? "")
                    if !detail.isEmpty { Text(detail).font(.system(size: 12)).foregroundStyle(.secondary).lineLimit(2).fixedSize(horizontal: false, vertical: true) }
                }
            } }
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

    // Who may use this Mac: the list its owner signed, the pause of the person here, and who used it.
    func access(_ s: J) -> some View {
        let a = s["access"], l = a["list"], here = a["paused_here"]
        let pausedHere = !here.isNil, deaf = NodeAction.deaf(s["node"])
        let name: (J) -> String = { k in k["name"].str ?? "key \(String((k["id"].str ?? "?").prefix(8)))" }
        let rule: (J) -> String = { r in
            switch r["who"].str {
            case "me": return "Only its owner"
            case "people": return r["people"].arr.map(name).joined(separator: ", ")
            case "role": return "\((r["role"].str ?? "?").capitalized)s and up"
            default: return "—"
            }
        }
        let detail: String? = a.isNil ? nil : a["damaged"].str != nil ? "can't be read" : l.isNil ? "no signed list yet"
            : "\(l["kind"].str == "personal" ? "Personal" : "Team") · list v\(l["version"].int.map(String.init) ?? "?")"
        let uses = Array(a["uses"].arr.prefix(8))
        return VStack(alignment: .leading, spacing: 0) {
            SectionTitle(title: "Who may use it", detail: detail)
            if a.isNil {
                Text("This node is older and doesn't say.").font(.system(size: 12)).foregroundStyle(.secondary).padding(.vertical, 5)
            } else {
                // The pause of the person here: the one control, and it only narrows.
                HStack(alignment: .top, spacing: 8) {
                    Circle().fill(pausedHere ? (deaf ? Tone.bad : Tone.warn).color : Tone.ok.color).frame(width: 9, height: 9).padding(.top, 4)
                    VStack(alignment: .leading, spacing: 2) {
                        Text(pausedHere ? (deaf ? "Pause here has no effect yet" : "Paused here since \(Fmt.when(here["since"].str))") : "Not paused here")
                            .font(.system(size: 13, weight: .medium))
                        Text(deaf ? "The node running now is older and doesn't know Pause here. Restart it, or pause all work."
                             : pausedHere ? "No new Steward turns, agent jobs, media, live agents or host roles. What already runs finishes. People see this Mac as not ready."
                             : "Pause stops new Steward turns and agent jobs here at once. It needs no signature.")
                            .font(.system(size: 11)).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                        if deaf {
                            HStack(spacing: 8) { ForEach([NodeAction.restart, .pause], id: \.self) { x in Button(x.label) { act(x) }.controlSize(.small).disabled(busy != nil) } }.padding(.top, 4)
                        }
                        if let why = here["why"].str { Text("Note: \(why)").font(.system(size: 11)).foregroundStyle(.secondary).lineLimit(2) }
                    }
                    Spacer(minLength: 8)
                    Button(pausedHere ? "Resume here" : "Pause here") { pauseHere?(!pausedHere) }
                        .controlSize(.small).disabled(pausing)
                        .help(pausedHere ? "Back to what the owner's signed list allows; never more." : "Only narrows: nobody new can use this Mac until you resume.")
                }
                .padding(.vertical, 6)
                if let said { Text(said).font(.system(size: 11)).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true).padding(.bottom, 4) }
                if let d = a["damaged"].str {
                    Text("The allow list can't be read, so nothing runs: \(d)").font(.system(size: 12)).foregroundStyle(Tone.bad.color).fixedSize(horizontal: false, vertical: true).padding(.vertical, 5)
                } else if l.isNil {
                    let pinned = a["pinned"].arr.first.map(name) ?? "nobody yet"
                    Text("Its owner hasn't signed a list. Steward turns come only from \(pinned); agent jobs as the pavilion's key list says.")
                        .font(.system(size: 12)).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true).padding(.vertical, 5)
                } else {
                    if l["paused"].bool { row("Paused by its owner", "yes", tone: .warn) }
                    row("Owners", l["owners"].str == "pavilion" ? "The pavilion's owners" : l["owners"].arr.map(name).joined(separator: ", "))
                    row("Stewards", rule(l["steward"]) + (l["steward"]["plan_everyone"].bool ? " · on the owner's plan" : ""))
                    row("Agent jobs", rule(l["agent"]) + (l["agent"]["gate_word"].bool ? " · and on the pavilion's word" : ""))
                    row("Orchestrators", l["orchestrators"].bool ? "Yes" : "No")
                    row("Signed", Fmt.when(l["issued"].str))
                }
                Text("Used by").font(.system(size: 11, weight: .medium)).foregroundStyle(.secondary).padding(.top, 8).padding(.bottom, 2)
                if uses.isEmpty { Text("Nobody yet").font(.system(size: 12)).foregroundStyle(.secondary).padding(.vertical, 4) }
                ForEach(Array(uses.enumerated()), id: \.offset) { _, u in
                    let ok = u["ok"].bool
                    let who = u["who"].str ?? u["key"].str.map { "key \(String($0.prefix(8)))" } ?? "unsigned"
                    VStack(alignment: .leading, spacing: 1) {
                        HStack(alignment: .firstTextBaseline, spacing: 8) {
                            Circle().fill(ok ? Tone.ok.color : Tone.bad.color).frame(width: 7, height: 7)
                            Text(who).font(.system(size: 12, weight: .medium)).lineLimit(1).truncationMode(.tail)
                            Text(u["use"].str == "agent" ? "agent job" : "Steward").font(.system(size: 11)).foregroundStyle(.secondary)
                            Spacer(minLength: 8)
                            Text(Fmt.when(u["at"].str)).font(.system(size: 11).monospacedDigit()).foregroundStyle(.secondary)
                        }
                        if let why = u["why"].str {
                            Text("Refused: \(why)").font(.system(size: 11)).foregroundStyle(.secondary).lineLimit(2).fixedSize(horizontal: false, vertical: true).padding(.leading, 15)
                        }
                    }
                    .padding(.vertical, 3)
                }
            }
        }
        .padding(.bottom, 8)
    }

    func health(_ s: J) -> some View {
        let h = s["host"], m = h["memory"], cpu = h["cpu"]
        let swapPct = (m["swap_total_mib"].num ?? 0) > 0 ? (m["swap_used_mib"].num ?? 0) * 100 / (m["swap_total_mib"].num ?? 1) : 0
        let node = s["node"]
        return VStack(alignment: .leading, spacing: 0) {
            SectionTitle(title: "Drives and the node", detail: "\(cpu["cores"].int.map(String.init) ?? "—") cores · \(Fmt.mib(m["total_mib"].num)) memory · swap \(Fmt.pct(swapPct)) used")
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
            row("The node", node["cpu_pct"].isNil ? "—" : "\(Fmt.num(node["cpu_pct"].num ?? 0, 1))% CPU · \(Fmt.mib(node["memory_mib"].num))")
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
        case "role": return vm["who"].str ?? (serves == "steward" ? "The pavilion's Steward" : serves.hasPrefix("steward-") ? "A person's Steward" : "Role \(serves)")
        case "job":
            // The job's own words when the node is running it (agent, command, cli), with its id.
            let w = self.s?["work"] ?? J(nil)
            if let x = (w["running"].arr + w["waiting"].arr).first(where: { $0["id"].str == serves }) { return "\(Summary.what(x)) · \(serves)" }
            return "Job \(serves)"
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
                        if let p = vm["pavilion"].str { Text(p).lineLimit(1).truncationMode(.middle) }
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
        let detail = [x["pavilion"].str, x["what"].str, x["note"].str].compactMap { $0 }.filter { !$0.isEmpty }.joined(separator: " · ")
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

    // This Mac's AI accounts: the plans and keys its agents use (Pavilion Accounts changes them).
    func accounts(_ s: J) -> some View {
        let acc = s["accounts"].arr
        return VStack(alignment: .leading, spacing: 0) {
            SectionTitle(title: "AI accounts", detail: "\(acc.count) on this Mac")
            Text("The Claude and Codex plans and API keys this Mac's agents use. They stay on this Mac.")
                .font(.system(size: 12)).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true).padding(.bottom, 6)
            if acc.isEmpty { Text("None yet").font(.system(size: 12)).foregroundStyle(.secondary).padding(.vertical, 5) }
            ForEach(Array(acc.enumerated()), id: \.offset) { _, a in
                let st = a["state"].str ?? ""
                row("\(a["label"].str ?? "") · \(Words.harness[a["harness"].str ?? ""] ?? a["harness"].str ?? "")", st == "in-use" ? "in use" : st, tone: st == "ready" ? .ok : st == "in-use" ? .ok : st == "limited" ? .warn : .off)
            }
            Button("Open Pavilion Accounts…") { openAccounts() }.controlSize(.small).padding(.top, 10)
            Text("Add, sign in, turn off and order them there.").font(.system(size: 11)).foregroundStyle(.secondary).padding(.top, 4)
        }
        .padding(.bottom, 8)
    }

    // The ceiling: what this Mac allows at all, set by an administrator; the pavilion can't raise it.
}

// MARK: - The menu-bar summary

/// What the menu bar says (docs/MACHINES.md §5d): the machine, who may use it, what runs now and the pause, flat and
/// short. "Open Pavilion Monitor…" has the rest. Built from one reading, so the menu and its snapshot are the same.
struct Summary {
    var machine = "Pavilion Monitor"
    var state = "Reading…"
    var access: [String] = []
    var now: [String] = []
    /// Paused by the person here; nil when the node doesn't say (older, or not read yet): no switch then.
    var pausedHere: Bool? = nil
    /// Pause here means nothing to the running node (NodeAction.deaf).
    var deaf = false
    /// The pavilions this Mac works for; empty with an older node.
    var pavilions: [Pavilion] = []
    /// Who can see this Mac's own screen, as the person here chose; nil when its limits have it off, or the node is older: no choice then.
    var screenWho: String? = nil
    var symbol = "circle.dashed"
    var vms = 0
    var web: URL? = nil
    /// The node's button for its state, and the quiet one beside it.
    var main: NodeAction? = nil, beside: NodeAction? = nil
    /// The numbers the menu's graphs end on.
    var last: [String: Double?] = [:]
    var cores: Int? = nil

    init(_ s: J?, problem: String?) {
        guard let s else { if let problem { state = problem }; return }
        let node = s["node"], level = s["guard"]["level"].str, gate = s["gate"]
        machine = Summary.clip(node["name"].str ?? "This Mac")
        pavilions = Pavilion.all(s)
        web = webURL(s)
        (main, beside) = NodeAction.choose(node)
        last = Hist.point(s)
        cores = s["host"]["cpu"]["cores"].int
        let up = pavilions.filter { $0.state == "connected" }.count
        let gateWord = pavilions.count > 1 ? "\(up) of \(pavilions.count) pavilions connected" : gate.isNil ? nil : gate["connected"].bool ? "Gate connected" : "Gate offline"
        state = main == nil ? "Not joined to a pavilion"
            : node["paused"].bool ? "All work paused"
            : !node["running"].bool ? "The node isn't running"
            : ["Running", level.map { "guard \($0)" }, gateWord].compactMap { $0 }.joined(separator: " · ")
        let screen = s["ceiling"]["screen"]
        if screen["watch"].bool, !NodeAction.deaf(node) { screenWho = screen["who"].str }
        let a = s["access"], l = a["list"], here = a["paused_here"]
        if !a.isNil {
            pausedHere = !here.isNil
            deaf = NodeAction.deaf(node)
            let pause = here.isNil ? nil : deaf ? "Pause here has no effect yet" : "paused here since \(Fmt.short(here["since"].str))"
            if a["damaged"].str != nil {
                access = ["The allow list can't be read: nothing runs"]
            } else if l.isNil {
                access = [["No signed list yet", pause].compactMap { $0 }.joined(separator: " · ")]
                if let p = a["pinned"].arr.first { access.append(Summary.clip("Steward: only \(Summary.name(p))")) }
            } else {
                let owner = l["paused"].bool ? "paused by its owner" : nil
                access = [[l["kind"].str == "personal" ? "Personal" : "Team", pause ?? (owner == nil ? "not paused" : nil), owner].compactMap { $0 }.joined(separator: " · ")]
                access.append(Summary.clip("Steward: \(Summary.rule(l["steward"])) · agent jobs: \(Summary.rule(l["agent"]))"))
            }
        }
        let run = s["work"]["running"].arr, waiting = s["work"]["waiting"].arr.count
        now = run.prefix(3).map { Summary.clip("\(Summary.what($0)) · \(Fmt.dur($0["seconds"].int))") }
        if run.count > 3 { now.append("and \(run.count - 3) more") }
        if waiting > 0 { now.append("\(waiting) waiting") }
        if now.isEmpty { now = [node["running"].bool ? "Nothing running" : "Shown while the node runs"] }
        vms = s["vms"].arr.filter { $0["state"].str == "running" }.count
        symbol = level == nil ? "circle.dashed" : (pausedHere == true && !deaf) || node["paused"].bool ? "pause.circle.fill"
            : level == "green" ? "circle.fill" : "exclamationmark.circle.fill"
    }

    static func name(_ k: J) -> String { k["name"].str ?? "key \(String((k["id"].str ?? "?").prefix(8)))" }
    /// One rule of the list in a few words.
    static func rule(_ r: J) -> String {
        switch r["who"].str {
        case "me": return "owner only"
        case "people":
            let p = r["people"].arr.map(name)
            return p.count > 3 ? p.prefix(3).joined(separator: ", ") + " +\(p.count - 3)" : p.isEmpty ? "nobody" : p.joined(separator: ", ")
        case "role": return "\(r["role"].str ?? "?")s and up"
        default: return "—"
        }
    }
    /// One piece of running work: whose Steward, or which job.
    static func what(_ x: J) -> String {
        let w = x["what"].str ?? ""
        switch x["kind"].str {
        case "turn": return w.hasSuffix("Steward") ? w : w == "steward" ? "The pavilion's Steward" : w.hasPrefix("steward:") ? "A person's Steward" : "Turn · \(w)"
        case "agent": return w.isEmpty ? "Agent job" : "Agent job · \(w)"
        case "command": return "Command job"
        case "cli": return "CLI job"
        case "media": return "Media"
        case "model": return "Model call"
        default: return x["kind"].str ?? "Work"
        }
    }
    /// Menu lines stay one short line, free of control characters.
    static func clip(_ s: String, _ n: Int = 56) -> String {
        let t = String(s.unicodeScalars.filter { !CharacterSet.controlCharacters.contains($0) })
        return t.count > n ? String(t.prefix(n - 1)) + "…" : t
    }
}

/// What the menu's graphs draw; changed while the menu is open, so they move live.
final class MenuGraphModel: ObservableObject {
    @Published var hist = Hist()
    @Published var last: [String: Double?] = [:]
    /// The menu shows the last 15 minutes at most.
    var span: String { hist.count > 1 ? "\(max(1, Int((Double(min(hist.count, 90) - 1) * hist.every / 60).rounded()))) min" : "…" }
}

/// Three small graphs at the top of the menu: CPU, memory, network.
struct MenuGraphs: View {
    @ObservedObject var m: MenuGraphModel
    static let size = NSSize(width: 318, height: 66)
    var body: some View {
        let v = { (k: String) in m.last[k] ?? nil }
        HStack(alignment: .top, spacing: 14) {
            mini("CPU · \(m.span)", Fmt.pct(v("cpu_pct")), m.hist["cpu_pct"], nil, 100, Tone.used(v("cpu_pct") ?? 0).color)
            mini("Memory", Fmt.pct(v("memory_used_pct")), m.hist["memory_used_pct"], nil, 100, Tone.used(v("memory_used_pct") ?? 0).color)
            mini("Network", "↓\(Fmt.rate(v("rx_bytes_per_s"))) ↑\(Fmt.rate(v("tx_bytes_per_s")))", m.hist["rx_bytes_per_s"], m.hist["tx_bytes_per_s"], nil, .net)
                .frame(width: 130)
        }
        .padding(.horizontal, 14).padding(.vertical, 6)
        .frame(width: MenuGraphs.size.width, height: MenuGraphs.size.height, alignment: .topLeading)
    }
    func mini(_ t: String, _ value: String, _ a: [Double?], _ b: [Double?]?, _ top: Double?, _ c: Color) -> some View {
        VStack(alignment: .leading, spacing: 3) {
            Text(t).font(.system(size: 10, weight: .medium)).foregroundStyle(.secondary)
            Sparkline(values: Array(a.suffix(90)), second: b.map { Array($0.suffix(90)) }, top: top, color: c).frame(height: 28)
            Text(value).font(.system(size: 10).monospacedDigit()).foregroundStyle(.secondary).lineLimit(1)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }
}

/// The menu-bar item: its icon (and how many VMs run), and the summary menu, rebuilt each time it opens.
@MainActor
final class StatusMenu: NSObject, NSMenuDelegate {
    let item = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
    let menu = NSMenu()
    let graphs = MenuGraphModel()
    private lazy var graphItem: NSMenuItem = {
        let i = NSMenuItem()
        let v = NSHostingView(rootView: MenuGraphs(m: graphs))
        v.frame = NSRect(origin: .zero, size: MenuGraphs.size)
        i.view = v
        return i
    }()
    var pause: ((Bool) -> Void)?
    var open: (() -> Void)?
    private var summary = Summary(nil, problem: nil)
    private var pausing = false
    private var busy: NodeAction? = nil
    private var error: String? = nil

    override init() {
        super.init()
        menu.delegate = self
        menu.autoenablesItems = false
        item.menu = menu
        show(summary, pausing: false)
    }

    func show(_ s: Summary, pausing: Bool, busy: NodeAction? = nil, error: String? = nil, hist: Hist? = nil) {
        summary = s
        self.pausing = pausing; self.busy = busy; self.error = error
        if let hist { graphs.hist = hist }
        graphs.last = s.last
        guard let b = item.button else { return }
        let img = NSImage(systemSymbolName: s.symbol, accessibilityDescription: "Pavilion Monitor")
        img?.isTemplate = true
        b.image = img
        b.imagePosition = .imageLeading
        b.title = s.vms > 0 ? "\(s.vms)" : ""
        b.toolTip = "Pavilion Monitor: \(s.state)"
    }

    func menuNeedsUpdate(_ menu: NSMenu) { fill() }

    func fill() {
        menu.removeAllItems()
        func header(_ t: String) { menu.addItem(.sectionHeader(title: t)) }
        // A line of the summary: clicking it opens the window, which has the rest of that line's story.
        func info(_ t: String) { let i = NSMenuItem(title: t, action: #selector(openWindow), keyEquivalent: ""); i.target = self; menu.addItem(i) }
        func act(_ t: String, _ a: Selector, _ key: String = "") { let i = NSMenuItem(title: t, action: a, keyEquivalent: key); i.target = self; menu.addItem(i) }
        header(summary.machine)
        info(summary.state)
        if !summary.last.isEmpty { menu.addItem(graphItem) }
        if !summary.access.isEmpty {
            menu.addItem(.separator())
            header("Who may use it")
            summary.access.forEach(info)
        }
        if !summary.pavilions.isEmpty {
            menu.addItem(.separator())
            header(summary.pavilions.count > 1 ? "Pavilions" : "Pavilion")
            for p in summary.pavilions {
                let i = NSMenuItem(title: Summary.clip(p.name, 40), action: nil, keyEquivalent: "")
                let line = Summary.clip([p.words, p.work].compactMap { $0 }.joined(separator: " · "))
                if #available(macOS 14.4, *) { i.subtitle = line } else { i.title += " · \(line)" }
                let sub = NSMenu(); sub.autoenablesItems = false
                func one(_ t: String, _ a: Selector, _ on: Bool = true) { let o = NSMenuItem(title: t, action: a, keyEquivalent: ""); o.target = self; o.representedObject = p.id; o.isEnabled = on; sub.addItem(o) }
                if p.state != "removed" { one(p.paused ? "Resume" : "Pause", #selector(pausePavilion(_:)), p.paused || summary.main != .resume) }
                if p.web != nil { one("Open on the web ↗", #selector(openPavilion(_:))) }
                one("Pavilions…", #selector(openPavilions))
                i.submenu = sub
                menu.addItem(i)
            }
            act("Add a pavilion…", #selector(addPavilion))
        }
        menu.addItem(.separator())
        header("Now")
        summary.now.forEach(info)
        if let p = summary.pausedHere {
            // The one control here, and it only narrows: a check mark while paused.
            menu.addItem(.separator())
            let i = NSMenuItem(title: "Pause here", action: #selector(togglePause), keyEquivalent: "")
            i.target = self
            i.state = p ? (summary.deaf ? .mixed : .on) : .off
            i.isEnabled = !pausing
            i.toolTip = p ? "Resume goes back to what the owner's signed list allows; never more." : "Only narrows: nobody new can use this Mac until you resume."
            if #available(macOS 14.4, *) { i.subtitle = summary.deaf ? "The running node is older: restart it first" : p ? "No new Steward turns or agent jobs" : "Stops new Steward turns and agent jobs" }
            menu.addItem(i)
        }
        if let who = summary.screenWho {
            if summary.pausedHere == nil { menu.addItem(.separator()) }
            let i = NSMenuItem(title: "Who can see this screen", action: nil, keyEquivalent: "")
            i.toolTip = "Only this Mac's screen, mouse and keyboard. Work goes on."
            if #available(macOS 14.4, *) { i.subtitle = ScreenWho.all.first { $0.word == who }?.title ?? "Nobody" }
            let sub = NSMenu(); sub.autoenablesItems = false
            for w in ScreenWho.all {
                let o = NSMenuItem(title: w.title, action: #selector(pickScreen(_:)), keyEquivalent: "")
                o.target = self; o.representedObject = w.word; o.state = w.word == who ? .on : .off; o.isEnabled = !pausing
                if #available(macOS 14.4, *) { o.subtitle = w.about }
                sub.addItem(o)
            }
            i.submenu = sub
            menu.addItem(i)
        }
        if summary.pausedHere == nil && summary.screenWho == nil && summary.main != nil { menu.addItem(.separator()) }
        if let b = busy { info(b.busy) }
        else {
            for a in [summary.main, summary.beside].compactMap({ $0 }) {
                let i = NSMenuItem(title: a == .resume ? "Resume all work" : a.question == nil ? a.label : "\(a.label)…", action: #selector(nodeAction(_:)), keyEquivalent: "")
                i.target = self
                i.representedObject = a.rawValue
                menu.addItem(i)
            }
        }
        if let error { info(Summary.clip(error, 80)) }
        menu.addItem(.separator())
        act("Open Pavilion Monitor…", #selector(openWindow), "o")
        if summary.web != nil && summary.pavilions.isEmpty { act("Your pavilion on the web ↗", #selector(openWeb)) }
        act("Quit Pavilion Monitor", #selector(quit), "q")
    }

    @objc func togglePause() { if let p = summary.pausedHere { pause?(!p) } }
    /// Pauses or resumes one pavilion; the window's page about them.
    var pausePavilion: ((Pavilion) -> Void)?
    var showPavilions: (() -> Void)?
    private func pavilion(_ i: NSMenuItem) -> Pavilion? { summary.pavilions.first { $0.id == i.representedObject as? String } }
    @objc func pausePavilion(_ i: NSMenuItem) { if let p = pavilion(i) { pausePavilion?(p) } }
    @objc func openPavilion(_ i: NSMenuItem) { if let u = pavilion(i)?.web { NSWorkspace.shared.open(u) } }
    @objc func openPavilions() { showPavilions?() }
    @objc func addPavilion() { SetupWindow.open(add: true) }
    var screen: ((String) -> Void)?
    @objc func pickScreen(_ i: NSMenuItem) { if let w = i.representedObject as? String, w != summary.screenWho { screen?(w) } }
    var act: ((NodeAction) -> Void)?
    @objc func nodeAction(_ i: NSMenuItem) { if let a = (i.representedObject as? String).flatMap(NodeAction.init(rawValue:)) { act?(a) } }
    @objc func openWindow() { open?() }
    @objc func openWeb() { if let u = summary.web { NSWorkspace.shared.open(u) } }
    @objc func quit() { NSApp.terminate(nil) }
}

// MARK: - App

/// The window: the sidebar of pages when wide, the pages as words over the page when narrow.
struct Shell: View {
    let s: J?
    let problem: String?
    let width: CGFloat
    var page: Page
    var hist: Hist
    var choose: ((Page) -> Void)? = nil
    var pauseHere: ((Bool) -> Void)? = nil
    var said: String? = nil
    var pausing = false
    var busy: NodeAction? = nil
    var actionError: String? = nil
    var act: (NodeAction) -> Void = { _ in }
    var scroll = true
    var feed: Feed? = nil
    var live = true
    static let sidebarWidth: CGFloat = 196
    var wide: Bool { width >= 680 }
    var body: some View {
        let inner = width - (wide ? Shell.sidebarWidth + 1 : 0)
        let content = StatusView(s: s, problem: problem, width: inner - 36, busy: busy, actionError: actionError, act: act, pauseHere: pauseHere, said: said, pausing: pausing, page: page, hist: hist, choose: choose, picker: !wide, feed: feed, live: live)
        HStack(alignment: .top, spacing: 0) {
            if wide {
                Sidebar(page: page, choose: choose, web: webURL(s)).frame(width: Shell.sidebarWidth)
                Rectangle().fill(Color(nsColor: .separatorColor)).frame(width: 1)
            }
            if scroll { ScrollView { content.frame(maxWidth: .infinity, alignment: .leading) } } else { content.frame(maxWidth: .infinity, alignment: .leading) }
        }
    }
}

struct MonitorWindow: View {
    @ObservedObject var feed: Feed
    @State private var page: Page = .overview
    var body: some View {
        GeometryReader { g in
            Shell(s: feed.status, problem: feed.problem, width: g.size.width, page: page, hist: feed.hist, choose: { page = $0; if $0 == .settings || $0 == .limits { feed.loadSettings() }; if $0 == .devices { feed.loadDevices() }; if $0 == .models { feed.loadModels() } },
                  pauseHere: feed.setPausedHere, said: feed.said, pausing: feed.pausing, busy: feed.busy, actionError: feed.actionError, act: feed.perform, feed: feed)
        }
        .onReceive(feed.$goTo) { p in if let p { page = p; DispatchQueue.main.async { feed.goTo = nil } } }
        .frame(minWidth: 360, idealWidth: 960, minHeight: 460, idealHeight: 720)
        .background(Color(nsColor: .windowBackgroundColor))
    }
}

/// The app: the menu-bar summary and the window with everything. AppKit holds both, so the menu can open the window.
@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate {
    let feed = Feed()
    private var bar: StatusMenu?
    private var window: NSWindow?
    private var watch: AnyCancellable?

    func applicationDidFinishLaunching(_ n: Notification) {
        let args = CommandLine.arguments
        if let i = args.firstIndex(of: "--snapshot") { Snapshot.run(args, at: i) }
        if let i = args.firstIndex(of: "--snapshot-menu") { MenuShot.start(args, at: i); return }
        NSApp.mainMenu = mainMenu()
        let bar = StatusMenu()
        bar.pause = { [weak self] on in self?.feed.setPausedHere(on) }
        bar.screen = { [weak self] who in self?.feed.setScreen(who) }
        bar.pausePavilion = { [weak self] p in self?.feed.run("pavilion-\(p.id)", [p.paused ? "resume" : "pause", "--pavilion", p.id]) }
        bar.showPavilions = { [weak self] in self?.feed.goTo = .pavilions; self?.showWindow() }
        bar.open = { [weak self] in self?.showWindow() }
        bar.act = { [weak self] a in self?.feed.perform(a) }
        self.bar = bar
        // The main queue, not RunLoop.main: it also runs while a menu is open, so the menu's graphs move live.
        watch = feed.objectWillChange.receive(on: DispatchQueue.main).sink { [weak self, weak bar] _ in
            guard let f = self?.feed else { return }
            bar?.show(Summary(f.status, problem: f.problem), pausing: f.pausing, busy: f.busy, error: f.actionError, hist: f.hist)
        }
        feed.start()
        feed.terminal(add: false)
        #if DEBUG
        DebugDrive.attach(feed)
        #endif
        showWindow()
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { false }
    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows: Bool) -> Bool {
        if !hasVisibleWindows { showWindow() }
        return true
    }
    func applicationWillTerminate(_ n: Notification) { feed.stop() }

    func showWindow() {
        if window == nil {
            let w = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 960, height: 720), styleMask: [.titled, .closable, .miniaturizable, .resizable], backing: .buffered, defer: false)
            w.title = "Pavilion Monitor"
            w.isReleasedWhenClosed = false
            let host = NSHostingController(rootView: MonitorWindow(feed: feed))
            host.sizingOptions = [.minSize]
            w.contentViewController = host
            w.setContentSize(NSSize(width: 960, height: 720))
            if !w.setFrameUsingName("PavilionMonitor") { w.center() }
            w.setFrameAutosaveName("PavilionMonitor")
            window = w
        }
        NSApp.activate(ignoringOtherApps: true)
        window?.makeKeyAndOrderFront(nil)
    }

    private func mainMenu() -> NSMenu {
        let main = NSMenu()
        let app = NSMenu()
        app.addItem(withTitle: "About Pavilion Monitor", action: #selector(NSApplication.orderFrontStandardAboutPanel(_:)), keyEquivalent: "")
        app.addItem(.separator())
        app.addItem(withTitle: "Hide Pavilion Monitor", action: #selector(NSApplication.hide(_:)), keyEquivalent: "h")
        app.addItem(withTitle: "Quit Pavilion Monitor", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q")
        let win = NSMenu(title: "Window")
        win.addItem(withTitle: "Close", action: #selector(NSWindow.performClose(_:)), keyEquivalent: "w")
        win.addItem(withTitle: "Minimize", action: #selector(NSWindow.performMiniaturize(_:)), keyEquivalent: "m")
        for sub in [app, win] { let i = NSMenuItem(); i.submenu = sub; main.addItem(i) }
        NSApp.windowsMenu = win
        return main
    }
}

@main
enum PavilionMonitor {
    @MainActor static func main() {
        AdminStep.clear() // before anything else runs (shared/AdminStep.swift)
        let app = NSApplication.shared
        #if DEBUG
        // Saving the limits as this user, into a folder, without the owner changes only root can make: macos/shared/probe.sh.
        let args = CommandLine.arguments
        if let i = args.firstIndex(of: "--admin-probe"), i + 1 < args.count {
            let new = Data("updates: none\n".utf8)
            let root = Admin.ceilingScript(bytes: new.base64EncodedString(), hash: Admin.sha256(new), was: "", dir: args[i + 1])!
                .replacingOccurrences(of: " -o root -g wheel", with: "").replacingOccurrences(of: "/usr/sbin/chown root:wheel", with: "/usr/bin/true")
            print(AdminStep.asUser(root)); exit(0)
        }
        #endif
        let delegate = AppDelegate()
        app.delegate = delegate
        let shot = CommandLine.arguments.contains { $0 == "--snapshot" || $0 == "--snapshot-menu" }
        app.setActivationPolicy(shot ? .accessory : .regular)
        withExtendedLifetime(delegate) { app.run() }
    }
}

// MARK: - Snapshot (for docs and checks)

@MainActor
enum Snapshot {
    /// One reading: `--from <file.json>`, else the node's `status --json`.
    static func reading(_ args: [String]) -> J? {
        var data: Data? = args.firstIndex(of: "--from").flatMap { $0 + 1 < args.count ? FileManager.default.contents(atPath: args[$0 + 1]) : nil }
        if data == nil, let bin = Feed.nodeBinary() {
            let p = Process(); p.executableURL = bin; p.environment = AdminStep.given; p.arguments = ["status", "--json"]
            let pipe = Pipe(); p.standardOutput = pipe; p.standardError = FileHandle.nullDevice
            try? p.run(); data = pipe.fileHandleForReading.readDataToEndOfFile(); p.waitUntilExit()
        }
        return data.flatMap { try? JSONSerialization.jsonObject(with: $0) }.map(J.init)
    }

    /// Reads one status (from the node, or `--from <file.json>`), renders the page at `--width` points, writes a PNG.
    static func run(_ args: [String], at i: Int) -> Never {
        func arg(_ k: String) -> String? { args.firstIndex(of: k).flatMap { $0 + 1 < args.count ? args[$0 + 1] : nil } }
        guard i + 1 < args.count else { FileHandle.standardError.write(Data("--snapshot <out.png>\n".utf8)); exit(2) }
        let out = URL(fileURLWithPath: args[i + 1])
        let width = CGFloat(Double(arg("--width") ?? "400") ?? 400)
        let status = reading(args)
        let dark = args.contains("--dark")
        // The button mid-action, or after one failed: `--busy start|resume|pause|restart`, `--failed "<what it said>"`.
        let busy = arg("--busy").flatMap(NodeAction.init(rawValue:))
        let failed = arg("--failed").map { Feed.failureWords(.start, Feed.plainError($0)) }
        let page = arg("--page").flatMap { a in Page.allCases.first { $0.rawValue.lowercased().hasPrefix(a.lowercased()) || "\($0)" == a } } ?? .overview
        var local = Hist()
        let hist = status.map { Hist.of($0, local: &local) } ?? Hist()
        // The Settings page: `--settings <file.json>` (else the node's own), and `--job <id>=<text file>` for a command's output.
        let feed = Feed()
        if page == .devices, let f = arg("--devices"), let d = FileManager.default.contents(atPath: f) { feed.devices = (try? JSONSerialization.jsonObject(with: d)).map(J.init) }
        if page == .models, let f = arg("--models"), let d = FileManager.default.contents(atPath: f) { feed.models = (try? JSONSerialization.jsonObject(with: d)).map(J.init) }
        if page == .storage { StoragePage.start = (Set((arg("--open") ?? "").split(separator: ",").map(String.init)), Set((arg("--tick") ?? "").split(separator: ",").map(String.init))) }
        if page == .storage, let f = arg("--space"), let d = FileManager.default.contents(atPath: f) { feed.space = (try? JSONSerialization.jsonObject(with: d)).map(J.init) }
        if page == .settings || page == .limits {
            if let f = arg("--settings"), let d = FileManager.default.contents(atPath: f) { feed.settings = (try? JSONSerialization.jsonObject(with: d)).map(J.init) }
            else if let bin = Feed.nodeBinary() {
                let p = Process(); p.executableURL = bin; p.environment = AdminStep.given; p.arguments = ["settings", "--json"]
                let pipe = Pipe(); p.standardOutput = pipe; p.standardError = FileHandle.nullDevice
                try? p.run(); let d = pipe.fileHandleForReading.readDataToEndOfFile(); p.waitUntilExit()
                feed.settings = (try? JSONSerialization.jsonObject(with: d)).map(J.init)
            }
        }
        for (i, a) in args.enumerated() where a == "--job" && i + 1 < args.count {
            let kv = args[i + 1].split(separator: "=", maxSplits: 1).map(String.init)
            if kv.count == 2, let t = try? String(contentsOfFile: kv[1], encoding: .utf8) { feed.jobs[kv[0]] = Feed.Job(running: false, out: t, ok: true) }
        }
        feed.terminal = { switch arg("--terminal") { case nil: return .unknown; case "missing": return .missing; case "adding": return .adding; case "added": return .added; case "ready": return .ready; case let e?: return .failed(e) } }()
        let view = Shell(s: status, problem: status == nil ? "No reading." : nil, width: width, page: page, hist: hist, busy: busy, actionError: failed, scroll: false, feed: feed, live: false)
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

/// `--snapshot-menu <out.png> [--from <file.json>] [--dark]`: opens the real menu-bar menu on one reading for a moment,
/// over a plain window of its own (so nothing else on the screen shows through the menu's glass), photographs that
/// spot, cancels the menu, and draws it under a plain menu-bar strip with the same icon. It needs the screen-recording
/// permission of whatever started it.
@MainActor
enum MenuShot {
    private static var keep: [AnyObject] = []

    static func backdrop(_ dark: Bool) -> NSColor { dark ? NSColor(white: 0.16, alpha: 1) : NSColor(white: 0.90, alpha: 1) }

    static func start(_ args: [String], at i: Int) {
        guard i + 1 < args.count else { FileHandle.standardError.write(Data("--snapshot-menu <out.png>\n".utf8)); exit(2) }
        let out = URL(fileURLWithPath: args[i + 1])
        let dark = args.contains("--dark")
        NSApp.appearance = NSAppearance(named: dark ? .darkAqua : .aqua)
        let status = Snapshot.reading(args)
        let b = StatusMenu()
        b.menu.appearance = NSApp.appearance
        var local = Hist()
        b.show(Summary(status, problem: status == nil ? "No reading." : nil), pausing: false, hist: status.map { Hist.of($0, local: &local) })
        keep.append(b)
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.4) {
            guard let iw = b.item.button?.window, let screen = iw.screen ?? NSScreen.main else { fail("no menu-bar item") }
            // The plain window under where the menu opens, below menus and above everything else.
            let area = NSRect(x: iw.frame.minX - 420, y: screen.visibleFrame.minY, width: 1000, height: iw.frame.minY - screen.visibleFrame.minY).intersection(screen.frame)
            let w = NSWindow(contentRect: area, styleMask: .borderless, backing: .buffered, defer: false)
            w.backgroundColor = backdrop(dark)
            w.level = NSWindow.Level(rawValue: NSWindow.Level.popUpMenu.rawValue - 1)
            w.isReleasedWhenClosed = false
            w.ignoresMouseEvents = true
            w.orderFrontRegardless()
            keep.append(w)
            // Runs while the menu tracks (`.common` includes event tracking).
            let t = Timer(timeInterval: 1.2, repeats: false) { _ in MainActor.assumeIsolated { shoot(b, out, dark) } }
            RunLoop.main.add(t, forMode: .common)
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.3) { b.item.button?.performClick(nil) }
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + 10) { fail("the menu didn't open") }
    }

    private static func shoot(_ b: StatusMenu, _ out: URL, _ dark: Bool) {
        let icon = b.item.button?.window
        let menuWindow = NSApp.windows.filter { $0.isVisible && $0 !== icon && $0.level.rawValue >= NSWindow.Level.popUpMenu.rawValue && $0.frame.height > 60 }
            .max { $0.frame.height < $1.frame.height }
        guard let mw = menuWindow, let iw = icon, let screen = iw.screen ?? NSScreen.main else { fail("couldn't find the open menu") }
        let room: CGFloat = 36 // the menu's own shadow, over the plain window
        let spot = mw.frame.insetBy(dx: -room, dy: -room).intersection(NSRect(x: screen.frame.minX, y: screen.visibleFrame.minY, width: screen.frame.width, height: iw.frame.minY - screen.visibleFrame.minY))
        let globalTop = NSScreen.screens.first?.frame.maxY ?? screen.frame.maxY
        let tmp = FileManager.default.temporaryDirectory.appendingPathComponent("pavilion-menu-\(getpid()).png")
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/sbin/screencapture")
        p.arguments = ["-x", "-R\(Int(spot.minX)),\(Int(globalTop - spot.maxY)),\(Int(spot.width)),\(Int(spot.height))", tmp.path]
        do { try p.run(); p.waitUntilExit() } catch { fail("screencapture: \(error)") }
        let (iconFrame, top) = (iw.frame, screen.frame.maxY)
        b.menu.cancelTracking()
        defer { try? FileManager.default.removeItem(at: tmp) }
        guard p.terminationStatus == 0, let shot = NSImage(contentsOf: tmp) else { fail("screencapture failed (screen recording permission?)") }
        // In points, top-left origin: the strip as high as the menu bar, the icon where it sits, the menu under it.
        let barH = top - iconFrame.minY
        let x0 = min(spot.minX, iconFrame.minX - 20)
        let size = NSSize(width: max(spot.maxX, iconFrame.maxX + 20) - x0, height: top - spot.minY)
        let scale: CGFloat = 2
        guard let rep = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: Int(size.width * scale), pixelsHigh: Int(size.height * scale), bitsPerSample: 8,
                                         samplesPerPixel: 4, hasAlpha: true, isPlanar: false, colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0) else { fail("no bitmap") }
        rep.size = size
        NSGraphicsContext.saveGraphicsState()
        NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: rep)
        let flip = { (r: NSRect) in NSRect(x: r.minX - x0, y: size.height - (top - r.minY), width: r.width, height: r.height) }
        backdrop(dark).setFill()
        NSRect(origin: .zero, size: size).fill()
        shot.draw(in: flip(NSRect(x: spot.minX, y: spot.minY, width: spot.width, height: spot.height)))
        (dark ? NSColor(white: 0.22, alpha: 1) : NSColor(white: 0.97, alpha: 1)).setFill()
        NSRect(x: 0, y: size.height - barH, width: size.width, height: barH).fill()
        // The icon, pressed as it is while its menu is open.
        let ir = flip(iconFrame)
        (dark ? NSColor(white: 1, alpha: 0.18) : NSColor(white: 0, alpha: 0.10)).setFill()
        NSBezierPath(roundedRect: ir.insetBy(dx: 0, dy: 3), xRadius: 5, yRadius: 5).fill()
        let ink = dark ? NSColor.white : NSColor.black
        if let g = b.item.button?.image?.withSymbolConfiguration(.init(pointSize: 14, weight: .regular).applying(.init(hierarchicalColor: ink))) {
            let gs = g.size, title = b.item.button?.title ?? ""
            let font = NSFont.menuBarFont(ofSize: 0)
            let tw = title.isEmpty ? 0 : (title as NSString).size(withAttributes: [.font: font]).width + 3
            let gx = ir.midX - (gs.width + tw) / 2
            g.draw(in: NSRect(x: gx, y: ir.midY - gs.height / 2, width: gs.width, height: gs.height))
            if tw > 0 { (title as NSString).draw(at: NSPoint(x: gx + gs.width + 3, y: ir.midY - font.pointSize * 0.62), withAttributes: [.font: font, .foregroundColor: ink]) }
        }
        NSGraphicsContext.restoreGraphicsState()
        guard let png = rep.representation(using: .png, properties: [:]) else { fail("couldn't encode") }
        do { try png.write(to: out) } catch { fail("\(error)") }
        exit(0)
    }

    private static func fail(_ why: String) -> Never { FileHandle.standardError.write(Data("\(why)\n".utf8)); exit(1) }
}
