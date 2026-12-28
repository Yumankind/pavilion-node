// Pavilion Node's window (docs/MAC-INSTALL.md): it installs the app by itself, then joins this Mac to a pavilion and loads
// the firewall rule, each in one small step that can wait. `pavilion-node` becomes this program when the app is opened
// from Finder (node/src/setup.rs), so to macOS it is the same app, with its name and icon.
//
// It draws, and runs `pavilion-node setup status|install|settle|join|eject` beside it. The join code goes to that command's
// standard input, never into its arguments. The one thing done as an administrator is `Firewall` below.
//
// `--snapshot <out.png> --state <name> [--dark]` draws one state to a picture and quits (for docs and checks).
import AppKit
import Security
import SwiftUI
import UniformTypeIdentifiers

// MARK: - The node beside this window

enum Node {
    static let bin = URL(fileURLWithPath: CommandLine.arguments[0]).resolvingSymlinksInPath().deletingLastPathComponent().appendingPathComponent("pavilion-node")
    static var app: URL { bin.deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent() }

    /// Runs `pavilion-node setup <args>`; each JSON line goes to `line` on the main thread, then `end`.
    @discardableResult
    static func run(_ args: [String], input: String? = nil, line: @escaping ([String: Any]) -> Void, end: @escaping () -> Void = {}) -> Running? {
        let p = Process(), out = Pipe(), inp = Pipe()
        p.executableURL = bin
        p.arguments = ["setup"] + args
        p.standardOutput = out
        p.standardError = FileHandle.nullDevice
        p.standardInput = inp
        p.environment = AdminStep.given
        do { try p.run() } catch { DispatchQueue.main.async { line(["error": "Pavilion Node couldn't start: \(error.localizedDescription)"]); end() }; return nil }
        let r = Running(p, inp.fileHandleForWriting)
        if let i = input { r.send(i) }
        DispatchQueue.global(qos: .userInitiated).async {
            var buf = Data()
            while case let d = out.fileHandleForReading.availableData, !d.isEmpty {
                buf.append(d)
                while let nl = buf.firstIndex(of: 10) {
                    let one = buf[buf.startIndex..<nl]
                    buf = Data(buf[buf.index(after: nl)...])
                    if let o = (try? JSONSerialization.jsonObject(with: one)) as? [String: Any] { DispatchQueue.main.async { if !r.stopped { line(o) } } }
                }
            }
            p.waitUntilExit()
            DispatchQueue.main.async { if !r.stopped { end() } }
        }
        return r
    }
}
final class Running {
    private let p: Process, input: FileHandle
    private(set) var stopped = false
    init(_ p: Process, _ i: FileHandle) { self.p = p; input = i; _ = fcntl(i.fileDescriptor, F_SETNOSIGPIPE, 1) }
    func send(_ s: String) { try? input.write(contentsOf: Data((s + "\n").utf8)) }
    func stop() { stopped = true; if p.isRunning { p.terminate() } }
}

// MARK: - The firewall rule, with macOS's own password prompt

/// What runs as root is fixed text inside this signed program: the firewall installer and its rules (pf/install.sh and
/// pf/pavilion.conf, put into FirewallText.swift by build-app.sh). No file of this user is read or run as root, and no
/// path, name or setting goes into the command, so there is nothing another program could swap between the check and the
/// run, and nothing to quote wrongly. The environment is emptied first (shared/AdminStep.swift).
enum Firewall {
    static let prompt = "Pavilion Node adds a firewall rule that keeps agents’ jobs away from this Mac’s own services."
    static func root(folder: String = "/var/root") -> String {
        """
        set -eu
        umask 077
        d=$(mktemp -d \(folder)/.pavilion-firewall.XXXXXXXXXX)
        trap 'rm -rf "$d"' EXIT
        printf %s \(FirewallText.install) | base64 -D > "$d/install.sh"
        printf %s \(FirewallText.rules) | base64 -D > "$d/pavilion.conf"
        umask 022
        /bin/sh "$d/install.sh" 2>&1
        """
    }
    /// Off the main thread, so the window stays alive under the prompt.
    static func load(_ then: @escaping (AdminStep.Outcome) -> Void) {
        DispatchQueue.global(qos: .userInitiated).async {
            let r = run()
            DispatchQueue.main.async { then(r) }
        }
    }
    private static func run() -> AdminStep.Outcome {
        #if DEBUG
        // A test build never asks for a password and never runs anything as root: it runs the AppleScript as this user, to
        // a folder of the test, where the installer stops at "run with sudo"; then it answers what the test said.
        let env = AdminStep.given
        if let d = env["PAVILION_SETUP_ADMIN_FOLDER"] {
            var said = "no error"
            if case .failed(let e) = AdminStep.asUser(root(folder: d)) { said = e }
            Drive.log("admin step as this user: \(said)")
        }
        Thread.sleep(forTimeInterval: 1)
        switch env["PAVILION_SETUP_ADMIN"] { case "ok": return .done; case "cancel": return .cancelled; default: return .failed("The test said no.") }
        #else
        return AdminStep.run(root(), prompt: prompt, app: Node.app, changed: "This copy of Pavilion Node was changed after it was made. Download it again.")
        #endif
    }
}

// MARK: - Where it stands

enum Step: Equatable {
    case installing(Double, String)
    case busy(Int)
    case failed(String)
    case join, connecting
    case gate(String)
    case digits(String, String)
    case firewall, guarding
    case plans
    case done
}

@MainActor
final class Model: ObservableObject {
    @Published var step: Step = .installing(0, "Getting ready")
    @Published var code = ""
    @Published var problem: String? = nil
    @Published var status: [String: Any] = [:]
    @Published var approval = false
    /// It joined, but macOS didn't start its service: the Monitor has Start.
    @Published var stopped = false
    /// How the install went: new, upgrade, same, newer, or nothing when it was only opened.
    var how = ""
    private var joining: Running?
    private var skippedFirewall = false
    /// AI plans signed in on this Mac, by their own tools: (harness, name). Read once, the first time there is something to ask.
    @Published var found: [Plan] = []
    @Published var ticked: Set<String> = []
    struct Plan: Equatable { let harness: String, name: String }
    private var looked = false
    /// Opened from the Monitor's "Add a pavilion…": this Mac works for one already, and joins another beside it.
    @Published var adding = CommandLine.arguments.contains("--add")
    /// The pavilion joined just now, while the status still names the first one.
    private var into: String? = nil
    private static let asked = "plans-asked"
    var relocate: ((URL, [String]) -> Void)?

    var joined: Bool { status["joined"] as? Bool ?? false }
    var pavilion: String { into ?? status["pavilion"] as? String ?? "" }
    /// It was added beside another one: the person's AI plans aren't its to use until they say so.
    var beside: Bool { into != nil && into != status["pavilion"] as? String }
    var version: String { status["version"] as? String ?? "" }
    var guarded: Bool { status["firewall"] as? String == "ok" }
    /// The rule is there, from another version: jobs run, and this version's rule is better.
    var oldRule: Bool { status["firewall"] as? String == "old" }
    var supervised: Bool { status["supervised"] as? Bool ?? true }
    var needsContainer: Bool { !(status["container"] as? Bool ?? true) }
    var installing: Bool { if case .installing = step { return true }; return false }

    func start() {
        let a = CommandLine.arguments
        func arg(_ k: String) -> String? { a.firstIndex(of: k).flatMap { $0 + 1 < a.count ? a[$0 + 1] : nil } }
        how = arg("--after") ?? ""
        if !how.isEmpty { step = .installing(1, "Installed") }
        if let v = arg("--image") { eject(v, after: arg("--from").flatMap(Int32.init)) }
        read { [self] in
            if !how.isEmpty { next(); return }
            switch status["plan"] as? String {
            case "here": next()
            case "take-over", "behind": put("settle", now: false)
            default: put("install", now: false)
            }
        }
    }
    private func read(_ then: @escaping () -> Void) {
        var got = false
        Node.run(["status"], line: { [self] o in got = true; if let e = o["error"] as? String { step = .failed(e) } else { status = o; then() } },
                 end: { [self] in if !got { step = .failed("Pavilion Node didn't answer. Download it again.") } })
    }
    /// The first step that isn't done yet.
    func next() {
        problem = nil
        if !joined || adding { step = .join } else if !guarded && !skippedFirewall { step = .firewall }
        else if !looked { looked = true; step = .done; look() } else { step = .done }
    }
    /// Asked once, when jobs can run here; later it's in Pavilion Accounts.
    private func look() {
        guard !approval, !stopped, !beside, !needsContainer, guarded, !UserDefaults.standard.bool(forKey: Model.asked) else { return }
        Node.run(["found"], line: { [self] o in
            found = (o["found"] as? [[String: Any]] ?? []).filter { $0["signed_in"] as? Bool == true && $0["added"] as? Bool != true }
                .compactMap { p in (p["harness"] as? String).map { Plan(harness: $0, name: p["provider"] as? String ?? $0) } }
            if !found.isEmpty && step == .done { step = .plans }
        })
    }
    func movePlan(_ h: String, onto t: String) {
        guard h != t, let from = found.firstIndex(where: { $0.harness == h }), let to = found.firstIndex(where: { $0.harness == t }) else { return }
        found.insert(found.remove(at: from), at: to)
    }
    /// Pavilion Accounts signs in to each ticked one, from the top.
    func usePlans() {
        let q = found.map(\.harness).filter(ticked.contains)
        skipPlans()
        guard !q.isEmpty else { return }
        #if DEBUG
        Drive.log("Accounts --add \(q.joined(separator: ","))")
        #else
        let c = NSWorkspace.OpenConfiguration()
        c.createsNewApplicationInstance = true
        c.arguments = ["--add", q.joined(separator: ",")]
        NSWorkspace.shared.openApplication(at: Node.app.appendingPathComponent("Contents/Helpers/Pavilion Accounts.app"), configuration: c)
        #endif
    }
    func skipPlans() { UserDefaults.standard.set(true, forKey: Model.asked); step = .done }

    private var putting = "install"
    func put(_ what: String? = nil, now: Bool) {
        putting = what ?? putting
        step = .installing(0.02, "Checking it")
        let began = Date()
        var ended = false
        Node.run([putting] + (now ? ["now"] : []), line: { [self] o in
            if let e = o["error"] as? String { ended = true; step = .failed(e); return }
            switch o["step"] as? String {
            case "copy":
                let t = max(1, o["total"] as? Double ?? 1), d = o["done"] as? Double ?? 0
                step = .installing(0.05 + 0.75 * d / t, "Copying")
            case "verify": step = .installing(0.85, "Checking the copy")
            case "place": step = .installing(0.92, "Putting it in place")
            case "service": step = .installing(0.95, "Starting the new version")
            case "busy": ended = true; step = .busy(o["jobs"] as? Int ?? 1)
            case "done":
                ended = true
                how = o["how"] as? String ?? ""
                step = .installing(1, "Installed")
                if let old = o["old"] as? String { trash(old) }
                let app = URL(fileURLWithPath: o["app"] as? String ?? "")
                // Long enough to see the roof land, however fast the disk is.
                DispatchQueue.main.asyncAfter(deadline: .now() + max(0.5, 1.6 - Date().timeIntervalSince(began))) { [self] in
                    if putting == "settle" { read { [self] in next() } } else { open(app) }
                }
            default: break
            }
        }, end: { [self] in if !ended { step = .failed("The install stopped. Try again.") } })
    }
    /// Starts the installed copy, which carries on in a window at the same place; this one then goes.
    private func open(_ app: URL) {
        var args = ["setup", "window", "--after", how, "--from", String(getpid())]
        if let v = status["image"] as? String { args += ["--image", v] }
        relocate?(app, args)
    }
    /// The older copy, once the node goes on with this one: to the Trash, and only Pavilion Node.app in an Applications folder.
    private func trash(_ p: String) {
        let ok = ["/Applications", NSHomeDirectory() + "/Applications"].contains { p == $0 + "/Pavilion Node.app" } && p != Node.app.path
        #if DEBUG
        Drive.log("to the Trash: \(p) \(ok)")
        #else
        if ok { try? FileManager.default.trashItem(at: URL(fileURLWithPath: p), resultingItemURL: nil) }
        #endif
    }
    /// The disk image goes once the copy that ran from it is gone.
    private func eject(_ volume: String, after pid: Int32?) {
        DispatchQueue.global().async {
            for _ in 0..<60 { if let p = pid, p > 1, kill(p, 0) == 0 { usleep(200_000) } else { break } }
            DispatchQueue.main.async { Node.run(["eject", volume], line: { _ in }) }
        }
    }

    func join() {
        let c = code.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !c.isEmpty, joining == nil else { return }
        problem = nil
        step = .connecting
        var over = false
        joining = Node.run(["join"] + (adding && joined ? ["add"] : []), input: c, line: { [self] o in
            if let e = o["error"] as? String { over = true; joining = nil; problem = e; step = .join; return }
            switch o["step"] as? String {
            case "gate": step = .gate(o["gate"] as? String ?? "")
            case "digits": code = ""; into = o["pavilion"] as? String; step = .digits(o["digits"] as? String ?? "", o["pavilion"] as? String ?? "")
            case "joined": over = true; joining = nil; adding = false; approval = o["approval"] as? Bool ?? false; stopped = !(o["started"] as? Bool ?? true); read { [self] in next() }
            default: break
            }
        }, end: { [self] in if !over { joining = nil; problem = "Joining stopped. Try again."; step = .join } })
    }
    func goOn() { step = .connecting; joining?.send("yes") }
    func cancelJoin() { joining?.stop(); joining = nil; step = .join }

    func loadFirewall() {
        problem = nil
        step = .guarding
        Firewall.load { [self] r in
            switch r {
            case .done: read { [self] in if guarded { next() } else { problem = "The rule isn't there yet. Try again."; step = .firewall } }
            case .cancelled: step = .firewall
            case .failed(let e): problem = e; step = .firewall
            }
        }
    }
    func skipFirewall() { skippedFirewall = true; next() }
    func openMonitor() {
        #if DEBUG
        Drive.log("Open Monitor")
        #else
        NSWorkspace.shared.openApplication(at: Node.app.appendingPathComponent("Contents/Helpers/Pavilion Monitor.app"), configuration: .init()) { _, _ in DispatchQueue.main.async { NSApp.terminate(nil) } }
        #endif
    }
    func stop() { joining?.stop() }

    var stage: Stage {
        let g = guarded ? 1.0 : 0
        switch step {
        case .installing(let p, _): return Stage(built: p, lit: joined ? 1 : 0, guarded: 0)
        case .busy, .failed: return Stage(built: how.isEmpty && !joined ? 0.5 : 1, lit: joined ? 1 : 0)
        case .join, .gate: return Stage(guarded: g)
        case .connecting, .digits: return Stage(guarded: g, asking: true)
        case .firewall: return Stage(lit: 1, guarded: 0.12)
        case .guarding: return Stage(lit: 1, guarded: 0.6)
        case .plans, .done: return Stage(lit: 1, guarded: g)
        }
    }
}

// MARK: - The window

struct Pill: ButtonStyle {
    let look: Look
    var primary = false
    @Environment(\.isEnabled) private var on
    func makeBody(configuration c: Configuration) -> some View {
        c.label.font(.system(size: 13, weight: .semibold)).lineLimit(1).fixedSize()
            .foregroundStyle(primary ? Color.white : look.text)
            .padding(.horizontal, 18).frame(height: 34)
            .background(Capsule().fill(primary ? look.fill : Color.clear))
            .overlay(RoundedRectangle(cornerRadius: 16.5, style: .circular).inset(by: 0.5).stroke(primary ? Color.clear : look.control, lineWidth: 1))
            .contentShape(Capsule())
            .opacity(on ? (c.isPressed ? 0.75 : 1) : 0.45)
            .scaleEffect(c.isPressed ? 0.98 : 1)
    }
}

struct PlanDrop: DropDelegate {
    let h: String
    @Binding var dragged: String?
    let m: Model
    func dropEntered(info: DropInfo) { if let d = dragged { withAnimation(.easeOut(duration: 0.15)) { m.movePlan(d, onto: h) } } }
    func dropUpdated(info: DropInfo) -> DropProposal? { DropProposal(operation: .move) }
    func performDrop(info: DropInfo) -> Bool { dragged = nil; return true }
}

struct SetupView: View {
    @ObservedObject var m: Model
    var still = false
    @Environment(\.colorScheme) private var scheme
    @Environment(\.accessibilityReduceMotion) private var reduce
    @FocusState private var typing: Bool
    @State private var alone = false
    @State private var dragged: String? = nil
    private var look: Look { Look(dark: scheme == .dark) }
    static let size = CGSize(width: 460, height: 496)

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            SceneView(stage: m.stage, look: look, still: still).frame(height: 214).animation(still || reduce ? nil : .easeInOut(duration: 0.7), value: m.stage)
            words.padding(.horizontal, 32).padding(.top, 8).frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
                .id(page).transition(.asymmetric(insertion: .opacity, removal: .identity)) // never two texts over each other
            Rectangle().fill(look.line).frame(height: 1)
            HStack(spacing: 10) { buttons }.padding(.horizontal, 32).frame(height: 66)
        }
        .animation(still || reduce ? nil : .easeOut(duration: 0.22), value: page)
        .frame(width: SetupView.size.width, height: SetupView.size.height)
        .background(look.bg).foregroundStyle(look.text).tint(look.fill)
        .ignoresSafeArea()
        .onChange(of: page) { _, _ in
            typing = m.step == .join
            if !m.installing, let w = NSApp.mainWindow ?? NSApp.windows.first { NSAccessibility.post(element: w, notification: .announcementRequested, userInfo: [.announcement: title, .priority: NSAccessibilityPriorityLevel.high.rawValue]) }
        }
    }
    /// One page per kind of step, so progress doesn't count as a new page.
    private var page: Int {
        switch m.step { case .installing: return 0; case .busy: return 1; case .failed: return 2; case .join, .connecting: return 3; case .gate: return 4; case .digits: return 5; case .firewall, .guarding: return 6; case .done: return 7; case .plans: return 8 }
    }
    private var title: String {
        switch m.step {
        case .installing(let p, _): return p >= 1 ? "Installed" : "Installing Pavilion Node"
        case .busy: return "Agents are working here"
        case .failed: return "It isn’t installed yet"
        case .join, .connecting: return m.adding && m.joined ? "Join another pavilion" : "Join your pavilion"
        case .gate: return "Is this the right address?"
        case .digits(_, let p): return "Confirm it in \(p)"
        case .firewall, .guarding: return "Keep jobs apart"
        case .plans: return "Use your AI plans here?"
        case .done: return m.approval ? "Waiting for an Owner" : "This computer is in \(m.pavilion)"
        }
    }
    private func text(_ s: String) -> some View { Text(s).font(.system(size: 13)).foregroundStyle(look.text2).lineSpacing(2).fixedSize(horizontal: false, vertical: true) }
    @ViewBuilder private var problem: some View { if let p = m.problem { Text(p).font(.system(size: 13)).foregroundStyle(look.bad).lineLimit(3).fixedSize(horizontal: false, vertical: true).textSelection(.enabled) } }

    private var words: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text(title).font(.system(size: 22, weight: .semibold)).lineLimit(2).minimumScaleFactor(0.7).accessibilityAddTraits(.isHeader)
            switch m.step {
            case .installing(let p, let what):
                text("It lets agents in your pavilion use this Mac, each job in its own sandbox.")
                VStack(alignment: .leading, spacing: 8) {
                    GeometryReader { g in
                        ZStack(alignment: .leading) { Capsule().fill(look.line); Capsule().fill(look.canopy).frame(width: max(4, g.size.width * p)) }
                    }.frame(height: 4).animation(still || reduce ? nil : .linear(duration: 0.15), value: p)
                    Text(what).font(.system(size: 12)).foregroundStyle(look.text2)
                }.padding(.top, 8).accessibilityElement(children: .ignore).accessibilityLabel(what).accessibilityValue("\(Int(p * 100)) percent")
            case .busy(let n):
                text("\(n == 1 ? "One job is" : "\(n) jobs are") running on this Mac. Updating now cuts \(n == 1 ? "it" : "them") short, and your pavilion is told.")
            case .failed(let e):
                text(e).textSelection(.enabled)
            case .join, .connecting:
                text(m.adding && m.joined ? "Get a code in the other pavilion: Machines › Add a machine. It won’t see the work, the files or the name of \(m.pavilion)."
                    : "Get a code in your pavilion: Machines › Add a machine.")
                VStack(alignment: .leading, spacing: 6) {
                    TextField("", text: $m.code, prompt: Text("K7QM-2XPA").foregroundColor(look.control.opacity(0.55)))
                        .textFieldStyle(.plain).focused($typing).disableAutocorrection(true).disabled(m.step == .connecting)
                        .font(.system(size: m.code.count > 12 ? 13 : 28, weight: .medium, design: .monospaced)).frame(height: 38)
                        .onSubmit { m.join() }.onAppear { typing = true }
                        .onChange(of: m.code) { _, c in let t = SetupView.tidy(c); if t != c { m.code = t } }
                        .accessibilityLabel("Code from Add a machine")
                    Rectangle().fill(typing ? look.canopy : look.control).frame(height: typing ? 2 : 1).frame(height: 2, alignment: .bottom)
                }
                if m.problem != nil { problem }
                // "Nobody sits here" is only for the first one: another is always asked at this computer (ceiling.rs).
                else if m.adding && m.joined { EmptyView() }
                else if !m.supervised { text("This Mac is set to share everything it can do with everyone in the pavilion. Only installing and joining it again changes that.") }
                else if alone { (Text("It can share everything it has with everyone in the pavilion. Set that before it joins, in Terminal: ") + Text("pavilion-node ceiling unsupervised").font(.system(size: 12, design: .monospaced))).font(.system(size: 13)).foregroundStyle(look.text2).fixedSize(horizontal: false, vertical: true).textSelection(.enabled) }
                else { Button("Nobody sits at this computer?") { alone = true }.buttonStyle(.plain).font(.system(size: 12)).underline().foregroundStyle(look.text2) }
            case .gate(let g):
                text("This code is for \(g), not cloudpavilion.net. Go on only if that is the address your pavilion has in the browser.")
            case .digits(let d, let p):
                Text(d.prefix(3) + " " + d.dropFirst(3)).font(.system(size: 46, weight: .semibold, design: .monospaced)).textSelection(.enabled)
                    .accessibilityLabel(d.map(String.init).joined(separator: " "))
                text("Type these digits on the Add a machine page of \(p). This window goes on by itself.")
            case .firewall, .guarding:
                text(m.oldRule ? "The firewall rule that keeps agents’ jobs away from this Mac’s own services has changed in this version."
                    : "A firewall rule keeps agents’ jobs away from this Mac’s own services, like file sharing. Jobs wait until it’s there.")
                text("macOS asks for your password, once.")
                problem
            case .plans:
                text("For your own work in \(m.pavilion). You sign in again, in a sandbox.")
                VStack(spacing: 0) {
                    ForEach(m.found, id: \.harness) { p in
                        HStack(spacing: 10) {
                            Toggle(p.name, isOn: Binding(get: { m.ticked.contains(p.harness) }, set: { on in if on { m.ticked.insert(p.harness) } else { m.ticked.remove(p.harness) } })).toggleStyle(.checkbox).font(.system(size: 14))
                            Spacer()
                            if m.found.count > 1 { Image(systemName: "line.3.horizontal").foregroundStyle(look.control).accessibilityHidden(true) }
                        }
                        .frame(height: 32).contentShape(Rectangle())
                        .accessibilityAction(named: "Move up") { if let i = m.found.firstIndex(of: p), i > 0 { m.movePlan(p.harness, onto: m.found[i - 1].harness) } }
                        .onDrag { dragged = p.harness; return NSItemProvider(object: p.harness as NSString) }
                        .onDrop(of: [.text], delegate: PlanDrop(h: p.harness, dragged: $dragged, m: m))
                        Rectangle().fill(look.line).frame(height: 1)
                    }
                }
                if m.found.count > 1 { Text("Used from the top. Drag to change the order.").font(.system(size: 12)).foregroundStyle(look.text2) }
            case .done:
                text(m.stopped ? "It hasn’t started yet. Open the Monitor and press Start." : m.approval ? "An Owner of \(m.pavilion) approves this computer. It connects by itself after that."
                    : m.beside ? "It takes turns with your other pavilions here. It can’t use your AI plans or your devices until you allow it in the Monitor."
                    : m.how == "upgrade" ? "It’s on version \(m.version) now, and goes on working in the background."
                    : m.how == "same" ? "Version \(m.version) was installed already." : "It works in the background and starts when you log in.")
                if !m.guarded { text(m.oldRule ? "The firewall rule has an update." : "Jobs wait for the firewall rule.") }
                if m.needsContainer { text("To run jobs it also needs Apple’s container tool, which is free.") }
            }
        }
    }

    @ViewBuilder private var buttons: some View {
        switch m.step {
        case .installing(let p, _): if p < 1 { Text("It takes a few seconds.").font(.system(size: 12)).foregroundStyle(look.text2) }; Spacer()
        case .busy: main("Update now") { m.put(now: true) }; quiet("Later") { NSApp.terminate(nil) }; Spacer()
        case .failed: main("Try again") { m.put(now: false) }; quiet("Close") { NSApp.terminate(nil) }; Spacer()
        case .join: main("Join") { m.join() }.disabled(m.code.isEmpty); quiet("Later") { NSApp.terminate(nil) }; Spacer()
        case .connecting: wait("Asking your pavilion"); Spacer(); quiet("Cancel") { m.cancelJoin() }
        case .gate: quiet("Cancel", esc: true) { m.cancelJoin() }; quiet("Go on") { m.goOn() }; Spacer()
        case .digits: wait("Waiting for you"); Spacer(); quiet("Cancel") { m.cancelJoin() }
        case .firewall: main(m.oldRule ? "Update the rule" : "Add the rule") { m.loadFirewall() }; quiet("Later") { m.skipFirewall() }; Spacer()
        case .guarding: wait("Waiting for your password"); Spacer()
        case .plans: main("Sign in") { m.usePlans() }.disabled(m.ticked.isEmpty); quiet("Later") { m.skipPlans() }; Spacer()
        case .done:
            main("Open Monitor") { m.openMonitor() }
            if !m.guarded { quiet(m.oldRule ? "Update the rule" : "Add the rule") { m.loadFirewall() } }
            if m.needsContainer { quiet("Get the tool") { NSWorkspace.shared.open(URL(string: "https://github.com/apple/container/releases")!) } }
            Spacer()
        }
    }
    private func main(_ s: String, _ f: @escaping () -> Void) -> some View { Button(s, action: f).buttonStyle(Pill(look: look, primary: true)).keyboardShortcut(.defaultAction) }
    @ViewBuilder private func quiet(_ s: String, esc: Bool = true, _ f: @escaping () -> Void) -> some View {
        let b = Button(s, action: f).buttonStyle(Pill(look: look))
        if esc && ["Later", "Cancel", "Close"].contains(s) { b.keyboardShortcut(.cancelAction) } else { b }
    }
    private func wait(_ s: String) -> some View { HStack(spacing: 8) { if still { Circle().strokeBorder(look.control, lineWidth: 2).frame(width: 14, height: 14) } else { ProgressView().controlSize(.small) }; Text(s).font(.system(size: 12)).foregroundStyle(look.text2) } }

    /// A typed code as the console shows it: K7QM-2XPA. A pasted link is left as it is.
    static func tidy(_ s: String) -> String {
        if s.contains("/") || s.contains(":") || "https".hasPrefix(s.lowercased()) && s.count > 1 { return String(s.prefix(300)) }
        let c = s.uppercased().filter { $0.isASCII && ($0.isLetter || $0.isNumber) }
        return c.count > 8 ? String(s.prefix(300)) : c.count > 4 ? "\(c.prefix(4))-\(c.dropFirst(4))" : String(c)
    }
}

// MARK: - App

@MainActor
final class Delegate: NSObject, NSApplicationDelegate, NSWindowDelegate {
    let model = Model()
    var win: NSWindow!
    func applicationDidFinishLaunching(_ n: Notification) {
        win = Delegate.window(SetupView(m: model))
        win.delegate = self
        let a = CommandLine.arguments
        if let i = a.firstIndex(of: "--at"), i + 1 < a.count, case let p = a[i + 1].split(separator: ",").compactMap({ Double($0) }), p.count == 2 { win.setFrameOrigin(NSPoint(x: p[0], y: p[1])); win.animationBehavior = .none } else { win.center() }
        model.relocate = { [weak self] app, args in self?.handOver(app, args) }
        #if DEBUG
        if Drive.on { Drive.start(model, win); model.start(); return }
        #endif
        win.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
        model.start()
    }
    private func handOver(_ app: URL, _ args: [String]) {
        let c = NSWorkspace.OpenConfiguration()
        c.createsNewApplicationInstance = true
        c.arguments = args + ["--at", "\(win.frame.origin.x),\(win.frame.origin.y)"]
        #if DEBUG
        c.activates = !Drive.on
        c.environment = AdminStep.given.filter { $0.key.hasPrefix("PAVILION_") || $0.key == "HOME" || $0.key == "PATH" }
        #endif
        NSWorkspace.shared.openApplication(at: app, configuration: c) { r, e in
            DispatchQueue.main.async { [self] in
                if r == nil { model.step = .failed("It’s installed, but macOS didn’t open it: \(e?.localizedDescription ?? ""). Open Pavilion Node in \(app.deletingLastPathComponent().lastPathComponent)."); return }
                DispatchQueue.main.asyncAfter(deadline: .now() + 0.7) { exit(0) }
            }
        }
    }
    func applicationShouldHandleReopen(_ s: NSApplication, hasVisibleWindows v: Bool) -> Bool { win.makeKeyAndOrderFront(nil); return false }
    func applicationShouldTerminateAfterLastWindowClosed(_ s: NSApplication) -> Bool { true }
    // Not in the middle of a copy: it takes seconds.
    func windowShouldClose(_ w: NSWindow) -> Bool { !model.installing }
    func applicationShouldTerminate(_ s: NSApplication) -> NSApplication.TerminateReply { if model.installing { return .terminateCancel }; model.stop(); return .terminateNow }

    static func window<V: View>(_ v: V) -> NSWindow {
        let w = NSWindow(contentRect: NSRect(origin: .zero, size: SetupView.size), styleMask: [.titled, .closable, .miniaturizable, .fullSizeContentView], backing: .buffered, defer: false)
        w.title = "Pavilion Node"
        w.titleVisibility = .hidden
        w.titlebarAppearsTransparent = true
        w.isMovableByWindowBackground = true
        w.isReleasedWhenClosed = false
        // The view draws under the title bar, and its size is the window's: no room added for the bar.
        let h = NSHostingView(rootView: v)
        h.safeAreaRegions = []; h.sizingOptions = []
        w.contentView = h
        w.setContentSize(SetupView.size)
        return w
    }
}

@main
enum Main {
    @MainActor static func main() {
        AdminStep.clear() // before anything else runs (shared/AdminStep.swift)
        let a = CommandLine.arguments, app = NSApplication.shared
        if let i = a.firstIndex(of: "--snapshot") { Snapshot.run(a, at: i) }
        #if DEBUG
        if a.contains("--print-admin") { print(AdminStep.script(AdminStep.command(Firewall.root()), prompt: Firewall.prompt)); exit(0) }
        // The administrator step as this user, into a folder: macos/shared/probe.sh.
        if let i = a.firstIndex(of: "--admin-probe"), i + 1 < a.count { print(AdminStep.asUser(Firewall.root(folder: a[i + 1]))); exit(0) }
        #endif
        let d = Delegate()
        app.delegate = d
        // Pavilion Node has no Dock icon while it works in the background; while this window is open it has one.
        #if DEBUG
        app.setActivationPolicy(Drive.on ? .accessory : .regular)
        #else
        app.setActivationPolicy(.regular)
        #endif
        let bar = NSMenu(), one = NSMenuItem(), two = NSMenuItem(), m = NSMenu(), e = NSMenu(title: "Edit")
        m.addItem(withTitle: "Hide Pavilion Node", action: #selector(NSApplication.hide(_:)), keyEquivalent: "h")
        m.addItem(withTitle: "Quit Pavilion Node", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q")
        e.addItem(withTitle: "Cut", action: #selector(NSText.cut(_:)), keyEquivalent: "x")
        e.addItem(withTitle: "Copy", action: #selector(NSText.copy(_:)), keyEquivalent: "c")
        e.addItem(withTitle: "Paste", action: #selector(NSText.paste(_:)), keyEquivalent: "v")
        e.addItem(withTitle: "Select All", action: #selector(NSText.selectAll(_:)), keyEquivalent: "a")
        one.submenu = m; two.submenu = e; bar.addItem(one); bar.addItem(two)
        app.mainMenu = bar
        withExtendedLifetime(d) { app.run() }
    }
}

// MARK: - Pictures (for docs and checks)

@MainActor
enum Snapshot {
    static let states: [String: (Model) -> Void] = [
        "installing": { $0.step = .installing(0.62, "Copying") },
        "installed": { $0.step = .installing(1, "Installed") },
        "busy": { $0.step = .busy(2); $0.status["joined"] = true },
        "failed": { $0.step = .failed("This disk is too full: it needs 118 MB.") },
        "join": { $0.step = .join },
        "join-typed": { $0.step = .join; $0.code = "K7QM-2XPA" },
        "join-wrong": { $0.step = .join; $0.code = "K7QM-2XP"; $0.problem = "That isn't a code from Add a machine. It has 8 letters and digits, like K7QM-2XPA." },
        "join-another": { $0.step = .join; $0.adding = true; $0.status["joined"] = true },
        "join-shares-all": { $0.step = .join; $0.status["supervised"] = false },
        "connecting": { $0.step = .connecting; $0.code = "K7QM-2XPA" },
        "gate": { $0.step = .gate("https://pavilion.example.com") },
        "digits": { $0.step = .digits("482913", "acme") },
        "firewall": { $0.step = .firewall; $0.status["joined"] = true },
        "guarding": { $0.step = .guarding; $0.status["joined"] = true },
        "plans": { $0.step = .plans; $0.status["firewall"] = "ok"; $0.found = [.init(harness: "claude-code", name: "Claude"), .init(harness: "codex", name: "Codex")]; $0.ticked = ["claude-code"] },
        "done": { $0.step = .done; $0.status["firewall"] = "ok" },
        "done-later": { $0.step = .done; $0.status["container"] = false },
        "approval": { $0.step = .done; $0.approval = true; $0.status["firewall"] = "ok" },
        "stopped": { $0.step = .done; $0.stopped = true; $0.status["firewall"] = "ok" },
        "upgraded": { $0.step = .done; $0.how = "upgrade"; $0.status["firewall"] = "ok" },
    ]
    static func run(_ a: [String], at i: Int) -> Never {
        func arg(_ k: String) -> String? { a.firstIndex(of: k).flatMap { $0 + 1 < a.count ? a[$0 + 1] : nil } }
        guard i + 1 < a.count, let set = states[arg("--state") ?? "join"] else { FileHandle.standardError.write(Data("--snapshot <out.png> --state \(states.keys.sorted().joined(separator: "|")) [--dark]\n".utf8)); exit(2) }
        let dark = a.contains("--dark")
        NSApp.appearance = NSAppearance(named: dark ? .darkAqua : .aqua)
        let m = Model()
        m.status = ["pavilion": "acme", "version": "0.4.0", "container": true]
        set(m)
        let w = Delegate.window(SetupView(m: m, still: true).environment(\.colorScheme, dark ? .dark : .light))
        w.appearance = NSApp.appearance
        RunLoop.current.run(until: Date().addingTimeInterval(0.3))
        guard let png = png(of: w) else { exit(1) }
        do { try png.write(to: URL(fileURLWithPath: a[i + 1])) } catch { exit(1) }
        exit(0)
    }
    /// The window as AppKit draws it, its buttons too, at 2x.
    static func png(of w: NSWindow) -> Data? {
        guard let v = w.contentView?.superview ?? w.contentView else { return nil }
        v.layoutSubtreeIfNeeded()
        guard let rep = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: Int(v.bounds.width * 2), pixelsHigh: Int(v.bounds.height * 2), bitsPerSample: 8, samplesPerPixel: 4, hasAlpha: true, isPlanar: false, colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0) else { return nil }
        rep.size = v.bounds.size
        v.cacheDisplay(in: v.bounds, to: rep)
        return rep.representation(using: .png, properties: [:])
    }
}

#if DEBUG
/// Test builds only: the whole flow with nobody at the keyboard and no window on screen. PAVILION_SETUP_DRIVE=<folder>: each
/// step is written to `log` there and drawn to a picture; a code is read from the file `code` once it is there.
@MainActor
enum Drive {
    nonisolated static let dir = AdminStep.given["PAVILION_SETUP_DRIVE"]
    nonisolated static var on: Bool { dir != nil }
    nonisolated static func log(_ s: String) {
        guard let d = dir else { return }
        let l = Data("\(getpid()) \(s)\n".utf8), u = URL(fileURLWithPath: d + "/log")
        if let h = try? FileHandle(forWritingTo: u) { h.seekToEndOfFile(); h.write(l); try? h.close() } else { try? l.write(to: u) }
    }
    static func start(_ m: Model, _ w: NSWindow) {
        log("window from \(Node.app.path) parent \(getppid()) \(CommandLine.arguments.dropFirst().joined(separator: " "))")
        var last = "", sent = false
        Timer.scheduledTimer(withTimeInterval: 0.2, repeats: true) { _ in MainActor.assumeIsolated {
            let now = "\(m.step)"
            if now != last { last = now; log(now + (m.problem.map { " problem: \($0)" } ?? "")) }
            let c = try? String(contentsOfFile: dir! + "/code", encoding: .utf8)
            switch m.step {
            case .join: if let c, !sent { sent = true; try? FileManager.default.removeItem(atPath: dir! + "/code"); m.code = c.trimmingCharacters(in: .whitespacesAndNewlines); m.join() } else if c == nil { sent = false }
            case .gate: m.goOn()
            case .busy: exit(3)
            case .failed: exit(1)
            case .firewall: if m.problem == nil { m.loadFirewall() } else { m.skipFirewall() }
            case .plans: m.skipPlans()
            case .done:
                if let p = Snapshot.png(of: w) { try? p.write(to: URL(fileURLWithPath: dir! + "/done.png")) }
                log("finished"); exit(0)
            default: break
            }
        } }
    }
}
#endif
