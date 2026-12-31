// Pavilion Accounts: your own model plans and API keys on this Mac, their usage, and the order your work uses them in
// (docs/ACCOUNTS-APP.md, docs/WORK-ROUTING.md §21).
//
// A window over `pavilion-node accounts … --json`. Every credential stays in the node: a plan's sign-in runs there (on
// a terminal of the node's own), an API key is handed to the node's stdin and dropped here at once, and the person's own
// signing key is made and kept by the node. This app holds none of them, opens no port and sends nothing anywhere
// itself. The words and the order follow the same rules as node/desktop/src/model.rs (Linux, Windows), on the same
// fixtures (node/desktop/testdata).
//
// It lives inside Pavilion Node.app (Contents/Helpers/Pavilion Accounts.app) and finds the node two folders up.
// `--snapshot <out.png> [--width 560] [--height 800] [--dark] [--from local.json] [--order order.json] [--sheet plan|same|key]`
// draws the window from fixtures to a picture and quits (for docs and checks).
import AppKit
import SwiftUI
import UniformTypeIdentifiers

// MARK: - JSON, loosely

struct J {
    let v: Any?
    init(_ v: Any?) { self.v = v is NSNull ? nil : v }
    subscript(_ k: String) -> J { J((v as? [String: Any])?[k]) }
    var str: String? { v as? String }
    var num: Double? { (v as? NSNumber).map { $0.doubleValue } }
    var bool: Bool { (v as? NSNumber)?.boolValue ?? false }
    var arr: [J] { ((v as? [Any]) ?? []).map(J.init) }
    var isNil: Bool { v == nil }
    static func parse(_ d: Data) -> J? { (try? JSONSerialization.jsonObject(with: d)).map(J.init) }
}

// MARK: - The model (the same rules as node/desktop/src/model.rs)

enum Tone {
    case ok, busy, warn, bad, off
    var color: Color {
        switch self {
        case .ok: return Color(red: 0.20, green: 0.62, blue: 0.38)
        case .busy: return Color(red: 0.25, green: 0.52, blue: 0.90)
        case .warn: return Color(red: 0.86, green: 0.60, blue: 0.10)
        case .bad: return Color(red: 0.84, green: 0.27, blue: 0.24)
        case .off: return Color.secondary.opacity(0.55)
        }
    }
}

struct Meter: Equatable { let name: String; let pct: Double?; let tone: Tone; let resets: String }

struct Row: Equatable {
    var harness, label, provider, vendor, auth, state, words: String
    var here: Bool
    var elsewhere: [String]
    var tone: Tone
    var meters: [Meter]
    var detail: String
    var unseen: Bool
    /// A general key's model (OpenRouter, Overblast, a custom service), shown beside the service.
    var model: String = ""
    /// The label of another plan here that is signed in to the same account.
    var sameAs: String? = nil
    /// Whether that is sure: Codex doesn't name a workspace, so two of one person's look the same.
    var sameSure = true
    /// Limit resets the plan has saved (Codex), and when the first of them runs out.
    var resets: Int = 0
    var resetsEnd: Double? = nil
    var title: String { "\(provider) · \(label)" }
    var kindLine: String {
        let kind = auth == "api-key" ? "\(vendor) API key\(model.isEmpty ? "" : " · \(model)")" : "Plan"
        let at = (here ? ["this computer"] : []) + elsewhere
        return at.isEmpty ? kind : "\(kind) · \(Words.and(at))"
    }
    var key: Key { .account(harness, label) }
}

enum Key: Hashable {
    case account(String, String), credits
    var json: [String: Any] { switch self { case .credits: return ["credits": true]; case let .account(h, l): return ["harness": h, "label": l] } }
    var id: String { switch self { case .credits: return "credits"; case let .account(h, l): return "\(h)|\(l)" } }
}

enum Place: Equatable, Identifiable {
    case account(Row), credits
    var key: Key { switch self { case .account(let r): return r.key; case .credits: return .credits } }
    var id: String { key.id }
}

enum NodeState { case notJoined, notRunning, running }

struct AView {
    var node: NodeState
    var whereLine: String
    var person: (name: String, role: String)?
    var places: [Place]
    var ordered: Bool
    var orderSet: Bool
    var summary: String
    /// The plans this node can sign in.
    var plans: [String]
    var terms: String
    /// Pavilion credits for your own work on this computer: off unless turned on here (WORK-ROUTING §21e).
    var creditsHere: Bool
    /// Your other machines where they're on, by name.
    var creditsElsewhere: [String]
    /// Service keys (Prson): added to your own work's calls to that service only; not in the order.
    var services: [Row] = []
    var creditsIn: Bool { places.contains { if case .credits = $0 { return true }; return false } }
    /// What the credits row says, for this computer (node/desktop/src/model.rs `credits_words`).
    var creditsWords: String {
        let me = whereLine.components(separatedBy: " · ").first ?? ""
        let others = creditsElsewhere.filter { $0 != me }
        let also = others.isEmpty ? "" : " On for \(Words.and(others))."
        if creditsHere && creditsIn { return "On for this computer: when all of yours are out, the pavilion's own model accounts take over, paid from its credits.\(also)" }
        if creditsHere && ordered { return "On for this computer, but not in your order: turn it off and on to put it last." }
        if creditsHere { return "On for this computer. Sign in to put it in your order." }
        return "Off for this computer: when all of yours are out, work here waits for the first one back.\(also)"
    }
}

enum Words {
    static let providers = ["claude-code", "codex", "gemini-cli", "grok", "pi"]
    static func provider(_ h: String) -> String { h == "codex" ? "Codex" : h == "gemini-cli" ? "Gemini" : h == "grok" ? "Grok" : h == "pi" ? "Pi" : h == "prson" ? "Prson" : "Claude" }
    static func vendor(_ h: String) -> String { h == "codex" ? "OpenAI" : h == "gemini-cli" ? "Google" : h == "grok" ? "xAI" : h == "pi" ? "Your" : "Anthropic" }
    static func providerArg(_ h: String) -> String { h == "codex" ? "codex" : h == "gemini-cli" ? "gemini" : h == "grok" ? "grok" : h == "pi" ? "pi" : h == "prson" ? "prson" : "claude" }
    static func vendorArg(_ h: String) -> String { h == "codex" ? "openai" : h == "gemini-cli" ? "google" : "anthropic" }
    static func site(_ h: String) -> String { h == "codex" ? "chatgpt.com" : h == "grok" ? "grok.com" : "claude.ai" }
    static func and(_ xs: [String]) -> String { xs.count < 2 ? (xs.first ?? "") : xs.dropLast().joined(separator: ", ") + " and " + xs.last! }

    /// Milliseconds since 1970 from ISO 8601 UTC (`…T14:00Z`, `…:05Z`, `…:05.123Z`), or a number of ms.
    static func ms(_ j: J) -> Double? {
        if let n = j.num { return n }
        guard let s = j.str, s.hasSuffix("Z"), s.count >= 17 else { return nil }
        let c = Array(s.utf8)
        guard c[4] == 45, c[7] == 45, c[10] == 84, c[13] == 58 else { return nil }
        func n(_ a: Int, _ b: Int) -> Int? { Int(String(decoding: c[a..<b], as: UTF8.self)) }
        guard let y = n(0, 4), let mo = n(5, 7), let d = n(8, 10), let h = n(11, 13), let mi = n(14, 16) else { return nil }
        let sec = c.count >= 19 && c[16] == 58 ? (n(17, 19) ?? 0) : 0
        let frac = c.count >= 23 && c[19] == 46 ? (n(20, 23) ?? 0) : 0
        let (y2, m2) = mo <= 2 ? (y - 1, mo + 9) : (y, mo - 3)
        let era = (y2 >= 0 ? y2 : y2 - 399) / 400, yoe = y2 - era * 400
        let doy = (153 * m2 + 2) / 5 + d - 1, doe = yoe * 365 + yoe / 4 - yoe / 100 + doy
        let days = era * 146_097 + doe - 719_468
        return Double((days * 86_400 + h * 3600 + mi * 60 + sec) * 1000 + frac)
    }
    /// "14:00" in this Mac's time zone (24 h), "tomorrow 01:00", or "Dec 5 14:00".
    static func clock(_ ms: Double, now: Double, tz: TimeZone) -> String {
        var cal = Calendar(identifier: .gregorian); cal.timeZone = tz
        let t = Date(timeIntervalSince1970: ms / 1000), n = Date(timeIntervalSince1970: now / 1000)
        let f = DateFormatter(); f.timeZone = tz; f.locale = Locale(identifier: "en_GB_POSIX"); f.dateFormat = "HH:mm"
        let hm = f.string(from: t)
        if cal.isDate(t, inSameDayAs: n) { return hm }
        if let tm = cal.date(byAdding: .day, value: 1, to: n), cal.isDate(t, inSameDayAs: tm) { return "tomorrow \(hm)" }
        f.dateFormat = "MMM d HH:mm"
        return f.string(from: t)
    }
    static func span(_ ms: Double) -> String {
        let m = Int(ms / 60_000)
        if m < 1 { return "under a minute" }
        if m < 60 { return "\(m) min" }
        if m < 48 * 60 { return m % 60 == 0 ? "\(m / 60) h" : "\(m / 60) h \(m % 60) min" }
        return m / 60 % 24 == 0 ? "\(m / 1440) d" : "\(m / 1440) d \(m / 60 % 24) h"
    }
    /// 412 880 (groups of three, SI).
    static func number(_ n: Int) -> String {
        let s = String(n); var out = ""
        for (i, ch) in s.enumerated() { if i > 0 && (s.count - i) % 3 == 0 { out.append(" ") }; out.append(ch) }
        return out
    }
    static func tone(_ state: String) -> Tone {
        switch state { case "ready": return .ok; case "in-use": return .busy; case "limited": return .warn; case "disabled": return .off; default: return .bad }
    }
    static func state(_ st: String, until: Double?, auth: String, now: Double, tz: TimeZone) -> String {
        switch st {
        case "ready": return "Ready"
        case "in-use": return "In use"
        case "limited": if let u = until, u > now { return "Limited until \(clock(u, now: now, tz: tz))" }; return "Limited"
        case "needs-attention": return "Needs attention: limited for a day"
        case "signed-out": return auth == "api-key" ? "Key refused: add it again" : "Signed out: sign in again"
        case "disabled": return "Turned off"
        default: return st
        }
    }
    static func window(_ w: J, _ model: J) -> String {
        guard let s = w.str else { return model.str ?? "usage" }
        if s == "P7D" || s == "P1W" { return "week" }
        if s == "P1D" || s == "PT24H" { return "day" }
        if s.hasPrefix("PT"), s.hasSuffix("H") { return "\(s.dropFirst(2).dropLast()) h" }
        if s.hasPrefix("PT"), s.hasSuffix("M") { return "\(s.dropFirst(2).dropLast()) min" }
        if s.hasPrefix("P"), s.hasSuffix("D") { return "\(s.dropFirst().dropLast()) d" }
        return model.str ?? "usage"
    }
    static func meterTone(_ p: Double) -> Tone { p >= 100 ? .bad : p >= 80 ? .warn : .ok }
    static func meters(_ plan: J, now: Double, tz: TimeZone) -> [Meter] {
        plan["windows"].arr.prefix(8).compactMap { w in
            guard let p0 = w["used_pct"].num else { return nil }
            let p = min(max(p0, 0), 100), name = window(w["window"], w["model"])
            guard let r = ms(w["resets_at"]) else { return Meter(name: name, pct: p, tone: meterTone(p), resets: "") }
            if r <= now { return Meter(name: name, pct: nil, tone: .ok, resets: "started again at \(clock(r, now: now, tz: tz))") }
            return Meter(name: name, pct: p, tone: meterTone(p), resets: "resets in \(span(r - now))")
        }
    }
    static func resets(_ n: Int, end: Double?, now: Double, tz: TimeZone) -> String {
        let s = "\(n) saved limit reset\(n == 1 ? "" : "s")"
        guard let end, end > now else { return s }
        let f = DateFormatter(); f.locale = Locale(identifier: "en_GB"); f.timeZone = tz; f.dateFormat = "d MMM"
        return "\(s) · \(n == 1 ? "ends" : "the first ends") \(f.string(from: Date(timeIntervalSince1970: end / 1000)))"
    }
    static func detail(_ plan: J, used: Int, now: Double) -> String {
        var bits: [String] = []
        if used > 0 { bits.append("\(number(used)) tokens today through the pavilion") }
        if let r = ms(plan["read_at"]) { bits.append(now <= r + 60_000 ? "read just now" : "read \(span(now - r)) ago") }
        return bits.joined(separator: " · ")
    }
}

/// Builds what the window shows from the node's list and, when signed in here, the person's order.
func buildView(local: J, order: J?, now: Double, tz: TimeZone) -> AView {
    let node: NodeState = local["node"].isNil ? .notJoined : local["node"]["running"].bool ? .running : .notRunning
    let here = local["node"]["machine"].str ?? ""
    let whereLine = node == .notJoined ? "Not joined to a pavilion yet" : "\(local["node"]["name"].str ?? "this computer") · \(local["node"]["pavilion"].str ?? "")"
    let person = local["person"].isNil ? nil : (name: local["person"]["member"].str ?? "", role: local["person"]["role"].str ?? "")
    // Service keys (Prson) aren't model accounts: listed on their own, never in the order.
    let services = local["slots"].arr.filter { $0["auth"].str == "service-key" }
    let slots = local["slots"].arr.filter { $0["auth"].str != "service-key" }
    func localRow(_ s: J) -> Row {
        let h = s["harness"].str ?? "claude-code", auth = s["auth"].str ?? "plan", st = s["state"].str ?? "signed-out"
        return Row(harness: h, label: s["label"].str ?? "", provider: Words.provider(h), vendor: s["vendor"].str ?? Words.vendor(h), auth: auth, state: st,
                   words: Words.state(st, until: Words.ms(s["limited_until"]), auth: auth, now: now, tz: tz), here: true, elsewhere: [], tone: Words.tone(st),
                   meters: Words.meters(s["plan"], now: now, tz: tz), detail: Words.detail(s["plan"], used: Int(s["used_today"].num ?? 0), now: now), unseen: false, model: s["model"].str ?? "", sameAs: s["same_as"].str, sameSure: s["same_sure"].bool,
                   resets: Int(s["resets"]["left"].num ?? 0), resetsEnd: Words.ms(s["resets"]["first_ends"]))
    }
    var places: [Place] = [], ordered = false, orderSet = false
    let o = order?["order"]
    if let o, !o["order"].isNil, person != nil {
        ordered = true; orderSet = o["set"].bool
        let gate = order?["slots"].arr ?? []
        for e in o["order"].arr {
            if e["credits"].bool { places.append(.credits); continue }
            guard let h = e["harness"].str, let l = e["label"].str else { continue }
            let theirs = e["slots"].arr
            let elsewhere = theirs.filter { $0["machine"].str != here }.compactMap { $0["machine_name"].str }
            var row: Row
            if let mine = slots.first(where: { $0["harness"].str == h && $0["label"].str == l }) {
                row = localRow(mine)
            } else {
                let rank = ["ready", "in-use", "limited", "needs-attention", "signed-out", "disabled"]
                let best = theirs.map { $0["state"].str ?? "signed-out" }.min { (rank.firstIndex(of: $0) ?? 9) < (rank.firstIndex(of: $1) ?? 9) } ?? "signed-out"
                let g = gate.first { $0["harness"].str == h && $0["label"].str == l && ($0["mine"].isNil || $0["mine"].bool) }
                let auth = theirs.first?["auth"].str ?? g?["auth"].str ?? "plan"
                row = Row(harness: h, label: l, provider: Words.provider(h), vendor: Words.vendor(h), auth: auth, state: best,
                          words: Words.state(best, until: g.flatMap { Words.ms($0["limited_until"]) }, auth: auth, now: now, tz: tz), here: false, elsewhere: [],
                          tone: Words.tone(best), meters: Words.meters(g?["plan"] ?? J(nil), now: now, tz: tz),
                          detail: Words.detail(g?["plan"] ?? J(nil), used: Int(g?["tokens_today"].num ?? 0), now: now), unseen: false)
            }
            row.elsewhere = elsewhere
            places.append(.account(row))
        }
        // This computer's accounts the pavilion hasn't seen yet go last, before credits.
        let at = places.firstIndex(of: .credits) ?? places.count
        let unseen = slots.filter { s in !places.contains { if case .account(let r) = $0 { return s["harness"].str == r.harness && s["label"].str == r.label }; return false } }
            .map { s -> Place in var r = localRow(s); r.unseen = true; return .account(r) }
        places.insert(contentsOf: unseen, at: at)
    } else {
        places = slots.map(localRow).sorted { (Words.providers.firstIndex(of: $0.harness) ?? 9, $0.label) < (Words.providers.firstIndex(of: $1.harness) ?? 9, $1.label) }.map { .account($0) }
    }
    let rows = places.compactMap { if case .account(let r) = $0 { return r }; return nil }
    let out = rows.filter { ["limited", "needs-attention", "signed-out"].contains($0.state) }.count
    let near = rows.filter { $0.meters.contains { ($0.pct ?? 0) >= 80 && ($0.pct ?? 0) < 100 } }.count
    var summary = rows.isEmpty ? "No accounts yet" : rows.count == 1 ? "1 account" : "\(rows.count) accounts"
    if out > 0 { summary += " · \(out) out" }
    if near > 0 { summary += " · \(near) near \(near == 1 ? "its limit" : "their limits")" }
    return AView(node: node, whereLine: whereLine, person: person, places: places, ordered: ordered, orderSet: orderSet, summary: summary,
                 plans: local["plans"].arr.compactMap(\.str), terms: local["terms"].str ?? "Use your own accounts, within each plan's terms.",
                 creditsHere: local["credits"].bool, creditsElsewhere: (order?["order"]["credits_on"].arr ?? []).compactMap(\.str),
                 services: services.map { s in
                     let st = s["state"].str ?? "signed-out"
                     return Row(harness: s["harness"].str ?? "", label: s["label"].str ?? "", provider: s["provider"].str ?? "Service", vendor: s["vendor"].str ?? "", auth: "service-key", state: st,
                                words: st == "disabled" ? "Off" : "Added to your own work's calls to its service", here: true, elsewhere: [], tone: Words.tone(st), meters: [], detail: "", unseen: false)
                 })
}

func labelOK(_ l: String) -> Bool {
    guard let f = l.utf8.first, l.utf8.count <= 31, (f >= 48 && f <= 57) || (f >= 97 && f <= 122) else { return false }
    return l.utf8.allSatisfy { ($0 >= 48 && $0 <= 57) || ($0 >= 97 && $0 <= 122) || $0 == 45 || $0 == 95 }
}

// MARK: - The node

enum Node {
    /// The node beside this app: Pavilion Node.app/Contents/MacOS/pavilion-node, else an installed one.
    static func binary() -> URL? {
        #if DEBUG
        if let p = ProcessInfo.processInfo.environment["PAVILION_NODE_BIN"], FileManager.default.isExecutableFile(atPath: p) { return URL(fileURLWithPath: p) }
        #endif
        let beside = Bundle.main.bundleURL.deletingLastPathComponent().deletingLastPathComponent().appendingPathComponent("MacOS/pavilion-node")
        let candidates = [beside.path, NSHomeDirectory() + "/Applications/Pavilion Node.app/Contents/MacOS/pavilion-node",
                          "/Applications/Pavilion Node.app/Contents/MacOS/pavilion-node", NSHomeDirectory() + "/.local/bin/pavilion-node",
                          "/usr/local/bin/pavilion-node", "/opt/homebrew/bin/pavilion-node"]
        return candidates.first { FileManager.default.isExecutableFile(atPath: $0) }.map(URL.init(fileURLWithPath:))
    }
    enum Failure: Error { case said(String) }
    /// Runs `pavilion-node accounts <args>` to its end, `input` on its stdin; the last JSON line it printed.
    /// An API key on its way to the node: one buffer, held by reference, written to the node's stdin and zeroed in place
    /// right after (security review, 2 Dec 2026). The SecureField's own text is SwiftUI's and can't be wiped; it is
    /// cleared at once.
    final class Secret: @unchecked Sendable {
        private var bytes: [UInt8]
        init(_ s: String) { bytes = Array(s.utf8) }
        func write(to h: FileHandle) { bytes.withUnsafeBufferPointer { b in try? h.write(contentsOf: UnsafeRawBufferPointer(b)) }; wipe() }
        func wipe() { bytes.withUnsafeMutableBufferPointer { b in for i in b.indices { b[i] = 0 } } }
        deinit { wipe() }
    }
    static func run(_ args: [String], input: Data? = nil, secret: Secret? = nil) -> Result<J, Failure> {
        guard let bin = binary() else { return .failure(.said("Pavilion Node isn't installed on this Mac.")) }
        let p = Process(); p.executableURL = bin; p.arguments = ["accounts"] + args
        let out = Pipe(), err = Pipe(), inp = Pipe()
        p.standardOutput = out; p.standardError = err; p.standardInput = input == nil && secret == nil ? FileHandle.nullDevice : inp
        do { try p.run() } catch { secret?.wipe(); return .failure(.said("Couldn't start the node: \(error.localizedDescription)")) }
        if let secret { secret.write(to: inp.fileHandleForWriting); try? inp.fileHandleForWriting.close() }
        else if let input { inp.fileHandleForWriting.write(input); try? inp.fileHandleForWriting.close() }
        let data = out.fileHandleForReading.readDataToEndOfFile(), e = err.fileHandleForReading.readDataToEndOfFile()
        p.waitUntilExit()
        let lines = String(decoding: data, as: UTF8.self).split(separator: "\n").reversed()
        guard let v = lines.lazy.compactMap({ J.parse(Data($0.utf8)) }).first else {
            let said = String(decoding: e, as: UTF8.self).split(separator: "\n").last.map(String.init) ?? "The node said nothing."
            return .failure(.said(said.replacingOccurrences(of: "Error: ", with: "")))
        }
        if v["t"].str == "failed" { return .failure(.said(v["error"].str ?? "It didn't work.")) }
        return .success(v)
    }
}

/// A sign-in going on in the node: its events as they come, and lines typed into it. Ending it cancels the sign-in.
@MainActor
final class Flow {
    private let p = Process()
    private let inp = Pipe()
    private var buffer = Data()
    var onEvent: (@MainActor (J) -> Void)?
    init?(_ args: [String]) {
        guard let bin = Node.binary() else { return nil }
        p.executableURL = bin; p.arguments = ["accounts"] + args
        let out = Pipe()
        p.standardOutput = out; p.standardError = FileHandle.nullDevice; p.standardInput = inp
        out.fileHandleForReading.readabilityHandler = { [weak self] h in
            let d = h.availableData
            Task { @MainActor in self?.take(d) }
        }
        p.terminationHandler = { [weak self] _ in Task { @MainActor in self?.onEvent?(J(["t": "ended"])) } }
        do { try p.run() } catch { return nil }
    }
    private func take(_ d: Data) {
        if d.isEmpty { return }
        buffer.append(d)
        while let nl = buffer.firstIndex(of: 0x0A) {
            let line = buffer.subdata(in: buffer.startIndex..<nl)
            buffer.removeSubrange(buffer.startIndex...nl)
            if let v = J.parse(line) { onEvent?(v) }
        }
        if buffer.count > 1 << 20 { buffer.removeAll() }
    }
    func send(_ line: String) {
        let clean = line.replacingOccurrences(of: "\n", with: "").replacingOccurrences(of: "\r", with: "")
        inp.fileHandleForWriting.write(Data((clean + "\n").utf8))
    }
    func cancel() {
        guard p.isRunning else { return }
        try? inp.fileHandleForWriting.write(contentsOf: Data("\u{3}\n".utf8))
        try? inp.fileHandleForWriting.close()
        DispatchQueue.global().asyncAfter(deadline: .now() + 1) { [p] in if p.isRunning { p.terminate() } }
    }
    deinit { if p.isRunning { p.terminate() } }
}

// MARK: - The store

@MainActor
final class Store: ObservableObject {
    @Published var local: J?
    /// Signed in on this computer, by their own tools, and not added here yet.
    @Published var found: [String] = []
    @Published var ticked: Set<String> = []
    @Published var order: J?
    @Published var view: AView?
    @Published var places: [Place] = []
    @Published var problem: String?
    @Published var note: String?
    @Published var noteIsError = false
    @Published var saving = false
    /// The label of the plan whose saved reset is being used now.
    @Published var resetting: String?
    let fixed: (now: Double, tz: TimeZone)?
    private var timers: [Timer] = []

    init(local: J? = nil, order: J? = nil, fixed: (Double, TimeZone)? = nil) {
        self.local = local; self.order = order; self.fixed = fixed.map { (now: $0.0, tz: $0.1) }
        rebuild()
    }
    var now: Double { fixed?.now ?? Date().timeIntervalSince1970 * 1000 }
    var tz: TimeZone { fixed?.tz ?? .current }

    func rebuild() {
        guard let local else { view = nil; places = []; return }
        let v = buildView(local: local, order: local["person"].isNil ? nil : order, now: now, tz: tz)
        view = v
        if !saving { places = v.places }
    }
    func start() {
        refresh(); refreshOrder(); look()
        timers = [Timer.scheduledTimer(withTimeInterval: 5, repeats: true) { [weak self] _ in Task { @MainActor in self?.refresh() } },
                  Timer.scheduledTimer(withTimeInterval: 30, repeats: true) { [weak self] _ in Task { @MainActor in self?.refreshOrder() } }]
    }
    private func background(_ args: [String], input: Data? = nil, secret: Node.Secret? = nil, then: @escaping @MainActor (Result<J, Node.Failure>) -> Void) {
        DispatchQueue.global(qos: .userInitiated).async {
            let r = Node.run(args, input: input, secret: secret)
            Task { @MainActor in then(r) }
        }
    }
    func refresh() {
        background(["--json"]) { r in
            switch r { case .success(let v): self.local = v; self.problem = nil; self.rebuild()
            case .failure(.said(let s)): self.problem = s }
        }
    }
    func look() {
        background(["found", "--json"]) { r in
            if case .success(let v) = r { self.found = v["found"].arr.filter { $0["signed_in"].bool && !$0["added"].bool }.compactMap { $0["harness"].str } }
        }
    }
    func moveFound(_ h: String, onto t: String) {
        guard h != t, let from = found.firstIndex(of: h), let to = found.firstIndex(of: t) else { return }
        found.remove(at: from); found.insert(h, at: to)
    }
    func refreshOrder() {
        guard let l = local, !l["person"].isNil else { return }
        background(["order", "--json"]) { r in
            switch r { case .success(let v): self.order = v; self.rebuild()
            case .failure(.said(let s)): self.say(s, error: true) }
        }
    }
    func say(_ s: String, error: Bool = false) {
        note = s; noteIsError = error
        if !error { DispatchQueue.main.asyncAfter(deadline: .now() + 2.5) { [weak self] in if self?.note == s { self?.note = nil } } }
    }

    // The order
    func move(from: Int, to: Int) {
        guard from != to, places.indices.contains(from), places.indices.contains(to) else { return }
        let p = places.remove(at: from); places.insert(p, at: to)
    }
    func saveOrder(_ keys: [Key]?) {
        saving = true
        let body: [String: Any] = ["order": keys.map { $0.map(\.json) } ?? NSNull()]
        let data = (try? JSONSerialization.data(withJSONObject: body)) ?? Data()
        background(["order", "set"], input: data) { r in
            self.saving = false
            switch r {
            case .success(let v): self.order = J(["order": v["order"].v as Any, "slots": self.order?["slots"].v as Any]); self.rebuild(); self.say("Saved")
            case .failure(.said(let s)): self.rebuild(); self.say(s, error: true)
            }
        }
    }
    func saveCurrent() { saveOrder(places.map(\.key)) }
    /// Credits are this computer's setting (the node keeps it, WORK-ROUTING §21e); turned on, they also go last in the
    /// order when they aren't there. Turned off, the order stays: credits there mean the machines where they're on.
    func setCredits(_ on: Bool) {
        background(["credits", on ? "on" : "off", "--json"]) { r in
            switch r {
            case .failure(.said(let s)): self.say(s, error: true)
            case .success:
                if on, let v = self.view, v.ordered, !v.creditsIn { self.saveOrder(self.places.map(\.key) + [.credits]) }
                else { self.say(on ? "Credits on for this computer" : "Credits off for this computer") }
            }
            self.refresh()
        }
    }
    func moveBy(_ key: Key, _ d: Int) {
        guard let i = places.firstIndex(where: { $0.key == key }), places.indices.contains(i + d) else { return }
        move(from: i, to: i + d); saveCurrent()
    }

    // This computer's accounts
    /// Spends one saved limit reset: only from the button on its row, after its question. It takes up to a minute.
    func useReset(_ r: Row) {
        guard resetting == nil else { return }
        resetting = r.label
        background(["reset", Words.providerArg(r.harness), r.label, "--json"]) { res in
            self.resetting = nil
            switch res {
            case .failure(.said(let s)): self.say(s, error: true)
            case .success(let v):
                switch v["outcome"].str {
                case "reset": self.say("Limits reset: \(r.title)" + (Words.ms(v["rests_until"]).map { ". Its own daily token budget is used, so it still rests until \(Words.clock($0, now: self.now, tz: self.tz))." } ?? ""))
                case "alreadyRedeemed": self.say("An earlier reset had gone through, so none was used now. If the limit is still there, press again.", error: true)
                case "nothingToReset": self.say("Nothing to reset now, so no reset was used.", error: true)
                default: self.say("\(r.vendor) says this account has no saved reset left.", error: true)
                }
            }
            self.refresh(); self.refreshOrder()
        }
    }
    func change(_ op: String, _ r: Row) {
        background([op, Words.providerArg(r.harness), r.label, "--json"]) { res in
            if case .failure(.said(let s)) = res { self.say(s, error: true) } else { self.say(op == "remove" ? "Signed out of \(r.title)" : op == "disable" ? "Turned off" : "Turned on") }
            self.refresh(); self.refreshOrder()
        }
    }
    /// `kind`: anthropic, openai, google, openrouter, overblast, custom or prson; `options`: `--harness=…`, `--model=…`,
    /// `--api=…`, `--base=…` for a general key (none of them secret: the key alone goes on stdin).
    func addKey(kind: String, label: String, options: [String] = [], title: String, key: inout String, done: @escaping @MainActor (String?) -> Void) {
        let secret = Node.Secret(key.trimmingCharacters(in: .whitespacesAndNewlines) + "\n")
        key = ""
        background(["key", kind, label] + options, secret: secret) { r in
            switch r { case .success: done(nil); self.say("Added \(title) · \(label)"); self.refresh(); self.refreshOrder()
            case .failure(.said(let s)): done(s) }
        }
    }
    /// Whether Pi is on this computer (`accounts kinds`): the sheet offers it only then.
    func askPi(_ done: @escaping @MainActor (Bool) -> Void) {
        background(["kinds"]) { r in if case .success(let v) = r { done(v["key_kinds"].arr.contains { $0["harnesses"].arr.contains { $0.str == "pi" } }) } }
    }
    /// The models a general key's service offers (`accounts models <kind>`, the key on stdin when there is one): the
    /// picker's choices. OpenRouter's list is public; the others answer their own keys only.
    func listModels(kind: String, base: String, key: String, done: @escaping @MainActor ([Pick]?, String?) -> Void) {
        let secret = Node.Secret(key.trimmingCharacters(in: .whitespacesAndNewlines) + "\n")
        background(["models", kind] + (kind == "custom" ? ["--base=\(base.trimmingCharacters(in: .whitespaces))"] : []), secret: secret) { r in
            switch r {
            case .success(let v):
                let money = { (x: Double?) in x.map { $0 == 0 ? "free" : $0.formatted(.currency(code: "USD")) } }
                done(v["models"].arr.compactMap { m in
                    guard let id = m["id"].str else { return nil }
                    var bits: [String] = []
                    if let c = m["context"].num { bits.append("reads \(Int(c).formatted(.number.notation(.compactName))) tokens") }
                    if let i = money(m["in_per_m"].num), let o = money(m["out_per_m"].num) { bits.append(i == "free" && o == "free" ? "free" : "\(i) in, \(o) out per million tokens") }
                    return Pick(id: id, title: m["name"].str ?? id, detail: ([id] + bits).joined(separator: " · "))
                }, nil)
            case .failure(.said(let s)): done(nil, s)
            }
        }
    }
    func signOut() {
        background(["person", "sign-out"]) { r in
            if case .failure(.said(let s)) = r { self.say(s, error: true) }
            self.order = nil; self.refresh()
        }
    }
}

// MARK: - Look

/// Drawing to a picture (`--snapshot`): AppKit-backed controls (menus, links, switches, drag and drop) don't render
/// there, so the page draws look-alikes of them instead. The window itself always uses the real ones.
private struct SnapshotKey: EnvironmentKey { static let defaultValue = false }
extension EnvironmentValues { var snapshot: Bool { get { self[SnapshotKey.self] } set { self[SnapshotKey.self] = newValue } } }

/// A link-styled button, or its look-alike in a snapshot.
struct LinkButton: View {
    let title: String
    var systemImage: String? = nil
    let action: () -> Void
    @Environment(\.snapshot) private var snapshot
    var body: some View {
        if snapshot {
            HStack(spacing: 4) { if let i = systemImage { Image(systemName: i) }; Text(title) }.foregroundStyle(Color.accentColor)
        } else if let i = systemImage {
            Button(action: action) { Label(title, systemImage: i) }.buttonStyle(.link)
        } else {
            Button(title, action: action).buttonStyle(.link)
        }
    }
}

/// The system switch, or a flat look-alike in a snapshot.
struct Switch: View {
    let on: Bool
    let set: (Bool) -> Void
    let label: String
    @Environment(\.snapshot) private var snapshot
    var body: some View {
        if snapshot {
            Capsule().fill(on ? Color.accentColor : Color.primary.opacity(0.15)).frame(width: 32, height: 18)
                .overlay(Circle().fill(.white).shadow(radius: 0.5).padding(2), alignment: on ? .trailing : .leading)
        } else {
            Toggle("", isOn: Binding(get: { on }, set: set)).toggleStyle(.switch).labelsHidden().controlSize(.small).accessibilityLabel(label)
        }
    }
}

enum Look {
    static let accent = Color(red: 1.0, green: 0.353, blue: 0.212)
}

struct Hairline: View {
    var body: some View { Rectangle().fill(Color.primary.opacity(0.12)).frame(height: 1 / (NSScreen.main?.backingScaleFactor ?? 2)) }
}

struct Dot: View {
    let tone: Tone
    var body: some View { Circle().fill(tone.color).frame(width: 7, height: 7) }
}

/// A flat, thin bar: `pct` full.
struct Bar: View {
    let pct: Double
    let tone: Tone
    var body: some View {
        GeometryReader { g in
            ZStack(alignment: .leading) {
                Rectangle().fill(Color.primary.opacity(0.10))
                Rectangle().fill(tone.color).frame(width: max(0, min(1, pct / 100)) * g.size.width)
            }
        }
        .frame(height: 4)
    }
}

struct MeterLine: View {
    let m: Meter
    let narrow: Bool
    var body: some View {
        let name = Text(m.name).font(.system(size: 11)).foregroundStyle(.secondary).lineLimit(1)
        if let p = m.pct {
            if narrow {
                VStack(alignment: .leading, spacing: 3) {
                    HStack(spacing: 8) { name.frame(width: 88, alignment: .leading); Bar(pct: p, tone: m.tone); pctText(p) }
                    if !m.resets.isEmpty { Text(m.resets).font(.system(size: 11)).foregroundStyle(.secondary).padding(.leading, 96) }
                }
            } else {
                HStack(spacing: 8) {
                    name.frame(width: 88, alignment: .leading)
                    Bar(pct: p, tone: m.tone)
                    pctText(p)
                    Text(m.resets).font(.system(size: 11)).foregroundStyle(.secondary).frame(width: 150, alignment: .leading).lineLimit(1)
                }
            }
        } else {
            HStack(spacing: 8) { name.frame(width: 88, alignment: .leading); Text(m.resets).font(.system(size: 11)).foregroundStyle(.secondary) ; Spacer() }
        }
    }
    func pctText(_ p: Double) -> some View {
        Text(p >= 99.95 || p.rounded() == p ? "\(Int(p.rounded())) %" : String(format: "%.1f %%", p))
            .font(.system(size: 11).monospacedDigit()).foregroundStyle(m.tone == .ok ? Color.secondary : m.tone.color).frame(width: 46, alignment: .trailing)
    }
}

// MARK: - Rows

struct AccountRow: View {
    let row: Row
    let index: Int
    let count: Int
    let ordered: Bool
    let narrow: Bool
    @ObservedObject var store: Store
    @State private var confirm = false
    @State private var confirmReset = false
    var body: some View {
        HStack(alignment: .top, spacing: 10) {
            if ordered {
                VStack(spacing: 2) {
                    Image(systemName: "line.3.horizontal").font(.system(size: 11)).foregroundStyle(.tertiary)
                    Text("\(index + 1)").font(.system(size: 11, weight: .medium).monospacedDigit()).foregroundStyle(.secondary)
                }
                .frame(width: 18).padding(.top, 3)
            }
            VStack(alignment: .leading, spacing: 6) {
                HStack(alignment: .firstTextBaseline, spacing: 8) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text(row.title).font(.system(size: 14, weight: .semibold)).foregroundStyle(row.state == "disabled" ? .secondary : .primary).lineLimit(1)
                        Text(row.kindLine + (row.unseen ? " · not seen by the pavilion yet" : "")).font(.system(size: 11)).foregroundStyle(.secondary).lineLimit(narrow ? 2 : 1)
                    }
                    Spacer(minLength: 8)
                    HStack(spacing: 6) { Dot(tone: row.tone); Text(row.words).font(.system(size: 12)).foregroundStyle(row.tone == .ok || row.tone == .off ? Color.secondary : row.tone.color).lineLimit(1) }
                    menu
                }
                if !row.meters.isEmpty {
                    VStack(alignment: .leading, spacing: 5) { ForEach(Array(row.meters.enumerated()), id: \.offset) { _, m in MeterLine(m: m, narrow: narrow) } }
                }
                if let o = row.sameAs { Text(row.sameSure ? "Same account as \(row.provider) · \(o): together they have one plan's limits." : "Maybe the same account as \(row.provider) · \(o): \(row.provider) doesn't say which workspace each is in.").font(.system(size: 11)).foregroundStyle(Tone.warn.color).fixedSize(horizontal: false, vertical: true) }
                if row.here, row.resets > 0 {
                    HStack(alignment: .firstTextBaseline, spacing: 8) {
                        Text(Words.resets(row.resets, end: row.resetsEnd, now: store.now, tz: store.tz)).font(.system(size: 11)).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                        Button(store.resetting == row.label ? "Resetting…" : "Use a reset…") { confirmReset = true }.controlSize(.small).disabled(store.resetting != nil)
                    }
                }
                if !row.detail.isEmpty { Text(row.detail).font(.system(size: 11)).foregroundStyle(.tertiary).lineLimit(2) }
            }
        }
        .padding(.vertical, 12)
        .contentShape(Rectangle())
        .confirmationDialog("Sign out of \(row.title) on this computer?", isPresented: $confirm) {
            Button("Sign out", role: .destructive) { store.change("remove", row) }
        } message: { Text(signOutWords) }
        .confirmationDialog("Use one saved reset on \(row.title)?", isPresented: $confirmReset) {
            Button("Use a reset") { store.useReset(row) }
        } message: { Text("\(row.vendor) sets its limits back now. You have \(row.resets) saved, and a used one can't be given back.") }
    }
    var signOutWords: String { row.auth == "api-key" ? "The key is deleted from this computer." : "Its sign-in is deleted from this computer. You can sign in again any time." }
    @Environment(\.snapshot) private var snapshot
    @ViewBuilder var menu: some View {
        if snapshot { Image(systemName: "ellipsis").font(.system(size: 12)).foregroundStyle(.secondary).frame(width: 22, height: 18) } else { realMenu }
    }
    var realMenu: some View {
        Menu {
            if ordered {
                Button("Move up") { store.moveBy(row.key, -1) }.disabled(index == 0)
                Button("Move down") { store.moveBy(row.key, 1) }.disabled(index >= count - 1)
                Divider()
            }
            if row.here {
                if row.state == "disabled" { Button("Turn on") { store.change("enable", row) } } else { Button("Turn off") { store.change("disable", row) } }
                Button(row.auth == "api-key" ? "Remove the key…" : "Sign out…", role: .destructive) { confirm = true }
            } else {
                Text("On \(Words.and(row.elsewhere)): change it there")
            }
        } label: { Image(systemName: "ellipsis").font(.system(size: 12)).frame(width: 22, height: 18) }
        .menuStyle(.borderlessButton).menuIndicator(.hidden).fixedSize()
        .accessibilityLabel("More for \(row.title)")
    }
}

struct CreditsRow: View {
    let on: Bool
    let words: String
    let index: Int?
    let ordered: Bool
    @ObservedObject var store: Store
    var body: some View {
        HStack(alignment: .center, spacing: 10) {
            if ordered {
                VStack(spacing: 2) {
                    Image(systemName: "line.3.horizontal").font(.system(size: 11)).foregroundStyle(on ? .tertiary : .quaternary)
                    Text(index.map { "\($0 + 1)" } ?? " ").font(.system(size: 11, weight: .medium).monospacedDigit()).foregroundStyle(.secondary)
                }.frame(width: 18)
            }
            VStack(alignment: .leading, spacing: 2) {
                Text("Then pavilion credits").font(.system(size: 14, weight: .semibold)).foregroundStyle(on ? .primary : .secondary)
                Text(words)
                    .font(.system(size: 11)).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
            Spacer(minLength: 8)
            Switch(on: on, set: { store.setCredits($0) }, label: "Pavilion credits on this computer")
        }
        .padding(.vertical, 12)
    }
}

/// Dropping a dragged row onto another moves it there, live; letting go saves the order.
struct RowDrop: DropDelegate {
    let target: Key
    @Binding var dragging: Key?
    let store: Store
    func dropEntered(info: DropInfo) {
        guard let d = dragging, d != target, let from = store.places.firstIndex(where: { $0.key == d }), let to = store.places.firstIndex(where: { $0.key == target }) else { return }
        withAnimation(.easeOut(duration: 0.15)) { store.move(from: from, to: to) }
    }
    func dropUpdated(info: DropInfo) -> DropProposal? { DropProposal(operation: .move) }
    func performDrop(info: DropInfo) -> Bool {
        let was = dragging; dragging = nil
        if was != nil { store.saveCurrent() }
        return true
    }
}

// MARK: - The page

struct Page: View {
    @ObservedObject var store: Store
    let width: CGFloat
    @Binding var sheet: SheetKind?
    @State private var dragging: Key? = nil
    @State private var confirmReset = false
    var narrow: Bool { width < 480 }
    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            header
            Hairline()
            if let v = store.view {
                personLine(v)
                Hairline()
                if !store.found.isEmpty && v.node != .notJoined { FoundRows(store: store, sheet: $sheet); Hairline() }
                summary(v)
                list(v)
                footer(v)
            } else {
                Text(store.problem ?? "Reading this computer's accounts…").font(.system(size: 13)).foregroundStyle(.secondary).padding(.vertical, 24)
            }
        }
        .padding(.horizontal, narrow ? 16 : 24)
        .padding(.bottom, 20)
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    var header: some View {
        let v = store.view
        return VStack(alignment: .leading, spacing: 10) {
            HStack(alignment: .firstTextBaseline) {
                Text("Accounts").font(.system(size: 24, weight: .semibold))
                Spacer()
                if !narrow { addButtons }
            }
            HStack(spacing: 6) {
                Dot(tone: v?.node == .running ? .ok : v?.node == .notRunning ? .warn : .off)
                Text(nodeWords(v)).font(.system(size: 12)).foregroundStyle(.secondary).lineLimit(2)
            }
            if narrow { addButtons }
        }
        .padding(.top, 20).padding(.bottom, 14)
    }
    func nodeWords(_ v: AView?) -> String {
        guard let v else { return store.problem ?? "…" }
        switch v.node {
        case .running: return v.whereLine
        case .notRunning: return "\(v.whereLine) · the node isn't running: start it with pavilion-node run"
        case .notJoined: return "This computer hasn't joined a pavilion: run pavilion-node join"
        }
    }
    var addButtons: some View {
        HStack(spacing: 8) {
            Button { sheet = .plan } label: { Label("Add a plan", systemImage: "person.crop.circle.badge.plus") }
            Button { sheet = .key } label: { Label("Add an API key", systemImage: "key") }
        }
        .controlSize(.regular)
        .disabled(store.view?.node == .notJoined)
    }
    func personLine(_ v: AView) -> some View {
        HStack(spacing: 10) {
            if let p = v.person {
                Image(systemName: "person.crop.circle").foregroundStyle(.secondary)
                Text("Signed in as \(p.name)").font(.system(size: 13)) + Text(p.role.isEmpty ? "" : " · \(p.role)").font(.system(size: 13)).foregroundColor(.secondary)
                Spacer()
                LinkButton(title: "Sign out") { store.signOut() }.font(.system(size: 12))
            } else {
                Image(systemName: "arrow.up.arrow.down").foregroundStyle(.secondary)
                Text("Sign in to set the order your work uses these in.").font(.system(size: 13)).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                Spacer()
                Button("Sign in") { sheet = .signIn }.disabled(v.node == .notJoined)
            }
        }
        .padding(.vertical, 12)
    }
    func summary(_ v: AView) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack(alignment: .firstTextBaseline) {
                Text(v.summary).font(.system(size: 13, weight: .medium))
                Spacer()
                if let n = store.note {
                    Text(n).font(.system(size: 12)).foregroundStyle(store.noteIsError ? Tone.bad.color : Tone.ok.color).lineLimit(2).multilineTextAlignment(.trailing)
                } else if store.saving { ProgressView().controlSize(.small) }
            }
            if v.person != nil && !v.ordered {
                Text(store.problem == nil ? "Reading your order…" : "Your order couldn't be read: \(store.problem!)").font(.system(size: 12)).foregroundStyle(.secondary)
            }
            if v.ordered {
                Text("Drag to set the order. Your work uses the first that's ready; when one runs out, it moves to the next.")
                    .font(.system(size: 12)).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                if v.orderSet {
                    LinkButton(title: "Back to the usual order") { confirmReset = true }.font(.system(size: 12))
                        .confirmationDialog("Back to the usual order?", isPresented: $confirmReset) { Button("Use the usual order") { store.saveOrder(nil) } }
                        message: { Text("Your accounts by provider, and no pavilion credits.") }
                }
            }
        }
        .padding(.top, 14).padding(.bottom, 6)
    }
    func list(_ v: AView) -> some View {
        VStack(spacing: 0) {
            let places = store.places
            if places.isEmpty {
                VStack(alignment: .leading, spacing: 6) {
                    Text("No accounts on this computer yet.").font(.system(size: 13))
                    Text("Add your Claude or Codex plan, or your own API key.").font(.system(size: 12)).foregroundStyle(.secondary)
                }.padding(.vertical, 16)
            }
            ForEach(Array(places.enumerated()), id: \.element.id) { i, p in
                Hairline()
                Group {
                    switch p {
                    case .account(let r): AccountRow(row: r, index: i, count: places.count, ordered: v.ordered, narrow: narrow, store: store)
                    case .credits: CreditsRow(on: v.creditsHere, words: v.creditsWords, index: i, ordered: true, store: store)
                    }
                }
                .opacity(dragging == p.key ? 0.4 : 1)
                .modifier(Draggable(on: v.ordered, key: p.key, dragging: $dragging, store: store))
            }
            if !v.creditsIn { Hairline(); CreditsRow(on: v.creditsHere, words: v.creditsWords, index: nil, ordered: v.ordered, store: store) }
            Hairline()
            if !v.services.isEmpty {
                Text("Service keys").font(.system(size: 13, weight: .semibold)).frame(maxWidth: .infinity, alignment: .leading).padding(.top, 18).padding(.bottom, 6)
                ForEach(v.services, id: \.title) { r in
                    Hairline()
                    HStack(spacing: 10) {
                        Circle().fill(r.tone.color).frame(width: 8, height: 8)
                        VStack(alignment: .leading, spacing: 2) {
                            Text(r.title).font(.system(size: 13, weight: .medium))
                            Text(r.words).font(.system(size: 12)).foregroundStyle(.secondary)
                        }
                        Spacer()
                        Button(r.state == "disabled" ? "Turn on" : "Turn off") { store.change(r.state == "disabled" ? "enable" : "disable", r) }.buttonStyle(.link)
                        Button("Remove", role: .destructive) { store.change("remove", r) }.buttonStyle(.link)
                    }.padding(.vertical, 10)
                }
                Hairline()
            }
        }
    }
    func footer(_ v: AView) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(v.terms).font(.system(size: 11)).foregroundStyle(.secondary)
            Text("Sign-ins and keys stay on this computer. The pavilion sees labels, states and usage only.").font(.system(size: 11)).foregroundStyle(.tertiary)
        }
        .padding(.top, 14)
    }
}

/// "Found on this computer": tick the plans to use, drag them into order, sign in to each.
struct FoundRows: View {
    @ObservedObject var store: Store
    @Binding var sheet: SheetKind?
    @State private var dragging: String? = nil
    @Environment(\.snapshot) private var snapshot
    var body: some View {
        let picked = store.found.filter(store.ticked.contains)
        VStack(alignment: .leading, spacing: 8) {
            Text("Found on this computer").font(.system(size: 13, weight: .medium))
            ForEach(store.found, id: \.self) { h in
                HStack(spacing: 8) {
                    Toggle(Words.provider(h), isOn: Binding(get: { store.ticked.contains(h) }, set: { on in if on { store.ticked.insert(h) } else { store.ticked.remove(h) } })).toggleStyle(.checkbox).font(.system(size: 13))
                    Spacer()
                    if store.found.count > 1 { Image(systemName: "line.3.horizontal").foregroundStyle(.tertiary).accessibilityHidden(true) }
                }
                .frame(minHeight: 24).contentShape(Rectangle())
                .accessibilityAction(named: "Move up") { if let i = store.found.firstIndex(of: h), i > 0 { store.moveFound(h, onto: store.found[i - 1]) } }
                .modifier(FoundDrag(on: store.found.count > 1 && !snapshot, h: h, dragging: $dragging, store: store))
            }
            HStack {
                Text(store.found.count > 1 ? "Your work uses them from the top. You sign in again for agents." : "You sign in again for agents.").font(.system(size: 12)).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                Spacer()
                Button("Sign in") { store.ticked = []; sheet = .found(picked) }.disabled(picked.isEmpty)
            }
        }
        .padding(.vertical, 14)
    }
}
struct FoundDrag: ViewModifier {
    let on: Bool
    let h: String
    @Binding var dragging: String?
    let store: Store
    func body(content: Content) -> some View {
        if on { content.onDrag { dragging = h; return NSItemProvider(object: h as NSString) }.onDrop(of: [UTType.text], delegate: Drop(h: h, dragging: $dragging, store: store)) } else { content }
    }
    struct Drop: DropDelegate {
        let h: String
        @Binding var dragging: String?
        let store: Store
        func dropEntered(info: DropInfo) { if let d = dragging { withAnimation(.easeOut(duration: 0.15)) { store.moveFound(d, onto: h) } } }
        func dropUpdated(info: DropInfo) -> DropProposal? { DropProposal(operation: .move) }
        func performDrop(info: DropInfo) -> Bool { dragging = nil; return true }
    }
}

struct Draggable: ViewModifier {
    let on: Bool
    let key: Key
    @Binding var dragging: Key?
    let store: Store
    @Environment(\.snapshot) private var snapshot
    func body(content: Content) -> some View {
        if on && !snapshot {
            content
                .onDrag { dragging = key; return NSItemProvider(object: key.id as NSString) }
                .onDrop(of: [UTType.text], delegate: RowDrop(target: key, dragging: $dragging, store: store))
        } else { content }
    }
}

// MARK: - Sheets

enum SheetKind: Identifiable, Equatable { case plan, key, signIn, found([String]); var id: String { "\(self)" } }

struct SheetFrame<C: View>: View {
    let title: String
    @ViewBuilder let content: () -> C
    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text(title).font(.system(size: 18, weight: .semibold))
            content()
        }
        .padding(22)
        .frame(width: 460)
    }
}

struct AddPlanSheet: View {
    @ObservedObject var store: Store
    let close: () -> Void
    /// Ticked in setup or under "Found on this computer": signed in one after the other, in this order.
    var queue: [String] = []
    @State var at = 0
    @State var harness = "claude-code"
    @State var label = ""
    @State var lines: [String] = []
    @State var links: [String] = []
    @State var typed = ""
    @State var state: Phase = .ask
    @State var flow: Flow? = nil
    /// The plan here that turned out to be the same account as the one just signed in.
    @State var sameAs: String? = nil
    @State var sameSure = true
    @State private var copied = false
    enum Phase: Equatable { case ask, running, done(String), failed(String) }
    /// Plans of this provider already signed in here: the browser most likely still is, to one of them.
    var others: [String] { (store.view?.places ?? []).compactMap { if case .account(let r) = $0, r.here, r.auth == "plan", r.harness == harness, r.label != label, r.state != "signed-out" { return r.label }; return nil } }
    var switchFirst: String? {
        others.isEmpty ? nil : "You already have \(Words.provider(harness)) · \(Words.and(others)) here. To add a different account, first sign out at \(Words.site(harness)) in your browser, or copy the link into a private window."
    }
    var more: Bool { at + 1 < queue.count }
    var hint: String { harness == "claude-code" ? "Open Claude’s sign-in page, then paste the code it shows back here." : "Open the sign-in page and type the code shown here." }
    var body: some View {
        SheetFrame(title: queue.isEmpty ? "Add a plan" : queue.count == 1 ? "Sign in to \(Words.provider(harness))" : "Sign in to \(Words.provider(harness)) · \(at + 1) of \(queue.count)") {
            if queue.isEmpty {
                Picker("", selection: $harness) { ForEach(store.view?.plans ?? ["claude-code", "codex"], id: \.self) { Text(Words.provider($0)).tag($0) } }
                    .pickerStyle(.segmented).labelsHidden().disabled(state != .ask)
            }
            if state == .ask {
                TextField("Label, like work or personal", text: $label).textFieldStyle(.roundedBorder)
                    .onChange(of: label) { _, v in let l = v.lowercased(); if l != v { label = l } }
                if !label.isEmpty && !labelOK(label) { Text("A label is a short lower-case name: letters, digits, - and _.").font(.system(size: 12)).foregroundStyle(Tone.bad.color) }
                if let s = switchFirst { Text(s).font(.system(size: 12)).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true) }
            } else {
                if state == .running, let s = switchFirst { Text(s).font(.system(size: 12)).fixedSize(horizontal: false, vertical: true) }
                if state == .running { Text(hint).font(.system(size: 12)).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true) }
                ScrollViewReader { sv in
                    ScrollView {
                        Text(lines.suffix(300).joined()).font(.system(size: 11, design: .monospaced)).frame(maxWidth: .infinity, alignment: .leading).textSelection(.enabled).id("end")
                    }
                    .frame(height: 170).padding(8).background(Color.primary.opacity(0.04))
                    .onChange(of: lines.count) { _, _ in sv.scrollTo("end", anchor: .bottom) }
                }
                if state == .running {
                    ForEach(links, id: \.self) { u in
                        HStack(spacing: 16) {
                            LinkButton(title: "Open the sign-in page", systemImage: "arrow.up.right.square") { if u.hasPrefix("https://"), let url = URL(string: u) { NSWorkspace.shared.open(url) } }
                            LinkButton(title: copied ? "Copied" : "Copy the link", systemImage: "doc.on.doc") { NSPasteboard.general.clearContents(); copied = NSPasteboard.general.setString(u, forType: .string) }
                        }
                    }
                    if harness == "claude-code" {
                        HStack {
                            TextField("Paste the code here", text: $typed).textFieldStyle(.roundedBorder).onSubmit(send)
                            Button("Send", action: send).disabled(typed.isEmpty)
                        }
                    }
                }
                if case .done(let s) = state { Label(s, systemImage: "checkmark.circle.fill").foregroundStyle(Tone.ok.color).font(.system(size: 13)) }
                if case .done = state, let o = sameAs {
                    Text("\(sameSure ? "This is the same account as \(Words.provider(harness)) · \(o), so together they have one plan's limits." : "This may be the same account as \(Words.provider(harness)) · \(o): \(Words.provider(harness)) doesn't say which workspace each is in.") To use another account, sign out at \(Words.site(harness)) in your browser first, or copy the link into a private window.")
                        .font(.system(size: 12)).foregroundStyle(Tone.warn.color).fixedSize(horizontal: false, vertical: true)
                }
                if case .failed(let s) = state { Text(s).foregroundStyle(Tone.bad.color).font(.system(size: 12)).fixedSize(horizontal: false, vertical: true) }
            }
            Text("\(Words.vendor(harness))’s own sign-in, in a sandbox of its own on this computer. \(store.view?.terms ?? "Use your own accounts, within each plan's terms.")").font(.system(size: 11)).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            HStack {
                Spacer()
                switch state {
                case .ask: Button("Cancel", action: close).keyboardShortcut(.cancelAction); Button("Sign in") { start() }.keyboardShortcut(.defaultAction).disabled(!labelOK(label))
                case .running: Button("Cancel") { flow?.cancel(); flow = nil; close() }.keyboardShortcut(.cancelAction)
                case .done:
                    if sameAs != nil { Button("Use another account") { start(again: true) } }
                    if more { Button("Stop here", action: close).keyboardShortcut(.cancelAction); Button("Next: \(Words.provider(queue[at + 1]))", action: next).keyboardShortcut(.defaultAction) }
                    else { Button("Done", action: close).keyboardShortcut(.defaultAction) }
                case .failed:
                    Button("Close", action: close).keyboardShortcut(.cancelAction)
                    if more { Button("Skip to \(Words.provider(queue[at + 1]))", action: next) }
                    Button("Try again") { if queue.isEmpty { state = .ask; lines = []; links = [] } else { start() } }
                }
            }
        }
        .onAppear { if !queue.isEmpty && state == .ask { harness = queue[at]; start() } }
    }
    func next() { at += 1; harness = queue[at]; start() }
    func send() { guard !typed.isEmpty else { return }; flow?.send(typed); typed = "" }
    /// `again`: into the slot just made, by its label, with another account.
    func start(again: Bool = false) {
        guard let f = Flow(["add", Words.providerArg(harness)] + (queue.isEmpty || again ? [label] : []) + ["--app"]) else { state = .failed("Couldn't start the node."); return }
        lines = []; links = []; typed = ""; sameAs = nil; copied = false; state = .running
        f.onEvent = { e in
            switch e["t"].str {
            case "started": if let l = e["label"].str { label = l }
            case "text": if let t = e["text"].str { lines.append(t) }
            case "url": if let u = e["url"].str, !links.contains(u) { links.append(u) }
            case "done": sameAs = e["same_as"].str; sameSure = e["same_sure"].bool; state = .done("Signed in: \(Words.provider(harness)) · \(label)"); flow = nil; store.refresh(); store.refreshOrder(); store.look()
            case "failed": state = .failed(e["error"].str ?? "The sign-in stopped."); flow = nil
            case "ended": if state == .running { state = .failed("The sign-in stopped.") }
            default: break
            }
        }
        flow = f
    }
}

/// One choice in a searchable dropdown.
struct Pick: Identifiable, Equatable { let id, title, detail: String }

/// A dropdown with a search box: the choice is always one of `items` (nothing typed is ever taken as a value).
struct SearchPicker: View {
    let placeholder: String
    let items: [Pick]
    @Binding var selection: String
    var note: String? = nil
    @State private var open = false
    @State private var query = ""
    var shown: [Pick] {
        let q = query.lowercased().split(separator: " ").map(String.init)
        return items.filter { p in q.allSatisfy { p.title.lowercased().contains($0) || p.id.lowercased().contains($0) } }
    }
    var body: some View {
        Button { if !items.isEmpty { open.toggle() } } label: {
            HStack(spacing: 6) {
                Text(items.first { $0.id == selection }?.title ?? (selection.isEmpty ? (note ?? placeholder) : selection))
                    .foregroundStyle(selection.isEmpty ? Color.secondary : Color.primary).lineLimit(1)
                Spacer(minLength: 4)
                Image(systemName: "chevron.up.chevron.down").font(.system(size: 10)).foregroundStyle(.secondary)
            }
            .padding(.horizontal, 8).padding(.vertical, 5)
            .background(RoundedRectangle(cornerRadius: 6).fill(Color.primary.opacity(0.05)))
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain).disabled(items.isEmpty)
        .popover(isPresented: $open, arrowEdge: .bottom) {
            VStack(alignment: .leading, spacing: 6) {
                TextField("Search \(items.count) models", text: $query).textFieldStyle(.roundedBorder)
                ScrollView {
                    LazyVStack(alignment: .leading, spacing: 0) {
                        ForEach(shown.prefix(400)) { p in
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
                }.frame(height: 300)
            }
            .padding(10).frame(width: 400)
        }
    }
}

/// One kind of key the sheet offers (the node's `key_kinds`, accounts_app.rs), in the menu's order.
struct KeyKind: Identifiable, Equatable {
    let id, name, hint: String
    var general = false, service = false, chatOnly = false, custom = false, harness = ""
    static let all: [KeyKind] = [
        KeyKind(id: "anthropic", name: "Anthropic", hint: "sk-ant-…", harness: "claude-code"),
        KeyKind(id: "openai", name: "OpenAI", hint: "sk-…", harness: "codex"),
        KeyKind(id: "google", name: "Google AI Studio", hint: "AIza…", harness: "gemini-cli"),
        KeyKind(id: "openrouter", name: "OpenRouter", hint: "sk-or-…", general: true),
        KeyKind(id: "overblast", name: "Overblast", hint: "ob_live_…", general: true),
        KeyKind(id: "custom", name: "Another service (OpenAI- or Anthropic-compatible)", hint: "Its API key", general: true, custom: true),
        KeyKind(id: "prson", name: "Prson", hint: "prs_live_…", service: true),
        KeyKind(id: "sponsoredtokens", name: "Sponsored Tokens", hint: "", chatOnly: true),
    ]
}

struct AddKeySheet: View {
    @ObservedObject var store: Store
    let close: () -> Void
    @State var kind = "anthropic"
    @State var runsOn = "claude-code"
    @State var pi = false
    @State var api = "chat"
    @State var model = ""
    @State var base = ""
    @State var label = ""
    @State var key = ""
    @State var problem: String? = nil
    @State var busy = false
    /// The service's own models, loaded from it; nil until asked, `listing` while asking.
    @State var models: [Pick]? = nil
    @State var listing = false
    /// A snapshot draws `models` as given and asks nothing.
    var snapshotList = false
    @State var listProblem: String? = nil
    var k: KeyKind { KeyKind.all.first { $0.id == kind } ?? KeyKind.all[0] }
    /// Asks the service for its models: OpenRouter at once, Overblast once the key is in, a custom address only on Return or
    /// the button, since the key goes to whatever address is there.
    func loadModels() {
        guard k.general, !listing else { return }
        let hasKey = key.trimmingCharacters(in: .whitespaces).count >= 8
        if kind != "openrouter" && !hasKey { return }
        if k.custom && !base.lowercased().hasPrefix("https://") { return }
        listing = true; listProblem = nil
        let asked = (kind, base)
        store.listModels(kind: kind, base: base, key: kind == "openrouter" ? "" : key) { list, err in
            listing = false
            // Another service or address meanwhile: this answer isn't its.
            guard asked == (kind, base) else { if kind == "openrouter" { loadModels() }; return }
            models = list; listProblem = err
            if let list, !list.contains(where: { $0.id == model }) { model = "" }
        }
    }
    static let harnessName = ["pi": "Pi", "claude-code": "Claude Code", "codex": "Codex"]
    var usedBy: String {
        if k.service { return "Added only to your own work's calls to api.prson.net (PRSON_API_URL and PRSON_API_KEY). Agents see a stand-in, never the key." }
        if k.chatOnly { return "For chat only: its answers carry a sponsor's line that agent work would drop. Add it in your pavilion's vault on the web." }
        if k.general { return "\(Self.harnessName[runsOn] ?? "Pi") runs your own work on it, in your order, with the model you choose. Each use is billed to your key." }
        return "Used by \(k.harness == "codex" ? "Codex" : k.harness == "gemini-cli" ? "the Gemini CLI" : "Claude Code") for your own work, in your order. Each use is billed to your key."
    }
    var ready: Bool {
        guard !busy, !k.chatOnly, labelOK(label), key.trimmingCharacters(in: .whitespaces).count >= (k.general ? 8 : 16) else { return false }
        if k.general && !(models ?? []).contains(where: { $0.id == model }) { return false }
        if k.custom && !base.lowercased().hasPrefix("https://") { return false }
        return true
    }
    var body: some View {
        SheetFrame(title: "Add an API key") {
            Picker("Service", selection: $kind) { ForEach(KeyKind.all) { Text($0.name).tag($0.id) } }.pickerStyle(.menu)
            if k.general {
                Picker("Runs on", selection: $runsOn) { if pi { Text("Pi").tag("pi") }; Text("Claude Code").tag("claude-code"); Text("Codex").tag("codex") }.pickerStyle(.segmented)
                if runsOn == "pi" {
                    Picker("API", selection: $api) { Text("Chat Completions").tag("chat"); Text("Messages").tag("messages"); Text("Responses").tag("responses") }.pickerStyle(.segmented)
                }
                if k.custom { TextField("Address", text: $base, prompt: Text(verbatim: "Address, like https://api.example.com/v1")).labelsHidden().textFieldStyle(.roundedBorder).onSubmit(loadModels).onChange(of: base) { _, _ in models = nil; model = "" } }
            }
            Text(usedBy).font(.system(size: 12)).foregroundStyle(k.chatOnly ? Tone.warn.color : .secondary).fixedSize(horizontal: false, vertical: true)
            if !k.chatOnly {
                TextField("Label, like my-key", text: $label).textFieldStyle(.roundedBorder).onChange(of: label) { _, v in let l = v.lowercased(); if l != v { label = l } }
                SecureField(k.hint, text: $key).textFieldStyle(.roundedBorder).onSubmit(loadModels)
                Text("Kept on this computer only. The pavilion never sees it.").font(.system(size: 11)).foregroundStyle(.secondary)
            }
            if k.general {
                HStack(spacing: 8) {
                    Text("Model").font(.system(size: 13))
                    SearchPicker(placeholder: "Choose a model", items: models ?? [], selection: $model,
                                 note: listing ? "Asking \(k.custom ? "the service" : k.name) for its models…" : models == nil ? (kind == "openrouter" ? "Loading…" : k.custom ? "Press Return to see its models" : "Paste the key to see its models") : models!.isEmpty ? "The service lists no models for agents" : nil)
                    if models == nil && !listing && kind != "openrouter" { Button("Show models", action: loadModels).controlSize(.small).disabled(key.trimmingCharacters(in: .whitespaces).count < 8) }
                }
                if let listProblem { Text(listProblem).font(.system(size: 11)).foregroundStyle(Tone.bad.color).fixedSize(horizontal: false, vertical: true) }
            }
            if let problem { Text(problem).font(.system(size: 12)).foregroundStyle(Tone.bad.color).fixedSize(horizontal: false, vertical: true) }
            HStack {
                Spacer()
                Button(k.chatOnly ? "Close" : "Cancel") { key = ""; close() }.keyboardShortcut(.cancelAction)
                if !k.chatOnly {
                    Button("Add") {
                        busy = true; problem = nil
                        var opts: [String] = []
                        if k.general {
                            opts = ["--harness=\(runsOn)", "--model=\(model.trimmingCharacters(in: .whitespaces))"]
                            if runsOn == "pi" { opts.append("--api=\(api)") }
                            if k.custom { opts.append("--base=\(base.trimmingCharacters(in: .whitespaces))") }
                        }
                        let title = k.general ? "\(Self.harnessName[runsOn] ?? "Pi") on \(k.custom ? "your service" : k.name)" : k.name
                        store.addKey(kind: kind, label: label, options: opts, title: title, key: &key) { err in busy = false; if let err { problem = err } else { close() } }
                    }
                    .keyboardShortcut(.defaultAction).disabled(!ready)
                }
            }
        }
        .onChange(of: kind) { _, _ in key = ""; problem = nil; models = nil; model = ""; listProblem = nil; if !k.custom { loadModels() } }
        .onChange(of: key) { old, new in
            // A pasted key (a jump of several characters) asks for the list at once; typing waits for Return or the button.
            if kind != "openrouter" && !k.custom && models == nil && new.count - old.count > 6 { loadModels() }
        }
        .onAppear {
            guard !snapshotList else { return }
            store.askPi { if $0 && !pi { pi = true; if models == nil { runsOn = "pi" } } }
            if models == nil && !k.custom { loadModels() }
        }
        .onDisappear { key = "" }
    }
}

struct SignInSheet: View {
    @ObservedObject var store: Store
    let close: () -> Void
    @State var link: String? = nil
    @State var problem: String? = nil
    @State var flow: Flow? = nil
    var body: some View {
        SheetFrame(title: "Sign in on this computer") {
            Text("Your browser opens the pavilion's own sign-in page. Allow Pavilion Accounts there, with your console or a passkey.")
                .font(.system(size: 13)).fixedSize(horizontal: false, vertical: true)
            Text("This computer gets a key of yours that can only see your accounts and set their order: nothing else in the pavilion.")
                .font(.system(size: 12)).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            if let link { LinkButton(title: "Open the sign-in page again", systemImage: "arrow.up.right.square") { if let url = URL(string: link) { NSWorkspace.shared.open(url) } } }
            if let problem { Text(problem).font(.system(size: 12)).foregroundStyle(Tone.bad.color).fixedSize(horizontal: false, vertical: true) }
            else if flow != nil { HStack(spacing: 8) { ProgressView().controlSize(.small); Text("Waiting for your browser…").font(.system(size: 12)).foregroundStyle(.secondary) } }
            HStack { Spacer(); Button("Cancel") { flow?.cancel(); flow = nil; close() }.keyboardShortcut(.cancelAction) }
        }
        .onAppear(perform: start)
    }
    func start() {
        guard let f = Flow(["person", "sign-in", "--app"]) else { problem = "Couldn't start the node."; return }
        f.onEvent = { e in
            switch e["t"].str {
            case "url": if let u = e["url"].str, u.hasPrefix("https://") { link = u }
            case "done": flow = nil; store.refresh(); DispatchQueue.main.asyncAfter(deadline: .now() + 0.3) { store.refreshOrder() }; close()
            case "failed": problem = e["error"].str ?? "The sign-in stopped."; flow = nil
            default: break
            }
        }
        flow = f
    }
}

// MARK: - App

struct AccountsWindow: View {
    @ObservedObject var store: Store
    @State private var sheet: SheetKind? = nil
    var body: some View {
        GeometryReader { g in
            ScrollView { Page(store: store, width: g.size.width, sheet: $sheet) }
        }
        .frame(minWidth: 380, idealWidth: 560, minHeight: 460, idealHeight: 800)
        .background(Color(nsColor: .windowBackgroundColor))
        // Setup's ticks: `--add claude-code,codex`, only providers this app knows.
        .onAppear {
            let a = CommandLine.arguments
            if let i = a.firstIndex(of: "--add"), i + 1 < a.count { let q = a[i + 1].split(separator: ",").map(String.init).filter(Words.providers.contains); if !q.isEmpty { sheet = .found(q) } }
        }
        .sheet(item: $sheet) { k in
            switch k {
            case .plan: AddPlanSheet(store: store) { sheet = nil }
            case .found(let q): AddPlanSheet(store: store, close: { sheet = nil }, queue: q)
            case .key: AddKeySheet(store: store) { sheet = nil }
            case .signIn: SignInSheet(store: store) { sheet = nil }
            }
        }
    }
}

final class AppDelegate: NSObject, NSApplicationDelegate {
    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { true }
}

@main
enum Main {
    /// `--snapshot` draws and quits before any window opens; otherwise the app.
    static func main() {
        if let i = CommandLine.arguments.firstIndex(of: "--snapshot") { MainActor.assumeIsolated { Snapshot.run(CommandLine.arguments, at: i) } }
        PavilionAccounts.main()
    }
}

struct PavilionAccounts: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) var delegate
    @StateObject private var store: Store = MainActor.assumeIsolated { let s = Store(); s.start(); return s }
    var body: some Scene {
        Window("Pavilion Accounts", id: "main") { AccountsWindow(store: store) }
            .defaultSize(width: 560, height: 800)
    }
}

// MARK: - Snapshot (for docs and checks)

@MainActor
enum Snapshot {
    /// Draws the window from fixtures (no node calls; "now" fixed to the fixtures' 2026-12-01 14:00 UTC) to a PNG.
    static func run(_ args: [String], at i: Int) -> Never {
        func arg(_ k: String) -> String? { args.firstIndex(of: k).flatMap { $0 + 1 < args.count ? args[$0 + 1] : nil } }
        guard i + 1 < args.count else { FileHandle.standardError.write(Data("--snapshot <out.png>\n".utf8)); exit(2) }
        let out = URL(fileURLWithPath: args[i + 1])
        let width = CGFloat(Double(arg("--width") ?? "560") ?? 560)
        let height = arg("--height").flatMap(Double.init).map { CGFloat($0) }
        let local = arg("--from").flatMap { FileManager.default.contents(atPath: $0) }.flatMap(J.parse)
        let order = arg("--order").flatMap { FileManager.default.contents(atPath: $0) }.flatMap(J.parse)
        let dark = args.contains("--dark")
        _ = NSApplication.shared
        let store = Store(local: local, order: order, fixed: (1_796_133_600_000, TimeZone(identifier: "UTC")!))
        if let n = arg("--note") { store.note = n }
        if let f = arg("--found") { store.found = f.split(separator: ",").map(String.init); store.ticked = Set(store.found.prefix(1)) }
        let page: AnyView
        switch arg("--sheet") {
        case "plan":
            let s = AddPlanSheet(store: store, close: {}, queue: ["claude-code", "codex"], harness: "claude-code", label: "work",
                                 lines: ["Opening browser to sign in…\n", "If the browser didn't open, visit: https://claude.com/cai/oauth/authorize?code=true&client_id=…\n\n", "Paste code here if prompted > "],
                                 links: ["https://claude.ai/oauth/authorize?code=true"], state: .running)
            page = AnyView(s)
        case "same":
            page = AnyView(AddPlanSheet(store: store, close: {}, harness: "claude-code", label: "second", lines: ["Login successful.\n"], state: .done("Signed in: Claude · second"), sameAs: "personal"))
        case "key": page = AnyView(AddKeySheet(store: store, close: {}, kind: arg("--kind") ?? "openrouter", runsOn: "pi", pi: true, model: "anthropic/claude-sonnet-4.5", label: "team-key", key: "sk-or-hidden-in-the-picture",
                                                models: [Pick(id: "anthropic/claude-sonnet-4.5", title: "Anthropic: Claude Sonnet 4.5", detail: "anthropic/claude-sonnet-4.5 · reads 1M tokens"),
                                                         Pick(id: "z-ai/glm-4.6", title: "Z.AI: GLM 4.6", detail: "z-ai/glm-4.6 · reads 200K tokens")], snapshotList: true))
        case "signin": page = AnyView(SignInSheet(store: store, close: {}, link: "https://cloudpavilion.net/oauth/authorize"))
        default: page = AnyView(Page(store: store, width: width, sheet: .constant(nil)).frame(width: width, alignment: .top))
        }
        let app = NSApplication.shared
        app.setActivationPolicy(.accessory)
        app.finishLaunching()
        let appearance = NSAppearance(named: dark ? .darkAqua : .aqua)!
        app.appearance = appearance
        // The real view in an off-screen window, so AppKit's own controls (fields, pickers, menus, switches) draw as
        // they do on screen; `--imagerenderer` uses SwiftUI's renderer with look-alikes instead.
        let sized = page.frame(width: arg("--sheet") == nil ? width : nil, height: height, alignment: .top)
            .background(Color(nsColor: .windowBackgroundColor))
            .environment(\.colorScheme, dark ? .dark : .light)
            .environment(\.snapshot, args.contains("--imagerenderer"))
        var png: Data?
        if args.contains("--imagerenderer") {
            appearance.performAsCurrentDrawingAppearance {
                let r = ImageRenderer(content: sized); r.scale = 2
                if let img = r.nsImage, let tiff = img.tiffRepresentation, let rep = NSBitmapImageRep(data: tiff) { png = rep.representation(using: .png, properties: [:]) }
            }
        } else {
            let host = NSHostingView(rootView: sized)
            host.appearance = appearance
            let fit = host.fittingSize
            let size = NSSize(width: arg("--sheet") == nil ? width : fit.width, height: height ?? fit.height)
            let win = NSWindow(contentRect: NSRect(origin: NSPoint(x: -20000, y: -20000), size: size), styleMask: [.borderless], backing: .buffered, defer: false)
            win.appearance = appearance
            win.contentView = host
            host.frame = NSRect(origin: .zero, size: size)
            win.orderFrontRegardless()
            for _ in 0..<5 { host.layoutSubtreeIfNeeded(); RunLoop.current.run(until: Date().addingTimeInterval(0.1)) }
            appearance.performAsCurrentDrawingAppearance {
                if let rep = host.bitmapImageRepForCachingDisplay(in: host.bounds) {
                    host.cacheDisplay(in: host.bounds, to: rep)
                    png = rep.representation(using: .png, properties: [:])
                }
            }
            win.orderOut(nil)
        }
        guard let png else { FileHandle.standardError.write(Data("couldn't render\n".utf8)); exit(1) }
        do { try png.write(to: out) } catch { FileHandle.standardError.write(Data("\(error)\n".utf8)); exit(1) }
        exit(0)
    }
}
