// The Storage page of Pavilion Monitor: what fills this Mac's storage for agents' computers and AI models, freeing it,
// getting more, and this Mac's disks (node/src/space.rs, docs/MACHINES.md §14c). It only runs fixed commands of
// `pavilion-node`, with ids from the list the node itself made.
import AppKit
import SwiftUI

struct StoragePage: View {
    let feed: Feed?
    let live: Bool
    /// Group ids that are open, and what is ticked to go.
    @State var open: Set<String> = StoragePage.start.open
    @State var picked: Set<String> = StoragePage.start.picked
    @State var bigger: Int? = nil

    /// What a picture of the page starts with (`--open images,models --tick <id>`); empty in the app.
    static var start: (open: Set<String>, picked: Set<String>) = ([], [])

    static let names = ["images": "Images", "computers": "Agents’ computers", "builds": "Files kept from building images", "models": "AI models", "other": "Everything else on this disk"]
    static let about = ["images": "What agents’ computers start from. One that is needed later is downloaded or built again.",
                        "computers": "Each agent’s own files while it works. The app clears these itself.",
                        "builds": "They make the next image build faster.",
                        "models": "Models that run on this Mac. You can download them again.",
                        "other": "Not made by this app, so it never offers to remove it."]
    static func color(_ id: String) -> Color {
        switch id {
        case "images": return .net
        case "computers": return Tone.ok.color
        case "builds": return Color(red: 0.55, green: 0.42, blue: 0.80)
        case "models": return Tone.warn.color
        default: return Color.secondary.opacity(0.55)
        }
    }
    static let kinds = ["usb": "USB disk", "thunderbolt": "Thunderbolt disk", "card": "Memory card", "external": "External disk", "internal": "Inside this Mac", "disk-image": "Disk file", "network": "Another computer’s folder"]
    static let symbols = ["disk-image": "doc.zipper", "network": "network", "internal": "internaldrive", "card": "sdcard"]

    var body: some View {
        let v = feed?.space ?? J(nil), st = v["storage"]
        VStack(alignment: .leading, spacing: 0) {
            HStack(alignment: .firstTextBaseline) {
                SectionTitle(title: "Storage", detail: st["path"].str)
                Button("Look again") { feed?.loadSpace() }.controlSize(.small).disabled(feed?.spaceBusy == true)
            }
            if v.isNil {
                if let why = feed?.spaceProblem { Text(why).font(.system(size: 12)).foregroundStyle(.secondary).padding(.vertical, 8).fixedSize(horizontal: false, vertical: true) }
                else {
                    HStack(spacing: 8) { if live { ProgressView().controlSize(.small) }; Text("Measuring… this takes a few seconds.").font(.system(size: 12)).foregroundStyle(.secondary) }.padding(.vertical, 8)
                }
            } else {
                if st["missing"].bool { Text("The disk with this storage isn’t connected. Work waits until it is.").font(.system(size: 12)).foregroundStyle(Tone.bad.color).padding(.vertical, 6) }
                else { used(v) }
                Hairline()
                more(v)
                Hairline()
                disks(v)
            }
        }
        .padding(.bottom, 8)
        .onAppear { if live && feed?.space == nil { feed?.loadSpace() } }
    }

    // MARK: what uses it

    func groups(_ v: J) -> [(id: String, mib: Double, items: [J], here: Bool)] {
        v["groups"].arr.map { (id: $0["id"].str ?? "", mib: $0["mib"].num ?? 0, items: $0["items"].arr, here: !$0["elsewhere"].bool) } + [(id: "other", mib: v["other_mib"].num ?? 0, items: [], here: true)]
    }

    @ViewBuilder func used(_ v: J) -> some View {
        let st = v["storage"], total = max(st["total_mib"].num ?? 1, 1), free = st["free_mib"].num ?? 0, real = st["real_free_mib"].num ?? free, all = groups(v)
        HStack(alignment: .firstTextBaseline) {
            Text("\(Fmt.mib(real)) free").font(.system(size: 20, weight: .semibold))
            Text("of \(Fmt.mib(total))").font(.system(size: 13)).foregroundStyle(.secondary)
        }
        GeometryReader { g in
            HStack(spacing: 1) {
                ForEach(all.filter { $0.here && $0.mib > 0 }, id: \.id) { x in Rectangle().fill(Self.color(x.id)).frame(width: max(g.size.width * x.mib / total - 1, 1)) }
                Spacer(minLength: 0)
            }.background(Color.secondary.opacity(0.15))
        }
        .frame(height: 8).clipShape(RoundedRectangle(cornerRadius: 2)).padding(.vertical, 8)
        .accessibilityElement().accessibilityLabel("\(Fmt.mib(total - free)) used of \(Fmt.mib(total))")
        if real < free, let i = st["image"].str {
            Text("This storage is a disk file, \((i as NSString).lastPathComponent), and the disk it is kept on is nearly full itself. That is why less is free than the file could hold.")
                .font(.system(size: 11)).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true).padding(.bottom, 6)
        }
        ForEach(all.filter { $0.mib > 0 || !$0.items.isEmpty }, id: \.id) { g in group(g, path: st["path"].str) }
        remove(v)
    }

    @ViewBuilder func group(_ g: (id: String, mib: Double, items: [J], here: Bool), path: String?) -> some View {
        let shown = open.contains(g.id)
        VStack(alignment: .leading, spacing: 4) {
            Button { if !g.items.isEmpty { if shown { open.remove(g.id) } else { open.insert(g.id) } } } label: {
                HStack(spacing: 8) {
                    Circle().fill(Self.color(g.id)).frame(width: 8, height: 8)
                    Text(Self.names[g.id] ?? g.id).font(.system(size: 13, weight: .medium))
                    if !g.items.isEmpty { Text("\(g.items.count)").font(.system(size: 12)).foregroundStyle(.secondary); Image(systemName: shown ? "chevron.down" : "chevron.right").font(.system(size: 9, weight: .semibold)).foregroundStyle(.secondary) }
                    Spacer()
                    if !g.here { Text("on another disk").font(.system(size: 11)).foregroundStyle(.secondary) }
                    Text(Fmt.mib(g.mib)).font(.system(size: 12).monospacedDigit()).foregroundStyle(.secondary)
                }.contentShape(Rectangle())
            }.buttonStyle(.plain).accessibilityHint(g.items.isEmpty ? "" : shown ? "Hides the list" : "Shows the list")
            HStack(alignment: .firstTextBaseline) {
                Text(Self.about[g.id] ?? "").font(.system(size: 11)).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                Spacer(minLength: 8)
                if g.id == "other", let path { Button("Show in Finder") { NSWorkspace.shared.open(URL(fileURLWithPath: path)) }.controlSize(.small) }
            }.padding(.leading, 16)
            if shown { ForEach(Array(g.items.enumerated()), id: \.offset) { _, x in item(x) }.padding(.leading, 16) }
        }.padding(.vertical, 6)
    }

    @ViewBuilder func item(_ x: J) -> some View {
        let id = x["id"].str, may = id != nil && !x["in_use"].bool, name = x["name"].str ?? "—"
        HStack(spacing: 8) {
            if may, let id {
                Toggle(isOn: Binding(get: { picked.contains(id) }, set: { if $0 { picked.insert(id) } else { picked.remove(id) } })) { Text(name).font(.system(size: 12)).lineLimit(1).truncationMode(.middle) }
                    .toggleStyle(.checkbox).disabled(feed?.jobs["space-free"]?.running == true).help(name)
            } else {
                Image(systemName: "lock").font(.system(size: 10)).foregroundStyle(.secondary).frame(width: 14)
                Text(name).font(.system(size: 12)).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle).help(name)
            }
            Spacer(minLength: 8)
            Text(may ? (x["again"].str == "built" ? "built on this Mac" : "can be downloaded again") : (x["why"].str ?? "in use")).font(.system(size: 11)).foregroundStyle(.secondary).lineLimit(1)
            Text(Fmt.mib(x["mib"].num)).font(.system(size: 12).monospacedDigit()).foregroundStyle(.secondary).frame(minWidth: 62, alignment: .trailing)
        }.frame(minHeight: 22)
    }

    /// Only what the last list still offers: a tick on something that came into use since then falls away.
    @ViewBuilder func remove(_ v: J) -> some View {
        let offered = v["groups"].arr.flatMap { $0["items"].arr }.filter { x in x["id"].str != nil && !x["in_use"].bool }
        let go = offered.filter { picked.contains($0["id"].str ?? "") }, mib = go.compactMap { $0["mib"].num }.reduce(0, +)
        let job = feed?.jobs["space-free"]
        VStack(alignment: .leading, spacing: 4) {
            HStack(spacing: 10) {
                Button(go.isEmpty ? "Remove…" : "Remove \(go.count)…") {
                    let built = go.filter { $0["again"].str == "built" }.compactMap { $0["name"].str }
                    let names = go.prefix(8).compactMap { $0["name"].str }.joined(separator: "\n") + (go.count > 8 ? "\nand \(go.count - 8) more" : "")
                    let note = built.isEmpty ? "They can be downloaded again." : "Built on this Mac, so they can’t be downloaded again, only built again: \(built.prefix(4).joined(separator: ", "))."
                    if confirm("Remove these for good? About \(Fmt.mib(mib))", "\(names)\n\n\(note)", "Remove") { feed?.run("space-free", ["space", "free"] + go.compactMap { $0["id"].str } + ["--yes"]); picked = [] }
                }.controlSize(.small).disabled(go.isEmpty || job?.running == true)
                Text(go.isEmpty ? (offered.isEmpty ? "Nothing here can go now." : "Open a line above and tick what can go.") : "About \(Fmt.mib(mib))").font(.system(size: 12)).foregroundStyle(.secondary)
            }
            if let job { JobOutput(job: job) }
        }.padding(.top, 4).padding(.bottom, 12)
    }

    // MARK: getting more

    @ViewBuilder func more(_ v: J) -> some View {
        let st = v["storage"], g = st["grow"], now = Int((st["total_mib"].num ?? 0) / 1024), most = g["most_gib"].int ?? 0
        let sizes = Self.sizes(now, most), size = bigger ?? sizes.first ?? 0
        Setting(title: "Get more space", state: g["ok"].bool ? "It can hold up to \(most) GiB" : (g["why"].str ?? "—"), detail: "Every agent’s computer must be stopped for this: press Pause all work first, and Resume after.", job: feed?.jobs["space-grow"] ?? feed?.jobs["storage"]) {
            if g["ok"].bool && !sizes.isEmpty {
                if live { Picker("", selection: Binding(get: { size }, set: { bigger = $0 })) { ForEach(sizes, id: \.self) { Text("\($0) GiB").tag($0) } }.labelsHidden().controlSize(.small).fixedSize() }
                Button("Make bigger…") {
                    if confirm("Make this storage \(size) GiB?", "It holds \(now) GiB now. It is disconnected for a moment, so nothing may be running on it. Your files stay as they are.", "Make bigger") { feed?.run("space-grow", ["space", "grow", String(size), "--yes"]) }
                }.controlSize(.small).disabled(feed?.jobs["space-grow"]?.running == true)
            }
            Button("Move…") { if let f = pickFolder("Use for agents’ computers") { move(f) } }.controlSize(.small).disabled(feed?.jobs["storage"]?.running == true)
        }
    }
    /// Round sizes to choose from, the most it can be last.
    static func sizes(_ now: Int, _ most: Int) -> [Int] {
        guard most > now else { return [] }
        return ([250, 300, 400, 500, 750, 1000, 1500, 2000, 4000].filter { $0 > now && $0 < most } + [most])
    }
    @MainActor func move(_ folder: String) {
        if confirm("Keep agents’ computers in \(folder)?", "Apple’s container service restarts there and gets its images again. If any agent’s computer is running, nothing is moved.", "Move") { feed?.run("storage", ["storage", folder]) }
    }

    // MARK: disks

    @ViewBuilder func disks(_ v: J) -> some View {
        SectionTitle(title: "Disks")
        ForEach(Array(v["drives"].arr.enumerated()), id: \.offset) { _, d in disk(d) }
        if let j = feed?.jobs["space-connect"] { JobOutput(job: j) }
        if let j = feed?.jobs["models-storage"] { JobOutput(job: j) }
        Text("Plug in another disk and press Look again: it shows here. Eject a disk in Finder.").font(.system(size: 11)).foregroundStyle(.secondary).padding(.top, 6)
    }

    @ViewBuilder func disk(_ d: J) -> some View {
        let kind = d["kind"].str ?? "", on = d["connected"].bool, uses = d["uses"].arr.compactMap { $0.str }, fits = d["fits"], total = d["size_mib"].num ?? 0, free = d["free_mib"].num ?? 0
        let also = d["also"].arr, places = ([d] + also).compactMap { p in p["mount"].str.map { (name: p["name"].str ?? $0, mount: $0) } }
        let words = [Self.kinds[kind] ?? "Disk", also.isEmpty ? nil : "\(places.count) parts that share this space: \(places.map(\.name).joined(separator: ", "))", d["encrypted"].bool ? "encrypted" : nil, uses.isEmpty ? nil : "used for \(uses.joined(separator: ", "))"].compactMap { $0 }.joined(separator: " · ")
        HStack(alignment: .top, spacing: 10) {
            Image(systemName: Self.symbols[kind] ?? "externaldrive").font(.system(size: 14)).foregroundStyle(on ? Color.primary : Color.secondary).frame(width: 20)
            VStack(alignment: .leading, spacing: 3) {
                HStack(alignment: .firstTextBaseline) {
                    Text((d["name"].str ?? "Disk") + (also.isEmpty ? "" : " and \(also.count) more")).font(.system(size: 13, weight: .medium)).lineLimit(1).truncationMode(.middle)
                    Spacer(minLength: 8)
                    Text(on ? "\(Fmt.mib(free)) free of \(Fmt.mib(total))" : d["locked"].bool ? "Locked" : "Not connected").font(.system(size: 12).monospacedDigit()).foregroundStyle(.secondary)
                }
                if on && total > 0 { Bar(pct: 100 - free * 100 / total, tone: Tone.used(100 - free * 100 / total)) }
                Text(words).font(.system(size: 11)).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                if uses.isEmpty, on, let why = fits["why"].str { Text(why).font(.system(size: 11)).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true) }
            }
            if !on, let id = d["id"].str {
                if d["locked"].bool { Button("Unlock…") { NSWorkspace.shared.open(URL(fileURLWithPath: "/System/Applications/Utilities/Disk Utility.app")) }.controlSize(.small).help("Opens Disk Utility, where you type its password") }
                else { Button("Connect") { feed?.run("space-connect", ["space", "connect", id]) }.controlSize(.small).disabled(feed?.jobs["space-connect"]?.running == true) }
            } else if !places.isEmpty, !d["boot"].bool, uses.isEmpty, fits["models"].bool {
                Menu("Use for") {
                    if places.count == 1 { use(places[0].name, places[0].mount, fits["vms"].bool) }
                    else { ForEach(places, id: \.mount) { p in Menu(p.name) { use(p.name, p.mount, fits["vms"].bool) } } }
                }.controlSize(.small).fixedSize()
            }
        }.padding(.vertical, 7)
    }
    @ViewBuilder func use(_ name: String, _ mount: String, _ vms: Bool) -> some View {
        if vms { Button("Agents’ computers…") { move(mount) } }
        Button("AI models…") { if confirm("Keep AI models on \(name)?", "The models already here are moved there. On a disk that isn’t APFS, a disk file is made for them.", "Move") { feed?.run("models-storage", ["models", "storage", mount, "--move", "--yes"]) } }
    }
}
