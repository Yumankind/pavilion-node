// pavilion-vmhost: the node's macOS VM runner on Apple's Virtualization framework (docs/MACHINES.md §13c).
// Our own code; Tart and similar tools were ideas only. Signed with com.apple.security.virtualization alone
// (vmhost.entitlements), and nothing else in the node needs that entitlement.
//
//   pavilion-vmhost ipsw                                       the newest macOS this Mac can run: {url, build, version, …}
//   pavilion-vmhost install --ipsw FILE --bundle DIR --disk-gib N [--cpus N --memory-mib N]
//                                                              a new VM bundle from a restore image (progress lines)
//   pavilion-vmhost run --bundle DIR --control SOCK --broker SOCK [--cpus N] [--memory-mib N] [--fresh-id] [--share NAME=DIR]
//                                                              headless; one job's VM (below)
//   pavilion-vmhost window --bundle DIR [--share NAME=DIR]…    a window, for the owner preparing an image once (folders
//                                                              shared read-only, under /Volumes/My Shared Files/NAME)
//
// `run` is how every job's VM runs:
// - **No network device.** The VM's only way out is vsock: a connection the guest opens to port 1025 is carried to
//   `--broker` (this job's broker, a Unix socket in a 0700 folder of the node's). Nothing else on the host is reachable.
// - **The node's way in:** each connection to `--control` (a Unix socket the helper makes, mode 0600) is carried to the
//   guest's port 1024 (pavilion-vmguest). Nothing else is listening.
// - **No shared folders** unless the node names one: only this Mac's Xcode, read-only, for an image made to use it
//   (`xcode_shared`, only while the node's `macos_vm.share_xcode` is on: docs/MACHINES.md §14b). **No clipboard, no USB passthrough.** A keyboard, a pointer and a display exist so the Simulator
//   draws; nobody is attached to them in `run`.
// - `--fresh-id` gives the VM a new machine identifier, so two clones of one image are two Macs.
// - It stops the VM when its standard input ends, on SIGTERM or SIGINT, or when the guest stops; it prints JSON lines:
//   {"state":"starting"}, {"state":"running"}, {"state":"stopped","why":…}.
import Foundation
import Virtualization
#if canImport(AppKit)
import AppKit
#endif

setvbuf(stdout, nil, _IOLBF, 0)
// A write to a connection the other side has closed is an error here, not the end of this program and the job's VM with
// it: the broker closes early when it refuses a call (audit of 7 Dec 2026).
signal(SIGPIPE, SIG_IGN)

func say(_ obj: [String: Any]) {
    if let d = try? JSONSerialization.data(withJSONObject: obj, options: [.sortedKeys]), let s = String(data: d, encoding: .utf8) { print(s) }
}
func fail(_ why: String, code: Int32 = 1) -> Never { say(["state": "error", "why": why]); exit(code) }

let args = CommandLine.arguments
func opt(_ k: String) -> String? { if let i = args.firstIndex(of: k), i + 1 < args.count { return args[i + 1] }; return nil }
func flag(_ k: String) -> Bool { args.contains(k) }
func intOpt(_ k: String, _ d: Int) -> Int { opt(k).flatMap { Int($0) } ?? d }
/// `--share NAME=FOLDER`, any number: folders shared read-only, under /Volumes/My Shared Files/NAME in the guest.
func shareOpts() -> [String: URL] {
    var shares: [String: URL] = [:]
    for (i, a) in args.enumerated() where a == "--share" && i + 1 < args.count {
        let kv = args[i + 1].split(separator: "=", maxSplits: 1).map(String.init)
        guard kv.count == 2, !kv[0].isEmpty, kv[0].allSatisfy({ $0.isLetter || $0.isNumber || $0 == "-" || $0 == "." }) else { fail("--share is NAME=FOLDER", code: 2) }
        shares[kv[0]] = URL(fileURLWithPath: kv[1])
    }
    return shares
}

// ---------------------------------------------------------------- Unix sockets and byte bridges

func unixAddr(_ path: String) -> sockaddr_un? {
    var a = sockaddr_un()
    a.sun_family = sa_family_t(AF_UNIX)
    let bytes = Array(path.utf8)
    guard bytes.count < MemoryLayout.size(ofValue: a.sun_path) else { return nil }
    withUnsafeMutableBytes(of: &a.sun_path) { p in for (i, b) in bytes.enumerated() { p[i] = b }; p[bytes.count] = 0 }
    return a
}
func unixListen(_ path: String) -> Int32? {
    unlink(path)
    guard var a = unixAddr(path) else { return nil }
    let fd = socket(AF_UNIX, SOCK_STREAM, 0)
    if fd < 0 { return nil }
    let old = umask(0o177) // the socket file is 0600: only the node's user
    let r = withUnsafePointer(to: &a) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) } }
    umask(old)
    if r != 0 || listen(fd, 16) != 0 { close(fd); return nil }
    return fd
}
func unixConnect(_ path: String) -> Int32? {
    guard var a = unixAddr(path) else { return nil }
    let fd = socket(AF_UNIX, SOCK_STREAM, 0)
    if fd < 0 { return nil }
    let r = withUnsafePointer(to: &a) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) } }
    if r != 0 { close(fd); return nil }
    return fd
}
/// Copies bytes both ways until both directions end. `a` belongs to a vsock connection object (closed by `done`); `b` is ours.
func bridge(_ a: Int32, _ b: Int32, done: @escaping () -> Void) {
    let group = DispatchGroup()
    func pump(_ from: Int32, _ to: Int32) {
        group.enter()
        Thread.detachNewThread {
            var buf = [UInt8](repeating: 0, count: 64 * 1024)
            while true {
                let n = read(from, &buf, buf.count)
                if n <= 0 { break }
                var off = 0
                while off < n { let w = buf.withUnsafeBytes { write(to, $0.baseAddress! + off, n - off) }; if w <= 0 { off = -1; break }; off += w }
                if off < 0 { break }
            }
            shutdown(to, SHUT_WR)
            group.leave()
        }
    }
    pump(a, b); pump(b, a)
    group.notify(queue: .global()) { close(b); done() }
}

// ---------------------------------------------------------------- the VM's configuration

struct Bundle {
    let dir: URL
    var disk: URL { dir.appendingPathComponent("Disk.img") }
    var aux: URL { dir.appendingPathComponent("AuxiliaryStorage") }
    var model: URL { dir.appendingPathComponent("HardwareModel") }
    var ident: URL { dir.appendingPathComponent("MachineIdentifier") }
}

func configuration(_ b: Bundle, cpus: Int, memoryMiB: Int, freshId: Bool, shares: [String: URL]) throws -> VZVirtualMachineConfiguration {
    let c = VZVirtualMachineConfiguration()
    let p = VZMacPlatformConfiguration()
    guard let md = try? Data(contentsOf: b.model), let model = VZMacHardwareModel(dataRepresentation: md) else { throw NSError(domain: "pavilion", code: 1, userInfo: [NSLocalizedDescriptionKey: "the bundle has no hardware model"]) }
    guard model.isSupported else { throw NSError(domain: "pavilion", code: 2, userInfo: [NSLocalizedDescriptionKey: "this Mac can't run this image's macOS"]) }
    p.hardwareModel = model
    if freshId { p.machineIdentifier = VZMacMachineIdentifier() }
    else if let idd = try? Data(contentsOf: b.ident), let id = VZMacMachineIdentifier(dataRepresentation: idd) { p.machineIdentifier = id }
    p.auxiliaryStorage = VZMacAuxiliaryStorage(url: b.aux)
    c.platform = p
    c.bootLoader = VZMacOSBootLoader()
    c.cpuCount = max(VZVirtualMachineConfiguration.minimumAllowedCPUCount, min(cpus, VZVirtualMachineConfiguration.maximumAllowedCPUCount))
    c.memorySize = max(VZVirtualMachineConfiguration.minimumAllowedMemorySize, min(UInt64(memoryMiB) << 20, VZVirtualMachineConfiguration.maximumAllowedMemorySize))
    let g = VZMacGraphicsDeviceConfiguration()
    g.displays = [VZMacGraphicsDisplayConfiguration(widthInPixels: 1920, heightInPixels: 1200, pixelsPerInch: 80)]
    c.graphicsDevices = [g]
    c.storageDevices = [VZVirtioBlockDeviceConfiguration(attachment: try VZDiskImageStorageDeviceAttachment(url: b.disk, readOnly: false))]
    c.socketDevices = [VZVirtioSocketDeviceConfiguration()]
    c.keyboards = [VZUSBKeyboardConfiguration()]
    c.pointingDevices = [VZUSBScreenCoordinatePointingDeviceConfiguration()]
    c.entropyDevices = [VZVirtioEntropyDeviceConfiguration()]
    c.memoryBalloonDevices = [VZVirtioTraditionalMemoryBalloonDeviceConfiguration()]
    c.networkDevices = [] // never: the broker over vsock is the only way out
    if !shares.isEmpty {
        // Only `window` (the owner preparing an image) shares folders, read-only, mounted by macOS in the guest.
        let fs = VZVirtioFileSystemDeviceConfiguration(tag: VZVirtioFileSystemDeviceConfiguration.macOSGuestAutomountTag)
        fs.share = VZMultipleDirectoryShare(directories: shares.mapValues { VZSharedDirectory(url: $0, readOnly: true) })
        c.directorySharingDevices = [fs]
    }
    try c.validate()
    return c
}

final class Watcher: NSObject, VZVirtualMachineDelegate, VZVirtioSocketListenerDelegate {
    let broker: String?
    var live: [ObjectIdentifier: VZVirtioSocketConnection] = [:]
    let lock = NSLock()
    init(broker: String?) { self.broker = broker }
    func guestDidStop(_ vm: VZVirtualMachine) { say(["state": "stopped", "why": "the guest shut down"]); exit(0) }
    func virtualMachine(_ vm: VZVirtualMachine, didStopWithError error: Error) { say(["state": "stopped", "why": error.localizedDescription]); exit(3) }
    // The guest's way out: only to this job's broker.
    func listener(_ listener: VZVirtioSocketListener, shouldAcceptNewConnection c: VZVirtioSocketConnection, from device: VZVirtioSocketDevice) -> Bool {
        // At most 64 connections at once: a job can't spend this Mac's threads by opening thousands (review, plausible #3).
        lock.lock(); let full = live.count >= 64; lock.unlock()
        guard !full, let path = broker, let up = unixConnect(path) else { return false }
        let k = ObjectIdentifier(c)
        lock.lock(); live[k] = c; lock.unlock()
        bridge(c.fileDescriptor, up) { [weak self] in
            guard let self else { return }
            self.lock.lock(); let conn = self.live.removeValue(forKey: k); self.lock.unlock()
            conn?.close()
        }
        return true
    }
}

func load(_ dir: String?) -> Bundle {
    guard let d = dir else { fail("--bundle is required", code: 2) }
    let b = Bundle(dir: URL(fileURLWithPath: d))
    for f in [b.disk, b.aux, b.model] where !FileManager.default.fileExists(atPath: f.path) { fail("the bundle has no \(f.lastPathComponent)") }
    return b
}

func stopOnSignals(_ vm: VZVirtualMachine, queue: DispatchQueue) -> [DispatchSourceSignal] {
    var keep: [DispatchSourceSignal] = []
    let stopNow = {
        queue.async {
            say(["state": "stopping"])
            vm.stop { _ in say(["state": "stopped", "why": "asked to stop"]); exit(0) }
            DispatchQueue.global().asyncAfter(deadline: .now() + 20) { exit(4) }
        }
    }
    for s in [SIGTERM, SIGINT] {
        signal(s, SIG_IGN)
        let src = DispatchSource.makeSignalSource(signal: s, queue: .main)
        src.setEventHandler { stopNow() }
        src.resume()
        keep.append(src)
    }
    // Standard input ending (the node went away) stops the VM too.
    Thread.detachNewThread { var b = [UInt8](repeating: 0, count: 256); while read(0, &b, b.count) > 0 {}; stopNow() }
    return keep
}

// ---------------------------------------------------------------- commands

switch args.count > 1 ? args[1] : "" {
case "ipsw":
    VZMacOSRestoreImage.fetchLatestSupported { r in
        switch r {
        case .success(let img):
            let v = img.operatingSystemVersion
            var o: [String: Any] = ["url": img.url.absoluteString, "build": img.buildVersion, "version": "\(v.majorVersion).\(v.minorVersion).\(v.patchVersion)"]
            if let req = img.mostFeaturefulSupportedConfiguration { o["min_cpus"] = req.minimumSupportedCPUCount; o["min_memory_mib"] = req.minimumSupportedMemorySize >> 20; o["supported"] = req.hardwareModel.isSupported }
            say(o); exit(0)
        case .failure(let e): fail(e.localizedDescription)
        }
    }
    dispatchMain()

case "install":
    guard let ipsw = opt("--ipsw"), let dir = opt("--bundle") else { fail("install --ipsw FILE --bundle DIR --disk-gib N", code: 2) }
    let diskGiB = intOpt("--disk-gib", 100)
    let b = Bundle(dir: URL(fileURLWithPath: dir))
    if FileManager.default.fileExists(atPath: b.disk.path) { fail("\(dir) already holds a VM; choose a new folder") }
    VZMacOSRestoreImage.load(from: URL(fileURLWithPath: ipsw)) { r in
        guard case .success(let img) = r else { if case .failure(let e) = r { fail(e.localizedDescription) }; return }
        guard let req = img.mostFeaturefulSupportedConfiguration, req.hardwareModel.isSupported else { fail("this Mac can't run that restore image") }
        DispatchQueue.main.async {
            do {
                try FileManager.default.createDirectory(at: b.dir, withIntermediateDirectories: true)
                try req.hardwareModel.dataRepresentation.write(to: b.model)
                try VZMacMachineIdentifier().dataRepresentation.write(to: b.ident)
                _ = try VZMacAuxiliaryStorage(creatingStorageAt: b.aux, hardwareModel: req.hardwareModel, options: [])
                // A sparse file: APFS gives it room only as macOS fills it, and clones of it share every unchanged block.
                FileManager.default.createFile(atPath: b.disk.path, contents: nil)
                let h = try FileHandle(forWritingTo: b.disk)
                try h.truncate(atOffset: UInt64(diskGiB) << 30)
                try h.close()
                let cpus = max(intOpt("--cpus", 4), req.minimumSupportedCPUCount)
                let mem = max(intOpt("--memory-mib", 8192), Int(req.minimumSupportedMemorySize >> 20))
                let vm = VZVirtualMachine(configuration: try configuration(b, cpus: cpus, memoryMiB: mem, freshId: false, shares: [:]))
                let inst = VZMacOSInstaller(virtualMachine: vm, restoringFromImageAt: img.url)
                var last = -1
                let t = Timer.scheduledTimer(withTimeInterval: 2, repeats: true) { _ in
                    let pct = Int(inst.progress.fractionCompleted * 100)
                    if pct != last { last = pct; say(["state": "installing", "percent": pct]) }
                }
                inst.install { r in
                    t.invalidate()
                    switch r { case .success: say(["state": "installed", "bundle": dir]); exit(0)
                    case .failure(let e): fail(e.localizedDescription) }
                }
            } catch { fail(error.localizedDescription) }
        }
    }
    dispatchMain()

case "run":
    let b = load(opt("--bundle"))
    guard let control = opt("--control"), let broker = opt("--broker") else { fail("run needs --control and --broker", code: 2) }
    let q = DispatchQueue.main
    let w = Watcher(broker: broker)
    let vm: VZVirtualMachine
    do { vm = VZVirtualMachine(configuration: try configuration(b, cpus: intOpt("--cpus", 4), memoryMiB: intOpt("--memory-mib", 8192), freshId: flag("--fresh-id"), shares: shareOpts()), queue: q) }
    catch { fail(error.localizedDescription) }
    vm.delegate = w
    let signals = stopOnSignals(vm, queue: q)
    _ = signals
    guard let lfd = unixListen(control) else { fail("couldn't listen on \(control)") }
    say(["state": "starting"])
    vm.start { r in
        switch r {
        case .failure(let e): fail(e.localizedDescription)
        case .success:
            guard let dev = vm.socketDevices.first as? VZVirtioSocketDevice else { fail("the VM has no vsock device") }
            let l = VZVirtioSocketListener()
            l.delegate = w
            dev.setSocketListener(l, forPort: 1025)
            say(["state": "running"])
            // The node's way in: each connection to the control socket becomes one to the guest program.
            Thread.detachNewThread {
                while true {
                    let fd = accept(lfd, nil, nil)
                    if fd < 0 { usleep(100_000); continue }
                    q.async {
                        dev.connect(toPort: 1024) { r in
                            switch r {
                            case .success(let conn):
                                let k = ObjectIdentifier(conn)
                                w.lock.lock(); w.live[k] = conn; w.lock.unlock()
                                bridge(conn.fileDescriptor, fd) { w.lock.lock(); let c = w.live.removeValue(forKey: k); w.lock.unlock(); c?.close() }
                            case .failure: close(fd) // the guest program isn't up yet: the node tries again
                            }
                        }
                    }
                }
            }
        }
    }
    dispatchMain()

case "window":
    #if canImport(AppKit)
    let b = load(opt("--bundle"))
    let shares = shareOpts()
    let app = NSApplication.shared
    app.setActivationPolicy(.regular)
    let vm: VZVirtualMachine
    do { vm = VZVirtualMachine(configuration: try configuration(b, cpus: intOpt("--cpus", 4), memoryMiB: intOpt("--memory-mib", 8192), freshId: false, shares: shares)) }
    catch { fail(error.localizedDescription) }
    let w = Watcher(broker: nil)
    vm.delegate = w
    let view = VZVirtualMachineView()
    view.virtualMachine = vm
    view.capturesSystemKeys = true
    let win = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 1440, height: 900), styleMask: [.titled, .closable, .resizable, .miniaturizable], backing: .buffered, defer: false)
    win.title = "Pavilion image: \(b.dir.lastPathComponent) — preparing (no network)"
    win.contentView = view
    win.center()
    win.makeKeyAndOrderFront(nil)
    let signals = stopOnSignals(vm, queue: .main)
    _ = signals
    vm.start { r in if case .failure(let e) = r { fail(e.localizedDescription) }; say(["state": "running"]) }
    app.activate(ignoringOtherApps: true)
    app.run()
    #else
    fail("window needs AppKit")
    #endif

default:
    fputs("usage: pavilion-vmhost ipsw | install --ipsw FILE --bundle DIR --disk-gib N | run --bundle DIR --control SOCK --broker SOCK [--fresh-id] | window --bundle DIR [--share NAME=DIR]…\n", stderr)
    exit(2)
}
