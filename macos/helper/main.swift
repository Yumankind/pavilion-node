// pavilion-devices: the part of Pavilion Node.app that uses Apple's frameworks for device actions
// (docs/DEVICES.md §4, node/src/devices/helper.rs).
//
// It reads ONE typed JSON request on stdin and writes ONE JSON answer on stdout, then exits. The `op` is one of a fixed
// list below; there is no generic "run this" request. Captures go to the file the node names (`out`), in the node's
// private folder. The node runs it inside the app bundle, so macOS asks for camera, microphone, screen and location
// permission once, for "Pavilion Node".
//
//   permissions                         what's granted, read without asking
//   ask {text, reason?, agent, device?, detail, presence, seconds}   Allow / Deny; Touch ID or password after Allow when presence
//   preview {kind, path?, text?, seconds}                            Cancel / Send now, sends itself after `seconds`
//   camera_snapshot {camera, max_px, out}   camera_clip {camera, seconds, out}   record_audio {seconds, out}
//   screen_capture {out}   location {accuracy_m}   play_audio {text? | path?}
//   screen_stream {fps, max_w, by, control, codec?, window?}   the screen, or one window, live: binary messages on stdout until stopped (below)
//   screen_sources                      the displays and the windows on screen a stream may show: ids, names, sizes, no pictures
//   camera_stream {camera, max_px, fps, by, minutes}   a live camera, watch only: binary messages until stopped (below)
import AppKit
import AVFoundation
import AVKit
import CoreBluetooth
import CoreImage
import CoreLocation
import Foundation
import LocalAuthentication
import ScreenCaptureKit

setvbuf(stdout, nil, _IOLBF, 0)

func emit(_ v: [String: Any]) -> Never {
    let data = (try? JSONSerialization.data(withJSONObject: v, options: [])) ?? Data("{\"ok\":false,\"error\":\"unencodable answer\"}".utf8)
    FileHandle.standardOutput.write(data)
    FileHandle.standardOutput.write(Data("\n".utf8))
    exit(0)
}
func fail(_ why: String) -> Never { emit(["ok": false, "error": why]) }

struct HelperError: Error { let why: String; init(_ w: String) { why = w } }

guard let line = readLine(strippingNewline: true), let reqData = line.data(using: .utf8),
      let req = (try? JSONSerialization.jsonObject(with: reqData)) as? [String: Any], let op = req["op"] as? String else {
    fail("expected one JSON request on stdin")
}
func str(_ k: String) -> String? { req[k] as? String }
func int(_ k: String, _ lo: Int, _ hi: Int, _ d: Int) -> Int { let n = (req[k] as? NSNumber)?.intValue ?? d; return min(max(n, lo), hi) }
/// Output files only inside the node's own folder.
func outURL() throws -> URL {
    guard let p = str("out"), p.hasPrefix("/"), p.contains("/pavilion-node/devices/"), !p.contains("/../") else { throw HelperError("out must be a file in the node's devices folder") }
    return URL(fileURLWithPath: p)
}

/* ---------- permissions ---------- */

func avStatus(_ m: AVMediaType) -> String {
    switch AVCaptureDevice.authorizationStatus(for: m) { case .authorized: return "granted"; case .denied: return "denied"; case .restricted: return "restricted"; default: return "not asked yet" }
}
func permissions() -> [String: Any] {
    let loc: String
    switch CLLocationManager().authorizationStatus { case .authorizedAlways, .authorized: loc = "granted"; case .denied: loc = "denied"; case .restricted: loc = "restricted"; default: loc = "not asked yet" }
    let bt: String
    switch CBManager.authorization { case .allowedAlways: bt = "granted"; case .denied: bt = "denied"; case .restricted: bt = "restricted"; default: bt = "not asked yet" }
    return ["camera": avStatus(.video), "microphone": avStatus(.audio), "screen": CGPreflightScreenCaptureAccess() ? "granted" : "not granted",
            "location": loc, "bluetooth": bt, "local network": "asked by macOS on the first scan (not readable)",
            "bundle": Bundle.main.bundleIdentifier ?? "none (not inside Pavilion Node.app)"]
}

func needAccess(_ m: AVMediaType, _ name: String, _ pane: String) async throws {
    switch AVCaptureDevice.authorizationStatus(for: m) {
    case .authorized: return
    case .notDetermined:
        if await AVCaptureDevice.requestAccess(for: m) { return }
        throw HelperError("\(name) permission was declined for Pavilion Node")
    default: throw HelperError("\(name) permission is off for Pavilion Node: System Settings › Privacy & Security › \(pane)")
    }
}

/* ---------- the person: ask, presence, preview ---------- */

@MainActor func bringForward() { NSApp.setActivationPolicy(.accessory); NSApp.activate(ignoringOtherApps: true) }

@MainActor func askWindow(seconds: Int) -> String {
    bringForward()
    let a = NSAlert()
    a.alertStyle = .warning
    a.messageText = str("text") ?? "An agent is asking to use this computer"
    var info = str("detail") ?? ""
    if let d = str("device") { info += "\n\nDevice: \(d)" }
    if let r = str("reason"), !r.isEmpty { info += "\n\nThe agent (\(str("agent") ?? "?")) says: “\(r)”" }
    if req["presence"] as? Bool == true { info += "\n\nAllow asks for Touch ID or your password." }
    info += "\n\nThis question closes by itself in \(seconds / 60 > 0 ? "\(seconds / 60) min " : "")\(seconds % 60) s."
    a.informativeText = info
    a.addButton(withTitle: "Deny")   // the default (Return) is the safe answer
    a.addButton(withTitle: "Allow")
    a.window.level = .floating
    var timedOut = false
    let t = Timer(timeInterval: TimeInterval(seconds), repeats: false) { _ in timedOut = true; NSApp.abortModal() }
    RunLoop.main.add(t, forMode: .modalPanel)
    let r = a.runModal()
    t.invalidate()
    if timedOut { return "timeout" }
    return r == .alertSecondButtonReturn ? "allow" : "deny"
}

func presence(_ reason: String) async -> Bool {
    let ctx = LAContext()
    var err: NSError?
    guard ctx.canEvaluatePolicy(.deviceOwnerAuthentication, error: &err) else { return false }
    return (try? await ctx.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason)) ?? false
}

final class PreviewController: NSObject {
    var left: Int
    let label = NSTextField(labelWithString: "")
    var timer: Timer?
    var player: AVPlayer?
    init(seconds: Int) { left = seconds }
    @objc func cancel() { NSApp.stopModal(withCode: .cancel) }
    @objc func send() { NSApp.stopModal(withCode: .OK) }
    func tick() { left -= 1; label.stringValue = "Sending in \(max(left, 0)) s"; if left <= 0 { send() } }
}

@MainActor func previewWindow() throws -> Bool {
    bringForward()
    let seconds = int("seconds", 1, 30, 3)
    let kind = str("kind") ?? "text"
    let c = PreviewController(seconds: seconds)
    let w = NSPanel(contentRect: NSRect(x: 0, y: 0, width: 560, height: 470), styleMask: [.titled], backing: .buffered, defer: false)
    w.title = "Pavilion Node: about to send"
    w.level = .floating
    let v = NSView(frame: w.contentRect(forFrameRect: w.frame))
    w.contentView = v
    let media = NSRect(x: 20, y: 70, width: 520, height: 380)
    switch kind {
    case "image":
        guard let p = str("path"), let img = NSImage(contentsOfFile: p) else { throw HelperError("no image to show") }
        let iv = NSImageView(frame: media); iv.image = img; iv.imageScaling = .scaleProportionallyUpOrDown; v.addSubview(iv)
    case "video", "audio":
        guard let p = str("path") else { throw HelperError("nothing to play") }
        let pv = AVPlayerView(frame: media); let player = AVPlayer(url: URL(fileURLWithPath: p)); pv.player = player; c.player = player; v.addSubview(pv); player.play()
        if kind == "audio" { let l = NSTextField(labelWithString: "Recording from the microphone (playing now)"); l.frame = NSRect(x: 20, y: 420, width: 520, height: 20); v.addSubview(l) }
    default:
        let l = NSTextField(wrappingLabelWithString: str("text") ?? ""); l.frame = media; l.font = .systemFont(ofSize: 16); v.addSubview(l)
    }
    c.label.frame = NSRect(x: 20, y: 24, width: 260, height: 22)
    c.label.stringValue = "Sending in \(seconds) s"
    v.addSubview(c.label)
    let cancel = NSButton(title: "Cancel", target: c, action: #selector(PreviewController.cancel)); cancel.frame = NSRect(x: 330, y: 16, width: 100, height: 32); cancel.keyEquivalent = "\u{1b}"
    let send = NSButton(title: "Send now", target: c, action: #selector(PreviewController.send)); send.frame = NSRect(x: 440, y: 16, width: 100, height: 32)
    v.addSubview(cancel); v.addSubview(send)
    w.center()
    let t = Timer(timeInterval: 1, repeats: true) { _ in c.tick() }
    RunLoop.main.add(t, forMode: .modalPanel)
    let r = NSApp.runModal(for: w)
    t.invalidate(); c.player?.pause(); w.orderOut(nil)
    return r == .OK
}

/* ---------- capture ---------- */

func pickCamera(_ which: String) throws -> AVCaptureDevice {
    let s = AVCaptureDevice.DiscoverySession(deviceTypes: [.builtInWideAngleCamera, .external, .continuityCamera], mediaType: .video, position: .unspecified)
    let all = s.devices
    if all.isEmpty { throw HelperError("this Mac has no camera") }
    switch which {
    case "front":
        return all.first(where: { $0.deviceType == .builtInWideAngleCamera }) ?? AVCaptureDevice.default(for: .video) ?? all[0]
    case "back":
        if let d = all.first(where: { $0.deviceType == .continuityCamera || $0.position == .back }) { return d }
        throw HelperError("this Mac has no back camera (an iPhone as Continuity Camera would be one)")
    default:
        if let d = all.first(where: { $0.uniqueID == which || $0.localizedName == which }) { return d }
        throw HelperError("no camera named \(which); this Mac has: \(all.map { $0.localizedName }.joined(separator: ", "))")
    }
}

final class PhotoGrab: NSObject, AVCapturePhotoCaptureDelegate {
    var cont: CheckedContinuation<Data, Error>?
    func photoOutput(_ o: AVCapturePhotoOutput, didFinishProcessingPhoto p: AVCapturePhoto, error: Error?) {
        if let e = error { cont?.resume(throwing: e) } else if let d = p.fileDataRepresentation() { cont?.resume(returning: d) } else { cont?.resume(throwing: HelperError("the camera gave no picture")) }
        cont = nil
    }
}

func jpeg(_ data: Data, maxPx: Int, to url: URL) throws {
    guard let src = CGImageSourceCreateWithData(data as CFData, nil) else { throw HelperError("couldn't read the photo") }
    let opts: [CFString: Any] = [kCGImageSourceCreateThumbnailFromImageAlways: true, kCGImageSourceThumbnailMaxPixelSize: maxPx, kCGImageSourceCreateThumbnailWithTransform: true]
    guard let img = CGImageSourceCreateThumbnailAtIndex(src, 0, opts as CFDictionary),
          let dst = CGImageDestinationCreateWithURL(url as CFURL, "public.jpeg" as CFString, 1, nil) else { throw HelperError("couldn't scale the photo") }
    // A fresh image: no EXIF, no location, nothing but pixels.
    CGImageDestinationAddImage(dst, img, [kCGImageDestinationLossyCompressionQuality: 0.85] as CFDictionary)
    if !CGImageDestinationFinalize(dst) { throw HelperError("couldn't write the photo") }
}

func snapshot() async throws -> [String: Any] {
    try await needAccess(.video, "Camera", "Camera")
    let dev = try pickCamera(str("camera") ?? "front")
    let session = AVCaptureSession()
    session.sessionPreset = .photo
    let input = try AVCaptureDeviceInput(device: dev)
    let output = AVCapturePhotoOutput()
    guard session.canAddInput(input), session.canAddOutput(output) else { throw HelperError("the camera can't take photos right now") }
    session.addInput(input); session.addOutput(output)
    session.startRunning()
    defer { session.stopRunning() }
    try await Task.sleep(nanoseconds: 1_200_000_000) // exposure and white balance settle
    let grab = PhotoGrab()
    let data: Data = try await withCheckedThrowingContinuation { cont in
        grab.cont = cont
        output.capturePhoto(with: AVCapturePhotoSettings(format: [AVVideoCodecKey: AVVideoCodecType.jpeg]), delegate: grab)
    }
    try jpeg(data, maxPx: int("max_px", 256, 4096, 2048), to: try outURL())
    return ["camera": dev.localizedName]
}

final class ClipGrab: NSObject, AVCaptureFileOutputRecordingDelegate {
    var cont: CheckedContinuation<Void, Error>?
    func fileOutput(_ o: AVCaptureFileOutput, didFinishRecordingTo u: URL, from c: [AVCaptureConnection], error: Error?) {
        // Stopping at the maximum duration also reports an "error" whose recording is complete.
        if let e = error as NSError?, (e.userInfo[AVErrorRecordingSuccessfullyFinishedKey] as? Bool) != true { cont?.resume(throwing: e) } else { cont?.resume() }
        cont = nil
    }
}

func clip() async throws -> [String: Any] {
    try await needAccess(.video, "Camera", "Camera")
    let dev = try pickCamera(str("camera") ?? "front")
    let seconds = int("seconds", 1, 30, 5)
    let session = AVCaptureSession()
    session.sessionPreset = .high
    let input = try AVCaptureDeviceInput(device: dev)
    let output = AVCaptureMovieFileOutput()
    guard session.canAddInput(input), session.canAddOutput(output) else { throw HelperError("the camera can't record right now") }
    session.addInput(input); session.addOutput(output)
    output.maxRecordedDuration = CMTime(seconds: Double(seconds), preferredTimescale: 600)
    session.startRunning()
    defer { session.stopRunning() }
    try await Task.sleep(nanoseconds: 800_000_000)
    let out = try outURL()
    let mov = out.deletingPathExtension().appendingPathExtension("mov")
    try? FileManager.default.removeItem(at: mov)
    let grab = ClipGrab()
    try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
        grab.cont = cont
        output.startRecording(to: mov, recordingDelegate: grab)
    }
    defer { try? FileManager.default.removeItem(at: mov) }
    let asset = AVURLAsset(url: mov)
    guard let ex = AVAssetExportSession(asset: asset, presetName: AVAssetExportPreset1280x720) else { throw HelperError("can't convert the clip") }
    ex.outputURL = out; ex.outputFileType = .mp4; ex.shouldOptimizeForNetworkUse = true
    ex.metadataItemFilter = .forSharing() // no location or device details in the file
    await withCheckedContinuation { (c: CheckedContinuation<Void, Never>) in ex.exportAsynchronously { c.resume() } }
    if ex.status != .completed { throw HelperError("converting the clip failed: \(ex.error?.localizedDescription ?? "?")") }
    return ["camera": dev.localizedName, "seconds": seconds]
}

func recordAudio() async throws -> [String: Any] {
    try await needAccess(.audio, "Microphone", "Microphone")
    let seconds = int("seconds", 1, 60, 5)
    let settings: [String: Any] = [AVFormatIDKey: kAudioFormatMPEG4AAC, AVSampleRateKey: 44100, AVNumberOfChannelsKey: 1, AVEncoderBitRateKey: 96000]
    let rec = try AVAudioRecorder(url: try outURL(), settings: settings)
    guard rec.record(forDuration: TimeInterval(seconds)) else { throw HelperError("the microphone didn't start") }
    try await Task.sleep(nanoseconds: UInt64(seconds) * 1_000_000_000 + 400_000_000)
    rec.stop()
    return ["seconds": seconds]
}

func screenshot() async throws -> [String: Any] {
    if !CGPreflightScreenCaptureAccess() {
        _ = CGRequestScreenCaptureAccess()
        throw HelperError("Screen Recording isn't allowed for Pavilion Node yet: System Settings › Privacy & Security › Screen & System Audio Recording")
    }
    let content = try await SCShareableContent.excludingDesktopWindows(false, onScreenWindowsOnly: true)
    let mainID = CGMainDisplayID()
    guard let display = content.displays.first(where: { $0.displayID == mainID }) ?? content.displays.first else { throw HelperError("no display") }
    let filter = SCContentFilter(display: display, excludingWindows: [])
    let cfg = SCStreamConfiguration()
    let scale = Int(filter.pointPixelScale)
    cfg.width = display.width * max(scale, 1); cfg.height = display.height * max(scale, 1); cfg.showsCursor = false
    let img = try await SCScreenshotManager.captureImage(contentFilter: filter, configuration: cfg)
    guard let dst = CGImageDestinationCreateWithURL(try outURL() as CFURL, "public.png" as CFString, 1, nil) else { throw HelperError("can't write the screenshot") }
    CGImageDestinationAddImage(dst, img, nil)
    if !CGImageDestinationFinalize(dst) { throw HelperError("can't write the screenshot") }
    return ["width": img.width, "height": img.height]
}

final class Locator: NSObject, CLLocationManagerDelegate {
    let m = CLLocationManager()
    var authCont: CheckedContinuation<Void, Never>?
    var locCont: CheckedContinuation<CLLocation, Error>?
    override init() { super.init(); m.delegate = self }
    func locationManagerDidChangeAuthorization(_ m: CLLocationManager) { if m.authorizationStatus != .notDetermined { authCont?.resume(); authCont = nil } }
    func locationManager(_ m: CLLocationManager, didUpdateLocations l: [CLLocation]) { if let x = l.last { locCont?.resume(returning: x); locCont = nil } }
    func locationManager(_ m: CLLocationManager, didFailWithError e: Error) { locCont?.resume(throwing: e); locCont = nil }
}

@MainActor func location() async throws -> [String: Any] {
    let l = Locator()
    if l.m.authorizationStatus == .notDetermined {
        await withCheckedContinuation { (c: CheckedContinuation<Void, Never>) in l.authCont = c; l.m.requestWhenInUseAuthorization() }
    }
    switch l.m.authorizationStatus {
    case .authorizedAlways, .authorized: break
    default: throw HelperError("Location isn't allowed for Pavilion Node: System Settings › Privacy & Security › Location Services")
    }
    l.m.desiredAccuracy = Double(int("accuracy_m", 10, 100000, 1000)) >= 1000 ? kCLLocationAccuracyKilometer : kCLLocationAccuracyHundredMeters
    let loc = try await withCheckedThrowingContinuation { (c: CheckedContinuation<CLLocation, Error>) in l.locCont = c; l.m.requestLocation() }
    return ["lat": loc.coordinate.latitude, "lon": loc.coordinate.longitude, "accuracy_m": loc.horizontalAccuracy]
}

final class Speaker: NSObject, AVSpeechSynthesizerDelegate, AVAudioPlayerDelegate {
    var cont: CheckedContinuation<Void, Never>?
    func speechSynthesizer(_ s: AVSpeechSynthesizer, didFinish u: AVSpeechUtterance) { cont?.resume(); cont = nil }
    func audioPlayerDidFinishPlaying(_ p: AVAudioPlayer, successfully f: Bool) { cont?.resume(); cont = nil }
}

@MainActor func play() async throws -> [String: Any] {
    let sp = Speaker()
    if let t = str("text") {
        let synth = AVSpeechSynthesizer(); synth.delegate = sp
        await withCheckedContinuation { (c: CheckedContinuation<Void, Never>) in sp.cont = c; synth.speak(AVSpeechUtterance(string: String(t.prefix(500)))) }
        return ["done": true]
    }
    guard let p = str("path"), p.contains("/pavilion-node/devices/") else { throw HelperError("nothing to play") }
    let player = try AVAudioPlayer(contentsOf: URL(fileURLWithPath: p)); player.delegate = sp
    if player.duration > 120 { throw HelperError("the sound is longer than 2 minutes") }
    await withCheckedContinuation { (c: CheckedContinuation<Void, Never>) in sp.cont = c; if !player.play() { sp.cont?.resume(); sp.cont = nil } }
    return ["done": true]
}

/* ---------- the screen, live (docs/STREAMS.md step 4) ---------- */
// screen_stream runs until stdin closes (the node ended the stream), or the person at the Mac clicks Stop in the menu
// bar. On stdout, length-prefixed messages (a 4-byte big-endian length, then a kind byte and its body):
//   "R" {"w","h","control","codecs"} as JSON: capturing    "F" W u16, H u16, then W*H RGB bytes: a frame that changed
//   "V" one H.264 access unit (step 7; its layout is in h264.swift), sent instead of "F" while the stream is on H.264
//   "C" UTF-8: what's on the clipboard (asked with `c`, control only)    "E" UTF-8: why it ended
// ScreenCaptureKit gives a frame only when something on the screen changed, so a still screen sends nothing. On stdin,
// the node's checked input lines, the same as pavilion-screen's (node/src/stream.rs `input_lines`), plus `k` (the last
// frame again: a key frame on H.264), `h264` and `tiles` (the node switches when a viewer who can't decode H.264
// comes or goes; the request's `"codec":"h264"` is where it starts). "R" says `"codecs":["h264"]` only when
// VideoToolbox gave an encoder; without one every frame goes as "F". Input is done only when the ceiling's
// `screen: control: on` let the node ask for it (`control`), and macOS allows Accessibility for Pavilion Node.

//
// A stream of one window (`window`: its id from `screen_sources`, docs/STREAMS.md §2b) captures that window alone, before
// anything is drawn over it, so it shows even when covered. Its pictures follow its size; when it closes, "E" says so.
// Input maps onto where the window is now, and brings it to the front first (a click lands on whatever is on top).

let outQ = DispatchQueue(label: "pavilion.out")
func sendMsg(_ kind: Character, _ body: Data) {
    var d = Data(capacity: body.count + 5)
    let len = UInt32(body.count + 1)
    d.append(contentsOf: [UInt8(len >> 24), UInt8((len >> 16) & 0xff), UInt8((len >> 8) & 0xff), UInt8(len & 0xff), kind.asciiValue!])
    d.append(body)
    outQ.sync { do { try FileHandle.standardOutput.write(contentsOf: d) } catch { exit(0) } } // the node is gone
}
func endLive(_ why: String) -> Never { sendMsg("E", Data(why.utf8)); exit(0) }

final class Live: NSObject, SCStreamOutput, SCStreamDelegate {
    /// Frames, the encoder and the node's `k`, `h264` and `tiles` all run on this one queue, in order.
    let q = DispatchQueue(label: "pavilion.frames")
    let fps: Int, t0 = ProcessInfo.processInfo.systemUptime
    var h264: Bool, enc: H264?, noEncoder = false
    var last: Data?            // tiles: the last frame as RGB, sent again on `k`
    var windowID: CGWindowID?  // a stream of one window: when its capture stops because it closed, "E" says so
    var lastPB: CVPixelBuffer? // the last frame as captured (one buffer held), for a key frame or tiles on a switch
    /// Nothing is sent before "R": capture starts first, and its first frames would reach the node before it knows
    /// the helper started (found 30 Nov: "the screen helper said something else first").
    var ready = false
    init(fps: Int, h264: Bool) { self.fps = fps; self.h264 = h264 }
    func stream(_ s: SCStream, didOutputSampleBuffer sb: CMSampleBuffer, of type: SCStreamOutputType) {
        guard type == .screen,
              let atts = CMSampleBufferGetSampleAttachmentsArray(sb, createIfNecessary: false) as? [[SCStreamFrameInfo: Any]],
              let raw = atts.first?[.status] as? Int, SCFrameStatus(rawValue: raw) == .complete,
              let pb = CMSampleBufferGetImageBuffer(sb) else { return }
        lastPB = pb
        if !ready { return }
        if h264 && video(pb, key: false) { return }
        guard let body = rgb(pb) else { return }
        last = body
        sendMsg("F", body)
    }
    /// A frame as "F" wants it: W u16, H u16, then RGB.
    func rgb(_ pb: CVPixelBuffer) -> Data? {
        CVPixelBufferLockBaseAddress(pb, .readOnly); defer { CVPixelBufferUnlockBaseAddress(pb, .readOnly) }
        let w = CVPixelBufferGetWidth(pb), h = CVPixelBufferGetHeight(pb), row = CVPixelBufferGetBytesPerRow(pb)
        guard w > 0, h > 0, w <= 4096, h <= 4096, let base = CVPixelBufferGetBaseAddress(pb) else { return nil }
        var body = Data(count: 4 + w * h * 3)
        body.withUnsafeMutableBytes { (o: UnsafeMutableRawBufferPointer) in
            let p = o.bindMemory(to: UInt8.self).baseAddress!
            p[0] = UInt8(w >> 8); p[1] = UInt8(w & 0xff); p[2] = UInt8(h >> 8); p[3] = UInt8(h & 0xff)
            let src = base.assumingMemoryBound(to: UInt8.self)
            var j = 4
            for y in 0..<h { let r = src + y * row; for x in 0..<w { let q = r + x * 4; p[j] = q[2]; p[j + 1] = q[1]; p[j + 2] = q[0]; j += 3 } } // BGRA → RGB
        }
        return body
    }
    /// A frame to the encoder (a new one, and a key frame, after a size change or a broken session); false when
    /// VideoToolbox gives none, and then the frame goes as tiles.
    func video(_ pb: CVPixelBuffer, key: Bool) -> Bool {
        let w = CVPixelBufferGetWidth(pb), h = CVPixelBufferGetHeight(pb)
        var force = key
        if !noEncoder, enc == nil || enc!.broken || enc!.w != w || enc!.h != h {
            enc = H264(w: w, h: h, fps: fps) { sendMsg("V", $0) }; force = true
            if enc == nil { noEncoder = true }
        }
        guard let e = enc, !noEncoder else { return false }
        e.encode(pb, ms: Int((ProcessInfo.processInfo.systemUptime - t0) * 1000), key: force)
        return true
    }
    /// `k`: the last frame again, as a key frame on H.264, else as tiles.
    func again() { q.async { [self] in resend() } }
    private func resend() {
        if h264, let pb = lastPB, video(pb, key: true) { return }
        if last == nil, let pb = lastPB { last = rgb(pb) }
        if let b = last { sendMsg("F", b) }
    }
    /// `h264` or `tiles` from the node: the next frames in that form, starting with the last one again.
    func setCodec(_ on: Bool) {
        q.async { [self] in
            if on == h264 { return }
            h264 = on
            if on { last = nil } else { enc = nil } // tiles kept from before would be stale by then
            resend()
        }
    }
    func stream(_ s: SCStream, didStopWithError e: Error) {
        if let id = windowID, WindowWatch.bounds(id) == nil { endLive("the window was closed") }
        endLive("the capture stopped: \(e.localizedDescription)")
    }
}

/// Where the picture is on the real screen: the display's or the window's frame in points, and the picture's size in
/// pixels. A window's moves and resizes as they happen (`WindowWatch`).
final class Area {
    private let lock = NSLock()
    private var frame: CGRect, w: Double, h: Double
    init(_ frame: CGRect, w: Int, h: Int) { self.frame = frame; self.w = Double(w); self.h = Double(h) }
    func now() -> (CGRect, Double, Double) { lock.lock(); defer { lock.unlock() }; return (frame, w, h) }
    func set(frame f: CGRect? = nil, w nw: Int? = nil, h nh: Int? = nil) {
        lock.lock(); defer { lock.unlock() }
        if let f { frame = f }; if let nw { w = Double(nw) }; if let nh { h = Double(nh) }
    }
}

/// Mouse and keys on the real screen, from checked lines. The picture's pixels map onto the display's or the window's
/// points; `front` brings a watched window forward before a click, a scroll or a key.
final class Hands {
    let area: Area, front: () -> Void
    var flags: CGEventFlags = [], down: Set<Int> = [], pos = CGPoint.zero
    let src = CGEventSource(stateID: .hidSystemState)
    init(area: Area, front: @escaping () -> Void = {}) { self.area = area; self.front = front; let (f, _, _) = area.now(); pos = CGPoint(x: f.midX, y: f.midY) }
    static let ansi: [Character: CGKeyCode] = ["a": 0, "s": 1, "d": 2, "f": 3, "h": 4, "g": 5, "z": 6, "x": 7, "c": 8, "v": 9, "b": 11, "q": 12, "w": 13, "e": 14, "r": 15,
        "y": 16, "t": 17, "1": 18, "2": 19, "3": 20, "4": 21, "6": 22, "5": 23, "=": 24, "9": 25, "7": 26, "-": 27, "8": 28, "0": 29, "]": 30, "o": 31, "u": 32, "[": 33,
        "i": 34, "p": 35, "l": 37, "j": 38, "'": 39, "k": 40, ";": 41, "\\": 42, ",": 43, "/": 44, "n": 45, "m": 46, ".": 47, "`": 50, " ": 49]
    static let named: [Int: CGKeyCode] = [0xff08: 51, 0xff09: 48, 0xff0d: 36, 0xff1b: 53, 0xff50: 115, 0xff51: 123, 0xff52: 126, 0xff53: 124, 0xff54: 125,
        0xff55: 116, 0xff56: 121, 0xff57: 119, 0xffff: 117, 0xffbe: 122, 0xffbf: 120, 0xffc0: 99, 0xffc1: 118, 0xffc2: 96, 0xffc3: 97, 0xffc4: 98, 0xffc5: 100,
        0xffc6: 101, 0xffc7: 109, 0xffc8: 103, 0xffc9: 111]
    static func flag(_ k: Int) -> CGEventFlags? {
        switch k { case 0xffe1, 0xffe2: return .maskShift; case 0xffe3, 0xffe4: return .maskControl; case 0xffe9, 0xffea: return .maskAlternate
        case 0xffe7, 0xffe8, 0xffeb, 0xffec: return .maskCommand; default: return nil }
    }
    func post(_ e: CGEvent?) { guard let e else { return }; e.flags = flags; e.setIntegerValueField(.eventSourceUserData, value: ourMark); e.post(tap: .cghidEventTap) }
    func mouse(_ t: CGEventType, _ b: CGMouseButton) { post(CGEvent(mouseEventSource: src, mouseType: t, mouseCursorPosition: pos, mouseButton: b)) }
    static func button(_ n: Int) -> (CGMouseButton, CGEventType, CGEventType, CGEventType) {
        switch n { case 3: return (.right, .rightMouseDown, .rightMouseUp, .rightMouseDragged); case 2: return (.center, .otherMouseDown, .otherMouseUp, .otherMouseDragged)
        default: return (.left, .leftMouseDown, .leftMouseUp, .leftMouseDragged) }
    }
    func key(_ code: CGKeyCode, unicode: String? = nil) {
        for d in [true, false] {
            let e = CGEvent(keyboardEventSource: src, virtualKey: code, keyDown: d)
            if let u = unicode { let cs = Array(u.utf16); e?.keyboardSetUnicodeString(stringLength: cs.count, unicodeString: cs) }
            post(e)
        }
    }
    func line(_ l: String) {
        let p = l.split(separator: " ").map(String.init), n = p.count > 1 ? Int(p[1]) ?? 0 : 0
        switch p.first ?? "" {
        case "m" where p.count == 3:
            guard let x = Double(p[1]), let y = Double(p[2]) else { return }
            let (frame, w, h) = area.now()
            pos = CGPoint(x: frame.minX + x * frame.width / w, y: frame.minY + y * frame.height / h)
            if let b = down.first { let (btn, _, _, drag) = Hands.button(b); mouse(drag, btn) } else { mouse(.mouseMoved, .left) }
        case "d": front(); let (btn, dn, _, _) = Hands.button(n); down.insert(n); mouse(dn, btn)
        case "u": let (btn, _, up, _) = Hands.button(n); down.remove(n); mouse(up, btn)
        case "w", "h":
            front()
            let e = CGEvent(scrollWheelEvent2Source: src, units: .line, wheelCount: 2, wheel1: p[0] == "w" ? Int32(-n) : 0, wheel2: p[0] == "h" ? Int32(-n) : 0, wheel3: 0)
            e?.location = pos; post(e)
        case "kd": if let f = Hands.flag(n) { flags.insert(f) }
        case "ku": if let f = Hands.flag(n) { flags.remove(f) }
        case "t":
            front()
            if let code = Hands.named[n] { key(code); return }
            let cp = n >= 0x0100_0100 ? n - 0x0100_0000 : n
            guard let sc = Unicode.Scalar(UInt32(cp)) else { return }
            let ch = Character(sc)
            // With Command, Control or Option held, a shortcut needs the key itself; otherwise the character is typed.
            if !flags.intersection([.maskCommand, .maskControl, .maskAlternate]).isEmpty, let code = Hands.ansi[Character(ch.lowercased())] { key(code) }
            else { key(0, unicode: String(ch)) }
        case "r":
            for b in down { let (btn, _, up, _) = Hands.button(b); mouse(up, btn) }
            down.removeAll(); flags = []
        default: return
        }
    }
}

/// The window a stream shows: where it is now, checked twice a second. It ends the stream when the window closes, and
/// a new size goes to the capture (the picture keeps the window's shape) and to the input's mapping.
final class WindowWatch {
    let id: CGWindowID, pid: pid_t, area: Area
    private var lastFront = 0.0
    init(id: CGWindowID, pid: pid_t, area: Area) { self.id = id; self.pid = pid; self.area = area }
    /// Its bounds now (points, top-left origin, as CGEvent takes them), or nil once it's gone.
    static func bounds(_ id: CGWindowID) -> CGRect? {
        guard let l = CGWindowListCopyWindowInfo(.optionIncludingWindow, id) as? [[String: Any]],
              let d = l.first(where: { ($0[kCGWindowNumber as String] as? NSNumber)?.uint32Value == id }),
              let b = d[kCGWindowBounds as String] as? NSDictionary, let r = CGRect(dictionaryRepresentation: b as CFDictionary) else { return nil }
        return r
    }
    func watch(_ s: SCStream, _ cfg: SCStreamConfiguration, size: @escaping (CGSize) -> (Int, Int)) {
        Task {
            while true {
                try? await Task.sleep(nanoseconds: 500_000_000)
                guard let b = WindowWatch.bounds(id) else { endLive("the window was closed") }
                let (was, _, _) = area.now()
                area.set(frame: b)
                if abs(b.width - was.width) >= 1 || abs(b.height - was.height) >= 1 {
                    let (w, h) = size(b.size)
                    if w != cfg.width || h != cfg.height {
                        cfg.width = w; cfg.height = h
                        if (try? await s.updateConfiguration(cfg)) != nil { area.set(w: w, h: h) }
                    }
                }
            }
        }
    }
    /// The window to the front before input reaches it: its app active, and this window raised (Accessibility, which
    /// control needs anyway), at most once a second.
    func front() {
        let t = ProcessInfo.processInfo.systemUptime
        if t - lastFront < 1 { return }
        lastFront = t
        NSRunningApplication(processIdentifier: pid)?.activate()
        let (f, _, _) = area.now()
        let app = AXUIElementCreateApplication(pid)
        var v: CFTypeRef?
        guard AXUIElementCopyAttributeValue(app, kAXWindowsAttribute as CFString, &v) == .success, let wins = v as? [AXUIElement] else { return }
        for w in wins {
            var p: CFTypeRef?, z: CFTypeRef?
            var pt = CGPoint.zero, sz = CGSize.zero
            guard AXUIElementCopyAttributeValue(w, kAXPositionAttribute as CFString, &p) == .success, AXUIElementCopyAttributeValue(w, kAXSizeAttribute as CFString, &z) == .success,
                  let pv = p, let zv = z, CFGetTypeID(pv) == AXValueGetTypeID(), CFGetTypeID(zv) == AXValueGetTypeID(),
                  AXValueGetValue(pv as! AXValue, .cgPoint, &pt), AXValueGetValue(zv as! AXValue, .cgSize, &sz) else { continue }
            if abs(pt.x - f.minX) < 2 && abs(pt.y - f.minY) < 2 && abs(sz.width - f.width) < 2 && abs(sz.height - f.height) < 2 {
                AXUIElementPerformAction(w, kAXRaiseAction as CFString); return
            }
        }
    }
}

/// A window a stream may show: an app's ordinary window (layer 0) of some size, not this helper's own.
func pickable(_ w: SCWindow) -> Bool {
    guard let app = w.owningApplication, app.processID != ProcessInfo.processInfo.processIdentifier else { return false }
    return w.windowLayer == 0 && w.frame.width >= 40 && w.frame.height >= 40
}

/// The sources a stream may show (docs/STREAMS.md §2b): each display, and each window on screen, front to back. Names
/// and sizes only, never a picture; a title is cut at 120 characters. Never asks for Screen Recording (the stream does).
func screenSources() async throws -> [String: Any] {
    if !CGPreflightScreenCaptureAccess() { throw HelperError("Screen Recording isn't allowed for Pavilion Node yet: System Settings › Privacy & Security › Screen & System Audio Recording") }
    let content = try await SCShareableContent.excludingDesktopWindows(true, onScreenWindowsOnly: true)
    var order: [CGWindowID: Int] = [:]
    if let l = CGWindowListCopyWindowInfo([.optionOnScreenOnly, .excludeDesktopElements], kCGNullWindowID) as? [[String: Any]] {
        for (i, d) in l.enumerated() { if let n = d[kCGWindowNumber as String] as? NSNumber { order[n.uint32Value] = i } }
    }
    let mainID = CGMainDisplayID()
    let displays: [[String: Any]] = content.displays.prefix(16).map { ["id": Int($0.displayID), "w": $0.width, "h": $0.height, "main": $0.displayID == mainID] }
    let windows: [[String: Any]] = content.windows.filter(pickable)
        .sorted { (order[$0.windowID] ?? Int.max, $0.windowID) < (order[$1.windowID] ?? Int.max, $1.windowID) }
        .prefix(200).map { w in
            ["id": Int(w.windowID), "app": String((w.owningApplication?.applicationName ?? "").prefix(80)), "title": String((w.title ?? "").prefix(120)),
             "w": Int(w.frame.width), "h": Int(w.frame.height)]
        }
    return ["displays": displays, "windows": windows]
}

var liveRefs: [AnyObject] = []
/// The sign and its first line, changed while someone holds control (security review 30 Nov, #3).
@MainActor var signItem: NSStatusItem?
@MainActor var signWho: NSMenuItem?
@MainActor var signWords = (what: "", by: "")
@MainActor func driven(_ on: Bool) {
    if paused { paused = false; sendMsg("P", Data("0".utf8)) }
    signWordsField?.stringValue = "\(signWords.by) is controlling this Mac"
    signItem?.button?.title = on ? "● Being controlled" : "● Being watched"
    signItem?.button?.contentTintColor = on ? .systemOrange : nil
    signWho?.title = on ? "\(signWords.by) is controlling \(signWords.what == "Your screen" ? "your screen" : signWords.what.lowercased()) (mouse and keys)" : "\(signWords.what) is being watched by \(signWords.by)"
    onScreenSign(on)
    // The person's own mouse or keys take control back at once (events without our mark). Needs Accessibility,
    // which control needs anyway.
    // A listen-only event tap sees every mouse and key event of the session, ours included, so the mark tells them apart
    // (a global NSEvent monitor missed events from other sources: found trying it, 30 Nov).
    if let t = localWatch as! CFMachPort? { CGEvent.tapEnable(tap: t, enable: false); localWatch = nil }
    if on && !yielded {
        let kinds: [CGEventType] = [.mouseMoved, .leftMouseDown, .rightMouseDown, .otherMouseDown, .keyDown, .scrollWheel, .leftMouseDragged]
        let mask = kinds.reduce(CGEventMask(0)) { $0 | (CGEventMask(1) << $1.rawValue) }
        if let tap = CGEvent.tapCreate(tap: .cgSessionEventTap, place: .headInsertEventTap, options: .listenOnly, eventsOfInterest: mask, callback: { _, type, e, _ in
            if type != .tapDisabledByTimeout && type != .tapDisabledByUserInput && e.getIntegerValueField(.eventSourceUserData) != ourMark {
                DispatchQueue.main.async { pauseForLocal() }
            }
            return Unmanaged.passUnretained(e)
        }, userInfo: nil) {
            CFRunLoopAddSource(CFRunLoopGetMain(), CFMachPortCreateRunLoopSource(nil, tap, 0), .commonModes)
            CGEvent.tapEnable(tap: tap, enable: true)
            localWatch = tap
        }
    }
}

/*
 * While someone holds control, the person at the Mac sees it on the screen itself, not only in the menu bar (the owner,
 * 30 Nov): a bar at the top centre ("Marta is controlling this Mac · Stop") and an orange outline around what is being
 * driven (the whole screen, or the one window, following it). Neither takes focus or a click (but Stop), both show on
 * every Space and over full-screen apps, and both are left out of the picture the viewer gets.
 */
/// Our own input carries this mark, so the Mac can tell it from its person's mouse and keys.
let ourMark: Int64 = 0x5041_5649 // "PAVI"
/// The person at the Mac took control back ("Take back control"): no remote input until they allow it again.
nonisolated(unsafe) var yielded = false
/// The person at the Mac is using its mouse or keys: remote input waits, and resumes PAUSE_S after their last touch.
nonisolated(unsafe) var paused = false
@MainActor var pausedUntil = 0.0
let PAUSE_S = 3.0
@MainActor var signWordsField: NSTextField?
/// The remote hands: every line runs on `handsQ`, so what is held can be let go of from the main thread too.
nonisolated(unsafe) var remoteHands: Hands?
let handsQ = DispatchQueue(label: "pavilion.hands")
/// Remote input stops here (paused or taken back): a button or a key it held is let go, or it would stay pressed under
/// the person's own hands, as the viewer's "up" is not listened to any more.
func letGo() { handsQ.async { remoteHands?.line("r") } }
/// The person's own mouse or keys: remote control pauses (not ends), so a bump never throws anyone out (the owner, 30 Nov).
@MainActor func pauseForLocal() {
    pausedUntil = ProcessInfo.processInfo.systemUptime + PAUSE_S
    if paused || yielded { return }
    paused = true
    letGo()
    sendMsg("P", Data("1".utf8))
    signWordsField?.stringValue = "Paused: you’re using the Mac"
    signItem?.button?.title = "● Paused"
}
/// Called every half second while driven: back to remote control after PAUSE_S without a local touch.
@MainActor func resumeIfQuiet() {
    guard paused, !yielded, ProcessInfo.processInfo.systemUptime >= pausedUntil else { return }
    paused = false
    sendMsg("P", Data("0".utf8))
    signWordsField?.stringValue = "\(signWords.by) is controlling this Mac"
    signItem?.button?.title = "● Being controlled"
}

/*
 * Asking again (the owner, 30 Nov): after "Take back control", the next time anyone wants control, the person at the Mac
 * is asked: "Marta wants to control this Mac · Allow · Deny". No answer within ASK_S is a no.
 */
let ASK_S = 30.0
@MainActor var askPanel: NSPanel?
@MainActor func askControl(_ who: String) {
    askPanel?.orderOut(nil)
    let p = NSPanel(contentRect: CGRect(x: 0, y: 0, width: 470, height: 40), styleMask: [.nonactivatingPanel, .borderless], backing: .buffered, defer: false)
    p.isFloatingPanel = true; p.level = .statusBar; p.hidesOnDeactivate = false; p.becomesKeyOnlyIfNeeded = true
    p.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary, .stationary, .ignoresCycle]
    p.backgroundColor = .clear; p.isOpaque = false; p.hasShadow = true; p.sharingType = .none
    let box = NSVisualEffectView(frame: p.contentView!.bounds); box.material = .hudWindow; box.state = .active; box.wantsLayer = true
    box.layer?.cornerRadius = 10; box.layer?.borderWidth = 1; box.layer?.borderColor = NSColor.systemOrange.cgColor; box.autoresizingMask = [.width, .height]
    let words = NSTextField(labelWithString: "\(who) wants to control this Mac"); words.font = .systemFont(ofSize: 13, weight: .medium); words.lineBreakMode = .byTruncatingTail
    final class Answer: NSObject {
        @objc func allow() { MainActor.assumeIsolated { answerAsk(true) } }
        @objc func deny() { MainActor.assumeIsolated { answerAsk(false) } }
    }
    let a = Answer(); liveRefs.append(a)
    let allow = NSButton(title: "Allow", target: a, action: #selector(Answer.allow)); allow.bezelStyle = .rounded; allow.controlSize = .small
    let deny = NSButton(title: "Deny", target: a, action: #selector(Answer.deny)); deny.bezelStyle = .rounded; deny.controlSize = .small
    let row = NSStackView(views: [words, deny, allow]); row.orientation = .horizontal; row.spacing = 8; row.edgeInsets = NSEdgeInsets(top: 0, left: 14, bottom: 0, right: 8)
    row.frame = box.bounds; row.autoresizingMask = [.width, .height]
    box.addSubview(row); p.contentView!.addSubview(box)
    if let f = NSScreen.main?.visibleFrame { p.setFrameOrigin(CGPoint(x: f.midX - p.frame.width / 2, y: f.maxY - p.frame.height - 8)) }
    p.orderFrontRegardless()
    askPanel = p
    let shown = p
    DispatchQueue.main.asyncAfter(deadline: .now() + ASK_S) { if askPanel === shown { answerAsk(false) } }
}
@MainActor func answerAsk(_ yes: Bool) {
    askPanel?.orderOut(nil); askPanel = nil
    if yes { yielded = false; paused = false }
    sendMsg(yes ? "A" : "D", Data())
}
@MainActor var localWatch: Any?
/// Control back to the person at the Mac (the bar's or the menu's "Take back control", or their own mouse and keys):
/// the node is told ("Y"), stops taking input and tells whoever drove; watching goes on.
@MainActor func takeBack(_ why: String) {
    guard !yielded else { return }
    yielded = true
    letGo()
    sendMsg("Y", Data(why.utf8))
    driven(false)
}
@MainActor var signBar: NSPanel?
@MainActor var signEdge: NSWindow?
@MainActor var signTimer: Timer?
/// What's being shared, in points with a top-left origin (as CGWindow bounds): set by liveScreen.
var liveArea: Area?
/// The stream and its display, so our own sign windows can be left out of a whole-screen picture.
var liveStream: SCStream?, liveDisplay: SCDisplay?

@MainActor func cocoaRect(_ r: CGRect) -> CGRect {
    let h0 = NSScreen.screens.first?.frame.height ?? r.maxY
    return CGRect(x: r.minX, y: h0 - r.minY - r.height, width: r.width, height: r.height)
}
@MainActor func onScreenSign(_ on: Bool) {
    signTimer?.invalidate(); signTimer = nil
    guard on else { signBar?.orderOut(nil); signEdge?.orderOut(nil); return }
    if signBar == nil {
        let bar = NSPanel(contentRect: CGRect(x: 0, y: 0, width: 470, height: 36), styleMask: [.nonactivatingPanel, .borderless], backing: .buffered, defer: false)
        bar.isFloatingPanel = true
        bar.level = .statusBar // after isFloatingPanel, which sets its own level
        bar.hidesOnDeactivate = false; bar.becomesKeyOnlyIfNeeded = true
        bar.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary, .stationary, .ignoresCycle]
        bar.backgroundColor = .clear; bar.isOpaque = false; bar.hasShadow = true; bar.sharingType = .none
        let box = NSVisualEffectView(frame: bar.contentView!.bounds); box.material = .hudWindow; box.state = .active; box.wantsLayer = true
        box.layer?.cornerRadius = 10; box.layer?.borderWidth = 1; box.layer?.borderColor = NSColor.systemOrange.cgColor; box.autoresizingMask = [.width, .height]
        let dot = NSTextField(labelWithString: "●"); dot.textColor = .systemOrange; dot.font = .systemFont(ofSize: 12)
        let words = NSTextField(labelWithString: "\(signWords.by) is controlling this Mac"); words.font = .systemFont(ofSize: 13, weight: .medium); words.lineBreakMode = .byTruncatingTail
        signWordsField = words
        final class Stopper: NSObject { @objc func stop() { endLive("stopped at the Mac") } }
        let st = Stopper(); liveRefs.append(st)
        let stop = NSButton(title: "Stop", target: st, action: #selector(Stopper.stop)); stop.bezelStyle = .rounded; stop.controlSize = .small
        final class Taker: NSObject { @objc func take() { MainActor.assumeIsolated { takeBack("the person at the Mac took back control") } } }
        let tk = Taker(); liveRefs.append(tk)
        let back = NSButton(title: "Take back control", target: tk, action: #selector(Taker.take)); back.bezelStyle = .rounded; back.controlSize = .small; back.keyEquivalent = "\u{1b}"
        let row = NSStackView(views: [dot, words, back, stop]); row.orientation = .horizontal; row.spacing = 8; row.edgeInsets = NSEdgeInsets(top: 0, left: 14, bottom: 0, right: 8)
        row.frame = box.bounds; row.autoresizingMask = [.width, .height]
        box.addSubview(row); bar.contentView!.addSubview(box)
        signBar = bar
        let edge = NSWindow(contentRect: .zero, styleMask: [.borderless], backing: .buffered, defer: false)
        edge.level = .statusBar; edge.ignoresMouseEvents = true; edge.backgroundColor = .clear; edge.isOpaque = false; edge.hasShadow = false; edge.sharingType = .none
        edge.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary, .stationary, .ignoresCycle]
        let v = NSView(); v.wantsLayer = true; v.layer?.borderWidth = 3; v.layer?.borderColor = NSColor.systemOrange.cgColor
        edge.contentView = v
        signEdge = edge
    }
    let place = {
        guard let a = liveArea else { return }
        let area = cocoaRect(a.now().0)
        signEdge?.setFrame(area.insetBy(dx: -3, dy: -3), display: true)
        let screen = NSScreen.screens.first(where: { $0.frame.intersects(area) }) ?? NSScreen.main
        if let f = screen?.visibleFrame, let bar = signBar { bar.setFrameOrigin(CGPoint(x: f.midX - bar.frame.width / 2, y: f.maxY - bar.frame.height - 8)) }
    }
    place()
    signBar?.orderFrontRegardless(); signEdge?.orderFrontRegardless()
    // A window being driven can move: the outline follows it.
    signTimer = Timer.scheduledTimer(withTimeInterval: 0.5, repeats: true) { _ in MainActor.assumeIsolated { place(); resumeIfQuiet() } }
    // Left out of a whole-screen picture: the filter is told our own windows (sharingType .none covers older paths).
    if let s = liveStream, let d = liveDisplay {
        Task {
            let c = try? await SCShareableContent.excludingDesktopWindows(false, onScreenWindowsOnly: true)
            let mine = (c?.windows ?? []).filter { $0.owningApplication?.processID == ProcessInfo.processInfo.processIdentifier }
            try? await s.updateContentFilter(SCContentFilter(display: d, excludingWindows: mine))
        }
    }
}
@MainActor func beingWatched(by: String, what: String) {
    let item = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
    item.button?.title = "● Being watched"
    let menu = NSMenu()
    let who = NSMenuItem(title: "\(what) is being watched by \(by)", action: nil, keyEquivalent: ""); who.isEnabled = false
    signItem = item; signWho = who; signWords = (what, by)
    menu.addItem(who); menu.addItem(.separator())
    final class Stopper: NSObject { @objc func stop() { endLive("stopped at the Mac") } }
    let st = Stopper(); liveRefs.append(st)
    final class MenuTaker: NSObject { @objc func take() { MainActor.assumeIsolated { takeBack("the person at the Mac took back control") } } }
    let mt = MenuTaker(); liveRefs.append(mt)
    let back = NSMenuItem(title: "Take back control", action: #selector(MenuTaker.take), keyEquivalent: ""); back.target = mt
    menu.addItem(back)
    let stop = NSMenuItem(title: "Stop", action: #selector(Stopper.stop), keyEquivalent: ""); stop.target = st
    menu.addItem(stop)
    item.menu = menu
    liveRefs.append(item)
}

func liveScreen() async throws -> Never {
    if !CGPreflightScreenCaptureAccess() {
        _ = CGRequestScreenCaptureAccess()
        endLive("Screen Recording isn't allowed for Pavilion Node yet: System Settings › Privacy & Security › Screen & System Audio Recording")
    }
    let fps = int("fps", 1, 15, 8), maxW = int("max_w", 320, 2560, 1600)
    var control = req["control"] as? Bool == true
    if control && !AXIsProcessTrustedWithOptions([kAXTrustedCheckOptionPrompt.takeUnretainedValue() as String: true] as CFDictionary) { control = false } // asks once; watching goes on
    // One window (§2b): only one that `screen_sources` would list, on screen now. The Gate and the node checked the id.
    var window: (SCWindow, CGRect)?
    if let n = req["window"] {
        guard let v = (n as? NSNumber)?.int64Value, v > 0, v <= Int64(UInt32.max) else { endLive("that isn't a window id") }
        let content = try await SCShareableContent.excludingDesktopWindows(true, onScreenWindowsOnly: true)
        guard let w = content.windows.first(where: { $0.windowID == CGWindowID(v) }), pickable(w), let b = WindowWatch.bounds(w.windowID) else {
            endLive("that window isn't open on the screen any more")
        }
        window = (w, b)
    }
    let filter: SCContentFilter, frame: CGRect
    if let (w, b) = window {
        filter = SCContentFilter(desktopIndependentWindow: w); frame = b
    } else {
        let content = try await SCShareableContent.excludingDesktopWindows(false, onScreenWindowsOnly: true)
        let mainID = CGMainDisplayID()
        guard let display = content.displays.first(where: { $0.displayID == mainID }) ?? content.displays.first else { endLive("no display") }
        filter = SCContentFilter(display: display, excludingApplications: [], exceptingWindows: []); frame = CGDisplayBounds(display.displayID)
        liveDisplay = display
    }
    let scale = max(Double(filter.pointPixelScale), 1)
    // The picture's size for a size in points: at most max_w wide, and a window at most max_w tall too (a tall one
    // would make a frame bigger than the node takes); even sides for H.264.
    let isWindow = window != nil
    let sizeFor = { (pt: CGSize) -> (Int, Int) in
        let pw = Double(pt.width) * scale, ph = Double(pt.height) * scale
        let k = min(1, Double(maxW) / pw, isWindow ? Double(maxW) / ph : 1)
        return (max(Int(pw * k) & ~1, 2), max(Int(ph * k) & ~1, 2))
    }
    let cfg = SCStreamConfiguration()
    (cfg.width, cfg.height) = sizeFor(frame.size)
    if isWindow { cfg.ignoreShadowsSingleWindow = true; cfg.scalesToFit = true } // the picture is the window's bounds exactly
    cfg.minimumFrameInterval = CMTime(value: 1, timescale: CMTimeScale(fps))
    cfg.pixelFormat = kCVPixelFormatType_32BGRA; cfg.showsCursor = true; cfg.queueDepth = 5 // one held as the last frame
    // H.264 (step 7) when the node asks and VideoToolbox gives an encoder for this size; tiles otherwise.
    let canH264 = H264(w: cfg.width, h: cfg.height, fps: fps) { _ in } != nil
    let live = Live(fps: fps, h264: canH264 && str("codec") == "h264")
    live.windowID = window?.0.windowID
    let s = SCStream(filter: filter, configuration: cfg, delegate: live)
    try s.addStreamOutput(live, type: .screen, sampleHandlerQueue: live.q)
    try await s.startCapture()
    liveRefs.append(contentsOf: [live, s])
    liveStream = s
    let what = window.map { "A window of \($0.0.owningApplication?.applicationName ?? "an app")" } ?? "Your screen"
    await MainActor.run { beingWatched(by: String((str("by") ?? "a pavilion owner").prefix(80)), what: what) }
    let info = (try? JSONSerialization.data(withJSONObject: ["w": cfg.width, "h": cfg.height, "control": control, "codecs": canH264 ? ["h264"] : [], "window": isWindow])) ?? Data()
    sendMsg("R", info)
    live.q.sync { live.ready = true }; live.again() // then the screen as it is now
    let area = Area(frame, w: cfg.width, h: cfg.height)
    liveArea = area
    var ww: WindowWatch?
    if let (w, _) = window {
        let x = WindowWatch(id: w.windowID, pid: w.owningApplication?.processID ?? 0, area: area)
        x.watch(s, cfg, size: sizeFor)
        liveRefs.append(x); ww = x
    }
    let watched = ww
    let hands = Hands(area: area, front: { if let w = watched, w.pid > 0 { DispatchQueue.main.sync { w.front() } } })
    remoteHands = hands
    let ctl = control
    Thread {
        while let l = readLine(strippingNewline: true) {
            if l == "k" { live.again(); continue }
            // The node says when someone takes or gives back control, so the sign tells the person at the Mac.
            if l == "hand 1" || l == "hand 0" { let on = l == "hand 1"; DispatchQueue.main.async { driven(on) }; continue }
            if l == "h264" || l == "tiles" { if canH264 { live.setCodec(l == "h264") }; continue }
            guard ctl else { continue }
            if l == "c" {
                var t = NSPasteboard.general.string(forType: .string) ?? ""
                while t.utf8.count > 64 * 1024 { t.removeLast() }
                sendMsg("C", Data(t.utf8)); continue
            }
            if l.hasPrefix("ask ") { let who = String(l.dropFirst(4).prefix(80)); DispatchQueue.main.async { askControl(who) }; continue }
            handsQ.sync { if !(yielded || paused) { hands.line(l) } } // taken back, or the person at the Mac is using it now
        }
        handsQ.sync { hands.line("r") } // nothing stays pressed
        exit(0) // the node ended the stream
    }.start()
    while true { try await Task.sleep(nanoseconds: 3_600_000_000_000) }
}

/* ---------- a live camera (docs/DEVICES-PROTOCOL.md §24, node/src/devices/video.rs) ---------- */
//   camera_stream {camera, max_px, fps, by, minutes}: binary messages on stdout, framed like screen_stream's:
//   "R" {"camera","max_px"} as JSON: capturing    "J" W u16, H u16, then one JPEG (a fresh image: no EXIF): a picture,
//   at most `fps` a second    "S": the person pressed Stop in the menu bar    "E" UTF-8: why it ended
// Watch only: nothing on stdin is read but its end, which stops it (the node ended the session). The person already
// allowed this session on the ask window; the menu bar says the camera is shared, with whom, and has Stop. macOS
// lights the camera's own green light too.

final class CamLive: NSObject, AVCaptureVideoDataOutputSampleBufferDelegate {
    let q = DispatchQueue(label: "pavilion.camera")
    let gap: Double, maxPx: Int
    let ctx = CIContext(options: [.cacheIntermediates: false])
    var last = 0.0
    /// Nothing is sent before "R" (the node reads "R" first, as for the screen).
    var ready = false
    init(fps: Int, maxPx: Int) { gap = 1 / Double(fps); self.maxPx = maxPx }
    func captureOutput(_ o: AVCaptureOutput, didOutput sb: CMSampleBuffer, from c: AVCaptureConnection) {
        guard ready, let pb = CMSampleBufferGetImageBuffer(sb) else { return }
        let now = ProcessInfo.processInfo.systemUptime
        if now - last < gap { return }
        last = now
        var img = CIImage(cvPixelBuffer: pb)
        let k = min(1, Double(maxPx) / Double(max(img.extent.width, img.extent.height)))
        if k < 1 { img = img.transformed(by: CGAffineTransform(scaleX: k, y: k)) }
        let w = Int(img.extent.width.rounded(.down)), h = Int(img.extent.height.rounded(.down))
        guard w > 0, h > 0, w <= 4096, h <= 4096,
              let cg = ctx.createCGImage(img, from: CGRect(x: img.extent.minX, y: img.extent.minY, width: CGFloat(w), height: CGFloat(h))) else { return }
        let out = NSMutableData()
        guard let dst = CGImageDestinationCreateWithData(out, "public.jpeg" as CFString, 1, nil) else { return }
        CGImageDestinationAddImage(dst, cg, [kCGImageDestinationLossyCompressionQuality: 0.7] as CFDictionary)
        guard CGImageDestinationFinalize(dst), out.length > 4, out.length <= 900 * 1024 - 16 else { return } // under the relay's message limit (and the Gate's 1 MiB for a still)
        var body = Data(capacity: out.length + 4)
        body.append(contentsOf: [UInt8(w >> 8), UInt8(w & 0xff), UInt8(h >> 8), UInt8(h & 0xff)])
        body.append(out as Data)
        sendMsg("J", body)
    }
}

@MainActor func cameraShared(by: String, camera: String, minutes: Int) {
    let item = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
    item.button?.title = "● Camera shared"
    item.button?.contentTintColor = .systemRed
    let menu = NSMenu()
    let who = NSMenuItem(title: "\(camera) is shared with \(by), up to \(minutes) min", action: nil, keyEquivalent: ""); who.isEnabled = false
    let note = NSMenuItem(title: "People this pavilion allows can watch it", action: nil, keyEquivalent: ""); note.isEnabled = false
    final class CamStopper: NSObject { @objc func stop() { sendMsg("S", Data()); exit(0) } }
    let st = CamStopper(); liveRefs.append(st)
    let stop = NSMenuItem(title: "Stop sharing the camera", action: #selector(CamStopper.stop), keyEquivalent: ""); stop.target = st
    menu.addItem(who); menu.addItem(note); menu.addItem(.separator()); menu.addItem(stop)
    item.menu = menu
    liveRefs.append(item)
}

func liveCamera() async -> Never {
    do {
        try await needAccess(.video, "Camera", "Camera")
        let dev = try pickCamera(str("camera") ?? "front")
        let fps = int("fps", 1, 10, 5), maxPx = int("max_px", 320, 1280, 960), minutes = int("minutes", 1, 30, 5)
        let by = String((str("by") ?? "an agent").filter { !$0.isNewline }.prefix(80))
        let session = AVCaptureSession()
        session.sessionPreset = .high
        let input = try AVCaptureDeviceInput(device: dev)
        let output = AVCaptureVideoDataOutput()
        output.alwaysDiscardsLateVideoFrames = true
        output.videoSettings = [kCVPixelBufferPixelFormatTypeKey as String: kCVPixelFormatType_32BGRA]
        let live = CamLive(fps: fps, maxPx: maxPx)
        output.setSampleBufferDelegate(live, queue: live.q)
        guard session.canAddInput(input), session.canAddOutput(output) else { endLive("the camera can't be shared right now") }
        session.addInput(input); session.addOutput(output)
        liveRefs.append(contentsOf: [live, session, output, input])
        NotificationCenter.default.addObserver(forName: AVCaptureSession.runtimeErrorNotification, object: session, queue: nil) { n in
            endLive("the camera stopped: \((n.userInfo?[AVCaptureSessionErrorKey] as? Error)?.localizedDescription ?? "?")")
        }
        NotificationCenter.default.addObserver(forName: AVCaptureDevice.wasDisconnectedNotification, object: dev, queue: nil) { _ in endLive("the camera was disconnected") }
        session.startRunning()
        if !session.isRunning { endLive("the camera didn't start (another app may be using it)") }
        await MainActor.run { cameraShared(by: by, camera: dev.localizedName, minutes: minutes) }
        sendMsg("R", (try? JSONSerialization.data(withJSONObject: ["camera": dev.localizedName, "max_px": maxPx])) ?? Data("{}".utf8))
        try? await Task.sleep(nanoseconds: 800_000_000) // exposure settles before the first picture
        live.q.sync { live.ready = true }
        Thread { while readLine(strippingNewline: true) != nil {}; exit(0) }.start() // the node ended the session
        // Its own end too, a minute after the session's, should the node not close it.
        try? await Task.sleep(nanoseconds: UInt64(minutes * 60 + 60) * 1_000_000_000)
        endLive("time")
    } catch let e as HelperError {
        endLive(e.why)
    } catch {
        endLive(error.localizedDescription)
    }
}

/* ---------- run ---------- */

let app = NSApplication.shared
app.setActivationPolicy(.accessory)
Task {
    do {
        var r: [String: Any]
        switch op {
        case "permissions": r = ["permissions": permissions()]
        case "ask":
            let seconds = int("seconds", 1, 600, 120)
            let d = await MainActor.run { askWindow(seconds: seconds) }
            r = ["decision": d]
            if d == "allow" && req["presence"] as? Bool == true {
                let why = "allow \(str("agent") ?? "an agent"): \(str("text") ?? "a device action")"
                let ok = await presence(String(why.prefix(150)))
                r["presence"] = ok
                if !ok { r["decision"] = "deny" }
            }
        case "preview": r = ["send": try await MainActor.run { try previewWindow() }]
        case "camera_snapshot": r = try await snapshot()
        case "camera_clip": r = try await clip()
        case "record_audio": r = try await recordAudio()
        case "screen_capture": r = try await screenshot()
        case "location": r = try await location()
        case "play_audio": r = try await play()
        case "screen_stream": try await liveScreen()
        case "camera_stream": await liveCamera()
        case "screen_sources": r = try await screenSources()
        default: fail("\(op) isn't something this helper does")
        }
        r["ok"] = true
        emit(r)
    } catch let e as HelperError {
        fail(e.why)
    } catch {
        fail(error.localizedDescription)
    }
}
app.run()
