// draw <folder with the .svg sources> <out folder>: the .iconset folders of the three apps and of the disk image
// (macOS 14 and 15 read the .icns made from them; from macOS 26 the layered icon in Assets.car is used). AppKit only.
import AppKit

let src = URL(fileURLWithPath: CommandLine.arguments[1]), out = URL(fileURLWithPath: CommandLine.arguments[2])
func svg(_ n: String) -> NSImage {
    guard let i = NSImage(contentsOf: src.appendingPathComponent("\(n).svg")) else { fatalError("no \(n).svg") }
    return i
}
func png(_ px: Int, _ draw: (CGFloat) -> Void) -> Data {
    let rep = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: px, pixelsHigh: px, bitsPerSample: 8, samplesPerPixel: 4, hasAlpha: true, isPlanar: false, colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0)!
    NSGraphicsContext.saveGraphicsState()
    NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: rep)
    NSGraphicsContext.current?.imageInterpolation = .high
    draw(CGFloat(px))
    NSGraphicsContext.restoreGraphicsState()
    return rep.representation(using: .png, properties: [:])!
}
func ink(_ r: CGFloat, _ g: CGFloat, _ b: CGFloat, _ a: CGFloat = 1) -> NSColor { NSColor(srgbRed: r / 255, green: g / 255, blue: b / 255, alpha: a) }
/// The near-black tile on Apple's macOS grid: 824 of 1024, with room for its shadow; at 16 and 32 px, 14 of 16.
func tile(_ px: CGFloat) -> NSRect {
    let small = px <= 32
    let m = small ? px / 16 : px * 100 / 1024, r = NSRect(x: m, y: m, width: px - 2 * m, height: px - 2 * m), rad = r.width * (small ? 0.235 : 0.2255)
    let p = NSBezierPath(roundedRect: r, xRadius: rad, yRadius: rad)
    NSGraphicsContext.saveGraphicsState()
    if !small { let s = NSShadow(); s.shadowColor = NSColor.black.withAlphaComponent(0.3); s.shadowBlurRadius = px * 20 / 1024; s.shadowOffset = NSSize(width: 0, height: -px * 10 / 1024); s.set() }
    ink(11, 15, 20).setFill(); p.fill()
    NSGraphicsContext.restoreGraphicsState()
    NSGradient(starting: ink(38, 47, 59), ending: ink(11, 15, 20))!.draw(in: p, angle: -90)
    if !small { // a hair of light on the rim, so the tile keeps its edge on a dark desktop
        let w = max(1, px * 5 / 1024), q = NSBezierPath(roundedRect: r.insetBy(dx: w / 2, dy: w / 2), xRadius: rad - w / 2, yRadius: rad - w / 2)
        q.lineWidth = w; NSColor.white.withAlphaComponent(0.11).setStroke(); q.stroke()
    }
    return r
}
func set(_ name: String, _ draw: @escaping (CGFloat) -> Void) throws {
    let d = out.appendingPathComponent("\(name).iconset")
    try? FileManager.default.removeItem(at: d)
    try FileManager.default.createDirectory(at: d, withIntermediateDirectories: true)
    for pt in [16, 32, 128, 256, 512] { for x in [1, 2] {
        try png(pt * x, draw).write(to: d.appendingPathComponent("icon_\(pt)x\(pt)\(x == 2 ? "@2x" : "").png"))
    } }
}
for n in ["node", "monitor", "accounts"] {
    let big = svg(n), small = svg("\(n)-small")
    try set(n) { px in
        let r = tile(px)
        if px <= 32 { small.draw(in: NSRect(x: 0, y: 0, width: px, height: px)) } else { big.draw(in: r) }
    }
}
let vol = svg("volume")
try set("volume") { px in vol.draw(in: NSRect(x: 0, y: 0, width: px, height: px)) }
