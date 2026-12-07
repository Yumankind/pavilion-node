// background <out.tiff>: the picture behind the disk image's window, at 1x and 2x in one file: a sky at dawn, stars above
// and banks of cloud below (the owner's choice, 7 Dec 2026). The install window's own picture (setup/Scene.swift) is the
// same sky. Finder writes the two names in black or in white, depending on the Mac: the sky behind them (y 258 to 280) is
// a mauve both can be read on, so keep its lightness there (4.4:1 or more each way; `names` checks it).
import AppKit

let W: CGFloat = 680, H: CGFloat = 540 // larger than the window (640 x 440), so no edge shows on any macOS
func c(_ h: UInt32, _ a: CGFloat = 1) -> NSColor { NSColor(srgbRed: CGFloat(h >> 16 & 255) / 255, green: CGFloat(h >> 8 & 255) / 255, blue: CGFloat(h & 255) / 255, alpha: a) }
func dot(_ x: CGFloat, _ y: CGFloat, _ r: CGFloat) -> NSBezierPath { NSBezierPath(ovalIn: NSRect(x: x - r, y: y - r, width: 2 * r, height: 2 * r)) }

/// The sky, from the top down: where, and which colour.
let sky: [(y: CGFloat, hex: UInt32)] = [(0, 0x1E2F45), (140, 0x4B5E82), (255, 0x7B7187), (283, 0x876E7F), (330, 0xDB8E74), (410, 0xF6B88F), (H, 0xF6B88F)]

/// A bank of cloud: round tops along a line, the same each time (a small fixed sequence of numbers).
func bank(_ y: CGFloat, _ hex: UInt32, _ seed: UInt32, _ small: CGFloat, _ large: CGFloat) {
    var n = seed
    func next() -> CGFloat { n = n &* 1_664_525 &+ 1_013_904_223; return CGFloat(n >> 16) / 65535 }
    let p = NSBezierPath(rect: NSRect(x: 0, y: y, width: W, height: H - y)); p.windingRule = .nonZero
    var x: CGFloat = -20
    while x < W + 40 { let r = small + (large - small) * next(); p.append(dot(x, y + 8 - 16 * next(), r)); x += r * (0.95 + 0.3 * next()) }
    c(hex).setFill(); p.fill()
}

func draw() {
    NSGradient(colors: sky.map { c($0.hex) }, atLocations: sky.map { $0.y / H }, colorSpace: .sRGB)!.draw(in: NSRect(x: 0, y: 0, width: W, height: H), angle: 90)
    var n: UInt32 = 77
    func next() -> CGFloat { n = n &* 1_664_525 &+ 1_013_904_223; return CGFloat(n >> 16) / 65535 }
    for _ in 0..<44 { // stars, none behind the words
        let x = next() * W, y = next() * 132, r = 0.6 + next() * 0.6, a = 0.25 + next() * 0.5
        if x > 36 && x < 480 && y > 34 && y < 102 { continue }
        c(0xFFFFFF, a * (1 - y / 170)).setFill(); dot(x, y, r).fill()
    }
    bank(342, 0xE9A184, 11, 26, 44); bank(366, 0xF4C0A0, 5, 24, 40); bank(396, 0xFCE3D0, 8, 22, 38)
    let a = NSBezierPath(); a.lineWidth = 2.4; a.lineCapStyle = .round; a.lineJoinStyle = .round
    a.move(to: NSPoint(x: 294, y: 200)); a.line(to: NSPoint(x: 345, y: 200)); a.move(to: NSPoint(x: 336, y: 191)); a.line(to: NSPoint(x: 345, y: 200)); a.line(to: NSPoint(x: 336, y: 209))
    c(0xFFFFFF, 0.92).setStroke(); a.stroke()
    func say(_ s: String, _ y: CGFloat, _ size: CGFloat, _ w: NSFont.Weight, _ col: NSColor) {
        NSAttributedString(string: s, attributes: [.font: NSFont.systemFont(ofSize: size, weight: w), .foregroundColor: col]).draw(at: NSPoint(x: 44, y: y))
    }
    say("Double-click Pavilion Node to install it", 42, 22, .semibold, c(0xFFFFFF))
    say("Or drag it to Applications.", 74, 14, .regular, c(0xD3DCE8))
}

/// The names' contrast, black and white, where Finder writes them.
func names() {
    func lum(_ y: CGFloat) -> CGFloat {
        let i = sky.lastIndex { $0.y <= y }!, f = (y - sky[i].y) / (sky[i + 1].y - sky[i].y)
        func ch(_ s: UInt32) -> CGFloat { let a = CGFloat(sky[i].hex >> s & 255), b = CGFloat(sky[i + 1].hex >> s & 255), v = (a + (b - a) * f) / 255; return v <= 0.04045 ? v / 12.92 : pow((v + 0.055) / 1.055, 2.4) }
        return 0.2126 * ch(16) + 0.7152 * ch(8) + 0.0722 * ch(0)
    }
    let l = stride(from: CGFloat(258), through: 280, by: 2).map(lum), worst = l.map { min(($0 + 0.05) / 0.05, 1.05 / ($0 + 0.05)) }.min()!
    print(String(format: "names: %.2f:1 at worst", worst))
    guard worst >= 4.4 else { fatalError("the names under the icons would be hard to read on this sky") }
}
names()

var reps: [NSBitmapImageRep] = []
for x in [1, 2] as [CGFloat] {
    let r = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: Int(W * x), pixelsHigh: Int(H * x), bitsPerSample: 8, samplesPerPixel: 4, hasAlpha: true, isPlanar: false, colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0)!
    let g = NSGraphicsContext(bitmapImageRep: r)!
    let f = NSGraphicsContext(cgContext: g.cgContext, flipped: true) // y goes down, as Finder counts
    NSGraphicsContext.saveGraphicsState(); NSGraphicsContext.current = f
    f.cgContext.translateBy(x: 0, y: H * x); f.cgContext.scaleBy(x: x, y: -x)
    draw()
    NSGraphicsContext.restoreGraphicsState()
    r.size = NSSize(width: W, height: H)
    reps.append(r)
}
try NSBitmapImageRep.representationOfImageReps(in: reps, using: .tiff, properties: [.compressionMethod: NSBitmapImageRep.TIFFCompression.lzw.rawValue])!.write(to: URL(fileURLWithPath: CommandLine.arguments[1]))
