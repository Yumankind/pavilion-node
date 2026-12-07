// The picture at the top of the window: the pavilion being put up, joined and guarded, above the clouds at dawn: the
// sky of the disk image's window (dmg/background.swift). The pavilion is the mark's own shapes (brand/mark.svg, 64 units wide).
import SwiftUI

extension Color {
    init(_ hex: UInt32, _ a: Double = 1) { self.init(.sRGB, red: Double(hex >> 16 & 255) / 255, green: Double(hex >> 8 & 255) / 255, blue: Double(hex & 255) / 255, opacity: a) }
}

/// The console's own colours (console/tokens.css), light and dark.
struct Look {
    let dark: Bool
    var bg: Color { dark ? Color(0x121821) : Color(0xFCFBF9) }
    var text: Color { dark ? Color(0xE9E6DF) : Color(0x1B1A17) }
    var text2: Color { dark ? Color(0xA7ADB6) : Color(0x4A4741) }
    var line: Color { dark ? Color(0x2C3846) : Color(0xE4E0D7) }
    var control: Color { dark ? Color(0x66727F) : Color(0x8A8378) }
    var fill: Color { dark ? Color(0xC93A18) : Color(0xC4380F) }
    var bad: Color { dark ? Color(0xFF8A9C) : Color(0xB01F37) }
    var canopy: Color { Color(0xFF5A36) }
    var stone: Color { Color(0xFBF8F2) }
    /// The sky from the top down, then its banks of cloud, back to front. The front one is the window itself.
    var sky: Gradient {
        let c: [UInt32] = dark ? [0x0C1522, 0x2C3B57, 0x5E5068, 0xB0604A] : [0x24374F, 0x56698D, 0x92788A, 0xE8987A]
        return Gradient(stops: zip(c, [0, 0.4, 0.68, 0.9]).map { .init(color: Color($0), location: $1) })
    }
    var clouds: [Color] { dark ? [Color(0x8E5149), Color(0x4B3A44), bg] : [Color(0xEDAA8D), Color(0xF8D3BB), bg] }
}

enum Mark {
    /// The roof: brand/mark.svg's cloud.
    static let cloud: Path = {
        var p = Path()
        p.move(to: CGPoint(x: 10, y: 31.5))
        p.addCurve(to: CGPoint(x: 19.2, y: 22), control1: CGPoint(x: 10, y: 26.35), control2: CGPoint(x: 14.05, y: 22.16))
        p.addCurve(to: CGPoint(x: 31.9, y: 11.5), control1: CGPoint(x: 20.36, y: 15.9), control2: CGPoint(x: 25.7, y: 11.5))
        p.addCurve(to: CGPoint(x: 44, y: 19.6), control1: CGPoint(x: 37.2, y: 11.5), control2: CGPoint(x: 42, y: 14.7))
        p.addCurve(to: CGPoint(x: 54, y: 28.7), control1: CGPoint(x: 49.37, y: 19.12), control2: CGPoint(x: 54, y: 23.3))
        p.addLine(to: CGPoint(x: 54, y: 31.5))
        p.addArc(center: CGPoint(x: 51.5, y: 31.5), radius: 2.5, startAngle: .degrees(0), endAngle: .degrees(90), clockwise: false)
        p.addLine(to: CGPoint(x: 12.5, y: 34))
        p.addArc(center: CGPoint(x: 12.5, y: 31.5), radius: 2.5, startAngle: .degrees(90), endAngle: .degrees(180), clockwise: false)
        p.closeSubpath()
        return p
    }()
    static func bar(_ x: CGFloat, _ y: CGFloat, _ w: CGFloat, _ h: CGFloat, _ r: CGFloat = 2) -> Path { Path(roundedRect: CGRect(x: x, y: y, width: w, height: h), cornerRadius: min(r, h / 2)) }
}

/// What the picture shows, each from 0 to 1 so it moves from one to the next.
struct Stage: Equatable {
    var built = 1.0   // the pillars, then the roof
    var lit = 0.0     // the middle pillar: this computer is in a pavilion
    var guarded = 0.0 // the arch around it: the firewall rule
    var asking = false // dots going up: waiting for someone to confirm
}

struct SceneView: View, Animatable {
    var stage: Stage
    let look: Look
    var still = false
    @Environment(\.accessibilityReduceMotion) private var reduce
    var animatableData: AnimatablePair<Double, AnimatablePair<Double, Double>> {
        get { .init(stage.built, .init(stage.lit, stage.guarded)) }
        set { stage.built = newValue.first; stage.lit = newValue.second.first; stage.guarded = newValue.second.second }
    }
    var body: some View {
        if still || reduce { picture(0.35) } else { TimelineView(.animation(minimumInterval: 1 / 30)) { t in picture(t.date.timeIntervalSinceReferenceDate) } }
    }
    private func picture(_ t: Double) -> some View { Canvas { c, size in SceneView.draw(&c, size, stage, look, t) }.accessibilityHidden(true) }

    static func draw(_ c: inout GraphicsContext, _ size: CGSize, _ s: Stage, _ look: Look, _ t: Double) {
        let w = size.width, h = size.height, ground = h - 34, k = 2.36, cx = w / 2
        c.fill(Path(CGRect(origin: .zero, size: size)), with: .linearGradient(look.sky, startPoint: .zero, endPoint: CGPoint(x: 0, y: h)))
        var n: UInt32 = 77
        func next() -> Double { n = n &* 1_664_525 &+ 1_013_904_223; return Double(n >> 16) / 65535 }
        for i in 0..<38 { // stars, a few of them twinkling
            let x = next() * w, y = next() * h * 0.5, z = 0.6 + next() * 0.6, a = (0.25 + next() * 0.5) * (1 - y / (h * 0.62))
            c.fill(Path(ellipseIn: CGRect(x: x - z, y: y - z, width: 2 * z, height: 2 * z)), with: .color(.white.opacity(i % 5 == 0 ? a * (0.65 + 0.35 * sin(t * 1.3 + Double(i))) : a)))
        }
        // Banks of cloud, drifting slowly, the near one faster. They come up a little while it is being built.
        func bank(_ i: Int, _ y: Double, _ small: Double, _ large: Double) {
            n = [11, 5, 8][i]
            var p = Path(CGRect(x: 0, y: y, width: w, height: h - y + 20)), x = -50 + sin(t / 11 + Double(i) * 2) * Double(4 + i * 3)
            while x < w + 60 { let r = small + (large - small) * next(), cy = y + 5 - 10 * next(); p.addEllipse(in: CGRect(x: x - r, y: cy - r, width: 2 * r, height: 2 * r)); x += r * (0.95 + 0.3 * next()) }
            c.fill(p, with: .color(look.clouds[i]))
        }
        let low = 16 * (1 - min(1, s.built))
        bank(0, ground - 4 + low, 16, 30); bank(1, ground + 12 + low, 14, 24)
        var m = c
        m.translateBy(x: cx - 32 * k, y: ground - 59 * k); m.scaleBy(x: k, y: k)
        // The guard: an arch over the pavilion, drawn from the left foot to the right one.
        if s.guarded > 0.001 {
            var a = Path()
            a.move(to: CGPoint(x: -6, y: 59)); a.addLine(to: CGPoint(x: -6, y: 36))
            a.addArc(center: CGPoint(x: 32, y: 36), radius: 38, startAngle: .degrees(180), endAngle: .degrees(0), clockwise: false)
            a.addLine(to: CGPoint(x: 70, y: 59))
            m.stroke(a.trimmedPath(from: 0, to: s.guarded), with: .color(look.stone), style: StrokeStyle(lineWidth: 1.5, lineCap: .round))
        }
        m.fill(Mark.bar(10, 55, 44, 4), with: .color(look.stone))
        // Each pillar rises in its own part of the copy; the roof comes down in the last part.
        for (i, x) in [15.0, 28.5, 42.0].enumerated() {
            let up = max(0, min(1, s.built * 4 - Double(i))), ph = 15 * up
            guard ph > 0.2 else { continue }
            let p = Mark.bar(x, 52.5 - ph, 7, ph)
            if i == 1 {
                // Not joined yet: an empty pillar. Joined: lit.
                if s.lit < 1 { m.stroke(Mark.bar(x + 0.6, 52.5 - ph + 0.6, 5.8, max(0.1, ph - 1.2), 1.6), with: .color(look.stone.opacity(1 - s.lit)), lineWidth: 1.2) }
                if s.lit > 0 {
                    var g = m
                    g.addFilter(.shadow(color: look.canopy.opacity(0.9 * s.lit), radius: 5))
                    g.fill(p, with: .color(look.canopy.opacity(s.lit)))
                }
            } else { m.fill(p, with: .color(look.stone)) }
        }
        let roof = max(0, min(1, s.built * 4 - 3)), ease = 1 - pow(1 - roof, 3)
        m.fill(Mark.cloud.applying(CGAffineTransform(translationX: 0, y: -13 * (1 - ease) + (roof == 0 ? sin(t * 1.6) * 0.6 : 0))), with: .color(look.stone.opacity(0.35 + 0.65 * ease)))
        // Waiting for a person: three dots go up from the roof, one after another.
        if s.asking {
            for i in 0..<3 {
                let p = (t / 2.4 + Double(i) / 3).truncatingRemainder(dividingBy: 1)
                m.fill(Path(ellipseIn: CGRect(x: 30.4, y: 7 - p * 17, width: 3.2, height: 3.2)), with: .color(look.stone.opacity(sin(p * .pi))))
            }
        }
        bank(2, h - 4, 10, 18) // the window's own colour: the picture ends in it
    }
}
