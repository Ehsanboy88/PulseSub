import SwiftUI

enum GlassPalette {
    static let bgTop = Color(red: 0.03, green: 0.05, blue: 0.11)
    static let bgBottom = Color(red: 0.05, green: 0.07, blue: 0.15)
    static let cyan = Color(red: 0.16, green: 0.87, blue: 0.90)
    static let emerald = Color(red: 0.19, green: 0.92, blue: 0.67)
    static let violet = Color(red: 0.62, green: 0.50, blue: 0.98)
    static let amber = Color(red: 0.99, green: 0.74, blue: 0.25)
    static let rose = Color(red: 0.98, green: 0.36, blue: 0.45)

    static let accentGradient = LinearGradient(
        colors: [emerald, cyan, violet],
        startPoint: .topLeading,
        endPoint: .bottomTrailing
    )

    static func latencyColor(_ ms: Int?) -> Color {
        guard let ms else { return .secondary }
        if ms < 180 { return emerald }
        if ms < 350 { return cyan }
        if ms < 650 { return amber }
        return rose
    }

    static func protocolColor(_ proto: ProxyProtocol) -> Color {
        switch proto {
        case .vless: return cyan
        case .vmess: return violet
        case .shadowsocks: return emerald
        case .trojan: return amber
        case .hysteria2: return Color(red: 0.96, green: 0.53, blue: 0.82)
        case .tuic: return Color(red: 0.40, green: 0.76, blue: 1.0)
        }
    }
}

struct LiquidGlassBackground: View {
    var body: some View {
        ZStack {
            LinearGradient(
                colors: [GlassPalette.bgTop, GlassPalette.bgBottom],
                startPoint: .top,
                endPoint: .bottom
            )
            Circle()
                .fill(GlassPalette.cyan.opacity(0.14))
                .frame(width: 340, height: 340)
                .blur(radius: 85)
                .offset(x: -130, y: -270)
            Circle()
                .fill(GlassPalette.violet.opacity(0.16))
                .frame(width: 320, height: 320)
                .blur(radius: 90)
                .offset(x: 150, y: -150)
            Circle()
                .fill(GlassPalette.emerald.opacity(0.10))
                .frame(width: 280, height: 280)
                .blur(radius: 90)
                .offset(x: 80, y: 310)
        }
        .ignoresSafeArea()
    }
}

struct GlassCardModifier<S: InsettableShape>: ViewModifier {
    let shape: S
    let strokeOpacity: Double
    let tint: Color

    func body(content: Content) -> some View {
        content
            .background {
                shape
                    .fill(.ultraThinMaterial)
                    .overlay(shape.fill(tint.opacity(0.06)))
            }
            .overlay {
                shape.strokeBorder(
                    LinearGradient(
                        colors: [
                            Color.white.opacity(strokeOpacity),
                            Color.white.opacity(strokeOpacity * 0.25),
                            GlassPalette.cyan.opacity(strokeOpacity * 0.5)
                        ],
                        startPoint: .topLeading,
                        endPoint: .bottomTrailing
                    ),
                    lineWidth: 1
                )
            }
    }
}

extension View {
    func liquidGlass(cornerRadius: CGFloat = 22, tint: Color = .white, strokeOpacity: Double = 0.22) -> some View {
        modifier(
            GlassCardModifier(
                shape: RoundedRectangle(cornerRadius: cornerRadius, style: .continuous),
                strokeOpacity: strokeOpacity,
                tint: tint
            )
        )
    }

    func liquidCapsule(tint: Color = .white, strokeOpacity: Double = 0.22) -> some View {
        modifier(
            GlassCardModifier(
                shape: Capsule(),
                strokeOpacity: strokeOpacity,
                tint: tint
            )
        )
    }
}

struct ChipView: View {
    let text: String
    var color: Color = .white
    var filled: Bool = false

    var body: some View {
        Text(text)
            .font(.system(size: 11, weight: .semibold, design: .rounded))
            .foregroundStyle(filled ? Color.black : color)
            .padding(.horizontal, 8)
            .padding(.vertical, 3.5)
            .background {
                Capsule()
                    .fill(filled ? color : color.opacity(0.14))
                    .overlay {
                        Capsule().strokeBorder(color.opacity(filled ? 0.0 : 0.35), lineWidth: 0.7)
                    }
            }
    }
}
