import SwiftUI

struct NodeCardView: View {
    let node: ProxyNode
    var rank: Int? = nil
    var spoofActive: Bool = false
    var isFavorite: Bool = false
    var onTap: () -> Void
    var onCopy: () -> Void
    var onQR: () -> Void
    var onFavorite: () -> Void

    var body: some View {
        Button(action: onTap) {
            VStack(alignment: .leading, spacing: 10) {
                HStack(spacing: 12) {
                    if let rank {
                        Text("\(rank)")
                            .font(.system(size: 13, weight: .bold, design: .rounded))
                            .foregroundStyle(rank <= 3 ? Color.black : Color.white.opacity(0.9))
                            .frame(width: 26, height: 26)
                            .background {
                                if rank == 1 {
                                    Circle().fill(GlassPalette.emerald)
                                } else if rank == 2 {
                                    Circle().fill(GlassPalette.cyan)
                                } else if rank == 3 {
                                    Circle().fill(GlassPalette.violet)
                                } else {
                                    Circle().fill(Color.white.opacity(0.12))
                                }
                            }
                    }

                    Text(node.flag)
                        .font(.system(size: 28))

                    VStack(alignment: .leading, spacing: 2) {
                        HStack(spacing: 6) {
                            Text(node.displayCountry)
                                .font(.system(size: 15, weight: .semibold))
                                .foregroundStyle(.white)
                                .lineLimit(1)
                            if node.isGeoVerified {
                                Image(systemName: "checkmark.seal.fill")
                                    .font(.system(size: 10))
                                    .foregroundStyle(GlassPalette.emerald)
                            }
                            if spoofActive && node.supportsTLSSpoof && node.security != .reality {
                                ChipView(text: "SPOOF", color: GlassPalette.violet)
                            }
                        }
                        Text("\(node.host):\(node.port)")
                            .font(.system(size: 11, design: .monospaced))
                            .foregroundStyle(.white.opacity(0.58))
                            .lineLimit(1)
                            .truncationMode(.middle)
                    }

                    Spacer(minLength: 6)

                    VStack(alignment: .trailing, spacing: 3) {
                        if let rMs = node.realLatencyMs, node.realVerified == true {
                            Text("\(rMs) ms")
                                .font(.system(size: 15, weight: .bold, design: .rounded))
                                .foregroundStyle(GlassPalette.latencyColor(rMs))
                        } else if let ms = node.latencyMs {
                            Text("\(ms) ms")
                                .font(.system(size: 14, weight: .semibold, design: .rounded))
                                .foregroundStyle(node.realVerified == false ? GlassPalette.rose.opacity(0.85) : GlassPalette.cyan.opacity(0.8))
                        } else if node.status == .testing {
                            ProgressView()
                                .scaleEffect(0.75)
                        } else {
                            Text(node.status.rawValue)
                                .font(.system(size: 11, weight: .semibold, design: .rounded))
                                .foregroundStyle(.secondary)
                        }
                        statusPill
                    }
                }

                HStack(spacing: 6) {
                    ChipView(text: node.proto.rawValue, color: GlassPalette.protocolColor(node.proto))
                    ChipView(
                        text: node.security.rawValue,
                        color: node.security == .reality ? GlassPalette.emerald : (node.security == .tls ? GlassPalette.cyan : GlassPalette.rose)
                    )
                    if !node.transport.isEmpty {
                        ChipView(text: node.transport.uppercased(), color: .white.opacity(0.75))
                    }
                    if node.realVerified == true {
                        ChipView(text: "XRAY✓", color: GlassPalette.emerald)
                    } else if node.realVerified == false {
                        ChipView(text: "XRAY✕", color: GlassPalette.rose)
                    } else if node.wsVerified == true {
                        ChipView(text: "WS 101", color: GlassPalette.cyan)
                    } else if node.wsVerified == false {
                        ChipView(text: "NO 101", color: GlassPalette.amber)
                    }
                    if let sc = node.qualityScore {
                        ChipView(text: "\(sc)PT", color: sc >= 75 ? GlassPalette.emerald : (sc >= 50 ? GlassPalette.amber : GlassPalette.rose))
                    }

                    Spacer()

                    HStack(spacing: 14) {
                        Button(action: onFavorite) {
                            Image(systemName: isFavorite ? "star.fill" : "star")
                                .font(.system(size: 14, weight: .medium))
                                .foregroundStyle(isFavorite ? GlassPalette.amber : .white.opacity(0.6))
                        }
                        .buttonStyle(.plain)

                        Button(action: onQR) {
                            Image(systemName: "qrcode")
                                .font(.system(size: 14, weight: .medium))
                                .foregroundStyle(.white.opacity(0.7))
                        }
                        .buttonStyle(.plain)

                        Button(action: onCopy) {
                            Image(systemName: "doc.on.doc")
                                .font(.system(size: 14, weight: .medium))
                                .foregroundStyle(GlassPalette.cyan)
                        }
                        .buttonStyle(.plain)
                    }
                }
            }
            .padding(14)
            .liquidGlass(cornerRadius: 18, tint: node.status == .tlsOK ? GlassPalette.emerald : .white, strokeOpacity: node.status == .tlsOK ? 0.28 : 0.16)
        }
        .buttonStyle(.plain)
    }

    @ViewBuilder
    private var statusPill: some View {
        if node.realVerified == true {
            Text("REAL OK")
                .font(.system(size: 9.5, weight: .bold, design: .rounded))
                .foregroundStyle(GlassPalette.emerald)
        } else if node.realVerified == false {
            Text("DEAD TUNNEL")
                .font(.system(size: 9, weight: .bold, design: .rounded))
                .foregroundStyle(GlassPalette.rose)
        } else {
            switch node.status {
            case .tlsOK:
                Text("TLS ONLY")
                    .font(.system(size: 9.5, weight: .bold, design: .rounded))
                    .foregroundStyle(GlassPalette.cyan)
            case .tcpOK:
                Text("TCP ONLY")
                    .font(.system(size: 9.5, weight: .bold, design: .rounded))
                    .foregroundStyle(GlassPalette.amber)
            case .udpReady:
                Text("UDP")
                    .font(.system(size: 9.5, weight: .bold, design: .rounded))
                    .foregroundStyle(GlassPalette.violet)
            case .reset:
                Text("RESET")
                    .font(.system(size: 9.5, weight: .bold, design: .rounded))
                    .foregroundStyle(GlassPalette.rose)
            case .timeout:
                Text("TIMEOUT")
                    .font(.system(size: 9.5, weight: .bold, design: .rounded))
                    .foregroundStyle(GlassPalette.amber)
            default:
                Text(node.status.rawValue.uppercased())
                    .font(.system(size: 9.5, weight: .medium, design: .rounded))
                    .foregroundStyle(.secondary)
            }
        }
    }
}
