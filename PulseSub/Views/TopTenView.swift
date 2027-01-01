import SwiftUI

struct TopTenView: View {
    @EnvironmentObject private var store: AppStore
    @State private var selectedNode: ProxyNode? = nil
    @State private var qrNode: ProxyNode? = nil
    @State private var showBatchQR = false
    @State private var showSubLinkSheet = false
    @State private var shareURL: URL? = nil
    @State private var showShareSheet = false

    private let countOptions = [5, 10, 20, 30, 50]

    var body: some View {
        NavigationStack {
            ZStack {
                LiquidGlassBackground()
                ScrollView {
                    VStack(spacing: 16) {
                        heroCard
                        if !store.topPicks.isEmpty {
                            batchActionsCard
                        }
                        topListSection
                    }
                    .padding(.horizontal)
                    .padding(.top, 8)
                    .padding(.bottom, 30)
                }
            }
            .navigationTitle("PulseSub")
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    HStack(spacing: 6) {
                        Image(systemName: store.currentNetwork.systemImage)
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(store.currentNetwork == .offline ? GlassPalette.rose : GlassPalette.emerald)
                        Text(store.currentNetwork.rawValue)
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(.white)
                    }
                    .padding(.horizontal, 10)
                    .padding(.vertical, 5)
                    .liquidCapsule(strokeOpacity: 0.2)
                }
            }
            .sheet(item: $selectedNode) { node in
                NodeDetailSheet(originalNode: node)
            }
            .sheet(item: $qrNode) { node in
                let eff = store.effectiveNode(node)
                QRCodeSheet(
                    title: "\(node.flag) \(node.displayCountry) · \(node.proto.rawValue)",
                    subtitle: eff.effectiveSNI,
                    payload: eff.rawURI
                )
            }
            .sheet(isPresented: $showBatchQR) {
                let picks = store.topPicks
                let b64 = ConfigParser.encodeBase64Subscription(uris: picks.map { store.effectiveNode($0).rawURI })
                QRCodeSheet(
                    title: "Top \(picks.count) Subscription",
                    subtitle: "Scan in Hiddify, Streisand, or v2rayNG",
                    payload: b64
                )
            }
            .sheet(isPresented: $showSubLinkSheet) {
                SubLinkSheet()
            }
            .sheet(isPresented: $showShareSheet) {
                if let url = shareURL {
                    ShareSheet(items: [url])
                }
            }
        }
    }

    private var heroCard: some View {
        VStack(spacing: 16) {
            HStack(spacing: 16) {
                // Hiddify-style animated pulse ring CTA
                Button {
                    if store.isScanning || store.isVerifyingXray || store.isFetching {
                        store.cancelScan()
                    } else {
                        store.fetchAndScan()
                    }
                } label: {
                    ZStack {
                        Circle()
                            .stroke(Color.white.opacity(0.10), lineWidth: 6)
                            .frame(width: 90, height: 90)
                        Circle()
                            .trim(from: 0, to: (store.isScanning || store.isVerifyingXray) ? max(0.06, store.scanProgress) : 1.0)
                            .stroke(
                                (store.isScanning || store.isVerifyingXray || store.isFetching) ? AnyShapeStyle(GlassPalette.accentGradient) : AnyShapeStyle(GlassPalette.emerald.opacity(0.75)),
                                style: StrokeStyle(lineWidth: 6, lineCap: .round)
                            )
                            .frame(width: 90, height: 90)
                            .rotationEffect(.degrees(-90))
                            .animation(.easeOut(duration: 0.25), value: store.scanProgress)

                        Circle()
                            .fill(
                                LinearGradient(
                                    colors: (store.isScanning || store.isVerifyingXray || store.isFetching)
                                        ? [GlassPalette.rose.opacity(0.85), GlassPalette.violet.opacity(0.85)]
                                        : [GlassPalette.emerald.opacity(0.9), GlassPalette.cyan.opacity(0.85)],
                                    startPoint: .topLeading,
                                    endPoint: .bottomTrailing
                                )
                            )
                            .frame(width: 72, height: 72)

                        VStack(spacing: 2) {
                            Image(systemName: (store.isScanning || store.isVerifyingXray || store.isFetching) ? "stop.fill" : "bolt.fill")
                                .font(.system(size: 20, weight: .bold))
                                .foregroundStyle(.black)
                            Text((store.isScanning || store.isVerifyingXray || store.isFetching) ? "STOP" : "SCAN")
                                .font(.system(size: 10, weight: .heavy, design: .rounded))
                                .foregroundStyle(.black)
                        }
                    }
                }
                .buttonStyle(.plain)

                VStack(alignment: .leading, spacing: 6) {
                    Text(store.isFetching ? "Syncing Sources" : (store.isVerifyingXray ? "Xray Real Test" : (store.isScanning ? "Stage 1 Pre-Filter" : "Xray Real Scanner")))
                        .font(.headline)
                        .foregroundStyle(.white)
                    Text(store.statusLine)
                        .font(.caption)
                        .foregroundStyle(.white.opacity(0.7))
                        .lineLimit(2)

                    HStack(spacing: 8) {
                        statMini(label: "POOL", value: "\(store.nodes.count)", color: .white)
                        statMini(label: "TCP/TLS", value: "\(store.aliveNodes.count)", color: GlassPalette.cyan)
                        statMini(label: "XRAY OK", value: "\(store.realVerifiedCount)", color: GlassPalette.emerald)
                    }
                }
                Spacer(minLength: 0)
            }

            Divider().overlay(Color.white.opacity(0.1))

            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Top Count")
                        .font(.caption2).foregroundStyle(.secondary)
                    Menu {
                        ForEach(countOptions, id: \.self) { count in
                            Button {
                                store.settings.topCount = count
                                store.saveSettings()
                            } label: {
                                Label("Top \(count)", systemImage: store.settings.topCount == count ? "checkmark" : "")
                            }
                        }
                    } label: {
                        HStack(spacing: 5) {
                            Text("Top \(store.settings.topCount)")
                                .font(.subheadline.weight(.bold))
                            Image(systemName: "chevron.down")
                                .font(.caption2.weight(.bold))
                        }
                        .foregroundStyle(GlassPalette.cyan)
                    }
                }

                Spacer()

                HStack(spacing: 8) {
                    Text("Diverse Countries")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.white)
                        .lineLimit(1)
                    Toggle("", isOn: Binding(
                        get: { store.settings.diverseCountries },
                        set: { val in
                            store.settings.diverseCountries = val
                            store.saveSettings()
                        }
                    ))
                    .labelsHidden()
                    .tint(GlassPalette.emerald)
                }
            }

            if store.spoof.enabled {
                HStack(spacing: 6) {
                    Image(systemName: "theatermasks.fill")
                        .font(.caption)
                        .foregroundStyle(GlassPalette.violet)
                    Text("SNI Spoof Active: \(store.spoof.sni.isEmpty ? "Custom Headers" : store.spoof.sni)")
                        .font(.caption2.weight(.semibold))
                        .foregroundStyle(GlassPalette.violet)
                        .lineLimit(1)
                    Spacer()
                    if store.spoof.protectReality {
                        ChipView(text: "REALITY SAFE", color: GlassPalette.emerald)
                    }
                }
                .padding(.horizontal, 10)
                .padding(.vertical, 6)
                .background(GlassPalette.violet.opacity(0.12), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
            }
        }
        .padding(16)
        .liquidGlass(cornerRadius: 24, tint: GlassPalette.cyan, strokeOpacity: 0.25)
    }

    private var batchActionsCard: some View {
        VStack(spacing: 10) {
            HStack(spacing: 10) {
                Button {
                    store.openHiddifyJSONDirectly()
                } label: {
                    HStack(spacing: 7) {
                        Image(systemName: "bolt.shield.fill")
                            .font(.subheadline.weight(.bold))
                        Text("Add to Hiddify")
                            .font(.subheadline.weight(.bold))
                    }
                    .foregroundStyle(.white)
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 12)
                    .background(
                        LinearGradient(colors: [GlassPalette.violet, GlassPalette.cyan.opacity(0.9)], startPoint: .leading, endPoint: .trailing),
                        in: RoundedRectangle(cornerRadius: 14, style: .continuous)
                    )
                }
                .buttonStyle(.plain)

                Button {
                    store.ensureLocalSubServerRunning()
                    showSubLinkSheet = true
                } label: {
                    HStack(spacing: 7) {
                        Image(systemName: "link.badge.plus")
                            .font(.subheadline.weight(.bold))
                            .foregroundStyle(GlassPalette.emerald)
                        Text("Sub Link & Apps")
                            .font(.subheadline.weight(.bold))
                            .foregroundStyle(.white)
                    }
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 12)
                    .background(GlassPalette.emerald.opacity(0.18), in: RoundedRectangle(cornerRadius: 14, style: .continuous))
                    .overlay(
                        RoundedRectangle(cornerRadius: 14, style: .continuous)
                            .stroke(GlassPalette.emerald.opacity(0.45), lineWidth: 1)
                    )
                }
                .buttonStyle(.plain)
            }

            ScrollView(.horizontal, showsIndicators: false) {
                HStack(spacing: 8) {
                    actionPill(title: "Copy All", icon: "doc.on.doc.fill", color: GlassPalette.cyan) {
                        store.copyBatch(store.topPicks, base64: false)
                    }
                    actionPill(title: "Base64 Sub", icon: "text.badge.checkmark", color: GlassPalette.emerald) {
                        store.copyBatch(store.topPicks, base64: true)
                    }
                    actionPill(title: "Hiddify File", icon: "curlybraces", color: GlassPalette.violet) {
                        let json = ConfigParser.exportSingBoxJSON(nodes: store.topPicks, profile: store.spoof)
                        if let url = store.makeExportFile(content: json, filename: "PulseSub-Hiddify.json") {
                            shareURL = url
                            showShareSheet = true
                        }
                    }
                    actionPill(title: "Clash File", icon: "doc.plaintext.fill", color: GlassPalette.amber) {
                        let yaml = ConfigParser.exportClashYAML(nodes: store.topPicks, profile: store.spoof)
                        if let url = store.makeExportFile(content: yaml, filename: "PulseSub-Clash.yaml") {
                            shareURL = url
                            showShareSheet = true
                        }
                    }
                    actionPill(title: "Batch QR", icon: "qrcode", color: .white) {
                        showBatchQR = true
                    }
                }
                .padding(.horizontal, 2)
            }
        }
    }

    private var topListSection: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text("Top \(store.settings.topCount) Picks")
                    .font(.headline)
                Spacer()
                if !store.topPicks.isEmpty {
                    Text(store.settings.diverseCountries ? "1 best / country" : "Fastest overall")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }
            }

            if store.topPicks.isEmpty {
                VStack(spacing: 12) {
                    Image(systemName: "waveform.path.ecg")
                        .font(.system(size: 38))
                        .foregroundStyle(GlassPalette.cyan.opacity(0.75))
                    Text("Tap SCAN to test live GitHub configs on your \(store.currentNetwork.rawValue)")
                        .font(.subheadline.weight(.medium))
                        .multilineTextAlignment(.center)
                    Text("Measures real TCP + TLS/SNI handshake directly from your iPhone. Open winning configs in Hiddify, Streisand, V2Box, or Shadowrocket.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .multilineTextAlignment(.center)
                }
                .frame(maxWidth: .infinity)
                .padding(.vertical, 36)
                .padding(.horizontal, 20)
                .liquidGlass(cornerRadius: 22)
            } else {
                LazyVStack(spacing: 10) {
                    ForEach(Array(store.topPicks.enumerated()), id: \.element.id) { idx, node in
                        NodeCardView(
                            node: node,
                            rank: idx + 1,
                            spoofActive: store.spoof.enabled,
                            isFavorite: store.isFavorite(node),
                            onTap: { selectedNode = node },
                            onCopy: { store.copyURI(for: node) },
                            onQR: { qrNode = node },
                            onFavorite: { store.toggleFavorite(node) }
                        )
                    }
                }
            }

            Text("Note: Ping reflects direct TCP + TLS/SNI handshake from your phone. Actual proxy throughput is verified after importing into your VPN client.")
                .font(.caption2)
                .foregroundStyle(.white.opacity(0.42))
                .padding(.top, 4)
        }
    }

    private func statMini(label: String, value: String, color: Color) -> some View {
        VStack(alignment: .leading, spacing: 1) {
            Text(value)
                .font(.system(size: 15, weight: .bold, design: .rounded))
                .foregroundStyle(color)
            Text(label)
                .font(.system(size: 9, weight: .semibold))
                .foregroundStyle(.secondary)
        }
        .padding(.trailing, 8)
    }

    private func actionPill(title: String, icon: String, color: Color, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            HStack(spacing: 6) {
                Image(systemName: icon)
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(color)
                Text(title)
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.white)
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 9)
            .liquidCapsule(tint: color, strokeOpacity: 0.28)
        }
        .buttonStyle(.plain)
    }
}
