import SwiftUI

struct SubLinkSheet: View {
    @EnvironmentObject private var store: AppStore
    @Environment(\.dismiss) private var dismiss

    @State private var selectedPath: String = "/sub"
    @State private var showQR = false
    @State private var shareURL: URL? = nil
    @State private var showShareSheet = false

    private let endpoints: [(title: String, path: String, badge: String, color: Color)] = [
        ("Base64 Sub", "/sub", "XRAY", GlassPalette.emerald),
        ("Hiddify JSON", "/hiddify.json", "SB12", GlassPalette.violet),
        ("Clash YAML", "/clash.yaml", "META", GlassPalette.amber),
        ("Raw URIs", "/raw", "TXT", GlassPalette.cyan)
    ]

    private let quickApps: [VPNClientApp] = [
        .hiddify, .happ, .v2box, .streisand, .shadowrocket, .foxray, .v2raytun, .singBox, .clash
    ]

    private var currentURL: String {
        store.subEndpointURL(path: selectedPath)
    }

    var body: some View {
        NavigationStack {
            ZStack {
                LiquidGlassBackground()
                ScrollView {
                    VStack(spacing: 16) {
                        if let gist = store.gistConfig {
                            VStack(alignment: .leading, spacing: 8) {
                                HStack {
                                    Label("Permanent HTTPS Gist Link", systemImage: "icloud.fill")
                                        .font(.caption.weight(.bold))
                                        .foregroundStyle(GlassPalette.emerald)
                                    Spacer()
                                    ChipView(text: "ALWAYS ON", color: GlassPalette.emerald)
                                }
                                Text(gist.subRawURL)
                                    .font(.system(size: 10, design: .monospaced))
                                    .foregroundStyle(.white.opacity(0.8))
                                    .lineLimit(2)
                                HStack(spacing: 8) {
                                    Button("Copy HTTPS") {
                                        UIPasteboard.general.string = gist.subRawURL
                                        store.showToast("Copied permanent Gist URL")
                                    }
                                    .font(.caption2.weight(.bold))
                                    .frame(maxWidth: .infinity)
                                    .padding(.vertical, 8)
                                    .background(GlassPalette.emerald.opacity(0.22), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
                                    .foregroundStyle(GlassPalette.emerald)
                                    .buttonStyle(.plain)

                                    Button("Add to Hiddify") {
                                        store.openGistInClient(.hiddify, useJSON: false)
                                    }
                                    .font(.caption2.weight(.bold))
                                    .frame(maxWidth: .infinity)
                                    .padding(.vertical, 8)
                                    .background(GlassPalette.violet, in: RoundedRectangle(cornerRadius: 10, style: .continuous))
                                    .foregroundStyle(.white)
                                    .buttonStyle(.plain)
                                }
                            }
                            .padding(14)
                            .liquidGlass(cornerRadius: 20, tint: GlassPalette.emerald, strokeOpacity: 0.3)
                        }
                        statusCard
                        directHiddifyButton
                        endpointPickerCard
                        appsGridCard
                        shareFilesCard
                    }
                    .padding()
                }
            }
            .navigationTitle("Sub Link & Direct Add")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    Button("Done") { dismiss() }
                        .foregroundStyle(GlassPalette.cyan)
                }
            }
            .onAppear {
                store.ensureLocalSubServerRunning()
            }
            .sheet(isPresented: $showQR) {
                QRCodeSheet(
                    title: "Top \(store.topPicks.count) Local Sub",
                    subtitle: currentURL,
                    payload: currentURL
                )
            }
            .sheet(isPresented: $showShareSheet) {
                if let url = shareURL {
                    ShareSheet(items: [url])
                }
            }
        }
    }

    private var statusCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 8) {
                Circle()
                    .fill(store.subServerRunning ? GlassPalette.emerald : GlassPalette.amber)
                    .frame(width: 9, height: 9)
                Text(store.subServerRunning ? "Local Sub Server Ready" : "Starting Server...")
                    .font(.subheadline.weight(.bold))
                    .foregroundStyle(.white)
                Spacer()
                ChipView(text: "\(store.topPicks.count) NODES", color: GlassPalette.cyan)
            }

            Text(currentURL)
                .font(.system(.caption, design: .monospaced).weight(.semibold))
                .foregroundStyle(GlassPalette.cyan)
                .lineLimit(2)
                .padding(10)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Color.black.opacity(0.28), in: RoundedRectangle(cornerRadius: 12, style: .continuous))

            HStack(spacing: 10) {
                Button {
                    store.copyLocalSubURL(path: selectedPath)
                } label: {
                    Label("Copy Link", systemImage: "doc.on.doc.fill")
                        .font(.caption.weight(.bold))
                        .foregroundStyle(.white)
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 10)
                        .background(GlassPalette.cyan.opacity(0.24), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
                }
                .buttonStyle(.plain)

                Button {
                    showQR = true
                } label: {
                    Label("QR Code", systemImage: "qrcode")
                        .font(.caption.weight(.bold))
                        .foregroundStyle(.white)
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 10)
                        .background(Color.white.opacity(0.12), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
                }
                .buttonStyle(.plain)
            }

            if !store.subServerLastHit.isEmpty {
                HStack(spacing: 5) {
                    Image(systemName: "checkmark.circle.fill")
                        .font(.caption2)
                        .foregroundStyle(GlassPalette.emerald)
                    Text("Last fetched: \(store.subServerLastHit)")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }
            }

            Text("Runs locally on this iPhone (127.0.0.1). After tapping an app below, leave PulseSub open for a moment so it finishes importing — then your VPN app keeps the profile offline.")
                .font(.caption2)
                .foregroundStyle(.white.opacity(0.55))
        }
        .padding(16)
        .liquidGlass(cornerRadius: 22, tint: GlassPalette.emerald, strokeOpacity: 0.25)
    }

    private var directHiddifyButton: some View {
        Button {
            store.openTopSubscription(in: .hiddify, preferJSON: false)
        } label: {
            HStack(spacing: 12) {
                Image(systemName: "bolt.shield.fill")
                    .font(.title3.weight(.bold))
                    .foregroundStyle(.white)
                VStack(alignment: .leading, spacing: 2) {
                    Text("Add Directly to Hiddify (Sub Link)")
                        .font(.subheadline.weight(.bold))
                        .foregroundStyle(.white)
                    Text("Universal Base64 sub of Xray-verified nodes — zero schema errors")
                        .font(.caption2)
                        .foregroundStyle(.white.opacity(0.82))
                }
                Spacer()
                Image(systemName: "arrow.up.right.circle.fill")
                    .font(.title3)
                    .foregroundStyle(.white.opacity(0.9))
            }
            .padding(16)
            .background(
                LinearGradient(colors: [GlassPalette.violet, GlassPalette.cyan.opacity(0.85)], startPoint: .topLeading, endPoint: .bottomTrailing),
                in: RoundedRectangle(cornerRadius: 20, style: .continuous)
            )
            .overlay(
                RoundedRectangle(cornerRadius: 20, style: .continuous)
                    .stroke(Color.white.opacity(0.28), lineWidth: 1)
            )
        }
        .buttonStyle(.plain)
    }

    private var endpointPickerCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Subscription Format (for Copy / QR)")
                .font(.caption.weight(.semibold))
                .foregroundStyle(.secondary)

            LazyVGrid(columns: [GridItem(.flexible()), GridItem(.flexible())], spacing: 8) {
                ForEach(endpoints, id: \.path) { item in
                    let active = selectedPath == item.path
                    Button {
                        selectedPath = item.path
                    } label: {
                        HStack(spacing: 6) {
                            Text(item.title)
                                .font(.caption.weight(.bold))
                                .foregroundStyle(.white)
                                .lineLimit(1)
                            Spacer()
                            ChipView(text: item.badge, color: active ? item.color : .gray)
                        }
                        .padding(.horizontal, 10)
                        .padding(.vertical, 10)
                        .background(
                            active ? item.color.opacity(0.22) : Color.white.opacity(0.06),
                            in: RoundedRectangle(cornerRadius: 12, style: .continuous)
                        )
                        .overlay(
                            RoundedRectangle(cornerRadius: 12, style: .continuous)
                                .stroke(active ? item.color.opacity(0.7) : Color.white.opacity(0.1), lineWidth: 1)
                        )
                    }
                    .buttonStyle(.plain)
                }
            }
        }
        .padding(14)
        .liquidGlass(cornerRadius: 20)
    }

    private var appsGridCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("One-Tap Add to App")
                .font(.caption.weight(.semibold))
                .foregroundStyle(.secondary)

            LazyVGrid(columns: [GridItem(.flexible()), GridItem(.flexible()), GridItem(.flexible())], spacing: 10) {
                ForEach(quickApps) { client in
                    Button {
                        store.openTopSubscription(in: client, preferJSON: false)
                    } label: {
                        VStack(spacing: 7) {
                            Image(systemName: client.systemImage)
                                .font(.title3.weight(.semibold))
                                .foregroundStyle(client == .hiddify ? GlassPalette.violet : GlassPalette.cyan)
                            Text(client == .hiddify ? "Hiddify Sub" : client.rawValue)
                                .font(.caption2.weight(.bold))
                                .foregroundStyle(.white)
                                .lineLimit(1)
                                .minimumScaleFactor(0.8)
                        }
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 14)
                        .background(Color.white.opacity(0.07), in: RoundedRectangle(cornerRadius: 16, style: .continuous))
                        .overlay(
                            RoundedRectangle(cornerRadius: 16, style: .continuous)
                                .stroke(Color.white.opacity(0.14), lineWidth: 1)
                        )
                    }
                    .buttonStyle(.plain)
                }
            }
        }
        .padding(14)
        .liquidGlass(cornerRadius: 20)
    }

    private var shareFilesCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Backup: Share File Directly")
                .font(.caption.weight(.semibold))
                .foregroundStyle(.secondary)

            HStack(spacing: 8) {
                sharePill("JSON", icon: "curlybraces", color: GlassPalette.violet) {
                    let json = ConfigParser.exportSingBoxJSON(nodes: store.topPicks, profile: store.spoof)
                    if let url = store.makeExportFile(content: json, filename: "PulseSub-Top\(store.topPicks.count)-Hiddify.json") {
                        shareURL = url
                        showShareSheet = true
                    }
                }
                sharePill("YAML", icon: "doc.plaintext.fill", color: GlassPalette.amber) {
                    let yaml = ConfigParser.exportClashYAML(nodes: store.topPicks, profile: store.spoof)
                    if let url = store.makeExportFile(content: yaml, filename: "PulseSub-Top\(store.topPicks.count)-Clash.yaml") {
                        shareURL = url
                        showShareSheet = true
                    }
                }
                sharePill("Base64", icon: "text.badge.checkmark", color: GlassPalette.emerald) {
                    let uris = store.topPicks.map { store.effectiveNode($0).rawURI }
                    let b64 = ConfigParser.encodeBase64Subscription(uris: uris)
                    if let url = store.makeExportFile(content: b64, filename: "PulseSub-Top\(store.topPicks.count)-Sub.txt") {
                        shareURL = url
                        showShareSheet = true
                    }
                }
            }
        }
        .padding(14)
        .liquidGlass(cornerRadius: 20)
    }

    private func sharePill(_ title: String, icon: String, color: Color, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            HStack(spacing: 5) {
                Image(systemName: icon)
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(color)
                Text(title)
                    .font(.caption.weight(.bold))
                    .foregroundStyle(.white)
            }
            .frame(maxWidth: .infinity)
            .padding(.vertical, 10)
            .background(color.opacity(0.14), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
        }
        .buttonStyle(.plain)
    }
}
