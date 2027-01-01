import SwiftUI

struct SpoofLabView: View {
    @EnvironmentObject private var store: AppStore
    @State private var newSNI = ""
    @State private var shareURL: URL? = nil
    @State private var showShare = false

    var body: some View {
        NavigationStack {
            ZStack {
                LiquidGlassBackground()
                ScrollView {
                    VStack(spacing: 16) {
                        spoofProfileCard
                        fragmentCard
                        sniBenchmarkCard
                        exportBundleCard
                    }
                    .padding()
                    .padding(.bottom, 26)
                }
            }
            .navigationTitle("SNI Spoof Lab")
            .sheet(isPresented: $showShare) {
                if let url = shareURL {
                    ShareSheet(items: [url])
                }
            }
        }
    }

    private var spoofProfileCard: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Label("Global Spoof Profile", systemImage: "theatermasks.fill")
                    .font(.headline)
                    .foregroundStyle(GlassPalette.violet)
                Spacer()
                Toggle("", isOn: Binding(
                    get: { store.spoof.enabled },
                    set: { store.spoof.enabled = $0; store.saveSpoof() }
                ))
                .labelsHidden()
                .tint(GlassPalette.violet)
            }

            Text("Rewrites SNI / Host / uTLS fingerprint & ALPN across exported links, QR codes, sing-box JSON, and Clash YAML.")
                .font(.caption)
                .foregroundStyle(.secondary)

            inputField("Spoof SNI (Server Name)", text: Binding(
                get: { store.spoof.sni },
                set: { store.spoof.sni = $0; store.saveSpoof() }
            ), placeholder: "e.g. www.cloudflare.com")

            inputField("Spoof Host Header", text: Binding(
                get: { store.spoof.hostHeader },
                set: { store.spoof.hostHeader = $0; store.saveSpoof() }
            ), placeholder: "Optional Host header")

            HStack(spacing: 12) {
                VStack(alignment: .leading, spacing: 4) {
                    Text("uTLS Fingerprint").font(.caption2).foregroundStyle(.secondary)
                    Picker("FP", selection: Binding(
                        get: { store.spoof.fingerprint },
                        set: { store.spoof.fingerprint = $0; store.saveSpoof() }
                    )) {
                        ForEach(["keep", "chrome", "firefox", "safari", "ios", "android", "edge", "random"], id: \.self) {
                            Text($0).tag($0)
                        }
                    }
                    .pickerStyle(.menu)
                    .tint(GlassPalette.cyan)
                }
                .frame(maxWidth: .infinity, alignment: .leading)

                VStack(alignment: .leading, spacing: 4) {
                    Text("ALPN").font(.caption2).foregroundStyle(.secondary)
                    Picker("ALPN", selection: Binding(
                        get: { store.spoof.alpn },
                        set: { store.spoof.alpn = $0; store.saveSpoof() }
                    )) {
                        ForEach(["keep", "h2,http/1.1", "http/1.1", "h2"], id: \.self) {
                            Text($0).tag($0)
                        }
                    }
                    .pickerStyle(.menu)
                    .tint(GlassPalette.cyan)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            }

            Toggle("Protect REALITY Nodes (Recommended)", isOn: Binding(
                get: { store.spoof.protectReality },
                set: { store.spoof.protectReality = $0; store.saveSpoof() }
            ))
            .font(.caption.weight(.medium))
            .tint(GlassPalette.emerald)

            Toggle("Allow Insecure TLS Cert", isOn: Binding(
                get: { store.spoof.allowInsecure },
                set: { store.spoof.allowInsecure = $0; store.saveSpoof() }
            ))
            .font(.caption.weight(.medium))
            .tint(GlassPalette.amber)

            if store.spoof.enabled || !store.spoof.sni.isEmpty || !store.spoof.hostHeader.isEmpty {
                Button(role: .destructive) {
                    store.resetSpoofProfile()
                } label: {
                    Label("Reset Spoof Profile", systemImage: "arrow.counterclockwise")
                        .font(.caption.weight(.semibold))
                }
                .tint(GlassPalette.rose)
            }
        }
        .padding(16)
        .liquidGlass(cornerRadius: 22, tint: GlassPalette.violet, strokeOpacity: 0.25)
    }

    private var fragmentCard: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Label("Hiddify TLS Fragment & DNS", systemImage: "scissors")
                    .font(.headline)
                    .foregroundStyle(GlassPalette.cyan)
                Spacer()
                Toggle("", isOn: Binding(
                    get: { store.spoof.fragmentEnabled },
                    set: { store.spoof.fragmentEnabled = $0; store.saveSpoof() }
                ))
                .labelsHidden()
                .tint(GlassPalette.cyan)
            }

            HStack(spacing: 10) {
                inputField("Size (bytes)", text: Binding(
                    get: { store.spoof.fragmentLength },
                    set: { store.spoof.fragmentLength = $0; store.saveSpoof() }
                ), placeholder: "10-100")

                inputField("Sleep (ms)", text: Binding(
                    get: { store.spoof.fragmentInterval },
                    set: { store.spoof.fragmentInterval = $0; store.saveSpoof() }
                ), placeholder: "10-20")
            }

            inputField("Remote DoH DNS", text: Binding(
                get: { store.spoof.remoteDNS },
                set: { store.spoof.remoteDNS = $0; store.saveSpoof() }
            ), placeholder: "https://1.1.1.1/dns-query")

            Toggle("Enable h2mux Multiplex", isOn: Binding(
                get: { store.spoof.enableMux },
                set: { store.spoof.enableMux = $0; store.saveSpoof() }
            ))
            .font(.caption.weight(.medium))
            .tint(GlassPalette.cyan)
        }
        .padding(16)
        .liquidGlass(cornerRadius: 22, tint: GlassPalette.cyan, strokeOpacity: 0.22)
    }

    private var sniBenchmarkCard: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Label("Live SNI Handshake Tester", systemImage: "waveform.path.ecg")
                    .font(.headline)
                    .foregroundStyle(GlassPalette.emerald)
                Spacer()
                Button {
                    store.benchmarkSNIs()
                } label: {
                    HStack(spacing: 5) {
                        if store.isTestingSNIs { ProgressView().scaleEffect(0.7) }
                        Text(store.isTestingSNIs ? "Testing" : "Test All")
                            .font(.caption.weight(.bold))
                    }
                    .padding(.horizontal, 12)
                    .padding(.vertical, 6)
                    .background(GlassPalette.emerald, in: Capsule())
                    .foregroundStyle(.black)
                }
                .disabled(store.isTestingSNIs)
            }

            HStack(spacing: 8) {
                TextField("Add custom SNI (e.g. sni.domain.com)", text: $newSNI)
                    .font(.system(size: 13, design: .monospaced))
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .padding(.horizontal, 12)
                    .padding(.vertical, 9)
                    .background(Color.black.opacity(0.28), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
                Button("Add") {
                    store.addCustomSNI(newSNI)
                    newSNI = ""
                }
                .font(.caption.weight(.bold))
                .padding(.horizontal, 14)
                .padding(.vertical, 10)
                .background(GlassPalette.cyan.opacity(0.2), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
                .foregroundStyle(GlassPalette.cyan)
            }

            ForEach(store.sniCandidates) { cand in
                HStack(spacing: 10) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text(cand.host)
                            .font(.system(size: 13, weight: .semibold, design: .monospaced))
                            .foregroundStyle(.white)
                        Text(cand.label)
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                    if cand.status == .testing {
                        ProgressView().scaleEffect(0.75)
                    } else if let ms = cand.latencyMs {
                        Text("\(ms) ms")
                            .font(.system(size: 13, weight: .bold, design: .rounded))
                            .foregroundStyle(GlassPalette.latencyColor(ms))
                    } else {
                        Text(cand.status.rawValue)
                            .font(.caption2.weight(.semibold))
                            .foregroundStyle(cand.status == .reset ? GlassPalette.rose : .secondary)
                    }

                    Button {
                        store.spoof.sni = cand.host
                        store.spoof.hostHeader = cand.host
                        store.spoof.enabled = true
                        store.saveSpoof()
                        store.showToast("Applied \(cand.host)")
                    } label: {
                        Text("Use")
                            .font(.caption2.weight(.bold))
                            .padding(.horizontal, 9)
                            .padding(.vertical, 5)
                            .background(GlassPalette.violet.opacity(0.25), in: Capsule())
                            .foregroundStyle(.white)
                    }
                    .buttonStyle(.plain)
                }
                .padding(.vertical, 4)
            }

            Button {
                store.applyFastestSNI()
            } label: {
                Label("Auto-Select Fastest Clean SNI", systemImage: "wand.and.stars")
                    .font(.subheadline.weight(.semibold))
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 11)
            }
            .buttonStyle(.borderedProminent)
            .tint(GlassPalette.violet)
        }
        .padding(16)
        .liquidGlass(cornerRadius: 22)
    }

    private var exportBundleCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Export Spoofed Top Picks")
                .font(.subheadline.weight(.semibold))
            Text(store.topPicks.isEmpty ? "Run a scan in Top Picks first to export real working configs." : "Ready to export \(store.topPicks.count) picks with current SNI/Fragment/DNS profile.")
                .font(.caption)
                .foregroundStyle(.secondary)

            HStack(spacing: 10) {
                Button {
                    let json = ConfigParser.exportSingBoxJSON(nodes: store.topPicks, profile: store.spoof)
                    if let url = store.makeExportFile(content: json, filename: "PulseSub-Hiddify-Spoofed.json") {
                        shareURL = url
                        showShare = true
                    }
                } label: {
                    Label("Hiddify JSON", systemImage: "curlybraces")
                        .font(.caption.weight(.bold))
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 11)
                }
                .buttonStyle(.borderedProminent)
                .tint(GlassPalette.emerald)
                .foregroundStyle(.black)
                .disabled(store.topPicks.isEmpty)

                Button {
                    let yaml = ConfigParser.exportClashYAML(nodes: store.topPicks, profile: store.spoof)
                    if let url = store.makeExportFile(content: yaml, filename: "PulseSub-Clash-Spoofed.yaml") {
                        shareURL = url
                        showShare = true
                    }
                } label: {
                    Label("Clash YAML", systemImage: "doc.plaintext.fill")
                        .font(.caption.weight(.bold))
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 11)
                }
                .buttonStyle(.bordered)
                .tint(GlassPalette.cyan)
                .disabled(store.topPicks.isEmpty)
            }
        }
        .padding(16)
        .liquidGlass(cornerRadius: 22)
    }

    private func inputField(_ title: String, text: Binding<String>, placeholder: String) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(title).font(.caption2).foregroundStyle(.secondary)
            TextField(placeholder, text: text)
                .font(.system(size: 13, design: .monospaced))
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .padding(.horizontal, 12)
                .padding(.vertical, 9)
                .background(Color.black.opacity(0.28), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
        }
    }
}
