import SwiftUI

struct NodeDetailSheet: View {
    @EnvironmentObject private var store: AppStore
    @Environment(\.dismiss) private var dismiss

    let originalNode: ProxyNode

    @State private var editSNI: String = ""
    @State private var editHost: String = ""
    @State private var editPath: String = ""
    @State private var editFP: String = "keep"
    @State private var editALPN: String = "keep"
    @State private var editAllowInsecure: Bool = false
    @State private var editRemark: String = ""

    @State private var isRetesting = false
    @State private var liveStatus: ProbeStatus = .untested
    @State private var liveTCP: Int? = nil
    @State private var liveTLS: Int? = nil
    @State private var showQR = false

    private var modifiedNode: ProxyNode {
        var copy = originalNode
        copy.remark = editRemark.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? originalNode.remark : editRemark
        copy.sni = editSNI.trimmingCharacters(in: .whitespacesAndNewlines)
        copy.hostHeader = editHost.trimmingCharacters(in: .whitespacesAndNewlines)
        copy.path = editPath
        if editFP != "keep" { copy.fingerprint = editFP }
        if editALPN != "keep" { copy.alpn = editALPN }
        copy.allowInsecure = editAllowInsecure
        copy.rawURI = ConfigParser.rebuildURI(from: copy)
        return copy
    }

    var body: some View {
        NavigationStack {
            ZStack {
                LiquidGlassBackground()
                ScrollView {
                    VStack(spacing: 16) {
                        headerCard
                        openInAppsCard
                        if originalNode.supportsTLSSpoof {
                            spoofEditorCard
                        }
                        paramsCard
                        rawLinkCard
                    }
                    .padding()
                }
            }
            .navigationTitle("\(originalNode.flag) \(originalNode.displayCountry)")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .topBarLeading) {
                    Button {
                        store.toggleFavorite(modifiedNode)
                    } label: {
                        Image(systemName: store.isFavorite(originalNode) ? "star.fill" : "star")
                            .foregroundStyle(store.isFavorite(originalNode) ? GlassPalette.amber : .white)
                    }
                }
                ToolbarItem(placement: .topBarTrailing) {
                    Button("Done") { dismiss() }
                }
            }
            .sheet(isPresented: $showQR) {
                QRCodeSheet(
                    title: "\(originalNode.flag) \(originalNode.displayCountry) · \(originalNode.proto.rawValue)",
                    subtitle: modifiedNode.effectiveSNI,
                    payload: modifiedNode.rawURI
                )
            }
        }
        .preferredColorScheme(.dark)
        .onAppear {
            let seeded = store.effectiveNode(originalNode)
            editSNI = seeded.sni
            editHost = seeded.hostHeader
            editPath = seeded.path
            editFP = seeded.fingerprint.isEmpty ? "keep" : seeded.fingerprint
            editALPN = seeded.alpn.isEmpty ? "keep" : seeded.alpn
            editAllowInsecure = seeded.allowInsecure
            editRemark = seeded.remark
            liveStatus = originalNode.status
            liveTCP = originalNode.latencyMs
            liveTLS = originalNode.tlsLatencyMs
        }
    }

    private var headerCard: some View {
        VStack(spacing: 12) {
            HStack(spacing: 14) {
                Text(originalNode.flag).font(.system(size: 46))
                VStack(alignment: .leading, spacing: 4) {
                    Text("\(originalNode.proto.rawValue) · \(originalNode.security.rawValue)")
                        .font(.headline)
                    Text("\(originalNode.host):\(originalNode.port)")
                        .font(.caption.monospaced())
                        .foregroundStyle(.secondary)
                    Text(originalNode.sourceName)
                        .font(.caption2)
                        .foregroundStyle(.white.opacity(0.48))
                }
                Spacer()
            }

            HStack(spacing: 10) {
                metricBox(title: "TCP RTT", value: liveTCP.map { "\($0) ms" } ?? "—", color: GlassPalette.latencyColor(liveTCP))
                metricBox(title: "TLS RTT", value: liveTLS.map { "\($0) ms" } ?? "—", color: GlassPalette.latencyColor(liveTLS))
                metricBox(title: "Status", value: liveStatus.rawValue, color: liveStatus == .tlsOK ? GlassPalette.emerald : (liveStatus == .tcpOK ? GlassPalette.cyan : GlassPalette.amber))
            }

            HStack(spacing: 10) {
                Button {
                    Task { await runLiveTest() }
                } label: {
                    HStack(spacing: 6) {
                        if isRetesting { ProgressView().scaleEffect(0.8) }
                        else { Image(systemName: "waveform.path.ecg") }
                        Text(isRetesting ? "Testing..." : "Re-Test With SNI")
                    }
                    .font(.subheadline.weight(.semibold))
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 11)
                }
                .buttonStyle(.borderedProminent)
                .tint(GlassPalette.emerald)
                .foregroundStyle(.black)
                .disabled(isRetesting)

                Button {
                    showQR = true
                } label: {
                    Label("QR", systemImage: "qrcode")
                        .font(.subheadline.weight(.semibold))
                        .padding(.horizontal, 16)
                        .padding(.vertical, 11)
                }
                .buttonStyle(.bordered)
                .tint(.white)
            }
        }
        .padding(16)
        .liquidGlass(cornerRadius: 22)
    }

    private var openInAppsCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Open In VPN Client")
                .font(.subheadline.weight(.semibold))
            Text("PulseSub copies the final URI automatically so you can also paste if an app isn't installed.")
                .font(.caption2)
                .foregroundStyle(.secondary)
            LazyVGrid(columns: [GridItem(.flexible()), GridItem(.flexible()), GridItem(.flexible())], spacing: 8) {
                ForEach(VPNClientApp.allCases) { client in
                    Button {
                        store.openInClient(modifiedNode, client: client)
                    } label: {
                        VStack(spacing: 5) {
                            Image(systemName: client.systemImage)
                                .font(.system(size: 16))
                                .foregroundStyle(GlassPalette.cyan)
                            Text(client.rawValue)
                                .font(.caption2.weight(.semibold))
                                .foregroundStyle(.white)
                        }
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 10)
                        .background(Color.white.opacity(0.06), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
                    }
                    .buttonStyle(.plain)
                }
            }
        }
        .padding(16)
        .liquidGlass(cornerRadius: 20)
    }

    private var spoofEditorCard: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Label("SNI / Host Spoof Editor", systemImage: "theatermasks.fill")
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(GlassPalette.violet)
                Spacer()
                if originalNode.security == .reality {
                    ChipView(text: "REALITY", color: GlassPalette.amber)
                }
            }

            if originalNode.security == .reality {
                Text("Changing SNI on a REALITY node usually breaks the server-side handshake unless the spoofed domain matches the server's accepted SNI list.")
                    .font(.caption2)
                    .foregroundStyle(GlassPalette.amber)
            }

            labeledField("SNI (Server Name)", text: $editSNI, placeholder: "e.g. www.cloudflare.com")
            labeledField("Host Header", text: $editHost, placeholder: "e.g. cdn.example.com")
            labeledField("Path / Service", text: $editPath, placeholder: "/")

            HStack(spacing: 12) {
                VStack(alignment: .leading, spacing: 4) {
                    Text("Fingerprint (uTLS)")
                        .font(.caption2).foregroundStyle(.secondary)
                    Picker("FP", selection: $editFP) {
                        ForEach(["keep", "chrome", "firefox", "safari", "ios", "android", "edge", "random"], id: \.self) {
                            Text($0).tag($0)
                        }
                    }
                    .pickerStyle(.menu)
                    .tint(.white)
                }
                .frame(maxWidth: .infinity, alignment: .leading)

                VStack(alignment: .leading, spacing: 4) {
                    Text("ALPN")
                        .font(.caption2).foregroundStyle(.secondary)
                    Picker("ALPN", selection: $editALPN) {
                        ForEach(["keep", "h2,http/1.1", "http/1.1", "h2"], id: \.self) {
                            Text($0).tag($0)
                        }
                    }
                    .pickerStyle(.menu)
                    .tint(.white)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            }

            Toggle("Allow Insecure Certificate", isOn: $editAllowInsecure)
                .font(.caption)
                .tint(GlassPalette.violet)

            if !store.sniCandidates.isEmpty {
                ScrollView(.horizontal, showsIndicators: false) {
                    HStack(spacing: 6) {
                        ForEach(store.sniCandidates.prefix(6)) { cand in
                            Button {
                                editSNI = cand.host
                                editHost = cand.host
                            } label: {
                                Text(cand.label)
                                    .font(.caption2.weight(.semibold))
                                    .padding(.horizontal, 10)
                                    .padding(.vertical, 5)
                                    .background(GlassPalette.violet.opacity(0.18), in: Capsule())
                                    .foregroundStyle(.white)
                            }
                            .buttonStyle(.plain)
                        }
                    }
                }
            }
        }
        .padding(16)
        .liquidGlass(cornerRadius: 20, tint: GlassPalette.violet, strokeOpacity: 0.24)
    }

    private var paramsCard: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("Parsed Details")
                .font(.subheadline.weight(.semibold))
            detailRow("Protocol", originalNode.proto.rawValue)
            detailRow("Transport", originalNode.transport.uppercased())
            detailRow("Security", originalNode.security.rawValue)
            if !originalNode.flow.isEmpty { detailRow("Flow", originalNode.flow) }
            if !originalNode.ssMethod.isEmpty { detailRow("Cipher", originalNode.ssMethod) }
            if !originalNode.publicKey.isEmpty { detailRow("Public Key", String(originalNode.publicKey.prefix(22)) + "…") }
            if let lastSNI = originalNode.lastTestedSNI, !lastSNI.isEmpty { detailRow("Last SNI Tested", lastSNI) }
        }
        .padding(16)
        .liquidGlass(cornerRadius: 20)
    }

    private var rawLinkCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text("Final URI")
                    .font(.subheadline.weight(.semibold))
                Spacer()
                Button {
                    UIPasteboard.general.string = modifiedNode.rawURI
                    store.showToast("Copied final URI")
                } label: {
                    Label("Copy URI", systemImage: "doc.on.doc")
                        .font(.caption.weight(.semibold))
                }
                .tint(GlassPalette.cyan)
            }
            Text(modifiedNode.rawURI)
                .font(.system(size: 11, design: .monospaced))
                .foregroundStyle(.white.opacity(0.75))
                .textSelection(.enabled)
                .lineLimit(8)

            HStack(spacing: 10) {
                ShareLink(item: ConfigParser.exportSingBoxJSON(nodes: [modifiedNode], profile: store.spoof)) {
                    Label("sing-box JSON", systemImage: "curlybraces")
                        .font(.caption.weight(.semibold))
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 9)
                }
                .buttonStyle(.bordered)
                .tint(GlassPalette.emerald)

                ShareLink(item: ConfigParser.exportClashYAML(nodes: [modifiedNode], profile: store.spoof)) {
                    Label("Clash YAML", systemImage: "doc.plaintext")
                        .font(.caption.weight(.semibold))
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 9)
                }
                .buttonStyle(.bordered)
                .tint(GlassPalette.cyan)
            }
        }
        .padding(16)
        .liquidGlass(cornerRadius: 20)
    }

    private func metricBox(title: String, value: String, color: Color) -> some View {
        VStack(spacing: 3) {
            Text(title)
                .font(.system(size: 10, weight: .medium))
                .foregroundStyle(.secondary)
            Text(value)
                .font(.system(size: 13, weight: .bold, design: .rounded))
                .foregroundStyle(color)
                .lineLimit(1)
                .minimumScaleFactor(0.75)
        }
        .frame(maxWidth: .infinity)
        .padding(.vertical, 10)
        .background(Color.white.opacity(0.06), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
    }

    private func labeledField(_ title: String, text: Binding<String>, placeholder: String) -> some View {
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

    private func detailRow(_ label: String, _ value: String) -> some View {
        HStack {
            Text(label).font(.caption).foregroundStyle(.secondary)
            Spacer()
            Text(value).font(.caption.monospaced()).foregroundStyle(.white).lineLimit(1)
        }
    }

    private func runLiveTest() async {
        isRetesting = true
        liveStatus = .testing
        let override = editSNI.trimmingCharacters(in: .whitespacesAndNewlines)
        let outcome = await NetworkProbeEngine.probeNode(
            modifiedNode,
            timeout: max(2.5, store.settings.timeoutSeconds),
            checkTLS: true,
            doublePass: true,
            overrideSNI: override.isEmpty ? nil : override
        )
        liveStatus = outcome.status
        liveTCP = outcome.latencyMs
        liveTLS = outcome.tlsLatencyMs
        isRetesting = false
    }
}
