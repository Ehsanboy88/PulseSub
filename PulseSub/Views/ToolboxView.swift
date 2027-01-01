import SwiftUI

struct ToolboxView: View {
    @EnvironmentObject private var store: AppStore
    @State private var selectedNode: ProxyNode? = nil
    @State private var qrNode: ProxyNode? = nil

    var body: some View {
        NavigationStack {
            ZStack {
                LiquidGlassBackground()
                ScrollView {
                    VStack(spacing: 16) {
                        ipInfoCard
                        CleanCFIPCard()
                        NetworkProfilesCard()
                        SecretGistCard()
                        dnsCard
                        settingsCard
                        favoritesSection
                        historySection
                        aboutCard
                    }
                    .padding()
                    .padding(.bottom, 26)
                }
            }
            .navigationTitle("Toolbox")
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
        }
    }

    private var ipInfoCard: some View {
        HStack {
            VStack(alignment: .leading, spacing: 4) {
                Label("Current Network & IP", systemImage: store.currentNetwork.systemImage)
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(GlassPalette.cyan)
                Text(store.publicIPInfo)
                    .font(.caption.monospaced())
                    .foregroundStyle(.white.opacity(0.85))
            }
            Spacer()
            Button {
                store.refreshPublicIP()
            } label: {
                Text("Check")
                    .font(.caption.weight(.bold))
                    .padding(.horizontal, 12)
                    .padding(.vertical, 7)
                    .background(GlassPalette.cyan.opacity(0.22), in: Capsule())
                    .foregroundStyle(GlassPalette.cyan)
            }
        }
        .padding(16)
        .liquidGlass(cornerRadius: 20)
    }

    private var dnsCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Label("DNS Latency Checker", systemImage: "server.rack")
                    .font(.headline)
                    .foregroundStyle(GlassPalette.emerald)
                Spacer()
                Button {
                    store.benchmarkDNS()
                } label: {
                    HStack(spacing: 5) {
                        if store.isTestingDNS { ProgressView().scaleEffect(0.7) }
                        Text(store.isTestingDNS ? "Testing" : "Test DNS")
                            .font(.caption.weight(.bold))
                    }
                    .padding(.horizontal, 12)
                    .padding(.vertical, 6)
                    .background(GlassPalette.emerald, in: Capsule())
                    .foregroundStyle(.black)
                }
                .disabled(store.isTestingDNS)
            }

            ForEach(store.dnsCandidates) { dns in
                HStack {
                    VStack(alignment: .leading, spacing: 1) {
                        Text(dns.server)
                            .font(.system(size: 13, weight: .semibold, design: .monospaced))
                        Text(dns.label)
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                    if dns.status == .testing {
                        ProgressView().scaleEffect(0.75)
                    } else if let ms = dns.latencyMs {
                        Text("\(ms) ms")
                            .font(.system(size: 13, weight: .bold, design: .rounded))
                            .foregroundStyle(GlassPalette.latencyColor(ms))
                    } else {
                        Text(dns.status.rawValue)
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                    }
                }
                .padding(.vertical, 2)
            }
        }
        .padding(16)
        .liquidGlass(cornerRadius: 22)
    }

    private var settingsCard: some View {
        VStack(alignment: .leading, spacing: 12) {
            Label("Scan Settings", systemImage: "slider.horizontal.3")
                .font(.headline)
                .foregroundStyle(GlassPalette.violet)

            HStack {
                Text("Max Pool Size")
                    .font(.caption)
                Spacer()
                Picker("Pool", selection: Binding(
                    get: { store.settings.maxPoolSize },
                    set: { store.settings.maxPoolSize = $0; store.saveSettings() }
                )) {
                    ForEach([80, 150, 250, 450, 800], id: \.self) { v in
                        Text("\(v)").tag(v)
                    }
                }
                .tint(GlassPalette.cyan)
            }

            VStack(alignment: .leading, spacing: 4) {
                HStack {
                    Text("Timeout").font(.caption)
                    Spacer()
                    Text(String(format: "%.1fs", store.settings.timeoutSeconds))
                        .font(.caption.monospaced())
                        .foregroundStyle(GlassPalette.cyan)
                }
                Slider(value: Binding(
                    get: { store.settings.timeoutSeconds },
                    set: { store.settings.timeoutSeconds = $0; store.saveSettings() }
                ), in: 1.5...5.0, step: 0.5)
                .tint(GlassPalette.cyan)
            }

            Toggle("Real Xray-core Tunnel Test (generate_204)", isOn: Binding(
                get: { store.settings.isRealXrayEnabled },
                set: { store.settings.realXrayProbe = $0; store.saveSettings() }
            ))
            .font(.caption)
            .tint(GlassPalette.emerald)

            if store.settings.isRealXrayEnabled {
                HStack {
                    Text("Xray Real Test Limit")
                        .font(.caption)
                    Spacer()
                    Picker("Xray Limit", selection: Binding(
                        get: { store.settings.xrayMaxCandidates },
                        set: { store.settings.realXrayMaxCandidates = $0; store.saveSettings() }
                    )) {
                        ForEach([25, 40, 60, 100], id: \.self) { v in
                            Text("\(v)").tag(v)
                        }
                    }
                    .tint(GlassPalette.emerald)
                }
            }

            Toggle("TLS / SNI Handshake Verification", isOn: Binding(
                get: { store.settings.tlsHandshakeProbe },
                set: { store.settings.tlsHandshakeProbe = $0; store.saveSettings() }
            ))
            .font(.caption)
            .tint(GlassPalette.emerald)

            Toggle("Deep WebSocket Upgrade Check (Drop Fakes)", isOn: Binding(
                get: { store.settings.deepWSProbe },
                set: { store.settings.deepWSProbe = $0; store.saveSettings() }
            ))
            .font(.caption)
            .tint(GlassPalette.emerald)

            Toggle("Auto Geo-IP Flag Verify (Top 35)", isOn: Binding(
                get: { store.settings.autoGeoEnrich },
                set: { store.settings.autoGeoEnrich = $0; store.saveSettings() }
            ))
            .font(.caption)
            .tint(GlassPalette.cyan)

            Toggle("Double-Pass Average Ping (Slower, Stable)", isOn: Binding(
                get: { store.settings.doublePassMedian },
                set: { store.settings.doublePassMedian = $0; store.saveSettings() }
            ))
            .font(.caption)
            .tint(GlassPalette.emerald)

            Toggle("Hide Unencrypted (security=none)", isOn: Binding(
                get: { store.settings.hideUnencrypted },
                set: { store.settings.hideUnencrypted = $0; store.saveSettings() }
            ))
            .font(.caption)
            .tint(GlassPalette.violet)

            Toggle("Hide .ir Domains", isOn: Binding(
                get: { store.settings.hideIRDomains },
                set: { store.settings.hideIRDomains = $0; store.saveSettings() }
            ))
            .font(.caption)
            .tint(GlassPalette.violet)

            Toggle("Hide Post-Quantum (mlkem768)", isOn: Binding(
                get: { store.settings.hidePostQuantum },
                set: { store.settings.hidePostQuantum = $0; store.saveSettings() }
            ))
            .font(.caption)
            .tint(GlassPalette.violet)
        }
        .padding(16)
        .liquidGlass(cornerRadius: 22)
    }

    private var favoritesSection: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Label("Favorites (\(store.favorites.count))", systemImage: "star.fill")
                    .font(.headline)
                    .foregroundStyle(GlassPalette.amber)
                Spacer()
                if !store.favorites.isEmpty {
                    Button("Copy All") { store.copyBatch(store.favorites) }
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(GlassPalette.cyan)
                }
            }
            if store.favorites.isEmpty {
                Text("Star any config to save it here.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .padding(.vertical, 6)
            } else {
                ForEach(store.favorites) { node in
                    NodeCardView(
                        node: node,
                        spoofActive: store.spoof.enabled,
                        isFavorite: true,
                        onTap: { selectedNode = node },
                        onCopy: { store.copyURI(for: node) },
                        onQR: { qrNode = node },
                        onFavorite: { store.toggleFavorite(node) }
                    )
                }
            }
        }
        .padding(16)
        .liquidGlass(cornerRadius: 22)
    }

    private var historySection: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Label("Scan History (\(store.history.count))", systemImage: "clock.arrow.circlepath")
                    .font(.headline)
                Spacer()
                if !store.history.isEmpty {
                    Button("Clear", role: .destructive) { store.clearHistory() }
                        .font(.caption.weight(.semibold))
                }
            }
            if store.history.isEmpty {
                Text("Completed scans appear here so you can compare Wi-Fi vs Cellular.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            } else {
                ForEach(store.history.prefix(6)) { snap in
                    HStack {
                        Image(systemName: snap.network.systemImage)
                            .foregroundStyle(GlassPalette.cyan)
                        VStack(alignment: .leading, spacing: 2) {
                            Text("\(snap.network.rawValue) · \(snap.aliveCount) alive (\(snap.tlsOKCount) TLS OK)")
                                .font(.caption.weight(.semibold))
                            Text(snap.date.formatted(date: .abbreviated, time: .shortened))
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                        Button("Copy") {
                            store.copyBatch(snap.topNodes)
                        }
                        .font(.caption2.weight(.bold))
                        .foregroundStyle(GlassPalette.emerald)
                    }
                    .padding(.vertical, 4)
                }
            }
        }
        .padding(16)
        .liquidGlass(cornerRadius: 22)
    }

    private var aboutCard: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text("About PulseSub")
                .font(.subheadline.weight(.semibold))
            Text("Built for sideloading via Feather (no VPN NetworkExtension entitlement). PulseSub tests real TCP + TLS/SNI reachability on your phone, benchmarks clean SNIs, rewrites headers/uTLS/ALPN, and exports ready-to-import links, Base64 subscriptions, Hiddify/sing-box JSON (with TLS Fragment), and Clash Meta YAML.")
                .font(.caption2)
                .foregroundStyle(.secondary)
        }
        .padding(16)
        .liquidGlass(cornerRadius: 20)
    }
}
