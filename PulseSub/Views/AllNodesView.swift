import SwiftUI

struct AllNodesView: View {
    @EnvironmentObject private var store: AppStore

    @State private var searchText = ""
    @State private var selectedProto: ProxyProtocol? = nil
    @State private var selectedCountry: String = "ALL"
    @State private var onlyTLSOK = false
    @State private var onlyAlive = false
    @State private var sortOrder: NodeSortOrder = .status
    @State private var selectedNode: ProxyNode? = nil
    @State private var qrNode: ProxyNode? = nil

    private var filteredNodes: [ProxyNode] {
        var list = store.nodes
        if let proto = selectedProto {
            list = list.filter { $0.proto == proto }
        }
        if selectedCountry != "ALL" {
            list = list.filter { $0.countryCode == selectedCountry }
        }
        if onlyTLSOK {
            list = list.filter { $0.status == .tlsOK }
        } else if onlyAlive {
            list = list.filter { $0.status.isAlive }
        }
        let q = searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if !q.isEmpty {
            list = list.filter {
                $0.host.lowercased().contains(q)
                || $0.displayCountry.lowercased().contains(q)
                || $0.countryCode.lowercased().contains(q)
                || $0.remark.lowercased().contains(q)
                || $0.sni.lowercased().contains(q)
            }
        }
        switch sortOrder {
        case .score:
            return list.sorted { a, b in
                let sa = a.qualityScore ?? 0
                let sb = b.qualityScore ?? 0
                if sa != sb { return sa > sb }
                return (a.latencyMs ?? Int.max) < (b.latencyMs ?? Int.max)
            }
        case .ping:
            return list.sorted { ($0.latencyMs ?? Int.max) < ($1.latencyMs ?? Int.max) }
        case .country:
            return list.sorted { $0.displayCountry < $1.displayCountry }
        case .proto:
            return list.sorted { $0.proto.rawValue < $1.proto.rawValue }
        case .status:
            return list.sorted { a, b in
                if a.status.sortRank != b.status.sortRank { return a.status.sortRank < b.status.sortRank }
                return (a.latencyMs ?? Int.max) < (b.latencyMs ?? Int.max)
            }
        }
    }

    var body: some View {
        NavigationStack {
            ZStack {
                LiquidGlassBackground()
                VStack(spacing: 10) {
                    filterControls
                    ScrollView {
                        LazyVStack(spacing: 10) {
                            let items = filteredNodes
                            if items.isEmpty {
                                Text(store.nodes.isEmpty ? "No nodes loaded yet. Run Scan in Top Picks or fetch in Sources." : "No nodes match current filters.")
                                    .font(.subheadline)
                                    .foregroundStyle(.secondary)
                                    .multilineTextAlignment(.center)
                                    .padding(32)
                            } else {
                                HStack {
                                    Text("\(items.count) configs")
                                        .font(.caption.weight(.semibold))
                                        .foregroundStyle(.secondary)
                                    Spacer()
                                    Button {
                                        store.copyBatch(Array(items.prefix(50)), base64: false)
                                    } label: {
                                        Label("Copy Visible", systemImage: "doc.on.doc")
                                            .font(.caption.weight(.semibold))
                                            .foregroundStyle(GlassPalette.cyan)
                                    }
                                }
                                .padding(.horizontal, 4)

                                ForEach(items.prefix(250)) { node in
                                    NodeCardView(
                                        node: node,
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
                        .padding(.horizontal)
                        .padding(.bottom, 26)
                    }
                }
            }
            .navigationTitle("All Nodes")
            .searchable(text: $searchText, prompt: "Country, host, SNI...")
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    Menu {
                        ForEach(NodeSortOrder.allCases) { order in
                            Button {
                                sortOrder = order
                            } label: {
                                Label(order.rawValue, systemImage: sortOrder == order ? "checkmark" : "")
                            }
                        }
                    } label: {
                        Image(systemName: "arrow.up.arrow.down.circle")
                            .foregroundStyle(GlassPalette.cyan)
                    }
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
        }
    }

    private var filterControls: some View {
        VStack(spacing: 8) {
            ScrollView(.horizontal, showsIndicators: false) {
                HStack(spacing: 6) {
                    filterChip("All", active: selectedProto == nil, color: .white) {
                        selectedProto = nil
                    }
                    ForEach(ProxyProtocol.allCases) { p in
                        filterChip(p.rawValue, active: selectedProto == p, color: GlassPalette.protocolColor(p)) {
                            selectedProto = (selectedProto == p ? nil : p)
                        }
                    }
                }
                .padding(.horizontal)
            }

            ScrollView(.horizontal, showsIndicators: false) {
                HStack(spacing: 6) {
                    Menu {
                        Button("All Countries") { selectedCountry = "ALL" }
                        ForEach(store.availableCountries, id: \.self) { cc in
                            Button("\(ConfigParser.flagEmoji(for: cc)) \(ConfigParser.countryName(for: cc)) (\(cc))") {
                                selectedCountry = cc
                            }
                        }
                    } label: {
                        HStack(spacing: 4) {
                            Text(selectedCountry == "ALL" ? "🌍 Country" : "\(ConfigParser.flagEmoji(for: selectedCountry)) \(selectedCountry)")
                                .font(.caption.weight(.semibold))
                            Image(systemName: "chevron.down").font(.caption2)
                        }
                        .padding(.horizontal, 10)
                        .padding(.vertical, 6)
                        .liquidCapsule(strokeOpacity: 0.22)
                        .foregroundStyle(.white)
                    }

                    filterChip("TLS OK", active: onlyTLSOK, color: GlassPalette.emerald) {
                        onlyTLSOK.toggle()
                        if onlyTLSOK { onlyAlive = false }
                    }
                    filterChip("Alive", active: onlyAlive, color: GlassPalette.cyan) {
                        onlyAlive.toggle()
                        if onlyAlive { onlyTLSOK = false }
                    }
                }
                .padding(.horizontal)
            }
        }
        .padding(.top, 4)
    }

    private func filterChip(_ title: String, active: Bool, color: Color, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            ChipView(text: title, color: color, filled: active)
        }
        .buttonStyle(.plain)
    }
}
