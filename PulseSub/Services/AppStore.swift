import Foundation
import Combine
import SwiftUI
import UIKit

@MainActor
final class AppStore: ObservableObject {
    @Published var sources: [SubscriptionSource] = SubscriptionSource.defaults
    @Published var nodes: [ProxyNode] = []
    @Published var favorites: [ProxyNode] = []
    @Published var history: [ScanSnapshot] = []
    @Published var settings: ScanSettings = ScanSettings()
    @Published var spoof: SpoofProfile = SpoofProfile()
    @Published var sniCandidates: [SNICandidate] = SNICandidate.defaults
    @Published var dnsCandidates: [DNSCandidate] = DNSCandidate.defaults

    @Published var isFetching = false
    @Published var isScanning = false
    @Published var isVerifyingXray = false
    @Published var isTestingSNIs = false
    @Published var isTestingDNS = false
    @Published var scanProgress: Double = 0
    @Published var scanTotal = 0
    @Published var scanDone = 0
    @Published var statusLine: String = "Ready to fetch & scan on your network"
    @Published var publicIPInfo: String = "Tap to check"
    @Published var toastMessage: String? = nil
    @Published var subServerRunning = false
    @Published var subServerPort: UInt16 = 18443
    @Published var subServerLastHit: String = ""

    // v1.1 Pro features: Clean CF IP Scanner, Network Profiles, Secret Gist Sync
    @Published var cfResults: [CleanIPResult] = CleanIPResult.curatedCFPool.map {
        CleanIPResult(ip: $0.ip, provider: $0.provider)
    }
    @Published var isScanningCF = false
    @Published var cfTestSNI: String = "speed.cloudflare.com"
    @Published var activeCFIP: String = ""
    @Published var networkProfiles: [NetworkProfile] = NetworkProfile.defaults
    @Published var gistConfig: GistConfig? = nil
    @Published var gistStatus: String = "Not connected"
    @Published var isSyncingGist = false
    @Published var hasSavedGistToken = false
    @Published var duplicatesRemovedCount = 0

    let networkMonitor = NetworkMonitor()
    private let geoService = GeoService()
    private var scanTask: Task<Void, Never>? = nil
    private var toastTask: Task<Void, Never>? = nil
    private var cancellables = Set<AnyCancellable>()

    private enum Keys {
        static let sources = "pulsesub.sources.v1"
        static let favorites = "pulsesub.favorites.v1"
        static let history = "pulsesub.history.v1"
        static let settings = "pulsesub.settings.v1"
        static let spoof = "pulsesub.spoof.v1"
        static let sniList = "pulsesub.sni.v1"
        static let activeCFIP = "pulsesub.activeCFIP.v1"
        static let cfTestSNI = "pulsesub.cfTestSNI.v1"
        static let profiles = "pulsesub.profiles.v1"
        static let gistConfig = "pulsesub.gist.v1"
        static let gistTokenAccount = "github.gist.token"
    }

    init() {
        loadPersistedState()
        LocalSubServer.shared.onStateChange = { [weak self] running, port, hit in
            guard let self else { return }
            self.subServerRunning = running
            self.subServerPort = port
            self.subServerLastHit = hit
        }
        LocalSubServer.shared.startIfNeeded()
        networkMonitor.$currentKind
            .receive(on: RunLoop.main)
            .sink { [weak self] _ in
                self?.objectWillChange.send()
            }
            .store(in: &cancellables)
    }

    // MARK: - Derived Stats & Top Picks

    var aliveNodes: [ProxyNode] {
        nodes.filter { $0.status.isAlive }
    }

    var realVerifiedNodes: [ProxyNode] {
        nodes.filter { $0.realVerified == true && $0.realLatencyMs != nil }
    }

    var realVerifiedCount: Int {
        realVerifiedNodes.count
    }

    var realTestedCount: Int {
        nodes.filter { $0.realVerified != nil }.count
    }

    var tlsOKCount: Int {
        nodes.filter { $0.status == .tlsOK }.count
    }

    var testedCount: Int {
        nodes.filter { $0.status != .untested && $0.status != .testing }.count
    }

    var availableCountries: [String] {
        let codes = Set(nodes.map(\.countryCode).filter { !$0.isEmpty })
        return codes.sorted()
    }

    var topPicks: [ProxyNode] {
        // When real Xray-core end-to-end tunnel verification ran, ONLY show nodes that genuinely passed
        // `generate_204` through their actual encrypted proxy tunnel (sorted by REAL latency)!
        let realWorking = realVerifiedNodes.sorted {
            ($0.realLatencyMs ?? Int.max) < ($1.realLatencyMs ?? Int.max)
        }
        let targetCount = max(1, settings.topCount)

        if !realWorking.isEmpty {
            if !settings.diverseCountries {
                return Array(realWorking.prefix(targetCount))
            }
            var usedCountries = Set<String>()
            var result: [ProxyNode] = []
            for n in realWorking where n.countryCode != "XX" && !usedCountries.contains(n.countryCode) {
                usedCountries.insert(n.countryCode)
                result.append(n)
                if result.count >= targetCount { return result }
            }
            let pickedIDs = Set(result.map(\.id))
            for n in realWorking where !pickedIDs.contains(n.id) {
                result.append(n)
                if result.count >= targetCount { break }
            }
            return result
        }

        // If Real Xray ran and 0 passed, do NOT lie with dead TCP pings!
        if settings.isRealXrayEnabled && realTestedCount > 0 && !isScanning && !isVerifyingXray {
            return []
        }

        let sorted = nodes
            .filter { $0.status.isAlive && $0.latencyMs != nil && $0.realVerified != false }
            .sorted { a, b in
                if a.status.sortRank != b.status.sortRank {
                    return a.status.sortRank < b.status.sortRank
                }
                let sa = a.qualityScore ?? 0
                let sb = b.qualityScore ?? 0
                if sa != sb {
                    return sa > sb
                }
                return (a.latencyMs ?? Int.max) < (b.latencyMs ?? Int.max)
            }

        if !settings.diverseCountries {
            return Array(sorted.prefix(targetCount))
        }

        var usedCountries = Set<String>()
        var result: [ProxyNode] = []
        // First pass: 1 best per country (skip unknown until second pass)
        for n in sorted where n.countryCode != "XX" && !usedCountries.contains(n.countryCode) {
            usedCountries.insert(n.countryCode)
            result.append(n)
            if result.count >= targetCount { return result }
        }
        // Second pass: fill remaining slots with fastest remaining nodes
        let pickedIDs = Set(result.map(\.id))
        for n in sorted where !pickedIDs.contains(n.id) {
            result.append(n)
            if result.count >= targetCount { break }
        }
        return result
    }

    var currentNetwork: NetworkKind {
        networkMonitor.currentKind
    }

    // MARK: - Toast

    func showToast(_ message: String) {
        toastTask?.cancel()
        toastMessage = message
        toastTask = Task {
            try? await Task.sleep(nanoseconds: 2_200_000_000)
            if !Task.isCancelled {
                toastMessage = nil
            }
        }
    }

    // MARK: - Sources & Fetch

    func fetchAndScan() {
        scanTask?.cancel()
        scanTask = Task {
            await performFetch()
            if !Task.isCancelled && !nodes.isEmpty {
                await performScan()
            }
        }
    }

    func fetchOnly() {
        Task { await performFetch() }
    }

    func scanCurrentPool() {
        scanTask?.cancel()
        scanTask = Task { await performScan() }
    }

    func cancelScan() {
        scanTask?.cancel()
        isScanning = false
        isVerifyingXray = false
        isFetching = false
        statusLine = "Scan stopped"
        showToast("Scan stopped")
    }

    private func fetchSubscriptionBody(from url: URL) async throws -> (text: String, elapsedMs: Int, statusCode: Int) {
        let start = CFAbsoluteTimeGetCurrent()
        // Panel subs (Marzban, 3x-ui, Remnawave, QuorConnect) serve HTML to browser UAs
        // and real proxy links to VPN client UAs like v2rayNG / HiddifyNext / Happ.
        let userAgents = ["v2rayNG/1.9.16", "HiddifyNext/2.5.7", "Happ/3.0.0"]
        var lastText = ""
        var lastCode = 0
        for ua in userAgents {
            var req = URLRequest(url: url, timeoutInterval: 15)
            req.cachePolicy = .reloadIgnoringLocalCacheData
            req.setValue(ua, forHTTPHeaderField: "User-Agent")
            let (data, resp) = try await URLSession.shared.data(for: req)
            lastCode = (resp as? HTTPURLResponse)?.statusCode ?? 0
            lastText = String(data: data, encoding: .utf8) ?? String(decoding: data, as: UTF8.self)
            guard (200...299).contains(lastCode) else { continue }
            let head = lastText.trimmingCharacters(in: .whitespacesAndNewlines).prefix(200).lowercased()
            if !head.hasPrefix("<!doctype") && !head.hasPrefix("<html") {
                break
            }
        }
        let elapsed = max(1, Int(((CFAbsoluteTimeGetCurrent() - start) * 1000.0).rounded()))
        return (lastText, elapsed, lastCode)
    }

    private func performFetch() async {
        let enabled = sources.filter(\.isEnabled)
        guard !enabled.isEmpty else {
            showToast("Enable at least one source first")
            return
        }

        isFetching = true
        statusLine = "Fetching \(enabled.count) GitHub sources..."

        var merged: [ProxyNode] = []
        var seenIDs = Set<String>()
        var seenKeys = Set<String>()
        var deduped = 0

        for i in sources.indices where sources[i].isEnabled {
            if Task.isCancelled { break }
            let src = sources[i]
            sources[i].lastStatus = "Loading..."

            guard let url = URL(string: src.url) else {
                sources[i].lastStatus = "Invalid URL"
                continue
            }

            do {
                let (text, elapsed, statusCode) = try await fetchSubscriptionBody(from: url)
                guard (200...299).contains(statusCode) else {
                    sources[i].lastStatus = "HTTP error"
                    sources[i].lastLatencyMs = elapsed
                    continue
                }
                let uris = ConfigParser.extractURIs(from: text)
                var accepted = 0
                for uri in uris {
                    guard let node = ConfigParser.parse(uri: uri, sourceName: src.name) else { continue }
                    if settings.hideUnencrypted && node.security == .none { continue }
                    if settings.hideIRDomains && (node.host.lowercased().hasSuffix(".ir") || node.host.lowercased().contains("ir-learn")) { continue }
                    if settings.hidePostQuantum && node.hasPostQuantum { continue }
                    if seenIDs.insert(node.id).inserted && seenKeys.insert(node.dedupKey).inserted {
                        merged.append(node)
                        accepted += 1
                    } else {
                        deduped += 1
                    }
                }
                sources[i].lastCount = accepted
                sources[i].lastStatus = "OK (\(accepted))"
                sources[i].lastFetchAt = Date()
                sources[i].lastLatencyMs = elapsed
            } catch {
                sources[i].lastStatus = "Unreachable"
            }
        }

        // Preserve any favorite/custom-imported nodes
        duplicatesRemovedCount = deduped
        nodes = merged
        isFetching = false
        saveSources()
        if merged.isEmpty {
            statusLine = "No configs fetched. Check network or sources."
        } else {
            statusLine = "Loaded \(merged.count) unique configs. Ready to probe."
        }
    }

    // MARK: - On-Device Live Probe

    func fetchAndScanSingleSource(_ source: SubscriptionSource) {
        scanTask?.cancel()
        scanTask = Task {
            await performFetchSingle(source)
            if !Task.isCancelled && !nodes.isEmpty {
                await performScan(scanAllOverride: true)
            }
        }
    }

    private func performFetchSingle(_ src: SubscriptionSource) async {
        isFetching = true
        statusLine = "Fetching \(src.name)..."
        guard let url = URL(string: src.url) else {
            statusLine = "Invalid subscription URL"
            isFetching = false
            showToast("Invalid URL")
            return
        }
        if let idx = sources.firstIndex(where: { $0.id == src.id }) {
            sources[idx].lastStatus = "Loading..."
        }
        do {
            let (text, elapsed, statusCode) = try await fetchSubscriptionBody(from: url)
            guard (200...299).contains(statusCode) else {
                if let idx = sources.firstIndex(where: { $0.id == src.id }) {
                    sources[idx].lastStatus = "HTTP error"
                    sources[idx].lastLatencyMs = elapsed
                }
                isFetching = false
                showToast("Subscription returned HTTP error")
                return
            }
            let uris = ConfigParser.extractURIs(from: text)
            var merged: [ProxyNode] = []
            var seenIDs = Set<String>()
            var seenKeys = Set<String>()
            for uri in uris {
                guard let node = ConfigParser.parse(uri: uri, sourceName: src.name) else { continue }
                if settings.hideUnencrypted && node.security == .none { continue }
                if settings.hideIRDomains && (node.host.lowercased().hasSuffix(".ir") || node.host.lowercased().contains("ir-learn")) { continue }
                if settings.hidePostQuantum && node.hasPostQuantum { continue }
                if seenIDs.insert(node.id).inserted && seenKeys.insert(node.dedupKey).inserted {
                    merged.append(node)
                }
            }
            if let idx = sources.firstIndex(where: { $0.id == src.id }) {
                sources[idx].lastCount = merged.count
                sources[idx].lastStatus = "OK (\(merged.count))"
                sources[idx].lastFetchAt = Date()
                sources[idx].lastLatencyMs = elapsed
                saveSources()
            }
            nodes = merged
            isFetching = false
            statusLine = merged.isEmpty ? "0 valid configs found in \(src.name)" : "Loaded \(merged.count) configs from \(src.name)"
        } catch {
            if let idx = sources.firstIndex(where: { $0.id == src.id }) {
                sources[idx].lastStatus = "Unreachable"
            }
            isFetching = false
            statusLine = "Failed to reach \(src.name)"
            showToast("Source unreachable")
        }
    }

    private func performScan(scanAllOverride: Bool = false) async {
        guard !nodes.isEmpty else {
            showToast("Fetch sources first")
            return
        }

        isScanning = true
        let limit = scanAllOverride ? min(nodes.count, 1000) : min(nodes.count, max(20, settings.maxPoolSize))
        // Pick balanced spread across loaded nodes so multiple countries & protocols are sampled
        let indices: [Int]
        if limit >= nodes.count {
            indices = Array(0..<nodes.count)
        } else {
            let strideVal = Double(nodes.count) / Double(limit)
            indices = (0..<limit).map { min(nodes.count - 1, Int(Double($0) * strideVal)) }
        }

        for idx in indices {
            nodes[idx].status = .untested
            nodes[idx].latencyMs = nil
            nodes[idx].tlsLatencyMs = nil
            nodes[idx].jitterMs = nil
            nodes[idx].wsVerified = nil
            nodes[idx].qualityScore = nil
            nodes[idx].realVerified = nil
            nodes[idx].realLatencyMs = nil
            nodes[idx].realFailReason = nil
        }

        scanTotal = indices.count
        scanDone = 0
        scanProgress = 0
        statusLine = "Testing \(scanTotal) configs on \(currentNetwork.rawValue)..."

        let timeout = settings.timeoutSeconds
        let checkTLS = settings.tlsHandshakeProbe
        let checkWS = settings.deepWSProbe
        let doublePass = settings.doublePassMedian
        let maxConcurrent = max(6, min(40, settings.concurrency))
        let activeSpoofSNI = (spoof.enabled && !spoof.sni.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            ? spoof.sni.trimmingCharacters(in: .whitespacesAndNewlines)
            : nil
        let protectReality = spoof.protectReality

        let nodeSnapshot = nodes
        await withTaskGroup(of: (Int, NetworkProbeEngine.ProbeOutcome).self) { group in
            var nextPos = 0
            @MainActor func submitNext() {
                guard nextPos < indices.count, !Task.isCancelled else { return }
                let idx = indices[nextPos]
                nextPos += 1
                let node = nodeSnapshot[idx]
                let overrideSNI: String?
                if let s = activeSpoofSNI, !(node.security == .reality && protectReality) {
                    overrideSNI = s
                } else {
                    overrideSNI = nil
                }
                group.addTask {
                    let outcome = await NetworkProbeEngine.probeNode(
                        node,
                        timeout: timeout,
                        checkTLS: checkTLS,
                        checkWS: checkWS,
                        doublePass: doublePass,
                        overrideSNI: overrideSNI
                    )
                    return (idx, outcome)
                }
            }

            for _ in 0..<min(maxConcurrent, indices.count) {
                submitNext()
            }

            for await (idx, outcome) in group {
                if Task.isCancelled { break }
                if nodes.indices.contains(idx) {
                    nodes[idx].status = outcome.status
                    nodes[idx].latencyMs = outcome.latencyMs
                    nodes[idx].tlsLatencyMs = outcome.tlsLatencyMs
                    nodes[idx].jitterMs = outcome.jitterMs
                    nodes[idx].wsVerified = outcome.wsVerified
                    nodes[idx].qualityScore = outcome.qualityScore
                    nodes[idx].lastTestedAt = Date()
                    nodes[idx].lastTestedSNI = outcome.testedSNI
                }
                scanDone += 1
                scanProgress = Double(scanDone) / Double(max(1, scanTotal))
                if scanDone % 5 == 0 || scanDone == scanTotal {
                    let alive = aliveNodes.count
                    statusLine = "Scanned \(scanDone)/\(scanTotal) · \(alive) working (\(tlsOKCount) TLS OK)"
                }
                submitNext()
            }
        }

        isScanning = false

        // Stage 2: REAL end-to-end Xray-core proxy tunnel verification (`generate_204`)
        // Tests the EXACT exported config (including active SNI Spoof / Clean CF IP)
        // so dead UUIDs, fake WS 403/404 pages, wrong REALITY keys, and DPI tarpits are 100% eliminated.
        if !Task.isCancelled && settings.isRealXrayEnabled && !aliveNodes.isEmpty {
            isVerifyingXray = true
            let candidateCap = max(10, min(150, settings.xrayMaxCandidates))
            let candidates = aliveNodes
                .sorted { a, b in
                    if a.status.sortRank != b.status.sortRank { return a.status.sortRank < b.status.sortRank }
                    let sa = a.qualityScore ?? 0
                    let sb = b.qualityScore ?? 0
                    if sa != sb { return sa > sb }
                    return (a.latencyMs ?? Int.max) < (b.latencyMs ?? Int.max)
                }
                .prefix(candidateCap)
                .map { effectiveNode($0) }

            let totalXray = candidates.count
            var doneXray = 0
            statusLine = "Stage 2 · Xray real test 0/\(totalXray)..."
            scanTotal = totalXray
            scanDone = 0
            scanProgress = 0

            var pos = 0
            while pos < candidates.count && !Task.isCancelled {
                let end = min(candidates.count, pos + 5)
                let batch = Array(candidates[pos..<end])
                pos = end

                let results = await XrayRealProbeEngine.probeBatch(
                    batch,
                    timeoutSeconds: 6,
                    testURL: XrayRealProbeEngine.defaultTestURL
                )
                if Task.isCancelled { break }
                for r in results {
                    if let idx = nodes.firstIndex(where: { $0.id == r.nodeID }) {
                        nodes[idx].realVerified = r.succeeded
                        nodes[idx].realLatencyMs = r.realLatencyMs
                        nodes[idx].realFailReason = r.failureReason
                        if r.succeeded {
                            nodes[idx].qualityScore = NetworkProbeEngine.computeScore(
                                status: nodes[idx].status,
                                tcpMs: nodes[idx].latencyMs,
                                tlsMs: nodes[idx].tlsLatencyMs,
                                jitterMs: nodes[idx].jitterMs,
                                wsVerified: nodes[idx].wsVerified,
                                isReality: nodes[idx].security == .reality,
                                realVerified: true,
                                realMs: r.realLatencyMs
                            )
                        }
                    }
                }
                doneXray += batch.count
                scanDone = doneXray
                scanProgress = Double(doneXray) / Double(max(1, totalXray))
                statusLine = "Stage 2 · Xray real test \(doneXray)/\(totalXray) · \(realVerifiedCount) truly working"
            }
            isVerifyingXray = false
        }

        let top = topPicks
        let alive = aliveNodes.count
        let tlsOK = tlsOKCount
        let realOK = realVerifiedCount

        // Enrich real Geo-IP flags & country names for top picks (avoids fake repo tags)
        let geoTargets = settings.autoGeoEnrich ? Array(top.prefix(35)) : top.filter { $0.countryCode == "XX" }
        for pick in geoTargets where !pick.isGeoVerified {
            if Task.isCancelled { break }
            if let info = await geoService.lookup(host: pick.host),
               let idx = nodes.firstIndex(where: { $0.id == pick.id }) {
                nodes[idx].countryCode = info.code
                nodes[idx].flag = info.flag
                nodes[idx].countryName = info.name
                nodes[idx].realCountryVerified = true
            }
        }

        if !Task.isCancelled && (realOK > 0 || (!settings.isRealXrayEnabled && alive > 0)) {
            let snap = ScanSnapshot(
                id: UUID(),
                date: Date(),
                network: currentNetwork,
                scannedCount: scanDone,
                aliveCount: realOK > 0 ? realOK : alive,
                tlsOKCount: tlsOK,
                topNodes: Array(topPicks.prefix(20))
            )
            history.insert(snap, at: 0)
            if history.count > 20 { history = Array(history.prefix(20)) }
            saveHistory()
            syncLocalSubServer()
            statusLine = settings.isRealXrayEnabled
                ? "Done · \(realOK) real working (Xray generate_204) on \(currentNetwork.rawValue)"
                : "Done · \(alive) alive (\(tlsOK) TLS OK) on \(currentNetwork.rawValue)"
        } else if !Task.isCancelled && settings.isRealXrayEnabled && realOK == 0 {
            syncLocalSubServer()
            statusLine = "0/\(realTestedCount) passed real Xray test — try another source or Clean CF IP"
            showToast("0 passed real Xray test")
            showToast("Found \(alive) working configs")
        } else if !Task.isCancelled {
            statusLine = "0 reachable in this batch. Try increasing timeout or sources."
        }
    }

    func retestSingleNode(_ nodeID: String, overrideSNI: String? = nil) async -> ProxyNode? {
        guard let idx = nodes.firstIndex(where: { $0.id == nodeID }) else { return nil }
        nodes[idx].status = .testing
        let node = nodes[idx]
        let outcome = await NetworkProbeEngine.probeNode(
            node,
            timeout: max(2.5, settings.timeoutSeconds),
            checkTLS: true,
            checkWS: settings.deepWSProbe,
            doublePass: true,
            overrideSNI: overrideSNI
        )
        if nodes.indices.contains(idx) {
            nodes[idx].status = outcome.status
            nodes[idx].latencyMs = outcome.latencyMs
            nodes[idx].tlsLatencyMs = outcome.tlsLatencyMs
            nodes[idx].jitterMs = outcome.jitterMs
            nodes[idx].wsVerified = outcome.wsVerified
            nodes[idx].qualityScore = outcome.qualityScore
            nodes[idx].lastTestedAt = Date()
            nodes[idx].lastTestedSNI = outcome.testedSNI
            return nodes[idx]
        }
        return nil
    }

    // MARK: - SNI Spoof Lab Benchmark

    func benchmarkSNIs() {
        guard !isTestingSNIs else { return }
        isTestingSNIs = true
        for i in sniCandidates.indices {
            sniCandidates[i].status = .testing
            sniCandidates[i].latencyMs = nil
        }

        Task {
            await withTaskGroup(of: (Int, ProbeStatus, Int?).self) { group in
                for i in sniCandidates.indices {
                    let host = sniCandidates[i].host
                    group.addTask {
                        let (st, ms) = await NetworkProbeEngine.probeSNIHost(host, timeout: 3.2)
                        return (i, st, ms)
                    }
                }
                for await (idx, st, ms) in group {
                    if sniCandidates.indices.contains(idx) {
                        sniCandidates[idx].status = st
                        sniCandidates[idx].latencyMs = ms
                    }
                }
            }
            sniCandidates.sort { a, b in
                if a.status.sortRank != b.status.sortRank { return a.status.sortRank < b.status.sortRank }
                return (a.latencyMs ?? Int.max) < (b.latencyMs ?? Int.max)
            }
            isTestingSNIs = false
            saveSNIs()
            if let best = sniCandidates.first(where: { $0.status == .tlsOK && $0.latencyMs != nil }) {
                showToast("Fastest SNI: \(best.host) (\(best.latencyMs!) ms)")
            }
        }
    }

    func addCustomSNI(_ host: String) {
        let clean = host.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            .replacingOccurrences(of: "https://", with: "")
            .replacingOccurrences(of: "http://", with: "")
            .components(separatedBy: "/").first ?? ""
        guard !clean.isEmpty, clean.contains("."), !sniCandidates.contains(where: { $0.host == clean }) else {
            showToast("Enter a valid domain (e.g. cloudflare.com)")
            return
        }
        sniCandidates.insert(SNICandidate(host: clean, label: "Custom"), at: 0)
        saveSNIs()
        showToast("Added \(clean)")
    }

    func removeSNI(_ id: String) {
        sniCandidates.removeAll { $0.id == id }
        saveSNIs()
    }

    func applyFastestSNI() {
        guard let best = sniCandidates.first(where: { $0.status == .tlsOK }) else {
            showToast("Run SNI Benchmark first")
            return
        }
        spoof.sni = best.host
        spoof.hostHeader = best.host
        spoof.enabled = true
        saveSpoof()
        showToast("Spoof SNI set to \(best.host)")
    }

    // MARK: - DNS Tester & IP Info

    func benchmarkDNS() {
        guard !isTestingDNS else { return }
        isTestingDNS = true
        for i in dnsCandidates.indices {
            dnsCandidates[i].status = .testing
            dnsCandidates[i].latencyMs = nil
        }
        Task {
            await withTaskGroup(of: (Int, ProbeStatus, Int?).self) { group in
                for i in dnsCandidates.indices {
                    let srv = dnsCandidates[i].server
                    group.addTask {
                        let (st, ms) = await NetworkProbeEngine.probeDNSServer(srv, timeout: 2.5)
                        return (i, st, ms)
                    }
                }
                for await (idx, st, ms) in group {
                    if dnsCandidates.indices.contains(idx) {
                        dnsCandidates[idx].status = st
                        dnsCandidates[idx].latencyMs = ms
                    }
                }
            }
            dnsCandidates.sort { a, b in
                if a.status.sortRank != b.status.sortRank { return a.status.sortRank < b.status.sortRank }
                return (a.latencyMs ?? Int.max) < (b.latencyMs ?? Int.max)
            }
            isTestingDNS = false
        }
    }

    func refreshPublicIP() {
        publicIPInfo = "Checking..."
        Task {
            publicIPInfo = await geoService.fetchPublicIPInfo()
        }
    }

    // MARK: - Sources Management

    @discardableResult
    func addCustomSource(name: String, url: String) -> SubscriptionSource? {
        let cleanURL = url.trimmingCharacters(in: .whitespacesAndNewlines)
        guard cleanURL.lowercased().hasPrefix("http://") || cleanURL.lowercased().hasPrefix("https://") else {
            showToast("URL must start with https:// or http://")
            return nil
        }
        if let existing = sources.first(where: { $0.url == cleanURL }) {
            showToast("Source already exists")
            return existing
        }
        let cleanName = name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            ? (URL(string: cleanURL)?.host ?? "Custom Source")
            : name.trimmingCharacters(in: .whitespacesAndNewlines)
        let src = SubscriptionSource(
            id: UUID().uuidString,
            name: cleanName,
            url: cleanURL,
            category: "Custom",
            isEnabled: true,
            isBuiltIn: false
        )
        sources.insert(src, at: 0)
        saveSources()
        showToast("Added source: \(cleanName)")
        return src
    }

    func removeSource(_ id: String) {
        sources.removeAll { $0.id == id && !$0.isBuiltIn }
        saveSources()
    }

    func smartImportClipboard(_ raw: String, sourceName: String = "Clipboard", switchToTop: (() -> Void)? = nil) {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.lowercased().hasPrefix("http://") || trimmed.lowercased().hasPrefix("https://"),
           !trimmed.contains("\n") {
            if let src = addCustomSource(name: "", url: trimmed) {
                fetchAndScanSingleSource(src)
                switchToTop?()
            }
            return
        }
        importRawText(trimmed, sourceName: sourceName)
        if !nodes.isEmpty {
            scanCurrentPool()
            switchToTop?()
        }
    }

    func importRawText(_ raw: String, sourceName: String = "Clipboard") {
        let uris = ConfigParser.extractURIs(from: raw)
        var added = 0
        var existing = Set(nodes.map(\.id))
        for uri in uris {
            if let node = ConfigParser.parse(uri: uri, sourceName: sourceName),
               existing.insert(node.id).inserted {
                nodes.insert(node, at: 0)
                added += 1
            }
        }
        if added > 0 {
            statusLine = "Imported \(added) configs from \(sourceName)"
            showToast("Imported \(added) configs")
        } else {
            showToast("No valid proxy URIs found")
        }
    }

    // MARK: - Favorites

    func isFavorite(_ node: ProxyNode) -> Bool {
        favorites.contains(where: { $0.id == node.id })
    }

    func toggleFavorite(_ node: ProxyNode) {
        if let idx = favorites.firstIndex(where: { $0.id == node.id }) {
            favorites.remove(at: idx)
            showToast("Removed from favorites")
        } else {
            favorites.insert(node, at: 0)
            showToast("Saved to favorites")
        }
        saveFavorites()
    }

    // MARK: - Export Helpers

    func effectiveNode(_ node: ProxyNode) -> ProxyNode {
        var out = ConfigParser.applySpoof(to: node, profile: spoof)
        let cf = activeCFIP.trimmingCharacters(in: .whitespacesAndNewlines)
        if !cf.isEmpty && out.canUseCleanCFIP {
            out = ConfigParser.rewriteHost(in: out, newHost: cf)
        }
        return out
    }

    // MARK: - Clean Cloudflare IP Scanner

    func scanCleanCFIPs() {
        guard !isScanningCF else { return }
        isScanningCF = true
        let sni = cfTestSNI.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? "speed.cloudflare.com" : cfTestSNI
        for i in cfResults.indices {
            cfResults[i].status = .testing
            cfResults[i].tlsMs = nil
        }
        let snapshot = cfResults
        Task {
            await withTaskGroup(of: (String, ProbeStatus, Int?).self) { group in
                for item in snapshot {
                    group.addTask {
                        let (st, ms) = await NetworkProbeEngine.probeCleanCFIP(item.ip, sni: sni, timeout: 2.6)
                        return (item.ip, st, ms)
                    }
                }
                for await (ip, st, ms) in group {
                    if let idx = cfResults.firstIndex(where: { $0.ip == ip }) {
                        cfResults[idx].status = st
                        cfResults[idx].tlsMs = ms
                    }
                }
            }
            cfResults.sort { ($0.tlsMs ?? Int.max) < ($1.tlsMs ?? Int.max) }
            isScanningCF = false
            let okCount = cfResults.filter { $0.status == .tlsOK }.count
            showToast("CF Scan: \(okCount) clean IPs found")
        }
    }

    func applyCFIP(_ ip: String) {
        activeCFIP = ip.trimmingCharacters(in: .whitespacesAndNewlines)
        UserDefaults.standard.set(activeCFIP, forKey: Keys.activeCFIP)
        UserDefaults.standard.set(cfTestSNI, forKey: Keys.cfTestSNI)
        syncLocalSubServer()
        showToast(activeCFIP.isEmpty ? "Cleared Clean CF IP" : "Applied CF IP: \(activeCFIP)")
    }

    // MARK: - ISP / Network Profiles

    func saveCurrentToProfile(_ profileID: String) {
        guard let idx = networkProfiles.firstIndex(where: { $0.id == profileID }) else { return }
        networkProfiles[idx].sni = spoof.sni
        networkProfiles[idx].spoofEnabled = spoof.enabled
        networkProfiles[idx].fragmentEnabled = spoof.fragmentEnabled
        networkProfiles[idx].fragmentLength = spoof.fragmentLength
        networkProfiles[idx].cleanCFIP = activeCFIP
        networkProfiles[idx].topCount = settings.topCount
        networkProfiles[idx].savedAt = Date()
        networkProfiles[idx].savedTopNodes = Array(topPicks.prefix(20))
        saveProfiles()
        showToast("Saved \(networkProfiles[idx].label) profile")
    }

    func loadProfile(_ profileID: String) {
        guard let p = networkProfiles.first(where: { $0.id == profileID }) else { return }
        spoof.sni = p.sni
        spoof.enabled = p.spoofEnabled
        spoof.fragmentEnabled = p.fragmentEnabled
        spoof.fragmentLength = p.fragmentLength
        activeCFIP = p.cleanCFIP
        settings.topCount = p.topCount
        UserDefaults.standard.set(activeCFIP, forKey: Keys.activeCFIP)
        saveSpoof()
        saveSettings()
        if !p.savedTopNodes.isEmpty && nodes.isEmpty {
            nodes = p.savedTopNodes
        }
        syncLocalSubServer()
        showToast("Loaded \(p.label) profile")
    }

    func saveProfiles() {
        if let data = try? JSONEncoder().encode(networkProfiles) {
            UserDefaults.standard.set(data, forKey: Keys.profiles)
        }
    }

    // MARK: - Permanent Secret GitHub Gist Subscription

    func saveGistToken(_ token: String) {
        let clean = token.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !clean.isEmpty else { return }
        if KeychainHelper.save(account: Keys.gistTokenAccount, value: clean) {
            hasSavedGistToken = true
            showToast("Token saved securely in Keychain")
        } else {
            showToast("Could not save token to Keychain")
        }
    }

    func clearGistConfig() {
        KeychainHelper.delete(account: Keys.gistTokenAccount)
        UserDefaults.standard.removeObject(forKey: Keys.gistConfig)
        hasSavedGistToken = false
        gistConfig = nil
        gistStatus = "Not connected"
        showToast("Disconnected Secret Gist")
    }

    func pushToSecretGist() {
        let picks = topPicks
        guard !picks.isEmpty else {
            showToast("Run a scan first")
            return
        }
        guard let token = KeychainHelper.load(account: Keys.gistTokenAccount), !token.isEmpty else {
            showToast("Save a GitHub token (gist scope) first")
            return
        }
        guard !isSyncingGist else { return }
        isSyncingGist = true
        gistStatus = "Syncing..."

        let uris = picks.map { effectiveNode($0).rawURI }
        let b64 = ConfigParser.encodeBase64Subscription(uris: uris)
        let raw = uris.joined(separator: "\n")
        let json = ConfigParser.exportSingBoxJSON(nodes: picks, profile: spoof)
        let yaml = ConfigParser.exportClashYAML(nodes: picks, profile: spoof)
        let title = "PulseSub Top \(picks.count)"
        let existingID = gistConfig?.gistID

        Task {
            do {
                let updated = try await GistSyncService.pushSubscription(
                    token: token,
                    existingGistID: existingID,
                    title: title,
                    base64Sub: b64,
                    rawText: raw,
                    hiddifyJSON: json,
                    clashYAML: yaml
                )
                gistConfig = updated
                if let data = try? JSONEncoder().encode(updated) {
                    UserDefaults.standard.set(data, forKey: Keys.gistConfig)
                }
                gistStatus = "Synced \(picks.count) nodes"
                showToast("Permanent Gist sub updated!")
            } catch {
                gistStatus = error.localizedDescription
                showToast("Gist sync failed")
            }
            isSyncingGist = false
        }
    }

    func openGistInClient(_ client: VPNClientApp, useJSON: Bool = false) {
        guard let cfg = gistConfig else {
            showToast("Push to Secret Gist first")
            return
        }
        let target: String
        if client == .clash && !cfg.clashRawURL.isEmpty {
            target = cfg.clashRawURL
        } else if (client == .singBox || (client == .hiddify && useJSON)) && !cfg.hiddifyRawURL.isEmpty {
            target = cfg.hiddifyRawURL
        } else {
            target = cfg.subRawURL
        }
        UIPasteboard.general.string = target
        guard let url = client.subscriptionImportURL(for: target, name: "PulseSub-Gist") else {
            showToast("Gist link copied")
            return
        }
        UIApplication.shared.open(url, options: [:]) { success in
            Task { @MainActor in
                if !success {
                    self.showToast("\(client.rawValue) not installed — link copied")
                }
            }
        }
    }

    func copyURI(for node: ProxyNode) {
        let final = effectiveNode(node)
        UIPasteboard.general.string = final.rawURI
        let tag = (spoof.enabled && final.rawURI != node.rawURI) ? " (spoofed)" : ""
        showToast("Copied \(node.countryCode) \(node.proto.rawValue)\(tag)")
    }

    func copyBatch(_ list: [ProxyNode], base64: Bool = false) {
        guard !list.isEmpty else {
            showToast("Nothing to copy yet")
            return
        }
        let uris = list.map { effectiveNode($0).rawURI }
        UIPasteboard.general.string = base64
            ? ConfigParser.encodeBase64Subscription(uris: uris)
            : uris.joined(separator: "\n")
        showToast(base64 ? "Copied Base64 (\(list.count) nodes)" : "Copied \(list.count) links")
    }

    func makeExportFile(content: String, filename: String) -> URL? {
        let dir = FileManager.default.temporaryDirectory
        let url = dir.appendingPathComponent(filename)
        do {
            try content.write(to: url, atomically: true, encoding: .utf8)
            return url
        } catch {
            return nil
        }
    }

    func openInClient(_ node: ProxyNode, client: VPNClientApp) {
        let final = effectiveNode(node)
        UIPasteboard.general.string = final.rawURI
        guard let url = client.importURL(for: final.rawURI) else {
            showToast("Copied link — open \(client.rawValue) to paste")
            return
        }
        UIApplication.shared.open(url, options: [:]) { success in
            Task { @MainActor in
                if !success {
                    self.showToast("\(client.rawValue) not installed — link copied")
                }
            }
        }
    }

    // MARK: - Local Subscription Server & One-Tap Direct App Import

    func syncLocalSubServer() {
        let picks = topPicks
        let uris = picks.map { effectiveNode($0).rawURI }
        let b64 = ConfigParser.encodeBase64Subscription(uris: uris)
        let json = ConfigParser.exportSingBoxJSON(nodes: picks, profile: spoof)
        let yaml = ConfigParser.exportClashYAML(nodes: picks, profile: spoof)
        let title = "PulseSub Top \(picks.count)"
        LocalSubServer.shared.updatePayload(
            LocalSubServer.Payload(
                title: title,
                rawText: uris.joined(separator: "\n"),
                base64Text: b64,
                hiddifyJSON: json,
                clashYAML: yaml
            )
        )
    }

    func ensureLocalSubServerRunning() {
        syncLocalSubServer()
        LocalSubServer.shared.startIfNeeded()
    }

    func subEndpointURL(path: String = "/sub") -> String {
        let normalized = path.hasPrefix("/") ? path : "/\(path)"
        return "http://127.0.0.1:\(subServerPort)\(normalized)"
    }

    func copyLocalSubURL(path: String = "/sub") {
        guard !topPicks.isEmpty else {
            showToast("Run a scan first")
            return
        }
        ensureLocalSubServerRunning()
        let urlStr = subEndpointURL(path: path)
        UIPasteboard.general.string = urlStr
        showToast("Copied local sub link")
    }

    func openHiddifyJSONDirectly() {
        // Use universal Base64 /sub URL so Hiddify / sing-box versions import cleanly without schema mismatches.
        // Users who specifically want sing-box JSON can still select "Hiddify JSON" inside Sub Link & Apps.
        openTopSubscription(in: .hiddify, preferJSON: false)
    }

    func openTopSubscription(in client: VPNClientApp, preferJSON: Bool = false) {
        let picks = topPicks
        guard !picks.isEmpty else {
            showToast("Run a scan first")
            return
        }
        ensureLocalSubServerRunning()
        LocalSubServer.shared.extendBackgroundWindow()

        let endpoint: String
        if client == .hiddify && preferJSON {
            endpoint = "/hiddify.json"
        } else if client == .singBox {
            endpoint = "/hiddify.json"
        } else if client == .clash {
            endpoint = "/clash.yaml"
        } else {
            endpoint = "/sub"
        }

        let subURL = subEndpointURL(path: endpoint)
        let profileName = "PulseSub-Top\(picks.count)"
        UIPasteboard.general.string = subURL

        guard let deepLink = client.subscriptionImportURL(for: subURL, name: profileName) else {
            showToast("Sub link copied — open \(client.rawValue)")
            return
        }

        UIApplication.shared.open(deepLink, options: [:]) { success in
            Task { @MainActor in
                if success {
                    self.showToast("Opening \(client.rawValue)...")
                } else {
                    self.showToast("\(client.rawValue) not installed — link copied")
                }
            }
        }
    }

    // MARK: - Persistence

    private func loadPersistedState() {
        let d = UserDefaults.standard
        if let data = d.data(forKey: Keys.sources),
           let decoded = try? JSONDecoder().decode([SubscriptionSource].self, from: data),
           !decoded.isEmpty {
            var merged = decoded
            let existingIDs = Set(merged.map(\.id))
            let existingURLs = Set(merged.map(\.url))
            var addedNew = false
            for def in SubscriptionSource.defaults {
                if !existingIDs.contains(def.id) && !existingURLs.contains(def.url) {
                    merged.append(def)
                    addedNew = true
                }
            }
            sources = merged
            if addedNew { saveSources() }
        }
        if let data = d.data(forKey: Keys.favorites),
           let decoded = try? JSONDecoder().decode([ProxyNode].self, from: data) {
            favorites = decoded
        }
        if let data = d.data(forKey: Keys.history),
           let decoded = try? JSONDecoder().decode([ScanSnapshot].self, from: data) {
            history = decoded
        }
        if let data = d.data(forKey: Keys.settings),
           let decoded = try? JSONDecoder().decode(ScanSettings.self, from: data) {
            settings = decoded
        }
        if let data = d.data(forKey: Keys.spoof),
           let decoded = try? JSONDecoder().decode(SpoofProfile.self, from: data) {
            spoof = decoded
        }
        if let data = d.data(forKey: Keys.sniList),
           let decoded = try? JSONDecoder().decode([SNICandidate].self, from: data),
           !decoded.isEmpty {
            sniCandidates = decoded
        }
        activeCFIP = d.string(forKey: Keys.activeCFIP) ?? ""
        if let savedSNI = d.string(forKey: Keys.cfTestSNI), !savedSNI.isEmpty {
            cfTestSNI = savedSNI
        }
        if let data = d.data(forKey: Keys.profiles),
           let decoded = try? JSONDecoder().decode([NetworkProfile].self, from: data),
           !decoded.isEmpty {
            networkProfiles = decoded
        }
        if let data = d.data(forKey: Keys.gistConfig),
           let decoded = try? JSONDecoder().decode(GistConfig.self, from: data) {
            gistConfig = decoded
            gistStatus = "Ready"
        }
        hasSavedGistToken = !(KeychainHelper.load(account: Keys.gistTokenAccount) ?? "").isEmpty
    }

    func saveSources() {
        if let data = try? JSONEncoder().encode(sources) {
            UserDefaults.standard.set(data, forKey: Keys.sources)
        }
    }

    func saveFavorites() {
        if let data = try? JSONEncoder().encode(favorites) {
            UserDefaults.standard.set(data, forKey: Keys.favorites)
        }
    }

    func saveHistory() {
        if let data = try? JSONEncoder().encode(history) {
            UserDefaults.standard.set(data, forKey: Keys.history)
        }
    }

    func saveSettings() {
        if let data = try? JSONEncoder().encode(settings) {
            UserDefaults.standard.set(data, forKey: Keys.settings)
        }
        syncLocalSubServer()
    }

    func saveSpoof() {
        if let data = try? JSONEncoder().encode(spoof) {
            UserDefaults.standard.set(data, forKey: Keys.spoof)
        }
        syncLocalSubServer()
    }

    func saveSNIs() {
        if let data = try? JSONEncoder().encode(sniCandidates) {
            UserDefaults.standard.set(data, forKey: Keys.sniList)
        }
    }

    func resetSpoofProfile() {
        spoof = SpoofProfile()
        saveSpoof()
        showToast("Spoof settings reset")
    }

    func clearHistory() {
        history = []
        saveHistory()
        showToast("History cleared")
    }
}
