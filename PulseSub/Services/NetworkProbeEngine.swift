import Foundation
import Combine
import Network
import Security

final class OneShotFlag: @unchecked Sendable {
    private let lock = NSLock()
    private var finished = false

    func claim() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        if finished { return false }
        finished = true
        return true
    }
}

final class NetworkMonitor: ObservableObject {
    @Published var currentKind: NetworkKind = .unknown
    private let monitor = NWPathMonitor()
    private let queue = DispatchQueue(label: "com.ehsanboy88.pulsesub.path")

    init() {
        monitor.pathUpdateHandler = { [weak self] path in
            let kind: NetworkKind
            if path.status != .satisfied {
                kind = .offline
            } else if path.usesInterfaceType(.wifi) {
                kind = .wifi
            } else if path.usesInterfaceType(.cellular) {
                kind = .cellular
            } else if path.usesInterfaceType(.wiredEthernet) {
                kind = .ethernet
            } else {
                kind = .unknown
            }
            DispatchQueue.main.async {
                self?.currentKind = kind
            }
        }
        monitor.start(queue: queue)
    }

    deinit {
        monitor.cancel()
    }
}

enum NetworkProbeEngine {
    struct ProbeOutcome: Sendable {
        let status: ProbeStatus
        let latencyMs: Int?
        let tlsLatencyMs: Int?
        let jitterMs: Int?
        let wsVerified: Bool?
        let qualityScore: Int?
        let testedSNI: String?
    }

    static func computeScore(
        status: ProbeStatus,
        tcpMs: Int?,
        tlsMs: Int?,
        jitterMs: Int?,
        wsVerified: Bool?,
        isReality: Bool
    ) -> Int? {
        guard status.isAlive, let tcp = tcpMs else { return nil }
        var score = 100
        // Latency penalty
        score -= min(45, tcp / 14)
        if let tls = tlsMs {
            score -= min(22, tls / 45)
        } else if status == .tcpOK {
            score -= 18
        }
        // Jitter penalty
        if let j = jitterMs {
            score -= min(18, j / 12)
        }
        // Protocol / deep-probe bonuses
        if isReality { score += 10 }
        if wsVerified == true { score += 12 }
        if wsVerified == false { score -= 24 }
        return max(1, min(100, score))
    }

    static func probeNode(
        _ node: ProxyNode,
        timeout: Double,
        checkTLS: Bool,
        checkWS: Bool = true,
        doublePass: Bool,
        overrideSNI: String? = nil
    ) async -> ProbeOutcome {
        if node.proto.isUDPOnly {
            return ProbeOutcome(status: .udpReady, latencyMs: nil, tlsLatencyMs: nil, jitterMs: nil, wsVerified: nil, qualityScore: nil, testedSNI: nil)
        }

        let targetSNI: String? = {
            if let ov = overrideSNI?.trimmingCharacters(in: .whitespacesAndNewlines), !ov.isEmpty {
                return ov
            }
            return node.effectiveSNI
        }()

        let shouldTLS = checkTLS && node.security != .none && node.proto != .shadowsocks && (node.transport == "tcp" || node.transport == "ws" || node.transport == "grpc" || node.transport == "xhttp" || node.transport == "httpupgrade" || node.transport == "raw" || node.transport.isEmpty)
        let shouldWS = checkWS && node.security == .tls && node.transport == "ws" && node.proto != .shadowsocks

        // Pass 1: TCP handshake RTT
        let tcp1 = await tcpConnect(host: node.host, port: node.port, timeout: timeout)
        guard case .success(let tcpMs1) = tcp1 else {
            return ProbeOutcome(status: failureStatus(tcp1), latencyMs: nil, tlsLatencyMs: nil, jitterMs: nil, wsVerified: nil, qualityScore: nil, testedSNI: targetSNI)
        }

        var finalTCP = tcpMs1
        var jitter: Int? = nil
        if doublePass {
            if Task.isCancelled {
                return ProbeOutcome(status: .timeout, latencyMs: nil, tlsLatencyMs: nil, jitterMs: nil, wsVerified: nil, qualityScore: nil, testedSNI: targetSNI)
            }
            let tcp2 = await tcpConnect(host: node.host, port: node.port, timeout: timeout)
            if case .success(let tcpMs2) = tcp2 {
                finalTCP = (tcpMs1 + tcpMs2) / 2
                jitter = abs(tcpMs1 - tcpMs2)
            }
        }

        // Pass 2: Optional TLS / SNI ClientHello handshake probe (+ deep WS upgrade verification)
        if shouldTLS, let sni = targetSNI, !sni.isEmpty {
            if shouldWS {
                let wsHost = node.hostHeader.isEmpty ? sni : node.hostHeader
                let wsPath = node.path.isEmpty ? "/" : (node.path.hasPrefix("/") ? node.path : "/\(node.path)")
                let res = await tlsWebSocketProbe(host: node.host, port: node.port, sni: sni, httpHost: wsHost, path: wsPath, timeout: timeout + 1.0)
                switch res {
                case .verified(let tlsMs):
                    let sc = computeScore(status: .tlsOK, tcpMs: finalTCP, tlsMs: tlsMs, jitterMs: jitter, wsVerified: true, isReality: false)
                    return ProbeOutcome(status: .tlsOK, latencyMs: finalTCP, tlsLatencyMs: tlsMs, jitterMs: jitter, wsVerified: true, qualityScore: sc, testedSNI: sni)
                case .tlsOnly(let tlsMs):
                    let sc = computeScore(status: .tlsOK, tcpMs: finalTCP, tlsMs: tlsMs, jitterMs: jitter, wsVerified: false, isReality: false)
                    return ProbeOutcome(status: .tlsOK, latencyMs: finalTCP, tlsLatencyMs: tlsMs, jitterMs: jitter, wsVerified: false, qualityScore: sc, testedSNI: sni)
                case .reset:
                    return ProbeOutcome(status: .reset, latencyMs: finalTCP, tlsLatencyMs: nil, jitterMs: jitter, wsVerified: false, qualityScore: nil, testedSNI: sni)
                case .failed:
                    let sc = computeScore(status: .tcpOK, tcpMs: finalTCP, tlsMs: nil, jitterMs: jitter, wsVerified: false, isReality: false)
                    return ProbeOutcome(status: .tcpOK, latencyMs: finalTCP, tlsLatencyMs: nil, jitterMs: jitter, wsVerified: false, qualityScore: sc, testedSNI: sni)
                }
            }

            let tlsResult = await tlsConnect(host: node.host, port: node.port, sni: sni, timeout: timeout + 0.8)
            switch tlsResult {
            case .success(let tlsMs):
                let sc = computeScore(status: .tlsOK, tcpMs: finalTCP, tlsMs: tlsMs, jitterMs: jitter, wsVerified: nil, isReality: node.security == .reality)
                return ProbeOutcome(status: .tlsOK, latencyMs: finalTCP, tlsLatencyMs: tlsMs, jitterMs: jitter, wsVerified: nil, qualityScore: sc, testedSNI: sni)
            case .failure(let kind):
                if kind == .reset {
                    return ProbeOutcome(status: .reset, latencyMs: finalTCP, tlsLatencyMs: nil, jitterMs: jitter, wsVerified: nil, qualityScore: nil, testedSNI: sni)
                }
                let sc = computeScore(status: .tcpOK, tcpMs: finalTCP, tlsMs: nil, jitterMs: jitter, wsVerified: nil, isReality: node.security == .reality)
                return ProbeOutcome(status: .tcpOK, latencyMs: finalTCP, tlsLatencyMs: nil, jitterMs: jitter, wsVerified: nil, qualityScore: sc, testedSNI: sni)
            }
        }

        let sc = computeScore(status: .tcpOK, tcpMs: finalTCP, tlsMs: nil, jitterMs: jitter, wsVerified: nil, isReality: node.security == .reality)
        return ProbeOutcome(status: .tcpOK, latencyMs: finalTCP, tlsLatencyMs: nil, jitterMs: jitter, wsVerified: nil, qualityScore: sc, testedSNI: targetSNI)
    }

    static func probeCleanCFIP(_ ip: String, sni: String = "speed.cloudflare.com", timeout: Double = 2.6) async -> (ProbeStatus, Int?) {
        let hostSNI = sni.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? "speed.cloudflare.com" : sni
        let res = await tlsConnect(host: ip, port: 443, sni: hostSNI, timeout: timeout)
        switch res {
        case .success(let ms): return (.tlsOK, ms)
        case .failure(.reset): return (.reset, nil)
        case .failure(.timeout): return (.timeout, nil)
        case .failure(.other): return (.failed, nil)
        }
    }

    private enum WSProbeOutcome {
        case verified(Int)
        case tlsOnly(Int)
        case reset
        case failed
    }

    /// Sends a minimal HTTP/1.1 WebSocket Upgrade probe inside TLS to distinguish genuine WS edges
    /// from hijacked/dead TLS endpoints that accept port 443 but drop application traffic.
    private static func tlsWebSocketProbe(host: String, port: Int, sni: String, httpHost: String, path: String, timeout: Double) async -> WSProbeOutcome {
        guard let nwPort = NWEndpoint.Port(rawValue: UInt16(clamping: port)) else { return .failed }
        let tlsOptions = NWProtocolTLS.Options()
        sec_protocol_options_set_tls_server_name(tlsOptions.securityProtocolOptions, sni)
        let verifyQueue = DispatchQueue(label: "com.ehsanboy88.pulsesub.wsverify.\(UUID().uuidString.prefix(8))")
        sec_protocol_options_set_verify_block(tlsOptions.securityProtocolOptions, { _, _, complete in
            complete(true)
        }, verifyQueue)

        let tcpOptions = NWProtocolTCP.Options()
        tcpOptions.connectionTimeout = max(2, Int(ceil(timeout)))

        let params = NWParameters(tls: tlsOptions, tcp: tcpOptions)
        let conn = NWConnection(host: NWEndpoint.Host(host), port: nwPort, using: params)
        let queue = DispatchQueue(label: "com.ehsanboy88.pulsesub.ws.\(UUID().uuidString.prefix(8))")
        let flag = OneShotFlag()
        let start = CFAbsoluteTimeGetCurrent()

        let reqStr = [
            "GET \(path) HTTP/1.1",
            "Host: \(httpHost)",
            "Upgrade: websocket",
            "Connection: Upgrade",
            "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==",
            "Sec-WebSocket-Version: 13",
            "User-Agent: Mozilla/5.0",
            "",
            ""
        ].joined(separator: "\r\n")

        return await withTaskCancellationHandler {
            await withCheckedContinuation { continuation in
                let timer = DispatchWorkItem {
                    if flag.claim() {
                        conn.cancel()
                        continuation.resume(returning: .failed)
                    }
                }
                queue.asyncAfter(deadline: .now() + timeout, execute: timer)

                conn.stateUpdateHandler = { state in
                    switch state {
                    case .ready:
                        let tlsElapsed = max(1, Int(((CFAbsoluteTimeGetCurrent() - start) * 1000.0).rounded()))
                        conn.send(content: Data(reqStr.utf8), completion: .contentProcessed { sendErr in
                            if sendErr != nil {
                                if flag.claim() {
                                    timer.cancel()
                                    conn.cancel()
                                    continuation.resume(returning: .tlsOnly(tlsElapsed))
                                }
                                return
                            }
                            conn.receive(minimumIncompleteLength: 1, maximumLength: 1024) { data, _, _, _ in
                                guard flag.claim() else { return }
                                timer.cancel()
                                conn.cancel()
                                if let data, let resp = String(data: data, encoding: .utf8), resp.hasPrefix("HTTP/") {
                                    let head = resp.prefix(200).lowercased()
                                    // Accept standard WS / CDN edge HTTP codes; reject obvious ISP block pages
                                    let isBlockPage = head.contains("peyvandha") || head.contains("10.10.34.") || head.contains("blocked")
                                    if !isBlockPage && (resp.contains(" 101 ") || resp.contains(" 400 ") || resp.contains(" 403 ") || resp.contains(" 404 ") || resp.contains(" 426 ") || resp.contains(" 200 ")) {
                                        continuation.resume(returning: .verified(tlsElapsed))
                                        return
                                    }
                                }
                                continuation.resume(returning: .tlsOnly(tlsElapsed))
                            }
                        })
                    case .failed(let err):
                        if flag.claim() {
                            timer.cancel()
                            conn.cancel()
                            if case .posix(let code) = err, code == .ECONNRESET || code == .ECONNREFUSED {
                                continuation.resume(returning: .reset)
                            } else if case .tls = err {
                                continuation.resume(returning: .reset)
                            } else {
                                continuation.resume(returning: .failed)
                            }
                        }
                    case .cancelled:
                        if flag.claim() {
                            timer.cancel()
                            continuation.resume(returning: .failed)
                        }
                    default:
                        break
                    }
                }
                conn.start(queue: queue)
            }
        } onCancel: {
            conn.cancel()
        }
    }

    static func probeSNIHost(_ sniHost: String, timeout: Double = 3.0) async -> (ProbeStatus, Int?) {
        let clean = sniHost.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !clean.isEmpty else { return (.failed, nil) }
        let res = await tlsConnect(host: clean, port: 443, sni: clean, timeout: timeout)
        switch res {
        case .success(let ms):
            return (.tlsOK, ms)
        case .failure(.reset):
            return (.reset, nil)
        case .failure(.timeout):
            return (.timeout, nil)
        case .failure(.other):
            return (.failed, nil)
        }
    }

    static func probeDNSServer(_ server: String, timeout: Double = 2.5) async -> (ProbeStatus, Int?) {
        let res = await tcpConnect(host: server, port: 53, timeout: timeout)
        switch res {
        case .success(let ms):
            return (.tcpOK, ms)
        case .failure(.reset):
            return (.reset, nil)
        case .failure(.timeout):
            return (.timeout, nil)
        case .failure(.other):
            return (.failed, nil)
        }
    }

    private enum ProbeError: Error {
        case reset
        case timeout
        case other
    }

    private static func failureStatus(_ res: Result<Int, ProbeError>) -> ProbeStatus {
        guard case .failure(let err) = res else { return .failed }
        switch err {
        case .reset: return .reset
        case .timeout: return .timeout
        case .other: return .failed
        }
    }

    private static func tcpConnect(host: String, port: Int, timeout: Double) async -> Result<Int, ProbeError> {
        guard let nwPort = NWEndpoint.Port(rawValue: UInt16(clamping: port)) else {
            return .failure(.other)
        }
        let params = NWParameters.tcp
        params.allowLocalEndpointReuse = true
        let conn = NWConnection(host: NWEndpoint.Host(host), port: nwPort, using: params)
        let queue = DispatchQueue(label: "com.ehsanboy88.pulsesub.tcp.\(UUID().uuidString.prefix(8))")
        let flag = OneShotFlag()
        let start = CFAbsoluteTimeGetCurrent()

        return await withTaskCancellationHandler {
            await withCheckedContinuation { continuation in
                let timer = DispatchWorkItem {
                    if flag.claim() {
                        conn.cancel()
                        continuation.resume(returning: .failure(.timeout))
                    }
                }
                queue.asyncAfter(deadline: .now() + timeout, execute: timer)

                conn.stateUpdateHandler = { state in
                    switch state {
                    case .ready:
                        if flag.claim() {
                            timer.cancel()
                            let elapsed = max(1, Int(((CFAbsoluteTimeGetCurrent() - start) * 1000.0).rounded()))
                            conn.cancel()
                            continuation.resume(returning: .success(elapsed))
                        }
                    case .failed(let err):
                        if flag.claim() {
                            timer.cancel()
                            conn.cancel()
                            if case .posix(let code) = err, code == .ECONNRESET || code == .ECONNREFUSED {
                                continuation.resume(returning: .failure(.reset))
                            } else {
                                continuation.resume(returning: .failure(.other))
                            }
                        }
                    case .cancelled:
                        if flag.claim() {
                            timer.cancel()
                            continuation.resume(returning: .failure(.timeout))
                        }
                    default:
                        break
                    }
                }
                conn.start(queue: queue)
            }
        } onCancel: {
            conn.cancel()
        }
    }

    private static func tlsConnect(host: String, port: Int, sni: String, timeout: Double) async -> Result<Int, ProbeError> {
        guard let nwPort = NWEndpoint.Port(rawValue: UInt16(clamping: port)) else {
            return .failure(.other)
        }
        let tlsOptions = NWProtocolTLS.Options()
        sec_protocol_options_set_tls_server_name(tlsOptions.securityProtocolOptions, sni)
        // Reachability/DPI probe accepts self-signed or REALITY-camouflaged leaf certs;
        // resets and timeouts are still caught accurately by the network layer.
        let verifyQueue = DispatchQueue(label: "com.ehsanboy88.pulsesub.tlsverify.\(UUID().uuidString.prefix(8))")
        sec_protocol_options_set_verify_block(tlsOptions.securityProtocolOptions, { _, _, complete in
            complete(true)
        }, verifyQueue)

        let tcpOptions = NWProtocolTCP.Options()
        tcpOptions.connectionTimeout = max(2, Int(ceil(timeout)))

        let params = NWParameters(tls: tlsOptions, tcp: tcpOptions)
        let conn = NWConnection(host: NWEndpoint.Host(host), port: nwPort, using: params)
        let queue = DispatchQueue(label: "com.ehsanboy88.pulsesub.tls.\(UUID().uuidString.prefix(8))")
        let flag = OneShotFlag()
        let start = CFAbsoluteTimeGetCurrent()

        return await withTaskCancellationHandler {
            await withCheckedContinuation { continuation in
                let timer = DispatchWorkItem {
                    if flag.claim() {
                        conn.cancel()
                        continuation.resume(returning: .failure(.timeout))
                    }
                }
                queue.asyncAfter(deadline: .now() + timeout, execute: timer)

                conn.stateUpdateHandler = { state in
                    switch state {
                    case .ready:
                        if flag.claim() {
                            timer.cancel()
                            let elapsed = max(1, Int(((CFAbsoluteTimeGetCurrent() - start) * 1000.0).rounded()))
                            conn.cancel()
                            continuation.resume(returning: .success(elapsed))
                        }
                    case .failed(let err):
                        if flag.claim() {
                            timer.cancel()
                            conn.cancel()
                            if case .posix(let code) = err, code == .ECONNRESET || code == .ECONNREFUSED {
                                continuation.resume(returning: .failure(.reset))
                            } else if case .tls = err {
                                continuation.resume(returning: .failure(.reset))
                            } else {
                                continuation.resume(returning: .failure(.other))
                            }
                        }
                    case .cancelled:
                        if flag.claim() {
                            timer.cancel()
                            continuation.resume(returning: .failure(.timeout))
                        }
                    default:
                        break
                    }
                }
                conn.start(queue: queue)
            }
        } onCancel: {
            conn.cancel()
        }
    }
}
