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
        let testedSNI: String?
    }

    static func probeNode(
        _ node: ProxyNode,
        timeout: Double,
        checkTLS: Bool,
        doublePass: Bool,
        overrideSNI: String? = nil
    ) async -> ProbeOutcome {
        if node.proto.isUDPOnly {
            return ProbeOutcome(status: .udpReady, latencyMs: nil, tlsLatencyMs: nil, testedSNI: nil)
        }

        let targetSNI: String? = {
            if let ov = overrideSNI?.trimmingCharacters(in: .whitespacesAndNewlines), !ov.isEmpty {
                return ov
            }
            return node.effectiveSNI
        }()

        let shouldTLS = checkTLS && node.security != .none && node.proto != .shadowsocks && (node.transport == "tcp" || node.transport == "ws" || node.transport == "grpc" || node.transport == "xhttp" || node.transport == "httpupgrade" || node.transport == "raw" || node.transport.isEmpty)

        // Pass 1: TCP handshake RTT
        let tcp1 = await tcpConnect(host: node.host, port: node.port, timeout: timeout)
        guard case .success(let tcpMs1) = tcp1 else {
            return ProbeOutcome(status: failureStatus(tcp1), latencyMs: nil, tlsLatencyMs: nil, testedSNI: targetSNI)
        }

        var finalTCP = tcpMs1
        if doublePass {
            if Task.isCancelled {
                return ProbeOutcome(status: .timeout, latencyMs: nil, tlsLatencyMs: nil, testedSNI: targetSNI)
            }
            let tcp2 = await tcpConnect(host: node.host, port: node.port, timeout: timeout)
            if case .success(let tcpMs2) = tcp2 {
                finalTCP = (tcpMs1 + tcpMs2) / 2
            }
        }

        // Pass 2: Optional TLS / SNI ClientHello handshake probe
        if shouldTLS, let sni = targetSNI, !sni.isEmpty {
            let tlsResult = await tlsConnect(host: node.host, port: node.port, sni: sni, timeout: timeout + 0.8)
            switch tlsResult {
            case .success(let tlsMs):
                return ProbeOutcome(status: .tlsOK, latencyMs: finalTCP, tlsLatencyMs: tlsMs, testedSNI: sni)
            case .failure(let kind):
                // Server might speak non-standard TLS or REALITY dropped SNI mismatch
                if kind == .reset {
                    return ProbeOutcome(status: .reset, latencyMs: finalTCP, tlsLatencyMs: nil, testedSNI: sni)
                }
                return ProbeOutcome(status: .tcpOK, latencyMs: finalTCP, tlsLatencyMs: nil, testedSNI: sni)
            }
        }

        return ProbeOutcome(status: .tcpOK, latencyMs: finalTCP, tlsLatencyMs: nil, testedSNI: targetSNI)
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
