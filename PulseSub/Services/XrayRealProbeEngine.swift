import Foundation
import CoreXray

/// End-to-end real proxy tunnel tester powered by official `XTLS/libXray` (`CoreXray-Swift`).
/// Runs pure userspace Xray instances inside the app (no Apple VPN / NetworkExtension entitlement needed)
/// to send a real HTTP `generate_204` request *through* each candidate's encrypted tunnel.
enum XrayRealProbeEngine {
    struct RealProbeResult: Sendable {
        let nodeID: String
        let succeeded: Bool
        let realLatencyMs: Int?
        let failureReason: String?
    }

    static let defaultTestURL = "https://www.google.com/generate_204"
    static let fallbackTestURL = "https://cp.cloudflare.com/generate_204"

    /// Converts a single `ProxyNode` (already spoofed / CF-IP-rewritten if enabled) into a compact
    /// Xray outbound JSON document accepted by `Xray.shared.ping`.
    /// Uses libXray's native share-link converter for VLESS/Trojan/SS/Hysteria2,
    /// and constructs a clean Xray outbound JSON directly for VMess (since libXray drops `vmess://` links).
    static func buildOutboundJSON(for node: ProxyNode) -> String? {
        if node.proto == .vmess {
            return buildVMessOutboundJSON(for: node)
        }
        if node.proto == .tuic {
            return nil
        }
        do {
            let cfg = try Xray.shared.configuration(.shareLinks(node.rawURI))
            return cfg.json
        } catch {
            return nil
        }
    }

    /// Tests a batch of up to 5 nodes concurrently through real Xray-core tunnels.
    /// Blocking work runs safely off the main actor inside `Task.detached`.
    static func probeBatch(
        _ nodes: [ProxyNode],
        timeoutSeconds: Int = 6,
        testURL: String = defaultTestURL
    ) async -> [RealProbeResult] {
        guard !nodes.isEmpty else { return [] }
        let slice = Array(nodes.prefix(5))

        return await Task.detached(priority: .userInitiated) {
            var targets: [XrayPingTarget] = []
            var mappedNodeIDs: [String] = []
            var immediateResults: [RealProbeResult] = []

            for node in slice {
                if let json = buildOutboundJSON(for: node) {
                    targets.append(Xray.shared.pingTarget(config: json))
                    mappedNodeIDs.append(node.id)
                } else {
                    immediateResults.append(
                        RealProbeResult(
                            nodeID: node.id,
                            succeeded: false,
                            realLatencyMs: nil,
                            failureReason: "Unsupported/invalid config for Xray-core"
                        )
                    )
                }
            }

            guard !targets.isEmpty else { return immediateResults }

            do {
                let options = try Xray.shared.pingOptions(
                    timeoutSeconds: max(3, min(12, timeoutSeconds)),
                    testURL: testURL
                )
                let rawResults = try Xray.shared.ping(targets, options: options)
                for (i, res) in rawResults.enumerated() {
                    let id = mappedNodeIDs[i]
                    if res.succeeded && res.latencyMilliseconds > 0 {
                        immediateResults.append(
                            RealProbeResult(
                                nodeID: id,
                                succeeded: true,
                                realLatencyMs: res.latencyMilliseconds,
                                failureReason: nil
                            )
                        )
                    } else {
                        immediateResults.append(
                            RealProbeResult(
                                nodeID: id,
                                succeeded: false,
                                realLatencyMs: nil,
                                failureReason: res.failureReason ?? "Tunnel failed"
                            )
                        )
                    }
                }
            } catch {
                for id in mappedNodeIDs {
                    immediateResults.append(
                        RealProbeResult(
                            nodeID: id,
                            succeeded: false,
                            realLatencyMs: nil,
                            failureReason: error.localizedDescription
                        )
                    )
                }
            }
            return immediateResults
        }.value
    }

    // MARK: - VMess Xray Outbound Builder

    private static func buildVMessOutboundJSON(for node: ProxyNode) -> String? {
        guard !node.host.isEmpty, node.port > 0, !node.credential.isEmpty else { return nil }

        var stream: [String: Any] = [
            "network": normalizedNetwork(node.transport)
        ]

        if node.security == .tls || node.security == .reality {
            stream["security"] = "tls"
            var tls: [String: Any] = [
                "serverName": node.effectiveSNI,
                "allowInsecure": node.allowInsecure
            ]
            if !node.fingerprint.isEmpty && node.fingerprint != "keep" {
                tls["fingerprint"] = node.fingerprint
            }
            if !node.alpn.isEmpty {
                tls["alpn"] = node.alpn.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }
            }
            stream["tlsSettings"] = tls
        } else {
            stream["security"] = "none"
        }

        switch normalizedNetwork(node.transport) {
        case "ws":
            var ws: [String: Any] = ["path": node.path.isEmpty ? "/" : node.path]
            if !node.hostHeader.isEmpty {
                ws["headers"] = ["Host": node.hostHeader]
            }
            stream["wsSettings"] = ws
        case "grpc":
            stream["grpcSettings"] = ["serviceName": node.path]
        case "httpupgrade":
            var hu: [String: Any] = ["path": node.path.isEmpty ? "/" : node.path]
            if !node.hostHeader.isEmpty { hu["host"] = node.hostHeader }
            stream["httpupgradeSettings"] = hu
        case "xhttp":
            var xh: [String: Any] = ["path": node.path.isEmpty ? "/" : node.path]
            if !node.hostHeader.isEmpty { xh["host"] = node.hostHeader }
            stream["xhttpSettings"] = xh
        default:
            break
        }

        let outbound: [String: Any] = [
            "tag": "proxy",
            "protocol": "vmess",
            "settings": [
                "vnext": [
                    [
                        "address": node.host,
                        "port": node.port,
                        "users": [
                            [
                                "id": node.credential,
                                "alterId": 0,
                                "security": "auto"
                            ]
                        ]
                    ]
                ]
            ],
            "streamSettings": stream
        ]

        let root: [String: Any] = ["outbounds": [outbound]]
        guard let data = try? JSONSerialization.data(withJSONObject: root, options: []),
              let str = String(data: data, encoding: .utf8) else {
            return nil
        }
        return str
    }

    private static func normalizedNetwork(_ t: String) -> String {
        switch t.lowercased() {
        case "ws", "websocket": return "ws"
        case "grpc": return "grpc"
        case "httpupgrade": return "httpupgrade"
        case "xhttp", "splithttp": return "xhttp"
        default: return "tcp"
        }
    }
}
