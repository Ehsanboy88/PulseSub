import Foundation
import Network
import UIKit

/// Lightweight loopback-only HTTP server (`127.0.0.1`) so VPN apps on the same iPhone
/// (Hiddify, Happ, V2Box, Streisand, Shadowrocket, FoXray, v2RayTun, sing-box, Clash)
/// can import PulseSub's live Top N subscription URL directly with zero external server.
final class LocalSubServer {
    static let shared = LocalSubServer()

    struct Payload {
        var title: String = "PulseSub Top"
        var rawText: String = ""
        var base64Text: String = ""
        var hiddifyJSON: String = "{}"
        var clashYAML: String = "proxies: []\n"
    }

    private let preferredPort: UInt16 = 18443
    private let queue = DispatchQueue(label: "com.ehsanboy88.pulsesub.localserver", qos: .userInitiated)
    private let lock = NSLock()

    private var listener: NWListener?
    private var payload = Payload()
    private var bgTask: UIBackgroundTaskIdentifier = .invalid

    var onStateChange: ((Bool, UInt16, String) -> Void)?

    private(set) var isRunning: Bool = false
    private(set) var activePort: UInt16 = 18443
    private(set) var lastHit: String = ""

    private init() {}

    var baseURL: String {
        "http://127.0.0.1:\(activePort)"
    }

    func updatePayload(_ newPayload: Payload) {
        lock.lock()
        payload = newPayload
        lock.unlock()
    }

    func startIfNeeded() {
        queue.async { [weak self] in
            guard let self else { return }
            if self.listener != nil && self.isRunning {
                return
            }
            self.startListener(port: self.preferredPort, allowFallback: true)
        }
    }

    func stop() {
        queue.async { [weak self] in
            guard let self else { return }
            self.listener?.cancel()
            self.listener = nil
            self.isRunning = false
            self.notifyState()
        }
    }

    /// Requests iOS background execution time (~30s) right before jumping to a VPN client
    /// so `127.0.0.1` stays reachable while the client fetches the subscription URL.
    func extendBackgroundWindow() {
        DispatchQueue.main.async { [weak self] in
            guard let self else { return }
            if self.bgTask != .invalid {
                UIApplication.shared.endBackgroundTask(self.bgTask)
                self.bgTask = .invalid
            }
            self.bgTask = UIApplication.shared.beginBackgroundTask(withName: "PulseSubLocalSub") { [weak self] in
                guard let self else { return }
                if self.bgTask != .invalid {
                    UIApplication.shared.endBackgroundTask(self.bgTask)
                    self.bgTask = .invalid
                }
            }
        }
    }

    private func startListener(port: UInt16, allowFallback: Bool) {
        listener?.cancel()
        listener = nil

        guard let nwPort = NWEndpoint.Port(rawValue: port) else { return }
        let params = NWParameters.tcp
        params.allowLocalEndpointReuse = true
        params.requiredLocalEndpoint = NWEndpoint.hostPort(host: .ipv4(.loopback), port: nwPort)

        do {
            let newListener = try NWListener(using: params)
            newListener.newConnectionHandler = { [weak self] conn in
                self?.handle(connection: conn)
            }
            newListener.stateUpdateHandler = { [weak self] state in
                guard let self else { return }
                switch state {
                case .ready:
                    if let assigned = newListener.port?.rawValue {
                        self.activePort = assigned
                    }
                    self.isRunning = true
                    self.notifyState()
                case .failed:
                    newListener.cancel()
                    self.listener = nil
                    self.isRunning = false
                    if allowFallback {
                        self.startListener(port: 0, allowFallback: false)
                    } else {
                        self.notifyState()
                    }
                case .cancelled:
                    self.isRunning = false
                    self.notifyState()
                default:
                    break
                }
            }
            listener = newListener
            newListener.start(queue: queue)
        } catch {
            if allowFallback {
                startListener(port: 0, allowFallback: false)
            } else {
                isRunning = false
                notifyState()
            }
        }
    }

    private func notifyState() {
        let running = isRunning
        let port = activePort
        let hit = lastHit
        DispatchQueue.main.async { [weak self] in
            self?.onStateChange?(running, port, hit)
        }
    }

    private func handle(connection: NWConnection) {
        connection.start(queue: queue)
        receiveRequest(on: connection, buffer: Data())
    }

    private func receiveRequest(on connection: NWConnection, buffer: Data) {
        connection.receive(minimumIncompleteLength: 1, maximumLength: 16_384) { [weak self] data, _, isComplete, error in
            guard let self else {
                connection.cancel()
                return
            }
            if error != nil {
                connection.cancel()
                return
            }
            var acc = buffer
            if let data {
                acc.append(data)
            }
            let separator = Data("\r\n\r\n".utf8)
            if acc.range(of: separator) != nil || acc.count >= 16_384 || isComplete {
                let reqText = String(decoding: acc, as: UTF8.self)
                let responseData = self.buildResponse(for: reqText)
                connection.send(content: responseData, completion: .contentProcessed { _ in
                    connection.cancel()
                })
            } else {
                self.receiveRequest(on: connection, buffer: acc)
            }
        }
    }

    private func buildResponse(for request: String) -> Data {
        let lines = request.components(separatedBy: "\r\n")
        let firstLine = lines.first ?? "GET /sub HTTP/1.1"
        let parts = firstLine.split(separator: " ")
        let method = parts.first.map(String.init)?.uppercased() ?? "GET"
        let rawTarget = parts.count > 1 ? String(parts[1]) : "/sub"
        let path = rawTarget.split(separator: "?", maxSplits: 1).first.map(String.init)?.lowercased() ?? "/sub"

        var userAgent = ""
        for line in lines.dropFirst() {
            if line.lowercased().hasPrefix("user-agent:") {
                userAgent = line.dropFirst(11).trimmingCharacters(in: .whitespaces).lowercased()
                break
            }
        }

        lock.lock()
        let snap = payload
        lock.unlock()

        let titleB64 = Data(snap.title.utf8).base64EncodedString()
        let body: String
        let contentType: String
        let filename: String

        switch path {
        case "/hiddify.json", "/singbox.json", "/json":
            body = snap.hiddifyJSON
            contentType = "application/json; charset=utf-8"
            filename = "PulseSub-Hiddify.json"
        case "/clash.yaml", "/clash.yml", "/clash":
            body = snap.clashYAML
            contentType = "application/yaml; charset=utf-8"
            filename = "PulseSub-Clash.yaml"
        case "/raw", "/plain", "/txt":
            body = "#profile-title: \(snap.title)\n#profile-update-interval: 1\n" + snap.rawText
            contentType = "text/plain; charset=utf-8"
            filename = "PulseSub-Raw.txt"
        case "/auto", "/":
            if userAgent.contains("hiddify") || userAgent.contains("sing-box") || userAgent.contains("sfi") {
                body = snap.hiddifyJSON
                contentType = "application/json; charset=utf-8"
                filename = "PulseSub-Hiddify.json"
            } else if userAgent.contains("clash") || userAgent.contains("mihomo") || userAgent.contains("stash") {
                body = snap.clashYAML
                contentType = "application/yaml; charset=utf-8"
                filename = "PulseSub-Clash.yaml"
            } else {
                body = snap.base64Text
                contentType = "text/plain; charset=utf-8"
                filename = "PulseSub-Top.txt"
            }
        default: // "/sub" and fallback
            body = snap.base64Text
            contentType = "text/plain; charset=utf-8"
            filename = "PulseSub-Top.txt"
        }

        let bodyData = Data(body.utf8)
        let header = [
            "HTTP/1.1 200 OK",
            "Content-Type: \(contentType)",
            "Content-Length: \(bodyData.count)",
            "Profile-Title: base64:\(titleB64)",
            "Profile-Update-Interval: 1",
            "Subscription-Userinfo: upload=0; download=0; total=0; expire=0",
            "Content-Disposition: attachment; filename=\"\(filename)\"",
            "Access-Control-Allow-Origin: *",
            "Cache-Control: no-store",
            "Connection: close",
            "",
            ""
        ].joined(separator: "\r\n")

        let df = DateFormatter()
        df.dateFormat = "HH:mm:ss"
        lastHit = "\(path) · \(df.string(from: Date()))"
        notifyState()

        var out = Data(header.utf8)
        if method != "HEAD" {
            out.append(bodyData)
        }
        return out
    }
}
