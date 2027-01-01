import Foundation

enum ProxyProtocol: String, CaseIterable, Codable, Identifiable {
    case vless = "VLESS"
    case vmess = "VMess"
    case shadowsocks = "SS"
    case trojan = "Trojan"
    case hysteria2 = "Hy2"
    case tuic = "TUIC"

    var id: String { rawValue }

    var schemePrefix: String {
        switch self {
        case .vless: return "vless://"
        case .vmess: return "vmess://"
        case .shadowsocks: return "ss://"
        case .trojan: return "trojan://"
        case .hysteria2: return "hysteria2://"
        case .tuic: return "tuic://"
        }
    }

    var isUDPOnly: Bool {
        self == .hysteria2 || self == .tuic
    }
}

enum SecurityType: String, CaseIterable, Codable {
    case reality = "REALITY"
    case tls = "TLS"
    case none = "None"
}

enum ProbeStatus: String, Codable {
    case untested = "Untested"
    case testing = "Testing"
    case tlsOK = "TLS OK"
    case tcpOK = "TCP OK"
    case udpReady = "UDP"
    case reset = "Reset"
    case timeout = "Timeout"
    case failed = "Failed"

    var isAlive: Bool {
        self == .tlsOK || self == .tcpOK
    }

    var sortRank: Int {
        switch self {
        case .tlsOK: return 0
        case .tcpOK: return 1
        case .udpReady: return 2
        case .testing: return 3
        case .untested: return 4
        case .reset: return 5
        case .timeout: return 6
        case .failed: return 7
        }
    }
}

enum NetworkKind: String, Codable {
    case wifi = "Wi-Fi"
    case cellular = "Cellular"
    case ethernet = "Ethernet"
    case offline = "Offline"
    case unknown = "Network"

    var systemImage: String {
        switch self {
        case .wifi: return "wifi"
        case .cellular: return "antenna.radiowaves.left.and.right"
        case .ethernet: return "cable.connector"
        case .offline: return "wifi.slash"
        case .unknown: return "network"
        }
    }
}

struct ProxyNode: Identifiable, Codable, Hashable {
    let id: String
    var rawURI: String
    let proto: ProxyProtocol
    var host: String
    var port: Int
    var remark: String
    var countryCode: String
    var flag: String
    var countryName: String
    var security: SecurityType
    var transport: String
    var sni: String
    var hostHeader: String
    var path: String
    var fingerprint: String
    var alpn: String
    var flow: String
    var publicKey: String
    var shortId: String
    var credential: String
    var ssMethod: String
    var allowInsecure: Bool
    var hasPostQuantum: Bool
    var sourceName: String

    // Probe state (reset on fresh scan)
    var status: ProbeStatus = .untested
    var latencyMs: Int? = nil
    var tlsLatencyMs: Int? = nil
    var lastTestedAt: Date? = nil
    var lastTestedSNI: String? = nil

    var displayCountry: String {
        if countryCode == "XX" || countryCode.isEmpty { return "Unknown" }
        return countryName.isEmpty ? countryCode : countryName
    }

    var effectiveSNI: String {
        if !sni.isEmpty { return sni }
        if !hostHeader.isEmpty { return hostHeader }
        return host
    }

    var isIPAddress: Bool {
        let trimmed = host.trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
        if trimmed.contains(":") { return true }
        let parts = trimmed.split(separator: ".")
        guard parts.count == 4 else { return false }
        return parts.allSatisfy { p in
            if let v = Int(p), v >= 0 && v <= 255 { return true }
            return false
        }
    }

    var supportsTLSSpoof: Bool {
        proto == .vless || proto == .vmess || proto == .trojan || proto == .hysteria2 || proto == .tuic
    }
}

struct SubscriptionSource: Identifiable, Codable, Hashable {
    let id: String
    var name: String
    var url: String
    var category: String
    var isEnabled: Bool
    var isBuiltIn: Bool
    var lastCount: Int = 0
    var lastStatus: String = "Ready"
    var lastFetchAt: Date? = nil
    var lastLatencyMs: Int? = nil

    static let defaults: [SubscriptionSource] = [
        SubscriptionSource(
            id: "radikal-iran",
            name: "0xRadikal · Iran Ready",
            url: "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/iran/configs.txt",
            category: "Iran Tested",
            isEnabled: true,
            isBuiltIn: true
        ),
        SubscriptionSource(
            id: "radikal-top100",
            name: "0xRadikal · Top 100",
            url: "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/top100.txt",
            category: "Curated",
            isEnabled: true,
            isBuiltIn: true
        ),
        SubscriptionSource(
            id: "lagzian-all",
            name: "lagzian · SS-Collector",
            url: "https://raw.githubusercontent.com/lagzian/SS-Collector/main/configs/subscription-all.b64",
            category: "Mixed",
            isEnabled: true,
            isBuiltIn: true
        ),
        SubscriptionSource(
            id: "matin-vless",
            name: "MatinGhanbari · VLESS",
            url: "https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/filtered/subs/vless.txt",
            category: "VLESS",
            isEnabled: true,
            isBuiltIn: true
        ),
        SubscriptionSource(
            id: "matin-trojan",
            name: "MatinGhanbari · Trojan",
            url: "https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/filtered/subs/trojan.txt",
            category: "Trojan",
            isEnabled: true,
            isBuiltIn: true
        ),
        SubscriptionSource(
            id: "matin-ss",
            name: "MatinGhanbari · Shadowsocks",
            url: "https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/filtered/subs/ss.txt",
            category: "SS",
            isEnabled: false,
            isBuiltIn: true
        ),
        SubscriptionSource(
            id: "matin-vmess",
            name: "MatinGhanbari · VMess",
            url: "https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/filtered/subs/vmess.txt",
            category: "VMess",
            isEnabled: false,
            isBuiltIn: true
        ),
        SubscriptionSource(
            id: "radikal-secure",
            name: "0xRadikal · Secure Pool",
            url: "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/secure/configs.txt",
            category: "Large",
            isEnabled: false,
            isBuiltIn: true
        ),
        SubscriptionSource(
            id: "radikal-fast",
            name: "0xRadikal · Fast Pool",
            url: "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/fast/configs.txt",
            category: "Large",
            isEnabled: false,
            isBuiltIn: true
        ),
        SubscriptionSource(
            id: "mohammadaz2-all",
            name: "mohammadaz2 · Hourly",
            url: "https://raw.githubusercontent.com/mohammadaz2/v2rayConfigsForYou/main/configs.txt",
            category: "Mixed",
            isEnabled: false,
            isBuiltIn: true
        ),
        // wbnetpremium/wbnet-sub
        SubscriptionSource(
            id: "wbnet-radar",
            name: "wbnet · Radar",
            url: "https://raw.githubusercontent.com/wbnetpremium/wbnet-sub/main/radar.txt",
            category: "VLESS",
            isEnabled: true,
            isBuiltIn: true
        ),
        SubscriptionSource(
            id: "wbnet-sub1",
            name: "wbnet · Sub 1",
            url: "https://raw.githubusercontent.com/wbnetpremium/wbnet-sub/main/sub1.txt",
            category: "VLESS",
            isEnabled: false,
            isBuiltIn: true
        ),
        SubscriptionSource(
            id: "wbnet-sub2",
            name: "wbnet · Sub 2",
            url: "https://raw.githubusercontent.com/wbnetpremium/wbnet-sub/main/sub2.txt",
            category: "VLESS",
            isEnabled: false,
            isBuiltIn: true
        ),
        SubscriptionSource(
            id: "wbnet-sub",
            name: "wbnet · All VLESS",
            url: "https://raw.githubusercontent.com/wbnetpremium/wbnet-sub/main/sub.txt",
            category: "Large",
            isEnabled: false,
            isBuiltIn: true
        ),
        SubscriptionSource(
            id: "wbnet-ws-grpc",
            name: "wbnet · WS / gRPC",
            url: "https://raw.githubusercontent.com/wbnetpremium/wbnet-sub/main/ws-grpc.txt",
            category: "VLESS",
            isEnabled: false,
            isBuiltIn: true
        ),
        SubscriptionSource(
            id: "wbnet-vmess",
            name: "wbnet · VMess",
            url: "https://raw.githubusercontent.com/wbnetpremium/wbnet-sub/main/vmess.txt",
            category: "VMess",
            isEnabled: false,
            isBuiltIn: true
        ),
        SubscriptionSource(
            id: "wbnet-trojan-ss",
            name: "wbnet · Trojan + SS",
            url: "https://raw.githubusercontent.com/wbnetpremium/wbnet-sub/main/trojan-ss.txt",
            category: "Mixed",
            isEnabled: false,
            isBuiltIn: true
        ),
        SubscriptionSource(
            id: "wbnet-ss",
            name: "wbnet · Shadowsocks",
            url: "https://raw.githubusercontent.com/wbnetpremium/wbnet-sub/main/ss.txt",
            category: "SS",
            isEnabled: false,
            isBuiltIn: true
        ),
        SubscriptionSource(
            id: "wbnet-hy2",
            name: "wbnet · Hysteria2",
            url: "https://raw.githubusercontent.com/wbnetpremium/wbnet-sub/main/hysteria2.txt",
            category: "Hy2",
            isEnabled: false,
            isBuiltIn: true
        ),
        SubscriptionSource(
            id: "wbnet-ru",
            name: "wbnet · RU",
            url: "https://raw.githubusercontent.com/wbnetpremium/wbnet-sub/main/ru.txt",
            category: "VLESS",
            isEnabled: false,
            isBuiltIn: true
        ),
        SubscriptionSource(
            id: "quorconnect-main",
            name: "QuorConnect · Mixed",
            url: "https://quorteam.vspboost.ru/NsZSny/QuorConnect",
            category: "VLESS",
            isEnabled: true,
            isBuiltIn: true
        )
    ]
}

struct SpoofProfile: Codable, Hashable {
    var enabled: Bool = false
    var sni: String = ""
    var hostHeader: String = ""
    var fingerprint: String = "keep"       // keep, chrome, firefox, safari, ios, android, edge, random
    var alpn: String = "keep"              // keep, h2,http/1.1, http/1.1, h2
    var allowInsecure: Bool = false
    var protectReality: Bool = true
    var fragmentEnabled: Bool = true
    var fragmentLength: String = "10-100"
    var fragmentInterval: String = "10-20"
    var remoteDNS: String = "https://1.1.1.1/dns-query"
    var enableMux: Bool = false
}

struct SNICandidate: Identifiable, Codable, Hashable {
    var id: String { host }
    var host: String
    var label: String
    var status: ProbeStatus = .untested
    var latencyMs: Int? = nil

    static let defaults: [SNICandidate] = [
        SNICandidate(host: "www.cloudflare.com", label: "Cloudflare"),
        SNICandidate(host: "speed.cloudflare.com", label: "CF Speed"),
        SNICandidate(host: "www.google.com", label: "Google"),
        SNICandidate(host: "www.microsoft.com", label: "Microsoft"),
        SNICandidate(host: "www.samsung.com", label: "Samsung"),
        SNICandidate(host: "itunes.apple.com", label: "Apple"),
        SNICandidate(host: "yahoo.com", label: "Yahoo"),
        SNICandidate(host: "www.amazon.com", label: "Amazon"),
        SNICandidate(host: "www.digikala.com", label: "Digikala (IR)"),
        SNICandidate(host: "www.aparat.com", label: "Aparat (IR)"),
        SNICandidate(host: "www.varzesh3.com", label: "Varzesh3 (IR)")
    ]
}

struct DNSCandidate: Identifiable, Codable, Hashable {
    var id: String { server }
    var server: String
    var label: String
    var status: ProbeStatus = .untested
    var latencyMs: Int? = nil

    static let defaults: [DNSCandidate] = [
        DNSCandidate(server: "1.1.1.1", label: "Cloudflare"),
        DNSCandidate(server: "1.0.0.1", label: "Cloudflare Alt"),
        DNSCandidate(server: "8.8.8.8", label: "Google"),
        DNSCandidate(server: "9.9.9.9", label: "Quad9"),
        DNSCandidate(server: "178.22.122.100", label: "Shecan (IR)"),
        DNSCandidate(server: "185.51.200.2", label: "Shecan Alt"),
        DNSCandidate(server: "10.202.10.202", label: "403 Online (IR)"),
        DNSCandidate(server: "78.157.42.100", label: "Electro (IR)")
    ]
}

enum VPNClientApp: String, CaseIterable, Identifiable {
    case hiddify = "Hiddify"
    case happ = "Happ"
    case v2box = "V2Box"
    case streisand = "Streisand"
    case shadowrocket = "Shadowrocket"
    case foxray = "FoXray"
    case v2raytun = "v2RayTun"
    case singBox = "sing-box"
    case clash = "Clash"

    var id: String { rawValue }

    var systemImage: String {
        switch self {
        case .hiddify: return "bolt.shield.fill"
        case .happ: return "sparkles"
        case .v2box: return "cube.transparent.fill"
        case .streisand: return "shield.lefthalf.filled"
        case .shadowrocket: return "paperplane.fill"
        case .foxray: return "flame.fill"
        case .v2raytun: return "antenna.radiowaves.left.and.right"
        case .singBox: return "shippingbox.fill"
        case .clash: return "flame.circle.fill"
        }
    }

    /// Single-node import deep link (vless://, vmess://, etc.)
    func importURL(for rawURI: String) -> URL? {
        guard let encoded = rawURI.addingPercentEncoding(withAllowedCharacters: .urlQueryAllowed) else { return nil }
        switch self {
        case .hiddify:
            return URL(string: "hiddify://import/\(rawURI)") ?? URL(string: "hiddify://import/\(encoded)")
        case .happ:
            return URL(string: "happ://add/\(rawURI)") ?? URL(string: "happ://add/\(encoded)")
        case .v2box:
            return URL(string: "v2box://install-config?url=\(encoded)#PulseSub")
        case .streisand:
            return URL(string: "streisand://import/\(rawURI)") ?? URL(string: "streisand://import/\(encoded)")
        case .shadowrocket:
            let b64 = Data(rawURI.utf8).base64EncodedString()
                .replacingOccurrences(of: "+", with: "-")
                .replacingOccurrences(of: "/", with: "_")
                .replacingOccurrences(of: "=", with: "")
            return URL(string: "shadowrocket://add/\(b64)")
        case .foxray:
            let b64 = Data(rawURI.utf8).base64EncodedString()
            return URL(string: "foxray://yiguo.dev/sub/add/?url=\(b64)#PulseSub") ?? URL(string: "foxray://import/\(encoded)")
        case .v2raytun:
            return URL(string: "v2raytun://import/\(rawURI)") ?? URL(string: "v2raytun://import/\(encoded)")
        case .singBox:
            return URL(string: "sing-box://import-remote-profile?url=\(encoded)#PulseSub")
        case .clash:
            return URL(string: "clash://install-config?url=\(encoded)&name=PulseSub")
        }
    }

    /// Subscription-URL deep link (`http://127.0.0.1:PORT/sub` etc.) using each client's verified scheme
    func subscriptionImportURL(for subURL: String, name: String) -> URL? {
        var allowed = CharacterSet.urlQueryAllowed
        allowed.remove(charactersIn: "&+=#?")
        let encodedURL = subURL.addingPercentEncoding(withAllowedCharacters: allowed) ?? subURL
        let encodedName = name.addingPercentEncoding(withAllowedCharacters: allowed) ?? "PulseSub"
        let b64URL = Data(subURL.utf8).base64EncodedString()
        let encodedB64 = b64URL.addingPercentEncoding(withAllowedCharacters: allowed) ?? b64URL

        switch self {
        case .hiddify:
            return URL(string: "hiddify://import/\(subURL)#\(encodedName)")
        case .happ:
            return URL(string: "happ://add/\(subURL)")
        case .streisand:
            return URL(string: "streisand://import/\(subURL)#\(encodedName)")
        case .v2box:
            return URL(string: "v2box://install-sub?url=\(encodedURL)&name=\(encodedName)")
        case .shadowrocket:
            return URL(string: "shadowrocket://add/sub://\(encodedB64)?remark=\(encodedName)")
        case .foxray:
            return URL(string: "foxray://yiguo.dev/sub/add/?url=\(encodedB64)#\(encodedName)")
        case .v2raytun:
            return URL(string: "v2raytun://import/\(subURL)")
        case .singBox:
            return URL(string: "sing-box://import-remote-profile?url=\(encodedURL)#\(encodedName)")
        case .clash:
            return URL(string: "clash://install-config?url=\(encodedURL)&name=\(encodedName)")
        }
    }
}

struct ScanSettings: Codable, Hashable {
    var topCount: Int = 20                 // 5, 10, 20, 30, 50
    var diverseCountries: Bool = true
    var maxPoolSize: Int = 250             // 80, 150, 250, 450, 800
    var timeoutSeconds: Double = 2.5       // 1.5 ... 5.0
    var concurrency: Int = 24              // 12 ... 40
    var doublePassMedian: Bool = false
    var tlsHandshakeProbe: Bool = true
    var hideUnencrypted: Bool = true
    var hideIRDomains: Bool = true
    var hidePostQuantum: Bool = true
    var preferredClient: String = VPNClientApp.hiddify.rawValue
}

struct ScanSnapshot: Identifiable, Codable, Hashable {
    let id: UUID
    let date: Date
    let network: NetworkKind
    let scannedCount: Int
    let aliveCount: Int
    let tlsOKCount: Int
    let topNodes: [ProxyNode]
}

enum NodeSortOrder: String, CaseIterable, Identifiable {
    case ping = "Lowest Ping"
    case country = "Country"
    case proto = "Protocol"
    case status = "TLS First"

    var id: String { rawValue }
}
