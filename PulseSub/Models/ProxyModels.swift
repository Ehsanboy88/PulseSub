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
    var jitterMs: Int? = nil
    var wsVerified: Bool? = nil
    var qualityScore: Int? = nil
    var realCountryVerified: Bool? = nil
    var realVerified: Bool? = nil
    var realLatencyMs: Int? = nil
    var realFailReason: String? = nil
    var lastTestedAt: Date? = nil
    var lastTestedSNI: String? = nil

    var isGeoVerified: Bool { realCountryVerified == true }
    var isRealWorking: Bool { realVerified == true }

    var dedupKey: String {
        "\(proto.rawValue)|\(host.lowercased())|\(port)|\(effectiveSNI.lowercased())"
    }

    var canUseCleanCFIP: Bool {
        security == .tls && (transport == "ws" || transport == "grpc" || transport == "httpupgrade" || transport == "xhttp")
    }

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
        ),
        // Iran-Verified & REALITY Power Sources (2027-01)
        SubscriptionSource(
            id: "morpheus-iran",
            name: "IR · morpheusadam Verified",
            url: "https://raw.githubusercontent.com/morpheusadam/v2ray-config/main/subs/bundles/verified-iran.txt",
            category: "Iran",
            isEnabled: true,
            isBuiltIn: true
        ),
        SubscriptionSource(
            id: "morpheus-top30",
            name: "IR · morpheusadam Top 30",
            url: "https://raw.githubusercontent.com/morpheusadam/v2ray-config/main/subs/bundles/top.txt",
            category: "Iran",
            isEnabled: true,
            isBuiltIn: true
        ),
        SubscriptionSource(
            id: "justvisit-vless",
            name: "IR · justVisiting VLESS (200)",
            url: "https://raw.githubusercontent.com/justVisiting992/xray-Config-Collector/main/vless_iran.txt",
            category: "REALITY",
            isEnabled: true,
            isBuiltIn: true
        ),
        SubscriptionSource(
            id: "justvisit-trojan",
            name: "IR · justVisiting Trojan",
            url: "https://raw.githubusercontent.com/justVisiting992/xray-Config-Collector/main/trojan_iran.txt",
            category: "Iran",
            isEnabled: false,
            isBuiltIn: true
        ),
        SubscriptionSource(
            id: "justvisit-hy2",
            name: "IR · justVisiting Hy2",
            url: "https://raw.githubusercontent.com/justVisiting992/xray-Config-Collector/main/hy2_iran.txt",
            category: "Hy2",
            isEnabled: false,
            isBuiltIn: true
        ),
        SubscriptionSource(
            id: "caa-iran",
            name: "IR · CAA Verified",
            url: "https://raw.githubusercontent.com/CAA-Family/CAA_V2ray/main/splitted/iran-verified.txt",
            category: "Iran",
            isEnabled: false,
            isBuiltIn: true
        ),
        SubscriptionSource(
            id: "caa-reality",
            name: "IR · CAA REALITY (990)",
            url: "https://raw.githubusercontent.com/CAA-Family/CAA_V2ray/main/splitted/by-protocol/reality.txt",
            category: "REALITY",
            isEnabled: false,
            isBuiltIn: true
        ),
        SubscriptionSource(
            id: "drmike-fast",
            name: "IR · PulseConfigs Fast",
            url: "https://raw.githubusercontent.com/drmikecrypto/PulseConfigs/main/fast/configs.txt",
            category: "Iran",
            isEnabled: true,
            isBuiltIn: true
        ),
        SubscriptionSource(
            id: "drmike-reality",
            name: "IR · PulseConfigs REALITY",
            url: "https://raw.githubusercontent.com/drmikecrypto/PulseConfigs/main/features/reality.txt",
            category: "REALITY",
            isEnabled: false,
            isBuiltIn: true
        ),
        SubscriptionSource(
            id: "mosifree-reality",
            name: "IR · Mosifree REALITY",
            url: "https://raw.githubusercontent.com/Mosifree/-FREE2CONFIG/refs/heads/main/Reality",
            category: "REALITY",
            isEnabled: false,
            isBuiltIn: true
        ),
        SubscriptionSource(
            id: "shatak-hy2",
            name: "IR · ShatakVPN Hy2",
            url: "https://raw.githubusercontent.com/ShatakVPN/ConfigForge-V2Ray/main/configs/hysteria2.txt",
            category: "Hy2",
            isEnabled: false,
            isBuiltIn: true
        ),
        // Russian Whitelist & Xray-Tested Sources
        SubscriptionSource(
            id: "ru-igareck-wl",
            name: "RU · igareck Whitelist CIDR",
            url: "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/Vless-Reality-White-Lists-Rus-Mobile.txt",
            category: "RU",
            isEnabled: true,
            isBuiltIn: true
        ),
        SubscriptionSource(
            id: "ru-igareck-mobile",
            name: "RU · igareck Mobile 150",
            url: "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/BLACK_VLESS_RUS_mobile.txt",
            category: "RU",
            isEnabled: false,
            isBuiltIn: true
        ),
        SubscriptionSource(
            id: "ru-kort0881-vless",
            name: "RU · kort0881 Clean VLESS",
            url: "https://raw.githubusercontent.com/kort0881/vpn-vless-configs-russia/main/data/githubmirror/clean/vless.txt",
            category: "RU",
            isEnabled: false,
            isBuiltIn: true
        ),
        SubscriptionSource(
            id: "ru-kort0881-hy2",
            name: "RU · kort0881 Clean Hy2",
            url: "https://raw.githubusercontent.com/kort0881/vpn-vless-configs-russia/main/data/githubmirror/clean/hysteria2.txt",
            category: "Hy2",
            isEnabled: false,
            isBuiltIn: true
        ),
        // Chinese Mihomo / Sing-Box Verified Sources
        SubscriptionSource(
            id: "cn-passionsu-eu",
            name: "CN · passionsu EU (mihomo)",
            url: "https://raw.githubusercontent.com/passionsu-su/free-nodes/main/region/eu.txt",
            category: "CN",
            isEnabled: true,
            isBuiltIn: true
        ),
        SubscriptionSource(
            id: "cn-passionsu-us",
            name: "CN · passionsu US (mihomo)",
            url: "https://raw.githubusercontent.com/passionsu-su/free-nodes/main/region/us.txt",
            category: "CN",
            isEnabled: false,
            isBuiltIn: true
        ),
        SubscriptionSource(
            id: "cn-nodesradar",
            name: "CN · NodesRadar Stable (500)",
            url: "https://leidahub.top/v2ray.txt",
            category: "CN",
            isEnabled: false,
            isBuiltIn: true
        ),
        SubscriptionSource(
            id: "cn-au1rxx",
            name: "CN · Au1rxx Sing-Box Verified",
            url: "https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/v2ray-base64.txt",
            category: "CN",
            isEnabled: false,
            isBuiltIn: true
        ),
        SubscriptionSource(
            id: "cn-freenodes",
            name: "CN · free-nodes Daily 20",
            url: "https://raw.githubusercontent.com/free-nodes/v2rayfree/main/sub",
            category: "CN",
            isEnabled: false,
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
    var deepWSProbe: Bool = true
    var autoGeoEnrich: Bool = true
    var realXrayProbe: Bool? = true
    var realXrayMaxCandidates: Int? = 60
    var hideUnencrypted: Bool = true
    var hideIRDomains: Bool = true
    var hidePostQuantum: Bool = true
    var preferredClient: String = VPNClientApp.hiddify.rawValue

    var isRealXrayEnabled: Bool { realXrayProbe ?? true }
    var xrayMaxCandidates: Int { realXrayMaxCandidates ?? 60 }
}

struct CleanIPResult: Identifiable, Codable, Hashable {
    var id: String { ip }
    var ip: String
    var provider: String
    var status: ProbeStatus = .untested
    var tlsMs: Int? = nil

    static let curatedCFPool: [(ip: String, provider: String)] = [
        ("104.16.132.229", "CF 104.16"),
        ("104.17.148.22", "CF 104.17"),
        ("104.18.32.7", "CF 104.18"),
        ("104.19.155.89", "CF 104.19"),
        ("104.20.22.46", "CF 104.20"),
        ("104.21.48.227", "CF 104.21"),
        ("104.22.51.14", "CF 104.22"),
        ("104.24.10.200", "CF 104.24"),
        ("104.26.13.99", "CF 104.26"),
        ("104.27.144.33", "CF 104.27"),
        ("172.64.155.209", "CF 172.64"),
        ("172.64.229.10", "CF 172.64"),
        ("172.65.11.42", "CF 172.65"),
        ("172.66.40.155", "CF 172.66"),
        ("172.67.177.12", "CF 172.67"),
        ("172.67.204.88", "CF 172.67"),
        ("162.159.135.42", "CF 162.159"),
        ("162.159.136.12", "CF 162.159"),
        ("162.159.138.6", "CF 162.159"),
        ("162.159.140.229", "CF 162.159"),
        ("188.114.96.3", "CF 188.114"),
        ("188.114.97.7", "CF 188.114"),
        ("188.114.98.12", "CF 188.114"),
        ("188.114.99.224", "CF 188.114"),
        ("141.101.113.10", "CF 141.101"),
        ("141.101.115.20", "CF 141.101"),
        ("198.41.209.140", "CF 198.41"),
        ("198.41.214.162", "CF 198.41"),
        ("162.159.192.1", "CF Engage"),
        ("162.159.195.1", "CF Engage"),
        ("104.16.248.249", "CF Edge"),
        ("104.18.148.99", "CF Edge")
    ]
}

struct NetworkProfile: Identifiable, Codable, Hashable {
    var id: String
    var label: String
    var icon: String
    var sni: String = ""
    var spoofEnabled: Bool = false
    var fragmentEnabled: Bool = true
    var fragmentLength: String = "100-200"
    var cleanCFIP: String = ""
    var topCount: Int = 20
    var savedAt: Date? = nil
    var savedTopNodes: [ProxyNode] = []

    static let defaults: [NetworkProfile] = [
        NetworkProfile(id: "wifi", label: "Wi-Fi", icon: "wifi"),
        NetworkProfile(id: "mci", label: "MCI", icon: "antenna.radiowaves.left.and.right"),
        NetworkProfile(id: "irancell", label: "Irancell", icon: "dot.radiowaves.left.and.right"),
        NetworkProfile(id: "rightel", label: "Rightel", icon: "wave.3.right")
    ]
}

struct GistConfig: Codable, Hashable {
    var gistID: String
    var gistURL: String
    var subRawURL: String
    var hiddifyRawURL: String
    var clashRawURL: String
    var lastPushed: Date? = nil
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
    case score = "Best Score"
    case ping = "Lowest Ping"
    case country = "Country"
    case proto = "Protocol"
    case status = "TLS First"

    var id: String { rawValue }
}
