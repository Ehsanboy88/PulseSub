import Foundation

enum ConfigParser {
    // MARK: - Decode & Split Subscription Body

    static func extractURIs(from rawBody: String) -> [String] {
        let trimmed = rawBody.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return [] }

        let knownPrefixes = ["vless://", "vmess://", "ss://", "trojan://", "hysteria2://", "hy2://", "tuic://"]

        func collectLines(_ text: String) -> [String] {
            text
                .components(separatedBy: .newlines)
                .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
                .filter { line in
                    guard !line.isEmpty, !line.hasPrefix("#") else { return false }
                    let low = line.lowercased()
                    return knownPrefixes.contains { low.hasPrefix($0) }
                }
        }

        // Check ALL non-comment lines first so files with long #profile-title headers (e.g. 0xRadikal) work!
        let directLines = collectLines(trimmed)
        if !directLines.isEmpty {
            return directLines
        }

        if let decoded = decodeBase64Flexible(trimmed) {
            return collectLines(decoded)
        }
        return []
    }

    static func decodeBase64Flexible(_ input: String) -> String? {
        var s = input
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .replacingOccurrences(of: "\n", with: "")
            .replacingOccurrences(of: "\r", with: "")
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        let rem = s.count % 4
        if rem != 0 {
            s += String(repeating: "=", count: 4 - rem)
        }
        guard let data = Data(base64Encoded: s, options: .ignoreUnknownCharacters) else { return nil }
        return String(data: data, encoding: .utf8)
    }

    static func encodeBase64Subscription(uris: [String]) -> String {
        let joined = uris.joined(separator: "\n")
        return Data(joined.utf8).base64EncodedString()
    }

    // MARK: - Parse Single URI

    static func parse(uri: String, sourceName: String) -> ProxyNode? {
        let clean = uri.trimmingCharacters(in: .whitespacesAndNewlines)
        let low = clean.lowercased()

        if low.hasPrefix("vless://") {
            return parseURLStyle(clean, proto: .vless, sourceName: sourceName)
        } else if low.hasPrefix("trojan://") {
            return parseURLStyle(clean, proto: .trojan, sourceName: sourceName)
        } else if low.hasPrefix("hysteria2://") || low.hasPrefix("hy2://") {
            return parseURLStyle(clean, proto: .hysteria2, sourceName: sourceName)
        } else if low.hasPrefix("tuic://") {
            return parseURLStyle(clean, proto: .tuic, sourceName: sourceName)
        } else if low.hasPrefix("vmess://") {
            return parseVMess(clean, sourceName: sourceName)
        } else if low.hasPrefix("ss://") {
            return parseShadowsocks(clean, sourceName: sourceName)
        }
        return nil
    }

    private static func splitFragmentAndSanitize(_ uri: String) -> (base: String, remark: String) {
        var base = uri
        var remark = ""
        if let hashIdx = uri.firstIndex(of: "#") {
            base = String(uri[..<hashIdx])
            let rawFrag = String(uri[uri.index(after: hashIdx)...])
            remark = rawFrag.removingPercentEncoding ?? rawFrag
        }
        // Sanitize stray unencoded characters commonly found in public V2Ray lists (e.g. spaces, pipes)
        base = base
            .replacingOccurrences(of: " ", with: "%20")
            .replacingOccurrences(of: "|", with: "%7C")
            .replacingOccurrences(of: "{", with: "%7B")
            .replacingOccurrences(of: "}", with: "%7D")
            .replacingOccurrences(of: "^", with: "%5E")
        return (base, remark)
    }

    private static func parseURLStyle(_ uri: String, proto: ProxyProtocol, sourceName: String) -> ProxyNode? {
        // Split #remark BEFORE URLComponents because unencoded spaces/emojis/| break URLComponents!
        let (rawBase, remark) = splitFragmentAndSanitize(uri)
        // Normalize hy2:// to hysteria2:// for URLComponents stability
        let normalized = rawBase.lowercased().hasPrefix("hy2://")
            ? "hysteria2://" + rawBase.dropFirst(6)
            : rawBase
        guard let comps = URLComponents(string: normalized),
              let host = comps.host, !host.isEmpty,
              let port = comps.port, port > 0 && port <= 65535 else {
            return nil
        }

        let credential = comps.user ?? ""
        var q: [String: String] = [:]
        for item in comps.queryItems ?? [] {
            q[item.name.lowercased()] = item.value ?? ""
        }

        let secRaw = (q["security"] ?? "").lowercased()
        let security: SecurityType
        if proto == .trojan || proto == .hysteria2 || proto == .tuic {
            security = secRaw == "reality" ? .reality : .tls
        } else if secRaw == "reality" {
            security = .reality
        } else if secRaw == "tls" || secRaw == "xtls" {
            security = .tls
        } else {
            security = .none
        }

        let transport = (q["type"] ?? q["net"] ?? (proto.isUDPOnly ? "quic" : "tcp")).lowercased()
        let sni = q["sni"] ?? q["peer"] ?? ""
        let hostHeader = q["host"] ?? ""
        let path = (q["path"] ?? q["servicename"] ?? "").removingPercentEncoding ?? (q["path"] ?? "")
        let fp = q["fp"] ?? ""
        let alpn = (q["alpn"] ?? "").removingPercentEncoding ?? (q["alpn"] ?? "")
        let flow = q["flow"] ?? ""
        let pbk = q["pbk"] ?? ""
        let sid = q["sid"] ?? ""
        let allowInsecure = (q["allowinsecure"] == "1" || q["insecure"] == "1")
        let encryption = (q["encryption"] ?? "").lowercased()
        let hasPQ = encryption.contains("mlkem") || encryption.contains("x25519plus")

        let geo = detectCountry(remark: remark, host: host)
        let dedupID = "\(proto.rawValue)|\(host.lowercased())|\(port)|\(credential.prefix(24))"

        return ProxyNode(
            id: dedupID,
            rawURI: uri,
            proto: proto,
            host: host,
            port: port,
            remark: remark.isEmpty ? "\(host):\(port)" : remark,
            countryCode: geo.code,
            flag: geo.flag,
            countryName: geo.name,
            security: security,
            transport: transport,
            sni: sni,
            hostHeader: hostHeader,
            path: path,
            fingerprint: fp,
            alpn: alpn,
            flow: flow,
            publicKey: pbk,
            shortId: sid,
            credential: credential,
            ssMethod: "",
            allowInsecure: allowInsecure,
            hasPostQuantum: hasPQ,
            sourceName: sourceName
        )
    }

    private static func parseVMess(_ uri: String, sourceName: String) -> ProxyNode? {
        let payload = String(uri.dropFirst(8))
        guard let jsonString = decodeBase64Flexible(payload),
              let data = jsonString.data(using: .utf8),
              let dict = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            return nil
        }

        guard let host = (dict["add"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines),
              !host.isEmpty else {
            return nil
        }
        let port: Int
        if let p = dict["port"] as? Int {
            port = p
        } else if let ps = dict["port"] as? String, let p = Int(ps) {
            port = p
        } else {
            return nil
        }
        guard port > 0 && port <= 65535 else { return nil }

        let uuid = (dict["id"] as? String) ?? ""
        let remark = (dict["ps"] as? String) ?? "\(host):\(port)"
        let net = ((dict["net"] as? String) ?? "tcp").lowercased()
        let tlsStr = ((dict["tls"] as? String) ?? "").lowercased()
        let security: SecurityType = (tlsStr == "tls" || tlsStr == "reality") ? .tls : .none
        let sni = (dict["sni"] as? String) ?? ""
        let hostHeader = (dict["host"] as? String) ?? ""
        let path = (dict["path"] as? String) ?? ""
        let fp = (dict["fp"] as? String) ?? ""
        let alpn = (dict["alpn"] as? String) ?? ""

        let geo = detectCountry(remark: remark, host: host)
        let dedupID = "VMess|\(host.lowercased())|\(port)|\(uuid.prefix(24))"

        return ProxyNode(
            id: dedupID,
            rawURI: uri,
            proto: .vmess,
            host: host,
            port: port,
            remark: remark,
            countryCode: geo.code,
            flag: geo.flag,
            countryName: geo.name,
            security: security,
            transport: net,
            sni: sni,
            hostHeader: hostHeader,
            path: path,
            fingerprint: fp,
            alpn: alpn,
            flow: "",
            publicKey: "",
            shortId: "",
            credential: uuid,
            ssMethod: "",
            allowInsecure: false,
            hasPostQuantum: false,
            sourceName: sourceName
        )
    }

    private static func parseShadowsocks(_ uri: String, sourceName: String) -> ProxyNode? {
        var rest = String(uri.dropFirst(5))
        var remark = ""
        if let hashIdx = rest.firstIndex(of: "#") {
            let frag = String(rest[rest.index(after: hashIdx)...])
            remark = frag.removingPercentEncoding ?? frag
            rest = String(rest[..<hashIdx])
        }
        // Strip query plugin part if present
        if let qIdx = rest.firstIndex(of: "?") {
            rest = String(rest[..<qIdx])
        }

        var method = ""
        var password = ""
        var host = ""
        var port = 0

        if let atIdx = rest.lastIndex(of: "@") {
            // SIP002 format
            let userInfoRaw = String(rest[..<atIdx])
            let hostPort = String(rest[rest.index(after: atIdx)...])
            let decodedUser = decodeBase64Flexible(userInfoRaw) ?? userInfoRaw
            if let colon = decodedUser.firstIndex(of: ":") {
                method = String(decodedUser[..<colon])
                password = String(decodedUser[decodedUser.index(after: colon)...])
            } else {
                password = decodedUser
            }
            if let parsed = splitHostPort(hostPort) {
                host = parsed.host
                port = parsed.port
            }
        } else if let decoded = decodeBase64Flexible(rest), let atIdx = decoded.lastIndex(of: "@") {
            let userInfo = String(decoded[..<atIdx])
            let hostPort = String(decoded[decoded.index(after: atIdx)...])
            if let colon = userInfo.firstIndex(of: ":") {
                method = String(userInfo[..<colon])
                password = String(userInfo[userInfo.index(after: colon)...])
            }
            if let parsed = splitHostPort(hostPort) {
                host = parsed.host
                port = parsed.port
            }
        }

        guard !host.isEmpty, port > 0 && port <= 65535 else { return nil }
        let geo = detectCountry(remark: remark, host: host)
        let dedupID = "SS|\(host.lowercased())|\(port)|\(method)|\(password.prefix(16))"

        return ProxyNode(
            id: dedupID,
            rawURI: uri,
            proto: .shadowsocks,
            host: host,
            port: port,
            remark: remark.isEmpty ? "\(host):\(port)" : remark,
            countryCode: geo.code,
            flag: geo.flag,
            countryName: geo.name,
            security: .tls,
            transport: "tcp",
            sni: "",
            hostHeader: "",
            path: "",
            fingerprint: "",
            alpn: "",
            flow: "",
            publicKey: "",
            shortId: "",
            credential: password,
            ssMethod: method,
            allowInsecure: false,
            hasPostQuantum: false,
            sourceName: sourceName
        )
    }

    private static func splitHostPort(_ hp: String) -> (host: String, port: Int)? {
        let s = hp.trimmingCharacters(in: CharacterSet(charactersIn: "/ "))
        if s.hasPrefix("["), let close = s.firstIndex(of: "]") {
            let host = String(s[s.index(after: s.startIndex)..<close])
            let rest = s[s.index(after: close)...]
            guard rest.hasPrefix(":"), let p = Int(rest.dropFirst()) else { return nil }
            return (host, p)
        }
        guard let colon = s.lastIndex(of: ":") else { return nil }
        let host = String(s[..<colon])
        guard let p = Int(s[s.index(after: colon)...]) else { return nil }
        return (host, p)
    }

    // MARK: - Country & Flag Detection

    static func flagEmoji(for countryCode: String) -> String {
        let code = countryCode.uppercased()
        guard code.count == 2 else { return "🌐" }
        let base: UInt32 = 127397
        var scalars = String.UnicodeScalarView()
        for scalar in code.unicodeScalars {
            guard scalar.value >= 65 && scalar.value <= 90,
                  let regional = UnicodeScalar(base + scalar.value) else {
                return "🌐"
            }
            scalars.append(regional)
        }
        return String(scalars)
    }

    static func countryName(for code: String) -> String {
        let upper = code.uppercased()
        guard upper.count == 2, upper != "XX" else { return "Unknown" }
        return Locale(identifier: "en_US").localizedString(forRegionCode: upper) ?? upper
    }

    static func detectCountry(remark: String, host: String) -> (code: String, flag: String, name: String) {
        // 1. Check Unicode Regional Indicator Flag Pairs inside remark
        let scalars = Array(remark.unicodeScalars)
        if scalars.count >= 2 {
            for i in 0..<(scalars.count - 1) {
                let a = scalars[i].value
                let b = scalars[i + 1].value
                if a >= 0x1F1E6 && a <= 0x1F1FF && b >= 0x1F1E6 && b <= 0x1F1FF {
                    let c1 = Character(UnicodeScalar(65 + (a - 0x1F1E6))!)
                    let c2 = Character(UnicodeScalar(65 + (b - 0x1F1E6))!)
                    let cc = String([c1, c2])
                    return (cc, flagEmoji(for: cc), countryName(for: cc))
                }
            }
        }

        // 2. Check leading or bracketed 2-letter code (e.g. "DE | ...", "[US]", "GB-")
        let upper = remark.uppercased()
        let knownCodes: Set<String> = [
            "DE","NL","US","GB","FR","FI","SE","NO","DK","AT","CH","PL","CZ","RO","HU","IT","ES","PT","IE",
            "JP","SG","HK","KR","TW","TR","AE","CA","AU","IN","BR","RU","UA","MD","BG","EE","LV","LT","BE",
            "LU","GR","SK","SI","HR","RS","IL","KZ","UZ","AM","GE","AZ","MY","TH","VN","ID","PH","NZ","MX",
            "AR","CL","CO","ZA","IS","CY","AL","MK","BA","IR"
        ]
        let tokens = upper.components(separatedBy: CharacterSet.alphanumerics.inverted).filter { !$0.isEmpty }
        for tok in tokens.prefix(4) {
            if tok.count == 2 && knownCodes.contains(tok) {
                return (tok, flagEmoji(for: tok), countryName(for: tok))
            }
        }

        // 3. Common English country names
        let nameMap: [(String, String)] = [
            ("GERMANY", "DE"), ("NETHERLANDS", "NL"), ("HOLLAND", "NL"), ("UNITED STATES", "US"),
            ("AMERICA", "US"), ("UNITED KINGDOM", "GB"), ("BRITAIN", "GB"), ("ENGLAND", "GB"),
            ("LONDON", "GB"), ("FRANKFURT", "DE"), ("AMSTERDAM", "NL"), ("FRANCE", "FR"), ("PARIS", "FR"),
            ("FINLAND", "FI"), ("HELSINKI", "FI"), ("SWEDEN", "SE"), ("STOCKHOLM", "SE"),
            ("SWITZERLAND", "CH"), ("ZURICH", "CH"), ("AUSTRIA", "AT"), ("VIENNA", "AT"),
            ("POLAND", "PL"), ("WARSAW", "PL"), ("TURKEY", "TR"), ("ISTANBUL", "TR"),
            ("JAPAN", "JP"), ("TOKYO", "JP"), ("SINGAPORE", "SG"), ("HONG KONG", "HK"),
            ("KOREA", "KR"), ("CANADA", "CA"), ("TORONTO", "CA"), ("ITALY", "IT"), ("MILAN", "IT"),
            ("SPAIN", "ES"), ("MADRID", "ES"), ("IRELAND", "IE"), ("DUBLIN", "IE"),
            ("RUSSIA", "RU"), ("MOSCOW", "RU"), ("ROMANIA", "RO"), ("BULGARIA", "BG"),
            ("ESTONIA", "EE"), ("LATVIA", "LV"), ("BELGIUM", "BE"), ("AUSTRALIA", "AU"),
            ("SYDNEY", "AU"), ("INDIA", "IN"), ("DUBAI", "AE"), ("EMIRATES", "AE")
        ]
        for (needle, cc) in nameMap where upper.contains(needle) {
            return (cc, flagEmoji(for: cc), countryName(for: cc))
        }

        // 4. ccTLD fallback
        let hostLower = host.lowercased()
        for cc in ["de","nl","fr","fi","se","ch","at","pl","uk","jp","sg","hk","tr","ca","it","es","ie","ru"] {
            if hostLower.hasSuffix(".\(cc)") {
                let norm = cc == "uk" ? "GB" : cc.uppercased()
                return (norm, flagEmoji(for: norm), countryName(for: norm))
            }
        }

        return ("XX", "🌐", "Unknown")
    }

    // MARK: - SNI / Host Spoof & URI Rewriter

    static func applySpoof(to node: ProxyNode, profile: SpoofProfile, forceOverrideReality: Bool = false) -> ProxyNode {
        guard profile.enabled, node.supportsTLSSpoof else { return node }
        if node.security == .reality && profile.protectReality && !forceOverrideReality {
            return node
        }
        var copy = node
        let cleanSNI = profile.sni.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanHost = profile.hostHeader.trimmingCharacters(in: .whitespacesAndNewlines)
        if !cleanSNI.isEmpty { copy.sni = cleanSNI }
        if !cleanHost.isEmpty { copy.hostHeader = cleanHost }
        if profile.fingerprint != "keep" { copy.fingerprint = profile.fingerprint }
        if profile.alpn != "keep" { copy.alpn = profile.alpn }
        if profile.allowInsecure { copy.allowInsecure = true }
        copy.rawURI = rebuildURI(from: copy)
        return copy
    }

    static func rebuildURI(from node: ProxyNode) -> String {
        switch node.proto {
        case .shadowsocks:
            return node.rawURI

        case .vmess:
            var dict: [String: Any] = [
                "v": "2",
                "ps": node.remark,
                "add": node.host,
                "port": String(node.port),
                "id": node.credential,
                "aid": "0",
                "net": node.transport.isEmpty ? "tcp" : node.transport,
                "type": "none",
                "host": node.hostHeader,
                "path": node.path,
                "tls": node.security == .none ? "" : "tls"
            ]
            if !node.sni.isEmpty { dict["sni"] = node.sni }
            if !node.fingerprint.isEmpty { dict["fp"] = node.fingerprint }
            if !node.alpn.isEmpty { dict["alpn"] = node.alpn }
            // Preserve any extra original keys
            let oldPayload = String(node.rawURI.dropFirst(8))
            if let oldJSON = decodeBase64Flexible(oldPayload),
               let oldData = oldJSON.data(using: .utf8),
               var oldDict = try? JSONSerialization.jsonObject(with: oldData) as? [String: Any] {
                for (k, v) in dict { oldDict[k] = v }
                dict = oldDict
            }
            if let data = try? JSONSerialization.data(withJSONObject: dict, options: []) {
                return "vmess://" + data.base64EncodedString()
            }
            return node.rawURI

        case .vless, .trojan, .hysteria2, .tuic:
            let (rawBase, _) = splitFragmentAndSanitize(node.rawURI)
            let base = rawBase.lowercased().hasPrefix("hy2://")
                ? "hysteria2://" + rawBase.dropFirst(6)
                : rawBase
            guard var comps = URLComponents(string: base) else { return node.rawURI }
            var items = comps.queryItems ?? []

            func setQuery(_ name: String, _ value: String) {
                items.removeAll { $0.name.lowercased() == name.lowercased() }
                if !value.isEmpty {
                    items.append(URLQueryItem(name: name, value: value))
                }
            }

            if !node.sni.isEmpty { setQuery("sni", node.sni) }
            if !node.hostHeader.isEmpty { setQuery("host", node.hostHeader) }
            if !node.path.isEmpty { setQuery("path", node.path) }
            if !node.fingerprint.isEmpty { setQuery("fp", node.fingerprint) }
            if !node.alpn.isEmpty { setQuery("alpn", node.alpn) }
            if node.allowInsecure {
                setQuery("allowInsecure", "1")
                setQuery("insecure", "1")
            }
            comps.queryItems = items.isEmpty ? nil : items
            comps.fragment = node.remark
            return comps.string ?? node.rawURI
        }
    }

    // MARK: - Hiddify / sing-box 1.12+ JSON Export (Strict Modern Schema)

    static func exportSingBoxJSON(nodes: [ProxyNode], profile: SpoofProfile) -> String {
        let effective = nodes.map { applySpoof(to: $0, profile: profile) }
        var outbounds: [[String: Any]] = []
        var tags: [String] = []

        for (idx, n) in effective.enumerated() {
            let tag = "\(n.countryCode)-\(idx + 1)-\(n.proto.rawValue)"
            guard let ob = singBoxOutbound(for: n, tag: tag, profile: profile) else { continue }
            outbounds.append(ob)
            tags.append(tag)
        }

        let selector: [String: Any] = [
            "type": "selector",
            "tag": "PulseSub Auto",
            "outbounds": tags.isEmpty ? ["direct"] : (["Auto Fastest"] + tags + ["direct"])
        ]
        let urltest: [String: Any] = [
            "type": "urltest",
            "tag": "Auto Fastest",
            "outbounds": tags.isEmpty ? ["direct"] : tags,
            "url": "https://www.gstatic.com/generate_204",
            "interval": "3m",
            "tolerance": 50
        ]
        let allOutbounds: [[String: Any]] = [selector, urltest] + outbounds + [
            ["type": "direct", "tag": "direct"]
        ]

        // Parse DoH server safely into modern sing-box 1.12+ typed DNS format
        let rawDNS = profile.remoteDNS.trimmingCharacters(in: .whitespacesAndNewlines)
        let dohURL = URL(string: rawDNS.isEmpty ? "https://1.1.1.1/dns-query" : rawDNS)
        let dnsHost = dohURL?.host ?? "1.1.1.1"
        let dnsPath = (dohURL?.path.isEmpty == false ? dohURL!.path : "/dns-query")

        let config: [String: Any] = [
            "log": ["level": "warn", "timestamp": true],
            "dns": [
                "servers": [
                    [
                        "type": "https",
                        "tag": "remote",
                        "server": dnsHost,
                        "server_port": 443,
                        "path": dnsPath,
                        "detour": "PulseSub Auto"
                    ],
                    [
                        "type": "udp",
                        "tag": "local",
                        "server": "178.22.122.100",
                        "server_port": 53
                    ]
                ],
                "final": "remote"
            ],
            "inbounds": [
                [
                    "type": "tun",
                    "tag": "tun-in",
                    "address": ["172.19.0.1/30"],
                    "auto_route": true,
                    "strict_route": true,
                    "stack": "mixed"
                ]
            ],
            "outbounds": allOutbounds,
            "route": [
                "rules": [
                    ["action": "sniff"],
                    ["protocol": "dns", "action": "hijack-dns"],
                    ["ip_is_private": true, "outbound": "direct"]
                ],
                "final": "PulseSub Auto",
                "auto_detect_interface": true,
                "default_domain_resolver": "local"
            ]
        ]

        guard let data = try? JSONSerialization.data(withJSONObject: config, options: [.prettyPrinted, .sortedKeys]),
              let str = String(data: data, encoding: .utf8) else {
            return "{}"
        }
        return str
    }

    private static func singBoxOutbound(for n: ProxyNode, tag: String, profile: SpoofProfile) -> [String: Any]? {
        var ob: [String: Any]
        switch n.proto {
        case .vless:
            ob = [
                "type": "vless",
                "tag": tag,
                "server": n.host,
                "server_port": n.port,
                "uuid": n.credential
            ]
            if !n.flow.isEmpty { ob["flow"] = n.flow }
            if let tls = singBoxTLS(for: n, profile: profile) { ob["tls"] = tls }
            if let tr = singBoxTransport(for: n) { ob["transport"] = tr }

        case .vmess:
            ob = [
                "type": "vmess",
                "tag": tag,
                "server": n.host,
                "server_port": n.port,
                "uuid": n.credential,
                "security": "auto",
                "alter_id": 0
            ]
            if let tls = singBoxTLS(for: n, profile: profile) { ob["tls"] = tls }
            if let tr = singBoxTransport(for: n) { ob["transport"] = tr }

        case .trojan:
            ob = [
                "type": "trojan",
                "tag": tag,
                "server": n.host,
                "server_port": n.port,
                "password": n.credential
            ]
            if let tls = singBoxTLS(for: n, profile: profile) { ob["tls"] = tls }
            if let tr = singBoxTransport(for: n) { ob["transport"] = tr }

        case .shadowsocks:
            ob = [
                "type": "shadowsocks",
                "tag": tag,
                "server": n.host,
                "server_port": n.port,
                "method": n.ssMethod.isEmpty ? "aes-256-gcm" : n.ssMethod,
                "password": n.credential
            ]

        case .hysteria2:
            ob = [
                "type": "hysteria2",
                "tag": tag,
                "server": n.host,
                "server_port": n.port,
                "password": n.credential
            ]
            if let tls = singBoxTLS(for: n, profile: profile) { ob["tls"] = tls }

        case .tuic:
            return nil
        }

        if profile.enableMux && n.proto != .hysteria2 && n.flow.isEmpty {
            ob["multiplex"] = ["enabled": true, "protocol": "h2mux", "max_connections": 4]
        }
        return ob
    }

    private static func singBoxTLS(for n: ProxyNode, profile: SpoofProfile) -> [String: Any]? {
        guard n.security != .none else { return nil }
        var tls: [String: Any] = [
            "enabled": true,
            "server_name": n.effectiveSNI,
            "insecure": n.allowInsecure
        ]
        if !n.alpn.isEmpty {
            tls["alpn"] = n.alpn.split(separator: ",").map { String($0).trimmingCharacters(in: .whitespaces) }
        }
        if !n.fingerprint.isEmpty && n.fingerprint != "keep" {
            tls["utls"] = ["enabled": true, "fingerprint": n.fingerprint]
        }
        if n.security == .reality && !n.publicKey.isEmpty {
            tls["reality"] = [
                "enabled": true,
                "public_key": n.publicKey,
                "short_id": n.shortId
            ]
        } else if profile.fragmentEnabled {
            // sing-box 1.12+ expects boolean `fragment` (not legacy object `{enabled,size,sleep}`)
            tls["fragment"] = true
        }
        return tls
    }

    private static func singBoxTransport(for n: ProxyNode) -> [String: Any]? {
        switch n.transport.lowercased() {
        case "ws":
            var headers: [String: String] = [:]
            if !n.hostHeader.isEmpty { headers["Host"] = n.hostHeader }
            var tr: [String: Any] = ["type": "ws", "path": n.path.isEmpty ? "/" : n.path]
            if !headers.isEmpty { tr["headers"] = headers }
            return tr
        case "grpc":
            return ["type": "grpc", "service_name": n.path]
        case "httpupgrade":
            var tr: [String: Any] = ["type": "httpupgrade", "path": n.path.isEmpty ? "/" : n.path]
            if !n.hostHeader.isEmpty { tr["host"] = n.hostHeader }
            return tr
        default:
            return nil
        }
    }

    // MARK: - Clash Meta (Mihomo) YAML Export

    static func exportClashYAML(nodes: [ProxyNode], profile: SpoofProfile) -> String {
        let effective = nodes.map { applySpoof(to: $0, profile: profile) }
        var lines: [String] = [
            "mixed-port: 7890",
            "allow-lan: false",
            "mode: rule",
            "log-level: warning",
            "dns:",
            "  enable: true",
            "  enhanced-mode: fake-ip",
            "  nameserver:",
            "    - \(profile.remoteDNS.isEmpty ? "https://1.1.1.1/dns-query" : profile.remoteDNS)",
            "proxies:"
        ]
        // Normalize YAML escaping safely
        func yamlEsc(_ s: String) -> String {
            s.replacingOccurrences(of: "\\", with: "\\\\")
             .replacingOccurrences(of: "\"", with: "\\\"")
             .replacingOccurrences(of: "\n", with: " ")
        }
        var names: [String] = []
        for (idx, n) in effective.enumerated() {
            let safeName = yamlEsc("\(n.countryCode)-\(idx + 1)-\(n.proto.rawValue)")
            switch n.proto {
            case .vless:
                names.append(safeName)
                lines.append("  - name: \"\(safeName)\"")
                lines.append("    type: vless")
                lines.append("    server: \"\(yamlEsc(n.host))\"")
                lines.append("    port: \(n.port)")
                lines.append("    uuid: \"\(yamlEsc(n.credential))\"")
                lines.append("    udp: true")
                if !n.flow.isEmpty { lines.append("    flow: \"\(yamlEsc(n.flow))\"") }
                if n.security != .none {
                    lines.append("    tls: true")
                    lines.append("    servername: \"\(yamlEsc(n.effectiveSNI))\"")
                    if n.allowInsecure { lines.append("    skip-cert-verify: true") }
                    if !n.fingerprint.isEmpty && n.fingerprint != "keep" {
                        lines.append("    client-fingerprint: \"\(yamlEsc(n.fingerprint))\"")
                    }
                    if n.security == .reality && !n.publicKey.isEmpty {
                        lines.append("    reality-opts:")
                        lines.append("      public-key: \"\(yamlEsc(n.publicKey))\"")
                        lines.append("      short-id: \"\(yamlEsc(n.shortId))\"")
                    }
                }
                if n.transport == "ws" {
                    lines.append("    network: ws")
                    lines.append("    ws-opts:")
                    lines.append("      path: \"\(yamlEsc(n.path.isEmpty ? "/" : n.path))\"")
                    if !n.hostHeader.isEmpty {
                        lines.append("      headers:")
                        lines.append("        Host: \"\(yamlEsc(n.hostHeader))\"")
                    }
                }
            case .trojan:
                names.append(safeName)
                lines.append("  - name: \"\(safeName)\"")
                lines.append("    type: trojan")
                lines.append("    server: \"\(yamlEsc(n.host))\"")
                lines.append("    port: \(n.port)")
                lines.append("    password: \"\(yamlEsc(n.credential))\"")
                lines.append("    sni: \"\(yamlEsc(n.effectiveSNI))\"")
                lines.append("    skip-cert-verify: \(n.allowInsecure ? "true" : "false")")
            case .shadowsocks:
                names.append(safeName)
                lines.append("  - name: \"\(safeName)\"")
                lines.append("    type: ss")
                lines.append("    server: \"\(yamlEsc(n.host))\"")
                lines.append("    port: \(n.port)")
                lines.append("    cipher: \"\(yamlEsc(n.ssMethod.isEmpty ? "aes-256-gcm" : n.ssMethod))\"")
                lines.append("    password: \"\(yamlEsc(n.credential))\"")
            case .vmess:
                names.append(safeName)
                lines.append("  - name: \"\(safeName)\"")
                lines.append("    type: vmess")
                lines.append("    server: \"\(yamlEsc(n.host))\"")
                lines.append("    port: \(n.port)")
                lines.append("    uuid: \"\(yamlEsc(n.credential))\"")
                lines.append("    alterId: 0")
                lines.append("    cipher: auto")
                if n.security != .none {
                    lines.append("    tls: true")
                    lines.append("    servername: \"\(yamlEsc(n.effectiveSNI))\"")
                    if n.allowInsecure { lines.append("    skip-cert-verify: true") }
                }
                if n.transport == "ws" {
                    lines.append("    network: ws")
                    lines.append("    ws-opts:")
                    lines.append("      path: \"\(yamlEsc(n.path.isEmpty ? "/" : n.path))\"")
                    if !n.hostHeader.isEmpty {
                        lines.append("      headers:")
                        lines.append("        Host: \"\(yamlEsc(n.hostHeader))\"")
                    }
                } else if n.transport == "grpc" && !n.path.isEmpty {
                    lines.append("    network: grpc")
                    lines.append("    grpc-opts:")
                    lines.append("      grpc-service-name: \"\(yamlEsc(n.path))\"")
                }
            case .hysteria2:
                names.append(safeName)
                lines.append("  - name: \"\(safeName)\"")
                lines.append("    type: hysteria2")
                lines.append("    server: \"\(yamlEsc(n.host))\"")
                lines.append("    port: \(n.port)")
                lines.append("    password: \"\(yamlEsc(n.credential))\"")
                lines.append("    sni: \"\(yamlEsc(n.effectiveSNI))\"")
                lines.append("    skip-cert-verify: \(n.allowInsecure ? "true" : "false")")
            default:
                continue
            }
        }
        lines.append("proxy-groups:")
        lines.append("  - name: \"PulseSub\"")
        lines.append("    type: url-test")
        lines.append("    url: \"https://www.gstatic.com/generate_204\"")
        lines.append("    interval: 180")
        lines.append("    proxies:")
        for nm in names { lines.append("      - \"\(nm)\"") }
        lines.append("rules:")
        lines.append("  - MATCH,PulseSub")
        return lines.joined(separator: "\n")
    }

    /// Replaces the connection server/IP inside a proxy URI while preserving SNI and Host header
    /// (used for Clean Cloudflare IP injection on WS/gRPC/HTTPUpgrade configs).
    static func rewriteHost(in node: ProxyNode, newHost: String) -> ProxyNode {
        let clean = newHost.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !clean.isEmpty, node.canUseCleanCFIP else { return node }
        var copy = node
        let oldHost = node.host
        copy.host = clean

        if node.proto == .vmess {
            let rawBody = String(node.rawURI.dropFirst("vmess://".count))
            let (b64, frag) = splitFragmentAndSanitize(rawBody)
            if let decoded = decodeBase64Flexible(b64),
               let data = decoded.data(using: .utf8),
               var obj = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] {
                if (obj["sni"] as? String ?? "").isEmpty { obj["sni"] = oldHost }
                if (obj["host"] as? String ?? "").isEmpty { obj["host"] = oldHost }
                obj["add"] = clean
                if let reData = try? JSONSerialization.data(withJSONObject: obj) {
                    copy.rawURI = "vmess://\(reData.base64EncodedString())"
                }
            }
            return copy
        }

        let (base, frag) = splitFragmentAndSanitize(node.rawURI)
        if var comps = URLComponents(string: base) {
            var q = comps.queryItems ?? []
            if !q.contains(where: { $0.name.lowercased() == "sni" }) && !node.effectiveSNI.isEmpty {
                q.append(URLQueryItem(name: "sni", value: node.effectiveSNI))
            }
            if !q.contains(where: { $0.name.lowercased() == "host" }) && !oldHost.isEmpty {
                q.append(URLQueryItem(name: "host", value: oldHost))
            }
            comps.queryItems = q
            comps.host = clean
            if !frag.isEmpty {
                comps.fragment = frag
            }
            if let rebuilt = comps.string {
                copy.rawURI = rebuilt
            }
        }
        return copy
    }
}
