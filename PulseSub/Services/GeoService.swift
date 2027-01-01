import Foundation

actor GeoService {
    private var cache: [String: (code: String, flag: String, name: String)] = [:]

    func lookup(host: String) async -> (code: String, flag: String, name: String)? {
        let key = host.lowercased().trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
        if let hit = cache[key] { return hit }
        guard let encoded = key.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed),
              let url = URL(string: "https://ipwho.is/\(encoded)") else { return nil }

        var req = URLRequest(url: url, timeoutInterval: 4.5)
        req.setValue("application/json", forHTTPHeaderField: "Accept")
        do {
            let (data, resp) = try await URLSession.shared.data(for: req)
            guard let http = resp as? HTTPURLResponse, http.statusCode == 200 else { return nil }
            guard let obj = try JSONSerialization.jsonObject(with: data) as? [String: Any],
                  (obj["success"] as? Bool) == true,
                  let cc = obj["country_code"] as? String, cc.count == 2 else { return nil }
            let upper = cc.uppercased()
            let country = (obj["country"] as? String) ?? ConfigParser.countryName(for: upper)
            let result = (upper, ConfigParser.flagEmoji(for: upper), country)
            cache[key] = result
            return result
        } catch {
            return nil
        }
    }

    func fetchPublicIPInfo() async -> String {
        guard let url = URL(string: "https://ipwho.is/") else { return "Unavailable" }
        let req = URLRequest(url: url, timeoutInterval: 5.0)
        do {
            let (data, resp) = try await URLSession.shared.data(for: req)
            guard let http = resp as? HTTPURLResponse, http.statusCode == 200,
                  let obj = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
                return "Unable to reach IP check"
            }
            let ip = (obj["ip"] as? String) ?? "?"
            let cc = (obj["country_code"] as? String) ?? "XX"
            let org = ((obj["connection"] as? [String: Any])?["isp"] as? String) ?? ""
            let flag = ConfigParser.flagEmoji(for: cc)
            return org.isEmpty ? "\(flag) \(ip) (\(cc))" : "\(flag) \(ip) · \(org)"
        } catch {
            return "IP check failed"
        }
    }
}
