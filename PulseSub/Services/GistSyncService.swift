import Foundation

enum GistSyncError: LocalizedError {
    case missingToken
    case badResponse(Int, String)
    case parseFailed

    var errorDescription: String? {
        switch self {
        case .missingToken:
            return "Add a GitHub token (gist scope) first"
        case .badResponse(let code, let msg):
            return "GitHub HTTP \(code): \(msg)"
        case .parseFailed:
            return "Could not read Gist response"
        }
    }
}

enum GistSyncService {
    /// Creates or updates a **secret** GitHub Gist holding 4 permanent subscription endpoints:
    /// `pulsesub-sub.txt` (Base64), `pulsesub-raw.txt`, `pulsesub-hiddify.json`, `pulsesub-clash.yaml`.
    static func pushSubscription(
        token: String,
        existingGistID: String?,
        title: String,
        base64Sub: String,
        rawText: String,
        hiddifyJSON: String,
        clashYAML: String
    ) async throws -> GistConfig {
        let cleanToken = token.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleanToken.isEmpty else { throw GistSyncError.missingToken }

        let isUpdate = (existingGistID?.isEmpty == false)
        let urlString = isUpdate
            ? "https://api.github.com/gists/\(existingGistID!)"
            : "https://api.github.com/gists"
        guard let url = URL(string: urlString) else { throw GistSyncError.parseFailed }

        var req = URLRequest(url: url, timeoutInterval: 20)
        req.httpMethod = isUpdate ? "PATCH" : "POST"
        req.setValue("Bearer \(cleanToken)", forHTTPHeaderField: "Authorization")
        req.setValue("application/vnd.github+json", forHTTPHeaderField: "Accept")
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.setValue("PulseSub-iOS/1.1", forHTTPHeaderField: "User-Agent")

        let header = "#profile-title: \(title)\n#profile-update-interval: 1\n"
        let payload: [String: Any] = [
            "description": "\(title) · Updated by PulseSub iOS",
            "public": false,
            "files": [
                "pulsesub-sub.txt": ["content": base64Sub.isEmpty ? "# empty" : base64Sub],
                "pulsesub-raw.txt": ["content": header + (rawText.isEmpty ? "# empty" : rawText)],
                "pulsesub-hiddify.json": ["content": hiddifyJSON.isEmpty ? "{}" : hiddifyJSON],
                "pulsesub-clash.yaml": ["content": clashYAML.isEmpty ? "proxies: []\n" : clashYAML]
            ]
        ]
        req.httpBody = try JSONSerialization.data(withJSONObject: payload)

        let (data, resp) = try await URLSession.shared.data(for: req)
        let code = (resp as? HTTPURLResponse)?.statusCode ?? 0
        guard (200...299).contains(code) else {
            let msg = (try? JSONSerialization.jsonObject(with: data) as? [String: Any])?["message"] as? String ?? "Request failed"
            // If old Gist was deleted remotely (404), retry once creating a fresh secret Gist
            if isUpdate && code == 404 {
                return try await pushSubscription(
                    token: cleanToken,
                    existingGistID: nil,
                    title: title,
                    base64Sub: base64Sub,
                    rawText: rawText,
                    hiddifyJSON: hiddifyJSON,
                    clashYAML: clashYAML
                )
            }
            throw GistSyncError.badResponse(code, msg)
        }

        guard let obj = try JSONSerialization.jsonObject(with: data) as? [String: Any],
              let id = obj["id"] as? String,
              let htmlURL = obj["html_url"] as? String,
              let files = obj["files"] as? [String: Any] else {
            throw GistSyncError.parseFailed
        }

        func rawURL(for filename: String) -> String {
            guard let full = (files[filename] as? [String: Any])?["raw_url"] as? String else { return "" }
            // Strip commit SHA after /raw/ so clients always pull the latest version on future pushes
            if let range = full.range(of: "/raw/[0-9a-f]{7,40}/", options: .regularExpression) {
                return full.replacingCharacters(in: range, with: "/raw/")
            }
            return full
        }

        return GistConfig(
            gistID: id,
            gistURL: htmlURL,
            subRawURL: rawURL(for: "pulsesub-sub.txt"),
            hiddifyRawURL: rawURL(for: "pulsesub-hiddify.json"),
            clashRawURL: rawURL(for: "pulsesub-clash.yaml"),
            lastPushed: Date()
        )
    }
}
