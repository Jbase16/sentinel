import Foundation

struct GhostCaptureOrigin: Equatable {
    let scheme: String
    let host: String
    let port: Int

    init?(url: URL) {
        guard let scheme = url.scheme,
              let host = url.host else { return nil }
        let normalizedScheme = scheme.lowercased()
        let defaultPort = normalizedScheme == "https" ? 443 : 80
        self.init(scheme: scheme, host: host, port: url.port ?? defaultPort)
    }

    init?(scheme: String, host: String, port: Int) {
        let normalizedScheme = scheme.lowercased()
        guard ["http", "https"].contains(normalizedScheme) else { return nil }
        var normalizedHost = host.lowercased()
        while normalizedHost.hasSuffix(".") {
            normalizedHost.removeLast()
        }
        guard !normalizedHost.isEmpty else { return nil }
        self.scheme = normalizedScheme
        self.host = normalizedHost
        self.port = port
    }

    static func admitsBridgeFrame(
        pageURL: URL?,
        frameScheme: String,
        frameHost: String,
        framePort: Int
    ) -> Bool {
        guard let pageURL,
              let expected = GhostCaptureOrigin(url: pageURL) else { return false }
        let effectivePort = framePort == 0
            ? (frameScheme.lowercased() == "https" ? 443 : 80)
            : framePort
        guard let frame = GhostCaptureOrigin(
            scheme: frameScheme, host: frameHost, port: effectivePort
        ) else { return false }
        return frame == expected
    }
}

enum GhostContentRulePolicy {
    static func encodedRules(for origins: [String]) throws -> String {
        guard !origins.isEmpty else { throw invalidOrigin() }
        var rules: [[String: [String: String]]] = [
            ["trigger": ["url-filter": ".*"], "action": ["type": "block"]]
        ]
        for origin in origins {
            for filter in try filters(for: origin) {
                rules.append([
                    "trigger": ["url-filter": filter],
                    "action": ["type": "ignore-previous-rules"],
                ])
            }
        }
        let data = try JSONSerialization.data(withJSONObject: rules)
        guard let encoded = String(data: data, encoding: .utf8) else {
            throw invalidOrigin()
        }
        return encoded
    }

    static func exactOrigin(of targetURL: String) throws -> GhostCaptureOrigin {
        guard let url = URL(string: targetURL),
              url.user == nil, url.password == nil,
              let origin = GhostCaptureOrigin(url: url) else {
            throw invalidOrigin()
        }
        return origin
    }

    static func encodedRules(for origin: GhostCaptureOrigin) throws -> String {
        let host = origin.host.contains(":") ? "[\(origin.host)]" : origin.host
        return try encodedRules(for: ["\(origin.scheme)://\(host):\(origin.port)"])
    }

    private static func filters(for raw: String) throws -> [String] {
        guard let url = URL(string: raw),
              let components = URLComponents(string: raw),
              let origin = GhostCaptureOrigin(url: url),
              components.user == nil, components.password == nil,
              components.query == nil, components.fragment == nil,
              components.path.isEmpty || components.path == "/",
              (1...65535).contains(origin.port) else {
            throw invalidOrigin()
        }
        let wildcard = origin.host.hasPrefix("*.")
        let host: String
        if wildcard {
            let suffix = String(origin.host.dropFirst(2))
            guard !suffix.isEmpty,
                  suffix.range(of: "^[a-z0-9._-]+$", options: .regularExpression) != nil,
                  !suffix.contains("..") else { throw invalidOrigin() }
            host = "[a-z0-9._-]+\\." + NSRegularExpression.escapedPattern(for: suffix)
        } else {
            guard !origin.host.contains("*") else { throw invalidOrigin() }
            let literal = origin.host.contains(":")
                ? "[\(origin.host)]" : origin.host
            host = NSRegularExpression.escapedPattern(for: literal)
        }
        let defaultPort = origin.scheme == "https" ? 443 : 80
        let ports = origin.port == defaultPort
            ? ["", ":\(defaultPort)"] : [":\(origin.port)"]
        let schemes = origin.scheme == "https" ? ["https", "wss"] : ["http", "ws"]
        return schemes.flatMap { scheme in
            ports.map { "^\(scheme)://\(host)\($0)/" }
        }
    }

    private static func invalidOrigin() -> NSError {
        NSError(
            domain: "SND", code: 400,
            userInfo: [NSLocalizedDescriptionKey: "Invalid authorized HTTP(S) origin"]
        )
    }
}
