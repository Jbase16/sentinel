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

enum GhostResearchHeaderPolicy {
    static func admits(
        username: String, url: URL, authorizedOrigins: [String],
        lockdown: Bool
    ) -> Bool {
        guard lockdown,
              (authorizedOrigins.count == 1 || authorizedOrigins == [
                  "https://stage.app.krisp.ai", "https://stage.api.krisp.ai"
              ]),
              (1...64).contains(username.count),
              username.utf8.allSatisfy({ byte in
                (65...90).contains(byte) || (97...122).contains(byte)
                    || (48...57).contains(byte) || byte == 45 || byte == 95
              }),
              let requested = GhostCaptureOrigin(url: url) else { return false }
        return authorizedOrigins.contains { rawOrigin in
            guard let source = URLComponents(string: rawOrigin),
                  let sourceURL = source.url,
                  source.user == nil, source.password == nil,
                  source.query == nil, source.fragment == nil,
                  source.path.isEmpty || source.path == "/",
                  let allowed = GhostCaptureOrigin(url: sourceURL),
                  !allowed.host.contains("*") else { return false }
            return allowed == requested
        }
    }
}

enum MenderStageOwnUserJWTPolicy {
    static let origin = "https://staging.hosted.mender.io"
    static let ownUserURL = origin + "/api/management/v1/useradm/users/me"
    static let authMode = "mender_stage_own_user_jwt"

    static func hasNoRequestBody(_ body: Any?) -> Bool {
        body == nil || body is NSNull
    }

    static func admitsWindow(
        authorizedOrigins: [String], lockdown: Bool, pageURL: URL?,
        captureInstalled: Bool, challengeResourceProfile: String?
    ) -> Bool {
        guard authorizedOrigins == [origin], lockdown, !captureInstalled,
              challengeResourceProfile == nil,
              let pageURL, pageURL.user == nil, pageURL.password == nil,
              let expectedURL = URL(string: origin) else { return false }
        return GhostCaptureOrigin(url: pageURL)
            == GhostCaptureOrigin(url: expectedURL)
    }

    static func admitsRequest(
        method: String, url: String, headers: [String: String],
        pendingWindowId: String, requiredSessionId: String?,
        windowSessionId: String, pendingWindowRegistered: Bool,
        windowAdmitted: Bool
    ) -> Bool {
        guard method == "GET", url == ownUserURL,
              !pendingWindowId.isEmpty,
              let requiredSessionId, !requiredSessionId.isEmpty,
              requiredSessionId == windowSessionId,
              pendingWindowRegistered, windowAdmitted else { return false }
        return !headers.keys.contains {
            $0.trimmingCharacters(in: .whitespacesAndNewlines)
                .caseInsensitiveCompare("Authorization") == .orderedSame
        }
    }
}

enum KrispStageUserProfileBearerPolicy {
    static let appOrigin = "https://stage.app.krisp.ai"
    static let apiOrigin = "https://stage.api.krisp.ai"
    static let identityURL = apiOrigin + "/v2/user/profile/2"
    static let authMode = "krisp_stage_user_profile_bearer"

    static func admitsWindow(
        authorizedOrigins: [String], lockdown: Bool, pageURL: URL?,
        captureInstalled: Bool, challengeResourceProfile: String?
    ) -> Bool {
        guard authorizedOrigins == [appOrigin, apiOrigin], lockdown,
              !captureInstalled,
              challengeResourceProfile == GhostContentRulePolicy.krispStageRecaptchaProfile,
              let pageURL, pageURL.user == nil, pageURL.password == nil,
              let expectedURL = URL(string: appOrigin) else { return false }
        return GhostCaptureOrigin(url: pageURL)
            == GhostCaptureOrigin(url: expectedURL)
    }

    static func admitsRequest(
        method: String, url: String, headers: [String: String],
        pendingWindowId: String, requiredSessionId: String?,
        windowSessionId: String, pendingWindowRegistered: Bool,
        windowAdmitted: Bool
    ) -> Bool {
        guard method == "GET", url == identityURL,
              !pendingWindowId.isEmpty,
              let requiredSessionId, !requiredSessionId.isEmpty,
              requiredSessionId == windowSessionId,
              pendingWindowRegistered, windowAdmitted else { return false }
        return !headers.keys.contains {
            ["authorization", "cookie"].contains(
                $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            )
        }
    }
}

enum KrispStageSignupWirePolicy {
    static let appOrigin = "https://stage.app.krisp.ai"
    static let apiOrigin = "https://stage.api.krisp.ai"
    static let signupURLs: Set<String> = [
        apiOrigin + "/v2/auth/email/web-sign-up",
        apiOrigin + "/v2/auth/web-sign-up/enterprise/",
    ]

    static func admitsInstallation(
        authorizedOrigins: [String], lockdown: Bool,
        challengeResourceProfile: String?, captureInstalled: Bool
    ) -> Bool {
        authorizedOrigins == [appOrigin, apiOrigin]
            && lockdown
            && challengeResourceProfile == GhostContentRulePolicy.krispStageRecaptchaProfile
            && !captureInstalled
    }

    static func sanitizedEvent(
        method: String, url: String, source: String,
        transportState: String, status: Int
    ) -> [String: Any]? {
        guard method == "POST", signupURLs.contains(url),
              ["fetch", "xhr"].contains(source),
              ["started", "response", "opaque_response", "transport_error", "aborted"]
                .contains(transportState),
              0...599 ~= status,
              (transportState == "response" && status >= 100)
                || (transportState != "response" && status == 0) else {
            return nil
        }
        return [
            "method": "POST", "url": url, "source": source,
            "transport_state": transportState, "status": status,
        ]
    }
}

enum GhostContentRulePolicy {
    static let krispStageRecaptchaProfile = "krisp_stage_recaptcha"
    static let recaptchaV3SignupProfile = "recaptcha_v3_signup"

    static func encodedRules(
        for origins: [String], allowWebSockets: Bool = true,
        challengeResourceProfile: String? = nil,
        challengePageURL: String? = nil
    ) throws -> String {
        guard !origins.isEmpty else { throw invalidOrigin() }
        let v3TopPattern: String?
        if challengeResourceProfile == recaptchaV3SignupProfile {
            v3TopPattern = try recaptchaV3TopPattern(
                for: challengePageURL, origins: origins
            )
        } else {
            guard challengePageURL == nil,
                  challengeResourceProfile == nil || (
                    challengeResourceProfile == krispStageRecaptchaProfile
                    && origins == [
                        "https://stage.app.krisp.ai", "https://stage.api.krisp.ai"
                    ]
                  ) else { throw invalidOrigin() }
            v3TopPattern = nil
        }
        var rules: [[String: Any]] = [
            ["trigger": ["url-filter": ".*"], "action": ["type": "block"]]
        ]
        for origin in origins {
            for filter in try filters(for: origin, allowWebSockets: allowWebSockets) {
                rules.append([
                    "trigger": ["url-filter": filter],
                    "action": ["type": "ignore-previous-rules"],
                ])
            }
        }
        if challengeResourceProfile == krispStageRecaptchaProfile {
            // The reviewed stage signup dynamically inserts Google's enterprise
            // script; that script inserts a versioned gstatic release script.
            // Keep both exceptions to script subresources on the signup page.
            let topURL = ["^https://stage\\.app\\.krisp\\.ai/sign-up([?#].*)?$"]
            for filter in [
                "^https://www\\.google\\.com/recaptcha/enterprise\\.js([?].*)?$",
                "^https://www\\.gstatic\\.com/recaptcha/releases/[a-zA-Z0-9_-]+/recaptcha__[a-zA-Z0-9_-]+\\.js([?].*)?$",
            ] {
                rules.append([
                    "trigger": [
                        "url-filter": filter,
                        "resource-type": ["script"],
                        "load-type": ["third-party"],
                        "if-top-url": topURL,
                    ],
                    "action": ["type": "ignore-previous-rules"],
                ])
            }
            // The no-submit staging probe observed this exact iframe during
            // Enterprise execute. It was blocked by the script-only profile.
            rules.append([
                "trigger": [
                    "url-filter": "^https://www\\.google\\.com/recaptcha/enterprise/anchor([?].*)?$",
                    "resource-type": ["child-document"],
                    "if-top-url": topURL,
                ],
                "action": ["type": "ignore-previous-rules"],
            ])
        }
        if let topPattern = v3TopPattern {
            // These third-party resources make the reviewed signup form work.
            // They are never admitted as main-frame target navigation.
            let resourceRules: [(String, String)] = [
                (
                    "^https://www\\.google\\.com/recaptcha/api\\.js\\?render=[A-Za-z0-9_-]+$",
                    "script"
                ),
                (
                    "^https://www\\.gstatic\\.com/recaptcha/releases/[A-Za-z0-9_-]+/recaptcha__[A-Za-z0-9_-]+\\.js([?].*)?$",
                    "script"
                ),
                (
                    "^https://www\\.gstatic\\.com/recaptcha/releases/[A-Za-z0-9_-]+/styles__[A-Za-z0-9_-]+\\.css([?].*)?$",
                    "style-sheet"
                ),
                (
                    "^https://www\\.google\\.com/recaptcha/api2/anchor([?].*)?$",
                    "child-document"
                ),
                (
                    "^https://www\\.google\\.com/recaptcha/api2/bframe([?].*)?$",
                    "child-document"
                ),
                (
                    "^https://www\\.google\\.com/recaptcha/api2/reload([?].*)?$",
                    "raw"
                ),
                (
                    "^https://www\\.google\\.com/recaptcha/api2/userverify([?].*)?$",
                    "raw"
                ),
            ]
            for (filter, type) in resourceRules {
                rules.append([
                    "trigger": [
                        "url-filter": filter,
                        "resource-type": [type],
                        "if-top-url": [topPattern],
                    ],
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

    private static func recaptchaV3TopPattern(
        for page: String?, origins: [String]
    ) throws -> String {
        guard origins.count == 1,
              let page, (1...2048).contains(page.count),
              !page.contains("%"), !page.contains(";"),
              !page.contains("\\"),
              !page.unicodeScalars.contains(where: {
                  CharacterSet.whitespacesAndNewlines.contains($0)
                      || $0.value < 32
              }),
              let pageComponents = URLComponents(string: page),
              let pageURL = pageComponents.url,
              pageComponents.scheme?.lowercased() == "https",
              pageComponents.user == nil, pageComponents.password == nil,
              pageComponents.query == nil, pageComponents.fragment == nil,
              pageComponents.path.hasPrefix("/"),
              !pageComponents.path.contains("//"),
              !pageComponents.path.split(separator: "/").contains(where: {
                  $0 == "." || $0 == ".."
              }),
              let originComponents = URLComponents(string: origins[0]),
              let originURL = originComponents.url,
              originComponents.scheme?.lowercased() == "https",
              originComponents.user == nil, originComponents.password == nil,
              originComponents.query == nil, originComponents.fragment == nil,
              originComponents.path.isEmpty || originComponents.path == "/",
              let pageOrigin = GhostCaptureOrigin(url: pageURL),
              let allowedOrigin = GhostCaptureOrigin(url: originURL),
              !allowedOrigin.host.contains("*"),
              pageOrigin == allowedOrigin else { throw invalidOrigin() }
        return "^" + NSRegularExpression.escapedPattern(for: page)
            + "([?#].*)?$"
    }

    static func exactOrigin(of targetURL: String) throws -> GhostCaptureOrigin {
        guard let url = URL(string: targetURL),
              url.user == nil, url.password == nil,
              let origin = GhostCaptureOrigin(url: url) else {
            throw invalidOrigin()
        }
        return origin
    }

    static func encodedRules(
        for origin: GhostCaptureOrigin, allowWebSockets: Bool = true
    ) throws -> String {
        let host = origin.host.contains(":") ? "[\(origin.host)]" : origin.host
        return try encodedRules(
            for: ["\(origin.scheme)://\(host):\(origin.port)"],
            allowWebSockets: allowWebSockets
        )
    }

    private static func filters(
        for raw: String, allowWebSockets: Bool
    ) throws -> [String] {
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
        let schemes = origin.scheme == "https"
            ? (allowWebSockets ? ["https", "wss"] : ["https"])
            : (allowWebSockets ? ["http", "ws"] : ["http"])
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

enum GhostChallengeResourceDiagnostic {
    static func sanitizedRecaptchaProbeResource(
        kind: String, resourceURL: String
    ) -> [String: String]? {
        guard ["iframe", "performance", "script"].contains(kind),
              let resource = URL(string: resourceURL),
              resource.scheme?.lowercased() == "https",
              resource.user == nil, resource.password == nil,
              let host = resource.host?.lowercased(),
              ["www.google.com", "recaptcha.google.com", "www.gstatic.com"]
                .contains(host),
              resource.path.hasPrefix("/recaptcha/"),
              host != "www.gstatic.com"
                || resource.path.hasPrefix("/recaptcha/releases/"),
              resource.path.count <= 200 else { return nil }
        var components = URLComponents(url: resource, resolvingAgainstBaseURL: false)
        components?.query = nil
        components?.fragment = nil
        guard let pathURL = components?.string else { return nil }
        return ["kind": kind, "url": pathURL]
    }

    static func admitsPageProbe(
        pageURL: URL?, profile: String?, authorizedOrigins: [String],
        lockdown: Bool
    ) -> Bool {
        guard profile == GhostContentRulePolicy.krispStageRecaptchaProfile,
              authorizedOrigins == [
                  "https://stage.app.krisp.ai", "https://stage.api.krisp.ai"
              ],
              lockdown,
              let pageURL,
              pageURL.path == "/sign-up",
              let origin = GhostCaptureOrigin(url: pageURL) else { return false }
        return origin.scheme == "https"
            && origin.host == "stage.app.krisp.ai"
            && origin.port == 443
    }

    static func sanitizedScriptEventURL(
        pageURL: URL?, frameScheme: String, frameHost: String,
        framePort: Int, isMainFrame: Bool, profile: String?,
        event: String, resourceURL: String
    ) -> String? {
        guard profile == GhostContentRulePolicy.krispStageRecaptchaProfile,
              isMainFrame,
              event == "error" || event == "load",
              let pageURL,
              pageURL.path == "/sign-up",
              let pageOrigin = GhostCaptureOrigin(url: pageURL),
              pageOrigin.scheme == "https",
              pageOrigin.host == "stage.app.krisp.ai",
              pageOrigin.port == 443,
              GhostCaptureOrigin.admitsBridgeFrame(
                pageURL: pageURL, frameScheme: frameScheme,
                frameHost: frameHost, framePort: framePort
              ),
              let resource = URL(string: resourceURL),
              resource.scheme?.lowercased() == "https",
              resource.user == nil, resource.password == nil,
              let host = resource.host?.lowercased(), !host.isEmpty else {
            return nil
        }
        if event == "load" && ![
            "www.google.com", "www.gstatic.com", "www.recaptcha.net"
        ].contains(host) {
            return nil
        }
        var components = URLComponents(url: resource, resolvingAgainstBaseURL: false)
        components?.user = nil
        components?.password = nil
        components?.query = nil
        components?.fragment = nil
        return components?.string
    }
}
