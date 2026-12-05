// Run with:
// xcrun swiftc ui/Sources/Core/GhostCaptureOrigin.swift ui/Tests/GhostBridgeOrigin/main.swift \
//   -o /tmp/ghost-bridge-origin-test && /tmp/ghost-bridge-origin-test
import Foundation

let page = URL(string: "https://target.example.test/path")!
let admits = GhostCaptureOrigin.admitsBridgeFrame

precondition(admits(page, "https", "target.example.test", 443))
precondition(admits(page, "HTTPS", "TARGET.EXAMPLE.TEST.", 0))
precondition(!admits(page, "https", "attacker.example.test", 443))
precondition(!admits(page, "https", "target.example.test", 8443))
precondition(!admits(page, "http", "target.example.test", 80))
precondition(!admits(nil, "https", "target.example.test", 443))
precondition(!admits(page, "about", "", 0))

let researchHeader = GhostResearchHeaderPolicy.admits
let researchURL = URL(string: "https://staging.hosted.mender.io/signup")!
precondition(researchHeader(
    "owned_researcher", researchURL, ["https://staging.hosted.mender.io"], true
))
let krispStageOrigins = ["https://stage.app.krisp.ai", "https://stage.api.krisp.ai"]
let challengeFrame = GhostChallengeResourceDiagnostic.sanitizedRecaptchaProbeResource(
    kind: "iframe",
    resourceURL: "https://www.google.com/recaptcha/enterprise/anchor?k=public-key&token=private"
)
precondition(challengeFrame == [
    "kind": "iframe", "url": "https://www.google.com/recaptcha/enterprise/anchor"
])
precondition(GhostChallengeResourceDiagnostic.sanitizedRecaptchaProbeResource(
    kind: "iframe", resourceURL: "https://www.google.com/accounts/login"
) == nil)
precondition(GhostChallengeResourceDiagnostic.sanitizedRecaptchaProbeResource(
    kind: "performance", resourceURL: "https://www.google.com.evil/recaptcha/enterprise/anchor"
) == nil)
precondition(GhostChallengeResourceDiagnostic.sanitizedRecaptchaProbeResource(
    kind: "fetch", resourceURL: "https://www.google.com/recaptcha/enterprise/anchor"
) == nil)
precondition(KrispStageSignupWirePolicy.admitsInstallation(
    authorizedOrigins: krispStageOrigins, lockdown: true,
    challengeResourceProfile: GhostContentRulePolicy.krispStageRecaptchaProfile,
    captureInstalled: false
))
precondition(!KrispStageSignupWirePolicy.admitsInstallation(
    authorizedOrigins: ["https://stage.app.krisp.ai"], lockdown: true,
    challengeResourceProfile: GhostContentRulePolicy.krispStageRecaptchaProfile,
    captureInstalled: false
))
precondition(!KrispStageSignupWirePolicy.admitsInstallation(
    authorizedOrigins: krispStageOrigins, lockdown: true,
    challengeResourceProfile: GhostContentRulePolicy.krispStageRecaptchaProfile,
    captureInstalled: true
))
let wireURL = "https://stage.api.krisp.ai/v2/auth/email/web-sign-up"
let wire = KrispStageSignupWirePolicy.sanitizedEvent(
    method: "POST", url: wireURL, source: "xhr",
    transportState: "response", status: 403
)
precondition(wire?["method"] as? String == "POST")
precondition(wire?["status"] as? Int == 403)
precondition(wire?.count == 5)
precondition(KrispStageSignupWirePolicy.sanitizedEvent(
    method: "POST", url: wireURL, source: "fetch",
    transportState: "started", status: 0
) != nil)
precondition(KrispStageSignupWirePolicy.sanitizedEvent(
    method: "POST", url: "https://api.krisp.ai/v2/auth/email/web-sign-up",
    source: "xhr", transportState: "response", status: 200
) == nil)
precondition(KrispStageSignupWirePolicy.sanitizedEvent(
    method: "GET", url: wireURL, source: "xhr",
    transportState: "response", status: 200
) == nil)
precondition(KrispStageSignupWirePolicy.sanitizedEvent(
    method: "POST", url: wireURL, source: "xhr",
    transportState: "transport_error", status: 200
) == nil)
precondition(researchHeader(
    "owned_researcher", URL(string: "https://stage.app.krisp.ai/sign-up")!,
    krispStageOrigins, true
))
precondition(researchHeader(
    "owned_researcher", URL(string: "https://stage.api.krisp.ai/v2/auth/email/web-sign-up")!,
    krispStageOrigins, true
))
precondition(!researchHeader(
    "owned_researcher", URL(string: "https://api.krisp.ai/v2/auth/email/web-sign-up")!,
    krispStageOrigins, true
))
precondition(!researchHeader(
    "owned_researcher", URL(string: "https://stage.app.krisp.ai/sign-up")!,
    ["https://stage.app.krisp.ai", "https://api.krisp.ai"], true
))
precondition(!researchHeader(
    "owned_researcher", researchURL, ["https://staging.hosted.mender.io"], false
))
precondition(!researchHeader(
    "owned_researcher", researchURL,
    ["https://staging.hosted.mender.io", "https://other.example.test"], true
))
precondition(!researchHeader(
    "owned_researcher", researchURL, ["https://*.mender.io"], true
))
precondition(!researchHeader(
    "owned_researcher", researchURL, ["https://other.example.test"], true
))
precondition(!researchHeader(
    "owned\r\nInjected: yes", researchURL,
    ["https://staging.hosted.mender.io"], true
))
precondition(!researchHeader(
    "owned_researcher\n", researchURL,
    ["https://staging.hosted.mender.io"], true
))
precondition(!researchHeader(
    String(repeating: "a", count: 65), researchURL,
    ["https://staging.hosted.mender.io"], true
))

let diagnosticPage = URL(string: "https://stage.app.krisp.ai/sign-up?flow=email")!
func admitsPageProbe(
    pageURL: URL? = diagnosticPage,
    profile: String? = GhostContentRulePolicy.krispStageRecaptchaProfile,
    authorizedOrigins: [String] = krispStageOrigins,
    lockdown: Bool = true
) -> Bool {
    GhostChallengeResourceDiagnostic.admitsPageProbe(
        pageURL: pageURL, profile: profile,
        authorizedOrigins: authorizedOrigins, lockdown: lockdown
    )
}
precondition(admitsPageProbe())
precondition(!admitsPageProbe(pageURL: URL(string: "https://other.example.test/sign-up")))
precondition(!admitsPageProbe(pageURL: URL(string: "https://stage.app.krisp.ai/verify")))
precondition(!admitsPageProbe(profile: nil))
precondition(!admitsPageProbe(authorizedOrigins: ["https://other.example.test"]))
precondition(!admitsPageProbe(authorizedOrigins: ["https://stage.app.krisp.ai"]))
precondition(!admitsPageProbe(authorizedOrigins: ["https://stage.app.krisp.ai", "https://other.example.test"]))
precondition(!admitsPageProbe(authorizedOrigins: ["https://stage.api.krisp.ai", "https://stage.app.krisp.ai"]))
precondition(!admitsPageProbe(lockdown: false))
func diagnostic(
    pageURL: URL? = diagnosticPage, frameHost: String = "stage.app.krisp.ai",
    isMainFrame: Bool = true,
    profile: String? = GhostContentRulePolicy.krispStageRecaptchaProfile,
    event: String = "error",
    resourceURL: String = "https://www.google.com/recaptcha/enterprise.js?render=site-key#fragment"
) -> String? {
    GhostChallengeResourceDiagnostic.sanitizedScriptEventURL(
        pageURL: pageURL, frameScheme: "https", frameHost: frameHost,
        framePort: 443, isMainFrame: isMainFrame, profile: profile,
        event: event, resourceURL: resourceURL
    )
}
precondition(diagnostic() == "https://www.google.com/recaptcha/enterprise.js")
precondition(diagnostic(
    event: "load",
    resourceURL: "https://www.gstatic.com/recaptcha/releases/v1/recaptcha__en.js?key=secret"
) == "https://www.gstatic.com/recaptcha/releases/v1/recaptcha__en.js")
precondition(diagnostic(pageURL: URL(string: "https://other.example.test/sign-up")) == nil)
precondition(diagnostic(pageURL: URL(string: "https://stage.app.krisp.ai/verify")) == nil)
precondition(diagnostic(frameHost: "other.example.test") == nil)
precondition(diagnostic(isMainFrame: false) == nil)
precondition(diagnostic(profile: nil) == nil)
precondition(diagnostic(event: "message") == nil)
precondition(diagnostic(resourceURL: "http://www.google.com/recaptcha/enterprise.js") == nil)
precondition(diagnostic(resourceURL: "https://user@www.google.com/recaptcha/enterprise.js") == nil)
precondition(diagnostic(event: "load", resourceURL: "https://other.example.test/app.js") == nil)

func filters(_ origins: [String]) throws -> [String] {
    let data = Data(try GhostContentRulePolicy.encodedRules(for: origins).utf8)
    let rules = try JSONSerialization.jsonObject(with: data) as! [[String: [String: String]]]
    precondition(rules.first?["action"]?["type"] == "block")
    return rules.dropFirst().compactMap { $0["trigger"]?["url-filter"] }
}

func allows(_ url: String, filters: [String]) -> Bool {
    filters.contains { pattern in
        try! NSRegularExpression(pattern: pattern).firstMatch(
            in: url, range: NSRange(url.startIndex..., in: url)
        ) != nil
    }
}

let exact = try filters(["https://target.example.test"])
precondition(allows("https://target.example.test/path", filters: exact))
precondition(allows("https://target.example.test:443/path", filters: exact))
precondition(allows("wss://target.example.test/socket", filters: exact))
precondition(!allows("https://target.example.test:8443/path", filters: exact))
precondition(!allows("wss://target.example.test:8443/socket", filters: exact))
precondition(!allows("https://target.example.test.evil/path", filters: exact))
precondition(!allows("wss://target.example.test.evil/socket", filters: exact))
precondition(!allows("https://other.example.test/path", filters: exact))

let httpsOnlyData = Data(try GhostContentRulePolicy.encodedRules(
    for: GhostContentRulePolicy.exactOrigin(
        of: "https://target.example.test/path"
    ), allowWebSockets: false
).utf8)
let httpsOnlyRules = try JSONSerialization.jsonObject(
    with: httpsOnlyData
) as! [[String: [String: String]]]
precondition(httpsOnlyRules.first?["action"]?["type"] == "block")
let httpsOnlyFilters = httpsOnlyRules.dropFirst().compactMap {
    $0["trigger"]?["url-filter"]
}
precondition(allows("https://target.example.test/path", filters: httpsOnlyFilters))
precondition(allows("https://target.example.test:443/path", filters: httpsOnlyFilters))
precondition(!allows("wss://target.example.test/socket", filters: httpsOnlyFilters))
precondition(!allows("https://other.example.test/path", filters: httpsOnlyFilters))

let wildcard = try filters(["https://*.example.test:8443"])
precondition(allows("https://a.example.test:8443/path", filters: wildcard))
precondition(allows("wss://a.example.test:8443/socket", filters: wildcard))
precondition(!allows("https://example.test:8443/path", filters: wildcard))
precondition(!allows("https://a.example.test.evil:8443/path", filters: wildcard))

let ipv6 = try filters(["https://[::1]:8443"])
precondition(allows("https://[::1]:8443/path", filters: ipv6))
precondition(!allows("https://[::1]:8444/path", filters: ipv6))

let idn = try filters(["https://bücher.example"])
precondition(allows("https://xn--bcher-kva.example/path", filters: idn))
precondition(!allows("https://bcher.example/path", filters: idn))

for invalid in ["https://target.example.test/other", "https://user@target.example.test",
                "file:///tmp/secret", "https://target.example.test?key=value"] {
    do {
        _ = try GhostContentRulePolicy.encodedRules(for: [invalid])
        fatalError("Invalid authorized origin was accepted: \(invalid)")
    } catch { }
}

let jwtPolicy = MenderStageOwnUserJWTPolicy.self
precondition(jwtPolicy.hasNoRequestBody(nil))
precondition(jwtPolicy.hasNoRequestBody(NSNull()))
precondition(!jwtPolicy.hasNoRequestBody(""))
precondition(!jwtPolicy.hasNoRequestBody("payload"))
let menderPage = URL(string: jwtPolicy.origin + "/ui/#/signup")!
func admittedJWTWindow(
    origins: [String] = [MenderStageOwnUserJWTPolicy.origin],
    lockdown: Bool = true, page: URL? = menderPage,
    captureInstalled: Bool = false
) -> Bool {
    jwtPolicy.admitsWindow(
        authorizedOrigins: origins, lockdown: lockdown, pageURL: page,
        captureInstalled: captureInstalled, challengeResourceProfile: nil
    )
}
precondition(admittedJWTWindow())
precondition(!admittedJWTWindow(lockdown: false))
precondition(!admittedJWTWindow(captureInstalled: true))
precondition(!admittedJWTWindow(origins: ["https://other.example.test"]))
precondition(!admittedJWTWindow(page: URL(string: "https://other.example.test/ui/")))

func admittedJWTRequest(
    method: String = "GET", url: String? = nil,
    headers: [String: String] = [:], session: String? = "session-a",
    pending: Bool = true
) -> Bool {
    jwtPolicy.admitsRequest(
        method: method, url: url ?? jwtPolicy.ownUserURL, headers: headers,
        pendingWindowId: "pending-a", requiredSessionId: session,
        windowSessionId: "session-a", pendingWindowRegistered: pending,
        windowAdmitted: true
    )
}
precondition(admittedJWTRequest())
precondition(!admittedJWTRequest(method: "POST"))
precondition(!admittedJWTRequest(url: jwtPolicy.ownUserURL + "?extra=1"))
precondition(!admittedJWTRequest(session: "session-b"))
precondition(!admittedJWTRequest(session: nil))
precondition(!admittedJWTRequest(pending: false))
precondition(!admittedJWTRequest(headers: ["Authorization": "Bearer caller-token"]))
print("Ghost bridge main and same-origin frames admitted; cross-origin frames rejected")
