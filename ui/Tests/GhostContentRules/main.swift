// Run with:
// xcrun swiftc -parse-as-library ui/Sources/Core/GhostCaptureOrigin.swift \
//   ui/Tests/GhostContentRules/main.swift -framework WebKit \
//   -o /tmp/sentinel-content-rules-test && /tmp/sentinel-content-rules-test
import Foundation
import WebKit

@main
struct GhostContentRulesTest {
    static func main() async throws {
        for origins in [
            ["https://target.example.test"],
            ["https://*.example.test:8443"],
            ["https://[::1]:8443"],
            ["https://bücher.example"],
        ] {
            let rules = try GhostContentRulePolicy.encodedRules(for: origins)
            let identifier = "sentinel-rule-test-\(UUID().uuidString)"
            let list = try await withCheckedThrowingContinuation {
                (continuation: CheckedContinuation<WKContentRuleList, Error>) in
                WKContentRuleListStore.default().compileContentRuleList(
                    forIdentifier: identifier,
                    encodedContentRuleList: rules
                ) { list, error in
                    if let error {
                        continuation.resume(throwing: error)
                    } else if let list {
                        continuation.resume(returning: list)
                    } else {
                        continuation.resume(throwing: NSError(
                            domain: "SND", code: 503,
                            userInfo: [NSLocalizedDescriptionKey: "Missing compiled rule list"]
                        ))
                    }
                }
            }
            precondition(!list.identifier.isEmpty)
            try await withCheckedThrowingContinuation {
                (continuation: CheckedContinuation<Void, Error>) in
                WKContentRuleListStore.default().removeContentRuleList(
                    forIdentifier: identifier
                ) { error in
                    if let error {
                        continuation.resume(throwing: error)
                    } else {
                        continuation.resume(returning: ())
                    }
                }
            }
        }
        let httpsOnly = try GhostContentRulePolicy.encodedRules(
            for: GhostContentRulePolicy.exactOrigin(
                of: "https://target.example.test/path"
            ), allowWebSockets: false
        )
        let httpsOnlyIdentifier = "sentinel-https-only-test-\(UUID().uuidString)"
        let httpsOnlyList = try await withCheckedThrowingContinuation {
            (continuation: CheckedContinuation<WKContentRuleList, Error>) in
            WKContentRuleListStore.default().compileContentRuleList(
                forIdentifier: httpsOnlyIdentifier,
                encodedContentRuleList: httpsOnly
            ) { list, error in
                if let error {
                    continuation.resume(throwing: error)
                } else if let list {
                    continuation.resume(returning: list)
                } else {
                    continuation.resume(throwing: NSError(
                        domain: "SND", code: 503,
                        userInfo: [NSLocalizedDescriptionKey: "Missing HTTPS-only rule list"]
                    ))
                }
            }
        }
        precondition(!httpsOnlyList.identifier.isEmpty)
        try await withCheckedThrowingContinuation {
            (continuation: CheckedContinuation<Void, Error>) in
            WKContentRuleListStore.default().removeContentRuleList(
                forIdentifier: httpsOnlyIdentifier
            ) { error in
                if let error {
                    continuation.resume(throwing: error)
                } else {
                    continuation.resume(returning: ())
                }
            }
        }
        let challengeRules = try GhostContentRulePolicy.encodedRules(
            for: ["https://stage.app.krisp.ai", "https://stage.api.krisp.ai"],
            challengeResourceProfile:
                GhostContentRulePolicy.krispStageRecaptchaProfile
        )
        let parsed = try JSONSerialization.jsonObject(
            with: Data(challengeRules.utf8)
        ) as! [[String: Any]]
        let exceptions = parsed.compactMap { rule -> [String: Any]? in
            guard let trigger = rule["trigger"] as? [String: Any],
                  trigger["resource-type"] != nil else { return nil }
            return trigger
        }
        precondition(exceptions.count == 3)
        for trigger in exceptions {
            precondition(trigger["if-top-url"] as? [String] == [
                "^https://stage\\.app\\.krisp\\.ai/sign-up([?#].*)?$"
            ])
        }
        let scripts = exceptions.filter {
            $0["resource-type"] as? [String] == ["script"]
        }
        precondition(scripts.count == 2)
        precondition(scripts.allSatisfy {
            $0["load-type"] as? [String] == ["third-party"]
        })
        let frames = exceptions.filter {
            $0["resource-type"] as? [String] == ["child-document"]
        }
        precondition(frames.count == 1)
        precondition(frames[0]["load-type"] == nil)
        let framePattern = frames[0]["url-filter"] as! String
        func allowsChallengeFrame(_ raw: String, top: String) -> Bool {
            let topPattern = (frames[0]["if-top-url"] as! [String])[0]
            return try! NSRegularExpression(
                pattern: framePattern
            ).firstMatch(in: raw, range: NSRange(raw.startIndex..., in: raw)) != nil
                && (try! NSRegularExpression(
                    pattern: topPattern
                )).firstMatch(in: top, range: NSRange(top.startIndex..., in: top)) != nil
        }
        precondition(allowsChallengeFrame(
            "https://www.google.com/recaptcha/enterprise/anchor?k=public",
            top: "https://stage.app.krisp.ai/sign-up"
        ))
        precondition(!allowsChallengeFrame(
            "https://www.google.com/recaptcha/enterprise/bframe?k=public",
            top: "https://stage.app.krisp.ai/sign-up"
        ))
        precondition(!allowsChallengeFrame(
            "https://www.google.com/recaptcha/enterprise/anchor?k=public",
            top: "https://stage.app.krisp.ai/dashboard"
        ))
        precondition(!allowsChallengeFrame(
            "https://www.google.com.evil/recaptcha/enterprise/anchor?k=public",
            top: "https://stage.app.krisp.ai/sign-up"
        ))
        precondition(!allowsChallengeFrame(
            "https://www.google.com/accounts/login",
            top: "https://stage.app.krisp.ai/sign-up"
        ))
        let patterns = scripts.compactMap { $0["url-filter"] as? String }
        func allowsChallengeScript(_ raw: String) -> Bool {
            patterns.contains { pattern in
                try! NSRegularExpression(pattern: pattern).firstMatch(
                    in: raw, range: NSRange(raw.startIndex..., in: raw)
                ) != nil
            }
        }
        precondition(allowsChallengeScript(
            "https://www.google.com/recaptcha/enterprise.js?render=site-key"
        ))
        precondition(allowsChallengeScript(
            "https://www.gstatic.com/recaptcha/releases/release_123/recaptcha__en.js"
        ))
        precondition(!allowsChallengeScript("https://www.google.com/account"))
        precondition(!allowsChallengeScript("https://www.google.com/recaptcha/api.js"))
        precondition(!allowsChallengeScript("https://www.gstatic.com/other/script.js"))
        precondition(!allowsChallengeScript("https://www.google.com.evil/recaptcha/enterprise.js"))
        let challengeList = try await withCheckedThrowingContinuation {
            (continuation: CheckedContinuation<WKContentRuleList, Error>) in
            WKContentRuleListStore.default().compileContentRuleList(
                forIdentifier: "sentinel-krisp-recaptcha-\(UUID().uuidString)",
                encodedContentRuleList: challengeRules
            ) { list, error in
                if let error {
                    continuation.resume(throwing: error)
                } else if let list {
                    continuation.resume(returning: list)
                } else {
                    continuation.resume(throwing: NSError(
                        domain: "SND", code: 503,
                        userInfo: [NSLocalizedDescriptionKey: "Missing challenge rule list"]
                    ))
                }
            }
        }
        try await withCheckedThrowingContinuation {
            (continuation: CheckedContinuation<Void, Error>) in
            WKContentRuleListStore.default().removeContentRuleList(
                forIdentifier: challengeList.identifier
            ) { error in
                if let error {
                    continuation.resume(throwing: error)
                } else {
                    continuation.resume(returning: ())
                }
            }
        }
        for invalid in [
            ["https://other.example.test"],
            ["https://stage.app.krisp.ai"],
            ["https://stage.app.krisp.ai", "https://other.example.test"],
            ["https://stage.api.krisp.ai", "https://stage.app.krisp.ai"],
            ["https://stage.app.krisp.ai", "https://api.krisp.ai"],
        ] {
            do {
                _ = try GhostContentRulePolicy.encodedRules(
                    for: invalid,
                    challengeResourceProfile:
                        GhostContentRulePolicy.krispStageRecaptchaProfile
                )
                fatalError("Challenge resource profile accepted another origin")
            } catch { }
        }
        let v3Rules = try GhostContentRulePolicy.encodedRules(
            for: ["https://dashboard.example.test"],
            challengeResourceProfile:
                GhostContentRulePolicy.recaptchaV3SignupProfile,
            challengePageURL: "https://dashboard.example.test/register"
        )
        let v3Parsed = try JSONSerialization.jsonObject(
            with: Data(v3Rules.utf8)
        ) as! [[String: Any]]
        let v3Exceptions = v3Parsed.compactMap { rule -> [String: Any]? in
            guard let trigger = rule["trigger"] as? [String: Any],
                  trigger["resource-type"] != nil else { return nil }
            return trigger
        }
        precondition(v3Exceptions.count == 7)
        func allowsV3Resource(_ raw: String, type: String, top: String) -> Bool {
            v3Exceptions.contains { trigger in
                guard trigger["resource-type"] as? [String] == [type],
                      let path = trigger["url-filter"] as? String,
                      let topPattern = (trigger["if-top-url"] as? [String])?.first,
                      let pathRE = try? NSRegularExpression(pattern: path),
                      let topRE = try? NSRegularExpression(pattern: topPattern)
                else { return false }
                return pathRE.firstMatch(
                    in: raw, range: NSRange(raw.startIndex..., in: raw)
                ) != nil && topRE.firstMatch(
                    in: top, range: NSRange(top.startIndex..., in: top)
                ) != nil
            }
        }
        let signupTop = "https://dashboard.example.test/register"
        precondition(allowsV3Resource(
            "https://www.google.com/recaptcha/api.js?render=site_key123",
            type: "script", top: signupTop
        ))
        precondition(allowsV3Resource(
            "https://www.gstatic.com/recaptcha/releases/abc_123/recaptcha__en.js",
            type: "script", top: signupTop
        ))
        precondition(allowsV3Resource(
            "https://www.gstatic.com/recaptcha/releases/abc_123/styles__ltr.css",
            type: "style-sheet", top: signupTop
        ))
        precondition(allowsV3Resource(
            "https://www.google.com/recaptcha/api2/anchor?k=public",
            type: "child-document", top: signupTop
        ))
        precondition(allowsV3Resource(
            "https://www.google.com/recaptcha/api2/reload?k=public",
            type: "raw", top: signupTop
        ))
        precondition(!allowsV3Resource(
            "https://www.google.com/recaptcha/api.js?render=site_key123",
            type: "document", top: signupTop
        ))
        precondition(!allowsV3Resource(
            "https://www.google.com/recaptcha/api.js?render=site_key123",
            type: "script", top: "https://dashboard.example.test/login"
        ))
        precondition(!allowsV3Resource(
            "https://www.google.com.evil/recaptcha/api.js?render=site_key123",
            type: "script", top: signupTop
        ))
        precondition(!allowsV3Resource(
            "https://www.google.com/recaptcha/enterprise.js?render=site_key123",
            type: "script", top: signupTop
        ))
        precondition(!allowsV3Resource(
            "https://www.gstatic.com/other/script.js",
            type: "script", top: signupTop
        ))
        let v3List = try await withCheckedThrowingContinuation {
            (continuation: CheckedContinuation<WKContentRuleList, Error>) in
            WKContentRuleListStore.default().compileContentRuleList(
                forIdentifier: "sentinel-v3-recaptcha-\(UUID().uuidString)",
                encodedContentRuleList: v3Rules
            ) { list, error in
                if let error { continuation.resume(throwing: error) }
                else if let list { continuation.resume(returning: list) }
                else { continuation.resume(throwing: NSError(
                    domain: "SND", code: 503,
                    userInfo: [NSLocalizedDescriptionKey: "Missing v3 rule list"]
                )) }
            }
        }
        try await withCheckedThrowingContinuation {
            (continuation: CheckedContinuation<Void, Error>) in
            WKContentRuleListStore.default().removeContentRuleList(
                forIdentifier: v3List.identifier
            ) { error in
                if let error { continuation.resume(throwing: error) }
                else { continuation.resume(returning: ()) }
            }
        }
        for (origins, page) in [
            (["https://dashboard.example.test"], "https://dashboard.example.test/login?next=/register"),
            (["https://dashboard.example.test"], "https://other.example.test/register"),
            (["https://*.example.test"], "https://dashboard.example.test/register"),
            (["https://dashboard.example.test", "https://api.example.test"], signupTop),
        ] {
            do {
                _ = try GhostContentRulePolicy.encodedRules(
                    for: origins,
                    challengeResourceProfile:
                        GhostContentRulePolicy.recaptchaV3SignupProfile,
                    challengePageURL: page
                )
                fatalError("v3 resource profile accepted an invalid page")
            } catch { }
        }
        print("Native content rules compiled and cleaned for exact, wildcard, IPv6, IDN, and HTTPS-only origins")
    }
}
