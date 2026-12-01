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
        print("Native content rules compiled and cleaned for exact, wildcard, IPv6, and IDN origins")
    }
}
