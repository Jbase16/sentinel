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
print("Ghost bridge main and same-origin frames admitted; cross-origin frames rejected")
