import AppKit
import CryptoKit
import Foundation
import WebKit

@MainActor
private final class LockdownDelegate: NSObject, WKNavigationDelegate {
    var requireLockdown = false
    var appliedToCapturePage = false

    func webView(
        _ webView: WKWebView,
        decidePolicyFor navigationAction: WKNavigationAction,
        preferences: WKWebpagePreferences,
        decisionHandler: @escaping (WKNavigationActionPolicy, WKWebpagePreferences) -> Void
    ) {
        if requireLockdown {
            preferences.isLockdownModeEnabled = true
            if navigationAction.request.url?.path == "/stage2/page" {
                appliedToCapturePage = true
            }
        }
        decisionHandler(.allow, preferences)
    }
}

@MainActor
private func compileRules(_ rules: String) async throws -> WKContentRuleList {
    let identifier = "sentinel-local-rules-\(UUID().uuidString)"
    return try await withCheckedThrowingContinuation {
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
                continuation.resume(throwing: NSError(domain: "LocalRuleProbe", code: 1))
            }
        }
    }
}

@MainActor
private func removeRules(_ list: WKContentRuleList) async throws {
    try await withCheckedThrowingContinuation {
        (continuation: CheckedContinuation<Void, Error>) in
        WKContentRuleListStore.default().removeContentRuleList(
            forIdentifier: list.identifier
        ) { error in
            if let error {
                continuation.resume(throwing: error)
            } else {
                continuation.resume(returning: ())
            }
        }
    }
}

@MainActor
private func loadAndWait(_ webView: WKWebView, url: URL) async throws {
    let literal = String(data: try JSONEncoder().encode(url.absoluteString), encoding: .utf8)!
    let ready = "document.URL === \(literal) && window.probeComplete === true"
    webView.load(URLRequest(
        url: url,
        cachePolicy: .reloadIgnoringLocalCacheData,
        timeoutInterval: 10
    ))
    for _ in 0..<100 {
        if let result = try? await webView.evaluateJavaScript(ready),
           result as? Bool == true {
            print("LOADED \(url.path)")
            fflush(stdout)
            return
        }
        try await Task.sleep(for: .milliseconds(100))
    }
    throw NSError(
        domain: "LocalRuleProbe", code: 2,
        userInfo: [NSLocalizedDescriptionKey: "Timed out loading \(url)"]
    )
}

@MainActor
private func runProbe(originA: String, originB: String) async throws {
    let controlConfig = WKWebViewConfiguration()
    controlConfig.websiteDataStore = .nonPersistent()
    let control = WKWebView(frame: .zero, configuration: controlConfig)

    let controller = WKUserContentController()
    let restrictedConfig = WKWebViewConfiguration()
    restrictedConfig.websiteDataStore = .nonPersistent()
    restrictedConfig.userContentController = controller
    let restricted = WKWebView(frame: .zero, configuration: restrictedConfig)
    let delegate = LockdownDelegate()
    restricted.navigationDelegate = delegate

    var compiled: [WKContentRuleList] = []
    var failure: Error?
    do {
        let envelope = try await compileRules(
            GhostContentRulePolicy.encodedRules(for: [originA, originB])
        )
        compiled.append(envelope)
        let exactA = try GhostContentRulePolicy.exactOrigin(of: originA + "/stage2/page")
        let capture = try await compileRules(
            GhostContentRulePolicy.encodedRules(for: exactA)
        )
        compiled.append(capture)

        try await loadAndWait(control, url: URL(string: originA + "/stage0/page")!)
        controller.add(envelope)
        try await loadAndWait(restricted, url: URL(string: originA + "/stage1/page")!)
        try await loadAndWait(restricted, url: URL(string: originA + "/stage2/inert")!)
        controller.add(capture)
        delegate.requireLockdown = true
        try await loadAndWait(restricted, url: URL(string: originA + "/stage2/page")!)
        guard delegate.appliedToCapturePage else {
            throw NSError(domain: "LocalRuleProbe", code: 3)
        }
    } catch {
        failure = error
    }
    for list in compiled {
        do {
            try await removeRules(list)
        } catch {
            if failure == nil { failure = error }
        }
    }
    if let failure { throw failure }
}

@MainActor
private final class ManifestProbeDelegate: NSObject, WKNavigationDelegate {
    let origin: GhostCaptureOrigin
    init(origin: GhostCaptureOrigin) { self.origin = origin }

    func webView(
        _ webView: WKWebView, didReceive challenge: URLAuthenticationChallenge,
        completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void
    ) {
        // Only this loopback fixture trusts its generated local certificate.
        if challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust,
           ["127.0.0.1", "localhost"].contains(challenge.protectionSpace.host),
           let trust = challenge.protectionSpace.serverTrust {
            completionHandler(.useCredential, URLCredential(trust: trust))
        } else {
            completionHandler(.performDefaultHandling, nil)
        }
    }

    func webView(
        _ webView: WKWebView, decidePolicyFor navigationAction: WKNavigationAction,
        preferences: WKWebpagePreferences,
        decisionHandler: @escaping (WKNavigationActionPolicy, WKWebpagePreferences) -> Void
    ) {
        preferences.isLockdownModeEnabled = true
        guard let url = navigationAction.request.url,
              GhostCaptureOrigin(url: url) == origin else {
            decisionHandler(.cancel, preferences)
            return
        }
        decisionHandler(.allow, preferences)
    }
}

@MainActor
private func runManifestProbe(originA: String, originB: String) async throws {
    let source = originA + "/manifest/page"
    let manifestValue: [String: Any] = [
        "schema_version": 1, "target_origin": originA,
        "h1_program_handle": "owned_local_fixture",
        "h1_review_marker": "h1_active_review_sha256:" + String(repeating: "a", count: 64),
        "source_url": source, "document_sha256": String(repeating: "b", count: 64),
        "resources": ["/approved.js?version=1", "/redirect.js"].map { path in
            ["url": originB + path, "resource_type": "script", "top_page_url": source]
        },
    ]
    let canonical = try JSONSerialization.data(
        withJSONObject: manifestValue, options: [.sortedKeys, .withoutEscapingSlashes]
    )
    let digest = "h1_native_resource_sha256:" + SHA256.hash(data: canonical)
        .map { String(format: "%02x", $0) }.joined()
    let manifest = try GhostNativeResourceManifest(manifestValue, digest: digest, origins: [originA])
    let controller = WKUserContentController()
    let configuration = WKWebViewConfiguration()
    configuration.websiteDataStore = .nonPersistent()
    configuration.userContentController = controller
    let webView = WKWebView(frame: .zero, configuration: configuration)
    let delegate = ManifestProbeDelegate(origin: try GhostContentRulePolicy.exactOrigin(of: source))
    webView.navigationDelegate = delegate
    var compiled: [WKContentRuleList] = []
    var failure: Error?
    do {
        let initial = try await compileRules(GhostContentRulePolicy.encodedRules(
            for: [originA], nativeResourceManifest: manifest
        ))
        compiled.append(initial)
        controller.add(initial)
        for phase in ["initial", "capture", "restart"] {
            if phase == "capture" {
                let capture = try await compileRules(GhostContentRulePolicy.encodedRules(
                    for: [originA], allowWebSockets: false, nativeResourceManifest: manifest
                ))
                compiled.append(capture)
                controller.add(capture)
            }
            _ = try? await webView.evaluateJavaScript("window.probeComplete = false;")
            try await loadAndWait(webView, url: URL(string: source)!)
            guard try await webView.evaluateJavaScript("window.approvedResourceLoaded === true") as? Bool == true else {
                throw NSError(domain: "LocalResourceProbe", code: 10,
                              userInfo: [NSLocalizedDescriptionKey: "Approved resource failed during \(phase)"])
            }
            let observation = try GhostNativeResourceObservation.snapshot(
                await webView.evaluateJavaScript(GhostNativeResourceObservation.javascript),
                expectedPageURL: source, origins: [originA]
            )
            guard Set(observation.keys) == ["source_url", "document_sha256", "document_bytes", "resource_candidates"],
                  let candidates = observation["resource_candidates"] as? [[String: String]],
                  candidates.contains(where: { $0["url"] == originB + "/approved.js?version=1" && $0["resource_type"] == "script" }),
                  candidates.allSatisfy({ $0["resource_type"] != "child-document" && $0["top_page_url"] == source }) else {
                throw NSError(domain: "LocalResourceProbe", code: 13)
            }
            print("NATIVE_DECLARATIONS \(phase) \(candidates.count) candidates; content-free hash")
            print("MANIFEST_PHASE \(phase) loaded exact script")
        }
        try await loadAndWait(webView, url: URL(string: originA + "/manifest/other")!)
        guard try await webView.evaluateJavaScript("window.approvedResourceLoaded !== true") as? Bool == true else {
            throw NSError(domain: "LocalResourceProbe", code: 11)
        }
        webView.load(URLRequest(url: URL(string: originB + "/approved.js?version=1")!))
        try await Task.sleep(for: .milliseconds(300))
        guard webView.url?.absoluteString == originA + "/manifest/other" else {
            throw NSError(domain: "LocalResourceProbe", code: 12)
        }
        print("MANIFEST_WRONG_CONTEXT_AND_NAVIGATION refused")
    } catch { failure = error }
    for list in compiled {
        do { try await removeRules(list) }
        catch { if failure == nil { failure = error } }
    }
    if let failure { throw failure }
}

@main
struct GhostContentRuleLocalProbe {
    @MainActor
    static func main() {
        guard CommandLine.arguments.count == 3 || (
            CommandLine.arguments.count == 4 && CommandLine.arguments[1] == "--manifest"
        ) else {
            print("usage: local_probe originA originB")
            Darwin.exit(64)
        }
        let app = NSApplication.shared
        Task { @MainActor in
            do {
                if CommandLine.arguments.count == 4 {
                    try await runManifestProbe(
                        originA: CommandLine.arguments[2], originB: CommandLine.arguments[3]
                    )
                } else {
                    try await runProbe(
                        originA: CommandLine.arguments[1], originB: CommandLine.arguments[2]
                    )
                }
                app.terminate(nil)
            } catch {
                print("PROBE_ERROR \(error)")
                fflush(stdout)
                Darwin.exit(1)
            }
        }
        app.run()
    }
}
