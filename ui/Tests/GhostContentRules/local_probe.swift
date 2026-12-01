import AppKit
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

@main
struct GhostContentRuleLocalProbe {
    @MainActor
    static func main() {
        guard CommandLine.arguments.count == 3 else {
            print("usage: local_probe originA originB")
            Darwin.exit(64)
        }
        let app = NSApplication.shared
        Task { @MainActor in
            do {
                try await runProbe(
                    originA: CommandLine.arguments[1],
                    originB: CommandLine.arguments[2]
                )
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
