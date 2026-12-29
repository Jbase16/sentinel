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
private final class ManifestProbeDelegate: NSObject, WKNavigationDelegate, WKScriptMessageHandler {
    let origin: GhostCaptureOrigin
    weak var webView: WKWebView?
    var diagnosticEvents: [[String: String]] = []
    init(origin: GhostCaptureOrigin) { self.origin = origin }

    func webView(_ webView: WKWebView, didCommit navigation: WKNavigation!) {
        diagnosticEvents.removeAll()
    }

    func userContentController(_ userContentController: WKUserContentController, didReceive message: WKScriptMessage) {
        let frame = message.frameInfo.securityOrigin
        guard message.name == "sndNativeRenderDiagnostic", message.frameInfo.isMainFrame,
              let pageURL = webView?.url, GhostCaptureOrigin(url: pageURL) == origin,
              GhostCaptureOrigin.admitsBridgeFrame(
                pageURL: pageURL, frameScheme: frame.protocol, frameHost: frame.host, framePort: frame.port
              ), diagnosticEvents.count < GhostNativeRenderDiagnostic.maximumEvents,
              let event = GhostNativeRenderDiagnostic.sanitizedEvent(message.body, expectedPageURL: pageURL.absoluteString)
        else { return }
        let limit = event["kind"] == "resource"
            ? GhostNativeRenderDiagnostic.maximumResourceEvents : GhostNativeRenderDiagnostic.maximumRuntimeErrors
        guard diagnosticEvents.filter({ $0["kind"] == event["kind"] }).count < limit else { return }
        diagnosticEvents.append(event)
    }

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
private func runManifestProbe(originA: String, originB: String, includeContinuation: Bool = false) async throws {
    let source = originA + "/manifest/page"
    let continuation = source + "?email=owned%2Bone@example.test#name_and_password"
    var manifestValue: [String: Any] = [
        "schema_version": includeContinuation ? 3 : 1, "target_origin": originA,
        "h1_program_handle": "owned_local_fixture",
        "h1_review_marker": "h1_active_review_sha256:" + String(repeating: "a", count: 64),
        "source_url": source, "document_sha256": String(repeating: "b", count: 64),
        "resources": ["/approved.js?version=1", "/redirect.js", "/module-parent.js", "/module-child.js"].map { path in
            var resource = ["url": originB + path, "resource_type": "script", "top_page_url": source]
            if includeContinuation { resource["permission_basis"] = "h1_scope" }
            return resource
        },
    ]
    if includeContinuation {
        manifestValue["page_contexts"] = [
            ["source_url": source, "document_sha256": String(repeating: "b", count: 64)],
            ["source_url": continuation, "document_sha256": String(repeating: "c", count: 64)],
        ]
    }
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
    delegate.webView = webView
    webView.navigationDelegate = delegate
    controller.add(delegate, name: "sndNativeRenderDiagnostic")
    controller.addUserScript(WKUserScript(
        source: GhostNativeRenderDiagnostic.observerJavascript, injectionTime: .atDocumentStart, forMainFrameOnly: true
    ))
    var compiled: [WKContentRuleList] = []
    var failure: Error?
    do {
        let initial = try await compileRules(GhostContentRulePolicy.encodedRules(
            for: [originA], nativeResourceManifest: manifest
        ))
        compiled.append(initial)
        controller.add(initial)
        let phases = ["initial", "capture", "restart"].flatMap { phase in
            includeContinuation ? [(phase, source), (phase + "-continuation", continuation)] : [(phase, source)]
        }
        for (phase, page) in phases {
            delegate.diagnosticEvents.removeAll()
            if phase == "capture" {
                let capture = try await compileRules(GhostContentRulePolicy.encodedRules(
                    for: [originA], allowWebSockets: false, nativeResourceManifest: manifest
                ))
                compiled.append(capture)
                controller.add(capture)
            }
            _ = try? await webView.evaluateJavaScript("window.probeComplete = false;")
            try await loadAndWait(webView, url: URL(string: page)!)
            guard try await webView.evaluateJavaScript(
                "window.approvedResourceLoaded === true && window.approvedModuleLoaded === true"
            ) as? Bool == true else {
                throw NSError(domain: "LocalResourceProbe", code: 10,
                              userInfo: [NSLocalizedDescriptionKey: "Approved resource failed during \(phase)"])
            }
            let observation = try GhostNativeResourceObservation.snapshot(
                await webView.evaluateJavaScript(GhostNativeResourceObservation.javascript),
                expectedPageURL: page, origins: [originA]
            )
            guard Set(observation.keys) == ["source_url", "document_sha256", "document_bytes", "resource_candidates", "module_import_map_present"],
                  observation["module_import_map_present"] as? Bool == false,
                  let candidates = observation["resource_candidates"] as? [[String: String]],
                  candidates.contains(where: { $0["url"] == originB + "/approved.js?version=1" && $0["resource_type"] == "script" }),
                  candidates.contains(where: { $0["url"] == originB + "/module-parent.js" && $0["resource_type"] == "script" }),
                  candidates.contains(where: { $0["url"] == originB + "/module-preload.js" && $0["resource_type"] == "script" }),
                  candidates.allSatisfy({ $0["resource_type"] != "child-document" && $0["top_page_url"] == page }) else {
                throw NSError(domain: "LocalResourceProbe", code: 13)
            }
            print("NATIVE_DECLARATIONS \(phase) \(candidates.count) candidates; content-free hash")
            let diagnostics = try GhostNativeRenderDiagnostic.snapshot(
                await webView.evaluateJavaScript(GhostNativeRenderDiagnostic.snapshotJavascript),
                expectedPageURL: page, events: delegate.diagnosticEvents,
                eventLimitReached: delegate.diagnosticEvents.filter { $0["kind"] == "resource" }.count == 64
            )
            guard let events = diagnostics["resource_events"] as? [[String: String]],
                  events.contains(where: { $0["url"] == originB + "/approved.js" && $0["event"] == "load" }),
                  events.contains(where: { $0["url"] == originB + "/module-parent.js" && $0["event"] == "load" }),
                  events.contains(where: { $0["url"] == originB + "/neighbor.js" && $0["event"] == "error" }),
                  let runtimeErrors = diagnostics["runtime_errors"] as? [[String: String]],
                  runtimeErrors.contains(where: { $0["category"] == "reference_error" && $0["dependency"] == "jquery" }),
                  events.count == 64,
                  runtimeErrors.contains(where: { $0["category"] == "reference_error" && $0["dependency"] == "regenerator_runtime" }),
                  diagnostics["event_limit_reached"] as? Bool == true,
                  events.allSatisfy({ !($0["url"] ?? "").contains("?") && $0["url"] != originA + "/manifest/undefined" }) else {
                throw NSError(domain: "LocalResourceProbe", code: 14,
                              userInfo: [NSLocalizedDescriptionKey: "Native rendering observer missed or exposed an event"])
            }
            print("NATIVE_RENDER_DIAGNOSTICS \(phase) retained late runtime error after 64 resource events")
            print("MANIFEST_PHASE \(phase) loaded exact classic script and module parent/child")
        }
        _ = try await webView.evaluateJavaScript("""
        (() => { const map = document.createElement('script'); map.type = 'importmap';
            map.textContent = '{"imports":{}}'; document.head.appendChild(map); })();
        """)
        let importMapObservation = try GhostNativeResourceObservation.snapshot(
            await webView.evaluateJavaScript(GhostNativeResourceObservation.javascript),
            expectedPageURL: includeContinuation ? continuation : source, origins: [originA]
        )
        guard importMapObservation["module_import_map_present"] as? Bool == true else {
            throw NSError(domain: "LocalResourceProbe", code: 15)
        }
        print("NATIVE_IMPORT_MAP observed presence without granting module authority")
        if includeContinuation {
            for wrongPage in [
                source + "?email=owned+one@example.test#name_and_password",
                source + "?email=owned%2Btwo@example.test#name_and_password",
                source + "?email=owned%2Bone@example.test#other",
            ] {
                try await loadAndWait(webView, url: URL(string: wrongPage)!)
                guard try await webView.evaluateJavaScript("window.approvedResourceLoaded !== true") as? Bool == true else {
                    throw NSError(domain: "LocalResourceProbe", code: 16,
                                  userInfo: [NSLocalizedDescriptionKey: "Unreviewed continuation context loaded a resource"])
                }
            }
            print("EXACT_CONTINUATION literal-plus query, changed alias, and changed fragment refused")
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
            CommandLine.arguments.count == 4 && ["--manifest", "--manifest-contexts"].contains(CommandLine.arguments[1])
        ) else {
            print("usage: local_probe originA originB")
            Darwin.exit(64)
        }
        let app = NSApplication.shared
        Task { @MainActor in
            do {
                if CommandLine.arguments.count == 4 {
                    try await runManifestProbe(
                        originA: CommandLine.arguments[2], originB: CommandLine.arguments[3],
                        includeContinuation: CommandLine.arguments[1] == "--manifest-contexts"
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
