import AppKit
import CryptoKit
import WebKit

public class GhostBrowserWindow: NSWindow, WKNavigationDelegate, WKScriptMessageHandler, WKUIDelegate {
    private typealias CaptureOrigin = GhostCaptureOrigin

    private func canonicalInteractionURL(
        _ identity: String,
        relativeTo baseURL: URL
    ) -> String? {
        guard let baseOrigin = CaptureOrigin(url: baseURL),
              let destination = URL(
                string: identity,
                relativeTo: baseURL
              )?.absoluteURL,
              CaptureOrigin(url: destination) == baseOrigin,
              var components = URLComponents(
                url: destination,
                resolvingAgainstBaseURL: true
              ) else { return nil }
        components.scheme = components.scheme?.lowercased()
        components.host = components.host?.lowercased()
        components.user = nil
        components.password = nil
        components.fragment = nil
        if components.path.isEmpty {
            components.path = "/"
        }
        if (components.scheme == "https" && components.port == 443)
            || (components.scheme == "http" && components.port == 80) {
            components.port = nil
        }
        return components.string
    }

    private func interactionReference(
        prefix: String,
        identity: String,
        relativeTo baseURL: URL
    ) -> String? {
        guard let canonical = canonicalInteractionURL(
            identity,
            relativeTo: baseURL
        ) else { return nil }
        let digest = SHA256.hash(data: Data(canonical.utf8))
            .map { String(format: "%02x", $0) }
            .joined()
        return "\(prefix):\(digest)"
    }

    private func redactedInteractionControls(
        _ controls: [[String: Any]],
        relativeTo baseURL: URL?
    ) -> [[String: Any]] {
        guard let baseURL,
              CaptureOrigin(url: baseURL) != nil else {
            return controls.map { raw in
                var control = raw
                control.removeValue(forKey: "destination_identity")
                return control
            }
        }
        return controls.map { raw in
            var control = raw
            defer { control.removeValue(forKey: "destination_identity") }
            guard control["destination"] as? String == "same_origin",
                  let identity = control["destination_identity"] as? String,
                  let destinationRef = interactionReference(
                    prefix: "interaction_destination",
                    identity: identity,
                    relativeTo: baseURL
                  ) else { return control }
            control["destination_ref"] = destinationRef
            return control
        }
    }

    private var webView: WKWebView!
    private var closeObservers: [() -> Void] = []
    private var didNotifyClose = false
    
    // Delegate callbacks from a superseded click/load must not settle a newer
    // driver navigation. Keep its WebKit identity paired with the waiter.
    private var pendingNavigation: (
        navigation: WKNavigation, continuation: CheckedContinuation<Void, Error>
    )?
    private var networkCapturePersonaId = ""
    private var networkCaptureSessionId = ""
    private var networkCaptureEnabled = false
    private var networkCaptureScriptCount = 0
    private var networkCaptureOrigin: CaptureOrigin?
    private var mainFrameResponseStatus = 0
    private var mainFrameCorrelationId = ""
    private var recordingEnabled = false
    private var nativeAsyncScriptCount = 0
    private var nativeAsyncScriptEpoch: UInt64 = 0
    private var nativeResourceHandoffInProgress = false
    private var authorizedNavigationOrigins: [String] = []
    private var challengeResourceProfile: String?
    private var challengePageURL: String?
    private var nativeResourceManifest: GhostNativeResourceManifest?
    private var nativeRenderDiagnosticInstalled = false
    private var nativeRenderDiagnosticEvents: [[String: String]] = []
    private var nativeRenderDiagnosticLimitReached = false
    private var challengeResourceDiagnosticCount = 0
    private var krispRecaptchaProbeStarted = false
    private var krispRecaptchaSubframes: [[String: String]] = []
    private var krispSignupWireHookInstalled = false
    private var krispSignupWireEnabled = false
    private var krispSignupWireEvents: [[String: Any]] = []
    private var captureEgressOrigin: CaptureOrigin?
    private var captureWebSocketsAllowed: Bool?
    private var scanLockdownRequired = false
    private var installedContentRuleIdentifiers: [String] = []
    private var installedContentRules: [String: WKContentRuleList] = [:]
    private var retainedPersonaId = ""
    private var ownershipWitnessKey = Data()
    private var pendingOwnedCreateURL: URL?
    private var pendingOwnedCreateAccepted = false
    private var ownedCreationWitnesses: [String: String] = [:]
    private var ownedCreationWitnessOrder: [String] = []
    public var eventSessionId = ""

    public var nativeResourceManifestBinding: [String: Any] {
        guard let manifest = nativeResourceManifest else { return [:] }
        return [
            "native_resource_manifest": manifest.value,
            "native_resource_manifest_digest": manifest.digest,
        ]
    }
    
    public override init(contentRect: NSRect, styleMask style: NSWindow.StyleMask, backing backingStoreType: NSWindow.BackingStoreType, defer flag: Bool) {
        super.init(contentRect: contentRect, styleMask: style, backing: backingStoreType, defer: flag)
        
        self.title = "Sentinel Native Driver"
        self.isReleasedWhenClosed = false
        
        let config = WKWebViewConfiguration()
        config.websiteDataStore = WKWebsiteDataStore.nonPersistent()
        // Ensure script message handler is ready for recording
        let userContentController = WKUserContentController()
        userContentController.add(self, name: "sndRecordingBridge")
        config.userContentController = userContentController
        
        webView = WKWebView(frame: contentRect, configuration: config)
        webView.navigationDelegate = self
        webView.uiDelegate = self
        self.contentView = webView
        
        // Disable cross-origin restrictions if possible
        webView.configuration.preferences.setValue(true, forKey: "developerExtrasEnabled")
    }
    
    public override func close() {
        super.close()
        notifyCloseIfNeeded()
        for identifier in installedContentRuleIdentifiers {
            removeStoredContentRule(identifier)
        }
        installedContentRuleIdentifiers.removeAll()
        installedContentRules.removeAll()
    }

    /// Installs the one-shot close observer used by the native driver bridge.
    /// If the window closed before the bridge began waiting, the observer is
    /// invoked immediately so the command cannot hang indefinitely.
    public func observeClose(_ observer: @escaping () -> Void) {
        if didNotifyClose {
            observer()
            return
        }
        closeObservers.append(observer)
    }

    private func notifyCloseIfNeeded() {
        guard !didNotifyClose else { return }
        didNotifyClose = true
        let observers = closeObservers
        closeObservers.removeAll()
        observers.forEach { $0() }
    }
    
    // MARK: - Navigation Delegate

    public func bindOwnershipWitness(
        personaId: String,
        apiToken: String?
    ) {
        let validPersona = personaId.count == 32
            && personaId.allSatisfy { $0.isHexDigit && !$0.isUppercase }
        guard validPersona else { return }
        if retainedPersonaId != personaId {
            pendingOwnedCreateURL = nil
            pendingOwnedCreateAccepted = false
            ownedCreationWitnesses.removeAll()
            ownedCreationWitnessOrder.removeAll()
        }
        retainedPersonaId = personaId
        ownershipWitnessKey = Data((apiToken ?? "").utf8)
    }

    private func observeOwnedCreationAction(
        _ navigationAction: WKNavigationAction
    ) {
        guard !retainedPersonaId.isEmpty,
              !ownershipWitnessKey.isEmpty,
              navigationAction.targetFrame?.isMainFrame == true,
              navigationAction.request.httpMethod?.uppercased() == "POST",
              let url = navigationAction.request.url,
              isAuthorizedNavigation(url) else { return }
        pendingOwnedCreateURL = url
        pendingOwnedCreateAccepted = false
    }

    private func observeOwnedCreationResponse(
        _ navigationResponse: WKNavigationResponse
    ) {
        guard pendingOwnedCreateURL != nil,
              navigationResponse.isForMainFrame,
              let response = navigationResponse.response as? HTTPURLResponse else {
            return
        }
        if (200..<400).contains(response.statusCode) {
            pendingOwnedCreateAccepted = true
        } else {
            pendingOwnedCreateURL = nil
            pendingOwnedCreateAccepted = false
        }
    }

    private func finishOwnedCreationNavigationIfPresent() {
        guard let createURL = pendingOwnedCreateURL else { return }
        defer {
            pendingOwnedCreateURL = nil
            pendingOwnedCreateAccepted = false
        }
        guard pendingOwnedCreateAccepted,
              (200..<300).contains(mainFrameResponseStatus),
              let destinationURL = webView.url,
              CaptureOrigin(url: createURL) == CaptureOrigin(url: destinationURL)
        else { return }
        let createSegments = createURL.path.split(separator: "/").map(String.init)
        let destinationSegments = destinationURL.path
            .split(separator: "/")
            .map(String.init)
        guard !createSegments.isEmpty,
              destinationSegments.count == createSegments.count + 1,
              Array(destinationSegments.dropLast()) == createSegments,
              destinationSegments.last?.isEmpty == false,
              let createRef = interactionReference(
                prefix: "interaction_creation",
                identity: createURL.absoluteString,
                relativeTo: createURL
              ),
              let destinationRef = interactionReference(
                prefix: "interaction_destination",
                identity: destinationURL.absoluteString,
                relativeTo: destinationURL
              ) else { return }
        if ownedCreationWitnesses[destinationRef] == nil {
            ownedCreationWitnessOrder.append(destinationRef)
        }
        ownedCreationWitnesses[destinationRef] = createRef
        while ownedCreationWitnessOrder.count > 32 {
            let dropped = ownedCreationWitnessOrder.removeFirst()
            ownedCreationWitnesses.removeValue(forKey: dropped)
        }
    }

    private func ownedCreationWitness(
        destinationRef: String
    ) -> [String: Any]? {
        guard !retainedPersonaId.isEmpty,
              !ownershipWitnessKey.isEmpty,
              let createRef = ownedCreationWitnesses[destinationRef] else {
            return nil
        }
        let material = [
            "sentinelforge-native-owned-creation-v1",
            retainedPersonaId,
            createRef,
            destinationRef,
        ].joined(separator: "\n")
        let authentication = HMAC<SHA256>.authenticationCode(
            for: Data(material.utf8),
            using: SymmetricKey(data: ownershipWitnessKey)
        )
        let proof = authentication
            .map { String(format: "%02x", $0) }
            .joined()
        return [
            "schema_version": 1,
            "persona_id": retainedPersonaId,
            "create_ref": createRef,
            "destination_ref": destinationRef,
            "proof_ref": "native_ownership_witness:\(proof)",
        ]
    }
    
    public func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
        let continuation = takePendingNavigation(matching: navigation)
        finishOwnedCreationNavigationIfPresent()
        emitRecordedNavigationIfEnabled()
        captureMainFrameIfEnabled {
            continuation?.resume()
        }
    }

    public func webView(_ webView: WKWebView, didCommit navigation: WKNavigation!) {
        // A click or form submission can replace the document without invoking
        // navigate(). Keep the bounded trace scoped to the current document.
        nativeRenderDiagnosticEvents.removeAll()
        nativeRenderDiagnosticLimitReached = false
    }

    public func webView(
        _ webView: WKWebView,
        decidePolicyFor navigationResponse: WKNavigationResponse,
        decisionHandler: @escaping (WKNavigationResponsePolicy) -> Void
    ) {
        if navigationResponse.isForMainFrame,
           let response = navigationResponse.response as? HTTPURLResponse {
            mainFrameResponseStatus = response.statusCode
            mainFrameCorrelationId = response.allHeaderFields.first { key, _ in
                String(describing: key).caseInsensitiveCompare(
                    "X-Lab-Correlation-Id"
                ) == .orderedSame
            }.map { String(describing: $0.value) } ?? ""
        }
        observeOwnedCreationResponse(navigationResponse)
        decisionHandler(.allow)
    }

    public func webView(
        _ webView: WKWebView,
        decidePolicyFor navigationAction: WKNavigationAction,
        preferences: WKWebpagePreferences,
        decisionHandler: @escaping (WKNavigationActionPolicy, WKWebpagePreferences) -> Void
    ) {
        if scanLockdownRequired {
            preferences.isLockdownModeEnabled = true
        }
        guard !nativeResourceHandoffInProgress else {
            decisionHandler(.cancel, preferences)
            refusePendingNavigation("Resource handoff is in progress")
            return
        }
        if krispRecaptchaProbeStarted,
           navigationAction.targetFrame?.isMainFrame == false,
           krispRecaptchaSubframes.count < 16,
           let url = navigationAction.request.url,
           let resource = GhostChallengeResourceDiagnostic.sanitizedRecaptchaProbeResource(
               kind: "iframe", resourceURL: url.absoluteString
           ), !krispRecaptchaSubframes.contains(resource) {
            krispRecaptchaSubframes.append(resource)
        }
        guard navigationAction.targetFrame?.isMainFrame == true,
              let requestedURL = navigationAction.request.url else {
            decisionHandler(.allow, preferences)
            return
        }

        if !isAuthorizedNavigation(requestedURL) {
            decisionHandler(.cancel, preferences)
            refusePendingNavigation(
                "Authorization blocked an out-of-scope main-frame navigation"
            )
            return
        }

        if networkCaptureEnabled,
           let allowedOrigin = networkCaptureOrigin,
           CaptureOrigin(url: requestedURL) != allowedOrigin {
            decisionHandler(.cancel, preferences)
            refusePendingNavigation(
                "Capture blocked a cross-origin main-frame navigation"
            )
            return
        }
        observeOwnedCreationAction(navigationAction)
        decisionHandler(.allow, preferences)
    }

    private func refusePendingNavigation(_ message: String) {
        let error = NSError(
            domain: "SND",
            code: 403,
            userInfo: [NSLocalizedDescriptionKey: message]
        )
        let continuation = pendingNavigation?.continuation
        pendingNavigation = nil
        continuation?.resume(throwing: error)
    }

    private func takePendingNavigation(
        matching navigation: WKNavigation?
    ) -> CheckedContinuation<Void, Error>? {
        guard let navigation, let pending = pendingNavigation,
              pending.navigation === navigation else { return nil }
        pendingNavigation = nil
        return pending.continuation
    }

    private func isAuthorizedNavigation(_ url: URL) -> Bool {
        guard !didNotifyClose else { return false }
        guard let requested = CaptureOrigin(url: url) else { return false }
        if let captureEgressOrigin, requested != captureEgressOrigin {
            return false
        }
        return authorizedNavigationOrigins.contains { allowed in
            guard let components = URLComponents(string: allowed),
                  let scheme = components.scheme?.lowercased(),
                  let rawHost = components.host?.lowercased() else {
                return false
            }
            var host = rawHost
            while host.hasSuffix(".") {
                host.removeLast()
            }
            let port = components.port ?? (scheme == "https" ? 443 : 80)
            guard requested.scheme == scheme, requested.port == port else {
                return false
            }
            if host.hasPrefix("*.") {
                let suffix = String(host.dropFirst(2))
                return requested.host != suffix
                    && requested.host.hasSuffix(".\(suffix)")
            }
            return requested.host == host
        }
    }

    public func restrictToOrigins(
        _ origins: [String], lockdownMode: Bool = false,
        challengeResourceProfile requestedProfile: String? = nil,
        challengePageURL requestedPageURL: String? = nil,
        nativeResourceManifest requestedManifest: [String: Any]? = nil,
        nativeResourceManifestDigest requestedManifestDigest: String? = nil
    ) async throws {
        try requireNoResourceHandoff()
        guard (requestedProfile == nil && requestedManifest == nil) || lockdownMode,
              (requestedManifest == nil) == (requestedManifestDigest == nil) else {
            throw NSError(domain: "SND", code: 400, userInfo: [
                NSLocalizedDescriptionKey: "Challenge resource profile requires lockdown"
            ])
        }
        let manifest = try requestedManifest.map {
            try GhostNativeResourceManifest(
                $0, digest: requestedManifestDigest!, origins: origins
            )
        }
        let rules = try GhostContentRulePolicy.encodedRules(
            for: origins, challengeResourceProfile: requestedProfile,
            challengePageURL: requestedPageURL, nativeResourceManifest: manifest
        )
        if !authorizedNavigationOrigins.isEmpty {
            guard authorizedNavigationOrigins == origins,
                  challengeResourceProfile == requestedProfile,
                  challengePageURL == requestedPageURL,
                  nativeResourceManifest?.digest == manifest?.digest else {
                throw NSError(
                    domain: "SND", code: 409,
                    userInfo: [NSLocalizedDescriptionKey:
                        "Reopen the window to change its authorized resource policy"]
                )
            }
            if lockdownMode {
                scanLockdownRequired = true
                if origins.count == 1 { installNativeRenderDiagnostic() }
            }
            return
        }
        try await installContentRules(rules)
        if requestedProfile == GhostContentRulePolicy.krispStageRecaptchaProfile {
            installChallengeResourceDiagnostic()
        }
        if lockdownMode {
            scanLockdownRequired = true
            if origins.count == 1 { installNativeRenderDiagnostic() }
        }
        authorizedNavigationOrigins = origins
        challengeResourceProfile = requestedProfile
        challengePageURL = requestedPageURL
        nativeResourceManifest = manifest
    }

    private func installNativeRenderDiagnostic() {
        guard !nativeRenderDiagnosticInstalled else { return }
        nativeRenderDiagnosticInstalled = true
        let controller = webView.configuration.userContentController
        controller.add(self, name: "sndNativeRenderDiagnostic")
        controller.addUserScript(WKUserScript(
            source: GhostNativeRenderDiagnostic.observerJavascript,
            injectionTime: .atDocumentStart, forMainFrameOnly: true
        ))
    }

    private func installChallengeResourceDiagnostic() {
        let controller = webView.configuration.userContentController
        controller.add(self, name: "sndChallengeResourceDiagnostic")
        let source = """
        (() => {
            const bridge = window.webkit && window.webkit.messageHandlers &&
                window.webkit.messageHandlers.sndChallengeResourceDiagnostic;
            if (!bridge) return;
            const report = event => {
                const target = event.target;
                if (!(target instanceof HTMLScriptElement) || !target.src) return;
                try {
                    const url = new URL(target.src, document.baseURI);
                    if (url.protocol !== 'https:') return;
                    if (event.type === 'load' && ![
                        'www.google.com', 'www.gstatic.com', 'www.recaptcha.net'
                    ].includes(url.hostname)) return;
                    bridge.postMessage({event: event.type, url: url.origin + url.pathname});
                } catch (_) {}
            };
            window.addEventListener('error', report, true);
            window.addEventListener('load', report, true);
        })();
        """
        controller.addUserScript(WKUserScript(
            source: source, injectionTime: .atDocumentStart,
            forMainFrameOnly: true
        ))
    }

    private func compileContentRules(_ rules: String) async throws -> (String, WKContentRuleList) {
        let identifier = "sentinel-egress-\(UUID().uuidString)"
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
                        userInfo: [NSLocalizedDescriptionKey:
                            "Browser egress rule compilation returned no list"]
                    ))
                }
            }
        }
        guard !didNotifyClose else {
            removeStoredContentRule(identifier)
            throw NSError(
                domain: "SND", code: 410,
                userInfo: [NSLocalizedDescriptionKey: "Browser window was closed"]
            )
        }
        return (identifier, list)
    }

    private func installContentRules(_ rules: String) async throws {
        let (identifier, list) = try await compileContentRules(rules)
        webView.configuration.userContentController.add(list)
        installedContentRuleIdentifiers.append(identifier)
        installedContentRules[identifier] = list
    }

    private func removeStoredContentRule(_ identifier: String) {
        WKContentRuleListStore.default().removeContentRuleList(
            forIdentifier: identifier
        ) { error in
            if let error {
                logToSnd("[snd-browser] content rule cleanup failed: \(error)")
            }
        }
    }

    public func isAuthorizedRequestURL(_ rawURL: String) -> Bool {
        guard !authorizedNavigationOrigins.isEmpty,
              let url = URL(string: rawURL) else { return false }
        return isAuthorizedNavigation(url)
    }

    public func allowsMenderStageOwnUserJWTReplay() -> Bool {
        MenderStageOwnUserJWTPolicy.admitsWindow(
            authorizedOrigins: authorizedNavigationOrigins,
            lockdown: scanLockdownRequired,
            pageURL: webView.url,
            captureInstalled: networkCaptureScriptCount != 0,
            challengeResourceProfile: challengeResourceProfile
        )
    }

    public func allowsKrispStageUserProfileBearerReplay() -> Bool {
        KrispStageUserProfileBearerPolicy.admitsWindow(
            authorizedOrigins: authorizedNavigationOrigins,
            lockdown: scanLockdownRequired,
            pageURL: webView.url,
            captureInstalled: networkCaptureScriptCount != 0,
            challengeResourceProfile: challengeResourceProfile
        )
    }
    
    public func webView(_ webView: WKWebView, didFail navigation: WKNavigation!, withError error: Error) {
        takePendingNavigation(matching: navigation)?.resume(throwing: error)
    }
    
    public func webView(_ webView: WKWebView, didFailProvisionalNavigation navigation: WKNavigation!, withError error: Error) {
        takePendingNavigation(matching: navigation)?.resume(throwing: error)
    }

    private func captureMainFrameIfEnabled(completion: @escaping () -> Void) {
        guard networkCaptureEnabled,
              let url = webView.url?.absoluteString,
              !url.isEmpty else {
            completion()
            return
        }
        let personaId = networkCapturePersonaId
        let captureSessionId = networkCaptureSessionId
        let status = mainFrameResponseStatus
        let js = """
        (() => {
            const raw = document.body?.innerText
                || document.documentElement?.innerText || '';
            const limit = 2097152;
            return {
                body: raw.slice(0, limit),
                truncated: raw.length > limit
            };
        })();
        """
        webView.evaluateJavaScript(js) { value, _ in
            let capture = value as? [String: Any]
            DriverBridgeClient.shared.sendSpontaneousEvent(
                event: "recorded_action",
                payload: [
                    "session_id": self.eventSessionId,
                    "action": [
                        "action": "network_capture",
                        "persona_id": personaId,
                        "capture_session": captureSessionId,
                        "type": "navigation",
                        "url": url,
                        "method": "GET",
                        "request_headers": [:],
                        "request_body": "",
                        "response_status": status,
                        "response_body": capture?["body"] as? String ?? "",
                        "response_truncated": capture?["truncated"] as? Bool ?? false,
                    ]
                ]
            )
            completion()
        }
    }
    
    // MARK: - UI Delegate
    
    public func webView(_ webView: WKWebView, createWebViewWith configuration: WKWebViewConfiguration, for navigationAction: WKNavigationAction, windowFeatures: WKWindowFeatures) -> WKWebView? {
        if navigationAction.targetFrame == nil, !nativeResourceHandoffInProgress {
            webView.load(navigationAction.request)
        }
        return nil
    }
    
    // MARK: - API
    
    private func requireNoResourceHandoff() throws {
        guard !nativeResourceHandoffInProgress else {
            throw NSError(domain: "SND", code: 409, userInfo: [
                NSLocalizedDescriptionKey: "Authenticated resource handoff is in progress"
            ])
        }
    }

    private func beginNativeOperation() throws {
        try requireNoResourceHandoff()
        nativeAsyncScriptCount += 1
        nativeAsyncScriptEpoch &+= 1
    }

    public func callAsyncJavaScript(_ script: String, arguments: [String: Any], in world: WKContentWorld) async throws -> Any? {
        try beginNativeOperation()
        defer { nativeAsyncScriptCount -= 1 }
        return try await withCheckedThrowingContinuation { continuation in
            webView.callAsyncJavaScript(
                script,
                arguments: arguments,
                in: nil,
                in: world
            ) { result in
                switch result {
                case .success(let value):
                    continuation.resume(returning: value)
                case .failure(let error):
                    continuation.resume(throwing: error)
                }
            }
        }
    }
    
    public func navigate(
        url: String, labCorrelationId: String? = nil,
        h1ResearchUsername: String? = nil
    ) async throws {
        try requireNoResourceHandoff()
        guard let nsurl = URL(string: url) else {
            throw NSError(domain: "SND", code: 400, userInfo: [NSLocalizedDescriptionKey: "Invalid URL"])
        }
        guard isAuthorizedRequestURL(url) else {
            throw NSError(
                domain: "SND",
                code: 403,
                userInfo: [
                    NSLocalizedDescriptionKey:
                        "Navigation requires an explicit matching origin authorization"
                ]
            )
        }
        if networkCaptureEnabled,
           CaptureOrigin(url: nsurl) != networkCaptureOrigin {
            throw NSError(
                domain: "SND", code: 403,
                userInfo: [NSLocalizedDescriptionKey:
                    "Capture navigation left its fenced origin"]
            )
        }
        
        if let labCorrelationId {
            let valid = labCorrelationId.count == 36
                && labCorrelationId.hasPrefix("lab:")
                && labCorrelationId.dropFirst(4).allSatisfy {
                    $0.isHexDigit && !$0.isUppercase
                }
            guard valid else {
                throw NSError(domain: "SND", code: 400, userInfo: [
                    NSLocalizedDescriptionKey: "Invalid lab correlation identifier"
                ])
            }
        }
        if let h1ResearchUsername {
            guard GhostResearchHeaderPolicy.admits(
                username: h1ResearchUsername, url: nsurl,
                authorizedOrigins: authorizedNavigationOrigins,
                lockdown: scanLockdownRequired
            ) else {
                throw NSError(domain: "SND", code: 403, userInfo: [
                    NSLocalizedDescriptionKey:
                        "HackerOne research header requires one locked origin and a valid handle"
                ])
            }
        }
        guard pendingNavigation == nil else {
            throw NSError(domain: "SND", code: 409, userInfo: [
                NSLocalizedDescriptionKey: "A driver navigation is already pending"
            ])
        }
        return try await withCheckedThrowingContinuation { continuation in
            self.mainFrameResponseStatus = 0
            self.mainFrameCorrelationId = ""
            self.nativeRenderDiagnosticEvents.removeAll()
            self.nativeRenderDiagnosticLimitReached = false
            var request = URLRequest(url: nsurl)
            if let labCorrelationId {
                request.setValue(labCorrelationId, forHTTPHeaderField: "X-Lab-Correlation-Id")
            }
            if let h1ResearchUsername {
                request.setValue(
                    h1ResearchUsername, forHTTPHeaderField: "X-HackerOne-Research"
                )
            }
            guard let navigation = webView.load(request) else {
                continuation.resume(throwing: NSError(domain: "SND", code: 503, userInfo: [
                    NSLocalizedDescriptionKey: "WebKit did not start the requested navigation"
                ]))
                return
            }
            self.pendingNavigation = (navigation, continuation)
        }
    }
    
    public func currentUrl() async throws -> String {
        return await MainActor.run { webView.url?.absoluteString ?? "" }
    }
    
    public func screenshotBase64() async throws -> String {
        let config = WKSnapshotConfiguration()
        return try await withCheckedThrowingContinuation { continuation in
            webView.takeSnapshot(with: config) { image, error in
                if let err = error {
                    continuation.resume(throwing: err)
                    return
                }
                guard let img = image,
                      let cgImage = img.cgImage(forProposedRect: nil, context: nil, hints: nil) else {
                    continuation.resume(throwing: NSError(domain: "SND", code: 500, userInfo: [NSLocalizedDescriptionKey: "Failed to take snapshot"]))
                    return
                }
                let bitmapRep = NSBitmapImageRep(cgImage: cgImage)
                if let pngData = bitmapRep.representation(using: .png, properties: [:]) {
                    continuation.resume(returning: pngData.base64EncodedString())
                } else {
                    continuation.resume(throwing: NSError(domain: "SND", code: 500, userInfo: [NSLocalizedDescriptionKey: "Failed to encode PNG"]))
                }
            }
        }
    }
    
    public func getCookies() async throws -> [String: String] {
        return try await withCheckedThrowingContinuation { continuation in
            DispatchQueue.main.async {
                self.webView.configuration.websiteDataStore.httpCookieStore.getAllCookies { cookies in
                    var cookieDict: [String: String] = [:]
                    for cookie in cookies {
                        cookieDict[cookie.name] = cookie.value
                    }
                    continuation.resume(returning: cookieDict)
                }
            }
        }
    }
    
    // MARK: - Selectors & Eval
    
    private func buildJsSelector(_ selector: [String: String]) throws -> String {
        try GhostJavaScript.selector(selector)
    }
    
    private func getBoundingRect(selector: [String: String], timeoutS: TimeInterval = 10.0) async throws -> CGRect {
        let jsSelector = try buildJsSelector(selector)
        let js = """
        (function() {
            var el = \(jsSelector);
            if (!el) return null;
            var rect = el.getBoundingClientRect();
            return {x: rect.x, y: rect.y, width: rect.width, height: rect.height};
        })();
        """
        
        let startTime = Date()
        while Date().timeIntervalSince(startTime) < timeoutS {
            if let result = try? await webView.evaluateJavaScript(js),
               let dict = result as? [String: Any],
               let x = dict["x"] as? CGFloat,
               let y = dict["y"] as? CGFloat,
               let w = dict["width"] as? CGFloat,
               let h = dict["height"] as? CGFloat {
                return CGRect(x: x, y: y, width: w, height: h)
            }
            try await Task.sleep(nanoseconds: 200_000_000) // 200ms
        }
        
        throw NSError(domain: "SND", code: 404, userInfo: [NSLocalizedDescriptionKey: "Element not found (\(jsSelector)) after \(timeoutS)s"])
    }
    
    public func waitFor(selector: [String: String], timeoutS: TimeInterval) async throws {
        _ = try await getBoundingRect(selector: selector, timeoutS: timeoutS)
    }

    public func scrollIntoView(selector: [String: String]) async throws {
        try beginNativeOperation()
        defer { nativeAsyncScriptCount -= 1 }
        guard SentinelBackgroundAutomation.enabled else {
            throw NSError(domain: "SND", code: 409, userInfo: [
                NSLocalizedDescriptionKey: "Background scroll requires background automation"
            ])
        }
        let script = try GhostJavaScript.backgroundScrollIntoView(selector)
        guard try await webView.evaluateJavaScript(script) as? Bool == true else {
            throw NSError(domain: "SND", code: 409, userInfo: [
                NSLocalizedDescriptionKey: "Reviewed button is not visible and interactable"
            ])
        }
    }
    
    // MARK: - Hardware Event Synthesis
    
    public func click(selector: [String: String]) async throws {
        try beginNativeOperation()
        defer { nativeAsyncScriptCount -= 1 }
        if SentinelBackgroundAutomation.enabled {
            _ = try await getBoundingRect(selector: selector)
            let script = try GhostJavaScript.backgroundClick(selector)
            guard try await webView.evaluateJavaScript(script) as? Bool == true else {
                throw NSError(domain: "SND", code: 409, userInfo: [
                    NSLocalizedDescriptionKey: "Background click target is not interactable"
                ])
            }
            return
        }
        let rect = try await getBoundingRect(selector: selector)
        var readyForInput = false
        for attempt in 0..<5 {
            // DOM lookup can suspend while another app becomes frontmost.
            // Reclaim this native window immediately before posting input.
            NSApp.activate(ignoringOtherApps: true)
            makeKeyAndOrderFront(nil)
            if NSApp.isActive && isKeyWindow && makeFirstResponder(webView) {
                readyForInput = true
                break
            }
            try await Task.sleep(nanoseconds: UInt64(attempt + 1) * 100_000_000)
        }
        guard readyForInput else {
            throw NSError(
                domain: "SND",
                code: 409,
                userInfo: [
                    NSLocalizedDescriptionKey:
                        "Native driver could not activate and focus the WKWebView before hardware input"
                ]
            )
        }
        let centerWebX = rect.midX
        let centerWebY = rect.midY
        
        // WKWebView is flipped (y=0 is top). getBoundingClientRect returns y=0 at top.
        // We can just create the point directly.
        let viewPoint = NSPoint(x: centerWebX, y: centerWebY)
        
        // Convert NSView coordinates to window coordinates
        let windowPoint = webView.convert(viewPoint, to: nil)
        
        // Synthesize NSEvents!
        guard let evtDown = NSEvent.mouseEvent(
            with: .leftMouseDown,
            location: windowPoint,
            modifierFlags: [],
            timestamp: ProcessInfo.processInfo.systemUptime,
            windowNumber: self.windowNumber,
            context: nil,
            eventNumber: 0,
            clickCount: 1,
            pressure: 1.0
        ) else { return }
        
        guard let evtUp = NSEvent.mouseEvent(
            with: .leftMouseUp,
            location: windowPoint,
            modifierFlags: [],
            timestamp: ProcessInfo.processInfo.systemUptime,
            windowNumber: self.windowNumber,
            context: nil,
            eventNumber: 0,
            clickCount: 1,
            pressure: 0.0
        ) else { return }
        
        NSApp.postEvent(evtDown, atStart: false)
        try await Task.sleep(nanoseconds: 50_000_000) // 50ms hold
        NSApp.postEvent(evtUp, atStart: false)
        try await Task.sleep(nanoseconds: 100_000_000)
    }
    
    public func fill(selector: [String: String], value: String) async throws {
        try beginNativeOperation()
        defer { nativeAsyncScriptCount -= 1 }
        if SentinelBackgroundAutomation.enabled {
            _ = try await getBoundingRect(selector: selector)
            let script = try GhostJavaScript.backgroundFill(selector, value: value)
            guard try await webView.evaluateJavaScript(script) as? Bool == true else {
                throw NSError(domain: "SND", code: 409, userInfo: [
                    NSLocalizedDescriptionKey: "Background fill did not preserve exact value"
                ])
            }
            // Give page frameworks one turn to process input/change listeners.
            // The readback stays inside the native process; no field value is logged.
            try await Task.sleep(nanoseconds: 50_000_000)
            let readback = try GhostJavaScript.backgroundValueMatches(selector, value: value)
            guard try await webView.evaluateJavaScript(readback) as? Bool == true else {
                throw NSError(domain: "SND", code: 409, userInfo: [
                    NSLocalizedDescriptionKey: "Background fill did not preserve exact value"
                ])
            }
            return
        }
        let jsSelector = try buildJsSelector(selector)
        var focused = false
        for attempt in 1...3 {
            // Keep focus acquisition physical.  A busy WKWebView can process
            // the posted mouse-up after the first focus check, so retry the
            // complete bounded gesture instead of silently calling JS focus().
            try await click(selector: selector)
            try await Task.sleep(
                nanoseconds: UInt64(attempt) * 100_000_000
            )
            focused = try await webView.evaluateJavaScript(
                "document.activeElement === (\(jsSelector))"
            ) as? Bool ?? false
            if focused { break }
        }
        guard focused else {
            throw NSError(
                domain: "SND",
                code: 409,
                userInfo: [
                    NSLocalizedDescriptionKey:
                        "Native driver could not focus the requested input after 3 bounded hardware gestures"
                ]
            )
        }
        
        // Clear the field first by selecting all and deleting? (Optional, skipping for now)
        
        // Synthesize keystrokes for each character
        for char in value {
            // Generate KeyDown
            if let evtDown = NSEvent.keyEvent(
                with: .keyDown,
                location: .zero,
                modifierFlags: [],
                timestamp: ProcessInfo.processInfo.systemUptime,
                windowNumber: self.windowNumber,
                context: nil,
                characters: String(char),
                charactersIgnoringModifiers: String(char),
                isARepeat: false,
                keyCode: 0 // Virtual keycode doesn't matter as much as characters
            ) {
                NSApp.postEvent(evtDown, atStart: false)
            }
            
            try await Task.sleep(nanoseconds: 20_000_000)
            
            if let evtUp = NSEvent.keyEvent(
                with: .keyUp,
                location: .zero,
                modifierFlags: [],
                timestamp: ProcessInfo.processInfo.systemUptime,
                windowNumber: self.windowNumber,
                context: nil,
                characters: String(char),
                charactersIgnoringModifiers: String(char),
                isARepeat: false,
                keyCode: 0
            ) {
                NSApp.postEvent(evtUp, atStart: false)
            }
            
            try await Task.sleep(nanoseconds: 30_000_000)
        }
    }
    
    public func extract(selector: [String: String], mode: String) async throws -> String {
        let jsSelector = try buildJsSelector(selector)
        var js = ""
        if mode == "text" {
            js = "(\(jsSelector)).textContent"
        } else if mode == "value" {
            js = "(\(jsSelector)).value"
        } else if mode.starts(with: "attr:") {
            let attr = String(mode.dropFirst(5))
            js = "(\(jsSelector)).getAttribute(\(try GhostJavaScript.stringLiteral(attr)))"
        } else {
            js = "(\(jsSelector)).textContent"
        }
        
        let timeoutS: TimeInterval = 10.0
        let startTime = Date()
        while Date().timeIntervalSince(startTime) < timeoutS {
            if let result = try? await webView.evaluateJavaScript(js), let val = result as? String, !val.isEmpty {
                return val
            }
            try await Task.sleep(nanoseconds: 200_000_000)
        }
        return ""
    }
    
    // MARK: - Recording Hook
    
    public func startRecording() async throws {
        try beginNativeOperation()
        defer { nativeAsyncScriptCount -= 1 }
        recordingEnabled = true
        let js = """
        function getCssPath(el) {
            if (!(el instanceof Element)) return '';
            var path = [];
            while (el.nodeType === Node.ELEMENT_NODE) {
                var selector = el.nodeName.toLowerCase();
                if (el.id) {
                    selector += '#' + el.id;
                    path.unshift(selector);
                    break;
                } else {
                    var sib = el, nth = 1;
                    while (sib = sib.previousElementSibling) { nth++; }
                    selector += ":nth-child("+nth+")";
                }
                path.unshift(selector);
                el = el.parentNode;
            }
            return path.join(" > ");
        }
        
        function getBestSelector(el) {
            if (el.id) return {by: 'css', value: el.tagName.toLowerCase() + '#' + el.id};
            if (el.name) return {by: 'name', value: el.name};
            if (el.placeholder) return {by: 'placeholder', value: el.placeholder};
            if ((el.tagName === 'BUTTON' || el.tagName === 'A') && el.textContent.trim().length > 0 && el.textContent.trim().length < 50) {
                return {by: 'text', value: el.textContent.trim()};
            }
            return {by: 'css', value: getCssPath(el)};
        }

        function getFieldContext(el) {
            const explicit = el.id
                ? document.querySelector('label[for="' + CSS.escape(el.id) + '"]')
                : null;
            const wrapping = el.closest('label');
            const described = (el.getAttribute('aria-describedby') || '')
                .split(/\\s+/)
                .filter(Boolean)
                .map(id => document.getElementById(id)?.textContent || '')
                .join(' ');
            return {
                label: (explicit?.textContent || wrapping?.textContent || '').trim(),
                help_text: described.trim()
            };
        }
        
        document.addEventListener('change', e => {
            if (!e.target || e.target.tagName === 'BODY') return;
            const t = e.target;
            const context = getFieldContext(t);
            window.webkit.messageHandlers.sndRecordingBridge.postMessage({
                action: 'fill',
                selector: getBestSelector(t),
                field: {
                    name: t.name || '',
                    id: t.id || '',
                    type: t.type || '',
                    placeholder: t.placeholder || '',
                    autocomplete: t.autocomplete || '',
                    'aria-label': t.getAttribute('aria-label') || '',
                    label: context.label,
                    help_text: context.help_text,
                    checked: t.type === 'checkbox' ? String(t.checked) : ''
                }
            });
        }, {capture: true});
        
        document.addEventListener('click', e => {
            if (!e.target || e.target.tagName === 'BODY') return;
            const raw = e.target;
            const checkbox = raw.matches?.('input[type="checkbox"]')
                ? raw
                : raw.closest?.('label')?.querySelector('input[type="checkbox"]');
            if (checkbox) return; // recorded once, with checked state, by change
            const t = raw.closest?.('button,a,input[type="submit"],input[type="button"]') || raw;
            if (t.tagName === 'IFRAME') {
                let src = (t.src || '').toLowerCase();
                let kind = 'captcha'; // fallback
                if (src.includes('recaptcha')) kind = 'recaptcha';
                else if (src.includes('turnstile')) kind = 'turnstile';
                
                window.webkit.messageHandlers.sndRecordingBridge.postMessage({
                    action: 'challenge',
                    challenge_kind: kind
                });
                return;
            }
            window.webkit.messageHandlers.sndRecordingBridge.postMessage({
                action: 'click',
                selector: getBestSelector(t)
            });
        }, {capture: true});
        """
        
        let script = WKUserScript(source: js, injectionTime: .atDocumentEnd, forMainFrameOnly: false)
        webView.configuration.userContentController.addUserScript(script)
        
        // Also evaluate it right now for the current page
        _ = try? await webView.evaluateJavaScript(js)
    }

    private func emitRecordedNavigationIfEnabled() {
        guard recordingEnabled,
              let url = webView.url?.absoluteString,
              !url.isEmpty else { return }
        DriverBridgeClient.shared.sendSpontaneousEvent(
            event: "recorded_action",
            payload: [
                "session_id": eventSessionId,
                "action": [
                    "action": "navigate",
                    "url": url,
                    "correlation_id": mainFrameCorrelationId,
                    "response_status": mainFrameResponseStatus,
                ],
            ]
        )
    }
    
    public func startNetworkCapture(
        personaId: String? = nil,
        captureSessionId: String,
        targetURL: String,
        allowWebSockets: Bool = true,
        expectedNativeResourceManifestDigest: String? = nil,
        expectedSessionId: String? = nil
    ) async throws {
        try beginNativeOperation()
        defer { nativeAsyncScriptCount -= 1 }
        guard expectedNativeResourceManifestDigest == nativeResourceManifest?.digest,
              expectedSessionId == nil || expectedSessionId == eventSessionId,
              nativeResourceManifest == nil || (
                expectedSessionId != nil && !eventSessionId.isEmpty
              ) else {
            throw NSError(domain: "SND", code: 409, userInfo: [
                NSLocalizedDescriptionKey: "Capture native resource binding changed"
            ])
        }
        guard networkCaptureScriptCount < 128 else {
            throw NSError(
                domain: "SND",
                code: 429,
                userInfo: [
                    NSLocalizedDescriptionKey:
                        "Capture script limit reached; reopen this persona window"
                ]
            )
        }
        guard isAuthorizedRequestURL(targetURL) else {
            throw NSError(
                domain: "SND", code: 403,
                userInfo: [NSLocalizedDescriptionKey:
                    "Capture requires an authorized target URL"]
            )
        }
        let origin = try GhostContentRulePolicy.exactOrigin(of: targetURL)
        if let captureEgressOrigin {
            guard captureEgressOrigin == origin else {
                throw NSError(
                    domain: "SND", code: 409,
                    userInfo: [NSLocalizedDescriptionKey:
                        "Reopen the window for a different capture origin"]
                )
            }
            guard allowWebSockets || captureWebSocketsAllowed == false else {
                throw NSError(
                    domain: "SND", code: 409,
                    userInfo: [NSLocalizedDescriptionKey:
                        "Reopen the window for HTTPS-only capture"]
                )
            }
        } else {
            let rules: String
            if let manifest = nativeResourceManifest {
                rules = try GhostContentRulePolicy.encodedRules(
                    for: [manifest.targetOrigin], allowWebSockets: allowWebSockets,
                    challengeResourceProfile: challengeResourceProfile,
                    challengePageURL: challengePageURL,
                    nativeResourceManifest: manifest
                )
            } else {
                rules = try GhostContentRulePolicy.encodedRules(
                    for: origin, allowWebSockets: allowWebSockets
                )
            }
            try await installContentRules(rules)
            captureEgressOrigin = origin
            captureWebSocketsAllowed = allowWebSockets
        }
        networkCaptureOrigin = origin
        scanLockdownRequired = true
        networkCapturePersonaId = personaId ?? ""
        networkCaptureSessionId = captureSessionId
        networkCaptureEnabled = true
        let personaData = try JSONEncoder().encode(personaId ?? "")
        let captureSessionData = try JSONEncoder().encode(captureSessionId)
        guard let personaLiteral = String(data: personaData, encoding: .utf8),
              let captureSessionLiteral = String(
                  data: captureSessionData,
                  encoding: .utf8
              ) else {
            throw NSError(
                domain: "SND",
                code: 500,
                userInfo: [NSLocalizedDescriptionKey: "Could not encode capture context"]
            )
        }
        let js = """
        (function() {
            window._sndCapturePersonaId = \(personaLiteral);
            window._sndCaptureSessionId = \(captureSessionLiteral);
            window._sndNetworkCaptureEnabled = true;
            if (window._sndNetworkCaptureInitialized) return;
            window._sndNetworkCaptureInitialized = true;

            const MAX_REQUEST_CHARS = 262144;
            const MAX_RESPONSE_CHARS = 2097152;

            function absoluteURL(value) {
                try { return new URL(value, document.baseURI).href; }
                catch (_) { return String(value || ''); }
            }

            function boundedText(value, limit) {
                const text = typeof value === 'string' ? value : '';
                return {text: text.slice(0, limit), truncated: text.length > limit};
            }

            function currentCaptureContext() {
                return {
                    persona_id: window._sndCapturePersonaId,
                    capture_session: window._sndCaptureSessionId
                };
            }

            function postNetworkActivity(context, phase) {
                try {
                    window.webkit.messageHandlers.sndRecordingBridge.postMessage({
                        action: 'network_activity',
                        persona_id: context.persona_id,
                        capture_session: context.capture_session,
                        phase: phase
                    });
                } catch (_) {}
            }

            function captureStillCurrent(context) {
                return window._sndNetworkCaptureEnabled
                    && window._sndCapturePersonaId === context.persona_id
                    && window._sndCaptureSessionId === context.capture_session;
            }

            async function readBoundedResponse(response, limit) {
                if (!response.body || typeof response.body.getReader !== 'function') {
                    return boundedText(await response.text(), limit);
                }
                const reader = response.body.getReader();
                const decoder = new TextDecoder();
                let text = '';
                let truncated = false;
                while (true) {
                    const part = await reader.read();
                    if (part.done) break;
                    const decoded = decoder.decode(part.value, {stream: true});
                    const remaining = limit - text.length;
                    if (decoded.length > remaining) {
                        text += decoded.slice(0, Math.max(0, remaining));
                        truncated = true;
                        await reader.cancel();
                        break;
                    }
                    text += decoded;
                }
                if (!truncated) {
                    const tail = decoder.decode();
                    const remaining = limit - text.length;
                    text += tail.slice(0, Math.max(0, remaining));
                    truncated = tail.length > remaining;
                }
                return {text: text, truncated: truncated};
            }
            
            const originalFetch = window.fetch;
            window.fetch = async function(...args) {
                const rawUrl = typeof args[0] === 'string'
                    ? args[0] : (args[0] && args[0].url ? args[0].url : '');
                const requestUrl = absoluteURL(rawUrl);
                const method = ((args[1] && args[1].method)
                    || (args[0] && args[0].method) || 'GET').toUpperCase();

                let rawReqBody = '';
                if (args[1] && args[1].body) {
                    if (typeof args[1].body === 'string') {
                        rawReqBody = args[1].body;
                    } else {
                        rawReqBody = '[Binary/FormData]';
                    }
                }
                const reqBody = boundedText(rawReqBody, MAX_REQUEST_CHARS);

                let reqHeaders = {};
                const suppliedHeaders = (args[1] && args[1].headers)
                    || (args[0] && args[0].headers);
                if (suppliedHeaders) {
                    let h = suppliedHeaders;
                    if (h instanceof Headers) {
                        h.forEach((v, k) => reqHeaders[k] = v);
                    } else if (Array.isArray(h)) {
                        h.forEach(pair => { if (pair.length === 2) reqHeaders[pair[0]] = pair[1]; });
                    } else if (typeof h === 'object') {
                        reqHeaders = {...h};
                    }
                }

                const captureActive = window._sndNetworkCaptureEnabled === true;
                const captureContext = currentCaptureContext();
                if (captureActive) postNetworkActivity(captureContext, 'start');
                try {
                    const response = await originalFetch.apply(this, args);
                    if (!captureActive) return response;
                    let clone;
                    try {
                        clone = response.clone();
                    } catch (_) {
                        postNetworkActivity(captureContext, 'end');
                        return response;
                    }
                    readBoundedResponse(clone, MAX_RESPONSE_CHARS)
                        .then(captured => {
                            if (!captureStillCurrent(captureContext)) return;
                            window.webkit.messageHandlers.sndRecordingBridge.postMessage({
                                action: 'network_capture',
                                persona_id: captureContext.persona_id,
                                capture_session: captureContext.capture_session,
                                type: 'fetch',
                                url: requestUrl,
                                method: method,
                                request_headers: reqHeaders,
                                request_body: reqBody.text,
                                request_truncated: reqBody.truncated,
                                response_status: response.status,
                                response_body: captured.text,
                                response_truncated: captured.truncated
                            });
                        })
                        .catch(() => {
                            if (!captureStillCurrent(captureContext)) return;
                            window.webkit.messageHandlers.sndRecordingBridge.postMessage({
                                action: 'network_capture',
                                persona_id: captureContext.persona_id,
                                capture_session: captureContext.capture_session,
                                type: 'fetch',
                                url: requestUrl,
                                method: method,
                                request_headers: reqHeaders,
                                request_body: reqBody.text,
                                request_truncated: reqBody.truncated,
                                response_status: response.status,
                                response_body: '[Error reading response]',
                                response_truncated: false
                            });
                        })
                        .finally(() => postNetworkActivity(captureContext, 'end'));
                    return response;
                } catch (err) {
                    if (captureActive) postNetworkActivity(captureContext, 'end');
                    throw err;
                }
            };
            
            const originalXHR = window.XMLHttpRequest.prototype.open;
            const originalXHRSend = window.XMLHttpRequest.prototype.send;
            
            const originalXHRSetRequestHeader = window.XMLHttpRequest.prototype.setRequestHeader;
            
            window.XMLHttpRequest.prototype.open = function(method, url) {
                this._sndUrl = url;
                this._sndMethod = method;
                this._sndReqHeaders = {};
                return originalXHR.apply(this, arguments);
            };
            
            window.XMLHttpRequest.prototype.setRequestHeader = function(header, value) {
                if (!this._sndReqHeaders) this._sndReqHeaders = {};
                this._sndReqHeaders[header] = value;
                return originalXHRSetRequestHeader.apply(this, arguments);
            };
            
            window.XMLHttpRequest.prototype.send = function(body) {
                const rawReqBody = typeof body === 'string' ? body : '[Binary/FormData]';
                const reqBody = boundedText(rawReqBody, MAX_REQUEST_CHARS);
                const requestUrl = absoluteURL(this._sndUrl || '');
                const captureActive = window._sndNetworkCaptureEnabled === true;
                const captureContext = currentCaptureContext();
                if (captureActive) postNetworkActivity(captureContext, 'start');

                this.addEventListener('load', function() {
                    if (!captureActive || !captureStillCurrent(captureContext)) return;
                    let rawResBody = '';
                    if (this.responseType === '' || this.responseType === 'text') {
                        rawResBody = this.responseText;
                    } else {
                        rawResBody = '[Binary]';
                    }
                    const resBody = boundedText(rawResBody, MAX_RESPONSE_CHARS);
                    
                    window.webkit.messageHandlers.sndRecordingBridge.postMessage({
                        action: 'network_capture',
                        persona_id: captureContext.persona_id,
                        capture_session: captureContext.capture_session,
                        type: 'xhr',
                        url: requestUrl,
                        method: this._sndMethod || 'GET',
                        request_headers: this._sndReqHeaders || {},
                        request_body: reqBody.text,
                        request_truncated: reqBody.truncated,
                        response_status: this.status,
                        response_body: resBody.text,
                        response_truncated: resBody.truncated
                    });
                });
                this.addEventListener('loadend', function() {
                    if (captureActive) postNetworkActivity(captureContext, 'end');
                }, {once: true});
                try {
                    return originalXHRSend.apply(this, arguments);
                } catch (err) {
                    if (captureActive) postNetworkActivity(captureContext, 'end');
                    throw err;
                }
            };
        })();
        """
        
        let script = WKUserScript(source: js, injectionTime: .atDocumentStart, forMainFrameOnly: false)
        webView.configuration.userContentController.addUserScript(script)
        networkCaptureScriptCount += 1
        do {
            // The user script covers later navigations; an already-open page
            // needs its fetch and XHR hooks before a guided action can run.
            _ = try await webView.evaluateJavaScript(js + "\ntrue;")
        } catch {
            networkCaptureEnabled = false
            networkCaptureOrigin = nil
            _ = try? await webView.evaluateJavaScript(
                "window._sndNetworkCaptureEnabled = false;"
            )
            throw error
        }
    }

    public func stopNetworkCapture() async throws {
        try beginNativeOperation()
        defer { nativeAsyncScriptCount -= 1 }
        networkCaptureEnabled = false
        networkCaptureOrigin = nil
        _ = try await webView.evaluateJavaScript("window._sndNetworkCaptureEnabled = false;")
    }

    public func scriptResourceURLs() async throws -> [String] {
        let js = """
        (() => {
            const raw = [
                ...Array.from(document.scripts || []).map(s => s.src),
                ...performance.getEntriesByType('resource')
                    .filter(e => e.initiatorType === 'script')
                    .map(e => e.name)
            ];
            const urls = [];
            const seen = new Set();
            for (const value of raw) {
                if (!value) continue;
                try {
                    const absolute = new URL(value, document.baseURI).href;
                    if (!seen.has(absolute)) {
                        seen.add(absolute);
                        urls.push(absolute);
                    }
                } catch (_) {}
                if (urls.length >= 64) break;
            }
            return urls;
        })();
        """
        let value = try await webView.evaluateJavaScript(js)
        return value as? [String] ?? []
    }

    public func h1SignupPageDiagnostic(expectedOrigin: String) async throws -> [String: Any] {
        guard let initialURL = webView.url,
              let expectedURL = URL(string: expectedOrigin),
              let expected = CaptureOrigin(url: expectedURL),
              CaptureOrigin(url: initialURL) == expected,
              authorizedNavigationOrigins == [expectedOrigin],
              scanLockdownRequired else {
            throw NSError(domain: "SND", code: 409, userInfo: [
                NSLocalizedDescriptionKey: "H1 signup diagnostic origin changed"
            ])
        }
        let js = """
        (() => {
            const visible = el => {
                const rect = el.getBoundingClientRect();
                const style = getComputedStyle(el);
                return rect.width > 0 && rect.height > 0 &&
                    style.display !== 'none' && style.visibility !== 'hidden';
            };
            const inputs = Array.from(document.querySelectorAll('input')).slice(0, 64);
            const alerts = Array.from(document.querySelectorAll(
                '[role="alert"], [aria-live="assertive"], [aria-invalid="true"]'
            )).slice(0, 32).filter(visible);
            const alertText = alerts.map(el => (
                el.innerText || el.getAttribute('aria-label') || ''
            ).slice(0, 256).toLowerCase()).join(' ').slice(0, 1024);
            let category = 'none';
            if (alerts.length > 0) {
                if (/captcha|recaptcha|turnstile|robot/.test(alertText))
                    category = 'challenge';
                else if (/rate.limit|too.many|try.again.later/.test(alertText))
                    category = 'rate_limited';
                else if (/email|address/.test(alertText))
                    category = 'email_validation';
                else if (/password/.test(alertText))
                    category = 'password_validation';
                else category = 'visible_error';
            }
            const bodyText = (document.body?.innerText || '')
                .slice(0, 4096).toLowerCase();
            return {
                form_count: Math.min(document.querySelectorAll('form').length, 64),
                input_count: Math.min(inputs.length, 64),
                email_input_count: Math.min(inputs.filter(el => el.type === 'email').length, 64),
                password_input_count: Math.min(inputs.filter(el => el.type === 'password').length, 64),
                visible_error_category: category,
                verification_prompt_visible: /check your email|check your inbox|verify your email|confirm your email/.test(bodyText)
            };
        })();
        """
        guard let result = try await webView.evaluateJavaScript(js) as? [String: Any],
              webView.url == initialURL else {
            throw NSError(domain: "SND", code: 409, userInfo: [
                NSLocalizedDescriptionKey: "H1 signup page changed during diagnostic"
            ])
        }
        return result
    }

    public func h1PageResourceSnapshot(expectedPageURL: String) async throws -> [String: Any] {
        guard scanLockdownRequired, authorizedNavigationOrigins.count == 1,
              let initialURL = webView.url,
              initialURL.absoluteString == expectedPageURL,
              GhostNativeResourceManifest.canonicalPageURLOrigin(expectedPageURL)
                == authorizedNavigationOrigins.first else {
            throw NSError(domain: "SND", code: 409, userInfo: [
                NSLocalizedDescriptionKey: "Native resource observation requires the exact locked page"
            ])
        }
        let raw = try await webView.evaluateJavaScript(GhostNativeResourceObservation.javascript)
        guard webView.url == initialURL else {
            throw NSError(domain: "SND", code: 409, userInfo: [
                NSLocalizedDescriptionKey: "Native resource observation page changed"
            ])
        }
        return try GhostNativeResourceObservation.snapshot(
            raw, expectedPageURL: expectedPageURL, origins: authorizedNavigationOrigins
        )
    }

    public func h1AuthenticatedPageResourceSnapshot(
        expectedPageURL: String, expectedSessionId: String,
        expectedManifestDigest: String?
    ) async throws -> [String: Any] {
        func checkIdleBinding() throws {
            guard !nativeResourceHandoffInProgress, !didNotifyClose, !expectedSessionId.isEmpty,
                  eventSessionId == expectedSessionId,
                  nativeResourceManifest?.digest == expectedManifestDigest,
                  !networkCaptureEnabled, !recordingEnabled,
                  pendingNavigation == nil, !webView.isLoading,
                  nativeAsyncScriptCount == 0,
                  webView.url?.absoluteString == expectedPageURL else {
                throw NSError(domain: "SND", code: 409, userInfo: [
                    NSLocalizedDescriptionKey:
                        "Authenticated resource observation requires an idle bound window"
                ])
            }
        }
        try checkIdleBinding()
        let scriptEpoch = nativeAsyncScriptEpoch
        let snapshot = try await h1PageResourceSnapshot(expectedPageURL: expectedPageURL)
        try checkIdleBinding()
        guard nativeAsyncScriptEpoch == scriptEpoch else {
            throw NSError(domain: "SND", code: 409, userInfo: [
                NSLocalizedDescriptionKey:
                    "Authenticated resource observation overlapped a native request"
            ])
        }
        return snapshot
    }

    /// Explicit replacement only after the backend has reviewed and signed the old-to-new binding.
    /// Compilation leaves the old rules installed. The final swap has no suspension point.
    public func h1AuthenticatedResourceHandoff(
        expectedPageURL: String, expectedSessionId: String,
        expectedManifestDigest: String?, manifestValue: [String: Any], manifestDigest: String,
        validateRetainedBinding: () throws -> Void
    ) async throws {
        try requireNoResourceHandoff()
        func checkIdleBinding() throws {
            guard !didNotifyClose, scanLockdownRequired, authorizedNavigationOrigins.count == 1,
                  challengeResourceProfile == nil, challengePageURL == nil,
                  !expectedSessionId.isEmpty, eventSessionId == expectedSessionId,
                  nativeResourceManifest?.digest == expectedManifestDigest,
                  !networkCaptureEnabled, !recordingEnabled, pendingNavigation == nil,
                  !webView.isLoading, nativeAsyncScriptCount == 0,
                  webView.url?.absoluteString == expectedPageURL,
                  GhostNativeResourceManifest.canonicalPageURLOrigin(expectedPageURL)
                    == authorizedNavigationOrigins.first else {
                throw NSError(domain: "SND", code: 409, userInfo: [
                    NSLocalizedDescriptionKey: "Authenticated resource handoff requires an idle bound window"
                ])
            }
        }
        try checkIdleBinding()
        try validateRetainedBinding()
        let manifest = try GhostNativeResourceManifest(
            manifestValue, digest: manifestDigest, origins: authorizedNavigationOrigins
        )
        guard manifest.pageURLs.contains(expectedPageURL), manifest.digest != expectedManifestDigest else {
            throw NSError(domain: "SND", code: 409, userInfo: [
                NSLocalizedDescriptionKey: "Resource handoff must select the exact current page and a new manifest"
            ])
        }
        let rules = try GhostContentRulePolicy.encodedRules(
            for: authorizedNavigationOrigins, allowWebSockets: captureWebSocketsAllowed ?? true,
            nativeResourceManifest: manifest
        )
        nativeResourceHandoffInProgress = true
        defer { nativeResourceHandoffInProgress = false }
        let (identifier, list) = try await compileContentRules(rules)
        do {
            try checkIdleBinding()
            try validateRetainedBinding()
        } catch {
            removeStoredContentRule(identifier)
            throw error
        }
        let controller = webView.configuration.userContentController
        let previousIdentifiers = installedContentRuleIdentifiers
        // Add before removing the old rules so the browser is never left without an egress fence.
        // WebKit's add/remove methods do not throw, and this main-actor block cannot interleave.
        controller.add(list)
        for old in previousIdentifiers {
            if let oldList = installedContentRules[old] { controller.remove(oldList) }
        }
        installedContentRuleIdentifiers = [identifier]
        installedContentRules = [identifier: list]
        nativeResourceManifest = manifest
        for old in previousIdentifiers { removeStoredContentRule(old) }
    }

    public func h1PageRenderDiagnostics(expectedPageURL: String) async throws -> [String: Any] {
        guard scanLockdownRequired, nativeRenderDiagnosticInstalled,
              authorizedNavigationOrigins.count == 1,
              let initialURL = webView.url, initialURL.absoluteString == expectedPageURL,
              GhostNativeResourceManifest.canonicalPageURLOrigin(expectedPageURL)
                == authorizedNavigationOrigins.first else {
            throw NSError(domain: "SND", code: 409, userInfo: [
                NSLocalizedDescriptionKey: "Native rendering diagnostic requires the exact locked page"
            ])
        }
        let raw = try await webView.evaluateJavaScript(GhostNativeRenderDiagnostic.snapshotJavascript)
        guard webView.url == initialURL else {
            throw NSError(domain: "SND", code: 409, userInfo: [
                NSLocalizedDescriptionKey: "Native rendering diagnostic page changed"
            ])
        }
        return try GhostNativeRenderDiagnostic.snapshot(
            raw, expectedPageURL: expectedPageURL, events: nativeRenderDiagnosticEvents,
            eventLimitReached: nativeRenderDiagnosticLimitReached
        )
    }

    public func h1SignupReadinessSnapshot(
        expectedPageURL: String
    ) async throws -> [String: Any] {
        guard let initialURL = webView.url,
              let expectedURL = URL(string: expectedPageURL),
              let allowedURL = authorizedNavigationOrigins.first.flatMap(URL.init(string:)),
              let expectedOrigin = CaptureOrigin(url: expectedURL),
              CaptureOrigin(url: allowedURL) == expectedOrigin,
              initialURL.absoluteString == expectedPageURL,
              authorizedNavigationOrigins.count == 1,
              (
                challengeResourceProfile == GhostContentRulePolicy.recaptchaV3SignupProfile
                    && challengePageURL == expectedPageURL
              ) || nativeResourceManifest?.pageURLs.contains(expectedPageURL) == true,
              scanLockdownRequired else {
            throw NSError(domain: "SND", code: 409, userInfo: [
                NSLocalizedDescriptionKey: "H1 signup readiness page changed"
            ])
        }
        let js = """
        (() => {
            const scripts = Array.from(document.querySelectorAll('script[src]'));
            const recaptchaScript = scripts.some(script => {
                try {
                    const url = new URL(script.src, document.baseURI);
                    return url.origin === 'https://www.google.com' &&
                        url.pathname === '/recaptcha/api.js' &&
                        url.searchParams.has('render');
                } catch (_) { return false; }
            });
            return {
                form_count: Math.min(document.forms.length, 10),
                input_count: Math.min(document.querySelectorAll('input').length, 30),
                recaptcha_script_present: recaptchaScript,
                recaptcha_execute_present:
                    typeof window.grecaptcha?.execute === 'function'
            };
        })();
        """
        guard let raw = try await webView.evaluateJavaScript(js) as? [String: Any],
              webView.url == initialURL,
              let forms = raw["form_count"] as? Int,
              let inputs = raw["input_count"] as? Int,
              let scriptPresent = raw["recaptcha_script_present"] as? Bool,
              let executePresent = raw["recaptcha_execute_present"] as? Bool,
              0...10 ~= forms, 0...30 ~= inputs else {
            throw NSError(domain: "SND", code: 409, userInfo: [
                NSLocalizedDescriptionKey: "H1 signup readiness result changed"
            ])
        }
        return [
            "form_count": forms, "input_count": inputs,
            "recaptcha_script_present": scriptPresent,
            "recaptcha_execute_present": executePresent,
        ]
    }

    public func krispStageSignupDiagnostic() async throws -> [String: Any] {
        guard GhostChallengeResourceDiagnostic.admitsPageProbe(
                pageURL: webView.url,
                profile: challengeResourceProfile,
                authorizedOrigins: authorizedNavigationOrigins,
                lockdown: scanLockdownRequired
              ),
              let initialURL = webView.url else {
            throw NSError(domain: "SND", code: 409, userInfo: [
                NSLocalizedDescriptionKey: "Krisp signup diagnostic requires the reviewed stage page"
            ])
        }
        let js = """
        (() => {
            const text = document.body ? document.body.innerText : '';
            const markers = [
                'ReCaptcha not loaded', 'Something went wrong',
                'Please try again', 'Verify your email',
                'ReCaptcha timed out', 'ReCaptcha failed in execute',
                'ReCaptcha failed in ready', 'ReCaptcha failed after 3 attempts'
            ];
            const scripts = Array.from(document.scripts || []).flatMap(script => {
                if (!script.src) return [];
                try {
                    const url = new URL(script.src, document.baseURI);
                    return url.protocol === 'https:' &&
                        url.pathname === '/recaptcha/enterprise.js'
                        ? [url.origin + url.pathname] : [];
                } catch (_) { return []; }
            }).slice(0, 8);
            const email = document.querySelector('input[placeholder="name@company.com"]');
            return {
                visible_error_markers: markers.filter(marker => text.includes(marker)),
                enterprise_script_paths: scripts,
                grecaptcha_present: !!window.grecaptcha,
                enterprise_execute_present: typeof window.grecaptcha?.enterprise?.execute === 'function',
                email_field_visible: !!email && email.getClientRects().length > 0,
                recaptcha_iframe_count: Math.min(
                    document.querySelectorAll('iframe[src*="/recaptcha/"]').length, 8
                )
            };
        })();
        """
        guard let raw = try await webView.evaluateJavaScript(js) as? [String: Any],
              webView.url == initialURL,
              let errors = raw["visible_error_markers"] as? [String],
              let scriptURLs = raw["enterprise_script_paths"] as? [String],
              let grecaptchaPresent = raw["grecaptcha_present"] as? Bool,
              let enterpriseExecutePresent = raw["enterprise_execute_present"] as? Bool,
              let emailFieldVisible = raw["email_field_visible"] as? Bool,
              let iframeCount = raw["recaptcha_iframe_count"] as? Int else {
            throw NSError(domain: "SND", code: 409, userInfo: [
                NSLocalizedDescriptionKey: "Krisp signup page changed during diagnostic"
            ])
        }
        let allowedErrors: Set<String> = [
            "ReCaptcha not loaded", "Something went wrong",
            "Please try again", "Verify your email",
            "ReCaptcha timed out", "ReCaptcha failed in execute",
            "ReCaptcha failed in ready", "ReCaptcha failed after 3 attempts"
        ]
        let sanitizedScripts = scriptURLs.prefix(8).compactMap { rawURL -> String? in
            guard URL(string: rawURL)?.path == "/recaptcha/enterprise.js" else {
                return nil
            }
            return GhostChallengeResourceDiagnostic.sanitizedScriptEventURL(
                pageURL: initialURL, frameScheme: "https",
                frameHost: "stage.app.krisp.ai", framePort: 443,
                isMainFrame: true, profile: challengeResourceProfile,
                event: "error", resourceURL: rawURL
            )
        }
        return [
            "page_url": "https://stage.app.krisp.ai/sign-up",
            "visible_error_markers": errors.filter { allowedErrors.contains($0) },
            "enterprise_script_paths": Array(Set(sanitizedScripts)).sorted(),
            "grecaptcha_present": grecaptchaPresent,
            "enterprise_execute_present": enterpriseExecutePresent,
            "email_field_visible": emailFieldVisible,
            "recaptcha_iframe_count": max(0, min(iframeCount, 8)),
        ]
    }

    public func krispStageRecaptchaProbe(siteKey: String) async throws -> [String: Any] {
        guard !krispRecaptchaProbeStarted,
              !eventSessionId.isEmpty,
              siteKey.range(
                of: "^[A-Za-z0-9_-]{40}$", options: .regularExpression
              ) != nil,
              GhostChallengeResourceDiagnostic.admitsPageProbe(
                pageURL: webView.url, profile: challengeResourceProfile,
                authorizedOrigins: authorizedNavigationOrigins,
                lockdown: scanLockdownRequired
              ), let initialURL = webView.url else {
            throw NSError(domain: "SND", code: 409, userInfo: [
                NSLocalizedDescriptionKey: "Krisp challenge probe requires a fresh reviewed signup page"
            ])
        }
        krispRecaptchaProbeStarted = true
        let source = """
        (() => {
            if (window.__sndKrispRecaptchaProbe) return false;
            const key = '\(siteKey)';
            const state = {loader: 'pending', ready: 'unobserved',
                execute: 'unobserved', resources: []};
            Object.defineProperty(window, '__sndKrispRecaptchaProbe', {
                value: state, configurable: false, writable: false
            });
            const remember = (kind, raw) => {
                try {
                    const url = new URL(raw, document.baseURI);
                    if (url.protocol !== 'https:' || ![
                        'www.google.com', 'recaptcha.google.com', 'www.gstatic.com'
                    ].includes(url.hostname) ||
                    !url.pathname.startsWith('/recaptcha/')) return;
                    const item = {kind, url: url.origin + url.pathname};
                    if (state.resources.length < 16 && !state.resources.some(
                        prior => prior.kind === item.kind && prior.url === item.url
                    )) state.resources.push(item);
                } catch (_) {}
            };
            const frames = new MutationObserver(() => {
                for (const frame of document.querySelectorAll('iframe[src]')) {
                    remember('iframe', frame.src);
                }
            });
            frames.observe(document.documentElement, {
                subtree: true, childList: true, attributes: true,
                attributeFilter: ['src']
            });
            const script = document.createElement('script');
            script.src = 'https://www.google.com/recaptcha/enterprise.js?render=' +
                encodeURIComponent(key);
            remember('script', script.src);
            script.onerror = () => { state.loader = 'error'; };
            script.onload = () => {
                state.loader = 'loaded';
                const enterprise = window.grecaptcha && window.grecaptcha.enterprise;
                if (!enterprise || typeof enterprise.ready !== 'function') {
                    state.ready = 'unavailable'; return;
                }
                try {
                    enterprise.ready(() => {
                        state.ready = 'ready';
                        if (typeof enterprise.execute !== 'function') {
                            state.execute = 'unavailable'; return;
                        }
                        state.execute = 'pending';
                        try {
                            Promise.resolve(enterprise.execute(key, {
                                action: 'send_email'
                            })).then(
                                () => { state.execute = 'resolved'; },
                                () => { state.execute = 'rejected'; }
                            );
                        } catch (_) { state.execute = 'error'; }
                    });
                } catch (_) { state.ready = 'error'; }
            };
            document.body.appendChild(script);
            return true;
        })();
        """
        guard (try await webView.evaluateJavaScript(source) as? Bool) == true else {
            throw NSError(domain: "SND", code: 409, userInfo: [
                NSLocalizedDescriptionKey: "Krisp challenge probe could not start"
            ])
        }
        try await Task.sleep(nanoseconds: 23_000_000_000)
        guard webView.url == initialURL else {
            throw NSError(domain: "SND", code: 409, userInfo: [
                NSLocalizedDescriptionKey: "Krisp challenge probe page changed"
            ])
        }
        let snapshot = """
        (() => {
            const state = window.__sndKrispRecaptchaProbe;
            if (!state) return null;
            const resources = state.resources.slice(0, 16);
            for (const entry of performance.getEntriesByType('resource')) {
                try {
                    const url = new URL(entry.name);
                    if (url.protocol !== 'https:' || ![
                        'www.google.com', 'recaptcha.google.com', 'www.gstatic.com'
                    ].includes(url.hostname) ||
                    !url.pathname.startsWith('/recaptcha/')) continue;
                    const item = {kind: 'performance', url: url.origin + url.pathname};
                    if (resources.length < 16 && !resources.some(
                        prior => prior.kind === item.kind && prior.url === item.url
                    )) resources.push(item);
                } catch (_) {}
            }
            return {loader: state.loader, ready: state.ready,
                execute: state.execute, resources};
        })();
        """
        guard let raw = try await webView.evaluateJavaScript(snapshot) as? [String: Any],
              let loader = raw["loader"] as? String,
              ["pending", "loaded", "error"].contains(loader),
              let ready = raw["ready"] as? String,
              ["unobserved", "unavailable", "ready", "error"].contains(ready),
              let execute = raw["execute"] as? String,
              ["unobserved", "unavailable", "pending", "resolved", "rejected", "error"]
                .contains(execute),
              let rawResources = raw["resources"] as? [[String: String]] else {
            throw NSError(domain: "SND", code: 409, userInfo: [
                NSLocalizedDescriptionKey: "Krisp challenge probe result unavailable"
            ])
        }
        let resources = (rawResources + krispRecaptchaSubframes).prefix(32)
            .compactMap { item -> [String: String]? in
                guard let kind = item["kind"], let url = item["url"] else { return nil }
                return GhostChallengeResourceDiagnostic.sanitizedRecaptchaProbeResource(
                    kind: kind, resourceURL: url
                )
            }
        return ["loader": loader, "ready": ready, "execute": execute,
                "resources": Array(resources)]
    }

    public func startKrispSignupWireDiagnostic() throws -> [String: Bool] {
        guard !krispSignupWireHookInstalled,
              !eventSessionId.isEmpty,
              webView.url == nil || webView.url?.absoluteString == "about:blank",
              KrispStageSignupWirePolicy.admitsInstallation(
                authorizedOrigins: authorizedNavigationOrigins,
                lockdown: scanLockdownRequired,
                challengeResourceProfile: challengeResourceProfile,
                captureInstalled: networkCaptureEnabled || captureEgressOrigin != nil
              ) else {
            throw NSError(domain: "SND", code: 409, userInfo: [
                NSLocalizedDescriptionKey: "Krisp wire diagnostic requires a fresh reviewed window"
            ])
        }
        let script = """
        (() => {
            const urls = new Set([
                'https://stage.api.krisp.ai/v2/auth/email/web-sign-up',
                'https://stage.api.krisp.ai/v2/auth/web-sign-up/enterprise/'
            ]);
            const exactURL = raw => {
                try { return new URL(raw, window.location.href).href; }
                catch (_) { return ''; }
            };
            const observe = (method, url, source, transportState, status) => {
                try {
                    if (String(method).toUpperCase() !== 'POST' || !urls.has(url)) return;
                    window.webkit.messageHandlers.sndRecordingBridge.postMessage({
                        action: 'krisp_signup_wire', method: 'POST', url,
                        source, transport_state: transportState, status
                    });
                } catch (_) {
                    // Diagnostics must never alter the site's request behavior.
                }
            };
            const originalFetch = window.fetch;
            window.fetch = function(resource, init) {
                let url = '';
                let method = 'GET';
                let observed = false;
                try {
                    const rawURL = typeof resource === 'string' ? resource : resource?.url;
                    url = exactURL(rawURL);
                    method = init?.method || resource?.method || 'GET';
                    observed = String(method).toUpperCase() === 'POST' && urls.has(url);
                } catch (_) { observed = false; }
                if (!observed) {
                    return originalFetch.apply(this, arguments);
                }
                observe(method, url, 'fetch', 'started', 0);
                let pending;
                try { pending = originalFetch.apply(this, arguments); }
                catch (error) {
                    observe(method, url, 'fetch', 'transport_error', 0);
                    throw error;
                }
                return Promise.resolve(pending).then(
                    response => {
                        observe(method, url, 'fetch',
                            response.status >= 100 ? 'response' : 'opaque_response',
                            response.status >= 100 ? response.status : 0);
                        return response;
                    },
                    error => {
                        observe(method, url, 'fetch', 'transport_error', 0);
                        throw error;
                    }
                );
            };
            const originalOpen = XMLHttpRequest.prototype.open;
            const originalSend = XMLHttpRequest.prototype.send;
            XMLHttpRequest.prototype.open = function(method, rawURL) {
                try {
                    this._sndKrispSignupWire = {
                        method: String(method).toUpperCase(), url: exactURL(rawURL)
                    };
                } catch (_) { this._sndKrispSignupWire = null; }
                return originalOpen.apply(this, arguments);
            };
            XMLHttpRequest.prototype.send = function() {
                const target = this._sndKrispSignupWire;
                if (!target || target.method !== 'POST' || !urls.has(target.url)) {
                    return originalSend.apply(this, arguments);
                }
                let observed = false;
                const finish = (state, status) => {
                    if (observed) return;
                    observed = true;
                    observe('POST', target.url, 'xhr', state, status);
                };
                try {
                    this.addEventListener('abort', () => finish('aborted', 0), {once: true});
                    this.addEventListener('error', () => finish('transport_error', 0), {once: true});
                    this.addEventListener('loadend', () => {
                        const status = Number.isInteger(this.status) ? this.status : 0;
                        finish(status >= 100 ? 'response' : 'transport_error', status);
                    }, {once: true});
                } catch (_) {
                    // Observation setup cannot block the original send.
                }
                observe('POST', target.url, 'xhr', 'started', 0);
                try { return originalSend.apply(this, arguments); }
                catch (error) {
                    finish('transport_error', 0);
                    throw error;
                }
            };
        })();
        """
        webView.configuration.userContentController.addUserScript(
            WKUserScript(source: script, injectionTime: .atDocumentStart,
                         forMainFrameOnly: true)
        )
        krispSignupWireHookInstalled = true
        krispSignupWireEnabled = true
        return ["hook_ready": true]
    }

    public func krispSignupWireSnapshot() -> [String: Any] {
        krispSignupWireEnabled = false
        return [
            "hook_ready": krispSignupWireHookInstalled,
            "observation_state": krispSignupWireEvents.isEmpty
                ? "not_observed" : "page_api_observed",
            "events": krispSignupWireEvents,
        ]
    }

    public func interactionControlSnapshot() async throws -> [[String: Any]] {
        let js = """
        (() => {
            const MAX_SCANNED = 4096;
            const MAX_CONTROLS = 256;
            const MAX_LOCATOR_DEPTH = 12;
            const allowedRoles = new Set([
                'button', 'checkbox', 'combobox', 'link', 'menuitem',
                'option', 'radio', 'searchbox', 'switch', 'tab', 'textbox'
            ]);
            const semanticTags = new Set([
                'a', 'button', 'input', 'option', 'select', 'summary', 'textarea'
            ]);
            const selector = [
                'a[href]', 'button', 'input:not([type="hidden"])',
                'select', 'textarea', 'summary',
                '[role="button"]', '[role="checkbox"]', '[role="combobox"]',
                '[role="link"]', '[role="menuitem"]', '[role="option"]',
                '[role="radio"]', '[role="searchbox"]', '[role="switch"]',
                '[role="tab"]', '[role="textbox"]', '[contenteditable="true"]'
            ].join(',');

            function structuralLocator(element) {
                const reversed = [];
                let current = element;
                while (current && current.nodeType === Node.ELEMENT_NODE
                       && reversed.length < MAX_LOCATOR_DEPTH) {
                    let siblingIndex = 1;
                    let sibling = current.previousElementSibling;
                    while (sibling) {
                        siblingIndex += 1;
                        sibling = sibling.previousElementSibling;
                    }
                    reversed.push({
                        tag: String(current.tagName || 'div').toLowerCase().slice(0, 32),
                        sibling_index: Math.min(siblingIndex, 4096)
                    });
                    if (current === document.documentElement) {
                        current = null;
                        break;
                    }
                    current = current.parentElement;
                }
                return {
                    segments: reversed.reverse(),
                    truncated: current !== null
                };
            }

            function isVisible(element) {
                const style = window.getComputedStyle(element);
                const rect = element.getBoundingClientRect();
                return style.display !== 'none'
                    && style.visibility !== 'hidden'
                    && style.opacity !== '0'
                    && rect.width > 0 && rect.height > 0;
            }

            function destinationKind(raw) {
                if (!raw) return 'none';
                try {
                    const parsed = new URL(raw, document.baseURI);
                    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
                        return 'non_http';
                    }
                    return parsed.origin === window.location.origin
                        ? 'same_origin' : 'external_origin';
                } catch (_) {
                    return 'invalid';
                }
            }

            function formMethodClass(form) {
                if (!form) return 'none';
                const elements = Array.from(form.elements || []).slice(0, 128);
                const override = elements.find(element =>
                    String(element.name || '').toLowerCase() === '_method'
                );
                const overrideValue = String(override && override.value || '').toLowerCase();
                if (['delete', 'patch', 'put'].includes(overrideValue)) {
                    return 'destructive_override';
                }
                const method = String(form.method || 'get').toLowerCase();
                if (method === 'get' || method === 'post') return method;
                return 'unknown';
            }

            function sensitiveForm(form) {
                if (!form) return false;
                return Array.from(form.elements || []).slice(0, 128).some(element => {
                    const type = String(element.type || '').toLowerCase();
                    const autocomplete = String(
                        element.autocomplete || ''
                    ).toLowerCase();
                    return type === 'file' || type === 'password'
                        || autocomplete.startsWith('cc-')
                        || autocomplete === 'one-time-code';
                });
            }

            const controls = [];
            const nodes = document.querySelectorAll(selector);
            const scanCount = Math.min(nodes.length, MAX_SCANNED);
            for (let index = 0; index < scanCount; index += 1) {
                if (controls.length >= MAX_CONTROLS) break;
                const element = nodes[index];
                const rawTag = String(element.tagName || '').toLowerCase();
                const tag = semanticTags.has(rawTag) ? rawTag : 'other';
                const rawRole = String(element.getAttribute('role') || '').toLowerCase();
                const role = allowedRoles.has(rawRole) ? rawRole : '';
                const inputType = rawTag === 'input'
                    ? String(element.type || 'text').toLowerCase() : '';
                const form = element.form || element.closest('form');
                const isSubmitter = (
                    rawTag === 'button'
                    && String(element.type || 'submit').toLowerCase() === 'submit'
                ) || (
                    rawTag === 'input'
                    && ['image', 'submit'].includes(inputType)
                );
                const rawDestination = rawTag === 'a'
                    ? element.getAttribute('href')
                    : (form ? form.getAttribute('action') || document.URL : null);
                const locator = structuralLocator(element);
                controls.push({
                    tag: tag,
                    role: role,
                    input_type: inputType,
                    form_method: formMethodClass(form),
                    destination: destinationKind(rawDestination),
                    destination_identity: (() => {
                        try {
                            const parsed = new URL(rawDestination, document.baseURI);
                            return parsed.origin === window.location.origin
                                ? parsed.href : '';
                        } catch (_) {
                            return '';
                        }
                    })(),
                    locator: locator.segments,
                    locator_truncated: locator.truncated,
                    visible: isVisible(element),
                    disabled: Boolean(element.disabled)
                        || element.getAttribute('aria-disabled') === 'true',
                    content_editable: element.isContentEditable === true,
                    aria_expanded: element.getAttribute('aria-expanded') === 'true',
                    aria_haspopup: Boolean(element.getAttribute('aria-haspopup'))
                        && element.getAttribute('aria-haspopup') !== 'false',
                    sensitive_form: sensitiveForm(form),
                    download: rawTag === 'a' && element.hasAttribute('download'),
                    scripted_handler: element.hasAttribute('onclick'),
                    submitter: isSubmitter
                });
            }
            return controls;
        })();
        """
        let value = try await webView.evaluateJavaScript(js)
        return redactedInteractionControls(
            value as? [[String: Any]] ?? [],
            relativeTo: webView.url
        )
    }

    public func inspectInteractionResponse(
        html: String,
        baseURL: String
    ) async throws -> [String: Any] {
        guard html.utf8.count <= 2 * 1024 * 1024,
              let parsedBaseURL = URL(string: baseURL),
              CaptureOrigin(url: parsedBaseURL) != nil else {
            throw NSError(
                domain: "SND",
                code: 400,
                userInfo: [
                    NSLocalizedDescriptionKey:
                        "Interaction response observation input is invalid"
                ]
            )
        }
        let script = """
        const source = args.html;
        const baseURL = args.baseURL;
        const MAX_SCANNED = 4096;
        const MAX_CONTROLS = 256;
        const MAX_LOCATOR_DEPTH = 12;
        const allowedRoles = new Set([
            'button', 'checkbox', 'combobox', 'link', 'menuitem',
            'option', 'radio', 'searchbox', 'switch', 'tab', 'textbox'
        ]);
        const semanticTags = new Set([
            'a', 'button', 'input', 'option', 'select', 'summary', 'textarea'
        ]);
        const selector = [
            'a[href]', 'button', 'input:not([type="hidden"])',
            'select', 'textarea', 'summary',
            '[role="button"]', '[role="checkbox"]', '[role="combobox"]',
            '[role="link"]', '[role="menuitem"]', '[role="option"]',
            '[role="radio"]', '[role="searchbox"]', '[role="switch"]',
            '[role="tab"]', '[role="textbox"]', '[contenteditable="true"]'
        ].join(',');

        if (typeof source !== 'string' || source.length > 2097152) {
            throw new Error('interaction response exceeds observation limit');
        }
        const parsedBase = new URL(baseURL);
        if (!['http:', 'https:'].includes(parsedBase.protocol)) {
            throw new Error('interaction response base URL is invalid');
        }
        const observed = new DOMParser().parseFromString(source, 'text/html');
        const baseElement = observed.querySelector('base[href]');
        let effectiveBase = parsedBase;
        if (baseElement) {
            try {
                effectiveBase = new URL(
                    baseElement.getAttribute('href'),
                    parsedBase.href
                );
            } catch (_) {
                effectiveBase = parsedBase;
            }
        }

        function structuralLocator(element) {
            const reversed = [];
            let current = element;
            while (current && current.nodeType === Node.ELEMENT_NODE
                   && reversed.length < MAX_LOCATOR_DEPTH) {
                let siblingIndex = 1;
                let sibling = current.previousElementSibling;
                while (sibling) {
                    siblingIndex += 1;
                    sibling = sibling.previousElementSibling;
                }
                reversed.push({
                    tag: String(current.tagName || 'div').toLowerCase().slice(0, 32),
                    sibling_index: Math.min(siblingIndex, 4096)
                });
                if (current === observed.documentElement) {
                    current = null;
                    break;
                }
                current = current.parentElement;
            }
            return {
                segments: reversed.reverse(),
                truncated: current !== null
            };
        }

        function isStructurallyVisible(element) {
            if (element.hidden || element.getAttribute('aria-hidden') === 'true') {
                return false;
            }
            const style = String(element.getAttribute('style') || '')
                .toLowerCase().replaceAll(/\\s+/g, '');
            return !style.includes('display:none')
                && !style.includes('visibility:hidden')
                && !style.includes('opacity:0');
        }

        function destinationKind(raw) {
            if (!raw) return 'none';
            try {
                const parsed = new URL(raw, effectiveBase.href);
                if (!['http:', 'https:'].includes(parsed.protocol)) {
                    return 'non_http';
                }
                return parsed.origin === parsedBase.origin
                    ? 'same_origin' : 'external_origin';
            } catch (_) {
                return 'invalid';
            }
        }

        function formMethodClass(form) {
            if (!form) return 'none';
            const elements = Array.from(form.elements || []).slice(0, 128);
            const override = elements.find(element =>
                String(element.name || '').toLowerCase() === '_method'
            );
            const overrideValue = String(override && override.value || '').toLowerCase();
            if (['delete', 'patch', 'put'].includes(overrideValue)) {
                return 'destructive_override';
            }
            const method = String(form.method || 'get').toLowerCase();
            if (method === 'get' || method === 'post') return method;
            return 'unknown';
        }

        function sensitiveForm(form) {
            if (!form) return false;
            return Array.from(form.elements || []).slice(0, 128).some(element => {
                const type = String(element.type || '').toLowerCase();
                const autocomplete = String(
                    element.autocomplete || ''
                ).toLowerCase();
                return type === 'file' || type === 'password'
                    || autocomplete.startsWith('cc-')
                    || autocomplete === 'one-time-code';
            });
        }

        const controls = [];
        const nodes = observed.querySelectorAll(selector);
        const scanCount = Math.min(nodes.length, MAX_SCANNED);
        for (let index = 0; index < scanCount; index += 1) {
            if (controls.length >= MAX_CONTROLS) break;
            const element = nodes[index];
            const rawTag = String(element.tagName || '').toLowerCase();
            const tag = semanticTags.has(rawTag) ? rawTag : 'other';
            const rawRole = String(element.getAttribute('role') || '').toLowerCase();
            const role = allowedRoles.has(rawRole) ? rawRole : '';
            const inputType = rawTag === 'input'
                ? String(element.type || 'text').toLowerCase() : '';
            const form = element.form || element.closest('form');
            const isSubmitter = (
                rawTag === 'button'
                && String(element.type || 'submit').toLowerCase() === 'submit'
            ) || (
                rawTag === 'input'
                && ['image', 'submit'].includes(inputType)
            );
            const rawDestination = rawTag === 'a'
                ? element.getAttribute('href')
                : (form ? form.getAttribute('action') || baseURL : null);
            const locator = structuralLocator(element);
            controls.push({
                tag: tag,
                role: role,
                input_type: inputType,
                form_method: formMethodClass(form),
                destination: destinationKind(rawDestination),
                destination_identity: (() => {
                    try {
                        const parsed = new URL(rawDestination, effectiveBase.href);
                        return parsed.origin === parsedBase.origin
                            ? parsed.href : '';
                    } catch (_) {
                        return '';
                    }
                })(),
                locator: locator.segments,
                locator_truncated: locator.truncated,
                visible: isStructurallyVisible(element),
                disabled: Boolean(element.disabled)
                    || element.getAttribute('aria-disabled') === 'true',
                content_editable: element.isContentEditable === true,
                aria_expanded: element.getAttribute('aria-expanded') === 'true',
                aria_haspopup: Boolean(element.getAttribute('aria-haspopup'))
                    && element.getAttribute('aria-haspopup') !== 'false',
                sensitive_form: sensitiveForm(form),
                download: rawTag === 'a' && element.hasAttribute('download'),
                scripted_handler: element.hasAttribute('onclick'),
                submitter: isSubmitter
            });
        }
        return {
            base_url: parsedBase.href,
            controls: controls,
            scanned_nodes: scanCount,
            controls_truncated: nodes.length > controls.length
        };
        """
        let value = try await callAsyncJavaScript(
            script,
            arguments: [
                "args": [
                    "html": html,
                    "baseURL": baseURL,
                ]
            ],
            in: .defaultClient
        )
        guard var result = value as? [String: Any] else {
            throw NSError(
                domain: "SND",
                code: 500,
                userInfo: [
                    NSLocalizedDescriptionKey:
                        "Interaction response observation returned no result"
                ]
            )
        }
        if let controls = result["controls"] as? [[String: Any]] {
            result["controls"] = redactedInteractionControls(
                controls,
                relativeTo: parsedBaseURL
            )
        }
        return result
    }

    public func resolveInteractionResponseNavigation(
        html: String,
        baseURL: String,
        locator: [[String: Any]]
    ) async throws -> [String: Any] {
        guard locator.count >= 1, locator.count <= 12 else {
            throw NSError(
                domain: "SND",
                code: 400,
                userInfo: [
                    NSLocalizedDescriptionKey:
                        "Interaction response locator is invalid"
                ]
            )
        }
        let observation = try await inspectInteractionResponse(
            html: html,
            baseURL: baseURL
        )
        guard observation["controls_truncated"] as? Bool == false else {
            throw NSError(
                domain: "SND",
                code: 409,
                userInfo: [
                    NSLocalizedDescriptionKey:
                        "Interaction response control catalog is incomplete"
                ]
            )
        }
        let script = """
        const source = args.html;
        const baseURL = args.baseURL;
        const path = args.locator;
        if (typeof source !== 'string' || source.length > 2097152
            || !Array.isArray(path) || path.length < 1 || path.length > 12) {
            throw new Error('interaction response resolution input is invalid');
        }
        const parsedBase = new URL(baseURL);
        if (!['http:', 'https:'].includes(parsedBase.protocol)) {
            throw new Error('interaction response base URL is invalid');
        }
        const observed = new DOMParser().parseFromString(source, 'text/html');
        const baseElement = observed.querySelector('base[href]');
        let effectiveBase = parsedBase;
        if (baseElement) {
            try {
                effectiveBase = new URL(
                    baseElement.getAttribute('href'),
                    parsedBase.href
                );
            } catch (_) {
                effectiveBase = parsedBase;
            }
        }

        function siblingIndex(element) {
            let index = 1;
            let sibling = element.previousElementSibling;
            while (sibling) {
                index += 1;
                sibling = sibling.previousElementSibling;
            }
            return index;
        }

        let element = observed.documentElement;
        for (let depth = 0; depth < path.length; depth += 1) {
            const segment = path[depth];
            if (!segment || typeof segment.tag !== 'string'
                || !Number.isInteger(segment.sibling_index)
                || segment.sibling_index < 1
                || segment.sibling_index > 4096) {
                throw new Error('structural locator segment is invalid');
            }
            if (depth > 0) {
                element = element && element.children
                    ? element.children[segment.sibling_index - 1]
                    : null;
            }
            if (!element
                || String(element.tagName || '').toLowerCase() !== segment.tag
                || siblingIndex(element) !== segment.sibling_index) {
                throw new Error('structural locator no longer resolves');
            }
        }

        if (String(element.tagName || '').toLowerCase() !== 'a') {
            throw new Error('resolved control is not a navigation anchor');
        }
        const rawHref = element.getAttribute('href');
        if (!rawHref) {
            throw new Error('resolved navigation has no destination');
        }
        const destination = new URL(rawHref, effectiveBase.href);
        if (!['http:', 'https:'].includes(destination.protocol)
            || destination.origin !== parsedBase.origin) {
            throw new Error(
                'resolved navigation destination is not same-origin HTTP'
            );
        }
        return {
            base_url: parsedBase.href,
            destination_url: destination.href,
            locator: path
        };
        """
        let resolvedValue = try await callAsyncJavaScript(
            script,
            arguments: [
                "args": [
                    "html": html,
                    "baseURL": baseURL,
                    "locator": locator,
                ]
            ],
            in: .defaultClient
        )
        guard var resolved = resolvedValue as? [String: Any],
              let controls = observation["controls"] as? [[String: Any]],
              let scannedNodes = observation["scanned_nodes"] as? Int else {
            throw NSError(
                domain: "SND",
                code: 500,
                userInfo: [
                    NSLocalizedDescriptionKey:
                        "Interaction response resolution returned no result"
                ]
            )
        }
        resolved["controls"] = controls
        resolved["scanned_nodes"] = scannedNodes
        resolved["controls_truncated"] = false
        return resolved
    }

    public func resolveInteractionNavigation(
        locator: [[String: Any]]
    ) async throws -> [String: Any] {
        let js = """
        return (() => {
            const path = locator;
            const MAX_LOCATOR_DEPTH = 12;
            const allowedRoles = new Set([
                'button', 'checkbox', 'combobox', 'link', 'menuitem',
                'option', 'radio', 'searchbox', 'switch', 'tab', 'textbox'
            ]);
            const semanticTags = new Set([
                'a', 'button', 'input', 'option', 'select', 'summary', 'textarea'
            ]);
            if (!Array.isArray(path)
                || path.length < 1
                || path.length > MAX_LOCATOR_DEPTH) {
                throw new Error('structural locator is invalid');
            }

            function siblingIndex(element) {
                let index = 1;
                let sibling = element.previousElementSibling;
                while (sibling) {
                    index += 1;
                    sibling = sibling.previousElementSibling;
                }
                return index;
            }

            let element = document.documentElement;
            for (let depth = 0; depth < path.length; depth += 1) {
                const segment = path[depth];
                if (!segment
                    || typeof segment.tag !== 'string'
                    || !Number.isInteger(segment.sibling_index)
                    || segment.sibling_index < 1
                    || segment.sibling_index > 4096) {
                    throw new Error('structural locator segment is invalid');
                }
                if (depth > 0) {
                    element = element && element.children
                        ? element.children[segment.sibling_index - 1]
                        : null;
                }
                if (!element
                    || String(element.tagName || '').toLowerCase() !== segment.tag
                    || siblingIndex(element) !== segment.sibling_index) {
                    throw new Error('structural locator no longer resolves');
                }
            }

            const rawTag = String(element.tagName || '').toLowerCase();
            if (rawTag !== 'a') {
                throw new Error('resolved control is not a navigation anchor');
            }
            const rawHref = element.getAttribute('href');
            if (!rawHref) {
                throw new Error('resolved navigation has no destination');
            }
            const destination = new URL(rawHref, document.baseURI);
            if (!['http:', 'https:'].includes(destination.protocol)
                || destination.origin !== window.location.origin) {
                throw new Error('resolved navigation destination is not same-origin HTTP');
            }

            const style = window.getComputedStyle(element);
            const rect = element.getBoundingClientRect();
            const visible = style.display !== 'none'
                && style.visibility !== 'hidden'
                && style.opacity !== '0'
                && rect.width > 0 && rect.height > 0;
            const rawRole = String(element.getAttribute('role') || '').toLowerCase();
            const role = allowedRoles.has(rawRole) ? rawRole : '';
            const tag = semanticTags.has(rawTag) ? rawTag : 'other';
            const control = {
                tag: tag,
                role: role,
                input_type: '',
                form_method: 'none',
                destination: 'same_origin',
                destination_identity: destination.href,
                locator: path,
                locator_truncated: false,
                visible: visible,
                disabled: Boolean(element.disabled)
                    || element.getAttribute('aria-disabled') === 'true',
                content_editable: element.isContentEditable === true,
                aria_expanded: element.getAttribute('aria-expanded') === 'true',
                aria_haspopup: Boolean(element.getAttribute('aria-haspopup'))
                    && element.getAttribute('aria-haspopup') !== 'false',
                sensitive_form: false,
                download: element.hasAttribute('download'),
                scripted_handler: element.hasAttribute('onclick'),
                submitter: false
            };
            return JSON.stringify({
                current_url: window.location.href,
                destination_url: destination.href,
                control: control
            });
        })()
        """
        let value = try await callAsyncJavaScript(
            js,
            arguments: ["locator": locator],
            in: .defaultClient
        )
        guard let serializedValue = value as? String,
              let normalizedData = serializedValue.data(using: .utf8),
              let normalizedValue = try? JSONSerialization.jsonObject(
                with: normalizedData
              ),
              var resolved = normalizedValue as? [String: Any] else {
            throw NSError(
                domain: "SND",
                code: 409,
                userInfo: [
                    NSLocalizedDescriptionKey:
                        "structural navigation returned an invalid payload"
                ]
            )
        }
        guard let currentURL = resolved["current_url"] as? String,
              let parsedCurrentURL = URL(string: currentURL) else {
            throw NSError(
                domain: "SND",
                code: 409,
                userInfo: [
                    NSLocalizedDescriptionKey:
                        "structural navigation returned an invalid current URL"
                ]
            )
        }
        guard let control = resolved["control"] as? [String: Any],
              let redactedControl = redactedInteractionControls(
                [control],
                relativeTo: parsedCurrentURL
              ).first else {
            throw NSError(
                domain: "SND",
                code: 409,
                userInfo: [
                    NSLocalizedDescriptionKey:
                        "structural navigation returned an invalid control"
                ]
            )
        }
        resolved["control"] = redactedControl
        if let destinationRef = redactedControl["destination_ref"] as? String,
           let witness = ownedCreationWitness(
            destinationRef: destinationRef
           ) {
            resolved["owned_creation_witness"] = witness
        }
        return resolved
    }
    
    public func userContentController(_ userContentController: WKUserContentController, didReceive message: WKScriptMessage) {
        if message.name == "sndNativeRenderDiagnostic" {
            let frame = message.frameInfo.securityOrigin
            guard scanLockdownRequired, authorizedNavigationOrigins.count == 1,
                  message.frameInfo.isMainFrame, let pageURL = webView.url,
                  GhostNativeResourceManifest.canonicalPageURLOrigin(pageURL.absoluteString)
                    == authorizedNavigationOrigins.first,
                  GhostCaptureOrigin.admitsBridgeFrame(
                    pageURL: pageURL, frameScheme: frame.protocol,
                    frameHost: frame.host, framePort: frame.port
                  ),
                  let event = GhostNativeRenderDiagnostic.sanitizedEvent(
                    message.body, expectedPageURL: pageURL.absoluteString
                  ) else { return }
            let eventLimit = event["kind"] == "resource"
                ? GhostNativeRenderDiagnostic.maximumResourceEvents
                : GhostNativeRenderDiagnostic.maximumRuntimeErrors
            let eventCount = nativeRenderDiagnosticEvents.filter { $0["kind"] == event["kind"] }.count
            guard eventCount < eventLimit else {
                nativeRenderDiagnosticLimitReached = true
                return
            }
            nativeRenderDiagnosticEvents.append(event)
            if eventCount + 1 == eventLimit {
                nativeRenderDiagnosticLimitReached = true
            }
            return
        }
        if message.name == "sndChallengeResourceDiagnostic" {
            guard challengeResourceDiagnosticCount < 32,
                  let body = message.body as? [String: String],
                  let event = body["event"], let resourceURL = body["url"],
                  let sanitized = GhostChallengeResourceDiagnostic.sanitizedScriptEventURL(
                    pageURL: webView.url,
                    frameScheme: message.frameInfo.securityOrigin.protocol,
                    frameHost: message.frameInfo.securityOrigin.host,
                    framePort: message.frameInfo.securityOrigin.port,
                    isMainFrame: message.frameInfo.isMainFrame,
                    profile: challengeResourceProfile,
                    event: event, resourceURL: resourceURL
                  ) else { return }
            challengeResourceDiagnosticCount += 1
            NSLog(
                "[SND] challenge script %@ session=%@ url=%@",
                event, eventSessionId, sanitized
            )
            return
        }
        guard message.name == "sndRecordingBridge" else { return }
        // The capture scripts run in subframes; only the current page's origin
        // may report their activity through the native bridge.
        let frameOrigin = message.frameInfo.securityOrigin
        guard GhostCaptureOrigin.admitsBridgeFrame(
            pageURL: webView.url,
            frameScheme: frameOrigin.protocol,
            frameHost: frameOrigin.host,
            framePort: frameOrigin.port
        ) else { return }
        if let dict = message.body as? [String: Any] {
            if dict["action"] as? String == "krisp_signup_wire" {
                guard krispSignupWireEnabled,
                      message.frameInfo.isMainFrame,
                      krispSignupWireEvents.count < 8,
                      KrispStageSignupWirePolicy.admitsInstallation(
                        authorizedOrigins: authorizedNavigationOrigins,
                        lockdown: scanLockdownRequired,
                        challengeResourceProfile: challengeResourceProfile,
                        captureInstalled: networkCaptureEnabled || captureEgressOrigin != nil
                      ),
                      let method = dict["method"] as? String,
                      let url = dict["url"] as? String,
                      let source = dict["source"] as? String,
                      let state = dict["transport_state"] as? String,
                      let status = dict["status"] as? Int,
                      let event = KrispStageSignupWirePolicy.sanitizedEvent(
                        method: method, url: url, source: source,
                        transportState: state, status: status
                      ) else { return }
                krispSignupWireEvents.append(event)
                return
            }
            // Forward back to python backend
            DriverBridgeClient.shared.sendSpontaneousEvent(
                event: "recorded_action",
                payload: ["session_id": eventSessionId, "action": dict]
            )
        }
    }
}
