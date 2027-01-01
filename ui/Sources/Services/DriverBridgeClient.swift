import CryptoKit
import Foundation
import Combine
import AppKit
import WebKit

enum DriverCommandPersona {
    static func identifier(for command: String, args: [String: Any]) -> String? {
        switch command {
        case "click", "fill", "wait_for", "extract", "screenshot", "get_cookies",
             "scroll_into_view",
             "persona_session_binding":
            return args["persona"] as? String
        default:
            return nil
        }
    }
}

enum PendingWindowClosePolicy {
    static func admits(
        pendingWindowId: String, sessionId: String, windowSessionId: String,
        isPending: Bool, isDefaultWindow: Bool,
        registeredWindow: AnyObject?, sessionWindow: AnyObject?
    ) -> Bool {
        guard pendingWindowId.count == 32,
              pendingWindowId.allSatisfy({ "0123456789abcdef".contains($0) }),
              !sessionId.isEmpty, sessionId.count <= 512,
              sessionId.unicodeScalars.allSatisfy({ $0.value >= 32 && $0.value != 127 }),
              windowSessionId == sessionId,
              isPending, !isDefaultWindow,
              let registeredWindow, let sessionWindow else {
            return false
        }
        return registeredWindow === sessionWindow
    }
}

enum RetainedWindowClosePolicy {
    static func admits(
        personaId: String, sessionId: String, windowSessionId: String,
        isPending: Bool, isDefaultWindow: Bool,
        registeredWindow: AnyObject?, sessionWindow: AnyObject?
    ) -> Bool {
        guard personaId.count == 32,
              personaId.allSatisfy({ "0123456789abcdef".contains($0) }),
              !sessionId.isEmpty, sessionId.count <= 512,
              sessionId.unicodeScalars.allSatisfy({ $0.value >= 32 && $0.value != 127 }),
              windowSessionId == sessionId,
              !isPending, !isDefaultWindow,
              let registeredWindow, let sessionWindow else {
            return false
        }
        return registeredWindow === sessionWindow
    }
}

enum BackgroundScrollSessionPolicy {
    static func admits(
        sessionId: String, windowSessionId: String,
        registeredWindow: AnyObject?, sessionWindow: AnyObject?,
        defaultWindow: AnyObject?
    ) -> Bool {
        guard !sessionId.isEmpty, sessionId.count <= 512,
              windowSessionId == sessionId,
              let registeredWindow, let sessionWindow else {
            return false
        }
        return registeredWindow === sessionWindow
            && registeredWindow !== defaultWindow
    }
}

func logToSnd(_ message: String) {
    print(message)
    SecureAppLog.append(message, dataDirectory: SentinelRuntimePaths.dataDirectory)
}

public class DriverBridgeClient: NSObject, ObservableObject, URLSessionWebSocketDelegate {
    public static let shared = DriverBridgeClient()
    
    private var webSocketTask: URLSessionWebSocketTask?
    private lazy var session: URLSession = {
        let configuration = URLSessionConfiguration.default
        return URLSession(configuration: configuration, delegate: self, delegateQueue: OperationQueue.main)
    }()
    private var isConnected = false
    
    // Command dispatch handling
    private var commandTask: Task<Void, Never>?
    
    // Open Ghost browser window
    private var currentBrowserWindowController: NSWindowController?
    
    // Registry of authenticated persona windows for BOLA testing
    public var personaWindows: [String: GhostBrowserWindow] = [:]

    // A role experiment can legitimately bind more than one isolated native
    // session to the same owned persona (for example, pre- and post-revocation
    // lower-role sessions). Keep those exact windows addressable without
    // changing the ordinary persona default used by capture and legacy replay.
    private var personaSessionWindows: [String: [String: GhostBrowserWindow]] = [:]
    private var pendingVerificationWindowIds: Set<String> = []
    
    private override init() {
        super.init()
        connect()
    }

    private static func readAPIToken() -> String? {
        let path = SentinelRuntimePaths.file("api_token")
        return try? String(contentsOf: path, encoding: .utf8)
            .trimmingCharacters(in: .whitespacesAndNewlines)
    }

    @MainActor
    public func bindOwnershipWitness(
        to window: GhostBrowserWindow,
        personaId: String
    ) {
        window.bindOwnershipWitness(
            personaId: personaId,
            apiToken: Self.readAPIToken()
        )
    }
    
    public func connect() {
        guard !isConnected else { return }
        logToSnd("[SND] connect() called")
        
        let url = SentinelRuntimeEndpoint.webSocketURL("/v1/driver/bridge")
        var request = URLRequest(url: url)
        if let token = Self.readAPIToken(), !token.isEmpty {
            request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        }
        webSocketTask = Self.makeWebSocketTask(with: request, session: session)
        webSocketTask?.resume()
        
        isConnected = true
        receiveMessage()
        logToSnd("[SND] WebSocket task resumed")
    }

    static func makeWebSocketTask(with request: URLRequest, session: URLSession) -> URLSessionWebSocketTask {
        let task = session.webSocketTask(with: request)
        // A maximum-size manifest still needs room for command framing and
        // JSON whitespace. Resource validation retains its own 1 MiB limit.
        task.maximumMessageSize = 2 * 1024 * 1024
        return task
    }
    
    public func disconnect() {
        webSocketTask?.cancel(with: .goingAway, reason: nil)
        isConnected = false
        logToSnd("[SND] disconnect() called")
    }
    
    public func urlSession(_ session: URLSession, webSocketTask: URLSessionWebSocketTask, didOpenWithProtocol protocol: String?) {
        logToSnd("[SND] WebSocket didOpenWithProtocol")
    }
    
    public func urlSession(_ session: URLSession, webSocketTask: URLSessionWebSocketTask, didCloseWith closeCode: URLSessionWebSocketTask.CloseCode, reason: Data?) {
        logToSnd("[SND] WebSocket didCloseWith code: \(closeCode.rawValue)")
    }
    
    private func receiveMessage() {
        webSocketTask?.receive { [weak self] result in
            guard let self = self else { return }
            
            switch result {
            case .failure(let error):
                logToSnd("[SND] WebSocket receive error: \(error)")
                BackendManager.shared.appendLogLine("[SND] WebSocket receive error: \(error)")
                self.isConnected = false
                DispatchQueue.main.asyncAfter(deadline: .now() + 2.0) {
                    self.connect()
                }
            case .success(let message):
                logToSnd("[SND] WebSocket received message")
                switch message {
                case .string(let text):
                    self.handleCommand(text)
                case .data(_):
                    break
                @unknown default:
                    break
                }
                self.receiveMessage()
            }
        }
    }
    
    private func handleCommand(_ jsonString: String) {
        guard let data = jsonString.data(using: .utf8),
              let dict = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let command = dict["command"] as? String,
              let reqId = dict["request_id"] as? String else {
            return
        }
        
        let args = dict["args"] as? [String: Any] ?? [:]
        let personaId = DriverCommandPersona.identifier(for: command, args: args)
        logToSnd("[SND] Handling command: \(command)")
        
        Task { @MainActor in
            do {
                var result: Any? = nil
                
                switch command {
                case "launch":
                    var launchArgs = args
                    launchArgs["session_id"] = dict["session_id"] as? String ?? ""
                    result = try await launchBrowser(args: launchArgs)
                case "navigate":
                    if let url = args["url"] as? String {
                        guard args["h1_research_username"] == nil
                            || args["h1_research_username"] is String else {
                            throw NSError(
                                domain: "SND", code: 400,
                                userInfo: [NSLocalizedDescriptionKey:
                                    "h1_research_username must be a string"]
                            )
                        }
                        result = try await navigate(
                            url: url,
                            personaId: args["persona"] as? String,
                            labCorrelationId: args["lab_correlation_id"] as? String,
                            h1ResearchUsername:
                                args["h1_research_username"] as? String
                        )
                    }
                case "click":
                    if let selector = args["selector"] as? [String: String] {
                        result = try await click(selector: selector, personaId: personaId)
                    }
                case "scroll_into_view":
                    guard let personaId,
                          let sessionId = dict["session_id"] as? String,
                          let selector = args["selector"] as? [String: String] else {
                        throw NSError(domain: "SND", code: 400, userInfo: [
                            NSLocalizedDescriptionKey:
                                "bound persona, native session, and selector are required"
                        ])
                    }
                    result = try await scrollIntoView(
                        selector: selector, personaId: personaId, sessionId: sessionId
                    )
                case "fill":
                    if let selector = args["selector"] as? [String: String],
                       let value = args["value"] as? String {
                        result = try await fill(selector: selector, value: value, personaId: personaId)
                    }
                case "wait_for":
                    if let selector = args["selector"] as? [String: String],
                       let timeoutS = args["timeout_s"] as? Double {
                        result = try await waitFor(selector: selector, timeoutS: timeoutS, personaId: personaId)
                    }
                case "extract":
                    if let selector = args["selector"] as? [String: String],
                       let mode = args["mode"] as? String {
                        result = try await extract(selector: selector, mode: mode, personaId: personaId)
                    }
                case "screenshot":
                    result = try await screenshot(personaId: personaId)
                case "current_url":
                    result = try await currentUrl(
                        personaId: args["persona"] as? String
                    )
                case "start_recording":
                    result = try await startRecording()
                case "restrict_origins":
                    guard let origins = args["origins"] as? [String],
                          !origins.isEmpty else {
                        throw NSError(
                            domain: "SND",
                            code: 400,
                            userInfo: [
                                NSLocalizedDescriptionKey:
                                    "origins must be a non-empty array"
                            ]
                        )
                    }
                    guard args["lockdown_mode"] == nil
                        || args["lockdown_mode"] is Bool else {
                        throw NSError(
                            domain: "SND", code: 400,
                            userInfo: [NSLocalizedDescriptionKey:
                                "lockdown_mode must be a boolean"]
                        )
                    }
                    guard args["challenge_resource_profile"] == nil
                        || args["challenge_resource_profile"] is String else {
                        throw NSError(
                            domain: "SND", code: 400,
                            userInfo: [NSLocalizedDescriptionKey:
                                "challenge_resource_profile must be a string"]
                        )
                    }
                    guard args["challenge_page_url"] == nil
                        || args["challenge_page_url"] is String else {
                        throw NSError(
                            domain: "SND", code: 400,
                            userInfo: [NSLocalizedDescriptionKey:
                                "challenge_page_url must be a string"]
                        )
                    }
                    guard (args["native_resource_manifest"] == nil
                        || args["native_resource_manifest"] is [String: Any]),
                          (args["native_resource_manifest_digest"] == nil
                        || args["native_resource_manifest_digest"] is String) else {
                        throw NSError(domain: "SND", code: 400, userInfo: [
                            NSLocalizedDescriptionKey: "Invalid native resource manifest arguments"
                        ])
                    }
                    try await getBrowser().restrictToOrigins(
                        origins,
                        lockdownMode: args["lockdown_mode"] as? Bool ?? false,
                        challengeResourceProfile:
                            args["challenge_resource_profile"] as? String,
                        challengePageURL: args["challenge_page_url"] as? String,
                        nativeResourceManifest: args["native_resource_manifest"] as? [String: Any],
                        nativeResourceManifestDigest: args["native_resource_manifest_digest"] as? String
                    )
                    result = "ok"
                case "start_network_capture":
                    guard let captureSessionId = args["capture_session"] as? String,
                          !captureSessionId.isEmpty,
                          let targetURL = args["target_url"] as? String,
                          !targetURL.isEmpty else {
                        throw NSError(
                            domain: "SND",
                            code: 400,
                            userInfo: [
                                NSLocalizedDescriptionKey:
                                    "capture_session and target_url are required"
                            ]
                        )
                    }
                    guard args["allow_websockets"] == nil
                        || args["allow_websockets"] is Bool else {
                        throw NSError(
                            domain: "SND", code: 400,
                            userInfo: [NSLocalizedDescriptionKey:
                                "allow_websockets must be a boolean"]
                        )
                    }
                    guard (args["expected_native_resource_manifest_digest"] == nil
                        || args["expected_native_resource_manifest_digest"] is String),
                          (args["expected_session_id"] == nil
                        || args["expected_session_id"] is String) else {
                        throw NSError(domain: "SND", code: 400, userInfo: [
                            NSLocalizedDescriptionKey: "Invalid capture resource binding arguments"
                        ])
                    }
                    result = try await startNetworkCapture(
                        personaId: args["persona"] as? String,
                        captureSessionId: captureSessionId,
                        targetURL: targetURL,
                        allowWebSockets: args["allow_websockets"] as? Bool ?? true,
                        expectedNativeResourceManifestDigest: args["expected_native_resource_manifest_digest"] as? String,
                        expectedSessionId: args["expected_session_id"] as? String
                    )
                case "stop_network_capture":
                    result = try await stopNetworkCapture(personaId: args["persona"] as? String)
                case "validate_persona_windows":
                    guard let personaIds = args["personas"] as? [String] else {
                        throw NSError(
                            domain: "SND",
                            code: 400,
                            userInfo: [
                                NSLocalizedDescriptionKey:
                                    "personas must be an array of persona identifiers"
                            ]
                        )
                    }
                    result = try validatePersonaWindows(personaIds: personaIds)
                case "persona_session_binding":
                    guard let personaId = args["persona"] as? String,
                          !personaId.isEmpty else {
                        throw NSError(
                            domain: "SND",
                            code: 400,
                            userInfo: [
                                NSLocalizedDescriptionKey:
                                    "persona is required"
                            ]
                        )
                    }
                    result = try await personaSessionBinding(personaId: personaId)
                case "script_resource_urls":
                    result = try await scriptResourceURLs(
                        personaId: args["persona"] as? String
                    )
                case "krisp_stage_signup_diagnostic":
                    result = try await getBrowser().krispStageSignupDiagnostic()
                case "h1_signup_page_diagnostic":
                    guard let pendingId = args["persona"] as? String,
                          let expectedOrigin = args["expected_origin"] as? String,
                          pendingVerificationWindowIds.contains(pendingId),
                          let browser = personaWindows[pendingId],
                          dict["session_id"] as? String == browser.eventSessionId,
                          !browser.eventSessionId.isEmpty else {
                        throw NSError(domain: "SND", code: 409, userInfo: [
                            NSLocalizedDescriptionKey:
                                "H1 signup diagnostic pending window binding changed"
                        ])
                    }
                    result = try await browser.h1SignupPageDiagnostic(
                        expectedOrigin: expectedOrigin
                    )
                case "h1_page_resource_snapshot":
                    let browser = try getBrowser()
                    guard let pageURL = args["page_url"] as? String,
                          dict["session_id"] as? String == browser.eventSessionId,
                          !browser.eventSessionId.isEmpty else {
                        throw NSError(domain: "SND", code: 409, userInfo: [
                            NSLocalizedDescriptionKey: "Native resource observation session changed"
                        ])
                    }
                    result = try await browser.h1PageResourceSnapshot(expectedPageURL: pageURL)
                case "h1_authenticated_page_resource_snapshot":
                    guard Set(args.keys) == ["persona", "expected_session_id",
                                             "expected_native_resource_manifest_digest", "page_url"],
                          let persona = args["persona"] as? String,
                          let sessionId = args["expected_session_id"] as? String,
                          let pageURL = args["page_url"] as? String,
                          args["expected_native_resource_manifest_digest"] is NSNull
                            || args["expected_native_resource_manifest_digest"] is String else {
                        throw NSError(domain: "SND", code: 400, userInfo: [
                            NSLocalizedDescriptionKey: "Invalid authenticated resource observation binding"
                        ])
                    }
                    result = try await authenticatedPageResourceSnapshot(
                        personaId: persona, expectedSessionId: sessionId,
                        expectedManifestDigest: args["expected_native_resource_manifest_digest"] as? String,
                        pageURL: pageURL
                    )
                case "h1_authenticated_resource_handoff":
                    guard Set(args.keys) == ["persona", "expected_session_id",
                                             "expected_native_resource_manifest_digest", "page_url",
                                             "native_resource_manifest", "native_resource_manifest_digest"],
                          let persona = args["persona"] as? String,
                          let sessionId = args["expected_session_id"] as? String,
                          let pageURL = args["page_url"] as? String,
                          let manifest = args["native_resource_manifest"] as? [String: Any],
                          let digest = args["native_resource_manifest_digest"] as? String,
                          args["expected_native_resource_manifest_digest"] is NSNull
                            || args["expected_native_resource_manifest_digest"] is String else {
                        throw NSError(domain: "SND", code: 400, userInfo: [
                            NSLocalizedDescriptionKey: "Invalid authenticated resource handoff binding"
                        ])
                    }
                    result = try await authenticatedResourceHandoff(
                        personaId: persona, expectedSessionId: sessionId,
                        expectedManifestDigest: args["expected_native_resource_manifest_digest"] as? String,
                        pageURL: pageURL, manifest: manifest, manifestDigest: digest
                    )
                case "h1_page_render_diagnostics":
                    guard let pageURL = args["page_url"] as? String,
                          let sessionId = dict["session_id"] as? String,
                          args["persona"] == nil || args["persona"] is String else {
                        throw NSError(domain: "SND", code: 409, userInfo: [
                            NSLocalizedDescriptionKey: "Native rendering diagnostic session changed"
                        ])
                    }
                    result = try await pageRenderDiagnostics(
                        personaId: args["persona"] as? String,
                        expectedSessionId: sessionId, pageURL: pageURL
                    )
                case "h1_signup_readiness_snapshot":
                    let browser = try getBrowser()
                    guard let pageURL = args["page_url"] as? String,
                          dict["session_id"] as? String == browser.eventSessionId,
                          !browser.eventSessionId.isEmpty else {
                        throw NSError(domain: "SND", code: 409, userInfo: [
                            NSLocalizedDescriptionKey:
                                "H1 signup readiness session changed"
                        ])
                    }
                    result = try await browser.h1SignupReadinessSnapshot(
                        expectedPageURL: pageURL
                    )
                case "krisp_stage_recaptcha_probe":
                    let browser = try getBrowser()
                    guard dict["session_id"] as? String == browser.eventSessionId,
                          let siteKey = args["site_key"] as? String else {
                        throw NSError(domain: "SND", code: 409, userInfo: [
                            NSLocalizedDescriptionKey: "Krisp challenge probe session changed"
                        ])
                    }
                    result = try await browser.krispStageRecaptchaProbe(siteKey: siteKey)
                case "start_krisp_signup_wire_diagnostic":
                    let browser = try getBrowser()
                    guard dict["session_id"] as? String == browser.eventSessionId else {
                        throw NSError(domain: "SND", code: 409, userInfo: [
                            NSLocalizedDescriptionKey: "Krisp wire session changed"
                        ])
                    }
                    result = try browser.startKrispSignupWireDiagnostic()
                case "krisp_signup_wire_snapshot":
                    let browser = try getBrowser()
                    guard dict["session_id"] as? String == browser.eventSessionId else {
                        throw NSError(domain: "SND", code: 409, userInfo: [
                            NSLocalizedDescriptionKey: "Krisp wire session changed"
                        ])
                    }
                    result = browser.krispSignupWireSnapshot()
                case "interaction_controls":
                    result = try await interactionControls(
                        personaId: args["persona"] as? String
                    )
                case "inspect_interaction_response":
                    guard let html = args["html"] as? String,
                          let baseURL = args["base_url"] as? String else {
                        throw NSError(
                            domain: "SND",
                            code: 400,
                            userInfo: [
                                NSLocalizedDescriptionKey:
                                    "html and base_url are required"
                            ]
                        )
                    }
                    result = try await inspectInteractionResponse(
                        personaId: args["persona"] as? String,
                        html: html,
                        baseURL: baseURL
                    )
                case "resolve_interaction_response_navigation":
                    guard let html = args["html"] as? String,
                          let baseURL = args["base_url"] as? String,
                          let locator = args["locator"] as? [[String: Any]] else {
                        throw NSError(
                            domain: "SND",
                            code: 400,
                            userInfo: [
                                NSLocalizedDescriptionKey:
                                    "html, base_url, and locator are required"
                            ]
                        )
                    }
                    result = try await resolveInteractionResponseNavigation(
                        personaId: args["persona"] as? String,
                        html: html,
                        baseURL: baseURL,
                        locator: locator
                    )
                case "resolve_interaction_navigation":
                    guard let locator = args["locator"] as? [[String: Any]] else {
                        throw NSError(
                            domain: "SND",
                            code: 400,
                            userInfo: [
                                NSLocalizedDescriptionKey:
                                    "locator must be a structural segment array"
                            ]
                        )
                    }
                    result = try await resolveInteractionNavigation(
                        personaId: args["persona"] as? String,
                        locator: locator
                    )
                case "wait_for_close":
                    result = try await waitForClose()
                case "retain_for_persona":
                    guard let personaId = args["persona_id"] as? String,
                          !personaId.isEmpty else {
                        throw NSError(
                            domain: "SND",
                            code: 400,
                            userInfo: [
                                NSLocalizedDescriptionKey:
                                    "persona_id is required"
                            ]
                        )
                    }
                    guard args["pending_verification"] == nil
                        || args["pending_verification"] is Bool else {
                        throw NSError(
                            domain: "SND", code: 400,
                            userInfo: [NSLocalizedDescriptionKey:
                                "pending_verification must be a boolean"]
                        )
                    }
                    result = try retainBrowser(
                        for: personaId,
                        pendingVerification: args["pending_verification"] as? Bool ?? false
                    )
                case "rekey_pending_window":
                    guard let pendingWindowId = args["pending_window_id"] as? String,
                          let personaId = args["persona_id"] as? String,
                          let sessionId = args["session_id"] as? String else {
                        throw NSError(
                            domain: "SND", code: 400,
                            userInfo: [NSLocalizedDescriptionKey:
                                "pending window, persona, and session are required"]
                        )
                    }
                    result = try rekeyPendingWindow(
                        pendingWindowId: pendingWindowId,
                        personaId: personaId,
                        sessionId: sessionId
                    )
                case "close_pending_window":
                    guard let pendingWindowId = args["pending_window_id"] as? String,
                          let sessionId = args["session_id"] as? String,
                          dict["session_id"] as? String == sessionId else {
                        throw NSError(
                            domain: "SND", code: 400,
                            userInfo: [NSLocalizedDescriptionKey:
                                "exact pending window and native session are required"]
                        )
                    }
                    result = try closePendingWindow(
                        pendingWindowId: pendingWindowId,
                        sessionId: sessionId
                    )
                case "close":
                    guard dict["session_id"] == nil
                        || (dict["session_id"] as? String)?.isEmpty == false else {
                        throw NSError(domain: "SND", code: 400, userInfo: [
                            NSLocalizedDescriptionKey: "close session_id must be a non-empty string"
                        ])
                    }
                    result = try await closeBrowser(expectedSessionId: dict["session_id"] as? String)
                case "close_retained_window":
                    guard let personaId = args["persona_id"] as? String,
                          let sessionId = args["session_id"] as? String,
                          dict["session_id"] as? String == sessionId else {
                        throw NSError(domain: "SND", code: 400, userInfo: [
                            NSLocalizedDescriptionKey: "exact retained persona and session are required"
                        ])
                    }
                    result = try closeRetainedWindow(personaId: personaId, sessionId: sessionId)
                case "get_cookies":
                    result = try await getCookies(personaId: personaId)
                case "replay":
                    await executeReplay(reqId: reqId, args: args)
                    // executeReplay handles sending its own response/error, so we return early
                    return
                case "session_replay":
                    guard let sessionId = args["session_id"] as? String,
                          !sessionId.isEmpty else {
                        throw NSError(
                            domain: "SND",
                            code: 400,
                            userInfo: [
                                NSLocalizedDescriptionKey:
                                    "session_id is required"
                            ]
                        )
                    }
                    await executeReplay(
                        reqId: reqId,
                        args: args,
                        requiredSessionId: sessionId
                    )
                    // executeReplay handles sending its own response/error.
                    return
                default:
                    throw NSError(domain: "SND", code: 400, userInfo: [NSLocalizedDescriptionKey: "Unknown command \(command)"])
                }
                
                self.sendResponse(reqId: reqId, result: result)
            } catch {
                self.sendError(reqId: reqId, error: error.localizedDescription)
            }
        }
    }
    
    private func sendResponse(reqId: String, result: Any?) {
        var dict: [String: Any] = ["request_id": reqId]
        if let res = result { dict["result"] = res }
        send(dict)
    }
    
    private func sendError(reqId: String, error: String) {
        send(["request_id": reqId, "error": error])
    }
    
    public func sendSpontaneousEvent(event: String, payload: [String: Any]) {
        var dict = payload
        dict["event"] = event
        send(dict)
    }
    
    private func send(_ dict: [String: Any]) {
        guard let data = try? JSONSerialization.data(withJSONObject: dict),
              let string = String(data: data, encoding: .utf8) else { return }
        
        webSocketTask?.send(.string(string)) { error in
            if let e = error {
                logToSnd("[SND] Send error: \(e)")
                BackendManager.shared.appendLogLine("[SND] Send error: \(e)")
            }
        }
    }
    
    // MARK: - Browser Operations
    
    @MainActor
    func launchBrowser(args: [String: Any]) async throws -> String {
        if currentBrowserWindowController != nil {
            try await closeBrowser()
        }
        
        let window = GhostBrowserWindow(
            contentRect: NSRect(x: 100, y: 100, width: 1024, height: 768),
            styleMask: [.titled, .closable, .miniaturizable, .resizable],
            backing: .buffered,
            defer: false
        )
        let wc = NSWindowController(window: window)
        window.eventSessionId = args["session_id"] as? String ?? ""
        if SentinelBackgroundAutomation.enabled {
            window.orderBack(nil)
        } else {
            wc.showWindow(nil)
            window.makeKeyAndOrderFront(nil)
        }
        
        self.currentBrowserWindowController = wc
        return "ok"
    }
    
    @MainActor
    func getBrowser(personaId: String? = nil) throws -> GhostBrowserWindow {
        if let personaId {
            guard let personaWindow = personaWindows[personaId] else {
                throw NSError(
                    domain: "SND",
                    code: 404,
                    userInfo: [
                        NSLocalizedDescriptionKey:
                            "No authenticated window for persona '\(personaId)'"
                    ]
                )
            }
            return personaWindow
        }
        guard let wc = currentBrowserWindowController,
              let window = wc.window as? GhostBrowserWindow else {
            throw NSError(domain: "SND", code: 404, userInfo: [NSLocalizedDescriptionKey: "No active browser session"])
        }
        return window
    }
    
    @MainActor private func navigate(
        url: String, personaId: String? = nil,
        labCorrelationId: String? = nil,
        h1ResearchUsername: String? = nil
    ) async throws -> String {
        let b = try getBrowser(personaId: personaId)
        try await b.navigate(
            url: url, labCorrelationId: labCorrelationId,
            h1ResearchUsername: h1ResearchUsername
        )
        return "ok"
    }

    @MainActor
    func pageRenderDiagnostics(
        personaId: String? = nil, expectedSessionId: String, pageURL: String
    ) async throws -> [String: Any] {
        func boundBrowser() throws -> GhostBrowserWindow {
            let browser = try getBrowser(personaId: personaId)
            guard !expectedSessionId.isEmpty, browser.eventSessionId == expectedSessionId,
                  personaId == nil || personaSessionWindows[personaId!]?[expectedSessionId] === browser else {
                throw NSError(domain: "SND", code: 409, userInfo: [
                    NSLocalizedDescriptionKey: "Native rendering diagnostic session changed"
                ])
            }
            return browser
        }
        let browser = try boundBrowser()
        let result = try await browser.h1PageRenderDiagnostics(expectedPageURL: pageURL)
        guard try boundBrowser() === browser else {
            throw NSError(domain: "SND", code: 409, userInfo: [
                NSLocalizedDescriptionKey: "Native rendering diagnostic session changed"
            ])
        }
        return result
    }

    @MainActor
    func authenticatedPageResourceSnapshot(
        personaId: String, expectedSessionId: String,
        expectedManifestDigest: String?, pageURL: String
    ) async throws -> [String: Any] {
        func checkedWindow() throws -> GhostBrowserWindow {
            guard Self.isLowerHexIdentifier(personaId),
                  !expectedSessionId.isEmpty, expectedSessionId.count <= 512,
                  expectedSessionId.unicodeScalars.allSatisfy({ $0.value >= 32 && $0.value != 127 }),
                  !pendingVerificationWindowIds.contains(personaId),
                  let window = personaWindows[personaId],
                  personaSessionWindows[personaId]?[expectedSessionId] === window,
                  window.eventSessionId == expectedSessionId,
                  currentBrowserWindowController?.window !== window,
                  window.nativeResourceManifestBinding["native_resource_manifest_digest"] as? String
                    == expectedManifestDigest else {
                throw NSError(domain: "SND", code: 409, userInfo: [
                    NSLocalizedDescriptionKey: "Authenticated resource observation session changed"
                ])
            }
            return window
        }
        let window = try checkedWindow()
        let snapshot = try await window.h1AuthenticatedPageResourceSnapshot(
            expectedPageURL: pageURL, expectedSessionId: expectedSessionId,
            expectedManifestDigest: expectedManifestDigest
        )
        guard try checkedWindow() === window else {
            throw NSError(domain: "SND", code: 409, userInfo: [
                NSLocalizedDescriptionKey: "Authenticated resource observation window changed"
            ])
        }
        return [
            "persona_id": personaId, "session_id": expectedSessionId,
            "native_resource_manifest_digest": expectedManifestDigest.map { $0 as Any } ?? NSNull(),
            "snapshot": snapshot,
        ]
    }
    
    @MainActor
    func authenticatedResourceHandoff(
        personaId: String, expectedSessionId: String, expectedManifestDigest: String?,
        pageURL: String, manifest: [String: Any], manifestDigest: String
    ) async throws -> [String: Any] {
        func checkedWindow() throws -> GhostBrowserWindow {
            guard Self.isLowerHexIdentifier(personaId),
                  !expectedSessionId.isEmpty, expectedSessionId.count <= 512,
                  expectedSessionId.unicodeScalars.allSatisfy({ $0.value >= 32 && $0.value != 127 }),
                  !pendingVerificationWindowIds.contains(personaId),
                  let window = personaWindows[personaId],
                  personaSessionWindows[personaId]?[expectedSessionId] === window,
                  window.eventSessionId == expectedSessionId,
                  currentBrowserWindowController?.window !== window,
                  window.nativeResourceManifestBinding["native_resource_manifest_digest"] as? String
                    == expectedManifestDigest else {
                throw NSError(domain: "SND", code: 409, userInfo: [
                    NSLocalizedDescriptionKey: "Authenticated resource handoff session changed"
                ])
            }
            return window
        }
        let window = try checkedWindow()
        try await window.h1AuthenticatedResourceHandoff(
            expectedPageURL: pageURL, expectedSessionId: expectedSessionId,
            expectedManifestDigest: expectedManifestDigest, manifestValue: manifest,
            manifestDigest: manifestDigest,
            validateRetainedBinding: {
                guard try checkedWindow() === window else {
                    throw NSError(domain: "SND", code: 409, userInfo: [
                        NSLocalizedDescriptionKey: "Authenticated resource handoff window changed"
                    ])
                }
            }
        )
        return [
            "persona_id": personaId, "session_id": expectedSessionId,
            "previous_native_resource_manifest_digest": expectedManifestDigest.map { $0 as Any } ?? NSNull(),
            "native_resource_manifest_digest": manifestDigest, "page_url": pageURL,
        ]
    }

    @MainActor private func click(selector: [String: String], personaId: String?) async throws -> String {
        let b = try getBrowser(personaId: personaId)
        try await b.click(selector: selector)
        return "ok"
    }

    @MainActor
    private func scrollIntoView(
        selector: [String: String], personaId: String, sessionId: String
    ) async throws -> String {
        guard SentinelBackgroundAutomation.enabled,
              let window = personaWindows[personaId],
              BackgroundScrollSessionPolicy.admits(
                  sessionId: sessionId,
                  windowSessionId: window.eventSessionId,
                  registeredWindow: window,
                  sessionWindow: personaSessionWindows[personaId]?[sessionId],
                  defaultWindow: currentBrowserWindowController?.window
              ) else {
            throw NSError(domain: "SND", code: 409, userInfo: [
                NSLocalizedDescriptionKey: "Background scroll native session changed"
            ])
        }
        let pageURL = try await window.currentUrl()
        try await window.scrollIntoView(selector: selector)
        let currentURL = try await window.currentUrl()
        guard personaWindows[personaId] === window,
              personaSessionWindows[personaId]?[sessionId] === window,
              window.eventSessionId == sessionId,
              currentURL == pageURL else {
            throw NSError(domain: "SND", code: 409, userInfo: [
                NSLocalizedDescriptionKey: "Background scroll native window changed"
            ])
        }
        return "ok"
    }
    
    @MainActor private func fill(selector: [String: String], value: String, personaId: String?) async throws -> String {
        let b = try getBrowser(personaId: personaId)
        try await b.fill(selector: selector, value: value)
        return "ok"
    }
    
    @MainActor private func waitFor(selector: [String: String], timeoutS: Double, personaId: String?) async throws -> String {
        let b = try getBrowser(personaId: personaId)
        try await b.waitFor(selector: selector, timeoutS: timeoutS)
        return "ok"
    }
    
    @MainActor private func extract(selector: [String: String], mode: String, personaId: String?) async throws -> String {
        let b = try getBrowser(personaId: personaId)
        return try await b.extract(selector: selector, mode: mode)
    }
    
    @MainActor private func screenshot(personaId: String?) async throws -> String {
        let b = try getBrowser(personaId: personaId)
        return try await b.screenshotBase64()
    }
    
    @MainActor private func currentUrl(personaId: String? = nil) async throws -> String {
        let b = try getBrowser(personaId: personaId)
        return try await b.currentUrl()
    }
    
    @MainActor private func startRecording() async throws -> String {
        let b = try getBrowser()
        try await b.startRecording()
        return "ok"
    }
    
    @MainActor
    private func startNetworkCapture(
        personaId: String? = nil,
        captureSessionId: String,
        targetURL: String,
        allowWebSockets: Bool = true,
        expectedNativeResourceManifestDigest: String? = nil,
        expectedSessionId: String? = nil
    ) async throws -> String {
        let b = try getBrowser(personaId: personaId)
        try await b.startNetworkCapture(
            personaId: personaId,
            captureSessionId: captureSessionId,
            targetURL: targetURL,
            allowWebSockets: allowWebSockets,
            expectedNativeResourceManifestDigest: expectedNativeResourceManifestDigest,
            expectedSessionId: expectedSessionId
        )
        return "ok"
    }

    @MainActor private func stopNetworkCapture(personaId: String? = nil) async throws -> String {
        let b = try getBrowser(personaId: personaId)
        try await b.stopNetworkCapture()
        return "ok"
    }

    @MainActor
    private func validatePersonaWindows(personaIds: [String]) throws -> String {
        guard !personaIds.isEmpty,
              Set(personaIds).count == personaIds.count,
              personaIds.allSatisfy({ !$0.isEmpty }) else {
            throw NSError(
                domain: "SND",
                code: 400,
                userInfo: [
                    NSLocalizedDescriptionKey:
                        "persona windows must contain distinct identifiers"
                ]
            )
        }
        let missing = personaIds.filter { personaWindows[$0] == nil }
        guard missing.isEmpty else {
            throw NSError(
                domain: "SND",
                code: 404,
                userInfo: [
                    NSLocalizedDescriptionKey:
                        "No registered window for persona '\(missing.joined(separator: ", "))'"
                ]
            )
        }
        return "ok"
    }

    @MainActor
    private func personaSessionBinding(personaId: String) async throws -> [String: Any] {
        let window = try getBrowser(personaId: personaId)
        let sessionId = window.eventSessionId
        guard !sessionId.isEmpty,
              personaSessionWindows[personaId]?[sessionId] === window else {
            throw NSError(
                domain: "SND",
                code: 409,
                userInfo: [
                    NSLocalizedDescriptionKey:
                        "persona window has no registered native session"
                ]
            )
        }
        let currentURL = try await window.currentUrl()
        guard !currentURL.isEmpty,
              personaWindows[personaId] === window,
              window.eventSessionId == sessionId,
              personaSessionWindows[personaId]?[sessionId] === window else {
            throw NSError(
                domain: "SND",
                code: 409,
                userInfo: [
                    NSLocalizedDescriptionKey:
                        "persona native session changed or has no current URL"
                ]
            )
        }
        var binding: [String: Any] = [
            "persona_id": personaId,
            "session_id": sessionId,
            "current_url": currentURL,
        ]
        binding.merge(window.nativeResourceManifestBinding) { _, new in new }
        return binding
    }

    @MainActor
    private func scriptResourceURLs(personaId: String?) async throws -> [String] {
        let b = try getBrowser(personaId: personaId)
        return try await b.scriptResourceURLs()
    }

    @MainActor
    private func interactionControls(
        personaId: String?
    ) async throws -> [[String: Any]] {
        let b = try getBrowser(personaId: personaId)
        return try await b.interactionControlSnapshot()
    }

    @MainActor
    private func inspectInteractionResponse(
        personaId: String?,
        html: String,
        baseURL: String
    ) async throws -> [String: Any] {
        let b = try getBrowser(personaId: personaId)
        return try await b.inspectInteractionResponse(
            html: html,
            baseURL: baseURL
        )
    }

    @MainActor
    private func resolveInteractionResponseNavigation(
        personaId: String?,
        html: String,
        baseURL: String,
        locator: [[String: Any]]
    ) async throws -> [String: Any] {
        let b = try getBrowser(personaId: personaId)
        return try await b.resolveInteractionResponseNavigation(
            html: html,
            baseURL: baseURL,
            locator: locator
        )
    }

    @MainActor
    private func resolveInteractionNavigation(
        personaId: String?,
        locator: [[String: Any]]
    ) async throws -> [String: Any] {
        let b = try getBrowser(personaId: personaId)
        return try await b.resolveInteractionNavigation(locator: locator)
    }
    
    @MainActor private func waitForClose() async throws -> String {
        let b = try getBrowser()
        return try await withCheckedThrowingContinuation { continuation in
            b.observeClose {
                continuation.resume(returning: "closed")
            }
        }
    }
    
    @MainActor func closeBrowser(expectedSessionId: String? = nil) async throws -> String {
        if let expectedSessionId, expectedSessionId.isEmpty {
            throw NSError(domain: "SND", code: 400, userInfo: [
                NSLocalizedDescriptionKey: "close session_id must be a non-empty string"
            ])
        }
        if let wc = currentBrowserWindowController {
            if let expectedSessionId,
               (wc.window as? GhostBrowserWindow)?.eventSessionId != expectedSessionId {
                throw NSError(domain: "SND", code: 409, userInfo: [
                    NSLocalizedDescriptionKey: "Native close session binding changed"
                ])
            }
            wc.close()
            currentBrowserWindowController = nil
        }
        return "ok"
    }

    @MainActor
    func retainBrowser(
        for personaId: String, pendingVerification: Bool = false
    ) throws -> String {
        let window = try getBrowser()
        if pendingVerification {
            guard Self.isLowerHexIdentifier(personaId),
                  personaWindows[personaId] == nil,
                  personaSessionWindows[personaId] == nil,
                  !window.eventSessionId.isEmpty else {
                throw NSError(
                    domain: "SND", code: 409,
                    userInfo: [NSLocalizedDescriptionKey:
                        "pending verification window cannot be retained"]
                )
            }
        }
        if let existing = personaWindows[personaId], existing !== window {
            // Session-bound windows remain isolated and addressable by their
            // opaque SND identity. An unbound/manual window still has the old
            // replace-one-default lifecycle.
            if existing.eventSessionId.isEmpty || window.eventSessionId.isEmpty {
                existing.close()
            }
        }
        personaWindows[personaId] = window
        let sessionId = window.eventSessionId
        if !sessionId.isEmpty {
            if let existing = personaSessionWindows[personaId]?[sessionId],
               existing !== window {
                existing.close()
            }
            personaSessionWindows[personaId, default: [:]][sessionId] = window
        }
        if pendingVerification {
            pendingVerificationWindowIds.insert(personaId)
        } else {
            bindOwnershipWitness(to: window, personaId: personaId)
        }
        window.title = pendingVerification
            ? "SND Window - account verification pending"
            : "SND Window - retained persona"
        window.observeClose { [weak self, weak window] in
            guard let self, let window else { return }
            if self.personaWindows[personaId] === window {
                self.pendingVerificationWindowIds.remove(personaId)
                self.personaWindows.removeValue(forKey: personaId)
            }
            if !sessionId.isEmpty,
               self.personaSessionWindows[personaId]?[sessionId] === window {
                self.personaSessionWindows[personaId]?.removeValue(
                    forKey: sessionId
                )
                if self.personaSessionWindows[personaId]?.isEmpty == true {
                    self.personaSessionWindows.removeValue(forKey: personaId)
                }
            }
        }
        currentBrowserWindowController = nil
        return "ok"
    }

    private static func isLowerHexIdentifier(_ value: String) -> Bool {
        value.count == 32 && value.allSatisfy {
            $0.isHexDigit && !$0.isUppercase
        }
    }

    @MainActor
    func rekeyPendingWindow(
        pendingWindowId: String, personaId: String, sessionId: String
    ) throws -> [String: String] {
        guard Self.isLowerHexIdentifier(pendingWindowId),
              Self.isLowerHexIdentifier(personaId),
              pendingWindowId != personaId,
              !sessionId.isEmpty,
              pendingVerificationWindowIds.contains(pendingWindowId),
              let window = personaWindows[pendingWindowId],
              window.eventSessionId == sessionId,
              personaSessionWindows[pendingWindowId]?[sessionId] === window,
              personaWindows[personaId] == nil,
              personaSessionWindows[personaId] == nil else {
            throw NSError(
                domain: "SND", code: 409,
                userInfo: [NSLocalizedDescriptionKey:
                    "pending verification window binding changed"]
            )
        }
        // MainActor serializes the move. A second call cannot find the pending
        // registry entry, and no request or navigation occurs here.
        personaWindows[personaId] = window
        personaSessionWindows[personaId] = [sessionId: window]
        personaWindows.removeValue(forKey: pendingWindowId)
        personaSessionWindows.removeValue(forKey: pendingWindowId)
        pendingVerificationWindowIds.remove(pendingWindowId)
        bindOwnershipWitness(to: window, personaId: personaId)
        window.title = "SND Window - verified persona"
        window.observeClose { [weak self, weak window] in
            guard let self, let window else { return }
            if self.personaWindows[personaId] === window {
                self.personaWindows.removeValue(forKey: personaId)
            }
            if self.personaSessionWindows[personaId]?[sessionId] === window {
                self.personaSessionWindows[personaId]?.removeValue(forKey: sessionId)
                if self.personaSessionWindows[personaId]?.isEmpty == true {
                    self.personaSessionWindows.removeValue(forKey: personaId)
                }
            }
        }
        return ["persona_id": personaId, "session_id": sessionId]
    }

    @MainActor
    private func closePendingWindow(
        pendingWindowId: String, sessionId: String
    ) throws -> [String: Any] {
        let window = personaWindows[pendingWindowId]
        guard PendingWindowClosePolicy.admits(
            pendingWindowId: pendingWindowId,
            sessionId: sessionId,
            windowSessionId: window?.eventSessionId ?? "",
            isPending: pendingVerificationWindowIds.contains(pendingWindowId),
            isDefaultWindow: currentBrowserWindowController?.window === window,
            registeredWindow: window,
            sessionWindow: personaSessionWindows[pendingWindowId]?[sessionId]
        ), let window else {
            throw NSError(
                domain: "SND", code: 409,
                userInfo: [NSLocalizedDescriptionKey:
                    "pending verification window binding changed"]
            )
        }
        window.close()
        guard !pendingVerificationWindowIds.contains(pendingWindowId),
              personaWindows[pendingWindowId] == nil,
              personaSessionWindows[pendingWindowId] == nil else {
            throw NSError(
                domain: "SND", code: 409,
                userInfo: [NSLocalizedDescriptionKey:
                    "pending verification window did not retire"]
            )
        }
        return [
            "pending_window_id": pendingWindowId,
            "session_id": sessionId,
            "closed": true,
        ]
    }
    
    @MainActor private func getCookies(personaId: String?) async throws -> [String: String] {
        let b = try getBrowser(personaId: personaId)
        return try await b.getCookies()
    }

    @MainActor
    private func closeRetainedWindow(personaId: String, sessionId: String) throws -> [String: Any] {
        let window = personaWindows[personaId]
        guard RetainedWindowClosePolicy.admits(
            personaId: personaId, sessionId: sessionId,
            windowSessionId: window?.eventSessionId ?? "",
            isPending: pendingVerificationWindowIds.contains(personaId),
            isDefaultWindow: currentBrowserWindowController?.window === window,
            registeredWindow: window, sessionWindow: personaSessionWindows[personaId]?[sessionId]
        ), let window else {
            throw NSError(domain: "SND", code: 409, userInfo: [
                NSLocalizedDescriptionKey: "retained persona window binding changed"
            ])
        }
        window.close()
        guard personaWindows[personaId] == nil,
              personaSessionWindows[personaId]?[sessionId] == nil else {
            throw NSError(domain: "SND", code: 409, userInfo: [
                NSLocalizedDescriptionKey: "retained persona window did not retire"
            ])
        }
        return ["persona_id": personaId, "session_id": sessionId, "closed": true]
    }
    
    @MainActor
    private func executeReplay(
        reqId: String,
        args: [String: Any],
        requiredSessionId: String? = nil
    ) async {
        guard let persona = args["persona"] as? String else {
            sendError(reqId: reqId, error: "persona is required")
            return
        }
        guard args["mender_stage_own_user_jwt"] == nil
            || args["mender_stage_own_user_jwt"] is Bool else {
            sendError(reqId: reqId, error: "mender_stage_own_user_jwt must be a boolean")
            return
        }
        guard args["omit_credentials"] == nil
            || args["omit_credentials"] is Bool else {
            sendError(reqId: reqId, error: "omit_credentials must be a boolean")
            return
        }
        guard args["identity_verification"] == nil
            || args["identity_verification"] is Bool else {
            sendError(reqId: reqId, error: "identity_verification must be a boolean")
            return
        }
        guard args["provisioned_identity_verification"] == nil
            || args["provisioned_identity_verification"] is Bool else {
            sendError(reqId: reqId, error: "provisioned_identity_verification must be a boolean")
            return
        }
        guard args["krisp_stage_user_profile_bearer"] == nil
            || args["krisp_stage_user_profile_bearer"] is Bool else {
            sendError(reqId: reqId, error: "krisp_stage_user_profile_bearer must be a boolean")
            return
        }
        let menderStageOwnUserJWT =
            args["mender_stage_own_user_jwt"] as? Bool ?? false
        let omitCredentials = args["omit_credentials"] as? Bool ?? false
        let identityVerification = args["identity_verification"] as? Bool ?? false
        let provisionedIdentityVerification =
            args["provisioned_identity_verification"] as? Bool ?? false
        let krispStageUserProfileBearer =
            args["krisp_stage_user_profile_bearer"] as? Bool ?? false
        if identityVerification && provisionedIdentityVerification {
            sendError(reqId: reqId, error: "identity verification modes are exclusive")
            return
        }
        if krispStageUserProfileBearer && (
            !identityVerification || provisionedIdentityVerification
                || menderStageOwnUserJWT || omitCredentials
        ) {
            sendError(reqId: reqId, error: "Krisp identity replay mode refused")
            return
        }
        let window = requiredSessionId.flatMap {
            personaSessionWindows[persona]?[$0]
        } ?? (requiredSessionId == nil ? personaWindows[persona] : nil)
        guard let window else {
            sendError(reqId: reqId, error: "no authenticated window for persona '\(args["persona"] ?? "?")'")
            return
        }
        if let requiredSessionId,
           window.eventSessionId != requiredSessionId {
            sendError(
                reqId: reqId,
                error: "session-bound replay refused before target dispatch"
            )
            return
        }
        let requestedURL = args["url"] as? String ?? ""
        let method = args["method"] as? String ?? "POST"
        if identityVerification || provisionedIdentityVerification {
            guard let requiredSessionId,
                  personaWindows[persona] === window,
                  personaSessionWindows[persona]?[requiredSessionId] === window,
                  window.eventSessionId == requiredSessionId,
                  method == "GET",
                  MenderStageOwnUserJWTPolicy.hasNoRequestBody(args["body"]),
                  let headers = args["headers"] as? [String: String],
                  !headers.keys.contains(where: {
                      ["authorization", "cookie"].contains($0.lowercased())
                  }) else {
                sendError(reqId: reqId, error: "identity verification context refused")
                return
            }
            if identityVerification && !pendingVerificationWindowIds.contains(persona) {
                sendError(reqId: reqId, error: "pending identity window is unavailable")
                return
            }
            if provisionedIdentityVerification && pendingVerificationWindowIds.contains(persona) {
                sendError(reqId: reqId, error: "provisioned identity window is pending")
                return
            }
        }
        if omitCredentials && (
            !(identityVerification || provisionedIdentityVerification)
                || menderStageOwnUserJWT || krispStageUserProfileBearer
        ) {
            sendError(reqId: reqId, error: "anonymous identity control refused")
            return
        }
        if krispStageUserProfileBearer {
            let headers = args["headers"] as? [String: String] ?? [:]
            guard KrispStageUserProfileBearerPolicy.admitsRequest(
                method: method,
                url: requestedURL,
                headers: headers,
                pendingWindowId: persona,
                requiredSessionId: requiredSessionId,
                windowSessionId: window.eventSessionId,
                pendingWindowRegistered: pendingVerificationWindowIds.contains(persona)
                    && personaWindows[persona] === window,
                windowAdmitted: window.allowsKrispStageUserProfileBearerReplay()
            ) else {
                sendError(reqId: reqId, error: "Krisp identity replay context refused")
                return
            }
        }
        if menderStageOwnUserJWT {
            guard MenderStageOwnUserJWTPolicy.hasNoRequestBody(args["body"]) else {
                sendError(reqId: reqId, error: "Mender identity replay must not have a body")
                return
            }
            guard args["headers"] == nil || args["headers"] is [String: String] else {
                sendError(reqId: reqId, error: "Mender identity replay headers are invalid")
                return
            }
            let headers = args["headers"] as? [String: String] ?? [:]
            guard MenderStageOwnUserJWTPolicy.admitsRequest(
                method: method,
                url: requestedURL,
                headers: headers,
                pendingWindowId: persona,
                requiredSessionId: requiredSessionId,
                windowSessionId: window.eventSessionId,
                pendingWindowRegistered: pendingVerificationWindowIds.contains(persona)
                    && personaWindows[persona] === window,
                windowAdmitted: window.allowsMenderStageOwnUserJWTReplay()
            ) else {
                sendError(reqId: reqId, error: "Mender identity replay context refused")
                return
            }
        }
        guard !requestedURL.isEmpty,
              window.isAuthorizedRequestURL(requestedURL) else {
            sendError(
                reqId: reqId,
                error: "replay URL is outside the window's authorized origins"
            )
            return
        }
        
        var requestHeaders = args["headers"] as? [String: String] ?? [:]
        let exactKrispIdentityRequest = identityVerification
            && requestedURL == KrispStageUserProfileBearerPolicy.identityURL
            && pendingVerificationWindowIds.contains(persona)
            && window.allowsKrispStageUserProfileBearerReplay()
        if let requiredSessionId {
            requestHeaders = requestHeaders.filter {
                $0.key.caseInsensitiveCompare(
                    "X-Sentinel-Native-Session-Ref"
                ) != .orderedSame
            }
            if !exactKrispIdentityRequest {
                let digest = SHA256.hash(
                    data: Data(requiredSessionId.utf8)
                ).map { String(format: "%02x", $0) }.joined()
                requestHeaders["X-Sentinel-Native-Session-Ref"] =
                    "native_session:\(digest)"
            }
        }

        let params: [String: Any] = [
            "url":     requestedURL,
            "method":  method,
            "headers": requestHeaders,
            "body":    args["body"]    as? String as Any,
            "maxResponseChars": args["max_response_chars"] as? Int as Any,
            "menderStageOwnUserJwt": menderStageOwnUserJWT,
            "krispStageUserProfileBearer": krispStageUserProfileBearer,
            "omitCredentials": omitCredentials,
            "identityVerification": identityVerification,
            "provisionedIdentityVerification": provisionedIdentityVerification,
            // Fetch cannot expose each redirect hop portably. Keep it manual;
            // Python must re-admit a destination before issuing another call.
            "redirectMode": "manual",
        ]
        
        let js = """
        const p = args;
        const requestHeaders = {...p.headers};
        let tokenForReturnGuard = null;
        if (p.menderStageOwnUserJwt) {
            if (window.location.origin !== 'https://staging.hosted.mender.io' ||
                p.url !== 'https://staging.hosted.mender.io/api/management/v1/useradm/users/me') {
                throw new Error('Mender identity replay page changed');
            }
            let stored = null;
            try { stored = JSON.parse(window.localStorage.getItem('JWT') ?? ''); }
            catch (_) {}
            const token = stored?.token;
            const expiresAt = stored?.expiresAt;
            const isoExpiry = typeof expiresAt === 'string' &&
                /^\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}(?:\\.\\d{1,3})?Z$/.test(expiresAt);
            const expiresMs = isoExpiry ? Date.parse(expiresAt) : NaN;
            if (typeof token !== 'string' || token.length < 20 ||
                /\\s/.test(token) || !Number.isFinite(expiresMs) ||
                expiresMs <= Date.now()) {
                throw new Error('Mender identity replay JWT unavailable or expired');
            }
            requestHeaders.Authorization = `Bearer ${token}`;
            tokenForReturnGuard = token;
        }
        if (p.krispStageUserProfileBearer) {
            if (window.location.origin !== 'https://stage.app.krisp.ai' ||
                p.url !== 'https://stage.api.krisp.ai/v2/user/profile/2') {
                throw new Error('Krisp identity replay page changed');
            }
            const token = window.localStorage.getItem('auth');
            if (typeof token !== 'string' || token.length < 20 ||
                token.length > 8192 || !/^[A-Za-z0-9._-]+$/.test(token)) {
                throw new Error('Krisp identity replay token unavailable');
            }
            requestHeaders.Authorization = `Bearer ${token}`;
            tokenForReturnGuard = token;
        }
        const resp = await fetch(p.url, {
            method: p.method, headers: requestHeaders,
            body: (p.method === 'GET' || p.method === 'HEAD') ? undefined : p.body,
            credentials: p.omitCredentials || p.krispStageUserProfileBearer
                ? 'omit' : 'include',
            redirect: 'manual'
        });
        const requestedCap = Number.isInteger(p.maxResponseChars) && p.maxResponseChars > 0
            ? p.maxResponseChars : 2097152;
        const privilegedIdentity = p.menderStageOwnUserJwt || p.krispStageUserProfileBearer;
        const cap = privilegedIdentity
            ? Math.min(requestedCap, 65536) : requestedCap;
        async function readBounded(response, limit, requireStream) {
            if (!response.body || typeof response.body.getReader !== 'function') {
                if (requireStream) {
                    throw new Error('identity response is not stream bounded');
                }
                const raw = await response.text();
                return {text: raw.slice(0, limit), truncated: raw.length > limit};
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
        if (privilegedIdentity && resp.status !== 200) {
            return {status: resp.status, body: '', body_truncated: false};
        }
        const captured = await readBounded(resp, cap, privilegedIdentity);
        if (p.menderStageOwnUserJwt) {
            if (captured.truncated ||
                captured.text.includes(String.fromCharCode(92) + 'u') ||
                (captured.text.match(/"email"\\s*:/g) ?? []).length !== 1) {
                throw new Error('Mender identity response is ambiguous or oversized');
            }
            let ownUser = null;
            try { ownUser = JSON.parse(captured.text); } catch (_) {}
            if (!ownUser || typeof ownUser !== 'object' || Array.isArray(ownUser) ||
                typeof ownUser.email !== 'string' ||
                ownUser.email.length < 3 || ownUser.email.length > 320 ||
                ownUser.email.trim() !== ownUser.email ||
                ownUser.email.includes(tokenForReturnGuard)) {
                throw new Error('Mender identity response lacks one email');
            }
            return {
                status: resp.status,
                body: JSON.stringify({email: ownUser.email}),
                body_truncated: false
            };
        }
        if (p.krispStageUserProfileBearer) {
            if (captured.truncated ||
                captured.text.includes(String.fromCharCode(92) + 'u') ||
                (captured.text.match(/"email"\\s*:/g) ?? []).length !== 1) {
                throw new Error('Krisp identity response is ambiguous or oversized');
            }
            let profile = null;
            try { profile = JSON.parse(captured.text); } catch (_) {}
            const email = profile?.data?.email;
            if (!profile || typeof profile !== 'object' ||
                Array.isArray(profile) || typeof email !== 'string' ||
                email.length < 3 || email.length > 320 ||
                email.trim() !== email || email.includes(tokenForReturnGuard)) {
                throw new Error('Krisp identity response lacks profile email');
            }
            return {
                status: resp.status,
                body: JSON.stringify({email}),
                body_truncated: false
            };
        }
        const h = {}; resp.headers.forEach((v, k) => h[k] = v);
        return {
            status: resp.status,
            headers: h,
            body: captured.text,
            body_truncated: captured.truncated
        };
        """
        
        do {
            let world: WKContentWorld = identityVerification
                || provisionedIdentityVerification || menderStageOwnUserJWT
                ? .defaultClient : .page
            let result = try await window.callAsyncJavaScript(
                js, arguments: ["args": params], in: world
            )
            if menderStageOwnUserJWT {
                guard let requiredSessionId,
                      pendingVerificationWindowIds.contains(persona),
                      personaWindows[persona] === window,
                      personaSessionWindows[persona]?[requiredSessionId] === window,
                      window.eventSessionId == requiredSessionId,
                      window.allowsMenderStageOwnUserJWTReplay() else {
                    sendError(reqId: reqId, error: "Mender identity replay session changed")
                    return
                }
            }
            if krispStageUserProfileBearer {
                guard let requiredSessionId,
                      pendingVerificationWindowIds.contains(persona),
                      personaWindows[persona] === window,
                      personaSessionWindows[persona]?[requiredSessionId] === window,
                      window.eventSessionId == requiredSessionId,
                      window.allowsKrispStageUserProfileBearerReplay() else {
                    sendError(reqId: reqId, error: "Krisp identity replay session changed")
                    return
                }
            }
            if identityVerification {
                guard let requiredSessionId,
                      pendingVerificationWindowIds.contains(persona),
                      personaWindows[persona] === window,
                      personaSessionWindows[persona]?[requiredSessionId] === window,
                      window.eventSessionId == requiredSessionId else {
                    sendError(reqId: reqId, error: "identity verification session changed")
                    return
                }
            }
            if provisionedIdentityVerification {
                guard let requiredSessionId,
                      !pendingVerificationWindowIds.contains(persona),
                      personaWindows[persona] === window,
                      personaSessionWindows[persona]?[requiredSessionId] === window,
                      window.eventSessionId == requiredSessionId else {
                    sendError(reqId: reqId, error: "provisioned identity session changed")
                    return
                }
            }
            var response = (result as? [String: Any]) ?? [:]
            if requiredSessionId != nil {
                response["session_id"] = window.eventSessionId
                response["auth_mode"] = omitCredentials
                    ? (provisionedIdentityVerification
                        ? "provisioned_anonymous_cookie_omit" : "anonymous_cookie_omit")
                    : provisionedIdentityVerification
                        ? "provisioned_cookie_only"
                        : menderStageOwnUserJWT
                            ? MenderStageOwnUserJWTPolicy.authMode
                            : krispStageUserProfileBearer
                                ? KrispStageUserProfileBearerPolicy.authMode
                                : "cookie_only"
            }
            sendResponse(reqId: reqId, result: response)
        } catch {
            sendError(
                reqId: reqId,
                error: menderStageOwnUserJWT || krispStageUserProfileBearer
                    ? "identity replay failed inside the native window"
                    : "\(error)"
            )
        }
    }
}
