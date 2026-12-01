import CryptoKit
import Foundation
import Combine
import AppKit

enum DriverCommandPersona {
    static func identifier(for command: String, args: [String: Any]) -> String? {
        switch command {
        case "click", "fill", "wait_for", "extract", "screenshot", "get_cookies":
            return args["persona"] as? String
        default:
            return nil
        }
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
        webSocketTask = session.webSocketTask(with: request)
        webSocketTask?.resume()
        
        isConnected = true
        receiveMessage()
        logToSnd("[SND] WebSocket task resumed")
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
                        result = try await navigate(
                            url: url,
                            personaId: args["persona"] as? String,
                            labCorrelationId: args["lab_correlation_id"] as? String
                        )
                    }
                case "click":
                    if let selector = args["selector"] as? [String: String] {
                        result = try await click(selector: selector, personaId: personaId)
                    }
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
                    try await getBrowser().restrictToOrigins(
                        origins,
                        lockdownMode: args["lockdown_mode"] as? Bool ?? false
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
                    result = try await startNetworkCapture(
                        personaId: args["persona"] as? String,
                        captureSessionId: captureSessionId,
                        targetURL: targetURL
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
                case "script_resource_urls":
                    result = try await scriptResourceURLs(
                        personaId: args["persona"] as? String
                    )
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
                    result = try retainBrowser(for: personaId)
                case "close":
                    result = try await closeBrowser()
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
    private func launchBrowser(args: [String: Any]) async throws -> String {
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
        wc.showWindow(nil)
        window.makeKeyAndOrderFront(nil)
        
        self.currentBrowserWindowController = wc
        return "ok"
    }
    
    @MainActor
    private func getBrowser(personaId: String? = nil) throws -> GhostBrowserWindow {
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
        labCorrelationId: String? = nil
    ) async throws -> String {
        let b = try getBrowser(personaId: personaId)
        try await b.navigate(url: url, labCorrelationId: labCorrelationId)
        return "ok"
    }
    
    @MainActor private func click(selector: [String: String], personaId: String?) async throws -> String {
        let b = try getBrowser(personaId: personaId)
        try await b.click(selector: selector)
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
        targetURL: String
    ) async throws -> String {
        let b = try getBrowser(personaId: personaId)
        try await b.startNetworkCapture(
            personaId: personaId,
            captureSessionId: captureSessionId,
            targetURL: targetURL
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
    
    @MainActor private func closeBrowser() async throws -> String {
        if let wc = currentBrowserWindowController {
            wc.close()
            currentBrowserWindowController = nil
        }
        return "ok"
    }

    @MainActor
    private func retainBrowser(for personaId: String) throws -> String {
        let window = try getBrowser()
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
        bindOwnershipWitness(to: window, personaId: personaId)
        window.title = "SND Window - retained persona"
        window.observeClose { [weak self, weak window] in
            guard let self, let window else { return }
            if self.personaWindows[personaId] === window {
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
    
    @MainActor private func getCookies(personaId: String?) async throws -> [String: String] {
        let b = try getBrowser(personaId: personaId)
        return try await b.getCookies()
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
        guard let requestedURL = args["url"] as? String,
              window.isAuthorizedRequestURL(requestedURL) else {
            sendError(
                reqId: reqId,
                error: "replay URL is outside the window's authorized origins"
            )
            return
        }
        
        var requestHeaders = args["headers"] as? [String: String] ?? [:]
        if let requiredSessionId {
            requestHeaders = requestHeaders.filter {
                $0.key.caseInsensitiveCompare(
                    "X-Sentinel-Native-Session-Ref"
                ) != .orderedSame
            }
            let digest = SHA256.hash(
                data: Data(requiredSessionId.utf8)
            ).map { String(format: "%02x", $0) }.joined()
            requestHeaders["X-Sentinel-Native-Session-Ref"] =
                "native_session:\(digest)"
        }

        let params: [String: Any] = [
            "url":     requestedURL,
            "method":  args["method"]  as? String ?? "POST",
            "headers": requestHeaders,
            "body":    args["body"]    as? String as Any,
            "maxResponseChars": args["max_response_chars"] as? Int as Any,
            // Fetch cannot expose each redirect hop portably. Keep it manual;
            // Python must re-admit a destination before issuing another call.
            "redirectMode": "manual",
        ]
        
        let js = """
        const p = args;
        const resp = await fetch(p.url, {
            method: p.method, headers: p.headers,
            body: (p.method === 'GET' || p.method === 'HEAD') ? undefined : p.body,
            credentials: 'include',
            redirect: 'manual'
        });
        const cap = Number.isInteger(p.maxResponseChars) && p.maxResponseChars > 0
            ? p.maxResponseChars : 2097152;
        async function readBounded(response, limit) {
            if (!response.body || typeof response.body.getReader !== 'function') {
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
        const captured = await readBounded(resp, cap);
        const h = {}; resp.headers.forEach((v, k) => h[k] = v);
        return {
            status: resp.status,
            headers: h,
            body: captured.text,
            body_truncated: captured.truncated
        };
        """
        
        do {
            let result = try await window.callAsyncJavaScript(js, arguments: ["args": params], in: .page)
            var response = (result as? [String: Any]) ?? [:]
            if requiredSessionId != nil {
                response["session_id"] = window.eventSessionId
            }
            sendResponse(reqId: reqId, result: response)
        } catch {
            sendError(reqId: reqId, error: "\(error)")
        }
    }
}
