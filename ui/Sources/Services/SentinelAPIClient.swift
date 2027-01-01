//
// PURPOSE:
// This Swift component is part of the SentinelForge macOS UI.
// Handles all HTTP communication with the Python backend API.
//
// KEY RESPONSIBILITIES:
// - Token-based authentication via ~/.sentinelforge/api_token
// - All REST API calls to the Sentinel backend
// - Server-Sent Events (SSE) streaming for real-time updates
//
// INTEGRATION:
// - Used by: ViewModels, Services
// - Depends on: Python backend (core/server/api.py)
//

import Foundation

/// HTTP client for talking to the local Sentinel Python backend.
/// Automatically reads and applies authentication tokens from ~/.sentinelforge/api_token.
public struct SentinelAPIClient: Sendable {
    public let baseURL: URL
    private let session: URLSession

    /// Path to the token file written by the Python backend.
    /// This solves the "Auth Singularity" - backend generates token, Swift discovers it.
    private static let tokenPath: URL = {
        SentinelRuntimePaths.file("api_token")
    }()

    public init(baseURL: URL = SentinelRuntimeEndpoint.httpBaseURL, session: URLSession? = nil) {
        self.baseURL = baseURL
        if let session = session {
            self.session = session
        } else {
            let config = URLSessionConfiguration.default
            config.requestCachePolicy = .reloadIgnoringLocalCacheData
            config.timeoutIntervalForRequest = 120.0  // Increased for slow local LLMs
            config.timeoutIntervalForResource = 600.0  // Allow very long streams
            self.session = URLSession(configuration: config)
        }
    }

    // MARK: - Authentication

    /// Read the current API token from ~/.sentinelforge/api_token.
    /// Returns nil if the file doesn't exist or can't be read.
    private static func readToken() -> String? {
        try? String(contentsOf: tokenPath, encoding: .utf8)
            .trimmingCharacters(in: .whitespacesAndNewlines)
    }

    static func parseAPIError(data: Data, response: URLResponse?) -> APIError {
        if let http = response as? HTTPURLResponse, http.statusCode == 401 {
            return .unauthorized
        }

        guard !data.isEmpty,
            let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any]
        else {
            return .badStatus
        }

        let code = json["code"] as? String
        let message = json["message"] as? String ?? "API Error"
        let details = json["details"] as? [String: Any]

        switch code {
        case "TOOL_002", "TOOL_003":
            let tool = details?["tool"] as? String ?? "unknown"
            let exitCode =
                (details?["exit_code"] as? Int)
                ?? (details?["exit_code"] as? NSNumber)?.intValue
                ?? -1
            let stderr = details?["stderr"] as? String ?? message
            return .toolFailed(tool: tool, exitCode: exitCode, stderr: stderr)
        case "SCAN_003":
            let duration =
                (details?["duration"] as? TimeInterval)
                ?? (details?["duration"] as? NSNumber)?.doubleValue
                ?? 0
            return .scanTimeout(duration: duration)
        case "SCAN_002":
            if let marker = details?["required_basis_marker"] as? String,
               marker.hasPrefix("h1_scope_sha256:") || marker.hasPrefix("h1_review_sha256:") {
                return .serverError(
                    code: code ?? "SCAN_002",
                    message: "\(message) Add \(marker) to the authorization basis of an approved envelope for this program and target origin."
                )
            }
            return .serverError(code: code ?? "SCAN_002", message: message)
        default:
            return .serverError(code: code ?? "UNKNOWN", message: message)
        }
    }

    /// Create an authenticated URLRequest with the Bearer token.
    /// If no token is available, returns a request without auth (for backward compatibility).
    private func authenticatedRequest(url: URL, method: String = "GET") -> URLRequest {
        var request = URLRequest(url: url)
        request.httpMethod = method
        if let token = Self.readToken() {
            request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        }
        return request
    }

    // MARK: - Health Check

    /// Authenticated health check.
    public func ping() async -> Bool {
        guard let url = URL(string: "/v1/ping", relativeTo: baseURL) else { return false }
        let request = authenticatedRequest(url: url, method: "GET")
        do {
            let (data, response) = try await session.data(for: request)
            guard let http = response as? HTTPURLResponse, http.statusCode == 200 else {
                return false
            }
            let json = try JSONSerialization.jsonObject(with: data) as? [String: Any]
            return (json?["status"] as? String) == "ok"
        } catch {
            // Log error only if it's a real error (not connection refused during startup)
            if ErrorClassifier.shouldLogAsError(error) {
                print("[SentinelAPIClient] ping error: \(error.localizedDescription)")
            }
            return false
        }
    }

    // MARK: - Scan Operations

    static func boundedAccountlessPayload(
        _ selected: BehavioralOneClickProfile
    ) -> [String: Any]? {
        guard selected.mode.isBoundedAccountless,
              selected.completion == .behavioralPhaseOnly,
              selected.sourcePersonaId == nil,
              selected.peerPersonaId == nil,
              selected.peerTargetURL == nil,
              selected.roleMonotonicityJSON == nil else { return nil }
        return [
            "mode": selected.mode.rawValue,
            "completion": selected.completion.rawValue,
            "envelope_id": selected.envelopeId,
        ]
    }

    static func scanStartBody(
        target: String, modules: [String], mode: String,
        personas: [[String: Any]]?, oob: [String: Any]?,
        scope: [String]?, scopeStrict: Bool,
        bountyHandle: String?, bountyJSON: [String: Any]?,
        h1ScopeReviewEnvelopeId: String?, authorizationEnvelopeId: String?,
        signupExecutionEnvelopeId: String?, identityHeaders: [String: String]?,
        behavioralOneClick: BehavioralOneClickProfile?,
        accountFlow: Bool = false
    ) throws -> [String: Any] {
        if accountFlow && (mode != "bug_bounty" || behavioralOneClick != nil
            || personas?.isEmpty == false || bountyJSON?.isEmpty == false
            || h1ScopeReviewEnvelopeId?.isEmpty == false
            || authorizationEnvelopeId?.isEmpty == false
            || signupExecutionEnvelopeId?.isEmpty == false) {
            throw APIError.serverError(
                code: "ACCOUNT_FLOW_INVALID",
                message: "Foundry account flow requires Bug Bounty mode and the saved target profile. Clear manual personas, scope JSON, behavioral profiles, and envelope selections."
            )
        }
        let bounded = behavioralOneClick?.mode.isBoundedAccountless == true
        if bounded && mode != "bug_bounty" {
            throw APIError.serverError(
                code: "BEHAVIORAL_PROFILE_INVALID",
                message: "Accountless experiment requires Bug Bounty scan mode."
            )
        }
        var body: [String: Any] = [
            "target": target, "force": !bounded, "mode": mode,
        ]
        if accountFlow { body["account_flow"] = true }
        if !bounded && !modules.isEmpty {
            body["modules"] = modules
        }
        if !bounded, let personas, !personas.isEmpty {
            body["personas"] = personas
        }
        if !bounded, let oob, !oob.isEmpty {
            body["oob"] = oob
        }
        if let scope, !scope.isEmpty {
            body["scope"] = scope
        }
        if bounded || (scopeStrict && scope?.isEmpty == false) {
            body["scope_strict"] = true
        }
        if let bountyHandle, !bountyHandle.isEmpty {
            body["bounty_handle"] = bountyHandle
        }
        if let bountyJSON, !bountyJSON.isEmpty {
            body["bounty_json"] = bountyJSON
        }
        if let h1ScopeReviewEnvelopeId, !h1ScopeReviewEnvelopeId.isEmpty {
            body["h1_scope_review_envelope_id"] = h1ScopeReviewEnvelopeId
        }
        if let authorizationEnvelopeId, !authorizationEnvelopeId.isEmpty {
            body["authorization_envelope_id"] = authorizationEnvelopeId
        }
        if let signupExecutionEnvelopeId, !signupExecutionEnvelopeId.isEmpty {
            body["signup_execution_envelope_id"] = signupExecutionEnvelopeId
        }
        if behavioralOneClick?.mode == .h1DopplerShare,
           let identityHeaders, !identityHeaders.isEmpty {
            guard identityHeaders.count == 1,
                  let name = identityHeaders.keys.first,
                  name.caseInsensitiveCompare("X-HackerOne-Research") == .orderedSame else {
                throw APIError.serverError(
                    code: "BEHAVIORAL_PROFILE_INVALID",
                    message: "Doppler Share accepts only X-HackerOne-Research attribution."
                )
            }
            body["identity_headers"] = identityHeaders
        } else if behavioralOneClick?.mode != .valS26Race,
                  let identityHeaders, !identityHeaders.isEmpty {
            body["identity_headers"] = identityHeaders
        }
        if let behavioralOneClick, behavioralOneClick.mode.isBoundedAccountless {
            guard let accountlessProfile = Self.boundedAccountlessPayload(
                behavioralOneClick
            ) else {
                throw APIError.serverError(
                    code: "BEHAVIORAL_PROFILE_INVALID",
                    message: "Accountless scan profile must use one envelope and phase-only completion."
                )
            }
            body["behavioral_one_click"] = accountlessProfile
        }
        if let behavioralOneClick, !behavioralOneClick.mode.isBoundedAccountless {
            var profile: [String: Any] = [
                "mode": behavioralOneClick.mode.rawValue,
                "completion": behavioralOneClick.completion.rawValue,
                "envelope_id": behavioralOneClick.envelopeId,
            ]
            if let source = behavioralOneClick.sourcePersonaId {
                profile["source_persona_id"] = source
            }
            if let peer = behavioralOneClick.peerPersonaId {
                profile["peer_persona_id"] = peer
            }
            if let peerTargetURL = behavioralOneClick.peerTargetURL {
                profile["peer_target_url"] = peerTargetURL
            }
            if let rawRole = behavioralOneClick.roleMonotonicityJSON {
                guard let data = rawRole.data(using: .utf8),
                      let role = try? JSONSerialization.jsonObject(with: data),
                      let roleObject = role as? [String: Any] else {
                    throw APIError.serverError(
                        code: "BEHAVIORAL_PROFILE_INVALID",
                        message: "Role lifecycle specification must be a JSON object."
                    )
                }
                profile["role_monotonicity"] = roleObject
            }
            body["behavioral_one_click"] = profile
        }
        return body
    }

    /// Kick off a scan for a given target.
    ///
    /// NOTE:
    /// Backend may return 202 (Accepted) OR 200 (OK) with a JSON body:
    ///   {"session_id":"...","status":"started"}
    /// Both are success.
    @discardableResult
    public func startScan(
        target: String,
        modules: [String] = [],
        mode: String = "standard",
        personas: [[String: Any]]? = nil,
        oob: [String: Any]? = nil,
        scope: [String]? = nil,
        scopeStrict: Bool = false,
        bountyHandle: String? = nil,
        bountyJSON: [String: Any]? = nil,
        h1ScopeReviewEnvelopeId: String? = nil,
        authorizationEnvelopeId: String? = nil,
        signupExecutionEnvelopeId: String? = nil,
        identityHeaders: [String: String]? = nil,
        behavioralOneClick: BehavioralOneClickProfile? = nil,
        accountFlow: Bool = false
    )
        async throws -> String
    {
        guard let url = URL(string: "/v1/scans/start", relativeTo: baseURL) else { throw APIError.badStatus }
        var request = authenticatedRequest(url: url, method: "POST")
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")

        let body = try Self.scanStartBody(
            target: target, modules: modules, mode: mode,
            personas: personas, oob: oob, scope: scope, scopeStrict: scopeStrict,
            bountyHandle: bountyHandle, bountyJSON: bountyJSON,
            h1ScopeReviewEnvelopeId: h1ScopeReviewEnvelopeId,
            authorizationEnvelopeId: authorizationEnvelopeId,
            signupExecutionEnvelopeId: signupExecutionEnvelopeId,
            identityHeaders: identityHeaders,
            behavioralOneClick: behavioralOneClick,
            accountFlow: accountFlow
        )
        request.httpBody = try JSONSerialization.data(withJSONObject: body)

        let (data, response) = try await session.data(for: request)

        guard let http = response as? HTTPURLResponse else {
            throw Self.parseAPIError(data: data, response: response)
        }

        // ✅ Accept BOTH 200 and 202 as success.
        if http.statusCode == 200 || http.statusCode == 202 {
            let body = try JSONSerialization.jsonObject(with: data) as? [String: Any]
            guard let sessionID = body?["session_id"] as? String, !sessionID.isEmpty else {
                throw APIError.badStatus
            }
            return sessionID
        }

        // Everything else: log body for debugging.
        let responseBody = String(data: data, encoding: .utf8) ?? "<no body>"
        print("[SentinelAPIClient] startScan rejected")
        print("  status: \(http.statusCode)")
        print("  body: \(responseBody)")
        throw Self.parseAPIError(data: data, response: response)
    }

    /// Request best-effort scan cancellation.
    public func cancelScan() async throws {
        guard let url = URL(string: "/v1/scans/cancel", relativeTo: baseURL) else { return }
        let request = authenticatedRequest(url: url, method: "POST")
        let (data, response) = try await session.data(for: request)
        guard let http = response as? HTTPURLResponse else {
            throw Self.parseAPIError(data: data, response: response)
        }
        // Backend returns 409 when no scan is active; treat as a successful "already stopped".
        if http.statusCode == 202 || http.statusCode == 409 {
            return
        }
        throw Self.parseAPIError(data: data, response: response)
    }

    // MARK: - Status & Results

    /// Pull any buffered log lines from Python since the last call.
    public func fetchLogs() async throws -> [String] {
        guard let url = URL(string: "/v1/logs", relativeTo: baseURL) else { return [] }
        let request = authenticatedRequest(url: url, method: "GET")
        let (data, response) = try await session.data(for: request)
        guard let http = response as? HTTPURLResponse, http.statusCode == 200 else {
            throw Self.parseAPIError(data: data, response: response)
        }
        let decoded = try JSONDecoder().decode(LogBatch.self, from: data)
        return decoded.lines
    }

    /// Fetch lightweight engine + AI status (model availability, running scan).
    func fetchStatus() async throws -> EngineStatus? {
        guard let url = URL(string: "/v1/status", relativeTo: baseURL) else { return nil }
        let request = authenticatedRequest(url: url, method: "GET")
        let (data, response) = try await session.data(for: request)
        guard let http = response as? HTTPURLResponse, http.statusCode == 200 else {
            throw Self.parseAPIError(data: data, response: response)
        }
        return try JSONDecoder().decode(EngineStatus.self, from: data)
    }

    /// Fetch dedicated AI status (including Circuit Breaker)
    /// NEW: Trinity of Hardening - Chapter 19
    func fetchAIStatus() async throws -> AIStatusResponse {
        guard let url = URL(string: "/v1/ai/status", relativeTo: baseURL) else {
            throw APIError.badStatus
        }
        let request = authenticatedRequest(url: url, method: "GET")
        let (data, response) = try await session.data(for: request)
        guard let http = response as? HTTPURLResponse, http.statusCode == 200 else {
            throw Self.parseAPIError(data: data, response: response)
        }
        return try JSONDecoder().decode(AIStatusResponse.self, from: data)
    }

    /// Fetch the latest scan snapshot (findings/issues/killchain/phase_results).
    func fetchResults() async throws -> SentinelResults? {
        let request = authenticatedRequest(url: baseURL.appendingPathComponent("/v1/scans/results"))
        let (data, response) = try await session.data(for: request)

        guard let httpResponse = response as? HTTPURLResponse else {
            throw Self.parseAPIError(data: data, response: response)
        }

        if httpResponse.statusCode == 204 { return nil }

        guard (200...299).contains(httpResponse.statusCode) else {
            throw Self.parseAPIError(data: data, response: response)
        }

        return try JSONDecoder().decode(SentinelResults.self, from: data)
    }

    /// Fetch the Pressure Graph (Ground Truth).
    func fetchGraph() async throws -> PressureGraphDTO? {
        guard let url = URL(string: "/v1/cortex/graph", relativeTo: baseURL) else { return nil }
        let request = authenticatedRequest(url: url, method: "GET")
        let (data, response) = try await session.data(for: request)
        guard let http = response as? HTTPURLResponse else {
            throw Self.parseAPIError(data: data, response: response)
        }
        if http.statusCode == 204 { return nil }
        guard http.statusCode == 200 else {
            throw Self.parseAPIError(data: data, response: response)
        }
        return try JSONDecoder().decode(PressureGraphDTO.self, from: data)
    }

    // MARK: - Tool Management

    /// Fetch tool metadata for UI rendering (tier badges, labels).
    func fetchToolMetadata() async throws -> ToolMetadataResponse {
        guard let url = URL(string: "/v1/tools/metadata", relativeTo: baseURL) else {
            throw APIError.badStatus
        }
        let request = authenticatedRequest(url: url, method: "GET")
        let (data, response) = try await session.data(for: request)
        guard let http = response as? HTTPURLResponse, http.statusCode == 200 else {
            throw Self.parseAPIError(data: data, response: response)
        }
        return try JSONDecoder().decode(ToolMetadataResponse.self, from: data)
    }

    /// Install selected tools
    func installTools(_ tools: [String]) async throws -> [InstallResult] {
        struct InstallResponse: Decodable { let results: [InstallResult] }
        guard let url = URL(string: "/v1/tools/install", relativeTo: baseURL) else {
            throw APIError.badStatus
        }
        var request = authenticatedRequest(url: url, method: "POST")
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        let body = ["tools": tools]
        request.httpBody = try JSONSerialization.data(withJSONObject: body)
        let (data, response) = try await session.data(for: request)
        guard (response as? HTTPURLResponse)?.statusCode == 200 else {
            throw Self.parseAPIError(data: data, response: response)
        }
        let decoded = try JSONDecoder().decode(InstallResponse.self, from: data)
        return decoded.results
    }

    /// Uninstall selected tools
    func uninstallTools(_ tools: [String]) async throws -> [InstallResult] {
        struct InstallResponse: Decodable { let results: [InstallResult] }
        guard let url = URL(string: "/v1/tools/uninstall", relativeTo: baseURL) else {
            throw APIError.badStatus
        }
        var request = authenticatedRequest(url: url, method: "POST")
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        let body = ["tools": tools]
        request.httpBody = try JSONSerialization.data(withJSONObject: body)
        let (data, response) = try await session.data(for: request)
        guard (response as? HTTPURLResponse)?.statusCode == 200 else {
            throw Self.parseAPIError(data: data, response: response)
        }
        let decoded = try JSONDecoder().decode(InstallResponse.self, from: data)
        return decoded.results
    }

    // MARK: - Ghost Protocol

    private struct GhostStartResponse: Decodable {
        let status: String
        let port: Int?
    }

    private struct GhostStopResponse: Decodable {
        let status: String
    }

    /// Start the passive interception proxy (Ghost Protocol).
    /// - Returns: The listening port, if provided by the backend.
    public func startGhost(port: Int = 8080) async throws -> Int? {
        guard let base = URL(string: "/v1/ghost/start", relativeTo: baseURL),
            var components = URLComponents(url: base, resolvingAgainstBaseURL: true)
        else { throw APIError.badStatus }

        components.queryItems = [URLQueryItem(name: "port", value: "\(port)")]
        guard let url = components.url else { throw APIError.badStatus }

        let request = authenticatedRequest(url: url, method: "POST")
        let (data, response) = try await session.data(for: request)
        guard let http = response as? HTTPURLResponse, http.statusCode == 200 else {
            throw Self.parseAPIError(data: data, response: response)
        }

        let decoded = try? JSONDecoder().decode(GhostStartResponse.self, from: data)
        return decoded?.port
    }

    /// Stop the passive interception proxy (Ghost Protocol).
    public func stopGhost() async throws -> Bool {
        guard let url = URL(string: "/v1/ghost/stop", relativeTo: baseURL) else {
            throw APIError.badStatus
        }
        let request = authenticatedRequest(url: url, method: "POST")
        let (data, response) = try await session.data(for: request)
        guard let http = response as? HTTPURLResponse, http.statusCode == 200 else {
            throw Self.parseAPIError(data: data, response: response)
        }

        if let decoded = try? JSONDecoder().decode(GhostStopResponse.self, from: data) {
            return decoded.status == "stopped" || decoded.status == "not_running"
        }
        return true
    }

    /// Record a user flow for Logic Fuzzing (FlowMapper).
    public func startGhostRecording(flowName: String) async throws -> Bool {
        guard let url = URL(string: "/v1/ghost/record/\(flowName)", relativeTo: baseURL) else {
            return false
        }
        let request = authenticatedRequest(url: url, method: "POST")
        let (data, response) = try await session.data(for: request)
        guard let http = response as? HTTPURLResponse else {
            throw Self.parseAPIError(data: data, response: response)
        }
        return http.statusCode == 200
    }

    // MARK: - Mission Control

    public func startMission(target: String) async throws -> String {
        struct MissionResponse: Decodable {
            let status: String
            let mission_id: String
        }

        guard let base = URL(string: "/v1/mission/start", relativeTo: baseURL),
            var components = URLComponents(url: base, resolvingAgainstBaseURL: true)
        else { throw APIError.badStatus }
        components.queryItems = [URLQueryItem(name: "target", value: target)]
        guard let finalURL = components.url else { throw APIError.badStatus }

        let request = authenticatedRequest(url: finalURL, method: "POST")
        let (data, response) = try await session.data(for: request)
        guard (response as? HTTPURLResponse)?.statusCode == 200 else {
            throw Self.parseAPIError(data: data, response: response)
        }
        let missionResponse = try JSONDecoder().decode(MissionResponse.self, from: data)
        return missionResponse.mission_id
    }

    // MARK: - Chat & AI
    //
    // The chat endpoint `POST /v1/ai/chat` takes a JSON body {"prompt",
    // "session_id"} and returns a text/plain TOKEN STREAM (not JSON) — use
    // `streamChat` below. A prior non-streaming `chatQuery` was removed in
    // Calibration Run #23: it had zero callers and was doubly wrong — it sent
    // the question as a `?question=` query param instead of the JSON `prompt`
    // field (→ 422), and it JSON-decoded a streaming text/plain response.

    /// Stream context-aware chat from Python backend (plain text chunks, not SSE).
    /// `history` carries prior turns ([["role": "user"|"assistant", "content": …]])
    /// so the backend has multi-turn memory (Calibration Run #24).
    public func streamChat(
        prompt: String,
        sessionID: String? = nil,
        history: [[String: String]]? = nil
    ) -> AsyncThrowingStream<String, Error> {
        print("[Swift] Attempting to stream chat...")
        return AsyncThrowingStream { continuation in
            let task = Task {
                guard let url = URL(string: "/v1/ai/chat", relativeTo: baseURL) else {
                    continuation.finish(throwing: APIError.badStatus)
                    return
                }
                var request = authenticatedRequest(url: url, method: "POST")
                request.setValue("application/json", forHTTPHeaderField: "Content-Type")
                var body: [String: Any] = ["prompt": prompt]
                if let sessionID = sessionID?.trimmingCharacters(in: .whitespacesAndNewlines),
                    !sessionID.isEmpty
                {
                    body["session_id"] = sessionID
                }
                if let history, !history.isEmpty {
                    body["history"] = history
                }
                do {
                    request.httpBody = try JSONSerialization.data(withJSONObject: body)
                    let (bytes, response) = try await session.bytes(for: request)
                    print("[Swift] Received response headers: \(response)")

                    // Preserve line structure (Calibration Run #23). `bytes.lines`
                    // strips the trailing newline from each line, and LLMService
                    // concatenates chunks verbatim (`streamedResponse += token`).
                    // Dropping the "\n" collapsed the model's structured output —
                    // finding lists, attack chains, EXEC status lines, markdown —
                    // into one unreadable run-on blob. Re-add the newline on every
                    // line, including blank ones (paragraph breaks).
                    for try await line in bytes.lines {
                        continuation.yield(line + "\n")
                    }
                    continuation.finish()
                } catch {
                    continuation.finish(throwing: error)
                }
            }
            continuation.onTermination = { @Sendable _ in task.cancel() }
        }
    }

    // MARK: - Forge (Exploit Compilation)

    public func compileExploit(target: String, anomaly: String) async throws -> String {
        guard let url = URL(string: "/v1/forge/compile", relativeTo: baseURL) else {
            throw APIError.badStatus
        }
        var request = authenticatedRequest(url: url, method: "POST")

        var components = URLComponents(url: url, resolvingAgainstBaseURL: true)!
        components.queryItems = [
            URLQueryItem(name: "target", value: target),
            URLQueryItem(name: "anomaly", value: anomaly),
        ]
        request.url = components.url

        struct ForgeResponse: Decodable {
            let status: String
            let script_path: String
        }

        let (data, response) = try await session.data(for: request)
        guard (response as? HTTPURLResponse)?.statusCode == 200 else {
            throw Self.parseAPIError(data: data, response: response)
        }
        let forgeResponse = try JSONDecoder().decode(ForgeResponse.self, from: data)
        return forgeResponse.script_path
    }

    // MARK: - Server-Sent Events

    /// Stream server-sent events (logs, findings, etc.)
    /// Automatically reconnects with exponential backoff on failure.
    func streamEvents() -> AsyncThrowingStream<SSEEvent, Error> {
        AsyncThrowingStream { continuation in
            let task = Task {
                var attempt = 0
                let maxRetries = 5

                while !Task.isCancelled {
                    guard let url = URL(string: "/v1/events/stream", relativeTo: baseURL) else {
                        continuation.finish(throwing: APIError.badStatus)
                        return
                    }

                    let request = authenticatedRequest(url: url, method: "GET")

                    do {
                        let (bytes, _) = try await session.bytes(for: request)
                        // Reset attempt counter on successful connection
                        attempt = 0

                        var currentEvent = ""
                        var currentData = ""

                        for try await line in bytes.lines {
                            if line.hasPrefix("event: ") {
                                currentEvent = String(line.dropFirst(7)).trimmingCharacters(
                                    in: .whitespaces)
                            } else if line.hasPrefix("data: ") {
                                currentData = String(line.dropFirst(6))
                            } else if line.isEmpty {
                                if !currentEvent.isEmpty && !currentData.isEmpty {
                                    continuation.yield(
                                        SSEEvent(type: currentEvent, data: currentData))
                                }
                                currentEvent = ""
                                currentData = ""
                            }
                        }

                        // If stream ends normally (server closed), we might want to reconnect or finish.
                        print("[SSE] Sync stream ended, reconnecting...")
                    } catch {
                        // Log error only if it's a real error (not connection refused during startup)
                        if ErrorClassifier.shouldLogAsError(error) {
                            print("[SSE] Connection lost: \(error). Reconnecting...")
                        }
                    }

                    attempt += 1
                    if attempt > maxRetries {
                        print("[SSE] Max retries reached. Giving up.")
                        continuation.finish(throwing: APIError.badStatus)
                        return
                    }

                    // Custom backoff: 0, 0.2, 0.5, 1.0, 5.0 seconds
                    await RetryBackoff.sleep(for: attempt)
                }

                continuation.finish()
            }
            continuation.onTermination = { @Sendable _ in task.cancel() }
        }
    }

    // MARK: - Action Approval

    /// Approve a pending action
    public func approveAction(id: String) async throws {
        try await submitActionDecision(id: id, approve: true)
    }

    /// Deny a pending action
    public func denyAction(id: String) async throws {
        try await submitActionDecision(id: id, approve: false)
    }

    private func submitActionDecision(id: String, approve: Bool) async throws {
        let decision = approve ? "approve" : "deny"
        guard let url = URL(string: "/v1/ai/actions/\(id)/\(decision)", relativeTo: baseURL) else {
            throw APIError.badStatus
        }
        let request = authenticatedRequest(url: url, method: "POST")
        let (data, response) = try await session.data(for: request)
        guard let http = response as? HTTPURLResponse, http.statusCode == 200 else {
            throw Self.parseAPIError(data: data, response: response)
        }
        struct DecisionResponse: Decodable {
            let status: String
            let action_id: String
        }
        let result = try JSONDecoder().decode(DecisionResponse.self, from: data)
        guard result.action_id == id, result.status == (approve ? "approved" : "denied") else {
            throw APIError.serverError(
                code: "ACTION_DECISION_MISMATCH",
                message: "The server did not confirm this action decision. The action remains pending."
            )
        }
    }

    // MARK: - Report Generation

    func generateReport(
        target: String,
        scope: String?,
        format: String,
        includeAttackPaths: Bool,
        maxPaths: Int,
        sessionId: String,
        findingId: String? = nil
    ) async throws -> ReportGenerateResponse {
        guard let url = URL(string: "/v1/cortex/reporting/generate", relativeTo: baseURL) else {
            throw APIError.badStatus
        }
        var request = authenticatedRequest(url: url, method: "POST")
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")

        var body: [String: Any] = [
            "target": target,
            "format": format,
            "include_attack_paths": includeAttackPaths,
            "max_paths": maxPaths,
        ]
        if let scope {
            body["scope"] = scope
        }
        // The backend rejects unbound reports: the explicit session selects
        // the only findings/evidence set this request may read.
        body["session_id"] = sessionId
        if let findingId {
            body["finding_id"] = findingId
        }
        request.httpBody = try JSONSerialization.data(withJSONObject: body)

        let (data, response) = try await session.data(for: request)
        guard let http = response as? HTTPURLResponse, (200..<300).contains(http.statusCode) else {
            throw Self.parseAPIError(data: data, response: response)
        }
        return try JSONDecoder().decode(ReportGenerateResponse.self, from: data)
    }

    func fetchPoC(findingId: String, sessionId: String) async throws -> PoCResponse {
        guard
            let basePoCURL = URL(
                string: "/v1/cortex/reporting/poc/\(findingId)", relativeTo: baseURL),
            var components = URLComponents(url: basePoCURL, resolvingAgainstBaseURL: true)
        else {
            throw APIError.badStatus
        }
        components.queryItems = [URLQueryItem(name: "session_id", value: sessionId)]
        guard let url = components.url else { throw APIError.badStatus }
        let request = authenticatedRequest(url: url, method: "GET")
        let (data, response) = try await session.data(for: request)
        guard let http = response as? HTTPURLResponse, (200..<300).contains(http.statusCode) else {
            throw Self.parseAPIError(data: data, response: response)
        }
        return try JSONDecoder().decode(PoCResponse.self, from: data)
    }

    /// Stream report section
    public func streamReportSection(section: String) -> AsyncThrowingStream<String, Error> {
        AsyncThrowingStream { continuation in
            let task = Task {
                guard
                    let url = URL(
                        string: "/v1/report/generate?section=\(section)", relativeTo: baseURL)
                else {
                    continuation.finish(throwing: APIError.badStatus)
                    return
                }
                let request = authenticatedRequest(url: url, method: "GET")

                do {
                    let (bytes, _) = try await session.bytes(for: request)
                    for try await line in bytes.lines {
                        if line.hasPrefix("data: ") {
                            let jsonStr = String(line.dropFirst(6))
                            if jsonStr == "[DONE]" { break }
                            if let data = jsonStr.data(using: .utf8),
                                let obj = try? JSONDecoder().decode(
                                    [String: String].self, from: data),
                                let token = obj["token"]
                            {
                                continuation.yield(token)
                            }
                        }
                    }
                    continuation.finish()
                } catch {
                    continuation.finish(throwing: error)
                }
            }
            continuation.onTermination = { @Sendable _ in task.cancel() }
        }
    }

    // MARK: - Bounty Report

    /// Fetch the bug-bounty report for the most recent (or specified) scan session.
    /// - Parameters:
    ///   - sessionId: Optional specific session; defaults to the active/most-recent session.
    ///   - minSeverity: Minimum severity to include. Defaults to "LOW".
    ///   - format: Report format. "markdown" (default) or "json".
    ///   - platform: Bug-bounty platform hint for formatting. "hackerone" or "bugcrowd".
    func fetchBountyReport(
        sessionId: String? = nil,
        minSeverity: String = "LOW",
        format: String = "markdown",
        platform: String = "hackerone"
    ) async throws -> BountyReportResponse {
        // Choose endpoint: session-specific or latest
        let path: String
        if let sid = sessionId, !sid.isEmpty {
            path = "/v1/scans/sessions/\(sid)/bounty-report"
        } else {
            path = "/v1/scans/bounty-report"
        }

        guard let base = URL(string: path, relativeTo: baseURL),
              var components = URLComponents(url: base, resolvingAgainstBaseURL: true)
        else { throw APIError.badStatus }
        components.queryItems = [
            URLQueryItem(name: "min_severity", value: minSeverity),
            URLQueryItem(name: "format",       value: format),
            URLQueryItem(name: "platform",     value: platform),
        ]
        guard let url = components.url else { throw APIError.badStatus }

        let request = authenticatedRequest(url: url, method: "GET")
        let (data, response) = try await session.data(for: request)
        guard let http = response as? HTTPURLResponse else { throw APIError.badStatus }

        // 204 = backend has no sessions yet — return empty response instead of throwing
        if http.statusCode == 204 {
            return BountyReportResponse(
                sessionId: nil, target: nil, count: 0,
                markdown: "", reports: []
            )
        }

        guard (200..<300).contains(http.statusCode) else {
            throw Self.parseAPIError(data: data, response: response)
        }
        return try JSONDecoder().decode(BountyReportResponse.self, from: data)
    }

    /// Generate a specific report section using the AI
    public func generateReportSection(
        sessionID: String,
        findingID: String? = nil,
        section: String
    ) async throws -> String {
        guard let url = URL(string: "/v1/ai/generate-section", relativeTo: baseURL) else {
            throw URLError(.badURL)
        }

        var request = authenticatedRequest(url: url, method: "POST")
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")

        var payload: [String: Any] = [
            "session_id": sessionID,
            "section": section,
        ]
        if let findingID {
            payload["finding_id"] = findingID
        }

        request.httpBody = try JSONSerialization.data(withJSONObject: payload)

        let (data, response) = try await session.data(for: request)

        guard let httpResponse = response as? HTTPURLResponse else {
            throw URLError(.badServerResponse)
        }

        if httpResponse.statusCode != 200 {
            // Try to parse error
            let body = String(data: data, encoding: .utf8) ?? ""
            print(
                "[SentinelAPIClient] generateReportSection failed: \(httpResponse.statusCode) - \(body)"
            )
            throw URLError(.badServerResponse)
        }

        // Expecting { "content": "markdown..." }
        if let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
            let content = json["content"] as? String
        {
            return content
        }

        return "Error: Could not parse response"
    }
}
