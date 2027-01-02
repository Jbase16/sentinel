import Foundation
import XCTest
@testable import SentinelForge

@MainActor
final class VerifyHandoffTests: XCTestCase {
    private func model() -> VerifyConsoleViewModel {
        let config = URLSessionConfiguration.ephemeral
        config.protocolClasses = [VerifyHandoffProtocol.self]
        return VerifyConsoleViewModel(client: VerifyAPIClient(
            baseURL: URL(string: "http://verify-handoff.invalid")!,
            session: URLSession(configuration: config)
        ))
    }

    private func waitUntil(_ predicate: () -> Bool) async throws {
        for _ in 0..<200 {
            if predicate() { return }
            try await Task.sleep(nanoseconds: 10_000_000)
        }
        XCTFail("Verify fixture operation did not arrive")
    }

    func testFindingCreatesExactWorkbenchAndLoadsAttestationWithoutTargetRequest() async throws {
        VerifyHandoffProtocol.reset(listed: [])
        let vm = model()
        await vm.openFinding(canonicalSessionId: "A", findingId: "finding-A", sourceRevision: "r-A")
        XCTAssertEqual(vm.selectedSessionId, "workbench-A")
        XCTAssertEqual(vm.session?.canonicalSessionId, "A")
        XCTAssertEqual(vm.session?.findingId, "finding-A")
        XCTAssertEqual(vm.requestURL, "https://owned.invalid/A")
        let candidate = try XCTUnwrap(vm.candidate)
        XCTAssertEqual(candidate.sourceSessionId, "A")
        XCTAssertEqual(candidate.sourceRevision, "r-A")
        XCTAssertEqual(candidate.workbenchId, "workbench-A")
        XCTAssertEqual(candidate.reproductionKind, "evidence_attestation")
        XCTAssertFalse(candidate.replayable)
        XCTAssertTrue(candidate.entries.isEmpty)
        XCTAssertNotNil(candidate.attestation)
        XCTAssertEqual(candidate.submissionMarkdown, "# Recorded proof A")
        XCTAssertNil(vm.promoteResult)
        let creates = VerifyHandoffProtocol.requests.filter { $0.method == "POST" }
        XCTAssertEqual(creates.count, 1)
        XCTAssertEqual(creates.first?.path, "/v1/verify/sessions")
        XCTAssertEqual(creates.first?.body?["canonical_session_id"] as? String, "A")
        XCTAssertEqual(creates.first?.body?["finding_id"] as? String, "finding-A")
        XCTAssertFalse(VerifyHandoffProtocol.requests.contains { $0.path.hasSuffix("/exchange") })

        await vm.loadCandidate()
        XCTAssertEqual(vm.promoteResult?.submissionMarkdown, candidate.submissionMarkdown)
        XCTAssertEqual(VerifyHandoffProtocol.requests.filter { $0.method == "POST" }.count, 1)
    }

    func testExactExistingWorkbenchIsReusedAndPreviousEditorStateIsCleared() async throws {
        VerifyHandoffProtocol.reset(listed: ["A", "B"])
        let vm = model()
        await vm.openFinding(canonicalSessionId: "A", findingId: "finding-A", sourceRevision: "r-A")
        XCTAssertEqual(vm.session?.transcript.count, 1)
        XCTAssertTrue(vm.session?.hasPersonaAuth == true)
        vm.requestMethod = "POST"
        vm.requestHeadersRaw = "X-Old: old-context"
        vm.requestBody = "old body"
        vm.selectedExchangeIndices = [0]
        await vm.openFinding(canonicalSessionId: "B", findingId: "finding-B", sourceRevision: "r-B")
        XCTAssertEqual(vm.selectedSessionId, "workbench-B")
        XCTAssertEqual(vm.requestMethod, "GET")
        XCTAssertEqual(vm.requestURL, "https://owned.invalid/B")
        XCTAssertTrue(vm.requestHeadersRaw.isEmpty)
        XCTAssertTrue(vm.requestBody.isEmpty)
        XCTAssertTrue(vm.selectedExchangeIndices.isEmpty)
        XCTAssertEqual(vm.candidate?.findingId, "finding-B")
        XCTAssertFalse(VerifyHandoffProtocol.requests.contains { $0.method == "POST" })
    }

    func testOpenRejectsChangedCreateOrSessionBinding() async throws {
        for changed in ["canonical_session_id", "finding_id", "source_revision", "workbench_id"] {
            VerifyHandoffProtocol.reset(listed: [])
            VerifyHandoffProtocol.configure(createChanges: [changed: "wrong"])
            let vm = model()
            await vm.openFinding(canonicalSessionId: "A", findingId: "finding-A", sourceRevision: "r-A")
            XCTAssertNil(vm.session, changed)
            XCTAssertNil(vm.candidate, changed)
            XCTAssertNotNil(vm.errorMessage, changed)
        }
        for changed in ["canonical_session_id", "finding_id", "workbench_id", "session_id"] {
            VerifyHandoffProtocol.reset(listed: ["A"])
            VerifyHandoffProtocol.configure(sessionChanges: [changed: "wrong"])
            let vm = model()
            await vm.openFinding(canonicalSessionId: "A", findingId: "finding-A", sourceRevision: "r-A")
            XCTAssertNil(vm.session, changed)
            XCTAssertNil(vm.candidate, changed)
            XCTAssertNotNil(vm.errorMessage, changed)
        }
    }

    func testLateOpenCannotReplaceNewFindingOrCreateOldWorkbench() async throws {
        VerifyHandoffProtocol.reset(listed: ["B"])
        VerifyHandoffProtocol.holdNext(path: "/v1/verify/sessions")
        let vm = model()
        let old = Task { await vm.openFinding(canonicalSessionId: "A", findingId: "finding-A", sourceRevision: "r-A") }
        try await waitUntil { VerifyHandoffProtocol.heldCount == 1 }
        await vm.openFinding(canonicalSessionId: "B", findingId: "finding-B", sourceRevision: "r-B")
        VerifyHandoffProtocol.finishHeld()
        await old.value
        XCTAssertEqual(vm.session?.canonicalSessionId, "B")
        XCTAssertEqual(vm.candidate?.findingId, "finding-B")
        XCTAssertFalse(VerifyHandoffProtocol.requests.contains { $0.method == "POST" })
    }

    func testLateCandidateAndPollingResponsesCannotReplaceNewSelection() async throws {
        for path in ["/v1/verify/sessions/workbench-A/candidate", "/v1/verify/sessions/workbench-A"] {
            VerifyHandoffProtocol.reset(listed: ["A", "B"])
            let vm = model()
            await vm.openFinding(canonicalSessionId: "A", findingId: "finding-A", sourceRevision: "r-A")
            VerifyHandoffProtocol.holdNext(path: path)
            let old = Task {
                if path.hasSuffix("candidate") { await vm.loadCandidate() }
                else { await vm.refresh() }
            }
            try await waitUntil { VerifyHandoffProtocol.heldCount == 1 }
            await vm.openFinding(canonicalSessionId: "B", findingId: "finding-B", sourceRevision: "r-B")
            VerifyHandoffProtocol.finishHeld()
            await old.value
            XCTAssertEqual(vm.session?.canonicalSessionId, "B", path)
            XCTAssertEqual(vm.candidate?.findingId, "finding-B", path)
            XCTAssertNil(vm.promoteResult, path)
            XCTAssertNil(vm.errorMessage, path)
        }
    }

    func testCandidateBindingChangesAndHoldKeepWorkbenchWithoutReport() async throws {
        for changed in ["source_session_id", "source_revision", "workbench_id", "finding_id"] {
            VerifyHandoffProtocol.reset(listed: ["A"])
            VerifyHandoffProtocol.configure(candidateChanges: [changed: "wrong"])
            let vm = model()
            await vm.openFinding(canonicalSessionId: "A", findingId: "finding-A", sourceRevision: "r-A")
            XCTAssertEqual(vm.session?.canonicalSessionId, "A", changed)
            XCTAssertNil(vm.candidate, changed)
            XCTAssertNil(vm.promoteResult, changed)
            XCTAssertNotNil(vm.errorMessage, changed)
        }
        VerifyHandoffProtocol.reset(listed: ["A"])
        VerifyHandoffProtocol.configure(candidateStatus: 400)
        let vm = model()
        await vm.openFinding(canonicalSessionId: "A", findingId: "finding-A", sourceRevision: "r-A")
        XCTAssertNotNil(vm.session)
        XCTAssertNil(vm.candidate)
        XCTAssertNotNil(vm.errorMessage)
        VerifyHandoffProtocol.configure(candidateStatus: 200)
        await vm.loadCandidate()
        XCTAssertNotNil(vm.promoteResult)
        XCTAssertNil(vm.errorMessage)
        XCTAssertFalse(VerifyHandoffProtocol.requests.contains { $0.method == "POST" })
    }

    func testRecipeRetainsStructuredReproductionAndClearInvalidatesPendingCandidate() async throws {
        VerifyHandoffProtocol.reset(listed: ["A"])
        VerifyHandoffProtocol.configure(recipe: true)
        let vm = model()
        await vm.openFinding(canonicalSessionId: "A", findingId: "finding-A", sourceRevision: "r-A")
        XCTAssertEqual(vm.candidate?.reproductionKind, "replayable_recipe")
        XCTAssertTrue(vm.candidate?.replayable == true)
        XCTAssertEqual(vm.candidate?.entries.count, 1)
        XCTAssertNil(vm.candidate?.attestation)
        VerifyHandoffProtocol.holdNext(path: "/v1/verify/sessions/workbench-A/candidate")
        let pending = Task { await vm.loadCandidate() }
        try await waitUntil { VerifyHandoffProtocol.heldCount == 1 }
        vm.clearSelection()
        VerifyHandoffProtocol.finishHeld()
        await pending.value
        XCTAssertNil(vm.selectedSessionId)
        XCTAssertNil(vm.session)
        XCTAssertNil(vm.candidate)
        XCTAssertNil(vm.promoteResult)
        XCTAssertNil(vm.errorMessage)
    }

    func testPollingDoesNotSilentlySelectAnUnrelatedWorkbench() async throws {
        VerifyHandoffProtocol.reset(listed: ["A"])
        let vm = model()
        await vm.refresh()
        XCTAssertEqual(vm.sessions.count, 1)
        XCTAssertNil(vm.selectedSessionId)
        XCTAssertNil(vm.session)
        XCTAssertEqual(VerifyHandoffProtocol.requests.count, 1)
    }

    func testManualWorkbenchAcceptsFreshRevisionWhileFindingHandoffStaysPinned() async throws {
        VerifyHandoffProtocol.reset(listed: ["A"])
        let manual = model()
        await manual.openFinding(canonicalSessionId: "A", findingId: "finding-A")
        XCTAssertEqual(manual.candidate?.sourceRevision, "r-A")
        VerifyHandoffProtocol.configure(candidateChanges: ["source_revision": "r-new"])
        await manual.loadCandidate()
        XCTAssertEqual(manual.candidate?.sourceRevision, "r-new")
        XCTAssertNil(manual.errorMessage)

        let exact = model()
        await exact.openFinding(canonicalSessionId: "A", findingId: "finding-A", sourceRevision: "r-A")
        XCTAssertNil(exact.candidate)
        XCTAssertNotNil(exact.errorMessage)
    }

    func testFailedManualSendClearsCachedCandidateAndSerializesOtherActions() async throws {
        VerifyHandoffProtocol.reset(listed: ["A"])
        let vm = model()
        await vm.openFinding(canonicalSessionId: "A", findingId: "finding-A", sourceRevision: "r-A")
        vm.promoteResult = try XCTUnwrap(vm.candidate)
        VerifyHandoffProtocol.configure(exchangeStatus: 500)
        VerifyHandoffProtocol.holdNext(path: "/v1/verify/sessions/workbench-A/exchange")
        let sending = Task { await vm.sendRequest() }
        try await waitUntil { VerifyHandoffProtocol.heldCount == 1 }
        XCTAssertNil(vm.candidate)
        XCTAssertNil(vm.promoteResult)
        XCTAssertTrue(vm.isSending)
        let requestsBefore = VerifyHandoffProtocol.requests.count
        await vm.loadCandidate()
        await vm.promoteSelected()
        await vm.sendRequest()
        XCTAssertEqual(VerifyHandoffProtocol.requests.count, requestsBefore)
        VerifyHandoffProtocol.finishHeld()
        await sending.value
        XCTAssertFalse(vm.isSending)
        XCTAssertNil(vm.candidate)
        XCTAssertNil(vm.promoteResult)
        XCTAssertNotNil(vm.session)
        XCTAssertNotNil(vm.errorMessage)
    }
}

private final class VerifyHandoffProtocol: URLProtocol {
    struct RecordedRequest {
        let path: String
        let method: String
        let body: [String: Any]?
    }

    private static let lock = NSLock()
    private static var listed: [String] = []
    private static var captured: [RecordedRequest] = []
    private static var createChanges: [String: Any] = [:]
    private static var sessionChanges: [String: Any] = [:]
    private static var candidateChanges: [String: Any] = [:]
    private static var candidateStatus = 200
    private static var exchangeStatus = 200
    private static var recipe = false
    private static var heldPath: String?
    private static var held: [(VerifyHandoffProtocol, Int, Data)] = []

    static var requests: [RecordedRequest] {
        lock.lock(); defer { lock.unlock() }
        return captured
    }
    static var heldCount: Int {
        lock.lock(); defer { lock.unlock() }
        return held.count
    }
    static func reset(listed: [String]) {
        lock.lock(); defer { lock.unlock() }
        self.listed = listed
        captured = []; createChanges = [:]; sessionChanges = [:]; candidateChanges = [:]
        candidateStatus = 200; exchangeStatus = 200; recipe = false; heldPath = nil; held = []
    }
    static func configure(createChanges: [String: Any]? = nil, sessionChanges: [String: Any]? = nil,
                          candidateChanges: [String: Any]? = nil, candidateStatus: Int? = nil,
                          recipe: Bool? = nil, exchangeStatus: Int? = nil) {
        lock.lock(); defer { lock.unlock() }
        if let createChanges { self.createChanges = createChanges }
        if let sessionChanges { self.sessionChanges = sessionChanges }
        if let candidateChanges { self.candidateChanges = candidateChanges }
        if let candidateStatus { self.candidateStatus = candidateStatus }
        if let recipe { self.recipe = recipe }
        if let exchangeStatus { self.exchangeStatus = exchangeStatus }
    }
    static func holdNext(path: String) {
        lock.lock(); defer { lock.unlock() }
        heldPath = path
    }
    static func finishHeld() {
        lock.lock()
        let pending = held
        held = []
        lock.unlock()
        for (request, status, data) in pending { request.finish(status: status, data: data) }
    }

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

    private static func sessionBody(_ key: String) -> [String: Any] {
        ["session_id": "workbench-\(key)", "canonical_session_id": key,
         "workbench_id": "workbench-\(key)", "finding_id": "finding-\(key)",
         "source_revision": "r-\(key)", "target_url": "https://owned.invalid/\(key)",
         "target_origin": "https://owned.invalid", "allowed_origins": ["https://owned.invalid"],
         "has_persona_auth": true, "persona_name": "owned fixture", "transcript_length": 1,
         "transcript": [["id": "exchange-\(key)", "method": "GET", "url": "https://owned.invalid/\(key)",
                         "headers": [:], "request_body": "", "response_status": 200,
                         "response_headers": [:], "response_body": "owned fixture",
                         "response_elapsed_ms": 1, "timestamp": 1]],
         "available_proof_bindings": [], "created_at": 1, "last_activity_at": 1]
    }

    private static func candidateBody(_ key: String) -> [String: Any] {
        var body: [String: Any] = [
            "source_session_id": key, "source_revision": "r-\(key)", "workbench_id": "workbench-\(key)",
            "candidate_digest": "candidate-\(key)", "render_digest": "render-\(key)",
            "finding_id": "finding-\(key)", "target_url": "https://owned.invalid",
            "lineage_digest": "lineage-\(key)", "reproduction_kind": "evidence_attestation",
            "replayable": false, "attestation": ["kind": "owned_fixture"], "entry_count": 0,
            "steps_to_reproduce": [], "placeholder_legend": [:], "entries": [],
            "submission_markdown": "# Recorded proof \(key)",
        ]
        if recipe {
            body["reproduction_kind"] = "replayable_recipe"
            body["replayable"] = true
            body["attestation"] = NSNull()
            body["entry_count"] = 1
            body["entries"] = [["index": 0, "method": "GET", "url": "https://owned.invalid",
                                "prose": "Read owned fixture", "curl": "curl https://owned.invalid",
                                "response_status": 200, "response_excerpt": "owned fixture",
                                "markdown": "Read owned fixture"]]
        }
        body.merge(candidateChanges) { _, changed in changed }
        return body
    }

    override func startLoading() {
        var bodyData = request.httpBody
        if bodyData == nil, let stream = request.httpBodyStream {
            stream.open(); defer { stream.close() }
            var collected = Data()
            var buffer = [UInt8](repeating: 0, count: 4096)
            while stream.hasBytesAvailable {
                let count = stream.read(&buffer, maxLength: buffer.count)
                if count <= 0 { break }
                collected.append(contentsOf: buffer.prefix(count))
            }
            bodyData = collected
        }
        let body = bodyData.flatMap { try? JSONSerialization.jsonObject(with: $0) as? [String: Any] }
        let path = request.url?.path ?? ""
        Self.lock.lock()
        Self.captured.append(RecordedRequest(path: path, method: request.httpMethod ?? "GET", body: body))
        var status = 200
        let payload: Any
        if path == "/v1/verify/sessions", request.httpMethod == "POST" {
            let key = body?["canonical_session_id"] as? String ?? "invalid"
            var created = Self.sessionBody(key)
            created.merge(Self.createChanges) { _, changed in changed }
            payload = created
        } else if path == "/v1/verify/sessions" {
            payload = Self.listed.map(Self.sessionBody)
        } else if path.hasSuffix("/candidate") {
            let key = String(path.split(separator: "/").dropLast().last?.dropFirst("workbench-".count) ?? "")
            status = Self.candidateStatus
            if status == 200 {
                payload = Self.candidateBody(key)
            } else {
                payload = ["detail": "Current proof is held"]
            }
        } else if path.hasSuffix("/exchange") {
            status = Self.exchangeStatus
            payload = ["detail": "Fixture exchange failed"]
        } else if path.hasPrefix("/v1/verify/sessions/workbench-") {
            let key = String(path.split(separator: "/").last?.dropFirst("workbench-".count) ?? "")
            var selected = Self.sessionBody(key)
            selected.merge(Self.sessionChanges) { _, changed in changed }
            payload = selected
        } else {
            status = 404
            payload = ["detail": "Unexpected fixture request"]
        }
        let data = try! JSONSerialization.data(withJSONObject: payload)
        if Self.heldPath == path {
            Self.heldPath = nil
            Self.held.append((self, status, data))
            Self.lock.unlock()
            return
        }
        Self.lock.unlock()
        finish(status: status, data: data)
    }

    private func finish(status: Int, data: Data) {
        let response = HTTPURLResponse(url: request.url!, statusCode: status,
                                       httpVersion: nil, headerFields: nil)!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: data)
        client?.urlProtocolDidFinishLoading(self)
    }

    override func stopLoading() {}
}
