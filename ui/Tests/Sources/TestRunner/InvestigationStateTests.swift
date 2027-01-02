import Foundation
import XCTest
@testable import SentinelForge

@MainActor
final class InvestigationStateTests: XCTestCase {
    private func makeState() -> HelixAppState {
        InvestigationProtocol.reset()
        let config = URLSessionConfiguration.ephemeral
        config.protocolClasses = [InvestigationProtocol.self]
        return HelixAppState(llm: LLMService(), apiClient: SentinelAPIClient(
            baseURL: URL(string: "http://investigation.invalid")!,
            session: URLSession(configuration: config)))
    }

    private func results(_ id: String, revision: String = "r1", findings: Bool = true) throws -> SentinelResults {
        try JSONDecoder().decode(SentinelResults.self, from: JSONSerialization.data(withJSONObject:
            resultBody(id, revision: revision, findings: findings)))
    }

    private func resultBody(_ id: String, revision: String = "r1", findings: Bool = true) -> [String: Any] {
        ["scan": ["session_id": id, "target": "https://owned.invalid", "status": "running"],
         "canonical_revision": revision,
         "findings": findings ? [["id": "finding-1", "type": "test", "severity": "LOW"]] : []]
    }

    private func reportBody(_ id: String, markdown: String) -> [String: Any] {
        ["session_id": id, "canonical_revision": "r1", "count": 0, "markdown": markdown, "reports": []]
    }

    private func graphBody(_ id: String, hash: String = "graph", revision: String = "r1") -> [String: Any] {
        ["session_id": id, "evidence_revision": revision, "graph_hash": hash,
         "nodes": [], "edges": [], "count": ["nodes": 0, "edges": 0]]
    }

    private func statusBody(_ id: String, running: Bool) -> [String: Any] {
        ["status": "ok", "scan_running": running, "scan_state": ["session_id": id]]
    }

    private var generatedReport: [String: Any] {
        ["source_session_id": "A", "source_revision": "r1",
         "report_id": "report-A", "candidate_digest": "candidate", "render_digest": "render",
         "canonical_revision": "candidate-revision", "target": "https://owned.invalid",
         "format": "markdown", "content": "old report", "claims": [:]]
    }

    private var poc: [String: Any] {
        ["finding_id": "finding-1", "title": "old diagnostic", "risk": "low",
         "safe": true, "commands": [], "notes": [], "created_at": ""]
    }

    private func bountyFinding(owner: String? = "child", revision: String? = "child-r1") throws -> BountyFindingReport {
        var body: [String: Any] = [
            "finding_id": "finding-1", "title": "Retained finding", "severity": "LOW",
            "markdown": "retained draft",
        ]
        if let owner { body["canonical_session_id"] = owner }
        if let revision { body["source_revision"] = revision }
        return try JSONDecoder().decode(BountyFindingReport.self,
            from: JSONSerialization.data(withJSONObject: body))
    }

    private func candidate(
        owner: String = "A", revision: String = "r1", finding: String = "finding-1",
        workbench: String = "workbench", markdown: String = "exact retained candidate"
    ) throws -> VerifyPromoteResult {
        let body: [String: Any] = [
            "source_session_id": owner, "source_revision": revision, "workbench_id": workbench,
            "candidate_digest": "exact-candidate", "render_digest": "exact-render",
            "finding_id": finding, "target_url": "https://owned.invalid", "entry_count": 0,
            "steps_to_reproduce": [], "placeholder_legend": [:], "entries": [],
            "submission_markdown": markdown, "reproduction_kind": "evidence_attestation",
            "replayable": false, "lineage_digest": "lineage", "attestation": ["label": "recorded evidence"],
        ]
        return try JSONDecoder().decode(VerifyPromoteResult.self,
            from: JSONSerialization.data(withJSONObject: body))
    }

    private func waitUntil(_ condition: () -> Bool) async throws {
        for _ in 0..<200 {
            if condition() { return }
            try await Task.sleep(nanoseconds: 10_000_000)
        }
        XCTFail("Expected asynchronous state was not reached")
    }

    func testSessionChangeClearsReportsAndFindingsImmediately() throws {
        let state = makeState()
        state.selectScanSession("A")
        state.apiResults = try results("A")
        state.engineStatus = try JSONDecoder().decode(EngineStatus.self,
            from: JSONSerialization.data(withJSONObject: statusBody("A", running: false)))
        state.activeReportMarkdown = "A report"
        state.bountyReport = BountyReportResponse(sessionId: "A", target: nil, count: 0,
                                                 markdown: "A bounty", reports: [])
        state.activePoCByFindingId["finding-1"] = try JSONDecoder().decode(
            PoCResponse.self, from: JSONSerialization.data(withJSONObject: poc))
        state.selectScanSession("B")
        XCTAssertNil(state.apiResults)
        XCTAssertNil(state.engineStatus)
        XCTAssertTrue(state.activeReportMarkdown.isEmpty)
        XCTAssertTrue(state.activePoCByFindingId.isEmpty)
        XCTAssertNil(state.bountyReport)
        XCTAssertEqual(state.activeScanSessionID, "B")
    }

    func testLateReportAndPoCCannotRepopulateAnotherScan() async throws {
        let state = makeState()
        state.selectScanSession("A")
        state.apiResults = try results("A")
        let report = Task { await state.generateReport(target: "https://owned.invalid") }
        let diagnostic = Task { await state.fetchPoC(findingId: "finding-1") }
        try await waitUntil { InvestigationProtocol.count == 2 }
        state.selectScanSession("B")
        state.apiResults = try results("B", findings: false)
        InvestigationProtocol.finish(pathSuffix: "/generate", body: generatedReport)
        InvestigationProtocol.finish(pathSuffix: "/finding-1", body: poc)
        await report.value
        await diagnostic.value
        XCTAssertTrue(state.activeReportMarkdown.isEmpty)
        XCTAssertTrue(state.activePoCByFindingId.isEmpty)
        XCTAssertEqual(state.apiResults?.scan?.sessionId, "B")
    }

    func testLateResultsCannotReplaceNewEmptyScan() async throws {
        let state = makeState()
        state.selectScanSession("A")
        state.apiResults = try results("A")
        state.refreshResults()
        try await waitUntil { InvestigationProtocol.count == 1 }
        state.selectScanSession("B")
        state.refreshResults()
        try await waitUntil { InvestigationProtocol.count == 2 }
        InvestigationProtocol.finish(index: 1, body: resultBody("B", findings: false))
        try await waitUntil { state.apiResults?.scan?.sessionId == "B" }
        InvestigationProtocol.finish(index: 0, body: resultBody("A"))
        try await Task.sleep(nanoseconds: 30_000_000)
        XCTAssertEqual(state.apiResults?.scan?.sessionId, "B")
        XCTAssertEqual(state.apiResults?.findings?.count, 0)
    }

    func testRevisionChangeInvalidatesVisibleAndInFlightReport() async throws {
        let state = makeState()
        state.selectScanSession("A")
        state.apiResults = try results("A")
        state.bountyReport = BountyReportResponse(sessionId: "A", target: nil, count: 0,
                                                 markdown: "old", reports: [])
        let report = Task { await state.generateReport(target: "https://owned.invalid") }
        state.refreshResults()
        try await waitUntil { InvestigationProtocol.count == 2 }
        InvestigationProtocol.finish(pathSuffix: "/results", body: resultBody("A", revision: "r2"))
        try await waitUntil { state.apiResults?.canonicalRevision == "r2" }
        InvestigationProtocol.finish(pathSuffix: "/generate", body: generatedReport)
        await report.value
        XCTAssertNil(state.bountyReport)
        XCTAssertTrue(state.activeReportMarkdown.isEmpty)
    }

    func testBountyRefreshOrderAndWrongSessionAreEnforced() async throws {
        let state = makeState()
        state.selectScanSession("A")
        state.refreshBountyReport()
        try await waitUntil { InvestigationProtocol.count == 1 }
        state.bountyMinSeverity = "HIGH"
        state.refreshBountyReport()
        try await waitUntil { InvestigationProtocol.count == 2 }
        InvestigationProtocol.finish(index: 1, body: reportBody("A", markdown: "current filter"))
        try await waitUntil { state.bountyReport?.markdown == "current filter" }
        InvestigationProtocol.finish(index: 0, body: reportBody("A", markdown: "old filter"))
        try await Task.sleep(nanoseconds: 30_000_000)
        XCTAssertEqual(state.bountyReport?.markdown, "current filter")
        state.refreshBountyReport()
        try await waitUntil { InvestigationProtocol.count == 3 }
        InvestigationProtocol.finish(index: 2, body: reportBody("B", markdown: "wrong session"))
        try await waitUntil { !state.bountyReportIsLoading }
        XCTAssertNil(state.bountyReport)
        XCTAssertNotNil(state.bountyReportError)
    }

    func testLateBountyFailureDoesNotWriteAnErrorIntoNewScan() async throws {
        let state = makeState()
        state.selectScanSession("A")
        state.refreshBountyReport()
        try await waitUntil { InvestigationProtocol.count == 1 }
        state.selectScanSession("B")
        InvestigationProtocol.finish(index: 0, status: 500, body: ["message": "A failed"])
        try await Task.sleep(nanoseconds: 30_000_000)
        XCTAssertNil(state.bountyReportError)
        XCTAssertFalse(state.bountyReportIsLoading)
        XCTAssertNil(state.bountyReport)
    }

    func testNoSelectedSessionDoesNotFetchLatestReport() async throws {
        let state = makeState()
        state.refreshBountyReport()
        await state.generateReport(target: "https://owned.invalid")
        await state.fetchPoC(findingId: "finding-1")
        XCTAssertEqual(InvestigationProtocol.count, 0)
    }

    func testCurrentReportAndDiagnosticAreRetained() async throws {
        let state = makeState()
        state.selectScanSession("A")
        state.apiResults = try results("A")
        let report = Task { await state.generateReport(target: "https://owned.invalid") }
        let diagnostic = Task { await state.fetchPoC(findingId: "finding-1") }
        try await waitUntil { InvestigationProtocol.count == 2 }
        InvestigationProtocol.finish(pathSuffix: "/generate", body: generatedReport)
        InvestigationProtocol.finish(pathSuffix: "/finding-1", body: poc)
        await report.value
        await diagnostic.value
        XCTAssertEqual(state.activeReportMarkdown, "old report")
        XCTAssertEqual(state.activePoCByFindingId["finding-1"]?.title, "old diagnostic")
    }

    func testSameSessionReportWithWrongSourceRevisionIsRejected() async throws {
        let state = makeState()
        state.selectScanSession("A")
        state.apiResults = try results("A", revision: "r2")
        let report = Task { await state.generateReport(target: "https://owned.invalid") }
        state.refreshBountyReport()
        try await waitUntil { InvestigationProtocol.count == 2 }
        InvestigationProtocol.finish(pathSuffix: "/generate", body: generatedReport)
        InvestigationProtocol.finish(pathSuffix: "/bounty-report", body: reportBody("A", markdown: "stale"))
        await report.value
        try await waitUntil { !state.bountyReportIsLoading }
        XCTAssertNil(state.activeReportMeta)
        XCTAssertTrue(state.activeReportMarkdown.hasPrefix("Report generation failed:"))
        XCTAssertNil(state.bountyReport)
        XCTAssertNotNil(state.bountyReportError)
    }

    func testGraphOrderingAndResultsRevisionAreEnforcedByAppState() async throws {
        let state = makeState()
        state.selectScanSession("A")
        state.apiResults = try results("A")
        state.refreshGraph()
        try await waitUntil { InvestigationProtocol.count == 1 }
        state.refreshGraph()
        try await waitUntil { InvestigationProtocol.count == 2 }
        InvestigationProtocol.finish(index: 1, body: graphBody("A", hash: "current"))
        try await waitUntil { state.latestPressureGraph?.graphHash == "current" }
        InvestigationProtocol.finish(index: 0, body: graphBody("A", hash: "old"))
        try await Task.sleep(nanoseconds: 30_000_000)
        XCTAssertEqual(state.latestPressureGraph?.graphHash, "current")

        state.refreshResults()
        try await waitUntil { InvestigationProtocol.count == 3 }
        InvestigationProtocol.finish(index: 2, body: resultBody("A", revision: "r2"))
        try await waitUntil { InvestigationProtocol.count == 4 }
        XCTAssertNil(state.latestPressureGraph)
        InvestigationProtocol.finish(index: 3, body: graphBody("A", revision: "r1"))
        try await Task.sleep(nanoseconds: 30_000_000)
        XCTAssertNil(state.latestPressureGraph)
        state.refreshGraph()
        try await waitUntil { InvestigationProtocol.count == 5 }
        InvestigationProtocol.finish(index: 4, body: graphBody("A", revision: "r2"))
        try await waitUntil { state.latestPressureGraph?.evidenceRevision == "r2" }
    }

    func testMissingResultsClearReportAndGraph() async throws {
        let state = makeState()
        state.selectScanSession("A")
        state.apiResults = try results("A")
        state.activeReportMarkdown = "cached"
        state.refreshGraph()
        try await waitUntil { InvestigationProtocol.count == 1 }
        InvestigationProtocol.finish(index: 0, body: graphBody("A"))
        try await waitUntil { state.latestPressureGraph != nil }
        state.refreshResults()
        try await waitUntil { InvestigationProtocol.count == 2 }
        InvestigationProtocol.finish(index: 1, status: 204, body: [:])
        try await waitUntil { state.apiResults == nil }
        XCTAssertTrue(state.activeReportMarkdown.isEmpty)
        XCTAssertNil(state.latestPressureGraph)
    }

    func testResultsFirstBootstrapRefreshesStatusAndRejectsEarlierReply() async throws {
        let state = makeState()
        state.refreshStatus()
        try await waitUntil { InvestigationProtocol.count == 1 }
        state.refreshResults()
        try await waitUntil { InvestigationProtocol.count == 2 }
        InvestigationProtocol.finish(index: 1, body: resultBody("A"))
        try await waitUntil { InvestigationProtocol.count == 4 }
        // Bootstrap schedules a new status and graph request after selecting A.
        let freshStatus = InvestigationProtocol.index(pathSuffix: "/status", after: 1)!
        let graph = InvestigationProtocol.index(pathSuffix: "/graph", after: 1)!
        InvestigationProtocol.finish(index: freshStatus, body: statusBody("A", running: true))
        InvestigationProtocol.finish(index: graph, body: graphBody("A"))
        try await waitUntil { state.engineStatus?.scanRunning == true }
        InvestigationProtocol.finish(index: 0, body: statusBody("old-session", running: false))
        try await Task.sleep(nanoseconds: 30_000_000)
        XCTAssertEqual(state.activeScanSessionID, "A")
        XCTAssertEqual(state.engineStatus?.scanState?.sessionId, "A")
        XCTAssertTrue(state.isScanRunning)
    }

    func testVerifyFindingNavigationUsesOnlyTheCurrentSessionFindingAndRevision() throws {
        let state = makeState()
        state.selectScanSession("A")
        state.apiResults = try results("B")
        state.openFindingInVerify("finding-1")
        XCTAssertNil(state.verifyFindingRequest)
        state.apiResults = try results("A")
        state.openFindingInVerify("missing")
        XCTAssertNil(state.verifyFindingRequest)
        state.apiResults = try results("A", revision: "")
        state.openFindingInVerify("finding-1")
        XCTAssertNil(state.verifyFindingRequest)
        state.apiResults = try results("A")
        state.openFindingInVerify("finding-1")
        let request = try XCTUnwrap(state.verifyFindingRequest)
        XCTAssertEqual(request.canonicalSessionId, "A")
        XCTAssertEqual(request.findingId, "finding-1")
        XCTAssertEqual(request.sourceRevision, "r1")
        state.openFindingInVerify("finding-1")
        XCTAssertNotEqual(state.verifyFindingRequest?.id, request.id)
        XCTAssertEqual(InvestigationProtocol.count, 0)
    }

    func testBountyFindingNavigationPreservesLinkedAssessmentOwner() throws {
        let state = makeState()
        state.selectScanSession("parent")
        state.apiResults = try results("parent", findings: false)
        let child = try bountyFinding()
        let anotherOwner = try bountyFinding(owner: "other-child")
        let legacy = try bountyFinding(owner: nil, revision: nil)
        XCTAssertNotEqual(child.id, anotherOwner.id)
        XCTAssertEqual(legacy.id, legacy.findingId)
        state.bountyReport = BountyReportResponse(sessionId: "parent", target: nil, count: 1,
            markdown: "linked evidence", reports: [child], canonicalRevision: "r1")
        state.openBountyFindingInVerify(child)
        let request = try XCTUnwrap(state.verifyFindingRequest)
        XCTAssertEqual(request.canonicalSessionId, "child")
        XCTAssertEqual(request.sourceRevision, "child-r1")
        XCTAssertEqual(request.findingId, child.findingId)
        XCTAssertTrue(state.openVerifiedReport(
            try candidate(owner: "child", revision: "child-r1"), requestID: request.id))
        XCTAssertEqual(state.activeScanSessionID, "parent")
        XCTAssertEqual(state.activeVerifiedReport?.sourceSessionId, "child")
        XCTAssertEqual(InvestigationProtocol.count, 0)
    }

    func testBountyFindingNavigationRejectsUnknownStaleAndUnownedEntries() throws {
        let state = makeState()
        state.selectScanSession("parent")
        state.apiResults = try results("parent", findings: false)
        let child = try bountyFinding()
        state.bountyReport = BountyReportResponse(sessionId: "parent", target: nil, count: 1,
            markdown: "linked evidence", reports: [child], canonicalRevision: "r1")
        state.openBountyFindingInVerify(try bountyFinding(owner: "unknown-child"))
        state.openBountyFindingInVerify(try bountyFinding(revision: "old-child-revision"))
        state.openBountyFindingInVerify(try bountyFinding(owner: nil, revision: nil))
        XCTAssertNil(state.verifyFindingRequest)
        state.apiResults = try results("parent", revision: "r2")
        state.openBountyFindingInVerify(child)
        XCTAssertNil(state.verifyFindingRequest)
        state.apiResults = try results("foreign-parent", revision: "r1")
        state.openBountyFindingInVerify(child)
        XCTAssertNil(state.verifyFindingRequest)
        state.apiResults = try results("parent")
        state.bountyReport = BountyReportResponse(sessionId: "foreign-parent", target: nil, count: 1,
            markdown: "wrong parent", reports: [child], canonicalRevision: "r1")
        state.openBountyFindingInVerify(child)
        XCTAssertNil(state.verifyFindingRequest)
    }

    func testVerifiedReportHandoffRejectsMismatchedMissingAndSupersededContext() throws {
        let state = makeState()
        let valid = try candidate()
        XCTAssertFalse(state.openVerifiedReport(valid, requestID: UUID()))
        state.selectScanSession("A")
        state.apiResults = try results("A")
        state.openFindingInVerify("finding-1")
        let request = try XCTUnwrap(state.verifyFindingRequest)
        for mismatched in [
            try candidate(owner: "B"), try candidate(revision: "r2"),
            try candidate(finding: "other"), try candidate(workbench: ""), try candidate(markdown: ""),
        ] {
            XCTAssertFalse(state.openVerifiedReport(mismatched, requestID: request.id))
        }
        XCTAssertNil(state.activeVerifiedReport)
        state.openFindingInVerify("finding-1")
        XCTAssertFalse(state.openVerifiedReport(valid, requestID: request.id))
        let currentRequest = try XCTUnwrap(state.verifyFindingRequest)
        XCTAssertTrue(state.openVerifiedReport(valid, requestID: currentRequest.id))
        XCTAssertEqual(state.activeReportMarkdown, valid.submissionMarkdown)
        XCTAssertEqual(state.activeVerifiedReport?.candidateDigest, valid.candidateDigest)
        state.openFindingInVerify("finding-1")
        XCTAssertTrue(state.activeReportMarkdown.isEmpty)
        XCTAssertNil(state.activeVerifiedReport)
        state.selectScanSession("B")
        XCTAssertNil(state.verifyFindingRequest)
        XCTAssertNil(state.activeVerifiedReport)
        XCTAssertFalse(state.openVerifiedReport(valid, requestID: currentRequest.id))
    }

    func testSourceRevisionChangeInvalidatesVerifyNavigationAndOpenedCandidate() async throws {
        let state = makeState()
        state.selectScanSession("A")
        state.apiResults = try results("A")
        state.openFindingInVerify("finding-1")
        let request = try XCTUnwrap(state.verifyFindingRequest)
        let valid = try candidate()
        XCTAssertTrue(state.openVerifiedReport(valid, requestID: request.id))
        state.refreshResults()
        try await waitUntil { InvestigationProtocol.count == 1 }
        InvestigationProtocol.finish(pathSuffix: "/results", body: resultBody("A", revision: "r2"))
        try await waitUntil { state.apiResults?.canonicalRevision == "r2" }
        XCTAssertNil(state.verifyFindingRequest)
        XCTAssertNil(state.activeVerifiedReport)
        XCTAssertTrue(state.activeReportMarkdown.isEmpty)
        XCTAssertFalse(state.openVerifiedReport(valid, requestID: request.id))
    }

    func testLateGeneratedReportCannotOverwriteTheExactOpenedCandidate() async throws {
        let state = makeState()
        state.selectScanSession("A")
        state.apiResults = try results("A")
        let generated = Task { await state.generateReport(target: "https://owned.invalid") }
        try await waitUntil { InvestigationProtocol.count == 1 }
        state.openFindingInVerify("finding-1")
        let request = try XCTUnwrap(state.verifyFindingRequest)
        let valid = try candidate()
        XCTAssertTrue(state.openVerifiedReport(valid, requestID: request.id))
        InvestigationProtocol.finish(pathSuffix: "/generate", body: generatedReport)
        await generated.value
        XCTAssertEqual(state.activeReportMarkdown, valid.submissionMarkdown)
        XCTAssertEqual(state.activeVerifiedReport?.candidateDigest, valid.candidateDigest)
        XCTAssertNil(state.activeReportMeta)
    }
}

private final class InvestigationProtocol: URLProtocol {
    private static let lock = NSLock()
    private static var pending: [InvestigationProtocol] = []

    static func reset() { lock.lock(); pending = []; lock.unlock() }
    static var count: Int { lock.lock(); defer { lock.unlock() }; return pending.count }
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() { Self.lock.lock(); Self.pending.append(self); Self.lock.unlock() }
    override func stopLoading() {}

    static func index(pathSuffix: String, after: Int) -> Int? {
        lock.lock(); defer { lock.unlock() }
        return pending.indices.first { $0 > after && pending[$0].request.url?.path.hasSuffix(pathSuffix) == true }
    }

    static func finish(pathSuffix: String, body: [String: Any]) {
        lock.lock()
        let index = pending.firstIndex { $0.request.url?.path.hasSuffix(pathSuffix) == true }
        lock.unlock()
        guard let index else { XCTFail("Missing intercepted request ending in \(pathSuffix)"); return }
        finish(index: index, body: body)
    }

    static func finish(index: Int, status: Int = 200, body: [String: Any]) {
        lock.lock(); let task = pending[index]; lock.unlock()
        let response = HTTPURLResponse(url: task.request.url!, statusCode: status,
                                       httpVersion: nil, headerFields: nil)!
        task.client?.urlProtocol(task, didReceive: response, cacheStoragePolicy: .notAllowed)
        task.client?.urlProtocol(task, didLoad: try! JSONSerialization.data(withJSONObject: body))
        task.client?.urlProtocolDidFinishLoading(task)
    }
}
