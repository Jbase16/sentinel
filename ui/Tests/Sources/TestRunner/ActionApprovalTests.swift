import Foundation
import XCTest
@testable import SentinelForge

@MainActor
final class ActionApprovalTests: XCTestCase {
    private func makeClient() -> SentinelAPIClient {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.protocolClasses = [ActionDecisionProtocol.self]
        return SentinelAPIClient(
            baseURL: URL(string: "http://action-decisions.test")!,
            session: URLSession(configuration: configuration)
        )
    }

    private func action(_ id: String) -> PendingAction {
        PendingAction(id: id, tool: "nuclei", args: [], reason: "Owned fixture",
                      target: "https://owned.example.test", timestamp: nil)
    }

    private func waitForDecision(_ state: HelixAppState, id: String) async throws {
        for _ in 0..<200 {
            if !state.actionRequestsInFlight.contains(id) { return }
            try await Task.sleep(nanoseconds: 10_000_000)
        }
        XCTFail("Action decision did not finish")
    }

    func testApproveAndDenyUseRegisteredRoutesAndMatchingAcknowledgments() async throws {
        ActionDecisionProtocol.reset()
        let client = makeClient()
        try await client.approveAction(id: "approve-me")
        try await client.denyAction(id: "deny-me")
        let requests = ActionDecisionProtocol.requests()
        XCTAssertEqual(requests.map { $0.url?.path }, [
            "/v1/ai/actions/approve-me/approve", "/v1/ai/actions/deny-me/deny",
        ])
        XCTAssertEqual(requests.map(\.httpMethod), ["POST", "POST"])
    }

    func testFailedDecisionStaysVisibleAndCanBeRetried() async throws {
        ActionDecisionProtocol.reset(statusCode: 500)
        let state = HelixAppState(llm: LLMService(), apiClient: makeClient())
        let selected = action("retry-me")
        state.pendingActions = [selected]

        state.approveAction(selected)
        XCTAssertTrue(state.actionRequestsInFlight.contains(selected.id))
        XCTAssertEqual(state.pendingActions.map(\.id), [selected.id])
        try await waitForDecision(state, id: selected.id)
        XCTAssertEqual(state.pendingActions.map(\.id), [selected.id])
        XCTAssertTrue(try XCTUnwrap(state.actionErrors[selected.id]).contains("Could not approve"))

        ActionDecisionProtocol.reset()
        state.approveAction(selected)
        XCTAssertNil(state.actionErrors[selected.id])
        try await waitForDecision(state, id: selected.id)
        XCTAssertTrue(state.pendingActions.isEmpty)
        XCTAssertNil(state.actionErrors[selected.id])
        XCTAssertEqual(ActionDecisionProtocol.requests().count, 1)
    }

    func testRepeatedAndConflictingClicksDispatchOnlyOneDecision() async throws {
        ActionDecisionProtocol.reset()
        let state = HelixAppState(llm: LLMService(), apiClient: makeClient())
        let selected = action("one-decision")
        let untouched = action("still-pending")
        state.pendingActions = [selected, untouched]

        state.approveAction(selected)
        state.approveAction(selected)
        state.denyAction(selected)
        XCTAssertEqual(state.pendingActions.count, 2)
        try await waitForDecision(state, id: selected.id)
        XCTAssertEqual(ActionDecisionProtocol.requests().count, 1)
        XCTAssertEqual(state.pendingActions.map(\.id), [untouched.id])

        state.denyAction(selected)
        XCTAssertTrue(state.actionRequestsInFlight.isEmpty)
        XCTAssertEqual(ActionDecisionProtocol.requests().count, 1)
    }

    func testDenyFailurePreservesActionUntilSuccessfulAcknowledgment() async throws {
        ActionDecisionProtocol.reset(statusCode: 401)
        let state = HelixAppState(llm: LLMService(), apiClient: makeClient())
        let selected = action("deny-me")
        state.pendingActions = [selected]
        state.denyAction(selected)
        try await waitForDecision(state, id: selected.id)
        XCTAssertEqual(state.pendingActions.map(\.id), [selected.id])
        XCTAssertTrue(try XCTUnwrap(state.actionErrors[selected.id]).contains("Could not deny"))

        ActionDecisionProtocol.reset()
        state.denyAction(selected)
        try await waitForDecision(state, id: selected.id)
        XCTAssertTrue(state.pendingActions.isEmpty)
        XCTAssertNil(state.actionErrors[selected.id])
    }

    func testMismatchedSuccessDoesNotClearPendingAction() async throws {
        for response in [
            ["status": "approved", "action_id": "other-action"],
            ["status": "denied", "action_id": "selected-action"],
            [:],
        ] {
            ActionDecisionProtocol.reset(body: response)
            let state = HelixAppState(llm: LLMService(), apiClient: makeClient())
            let selected = action("selected-action")
            state.pendingActions = [selected]
            state.approveAction(selected)
            try await waitForDecision(state, id: selected.id)
            XCTAssertEqual(state.pendingActions.map(\.id), [selected.id])
            XCTAssertNotNil(state.actionErrors[selected.id])
        }
    }
}

private final class ActionDecisionProtocol: URLProtocol {
    private static let lock = NSLock()
    private static var captured: [URLRequest] = []
    private static var statusCode = 200
    private static var responseBody: [String: String]?

    static func reset(statusCode: Int = 200, body: [String: String]? = nil) {
        lock.lock()
        defer { lock.unlock() }
        captured = []
        self.statusCode = statusCode
        responseBody = body
    }

    static func requests() -> [URLRequest] {
        lock.lock()
        defer { lock.unlock() }
        return captured
    }

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

    override func startLoading() {
        Self.lock.lock()
        Self.captured.append(request)
        var statusCode = Self.statusCode
        let configuredBody = Self.responseBody
        Self.lock.unlock()

        guard let url = request.url else {
            client?.urlProtocol(self, didFailWithError: URLError(.badURL))
            return
        }
        let parts = url.pathComponents
        let isDecision = parts.count == 6 && parts[1...3] == ["v1", "ai", "actions"]
            && ["approve", "deny"].contains(parts[5]) && request.httpMethod == "POST"
        if !isDecision { statusCode = 404 }
        let body = configuredBody ?? (statusCode == 200 ? [
            "status": parts.last == "approve" ? "approved" : "denied",
            "action_id": parts[parts.count - 2],
        ] : ["code": "ACTION_FAILED", "message": "Decision failed"])
        let response = HTTPURLResponse(url: url, statusCode: statusCode,
                                       httpVersion: nil, headerFields: nil)!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: try! JSONSerialization.data(withJSONObject: body))
        client?.urlProtocolDidFinishLoading(self)
    }

    override func stopLoading() {}
}
