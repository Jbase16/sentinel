//
// PURPOSE:
// This Swift component is part of the SentinelForge macOS UI.
// [Specific purpose based on component name: HelixAppState]
//
// KEY RESPONSIBILITIES:
// - [Automatically generated - review and enhance based on actual functionality]
//
// INTEGRATION:
// - Used by: [To be documented]
// - Depends on: [To be documented]
//

import AppKit
import Combine
import Foundation
import SwiftUI

// Scan Mode (Strategos)
/// Enum ScanMode.
enum ScanMode: String, CaseIterable, Identifiable {
    case standard = "standard"
    case bugBounty = "bug_bounty"
    case stealth = "stealth"

    var id: String { rawValue }

    var displayName: String {
        // Switch over value.
        switch self {
        case .standard: return "Standard"
        case .bugBounty: return "Bug Bounty"
        case .stealth: return "Stealth"
        }
    }
}

// Holds shared UI + LLM state.
// ObservableObject means any @Published changes will re-render SwiftUI views.
@MainActor
/// Class HelixAppState.
public class HelixAppState: ObservableObject {

    @Published var thread: ChatThread
    @Published var isProcessing: Bool = false
    @Published var currentTab: SidebarTab = .dashboard

    // MARK: - Centralized State
    /// Scan running state
    @Published var isScanRunning: Bool = false

    /// Scan start time (for timer display)
    @Published var scanStartTime: Date? = nil
    @Published var scanStartError: String? = nil
    @Published var foundryNavigationRequested = false
    @Published private(set) var verifyFindingRequest: VerifyFindingRequest?

    /// Log items
    @Published var apiLogItems: [LogItem] = []

    /// Decisions
    @Published var decisions: [Decision] = []

    // MARK: - Operational State (UI transparency)
    @Published var toolMetadata: [String: ToolMetadata] = [:]
    @Published var toolModeInfo: [String: ModeTierInfo] = [:]
    @Published var capabilityGateSnapshot: CapabilityGateSnapshot? = nil
    @Published var activeP0Alert: P0Alert? = nil
    @Published var wafStatus: WAFStatus? = nil

    // Services
    let eventClient = EventStreamClient()
    let apiClient: SentinelAPIClient
    let cortexStream: CortexStream
    let ptyClient: PTYClient
    let cortexClient: CortexClient

    private var cancellables = Set<AnyCancellable>()
    private var didSetupEventStreamSubscriptions = false
    private var seenEventIDs: Set<String> = []

    // MARK: - Analysis State (Phase 11)
    @Published var graphAnalysis: TopologyResponse? = nil
    @Published var insightsByNode: [String: [InsightClaim]] = [:]
    @Published var latestPressureGraph: PressureGraphDTO? = nil
    @Published var showDecisionLayerInGraph: Bool = false
    @Published var hideLowSignalGraphNodes: Bool = true
    private var graphFreshness = GraphSnapshotFreshness()
    private var graphAnalysisBinding: GraphSnapshotFreshness.Binding?
    private var graphInsightBindings: [String: GraphSnapshotFreshness.Binding] = [:]
    private var graphAnalysisRequestID: UUID?
    private var graphInsightRequestIDs: [String: UUID] = [:]

    var currentGraphAnalysis: TopologyResponse? {
        graphFreshness.isCurrent(graphAnalysisBinding, sessionID: activeScanSessionID)
            ? graphAnalysis : nil
    }

    func currentGraphInsights(for nodeID: String) -> [InsightClaim] {
        guard graphFreshness.isCurrent(
            graphInsightBindings[nodeID], sessionID: activeScanSessionID
        ) else { return [] }
        return insightsByNode[nodeID] ?? []
    }

    // MARK: - Replay State (Time Travel)
    @Published var allEvents: [GraphEvent] = []  // The Tape
    @Published var replayCursor: Int? = nil  // nil = Live, Int = Replay Index
    @Published var isReplaying: Bool = false
    // Sequence tracking moved to AppStore
    // private var eventSequenceEpoch: Int = 1
    // private var lastEventSequence: Int = 0

    @Published var apiLogs: [String] = []  // Buffered logs from Python core
    @Published var apiResults: SentinelResults?  // Latest scan snapshot
    @Published private(set) var activeScanSessionID: String?
    private(set) var scanContextGeneration: UInt = 0
    private var awaitingScanSession = false
    private var statusRequestGeneration: UInt = 0
    private var resultsRequestGeneration: UInt = 0
    private var reportRequestGeneration: UInt = 0
    private var bountyRequestGeneration: UInt = 0
    private var pocRequestGenerations: [String: UUID] = [:]
    @Published var engineStatus: EngineStatus?
    @Published var aiStatus: AIStatus?
    @Published var availableModels: [String] = ModelRouter.defaultCandidates
    @Published var preferredModel: String = ModelRouter.defaultPreferredModel
    @Published var autoRoutingEnabled: Bool = true
    @Published var pendingActions: [PendingAction] = []
    @Published private(set) var actionRequestsInFlight: Set<String> = []
    @Published private(set) var actionErrors: [String: String] = [:]
    @Published var isGhostActive: Bool = false
    @Published var ghostPort: Int? = nil

    // Report State (Persisted)
    @Published var reportContent: [String: String] = [:]
    @Published var reportIsGenerating: Bool = false
    @Published var selectedSection: String = "executive_summary"

    // Identity State (Doppelganger)
    @Published var currentIdentity: String? = nil
    @Published var currentRole: String? = nil

    // Security State
    @Published var activeBreachTarget: String? = nil

    // MARK: - Phase 12: Reporting State
    @Published var activeReportMarkdown: String = ""
    @Published var activeReportMeta: ReportGenerateResponse? = nil
    @Published private(set) var activeVerifiedReport: VerifyPromoteResult?
    @Published var activePoCByFindingId: [String: PoCResponse] = [:]

    // MARK: - Bounty Report State (P3)
    @Published var bountyReport: BountyReportResponse? = nil
    @Published var bountyReportIsLoading: Bool = false
    @Published var bountyReportError: String? = nil
    @Published var bountyMinSeverity: String = "LOW"
    @Published var bountyPlatform: String = "hackerone"

    /// All investigation views share this session boundary. An older async
    /// response must never repopulate a newly selected investigation.
    func selectScanSession(_ sessionID: String?, force: Bool = false) {
        let sessionID = sessionID.flatMap { $0.isEmpty ? nil : $0 }
        guard force || activeScanSessionID != sessionID else { return }
        scanContextGeneration &+= 1
        activeScanSessionID = sessionID
        apiResults = nil
        engineStatus = nil
        invalidateReports()
        invalidateGraphState()
    }

    func invalidateReports() {
        reportRequestGeneration &+= 1
        bountyRequestGeneration &+= 1
        pocRequestGenerations.removeAll()
        activeReportMarkdown = ""
        activeReportMeta = nil
        activeVerifiedReport = nil
        verifyFindingRequest = nil
        activePoCByFindingId.removeAll()
        bountyReport = nil
        bountyReportError = nil
        bountyReportIsLoading = false
        reportContent.removeAll()
    }

    /// Carry the exact finding and evidence snapshot into the existing workbench.
    func openFindingInVerify(_ findingID: String) {
        guard let sessionID = currentChatSessionID(),
              apiResults?.scan?.sessionId == sessionID,
              let revision = apiResults?.canonicalRevision, !revision.isEmpty,
              apiResults?.findings?.contains(where: { $0.id == findingID }) == true
        else { return }
        beginFindingVerification(VerifyFindingRequest(
            canonicalSessionId: sessionID, findingId: findingID, sourceRevision: revision))
    }

    /// Linked assessments keep their own canonical owner and source revision.
    func openBountyFindingInVerify(_ report: BountyFindingReport) {
        guard let sessionID = currentChatSessionID(),
              let bounty = bountyReport, bounty.sessionId == sessionID,
              apiResults?.scan?.sessionId == sessionID,
              let revision = apiResults?.canonicalRevision, !revision.isEmpty,
              bounty.canonicalRevision == revision,
              let owner = report.canonicalSessionId, !owner.isEmpty,
              let sourceRevision = report.sourceRevision, !sourceRevision.isEmpty,
              bounty.reports.contains(where: {
                  $0.findingId == report.findingId && $0.canonicalSessionId == owner
                      && $0.sourceRevision == sourceRevision
              })
        else { return }
        beginFindingVerification(VerifyFindingRequest(
            canonicalSessionId: owner, findingId: report.findingId,
            sourceRevision: sourceRevision))
    }

    private func beginFindingVerification(_ request: VerifyFindingRequest) {
        reportRequestGeneration &+= 1
        activeReportMarkdown = ""
        activeReportMeta = nil
        activeVerifiedReport = nil
        verifyFindingRequest = request
    }

    /// Use the already validated candidate verbatim; do not regenerate another finding.
    @discardableResult
    func openVerifiedReport(_ candidate: VerifyPromoteResult, requestID: UUID) -> Bool {
        guard let request = verifyFindingRequest, request.id == requestID,
              candidate.sourceSessionId == request.canonicalSessionId,
              candidate.findingId == request.findingId,
              candidate.sourceRevision == request.sourceRevision,
              !candidate.workbenchId.isEmpty, !candidate.submissionMarkdown.isEmpty
        else { return false }
        reportRequestGeneration &+= 1
        activeReportMeta = nil
        activeVerifiedReport = candidate
        activeReportMarkdown = candidate.submissionMarkdown
        return true
    }

    // MARK: - Scope State (P3)
    /// Lines of scope rules entered in the UI (e.g. "*.example.com", "!staging.example.com")
    @Published var scopeRules: [String] = []
    @Published var scopeStrict: Bool = false

    // HackerOne Scope Configuration
    @Published var bountyHandle: String = ""
    @Published var bountyJSONConfig: String = ""

    private let llm: LLMService

    init(llm: LLMService, apiClient: SentinelAPIClient = SentinelAPIClient()) {
        self.llm = llm

        // Initialize Services
        self.apiClient = apiClient
        self.cortexStream = CortexStream()
        self.ptyClient = PTYClient()
        self.cortexClient = CortexClient()

        self.thread = ChatThread(title: "Main Chat", messages: [])
        self.availableModels = llm.availableModels
        self.preferredModel = llm.preferredModel
        self.autoRoutingEnabled = llm.autoRoutingEnabled

        // Wait for BackendManager to signal readiness
        NotificationCenter.default.addObserver(forName: .backendReady, object: nil, queue: .main) {
            [weak self] _ in
            Task { @MainActor in
                self?.connectServices()
            }
        }

        // Setup Combine bindings for LLM state
        setupLLMBindings()

        // Forward CortexStream changes so UI components correctly re-render when nodes/edges change
        self.cortexStream.objectWillChange
            .receive(on: RunLoop.main)
            .sink { [weak self] _ in
                self?.objectWillChange.send()
            }
            .store(in: &cancellables)
    }

    private func connectServices() {
        print("[AppState] Backend Ready. Connecting Services...")
        ptyClient.connect(url: SentinelRuntimeEndpoint.webSocketURL("/ws/pty"))

        self.refreshStatus()
        self.refreshResults()
        self.refreshToolMetadata()
        self.refreshGraph()  // Force initial graph load

        if !didSetupEventStreamSubscriptions {
            didSetupEventStreamSubscriptions = true

            // Subscribe BEFORE connecting so we don't drop early replay events.
            eventClient.eventPublisher
                .receive(on: RunLoop.main)
                .sink { [weak self] event in
                    guard let self else { return }

                    // Deduplicate by immutable event UUID (survives backend restarts/replays).
                    if self.seenEventIDs.contains(event.id) {
                        return
                    }
                    self.seenEventIDs.insert(event.id)
                    if self.seenEventIDs.count > 50_000 {
                        self.seenEventIDs.removeAll(keepingCapacity: true)
                    }
                    self.allEvents.append(event)

                    // Update scan-running state from the authoritative scan lifecycle events.
                    switch event.eventType {
                    case .scanStarted:
                        // SSE can replay historical scan_id events. Resolve the
                        // current session from status rather than selecting a
                        // replayed event's investigation.
                        self.refreshStatus()
                        self.decisions.removeAll()  // Clear old decisions
                        self.isScanRunning = true
                        self.scanStartTime = Date(timeIntervalSince1970: event.timestamp)
                        self.capabilityGateSnapshot = nil
                        self.activeP0Alert = nil
                        self.wafStatus = nil
                        let target = event.payload["target"]?.stringValue ?? "unknown"
                        // Backend sends "allowed_tools" not "modules"
                        let toolCount =
                            (event.payload["allowed_tools"]?.value as? [Any])?.count ?? 0
                        self.apiLogItems.append(
                            LogItem(
                                id: UUID(), text: "[Scan] started: \(target) (\(toolCount) tools)"))
                        // Delay graph refresh to allow session initialization to complete
                        // Prevents "badStatus" error when graph endpoint is called before session is ready
                        Task {
                            try? await Task.sleep(nanoseconds: 500_000_000)  // 500ms delay
                            await MainActor.run {
                                self.refreshGraph()
                            }
                        }
                    case .scanCompleted:
                        self.isScanRunning = false
                        self.refreshStatus()
                        self.refreshResults()
                        self.refreshGraph()
                    case .scanFailed:
                        self.isScanRunning = false
                        if let error = event.payload["error"]?.stringValue {
                            let code = event.payload["error_code"]?.stringValue
                            let details = event.payload["error_details"]?.value as? [String: Any]
                            let detailText = details?.description ?? ""
                            let prefix = code != nil ? "(\(code!)) " : ""
                            let text = "🛑 [Scan] Failed: \(prefix)\(error) \(detailText)"
                            self.apiLogs.append(text)
                            self.apiLogItems.append(LogItem(id: UUID(), text: text))
                        }
                        self.refreshStatus()
                        self.refreshResults()
                    case .scanPhaseChanged:
                        if let phase = event.payload["phase"]?.stringValue {
                            let text = "🔄 [Phase] Transitioned to \(phase)"
                            self.apiLogs.append(text)
                            self.apiLogItems.append(LogItem(id: UUID(), text: text))
                        }
                    case .decisionMade:
                        // Extract rich decision data
                        let payload = event.payload
                        let id = payload["decision_id"]?.stringValue ?? UUID().uuidString
                        let type = payload["decision_type"]?.stringValue ?? "unknown"
                        let action = payload["selected_action"]?.stringValue ?? "unknown"
                        let reason = payload["rationale"]?.stringValue ?? "No rationale provided"
                        let conf = payload["confidence"]?.doubleValue ?? 1.0

                        // Lists need safer casting from AnyCodable array
                        let alts = (payload["alternatives_considered"]?.value as? [Any])?.map {
                            "\($0)"
                        }
                        let supp = (payload["suppressed_actions"]?.value as? [Any])?.map { "\($0)" }
                        let triggers = (payload["triggers"]?.value as? [Any])?.map { "\($0)" }

                        // Sequence might be mixed type
                        let seq =
                            payload["scope"]?.dictValue?["_sequence"] as? Int
                            ?? (payload["scope"]?.dictValue?["_sequence"] as? Double).map {
                                Int($0)
                            }

                        // Evidence
                        let evidence = payload["evidence"]?.dictValue?.reduce(
                            into: [String: AnyCodable]()
                        ) {
                            $0[$1.key] = AnyCodable($1.value)
                        }

                        let decision = Decision(
                            id: id,
                            scanId: payload["scan_id"]?.stringValue,
                            type: type,
                            selectedAction: action,
                            rationale: reason,
                            confidence: conf,
                            alternatives: alts,
                            suppressed: supp,
                            sequence: seq,
                            triggers: triggers,
                            timestamp: Date(timeIntervalSince1970: event.timestamp),
                            evidence: evidence
                        )

                        self.decisions.append(decision)

                        // Enforce Monotonic Ordering: Sort by (Sequence || Int.max), then Timestamp
                        self.decisions.sort {
                            let seq1 = $0.sequence ?? Int.max
                            let seq2 = $1.sequence ?? Int.max
                            if seq1 != seq2 { return seq1 < seq2 }
                            return $0.timestamp < $1.timestamp
                        }

                        let text = "🧠 [Decision] \(type) → \(action)"
                        self.apiLogs.append(text)
                        self.apiLogItems.append(LogItem(id: UUID(), text: text))

                        // Update operational UI state from select evidence keys.
                        self.applyOperationalStateFromDecision(
                            type: type, evidence: evidence ?? [:])
                    case .nexusInsightFormed:
                        self.applyOperationalStateFromNexusInsight(
                            payload: event.payload, timestamp: event.timestamp)
                    case .actionNeeded:
                        if let action = self.decodeAction(from: event.payload) {
                            if !self.pendingActions.contains(where: { $0.id == action.id }) {
                                self.pendingActions.append(action)
                            }
                        }
                    case .findingCreated, .findingConfirmed, .findingDismissed:
                        self.refreshResults()
                        self.refreshGraph()
                    case .toolCompleted:
                        if let error = event.payload["error"]?.value as? [String: Any],
                            let tool = error["tool"] as? String
                        {
                            let exitCode =
                                (error["exit_code"] as? Int)
                                ?? (error["exit_code"] as? NSNumber)?.intValue
                                ?? -1
                            let stderr = error["stderr"] as? String ?? "Unknown error"
                            let text = "⚠️ [Tool] \(tool) failed (exit \(exitCode)): \(stderr)"
                            self.apiLogs.append(text)
                            self.apiLogItems.append(LogItem(id: UUID(), text: text))
                        }
                        self.refreshResults()
                        self.refreshGraph()

                        // Update capability budget/mode snapshot if metadata is attached.
                        self.applyOperationalStateFromToolCompleted(payload: event.payload)

                    // Doppelganger
                    case .identityEstablished:
                        if let persona = event.payload["persona_id"]?.stringValue {
                            self.currentIdentity = persona
                            self.currentRole = event.payload["role"]?.stringValue
                            self.apiLogs.append("🎭 [Doppelganger] Identity Active: \(persona)")
                        }

                    // Crash Reflex / Breach
                    case .breachDetected:
                        let target = event.payload["target_node_id"]?.stringValue ?? "unknown"
                        let type = event.payload["type"]?.stringValue ?? "BREACH"
                        let sev = event.payload["severity"]?.doubleValue ?? 0.0
                        let msg = "🚨 [ORACLE] \(type) DETECTED at \(target) (Severity: \(sev))"

                        self.activeBreachTarget = target
                        self.apiLogs.append(msg)
                        self.apiLogItems.append(LogItem(id: UUID(), text: msg))
                        self.refreshResults()  // Refresh graph to show red node
                        self.refreshGraph()

                        // Auto-clear breach alert after 5 seconds
                        DispatchQueue.main.asyncAfter(deadline: .now() + 5) {
                            if self.activeBreachTarget == target {
                                self.activeBreachTarget = nil
                            }
                        }

                    default:
                        break
                    }

                    // Render selected events into the Live Logs console.
                    let rendered = self.renderLiveLogLine(event: event)
                    guard let rendered else { return }

                    self.apiLogItems.append(LogItem(id: UUID(), text: rendered))
                }
                .store(in: &cancellables)

        }

        // Connect unified event stream (provides sequence IDs)
        eventClient.connect()

        eventClient.$isConnected
            .dropFirst()
            .receive(on: RunLoop.main)
            .sink { [weak self] connected in
                guard let self else { return }
                guard !connected, self.isScanRunning else { return }
                Task { @MainActor in
                    try? await Task.sleep(nanoseconds: 2_000_000_000)
                    self.eventClient.reconnectNow()
                }
            }
            .store(in: &cancellables)
    }

    private func renderLiveLogLine(event: GraphEvent) -> String? {
        if event.eventType == .log {
            return event.payload["line"]?.stringValue ?? event.payload["message"]?.stringValue
        }
        return nil
    }

    /// Pull the latest Pressure Graph snapshot.
    func refreshGraph() {
        guard let sessionID = activeScanSessionID else {
            invalidateGraphState()
            return
        }
        let request = graphFreshness.beginRefresh(
            sessionID: sessionID, contextGeneration: scanContextGeneration
        )
        Task {
            do {
                let graph = try await apiClient.fetchGraph()
                guard graphFreshness.accepts(
                    request, sessionID: activeScanSessionID,
                    contextGeneration: scanContextGeneration
                ) else { return }
                guard let graph else {
                    invalidateGraphState()
                    return
                }
                // Results may have advanced while this graph request was in flight.
                let expectedEvidenceRevision = apiResults?.scan?.sessionId == sessionID
                    ? apiResults?.canonicalRevision : nil
                let previousBinding = graphFreshness.binding
                guard graphFreshness.accept(
                    graph, for: request, sessionID: activeScanSessionID,
                    contextGeneration: scanContextGeneration,
                    expectedEvidenceRevision: expectedEvidenceRevision
                ) else {
                    invalidateGraphState()
                    return
                }
                if previousBinding != graphFreshness.binding {
                    invalidateGraphAnalysis()
                }
                latestPressureGraph = graph
                cortexStream.updateFromPressureGraph(
                    graph,
                    includeDecisionLayer: showDecisionLayerInGraph,
                    hideLowSignalNodes: hideLowSignalGraphNodes
                )
            } catch {
                guard graphFreshness.accepts(
                    request, sessionID: activeScanSessionID,
                    contextGeneration: scanContextGeneration
                ) else { return }
                invalidateGraphState()
                print("[AppState] Graph snapshot unavailable: \(error)")
            }
        }
    }

    private func invalidateGraphAnalysis() {
        graphAnalysisRequestID = nil
        graphInsightRequestIDs.removeAll()
        graphAnalysisBinding = nil
        graphInsightBindings.removeAll()
        graphAnalysis = nil
        insightsByNode.removeAll()
    }

    func invalidateGraphState() {
        graphFreshness.invalidate()
        invalidateGraphAnalysis()
        latestPressureGraph = nil
        cortexStream.reset()
    }

    func applyGraphLayerVisibility() {
        guard let graph = latestPressureGraph,
            graphFreshness.isCurrent(graphFreshness.binding, sessionID: activeScanSessionID)
        else {
            self.refreshGraph()
            return
        }
        cortexStream.updateFromPressureGraph(
            graph,
            includeDecisionLayer: showDecisionLayerInGraph,
            hideLowSignalNodes: hideLowSignalGraphNodes
        )
    }

    /// Ask Python core to cancel any active scan.
    func cancelScan() {
        Task {
            try? await apiClient.cancelScan()
            self.refreshStatus()
        }
    }

    private func decodeAction(from payload: [String: AnyCodable]) -> PendingAction? {
        guard let id = payload["id"]?.stringValue,
            let tool = payload["tool"]?.stringValue,
            let args = payload["args"]?.value as? [String]
        else { return nil }

        return PendingAction(
            id: id,
            tool: tool,
            args: args,
            reason: payload["reason"]?.stringValue,
            target: payload["target"]?.stringValue,
            timestamp: payload["timestamp"]?.stringValue
        )
    }

    @MainActor
    private func mergePolledLogs(_ lines: [String]) {
        // Guard condition.
        guard !lines.isEmpty else { return }

        // `/logs` returns a tail window; merge by finding the last seen line.
        let lastText = apiLogs.last
        let startIndex: Int
        // Conditional branch.
        if let lastText, let idx = lines.lastIndex(of: lastText) {
            startIndex = idx + 1
        } else {
            startIndex = 0
        }

        let newLines = startIndex < lines.count ? Array(lines[startIndex...]) : []
        // Guard condition.
        guard !newLines.isEmpty else { return }

        apiLogs.append(contentsOf: newLines)

        // Conditional branch.
        if !eventClient.isConnected {
            // Loop over items.
            for line in newLines {
                // let nextID = (apiLogItems.last?.id ?? 0) + 1
                apiLogItems.append(LogItem(id: UUID(), text: line))
            }
        }
    }

    /// Function approveAction.
    func approveAction(_ action: PendingAction) {
        submitActionDecision(action, approve: true)
    }

    /// Function denyAction.
    func denyAction(_ action: PendingAction) {
        submitActionDecision(action, approve: false)
    }

    private func submitActionDecision(_ action: PendingAction, approve: Bool) {
        guard pendingActions.contains(where: { $0.id == action.id }),
              actionRequestsInFlight.insert(action.id).inserted else { return }
        actionErrors.removeValue(forKey: action.id)
        Task {
            defer { actionRequestsInFlight.remove(action.id) }
            do {
                if approve {
                    try await apiClient.approveAction(id: action.id)
                } else {
                    try await apiClient.denyAction(id: action.id)
                }
                pendingActions.removeAll { $0.id == action.id }
                actionErrors.removeValue(forKey: action.id)
            } catch {
                let decision = approve ? "approve" : "deny"
                actionErrors[action.id] = "Could not \(decision) action: \(error.localizedDescription)"
            }
        }
    }

    /// Function setupLLMBindings.
    func setupLLMBindings() {
        llm.textStream
            .receive(on: RunLoop.main)
            .assign(to: \.thread.streamBuffer, on: self)
            .store(in: &cancellables)

        llm.isProcessing
            .receive(on: RunLoop.main)
            .assign(to: \.isProcessing, on: self)
            .store(in: &cancellables)

        llm.threadPublisher
            .receive(on: RunLoop.main)
            .assign(to: \.thread, on: self)
            .store(in: &cancellables)
    }

    /// Refresh backend connection status.
    func refreshStatus() {
        statusRequestGeneration &+= 1
        let request = statusRequestGeneration
        let context = scanContextGeneration
        Task {
            do {
                let status = try await apiClient.fetchStatus()
                guard request == statusRequestGeneration,
                      context == scanContextGeneration, !awaitingScanSession else { return }
                self.aiStatus = status?.ai
                if let status {
                    if let sessionID = status.scanState?.sessionId,
                       sessionID != activeScanSessionID {
                        selectScanSession(sessionID)
                        refreshResults()
                        refreshGraph()
                    }
                    self.isScanRunning = status.scanRunning
                    if !status.scanRunning { self.scanStartTime = nil }
                }
                self.engineStatus = status
            } catch {
                print("[AppState] Status refresh failed: \(error)")
            }
        }
    }

    /// Refresh tool metadata (tier badges, labels) for the UI.
    func refreshToolMetadata() {
        Task {
            do {
                let meta = try await apiClient.fetchToolMetadata()
                await MainActor.run {
                    self.toolMetadata = meta.tools
                    self.toolModeInfo = meta.modes ?? [:]
                }
            } catch {
                print("[AppState] Tool metadata refresh failed: \(error)")
            }
        }
    }

    /// Refresh only the current investigation. Request order and context
    /// generation fence responses from earlier scans, including empty scans.
    func refreshResults() {
        resultsRequestGeneration &+= 1
        let request = resultsRequestGeneration
        let context = scanContextGeneration
        Task {
            do {
                let results = try await apiClient.fetchResults()
                guard request == resultsRequestGeneration,
                      context == scanContextGeneration, !awaitingScanSession else { return }
                guard let results, let sessionID = results.scan?.sessionId,
                      !sessionID.isEmpty else {
                    apiResults = nil
                    invalidateReports()
                    invalidateGraphState()
                    return
                }
                if activeScanSessionID == nil {
                    selectScanSession(sessionID)
                    refreshStatus()
                }
                guard sessionID == activeScanSessionID else { return }
                let changed = apiResults?.canonicalRevision != results.canonicalRevision
                    || apiResults?.findings != results.findings
                apiResults = results
                if changed {
                    invalidateReports()
                    invalidateGraphState()
                    refreshGraph()
                }
            } catch {
                print("[AppState] Results refresh failed: \(error)")
            }
        }
    }

    // MARK: - Operational State Derivation

    private func applyOperationalStateFromDecision(type: String, evidence: [String: AnyCodable]) {
        // Budget + gate details are surfaced via Strategos RESOURCE_ALLOCATION decisions.
        // We intentionally keep this conservative: only consume keys we expect.
        if let executionMode = evidence["execution_mode"]?.stringValue {
            let tierCeiling = evidence["tier_ceiling"]?.stringValue
            let allowedTiers =
                (evidence["allowed_tiers"]?.value as? [Any])?.compactMap { "\($0)" } ?? []
            let budget = parseBudgetSnapshot(from: evidence["budget"]?.value)
            self.capabilityGateSnapshot = CapabilityGateSnapshot(
                executionMode: executionMode,
                tierCeiling: tierCeiling,
                allowedTiers: allowedTiers,
                budget: budget
            )
            return
        }

        // Fallback: some decisions only include a scalar budget_remaining.
        if let remaining = evidence["budget_remaining"]?.intValue {
            if let existing = capabilityGateSnapshot, let b = existing.budget {
                let updated = CapabilityBudgetSnapshot(
                    tokensRemaining: remaining,
                    tokensMax: b.tokensMax,
                    timeRemainingS: b.timeRemainingS,
                    timeMaxS: b.timeMaxS,
                    actionsTaken: b.actionsTaken,
                    isExhausted: b.isExhausted
                )
                self.capabilityGateSnapshot = CapabilityGateSnapshot(
                    executionMode: existing.executionMode,
                    tierCeiling: existing.tierCeiling,
                    allowedTiers: existing.allowedTiers,
                    budget: updated
                )
            }
        }
    }

    private func applyOperationalStateFromToolCompleted(payload: [String: AnyCodable]) {
        if let budget = parseBudgetSnapshot(from: payload["budget"]?.value) {
            let executionMode = payload["execution_mode"]?.stringValue
            let tierCeiling = capabilityGateSnapshot?.tierCeiling
            let allowedTiers = capabilityGateSnapshot?.allowedTiers ?? []
            let existingMode = capabilityGateSnapshot?.executionMode

            let mode = executionMode ?? existingMode ?? "unknown"
            self.capabilityGateSnapshot = CapabilityGateSnapshot(
                executionMode: mode,
                tierCeiling: tierCeiling,
                allowedTiers: allowedTiers,
                budget: budget
            )
        }

        // Opportunistic WAF update if tool emits waf metadata.
        if let wafDict = payload["waf"]?.value as? [String: Any],
            let wafName = wafDict["waf_name"] as? String ?? wafDict["waf"] as? String
        {
            self.wafStatus = WAFStatus(wafName: wafName, lastUpdated: Date())
        }
    }

    private func applyOperationalStateFromNexusInsight(
        payload: [String: AnyCodable], timestamp: Double
    ) {
        let actionType = payload["action_type"]?.stringValue ?? "unknown"
        let summary = payload["summary"]?.stringValue ?? ""
        let target = payload["target"]?.stringValue ?? "unknown"
        let details = payload["details"]?.dictValue ?? [:]

        if (details["p0"] as? Bool) == true {
            let path = details["path"] as? String
            self.activeP0Alert = P0Alert(
                summary: summary,
                target: target,
                path: path,
                createdAt: Date(timeIntervalSince1970: timestamp)
            )
            let text = "🚨 [P0] \(summary)"
            self.apiLogs.append(text)
            self.apiLogItems.append(LogItem(id: UUID(), text: text))
            return
        }

        if actionType == "waf_detected" {
            let wafName =
                (details["waf_name"] as? String)
                ?? (details["waf"] as? String)
                ?? "Unknown WAF"
            self.wafStatus = WAFStatus(
                wafName: wafName, lastUpdated: Date(timeIntervalSince1970: timestamp))
        }
    }

    private func parseBudgetSnapshot(from any: Any?) -> CapabilityBudgetSnapshot? {
        guard let dict = any as? [String: Any] else { return nil }

        func int(_ key: String) -> Int? {
            if let v = dict[key] as? Int { return v }
            if let v = dict[key] as? Double { return Int(v) }
            if let v = dict[key] as? NSNumber { return v.intValue }
            return nil
        }

        func dbl(_ key: String) -> Double? {
            if let v = dict[key] as? Double { return v }
            if let v = dict[key] as? Int { return Double(v) }
            if let v = dict[key] as? NSNumber { return v.doubleValue }
            return nil
        }

        let tokensRemaining = int("tokens_remaining") ?? 0
        let tokensMax = int("tokens_max") ?? max(tokensRemaining, 1)
        let timeRemainingS = dbl("time_remaining_s") ?? 0.0
        let timeMaxS = dbl("time_max_s") ?? max(timeRemainingS, 1.0)
        let actionsTaken = int("actions_taken")
        let isExhausted =
            (dict["is_exhausted"] as? Bool)
            ?? (dict["is_exhausted"] as? NSNumber).map { $0.boolValue }

        return CapabilityBudgetSnapshot(
            tokensRemaining: tokensRemaining,
            tokensMax: tokensMax,
            timeRemainingS: timeRemainingS,
            timeMaxS: timeMaxS,
            actionsTaken: actionsTaken,
            isExhausted: isExhausted
        )
    }

    /// Function toggleGhost.
    func toggleGhost() {
        Task {
            // Conditional branch.
            if isGhostActive {
                _ = try? await apiClient.stopGhost()
                await MainActor.run {
                    self.isGhostActive = false
                    self.ghostPort = nil
                }
            } else {
                // Do-catch block.
                do {
                    let port = try await apiClient.startGhost(port: 8080)
                    await MainActor.run {
                        self.isGhostActive = true
                        self.ghostPort = port
                    }
                } catch {
                    print("[AppState] Failed to start Ghost Protocol: \(error)")
                }
            }
        }
    }

    /// Send a message to the AI.
    func send(_ text: String) {
        // Capture prior turns for multi-turn memory (Calibration Run #24)
        // BEFORE appending the new user message + assistant placeholder, so the
        // history reflects the conversation up to (not including) this prompt.
        let history: [[String: String]] = thread.messages
            .filter { $0.role != .system && !$0.text.isEmpty }
            .suffix(16)
            .map { ["role": $0.role.rawValue, "content": $0.text] }

        let userMsg = ChatMessage(role: .user, text: text)
        thread.append(userMsg)

        // Placeholder for assistant response
        let assistantMsg = ChatMessage(role: .assistant, text: "")
        thread.append(assistantMsg)

        let sessionID = currentChatSessionID()
        llm.generate(prompt: text, sessionID: sessionID, history: history) { [weak self] token in
            guard let self else { return }
            // Update the last message directly
            if var last = self.thread.messages.last, last.role == .assistant {
                last.text += token
                self.thread.messages[self.thread.messages.count - 1] = last
            }
        }
    }

    private func currentChatSessionID() -> String? {
        awaitingScanSession ? nil : activeScanSessionID
    }

    /// Function startScan.
    func startScan(
        target: String,
        modules: [String],
        mode: ScanMode,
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
    ) {
        print("[AppState] startScan invoked target=\(target) mode=\(mode.rawValue)")
        scanStartError = nil
        guard !awaitingScanSession else { return }
        awaitingScanSession = true
        selectScanSession(nil, force: true)
        Task {
            do {
                print("[AppState] About to call apiClient.startScan...")
                let sessionID = try await apiClient.startScan(
                    target: target,
                    modules: modules,
                    mode: mode.rawValue,
                    personas: personas,
                    oob: oob,
                    scope: scope,
                    scopeStrict: scopeStrict,
                    bountyHandle: bountyHandle,
                    bountyJSON: bountyJSON,
                    h1ScopeReviewEnvelopeId: h1ScopeReviewEnvelopeId,
                    authorizationEnvelopeId: authorizationEnvelopeId,
                    signupExecutionEnvelopeId: signupExecutionEnvelopeId,
                    identityHeaders: identityHeaders,
                    behavioralOneClick: behavioralOneClick,
                    accountFlow: accountFlow
                )
                awaitingScanSession = false
                selectScanSession(sessionID)
                refreshStatus()
                refreshResults()
                refreshGraph()
                print("[AppState] apiClient.startScan succeeded")

                // Auto-open target if Ghost Protocol is active
                if self.isGhostActive, !accountFlow,
                    behavioralOneClick?.mode.isBoundedAccountless != true,
                    let url = URL(string: target),
                    ["http", "https"].contains(url.scheme?.lowercased())
                {
                    await MainActor.run {
                        print("[AppState] Ghost Protocol is active, opening browser to \(url)")
                        NSWorkspace.shared.open(url)
                    }
                }
            } catch {
                awaitingScanSession = false
                refreshStatus()
                refreshResults()
                scanStartError = error.localizedDescription
                print("[AppState] Failed to start scan")
                print("  error type: \(type(of: error))")
                print("  error: \(error)")

                if let urlError = error as? URLError {
                    print("  urlError.code: \(urlError.code)")
                    print(" URLError description: \(urlError.localizedDescription)")
                }

            }
        }
    }

    /// Function clearLogs.
    func clearLogs() {
        apiLogs.removeAll()
        apiLogItems.removeAll()
    }

    // MARK: - Time Travel / Replay Logic

    func enterReplayMode() {
        guard !isReplaying else { return }
        isReplaying = true
        replayCursor = allEvents.count - 1

        print("[TimeTravel] Entered Replay Mode. Cursor: \(replayCursor ?? 0)")
    }

    func exitReplayMode() {
        guard isReplaying else { return }
        isReplaying = false
        replayCursor = nil

        // Force refresh to sync with backend state
        refreshGraph()

        print("[TimeTravel] Exited Replay Mode. Resuming Live Stream.")
    }

    /// Seek to a specific index in the event tape.
    /// This rebuilds the entire application state (Graph + Logs) from the filtered stream.
    func seek(to index: Int) {
        let safeIndex = max(0, min(index, allEvents.count - 1))
        replayCursor = safeIndex

        // 1. Reset State
        cortexStream.reset()
        apiLogs.removeAll()
        apiLogItems.removeAll()
        isScanRunning = false
        activeBreachTarget = nil
        pendingActions.removeAll()
        decisions.removeAll()
        // Note: We don't reset `allEvents`, that's our source of truth!

        // 2. Re-apply events up to cursor
        let eventsToReplay = Array(allEvents.prefix(through: safeIndex))
        print("[TimeTravel] Replaying \(eventsToReplay.count) events (Target: \(safeIndex))...")

        // Batch Graph Update (Performance critical)
        cortexStream.processBatch(eventsToReplay)

        // Batch Log/Lifecycle Update
        var newLogs: [LogItem] = []

        for event in eventsToReplay {
            // 1. Logs
            if let rendered = renderLiveLogLine(event: event) {
                newLogs.append(LogItem(id: UUID(), text: rendered))
            }
            // 2. Lifecycle
            processLifecycleEvent(event)
        }

        self.apiLogItems = newLogs

        // 3. Force UI Refresh
        // (Published properties update automatically)
    }

    private func processLifecycleEvent(_ event: GraphEvent) {
        switch event.eventType {
        case .scanStarted:
            isScanRunning = true
            scanStartTime = Date(timeIntervalSince1970: event.timestamp)
        case .scanCompleted, .scanFailed:
            isScanRunning = false
            scanStartTime = nil
        case .breachDetected:
            let target = event.payload["target_node_id"]?.stringValue ?? "unknown"
            self.activeBreachTarget = target
            DispatchQueue.main.asyncAfter(deadline: .now() + 5) {
                if self.activeBreachTarget == target {
                    self.activeBreachTarget = nil
                }
            }
        default: break
        }
    }

    // Legacy single-event processor (can be removed if unused, or kept for fine-grained steps)
    private func processEvent(_ event: GraphEvent) {
        if let rendered = renderLiveLogLine(event: event) {
            apiLogItems.append(LogItem(id: UUID(), text: rendered))
        }
        cortexStream.processEvent(event)
        processLifecycleEvent(event)
    }

    // MARK: - Semantic Analysis (Phase 11)

    private func canonicalGraphData(from snapshot: PressureGraphDTO) -> GraphDataDTO {
        let nodes = snapshot.nodes.map { node in
            NodeDTO(
                id: node.id,
                type: node.type,
                attributes: [
                    "severity": String(node.data.severity),
                    "confirmation_level": node.data.confirmationLevel ?? "",
                ]
            )
        }
        let edges = snapshot.edges.map { edge in
            EdgeDTO(
                id: edge.id,
                source: edge.source,
                target: edge.target,
                type: edge.data?.renderType ?? edge.type,
                weight: edge.weight
            )
        }
        return GraphDataDTO(nodes: nodes, edges: edges)
    }

    func fetchAnalysis() {
        guard let snapshot = latestPressureGraph,
            let binding = graphFreshness.binding,
            graphFreshness.isCurrent(binding, sessionID: activeScanSessionID)
        else {
            refreshGraph()
            return
        }
        let contextGeneration = scanContextGeneration
        let requestID = UUID()
        graphAnalysisRequestID = requestID
        Task {
            let graphDTO = self.canonicalGraphData(from: snapshot)
            let entryNodes = snapshot.entryNodes ?? []
            let criticalNodes = snapshot.criticalAssets ?? []

            do {
                let analysis = try await cortexClient.fetchTopology(
                    graph: graphDTO,
                    entryNodes: entryNodes,
                    criticalAssets: criticalNodes
                )

                guard graphAnalysisRequestID == requestID,
                    scanContextGeneration == contextGeneration,
                    graphFreshness.isCurrent(binding, sessionID: activeScanSessionID)
                else { return }
                // The analyzer hashes its normalized input, not the canonical snapshot.
                // Retain the exact source binding independently of that response hash.
                graphAnalysisBinding = binding
                graphAnalysis = analysis
            } catch {
                print("[Analysis] Topology fetch failed: \(error)")
            }
        }
    }

    func fetchInsights(for nodeID: String) {
        guard let snapshot = latestPressureGraph,
            let binding = graphFreshness.binding,
            graphFreshness.isCurrent(binding, sessionID: activeScanSessionID),
            snapshot.nodes.contains(where: { $0.id == nodeID })
        else {
            print("[Analysis] Skipping insight fetch - Node is absent from the canonical snapshot.")
            return
        }
        let contextGeneration = scanContextGeneration
        let requestID = UUID()
        graphInsightRequestIDs[nodeID] = requestID
        Task {
            let graphDTO = self.canonicalGraphData(from: snapshot)

            do {
                // TODO: Selection context should drive insight type (e.g. critical_path vs cluster_summary)
                let response = try await cortexClient.fetchInsights(
                    graph: graphDTO,
                    hash: snapshot.graphHash,
                    nodes: [nodeID],
                    type: "cluster_summary"  // Default type
                )

                guard graphInsightRequestIDs[nodeID] == requestID,
                    scanContextGeneration == contextGeneration,
                    graphFreshness.isCurrent(binding, sessionID: activeScanSessionID),
                    response.graph_hash == snapshot.graphHash
                else { return }
                graphInsightBindings[nodeID] = binding
                insightsByNode[nodeID] = response.insights
            } catch {
                print("[Analysis] Insights fetch failed: \(error)")
            }
        }
    }
}

/// Struct PendingAction.
struct PendingAction: Identifiable, Decodable {
    let id: String
    let tool: String
    let args: [String]
    let reason: String?
    let target: String?
    let timestamp: String?
}

struct ReportGenerateResponse: Decodable {
    let source_session_id: String
    let source_revision: String
    let report_id: String
    let created_at: String?
    let candidate_digest: String
    let render_digest: String
    let canonical_revision: String
    let target: String
    let scope: String?
    let format: String
    let content: String
    let claims: JSONDict
}

struct PoCResponse: Decodable {
    let finding_id: String
    let title: String
    let risk: String
    let safe: Bool
    let commands: [String]
    let notes: [String]
    let created_at: String
}

extension HelixAppState {
    // MARK: - Reporting & Proof of Concept (Phase 12)

    func generateReport(
        target: String,
        scope: String? = nil,
        format: String = "markdown",
        findingId: String? = nil
    ) async {
        guard let sessionID = currentChatSessionID() else { return }
        reportRequestGeneration &+= 1
        let request = reportRequestGeneration
        let context = scanContextGeneration
        let revision = apiResults?.canonicalRevision
        activeReportMeta = nil
        activeReportMarkdown = ""
        activeVerifiedReport = nil
        do {
            let decoded = try await apiClient.generateReport(
                target: target, scope: scope, format: format,
                includeAttackPaths: true, maxPaths: 5,
                sessionId: sessionID, findingId: findingId
            )
            guard context == scanContextGeneration, sessionID == activeScanSessionID,
                  request == reportRequestGeneration else { return }
            guard decoded.source_session_id == sessionID,
                  revision == nil || decoded.source_revision == revision else { throw APIError.badStatus }
            activeReportMeta = decoded
            activeReportMarkdown = decoded.content
        } catch {
            guard context == scanContextGeneration, sessionID == activeScanSessionID,
                  request == reportRequestGeneration else { return }
            activeReportMeta = nil
            activeReportMarkdown = "Report generation failed: \(error.localizedDescription)"
        }
    }

    func fetchPoC(findingId: String) async {
        guard let sessionID = currentChatSessionID(),
              apiResults?.scan?.sessionId == sessionID,
              apiResults?.findings?.contains(where: { $0.id == findingId }) == true
        else { return }
        let request = UUID()
        let context = scanContextGeneration
        pocRequestGenerations[findingId] = request
        activePoCByFindingId.removeValue(forKey: findingId)
        do {
            let decoded = try await apiClient.fetchPoC(findingId: findingId, sessionId: sessionID)
            guard context == scanContextGeneration, sessionID == activeScanSessionID,
                  pocRequestGenerations[findingId] == request else { return }
            guard decoded.finding_id == findingId else { throw APIError.badStatus }
            activePoCByFindingId[findingId] = decoded
        } catch {
            guard context == scanContextGeneration, sessionID == activeScanSessionID,
                  pocRequestGenerations[findingId] == request else { return }
            activePoCByFindingId[findingId] = PoCResponse(
                finding_id: findingId, title: "PoC unavailable", risk: "unknown",
                safe: false, commands: [],
                notes: ["Failed to fetch PoC: \(error.localizedDescription)"], created_at: ""
            )
        }
    }

    // MARK: - Bounty Report (P3)

    /// Fetch the bounty report for the active/most-recent scan.
    func refreshBountyReport() {
        guard let sessionID = currentChatSessionID() else {
            bountyReport = nil
            bountyReportIsLoading = false
            return
        }
        bountyRequestGeneration &+= 1
        let request = bountyRequestGeneration
        let context = scanContextGeneration
        let minSev = bountyMinSeverity
        let platform = bountyPlatform
        let revision = apiResults?.canonicalRevision
        bountyReport = nil
        bountyReportIsLoading = true
        bountyReportError = nil
        Task {
            do {
                let result = try await apiClient.fetchBountyReport(
                    sessionId: sessionID, minSeverity: minSev,
                    format: "markdown", platform: platform
                )
                guard context == scanContextGeneration, sessionID == activeScanSessionID,
                      request == bountyRequestGeneration,
                      minSev == bountyMinSeverity, platform == bountyPlatform else { return }
                guard result.sessionId == sessionID,
                      revision == nil || result.canonicalRevision == revision else { throw APIError.badStatus }
                bountyReport = result
                bountyReportIsLoading = false
            } catch {
                guard context == scanContextGeneration, sessionID == activeScanSessionID,
                      request == bountyRequestGeneration,
                      minSev == bountyMinSeverity, platform == bountyPlatform else { return }
                bountyReportError = error.localizedDescription
                bountyReportIsLoading = false
            }
        }
    }

}

// MARK: - TEMPORARY CONSOLIDATION: CortexClient
// Moved here because Xcode project target membership for 'Services/CortexClient.swift' is likely broken.

public struct AnalysisCaps: Codable {
    public var max_paths: Int = 5
    public var timeout_seconds: Double = 5.0
    public var approximation_threshold: Int = 500

    public init() {}
}

public struct TopologyRequest: Codable {
    public let graph_data: GraphDataDTO
    public let entry_nodes: [String]
    public let critical_assets: [String]
    public let caps: AnalysisCaps
}

public struct PathResult: Codable {
    public let path: [String]
    public let score: [Double]  // (length, risk, bottleneck)
    public let metadata: [String: String]?
}

public struct TopologyResponse: Codable {
    public let graph_hash: String
    public let computed_at: Double
    public let centrality: [String: Double]
    public let communities: [String: Int]
    public let critical_paths: [PathResult]?
    public let limits_applied: [String: Bool]
}

public struct InsightRequest: Codable {
    public let graph_hash: String
    public let target_nodes: [String]
    public let insight_type: String
    public let graph_data: GraphDataDTO
}

public struct InsightClaim: Codable, Identifiable {
    public var id: String { claim + String(confidence) }
    public let claim: String
    public let evidence: [String]
    public let confidence: Double
}

public struct InsightResponse: Codable {
    public let graph_hash: String
    public let insights: [InsightClaim]
}

public struct GraphDataDTO: Codable {
    public let nodes: [NodeDTO]
    public let edges: [EdgeDTO]
}

public struct NodeDTO: Codable {
    public let id: String
    public let type: String
    public let attributes: [String: String]
}

public struct EdgeDTO: Codable {
    public let id: String
    public let source: String
    public let target: String
    public let type: String
    public let weight: Double
}

public actor CortexClient {
    private let baseURL = SentinelRuntimeEndpoint.httpURL("/v1/cortex")

    public init() {}

    private func getToken() -> String? {
        let path = SentinelRuntimePaths.file("api_token")
        return try? String(contentsOf: path, encoding: .utf8).trimmingCharacters(
            in: .whitespacesAndNewlines)
    }

    public func fetchTopology(graph: GraphDataDTO, entryNodes: [String], criticalAssets: [String])
        async throws -> TopologyResponse
    {
        let caps = AnalysisCaps()
        let requestPayload = TopologyRequest(
            graph_data: graph,
            entry_nodes: entryNodes,
            critical_assets: criticalAssets,
            caps: caps
        )

        return try await performRequest(endpoint: "analysis/topology", payload: requestPayload)
    }

    public func fetchInsights(graph: GraphDataDTO, hash: String, nodes: [String], type: String)
        async throws -> InsightResponse
    {
        let requestPayload = InsightRequest(
            graph_hash: hash,
            target_nodes: nodes,
            insight_type: type,
            graph_data: graph
        )

        return try await performRequest(endpoint: "analysis/insights", payload: requestPayload)
    }

    private func performRequest<T: Codable, R: Codable>(endpoint: String, payload: T) async throws
        -> R
    {
        let url = baseURL.appendingPathComponent(endpoint)
        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")

        if let token = getToken() {
            request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        }

        request.httpBody = try JSONEncoder().encode(payload)

        let (data, response) = try await URLSession.shared.data(for: request)

        guard let httpResponse = response as? HTTPURLResponse,
            (200...299).contains(httpResponse.statusCode)
        else {
            throw URLError(.badServerResponse)
        }

        return try JSONDecoder().decode(R.self, from: data)
    }
}
