//
// PURPOSE:
// This Swift component is part of the SentinelForge macOS UI.
// [Specific purpose based on component name: ScanControlView]
//
// KEY RESPONSIBILITIES:
// - [Automatically generated - review and enhance based on actual functionality]
//
// INTEGRATION:
// - Used by: [To be documented]
// - Depends on: [To be documented]
//

import Foundation
import SwiftUI
import UniformTypeIdentifiers

/// Enum ToolSelectionMode.
enum ToolSelectionMode: String, CaseIterable, Identifiable {
    case scheduler = "scheduler"
    case custom = "custom"

    var id: String { rawValue }

    var displayName: String {
        // Switch over value.
        switch self {
        case .scheduler: return "Strategos"
        case .custom: return "Custom"
        }
    }
}

/// Struct ScanControlView.
struct ScanControlView: View {
    @EnvironmentObject var appState: HelixAppState
    @StateObject var backend = BackendManager.shared
    @State private var scanTarget: String = "http://localhost:3002"
    @FocusState private var isFocused: Bool

    // Scan Config
    @State private var selectedTools: Set<String> = []
    @State private var showToolConfig = false
    @State private var selectedMode: ScanMode = .standard
    @State private var toolSelectionMode: ToolSelectionMode = .scheduler
    @State private var showAdvancedConfig = false
    @State private var personasJSON: String = ""
    @State private var oobJSON: String = ""
    @State private var behavioralEnabled = false
    @State private var behavioralProfileMode: BehavioralOneClickMode = .pairedPersona
    @State private var behavioralEnvelopeId = ""
    @State private var behavioralSourcePersonaId = ""
    @State private var behavioralPeerPersonaId = ""
    @State private var behavioralRoleMonotonicityJSON = ""
    /// Persisted HackerOne research handle → sent as the X-HackerOne-Research
    /// attribution header on bounty scans. Shares the @AppStorage key with the
    /// field in AdvancedScanConfigView so the two stay in sync.
    @AppStorage("h1_research_handle") private var researchHandle: String = ""

    private var isScanning: Bool {
        // Prioritize event-driven state (isScanRunning) over backend status
        // to ensure scan stops immediately when completion event is received
        appState.isScanRunning
    }

    private var installedTools: [String] {
        appState.engineStatus?.tools?.installed ?? []
    }

    private var behavioralPhaseSummary: BehavioralOneClickPhaseSummary? {
        if let liveSummary = appState.engineStatus?.scanState?.behavioralOneClick {
            return liveSummary
        }
        guard !appState.isScanRunning else { return nil }
        return appState.apiResults?.behavioralOneClick
    }

    var body: some View {
        VStack(spacing: 0) {
            // Connection status
            ConnectionStatusBanner()
                .onAppear {
                    print(
                        "[ScanControlView] View appeared - appState: \(appState), backend.isRunning: \(backend.isRunning)"
                    )
                    appState.refreshStatus()
                }

            // Permission Requests
            ActionRequestView()

            if let p0 = appState.activeP0Alert {
                P0AlertBanner(alert: p0) { appState.activeP0Alert = nil }
            }
            if let waf = appState.wafStatus {
                WAFStatusBanner(waf: waf) { appState.wafStatus = nil }
            }

            if let behavioral = behavioralPhaseSummary {
                BehavioralOneClickStatusBanner(summary: behavioral)
            }

            // Scan Progress Header
            if isScanning {
                ScanProgressHeader(
                    logCount: appState.apiLogItems.count,
                    nodeCount: appState.cortexStream.nodes.count,
                    edgeCount: appState.cortexStream.edges.count,
                    startedAt: appState.scanStartTime,
                    capabilityGate: appState.capabilityGateSnapshot
                )
            }

            // Header / Input
            HStack {
                TextField("Target (e.g., https://example.com)", text: $scanTarget)
                    .textFieldStyle(.roundedBorder)
                    .font(.body)
                    .focused($isFocused)
                    .onSubmit {
                        startScan()
                    }
                    .disabled(!backend.isRunning || isScanning)

                // Mode Picker
                Picker("", selection: $selectedMode) {
                    ForEach(ScanMode.allCases) { mode in
                        Text(mode.displayName).tag(mode)
                    }
                }
                .pickerStyle(.segmented)
                .frame(width: 200)
                .disabled(isScanning)
                .onChange(of: selectedMode) { _, newMode in
                    if newMode != .bugBounty {
                        behavioralEnabled = false
                    }
                }

                Picker("", selection: $toolSelectionMode) {
                    ForEach(ToolSelectionMode.allCases) { selectionMode in
                        Text(selectionMode.displayName).tag(selectionMode)
                    }
                }
                .pickerStyle(.segmented)
                .frame(width: 180)
                .disabled(isScanning)
                .onChange(of: toolSelectionMode) { _, newMode in
                    // Guard condition.
                    guard newMode == .custom else { return }
                    // Guard condition.
                    guard selectedTools.isEmpty, !installedTools.isEmpty else { return }
                    selectedTools = Set(installedTools)
                }
                .onChange(of: installedTools) { _, newInstalled in
                    // Guard condition.
                    guard toolSelectionMode == .custom else { return }
                    // Guard condition.
                    guard selectedTools.isEmpty, !newInstalled.isEmpty else { return }
                    selectedTools = Set(newInstalled)
                }

                // Conditional branch.
                if toolSelectionMode == .custom {
                    // Tool Configuration
                    Button(action: { showToolConfig.toggle() }) {
                        Image(systemName: "gearshape")
                            .foregroundColor(selectedTools.isEmpty ? .secondary : .blue)
                    }
                    .buttonStyle(.plain)
                    .popover(isPresented: $showToolConfig) {
                        ToolSelectionView(
                            installed: installedTools,
                            selection: $selectedTools
                        )
                    }
                    .disabled(isScanning)
                }

                Button(action: { showAdvancedConfig.toggle() }) {
                    Image(systemName: "slider.horizontal.3")
                        .foregroundColor(
                            behavioralEnabled
                                ? (behavioralProfile == nil ? .orange : .cyberCyan)
                                : .secondary
                        )
                }
                .buttonStyle(.plain)
                .popover(isPresented: $showAdvancedConfig) {
                    AdvancedScanConfigView(
                        personasJSON: $personasJSON,
                        oobJSON: $oobJSON,
                        scanTarget: scanTarget,
                        scanMode: selectedMode,
                        behavioralEnabled: $behavioralEnabled,
                        behavioralProfileMode: $behavioralProfileMode,
                        behavioralEnvelopeId: $behavioralEnvelopeId,
                        behavioralSourcePersonaId: $behavioralSourcePersonaId,
                        behavioralPeerPersonaId: $behavioralPeerPersonaId,
                        behavioralRoleMonotonicityJSON:
                            $behavioralRoleMonotonicityJSON
                    )
                        .frame(width: 620, height: 560)
                        .environmentObject(appState)
                }
                .disabled(isScanning)

                // Conditional branch.
                if isScanning {
                    Button(action: { appState.cancelScan() }) {
                        HStack(spacing: 4) {
                            ProgressView()
                                .scaleEffect(0.6)
                            Text("Stop")
                        }
                    }
                    .tint(.red)
                } else {
                    Button(action: {
                        print("[ScanControlView] Start Scan button tapped!")
                        startScan()
                    }) {
                        Label("Start Scan", systemImage: "play.fill")
                    }
                    .disabled(
                        scanTarget.isEmpty
                            || !backend.isRunning
                            || (toolSelectionMode == .custom && selectedTools.isEmpty)
                            || (behavioralEnabled && behavioralProfile == nil)
                    )
                    .onAppear {
                        print(
                            "[ScanControlView] Button disabled state: scanTarget.isEmpty=\(scanTarget.isEmpty), backend.isRunning=\(backend.isRunning), customModeEmpty=\(toolSelectionMode == .custom && selectedTools.isEmpty)"
                        )
                    }
                }
            }
            .padding()
            .background(Color(NSColor.windowBackgroundColor))

            Divider()

            // Two-pane layout: Findings List | Logs
            GeometryReader { geo in
                HSplitView {
                    FindingsListView()
                        .frame(minWidth: 300)

                    LogConsoleView()
                        .frame(minWidth: 300)
                }
            }
        }
    }

    private func startScan() {
        print("[ScanControlView] startScan() called")
        print("[ScanControlView] scanTarget.isEmpty: \(scanTarget.isEmpty)")
        print("[ScanControlView] backend.isRunning: \(backend.isRunning)")
        print("[ScanControlView] appState: \(appState)")

        // Validate URL format
        guard let url = URL(string: scanTarget) else {
            print("[ScanControlView] Invalid URL format: \(scanTarget)")
            return
        }

        guard url.scheme == "http" || url.scheme == "https" else {
            print("[ScanControlView] Invalid URL scheme: \(url.scheme ?? "none")")
            return
        }

        // Conditional branch.
        if !scanTarget.isEmpty && backend.isRunning {
            print("[ScanControlView] Guard passed, proceeding to start scan")
            // Conditional branch.
            if toolSelectionMode == .custom && selectedTools.isEmpty {
                showToolConfig = true
                return
            }
            let modules: [String]
            // Switch over value.
            switch toolSelectionMode {
            case .scheduler:
                modules = []
            case .custom:
                modules = Array(selectedTools)
            }
            print(
                "[ScanControlView] Calling appState.startScan(target=\(scanTarget), modules=\(modules), mode=\(selectedMode.rawValue))"
            )

            let personasTrimmed = personasJSON.trimmingCharacters(in: .whitespacesAndNewlines)
            let parsedPersonas = parseJSONArray(personasJSON)
            if !personasTrimmed.isEmpty && parsedPersonas == nil {
                print("[ScanControlView] Aborting startScan: invalid Personas JSON")
                return
            }

            let oobTrimmed = oobJSON.trimmingCharacters(in: .whitespacesAndNewlines)
            let parsedOob = parseJSONDict(oobJSON)
            if !oobTrimmed.isEmpty && parsedOob == nil {
                print("[ScanControlView] Aborting startScan: invalid OOB JSON")
                return
            }

            // Collect non-blank scope rules from appState
            let scopeLines = appState.scopeRules
                .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
                .filter { !$0.isEmpty && !$0.hasPrefix("#") }

            let bountyHandle = appState.bountyHandle.trimmingCharacters(in: .whitespacesAndNewlines)
            let bountyJSONTrimmed = appState.bountyJSONConfig.trimmingCharacters(
                in: .whitespacesAndNewlines)
            let parsedBountyJSON: [String: Any]?
            if bountyJSONTrimmed.isEmpty {
                parsedBountyJSON = nil
            } else {
                parsedBountyJSON = parseJSONDict(appState.bountyJSONConfig)
                if parsedBountyJSON == nil {
                    print("[ScanControlView] Aborting startScan: invalid HackerOne JSON")
                    return
                }
            }

            // Scope / bounty inputs apply to Bug Bounty scans ONLY. For Standard (and
            // other non-bounty modes) send none of them, so a lingering scope rule or
            // strict toggle from a prior bounty run can't wrongly deny the target
            // (e.g. a local lab like localhost:3002 resolving out-of-scope).
            let isBounty = (selectedMode == .bugBounty)
            // Researcher attribution header (X-HackerOne-Research: <handle>). Programs
            // like Whatnot REQUIRE it on unauthenticated probes. Bounty scans only.
            let researchHandleTrimmed = researchHandle.trimmingCharacters(in: .whitespacesAndNewlines)
            let identityHeaders: [String: String]? =
                (isBounty && !researchHandleTrimmed.isEmpty)
                ? ["X-HackerOne-Research": researchHandleTrimmed]
                : nil
            if behavioralEnabled && behavioralProfile == nil {
                print("[ScanControlView] Aborting startScan: behavioral profile is incomplete")
                showAdvancedConfig = true
                return
            }
            appState.startScan(
                target: scanTarget,
                modules: modules,
                mode: selectedMode,
                personas: parsedPersonas,
                oob: parsedOob,
                scope: (isBounty && !scopeLines.isEmpty) ? scopeLines : nil,
                scopeStrict: isBounty ? appState.scopeStrict : false,
                bountyHandle: (isBounty && !bountyHandle.isEmpty) ? bountyHandle : nil,
                bountyJSON: isBounty ? parsedBountyJSON : nil,
                identityHeaders: identityHeaders,
                behavioralOneClick: isBounty ? behavioralProfile : nil
            )
        } else {
            print(
                "[ScanControlView] Guard failed - scanTarget.isEmpty: \(scanTarget.isEmpty), backend.isRunning: \(backend.isRunning)"
            )
        }
    }

    private var behavioralProfile: BehavioralOneClickProfile? {
        guard behavioralEnabled,
              selectedMode == .bugBounty,
              !behavioralEnvelopeId.isEmpty
        else {
            return nil
        }
        if behavioralProfileMode == .anonymousPassive {
            return BehavioralOneClickProfile(
                mode: .anonymousPassive,
                envelopeId: behavioralEnvelopeId
            )
        }
        guard !behavioralSourcePersonaId.isEmpty,
              !behavioralPeerPersonaId.isEmpty,
              behavioralSourcePersonaId != behavioralPeerPersonaId
        else {
            return nil
        }
        if behavioralProfileMode == .roleMonotonicity {
            let roleJSON = behavioralRoleMonotonicityJSON.trimmingCharacters(
                in: .whitespacesAndNewlines
            )
            guard !roleJSON.isEmpty,
                  parseJSONDict(roleJSON) != nil else {
                return nil
            }
            return BehavioralOneClickProfile(
                mode: .roleMonotonicity,
                completion: .behavioralPhaseOnly,
                envelopeId: behavioralEnvelopeId,
                sourcePersonaId: behavioralSourcePersonaId,
                peerPersonaId: behavioralPeerPersonaId,
                roleMonotonicityJSON: roleJSON
            )
        }
        return BehavioralOneClickProfile(
            mode: .pairedPersona,
            envelopeId: behavioralEnvelopeId,
            sourcePersonaId: behavioralSourcePersonaId,
            peerPersonaId: behavioralPeerPersonaId
        )
    }

    private func parseJSONArray(_ text: String) -> [[String: Any]]? {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        guard let data = trimmed.data(using: .utf8) else { return nil }
        do {
            let obj = try JSONSerialization.jsonObject(with: data)
            guard let arr = obj as? [[String: Any]] else {
                print("[ScanControlView] personasJSON must be a JSON array of objects")
                return nil
            }
            return arr
        } catch {
            print("[ScanControlView] personasJSON parse error: \(error)")
            return nil
        }
    }

    private func parseJSONDict(_ text: String) -> [String: Any]? {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        guard let data = trimmed.data(using: .utf8) else { return nil }
        do {
            let obj = try JSONSerialization.jsonObject(with: data)
            guard let dict = obj as? [String: Any] else {
                print("[ScanControlView] oobJSON must be a JSON object")
                return nil
            }
            return dict
        } catch {
            print("[ScanControlView] oobJSON parse error: \(error)")
            return nil
        }
    }
}

private struct BehavioralOneClickStatusBanner: View {
    let summary: BehavioralOneClickPhaseSummary

    private var presentation: (title: String, icon: String, color: Color) {
        switch summary.status {
        case "running":
            return ("Behavioral phase running", "arrow.triangle.2.circlepath", .cyan)
        case "confirmed_finding":
            return (
                "Behavioral finding independently confirmed",
                "checkmark.shield.fill",
                .green
            )
        case "completed_no_finding":
            return (
                "Behavioral phase completed without a confirmed finding",
                "checkmark.circle",
                .blue
            )
        case "passive_visibility_observed":
            return (
                "Pre-existing passive visibility observed",
                "eye.fill",
                .blue
            )
        case "refused":
            return (
                "Behavioral phase refused before ordinary scan traffic",
                "hand.raised.fill",
                .orange
            )
        case "cleanup_uncertain":
            return (
                "Behavioral cleanup is uncertain",
                "exclamationmark.octagon.fill",
                .red
            )
        case "aborted":
            return ("Behavioral phase aborted safely", "stop.circle.fill", .orange)
        default:
            return ("Behavioral phase failed", "xmark.octagon.fill", .red)
        }
    }

    private var detail: String? {
        if let reason = summary.reason, !reason.isEmpty {
            return reason
        }
        if let findingType = summary.findingType {
            return findingType
        }
        if summary.status == "passive_visibility_observed" {
            let count = summary.observationCount ?? 0
            return "Observed \(count) public same-origin page(s). Adaptive execution and independent proof were skipped."
        }
        if summary.receiptReused == true {
            return "A completed durable receipt was reused; no duplicate behavioral execution was authorized."
        }
        if let cleanup = summary.cleanupStatus {
            return "Cleanup state: \(cleanup)"
        }
        return nil
    }

    var body: some View {
        HStack(spacing: 10) {
            Image(systemName: presentation.icon)
                .foregroundColor(presentation.color)
            VStack(alignment: .leading, spacing: 2) {
                Text(presentation.title)
                    .font(.system(size: 12, weight: .bold, design: .monospaced))
                if let detail {
                    Text(detail)
                        .font(.system(size: 10, design: .monospaced))
                        .foregroundColor(.secondary)
                        .lineLimit(2)
                }
            }
            Spacer()
            if summary.receiptReused == true {
                Text("RECEIPT REUSED")
                    .font(.system(size: 9, weight: .bold, design: .monospaced))
                    .foregroundColor(.purple)
                    .padding(.horizontal, 7)
                    .padding(.vertical, 3)
                    .background(Color.purple.opacity(0.12))
                    .clipShape(Capsule())
            }
            if let findingId = summary.findingId {
                Text(String(findingId.prefix(12)))
                    .font(.system(size: 9, design: .monospaced))
                    .foregroundColor(.secondary)
            }
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 8)
        .background(presentation.color.opacity(0.08))
        .overlay(alignment: .bottom) {
            Divider()
        }
    }
}

private struct AdvancedScanConfigView: View {
    @EnvironmentObject var appState: HelixAppState
    @Binding var personasJSON: String
    @Binding var oobJSON: String
    let scanTarget: String
    let scanMode: ScanMode
    @Binding var behavioralEnabled: Bool
    @Binding var behavioralProfileMode: BehavioralOneClickMode
    @Binding var behavioralEnvelopeId: String
    @Binding var behavioralSourcePersonaId: String
    @Binding var behavioralPeerPersonaId: String
    @Binding var behavioralRoleMonotonicityJSON: String

    /// Which tab is visible inside the popover
    @State private var tab: Int = 0
    /// Ephemeral text for the new-rule input field
    @State private var newRuleText: String = ""
    
    // Foundry integration
    @State private var availablePersonas: [FoundryPersona] = []
    @State private var availableEnvelopes: [FoundryAuthorizationEnvelope] = []
    @State private var isFetchingPersonas = false
    @State private var isFetchingBehavioralOptions = false
    @State private var behavioralOptionsError: String?
    @State private var showAddPersona = false
    /// Persisted HackerOne research handle (X-HackerOne-Research). Same @AppStorage
    /// key as ScanControlView so what you type here is what the scan sends.
    @AppStorage("h1_research_handle") private var researchHandle: String = ""

    private let personasPlaceholder =
        """
        [
          {
            "name": "User",
            "persona_type": "user",
            "bearer_token": "REDACTED"
          },
          {
            "name": "Admin",
            "persona_type": "admin",
            "cookie_jar": { "session": "REDACTED" }
          }
        ]
        """

    private let oobPlaceholder =
        """
        {
          "provider": "interactsh",
          "base_domain": "oob.example.com",
          "api_url": "https://interactsh.com",
          "poll_timeout_s": 25,
          "poll_interval_s": 2
        }
        """

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            // Tab bar
            HStack {
                Text("Advanced Scan Config")
                    .font(.headline)
                Spacer()
                Picker("", selection: $tab) {
                    Text("Scope").tag(0)
                    Text("HackerOne").tag(1)
                    Text("Behavior").tag(2)
                    Text("Personas").tag(3)
                    Text("OOB").tag(4)
                }
                .pickerStyle(.segmented)
                .frame(width: 330)
                Button("Clear All") {
                    appState.scopeRules = []
                    appState.scopeStrict = false
                    appState.bountyHandle = ""
                    appState.bountyJSONConfig = ""
                    personasJSON = ""
                    oobJSON = ""
                    behavioralEnabled = false
                    behavioralEnvelopeId = ""
                    behavioralSourcePersonaId = ""
                    behavioralPeerPersonaId = ""
                    behavioralRoleMonotonicityJSON = ""
                }
                .buttonStyle(.link)
                .font(.caption)
            }
            .padding([.horizontal, .top])
            .padding(.bottom, 8)

            Divider()

            // Tab content
            Group {
                if tab == 0 {
                    scopeTab
                } else if tab == 1 {
                    hackerOneTab
                } else if tab == 2 {
                    behavioralTab
                } else if tab == 3 {
                    personasTab
                } else {
                    oobTab
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
    }

    // MARK: - Behavioral One-Click Tab

    private static let controlledBehavioralWorkflow =
        "behavioral_object_authorization"
    private static let passiveVisibilityWorkflow =
        "behavioral_passive_visibility"
    private static let roleMonotonicityWorkflow =
        "behavioral_role_membership_monotonicity"

    private var requiredBehavioralWorkflows: [String] {
        switch behavioralProfileMode {
        case .anonymousPassive:
            return [Self.passiveVisibilityWorkflow]
        case .roleMonotonicity:
            return [
                Self.controlledBehavioralWorkflow,
                Self.roleMonotonicityWorkflow,
            ]
        case .pairedPersona:
            return [Self.controlledBehavioralWorkflow]
        }
    }

    private var eligibleBehavioralEnvelopes: [FoundryAuthorizationEnvelope] {
        availableEnvelopes.filter { envelope in
            envelope.isApproved
                && !envelope.isExpired
                && envelope.authorizes(urlOrOrigin: scanTarget)
                && requiredBehavioralWorkflows.allSatisfy {
                    envelope.permits(workflow: $0)
                }
        }
    }

    private var roleSpecificationIsJSONObject: Bool {
        let trimmed = behavioralRoleMonotonicityJSON.trimmingCharacters(
            in: .whitespacesAndNewlines
        )
        guard !trimmed.isEmpty,
              let data = trimmed.data(using: .utf8),
              let value = try? JSONSerialization.jsonObject(with: data) else {
            return false
        }
        return value is [String: Any]
    }

    private var behavioralConfigurationIssue: String? {
        if scanMode != .bugBounty {
            return "Behavioral one-click is available only in Bug Bounty mode."
        }
        if eligibleBehavioralEnvelopes.isEmpty {
            return "No approved envelope authorizes this target and behavioral workflow."
        }
        if behavioralEnvelopeId.isEmpty {
            return "Select an approved authorization envelope."
        }
        if behavioralProfileMode == .anonymousPassive {
            return nil
        }
        if behavioralSourcePersonaId.isEmpty || behavioralPeerPersonaId.isEmpty {
            return "Select both the source and peer research personas."
        }
        if behavioralSourcePersonaId == behavioralPeerPersonaId {
            return "Source and peer must be distinct research personas."
        }
        if behavioralProfileMode == .roleMonotonicity,
           !roleSpecificationIsJSONObject {
            return "Paste the exact role lifecycle specification as a JSON object."
        }
        return nil
    }

    private var behavioralTab: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Behavioral one-click")
                        .font(.subheadline).bold()
                    Text(behavioralProfileDescription)
                        .font(.caption2)
                        .foregroundColor(.secondary)
                }
                Spacer()
                if isFetchingBehavioralOptions {
                    ProgressView().controlSize(.small)
                }
                Button(action: { fetchBehavioralOptions() }) {
                    Image(systemName: "arrow.triangle.2.circlepath")
                }
                .buttonStyle(.plain)
                .help("Refresh envelopes and vault personas")
            }

            Toggle("Enable for this Bug Bounty scan", isOn: $behavioralEnabled)
                .toggleStyle(.switch)
                .disabled(scanMode != .bugBounty)

            Picker("Profile", selection: $behavioralProfileMode) {
                ForEach(BehavioralOneClickMode.allCases) { mode in
                    Text(mode.displayName).tag(mode)
                }
            }
            .pickerStyle(.segmented)
            .disabled(!behavioralEnabled)

            Picker("Envelope", selection: $behavioralEnvelopeId) {
                Text("Select an envelope").tag("")
                ForEach(eligibleBehavioralEnvelopes) { envelope in
                    Text(
                        "\(envelope.targetHandle) · \(envelope.envelopeId.prefix(8))"
                    )
                    .tag(envelope.envelopeId)
                }
            }
            .pickerStyle(.menu)
            .disabled(!behavioralEnabled)

            if behavioralProfileMode != .anonymousPassive {
                HStack(spacing: 12) {
                    Picker("Source", selection: $behavioralSourcePersonaId) {
                        Text("Select Alice").tag("")
                        ForEach(availablePersonas) { persona in
                            Text(persona.label).tag(persona.personaId)
                        }
                    }
                    Picker("Peer", selection: $behavioralPeerPersonaId) {
                        Text("Select Bob").tag("")
                        ForEach(availablePersonas) { persona in
                            Text(persona.label).tag(persona.personaId)
                        }
                    }
                }
                .pickerStyle(.menu)
                .disabled(!behavioralEnabled)
            } else {
                Label(
                    "No persona or authenticated session will be used. The backend permits only bounded same-origin GET requests.",
                    systemImage: "eye"
                )
                .font(.caption2)
                .foregroundColor(.secondary)
            }

            if behavioralProfileMode == .roleMonotonicity {
                VStack(alignment: .leading, spacing: 4) {
                    Text("Exact role lifecycle specification")
                        .font(.caption).bold()
                    TextEditor(text: $behavioralRoleMonotonicityJSON)
                        .font(.system(size: 10, design: .monospaced))
                        .frame(minHeight: 120)
                        .overlay(
                            RoundedRectangle(cornerRadius: 5)
                                .stroke(Color.secondary.opacity(0.35))
                        )
                        .disabled(!behavioralEnabled)
                    Text(
                        "Session IDs must identify retained native windows. The backend revalidates the complete action, generation, scope, policy, receipt, and cleanup contract before dispatch."
                    )
                    .font(.caption2)
                    .foregroundColor(.secondary)
                }
            }

            if let error = behavioralOptionsError {
                Label(error, systemImage: "exclamationmark.triangle.fill")
                    .font(.caption2)
                    .foregroundColor(.red)
            } else if behavioralEnabled, let issue = behavioralConfigurationIssue {
                Label(issue, systemImage: "exclamationmark.triangle.fill")
                    .font(.caption2)
                    .foregroundColor(.orange)
            } else if behavioralEnabled {
                Label(
                    behavioralReadyDescription,
                    systemImage: "checkmark.shield.fill"
                )
                .font(.caption2)
                .foregroundColor(.green)
            }

            Text(behavioralAuthorityDescription)
                .font(.caption2)
                .foregroundColor(.secondary)

            Spacer()
        }
        .padding()
        .onAppear {
            if availablePersonas.isEmpty || availableEnvelopes.isEmpty {
                fetchBehavioralOptions()
            } else {
                revalidateBehavioralSelection()
            }
        }
        .onChange(of: scanTarget) { _, _ in
            revalidateBehavioralSelection()
        }
        .onChange(of: behavioralProfileMode) { _, _ in
            behavioralEnvelopeId = ""
            revalidateBehavioralSelection()
        }
    }

    private var behavioralProfileDescription: String {
        switch behavioralProfileMode {
        case .anonymousPassive:
            return "Observes already-public same-origin pages without authentication, adaptive execution, or ordinary scan tools."
        case .roleMonotonicity:
            return "Runs the bounded role and membership lifecycle through exact retained native sessions, then stops before ordinary scan tools."
        case .pairedPersona:
            return "Runs the authorized paired-persona behavioral phase before ordinary scan tools."
        }
    }

    private var behavioralReadyDescription: String {
        switch behavioralProfileMode {
        case .anonymousPassive:
            return "Ready. The backend will revalidate the origin, passive workflow, scope, and 15-request zero-mutation budget before traffic."
        case .roleMonotonicity:
            return "Ready. The backend will revalidate both workflows, exact sessions, role actions, receipts, budgets, and cleanup before traffic."
        case .pairedPersona:
            return "Ready. The backend will still revalidate origin, workflows, personas, policy, and budgets before traffic."
        }
    }

    private var behavioralAuthorityDescription: String {
        switch behavioralProfileMode {
        case .anonymousPassive:
            return "This selection does not create authority. It passes only the existing signed envelope; passive observations cannot become adaptive findings or receipts."
        case .roleMonotonicity:
            return "This selection does not create authority or sessions. It binds an existing signed envelope, exact vault identities, and retained native session IDs to the strict backend contract."
        case .pairedPersona:
            return "This selection does not create authority. It passes the existing signed envelope and exact vault identities to the backend."
        }
    }

    private func fetchBehavioralOptions() {
        isFetchingBehavioralOptions = true
        behavioralOptionsError = nil
        Task {
            do {
                let personas = try await FoundryAPIClient.shared.listPersonas()
                let envelopes =
                    try await FoundryAPIClient.shared.listAuthorizationEnvelopes()
                await MainActor.run {
                    availablePersonas = personas
                    availableEnvelopes = envelopes
                    isFetchingBehavioralOptions = false
                    revalidateBehavioralSelection()
                }
            } catch {
                await MainActor.run {
                    behavioralOptionsError = error.localizedDescription
                    isFetchingBehavioralOptions = false
                }
            }
        }
    }

    private func revalidateBehavioralSelection() {
        if !behavioralEnvelopeId.isEmpty
            && !eligibleBehavioralEnvelopes.contains(
                where: { $0.envelopeId == behavioralEnvelopeId }
            )
        {
            behavioralEnvelopeId = ""
        }
        if !behavioralSourcePersonaId.isEmpty
            && !availablePersonas.contains(
                where: { $0.personaId == behavioralSourcePersonaId }
            )
        {
            behavioralSourcePersonaId = ""
        }
        if !behavioralPeerPersonaId.isEmpty
            && !availablePersonas.contains(
                where: { $0.personaId == behavioralPeerPersonaId }
            )
        {
            behavioralPeerPersonaId = ""
        }
    }

    // MARK: - Scope Tab

    private var scopeTab: some View {
        VStack(alignment: .leading, spacing: 10) {
            // Legend
            VStack(alignment: .leading, spacing: 2) {
                Text("Scope Rules")
                    .font(.subheadline).bold()
                Text(
                    "One rule per line. Prefix with ! to exclude. Supports wildcards, CIDR, and /regex/."
                )
                .font(.caption2)
                .foregroundColor(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            }

            // Rule list
            if appState.scopeRules.isEmpty {
                Text("No scope rules — all targets allowed (permissive mode).")
                    .font(.caption)
                    .foregroundColor(.secondary)
                    .frame(maxWidth: .infinity, alignment: .center)
                    .padding(.vertical, 8)
            } else {
                ScrollView {
                    VStack(spacing: 4) {
                        ForEach(Array(appState.scopeRules.enumerated()), id: \.offset) {
                            idx, rule in
                            HStack(spacing: 6) {
                                // Kind badge
                                ScopeRuleBadge(rule: rule)

                                Text(rule)
                                    .font(.system(size: 12, design: .monospaced))
                                    .lineLimit(1)
                                    .truncationMode(.middle)
                                    .frame(maxWidth: .infinity, alignment: .leading)

                                Button(action: { appState.scopeRules.remove(at: idx) }) {
                                    Image(systemName: "xmark.circle.fill")
                                        .foregroundColor(.secondary)
                                }
                                .buttonStyle(.plain)
                            }
                            .padding(.horizontal, 8)
                            .padding(.vertical, 4)
                            .background(
                                rule.hasPrefix("!")
                                    ? Color.red.opacity(0.08)
                                    : Color.green.opacity(0.06)
                            )
                            .cornerRadius(4)
                        }
                    }
                }
                .frame(maxHeight: 140)
            }

            // Add rule row
            HStack(spacing: 6) {
                TextField(
                    "e.g. *.example.com  or  !staging.example.com  or  10.0.0.0/24",
                    text: $newRuleText
                )
                .textFieldStyle(.roundedBorder)
                .font(.system(size: 12, design: .monospaced))
                .onSubmit { addRule() }

                Button("Add", action: addRule)
                    .disabled(newRuleText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            }

            // Strict mode toggle
            Toggle(isOn: $appState.scopeStrict) {
                VStack(alignment: .leading, spacing: 1) {
                    Text("Strict mode")
                        .font(.caption).bold()
                    Text(
                        "Block requests to any target not explicitly in-scope (even with no inclusion rules)."
                    )
                    .font(.caption2)
                    .foregroundColor(.secondary)
                }
            }
            .toggleStyle(.switch)
            .padding(.top, 2)

            Spacer()
        }
        .padding()
    }

    private func addRule() {
        let rule = newRuleText.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !rule.isEmpty else { return }
        appState.scopeRules.append(rule)
        newRuleText = ""
    }

    // MARK: - HackerOne Tab

    private var hackerOneTab: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("HackerOne Integration")
                .font(.subheadline).bold()
            Text(
                "Provide a program handle (using HACKERONE_API_USERNAME and HACKERONE_API_TOKEN) or paste the JSON payload from the HackerOne API."
            )
            .font(.caption2)
            .foregroundColor(.secondary)
            .fixedSize(horizontal: false, vertical: true)

            HStack {
                Text("Handle:")
                    .font(.caption)
                    .frame(width: 60, alignment: .trailing)
                TextField("e.g. security-program", text: $appState.bountyHandle)
                    .textFieldStyle(.roundedBorder)
            }
            .padding(.top, 4)

            HStack {
                Text("Research:")
                    .font(.caption)
                    .frame(width: 60, alignment: .trailing)
                TextField("your H1 username (e.g. phishnchips16)", text: $researchHandle)
                    .textFieldStyle(.roundedBorder)
            }
            Text("Sent as X-HackerOne-Research to identify your traffic. Required by some programs (e.g. Whatnot) on unauthenticated requests. Persisted across scans.")
                .font(.caption2)
                .foregroundColor(.secondary)
                .fixedSize(horizontal: false, vertical: true)

            Text("Or paste JSON Configuration:")
                .font(.caption)
                .padding(.top, 4)

            ZStack(alignment: .topLeading) {
                TextEditor(text: $appState.bountyJSONConfig)
                    .font(.system(size: 11, design: .monospaced))
                    .frame(minHeight: 140)
                    .overlay(RoundedRectangle(cornerRadius: 6).stroke(Color.gray.opacity(0.25)))

                if appState.bountyJSONConfig.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                {
                    Text(
                        "{\n  \"handle\": \"example\",\n  \"in_scope\": [...],\n  \"out_of_scope\": [...]\n}"
                    )
                    .font(.system(size: 11, design: .monospaced))
                    .foregroundColor(.gray.opacity(0.6))
                    .padding(8)
                    .allowsHitTesting(false)
                }
            }

            Spacer()
        }
        .padding()
    }

    // MARK: - Personas Tab

    private var personasTab: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Text("Personas (optional) – enables wraith_persona_diff when provided.")
                    .font(.caption)
                    .foregroundColor(.secondary)
                Spacer()
                Button(action: { fetchPersonas() }) {
                    if isFetchingPersonas {
                        ProgressView().controlSize(.small)
                    } else {
                        Image(systemName: "arrow.triangle.2.circlepath")
                    }
                }
                .buttonStyle(.plain)
                .help("Refresh Personas from Foundry")
                Button(action: { showAddPersona = true }) {
                    HStack(spacing: 4) {
                        Image(systemName: "person.badge.plus")
                        Text("New Persona")
                    }
                }
                .buttonStyle(.plain)
                .help("Create a new persona in the Foundry vault")
            }

            if !availablePersonas.isEmpty {
                ScrollView(.horizontal, showsIndicators: false) {
                    HStack(spacing: 8) {
                        ForEach(availablePersonas) { p in
                            Button(action: { injectPersonaTemplate(p) }) {
                                HStack(spacing: 4) {
                                    Image(systemName: "person.text.rectangle")
                                    Text(p.label)
                                }
                                .font(.system(size: 11, design: .monospaced))
                            }
                            .buttonStyle(.bordered)
                        }
                    }
                    .padding(.bottom, 4)
                }
            }

            ZStack(alignment: .topLeading) {
                TextEditor(text: $personasJSON)
                    .font(.system(size: 11, design: .monospaced))
                    .frame(minHeight: 200)
                    .overlay(RoundedRectangle(cornerRadius: 6).stroke(Color.gray.opacity(0.25)))
                if personasJSON.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                    Text(personasPlaceholder)
                        .font(.system(size: 11, design: .monospaced))
                        .foregroundColor(.gray.opacity(0.6))
                        .padding(8)
                        .allowsHitTesting(false)
                }
            }
            Spacer()
        }
        .padding()
        .onAppear {
            if availablePersonas.isEmpty { fetchPersonas() }
        }
        .sheet(isPresented: $showAddPersona) {
            AddPersonaSheet(onSaved: { fetchPersonas() })
        }
    }

    private func fetchPersonas() {
        isFetchingPersonas = true
        Task {
            do {
                let fetched = try await FoundryAPIClient.shared.listPersonas()
                await MainActor.run {
                    self.availablePersonas = fetched
                    self.isFetchingPersonas = false
                }
            } catch {
                print("[AdvancedScanConfigView] Error fetching personas: \(error)")
                await MainActor.run { self.isFetchingPersonas = false }
            }
        }
    }

    private func injectPersonaTemplate(_ p: FoundryPersona) {
        // vault_persona_id references the persona in the backend Foundry vault; the
        // {{vault_*}} placeholders are filled with the real identity server-side at
        // login time, so the password never leaves the vault. Edit login_url /
        // token_path to match the target's auth flow.
        let template = """
        {
          "name": "\(p.label)",
          "vault_persona_id": "\(p.personaId)",
          "login_url": "https://TARGET_HOST/login",
          "login_body": {
            "email": "{{vault_email}}",
            "password": "{{vault_password}}"
          },
          "token_path": "authentication.token",
          "auth_header": "Authorization: Bearer {token}"
        }
        """
        
        var current = personasJSON.trimmingCharacters(in: .whitespacesAndNewlines)
        if current.isEmpty {
            personasJSON = "[\n  " + template.replacingOccurrences(of: "\n", with: "\n  ") + "\n]"
        } else if current.hasSuffix("]") {
            current.removeLast()
            current = current.trimmingCharacters(in: .whitespacesAndNewlines)
            personasJSON = current + ",\n  " + template.replacingOccurrences(of: "\n", with: "\n  ") + "\n]"
        } else {
            personasJSON += "\n" + template
        }
    }

    // MARK: - OOB Tab

    private var oobTab: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("OOB (optional) – enables wraith_oob_probe when provided.")
                .font(.caption)
                .foregroundColor(.secondary)
            ZStack(alignment: .topLeading) {
                TextEditor(text: $oobJSON)
                    .font(.system(size: 11, design: .monospaced))
                    .frame(minHeight: 200)
                    .overlay(RoundedRectangle(cornerRadius: 6).stroke(Color.gray.opacity(0.25)))
                if oobJSON.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                    Text(oobPlaceholder)
                        .font(.system(size: 11, design: .monospaced))
                        .foregroundColor(.gray.opacity(0.6))
                        .padding(8)
                        .allowsHitTesting(false)
                }
            }
            Spacer()
        }
        .padding()
    }
}

/// Small pill badge that shows the type of a scope rule.
private struct ScopeRuleBadge: View {
    let rule: String

    private var label: String {
        if rule.hasPrefix("!") { return "EXCL" }
        if rule.hasPrefix("/") && rule.hasSuffix("/") { return "REGEX" }
        if rule.contains("/") && rule.first?.isNumber == true { return "CIDR" }
        if rule.hasPrefix("*.") { return "WILD" }
        return "INCL"
    }

    private var color: Color {
        switch label {
        case "EXCL": return .red
        case "REGEX": return .purple
        case "CIDR": return .orange
        case "WILD": return .blue
        default: return .green
        }
    }

    var body: some View {
        Text(label)
            .font(.system(size: 9, weight: .bold, design: .monospaced))
            .foregroundColor(.white)
            .padding(.horizontal, 5)
            .padding(.vertical, 2)
            .background(color)
            .cornerRadius(3)
    }
}

// MARK: - Subviews

/// Struct ToolSelectionView.
struct ToolSelectionView: View {
    @EnvironmentObject var appState: HelixAppState
    let installed: [String]
    @Binding var selection: Set<String>

    var body: some View {
        VStack(alignment: .leading) {
            Text("Select Tools")
                .font(.headline)
                .padding(.bottom, 4)

            HStack {
                Button("Select All") {
                    selection = Set(installed)
                }
                Button("Clear") {
                    selection.removeAll()
                }
            }
            .buttonStyle(.link)
            .font(.caption)

            Divider()

            List {
                ForEach(installed, id: \.self) { tool in
                    Toggle(
                        isOn: Binding(
                            get: { selection.contains(tool) },
                            set: { isSelected in
                                if isSelected {
                                    selection.insert(tool)
                                } else {
                                    selection.remove(tool)
                                }
                            }
                        )
                    ) {
                        HStack {
                            Text(tool)
                            if let meta = appState.toolMetadata[tool] {
                                TierBadgeView(tierShort: meta.tierShort, tierValue: meta.tierValue)
                            }
                            Spacer()
                        }
                    }
                    .toggleStyle(.checkbox)
                }
            }
            .frame(minWidth: 250, minHeight: 300)

            Text(selection.isEmpty ? "0 selected" : "\(selection.count) selected")
                .font(.caption)
                .foregroundColor(.secondary)
        }
        .padding()
    }
}

// MARK: - Scan Progress Header
/// Struct ScanProgressHeader.
struct ScanProgressHeader: View {
    let logCount: Int
    let nodeCount: Int
    let edgeCount: Int
    let startedAt: Date?
    let capabilityGate: CapabilityGateSnapshot?
    @State private var currentTime = Date()
    @State private var timer: Timer?

    var body: some View {
        VStack(spacing: 8) {
            HStack {
                Image(systemName: "antenna.radiowaves.left.and.right")
                    .foregroundColor(.blue)
                Text("Scan In Progress")
                    .font(.headline)
                Spacer()
                Text(formattedTime)
                    .font(.caption)
                    .foregroundColor(.secondary)
                    .monospacedDigit()
            }

            IndeterminateProgressBar(color: .blue)

            if let gate = capabilityGate {
                HStack(spacing: 12) {
                    Text("Execution: \(gate.executionMode.uppercased())")
                        .font(.caption2)
                        .foregroundColor(.secondary)
                    if let ceiling = gate.tierCeiling {
                        Text("Tier Ceiling: \(shortTierLabel(ceiling))")
                            .font(.caption2)
                            .foregroundColor(.secondary)
                    }
                    Spacer()
                    if let budget = gate.budget {
                        Text("Tokens: \(budget.tokensRemaining)/\(budget.tokensMax)")
                            .font(.caption2)
                            .foregroundColor(.secondary)
                        Text("•")
                            .font(.caption2)
                            .foregroundColor(.secondary)
                        Text("Time: \(formatSeconds(budget.timeRemainingS))")
                            .font(.caption2)
                            .foregroundColor(.secondary)
                    }
                }
            }

            if let budget = capabilityGate?.budget {
                VStack(spacing: 4) {
                    HStack {
                        Text("Budget (Tokens)")
                            .font(.caption2)
                            .foregroundColor(.secondary)
                        Spacer()
                        Text("\(budget.tokensUsed)/\(budget.tokensMax) used")
                            .font(.caption2)
                            .foregroundColor(.secondary)
                            .monospacedDigit()
                    }
                    ProgressView(value: budget.tokensProgress)
                        .progressViewStyle(.linear)

                    HStack {
                        Text("Budget (Time)")
                            .font(.caption2)
                            .foregroundColor(.secondary)
                        Spacer()
                        Text(
                            "\(formatSeconds(budget.timeUsedS))/\(formatSeconds(budget.timeMaxS)) used"
                        )
                        .font(.caption2)
                        .foregroundColor(.secondary)
                        .monospacedDigit()
                    }
                    ProgressView(value: budget.timeProgress)
                        .progressViewStyle(.linear)
                }
            }

            HStack(spacing: 16) {
                Text("\(logCount) logs")
                    .font(.caption2)
                    .foregroundColor(.secondary)
                Text("•")
                    .font(.caption2)
                    .foregroundColor(.secondary)
                Text("\(nodeCount) nodes")
                    .font(.caption2)
                    .foregroundColor(.secondary)
                Text("•")
                    .font(.caption2)
                    .foregroundColor(.secondary)
                Text("\(edgeCount) edges")
                    .font(.caption2)
                    .foregroundColor(.secondary)
                Spacer()
                ProgressView()
                    .scaleEffect(0.6)
            }
        }
        .padding()
        .background(Color.blue.opacity(0.1))
        .onAppear {
            timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in
                currentTime = Date()
            }
        }
        .onDisappear {
            timer?.invalidate()
        }
    }

    private var formattedTime: String {
        guard let startedAt = startedAt else {
            return "00:00"
        }
        let elapsed = Int(currentTime.timeIntervalSince(startedAt))
        let mins = elapsed / 60
        let secs = elapsed % 60
        return String(format: "%02d:%02d", mins, secs)
    }

    private func formatSeconds(_ seconds: Double) -> String {
        let s = max(0, Int(seconds.rounded()))
        let mins = s / 60
        let secs = s % 60
        if mins >= 60 {
            let hrs = mins / 60
            let rem = mins % 60
            return String(format: "%dh%02dm", hrs, rem)
        }
        return String(format: "%dm%02ds", mins, secs)
    }

    private func shortTierLabel(_ tierCeiling: String) -> String {
        if tierCeiling.contains("T0") { return "T0" }
        if tierCeiling.contains("T1") { return "T1" }
        if tierCeiling.contains("T2a") { return "T2a" }
        if tierCeiling.contains("T2b") { return "T2b" }
        if tierCeiling.contains("T3") { return "T3" }
        if tierCeiling.contains("T4") { return "T4" }
        return tierCeiling
    }
}

/// Struct FindingsListView.
struct FindingsListView: View {
    @EnvironmentObject var appState: HelixAppState
    @State private var hideDuplicates: Bool = false
    @State private var severityFilter: String = "ALL"

    private let severityOrder = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]

    private var filteredFindings: [FindingDTO] {
        guard let all = appState.apiResults?.findings else { return [] }
        return all.filter { f in
            // Dupe filter
            if hideDuplicates, f.duplicateInfo?.isDuplicate == true { return false }
            // Severity filter
            if severityFilter != "ALL" {
                return f.severity.uppercased() == severityFilter
            }
            return true
        }
    }

    var body: some View {
        VStack(spacing: 0) {
            // Filter bar
            HStack(spacing: 8) {
                Toggle("Hide dupes", isOn: $hideDuplicates)
                    .toggleStyle(.checkbox)
                    .font(.caption)

                Spacer()

                Picker("Severity", selection: $severityFilter) {
                    Text("All").tag("ALL")
                    ForEach(severityOrder, id: \.self) { sev in
                        Text(sev.capitalized).tag(sev)
                    }
                }
                .pickerStyle(.menu)
                .font(.caption)
                .frame(maxWidth: 120)

                let total = appState.apiResults?.findings?.count ?? 0
                let showing = filteredFindings.count
                Text("\(showing)/\(total)")
                    .font(.caption2)
                    .foregroundColor(.secondary)
            }
            .padding(.horizontal, 8)
            .padding(.vertical, 6)
            .background(Color(NSColor.controlBackgroundColor))

            Divider()

            List {
                Section(header: Text("Findings")) {
                    if filteredFindings.isEmpty {
                        Text(
                            appState.apiResults?.findings?.isEmpty == false
                                ? "All findings filtered out."
                                : "No findings yet."
                        )
                        .foregroundColor(.secondary)
                    } else {
                        ForEach(filteredFindings) { finding in
                            FindingRow(finding: finding)
                        }
                    }
                }

                Section(header: Text("Evidence")) {
                    if let evidence = appState.apiResults?.evidence, !evidence.isEmpty {
                        ForEach(evidence, id: \.id) { item in
                            VStack(alignment: .leading, spacing: 3) {
                                Text(item.tool ?? "Unknown tool")
                                    .font(.caption.weight(.semibold))
                                Text(item.id)
                                    .font(.system(size: 10, design: .monospaced))
                                    .textSelection(.enabled)
                                if let target = item.target {
                                    Text(target)
                                        .font(.caption2)
                                        .foregroundColor(.secondary)
                                }
                                if let exitCode = item.exitCode {
                                    Text("Exit code: \(exitCode)")
                                        .font(.caption2)
                                        .foregroundColor(.secondary)
                                }
                            }
                        }
                    } else {
                        Text("No evidence yet.")
                            .foregroundColor(.secondary)
                    }
                }
            }
        }
    }
}

/// Struct FindingRow.
struct FindingRow: View {
    let finding: FindingDTO

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack(spacing: 6) {
                // Severity badge
                SeverityBadge(severity: finding.severity)

                Text(finding.type)
                    .font(.system(size: 13, weight: .semibold))
                    .lineLimit(1)

                Spacer()

                // Duplicate badge (only shown when bounty-report data is attached)
                if let dupe = finding.duplicateInfo {
                    DupeBadge(info: dupe)
                }

                Text(finding.tool ?? "")
                    .font(.caption2)
                    .foregroundColor(.secondary)
            }

            Text(finding.message ?? finding.title ?? finding.description ?? "")
                .font(.caption)
                .foregroundColor(.secondary)
                .lineLimit(2)

            if let asset = finding.asset ?? finding.target {
                Text(asset)
                    .font(.system(size: 10, design: .monospaced))
                    .foregroundColor(.secondary)
                    .lineLimit(1)
            }
        }
        .padding(.vertical, 4)
        .textSelection(.enabled)
    }
}

/// Colored pill showing CRIT / HIGH / MEDI / LOW / INFO.
private struct SeverityBadge: View {
    let severity: String

    var body: some View {
        Text(severity.prefix(4).uppercased())
            .font(.system(size: 9, weight: .black, design: .monospaced))
            .foregroundColor(.white)
            .padding(.horizontal, 5)
            .padding(.vertical, 2)
            .background(severityColor(severity))
            .cornerRadius(3)
    }
}

/// Badge shown when a finding was seen in a previous scan.
private struct DupeBadge: View {
    let info: DuplicateInfo

    var body: some View {
        if info.isDuplicate {
            Text("DUPE ×\(info.seenCount)")
                .font(.system(size: 9, weight: .bold, design: .monospaced))
                .foregroundColor(.white)
                .padding(.horizontal, 5)
                .padding(.vertical, 2)
                .background(Color.purple.opacity(0.85))
                .cornerRadius(3)
                .help(info.annotation ?? "Seen in a previous scan")
        }
    }
}

/// Struct LogConsoleView.
struct LogConsoleView: View {
    @EnvironmentObject var appState: HelixAppState
    @State private var showingExporter = false
    @State private var logContentForExport: String = ""

    var body: some View {
        VStack(alignment: .leading) {
            HStack {
                Text("Live Logs")
                    .font(.caption)
                    .bold()
                Spacer()
                Button("Clear") {
                    appState.clearLogs()
                }
                .buttonStyle(.plain)
                .font(.caption)

                Button("Export") {
                    // Extract text from log items
                    logContentForExport = appState.apiLogItems.map { $0.text }.joined(
                        separator: "\n")
                    showingExporter = true
                }
                .buttonStyle(.plain)
                .font(.caption)
                .disabled(appState.apiLogItems.isEmpty)
            }
            .padding(8)
            .background(Color(NSColor.controlBackgroundColor))

            ScrollViewReader { proxy in
                ScrollView {
                    LazyVStack(alignment: .leading, spacing: 2) {
                        ForEach(appState.apiLogItems) { item in
                            Text(item.text)
                                .font(.system(size: 11, design: .monospaced))
                                .foregroundColor(.green)
                                .textSelection(.enabled)
                        }
                    }
                    .padding(8)
                }
                .onChange(of: appState.apiLogItems.count) { _, _ in
                    // Conditional branch.
                    if let last = appState.apiLogItems.last {
                        // Keep the newest scan activity visible. Avoid per-line animations to
                        // prevent stutter under high-volume logs.
                        DispatchQueue.main.async {
                            proxy.scrollTo(last.id, anchor: .bottom)
                        }
                    }
                }
            }
        }
        .background(Color.black)
        .fileExporter(
            isPresented: $showingExporter,
            document: PlainTextDocument(content: logContentForExport),
            contentType: .plainText,
            defaultFilename: "sentinel_logs.txt"
        ) { result in
            // Handle result (optional)
        }
    }
}

// Minimal FileDocument implementation
/// Struct PlainTextDocument.
struct PlainTextDocument: FileDocument {
    static var readableContentTypes: [UTType] { [.plainText] }
    var content: String

    init(content: String) {
        self.content = content
    }

    init(configuration: ReadConfiguration) throws {
        // We only export, not import in this view
        content = ""
    }

    /// Function fileWrapper.
    func fileWrapper(configuration: WriteConfiguration) throws -> FileWrapper {
        return FileWrapper(regularFileWithContents: content.data(using: .utf8)!)
    }
}

// MARK: - Create a persona in the Foundry vault (the bootstrap that fills the dropdown)

struct AddPersonaSheet: View {
    let onSaved: () -> Void
    @Environment(\.dismiss) private var dismiss

    @State private var label = ""
    @State private var email = ""
    @State private var password = ""
    @State private var firstName = ""
    @State private var lastName = ""
    @State private var isSaving = false
    @State private var errorText: String?

    private var validationIssue: String? {
        if label.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            return "Enter a persona label."
        }
        if email.trimmingCharacters(in: .whitespacesAndNewlines).count < 3 {
            return "Enter the persona email."
        }
        return nil
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("New Persona")
                .font(.system(size: 16, weight: .bold, design: .monospaced))
            Text("A researcher-owned identity stored in the Foundry vault. The password is kept server-side (0600) and never leaves the backend — scans reference it by id.")
                .font(.caption)
                .foregroundColor(.secondary)
                .fixedSize(horizontal: false, vertical: true)

            Text("Required: persona label and email. Password and names are optional.")
                .font(.caption)
                .foregroundColor(.secondary)

            TextField("Label (required; e.g. research-alice)", text: $label)
                .textFieldStyle(.roundedBorder)
            TextField("Email (required)", text: $email)
                .textFieldStyle(.roundedBorder)
            SecureField("Password (optional)", text: $password)
                .textFieldStyle(.roundedBorder)
            HStack(spacing: 8) {
                TextField("First name (optional)", text: $firstName)
                    .textFieldStyle(.roundedBorder)
                TextField("Last name (optional)", text: $lastName)
                    .textFieldStyle(.roundedBorder)
            }

            if let errorText {
                Text(errorText).font(.caption).foregroundColor(.red)
            }

            HStack {
                Button("Cancel") { dismiss() }
                Spacer()
                Button(action: save) {
                    if isSaving { ProgressView().controlSize(.small) } else { Text("Create") }
                }
                .buttonStyle(.borderedProminent)
                .disabled(isSaving)
            }
        }
        .padding()
        .frame(width: 440)
    }

    private func save() {
        guard validationIssue == nil else {
            errorText = validationIssue
            return
        }
        isSaving = true
        errorText = nil
        Task {
            do {
                _ = try await FoundryAPIClient.shared.createPersona(
                    label: label.trimmingCharacters(in: .whitespacesAndNewlines),
                    email: email.trimmingCharacters(in: .whitespacesAndNewlines),
                    password: password,
                    firstName: firstName.trimmingCharacters(in: .whitespacesAndNewlines),
                    lastName: lastName.trimmingCharacters(in: .whitespacesAndNewlines))
                await MainActor.run { isSaving = false; onSaved(); dismiss() }
            } catch {
                await MainActor.run { isSaving = false; errorText = "\(error)" }
            }
        }
    }
}
