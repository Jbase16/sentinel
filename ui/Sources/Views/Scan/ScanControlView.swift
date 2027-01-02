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

enum CrossPrincipalScanEnvelopeSelection {
    static let electionWorkflow = "behavioral_object_authorization"

    static func targetOrigin(_ target: String) -> String? {
        guard let url = URLComponents(string: target),
              let rawScheme = url.scheme,
              let rawHost = url.host,
              url.user == nil, url.password == nil else { return nil }
        let scheme = rawScheme.lowercased()
        guard scheme == "http" || scheme == "https" else { return nil }
        let host = rawHost.lowercased()
        guard !host.isEmpty else { return nil }
        let renderedHost = host.contains(":") ? "[\(host)]" : host
        let defaultPort = scheme == "https" ? 443 : 80
        let port = url.port.flatMap { $0 == defaultPort ? nil : ":\($0)" } ?? ""
        return "\(scheme)://\(renderedHost)\(port)"
    }

    static func selectedSignupPersonaIds(
        election: FoundryAuthorizationEnvelope, target: String
    ) -> [String]? {
        guard let origin = targetOrigin(target) else { return nil }
        let provisioned = election.provisionedPersonaIdsByOrigin?[origin] ?? []
        let signup = election.signupPersonaIdsByOrigin?[origin] ?? []
        let all = provisioned + signup
        guard all.count >= 2, Set(all).count == all.count,
              all.allSatisfy({
                  $0.range(of: "^[0-9a-f]{32}$", options: .regularExpression) != nil
              }) else { return nil }
        return Array(signup.prefix(max(0, 2 - provisioned.count)))
    }

    static func admitsElection(
        _ envelope: FoundryAuthorizationEnvelope, target: String, handle: String
    ) -> Bool {
        guard let origin = targetOrigin(target),
              envelope.isApproved, !envelope.isExpired,
              envelope.targetHandle == handle,
              envelope.authorizes(urlOrOrigin: target),
              envelope.permits(workflow: electionWorkflow),
              envelope.maxAccountsPerService >= 2,
              let selectedSignup = selectedSignupPersonaIds(
                election: envelope, target: target
              ) else { return false }
        return selectedSignup.isEmpty
            || envelope.signupRecipeIdsByOrigin?[origin]?.range(
                of: "^[0-9a-f]{32}$", options: .regularExpression
            ) != nil
    }

    static func admitsSignupExecution(
        _ execution: FoundryAuthorizationEnvelope,
        election: FoundryAuthorizationEnvelope,
        recipe: FoundryRecipeSummary?,
        target: String,
        handle: String
    ) -> Bool {
        guard let origin = targetOrigin(target),
              admitsElection(election, target: target, handle: handle),
              let selected = selectedSignupPersonaIds(
                election: election, target: target
              ), !selected.isEmpty,
              let recipe,
              recipe.origin == origin,
              election.signupRecipeIdsByOrigin?[origin] == recipe.recipeId,
              election.permits(workflow: recipe.serviceHandle),
              execution.envelopeId != election.envelopeId,
              execution.isApproved, !execution.isExpired,
              execution.targetHandle == handle,
              execution.researcherIdentity == election.researcherIdentity,
              execution.authorizes(urlOrOrigin: target),
              execution.signupRecipeIdsByOrigin?[origin] == recipe.recipeId,
              execution.allowedWorkflows == [recipe.serviceHandle],
              execution.maxAccountsPerService <= election.maxAccountsPerService,
              let electionWindow = election.rateLimitWindowDays,
              let executionWindow = execution.rateLimitWindowDays,
              executionWindow >= electionWindow else { return false }
        let authorized = Set(execution.signupPersonaIdsByOrigin?[origin] ?? [])
        return Set(selected).isSubset(of: authorized)
    }
}

enum AccountlessScanSelection {
    static let shareTarget = "https://share.doppler.com/"
    static let shareOrigin = "https://share.doppler.com"
    static let valTarget = "https://app.sentinel-lab.test:8443/api/public-one-use"
    static let valOrigin = "https://app.sentinel-lab.test:8443"
    static let shareCreateWorkflow =
        "h1_doppler_share_scan_create_v1:h1_doppler_share_trial:6ae7d9765425efa2f9d73541b9954401d4ca4d83aa5e49f404e1c379ae726550"
    static let shareEffectWorkflow =
        "h1_doppler_share_scan_effect_v1:h1_doppler_share_race_effect:846ba3b3504f7d403c2977036b850eaceb0e241eb6cccb4d46efae4a3cd8a9d2"
    static let valRaceWorkflow = "anonymous_one_use_race_experiment"
    static let valRaceProfileWorkflow =
        "anonymous_one_use_race_experiment:anonymous_one_use_profile:b758172fae195361d301ef59a86712f21e332ec7ecffbe29b786f072072821f1"

    static func manualRules(_ raw: [String]) -> [String] {
        raw.map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty && !$0.hasPrefix("#") }
    }

    static func requiredWorkflows(for mode: BehavioralOneClickMode) -> [String] {
        switch mode {
        case .h1DopplerShare:
            return [shareCreateWorkflow, shareEffectWorkflow]
        case .valS26Race:
            return [valRaceWorkflow, valRaceProfileWorkflow]
        default:
            return []
        }
    }

    static func effectiveScope(
        for mode: BehavioralOneClickMode, manualScope: [String]
    ) -> [String]? {
        switch mode {
        case .h1DopplerShare:
            return manualScope.isEmpty || manualScope == [shareOrigin]
                ? manualScope : nil
        case .valS26Race:
            return manualScope.isEmpty || manualScope == [valOrigin]
                ? [valOrigin] : nil
        default:
            return nil
        }
    }

    static func configurationValid(
        mode: BehavioralOneClickMode, target: String, handle: String,
        hasBountyJSON: Bool, manualScope: [String],
        identityHeaderName: String? = nil
    ) -> Bool {
        guard !hasBountyJSON,
              effectiveScope(for: mode, manualScope: manualScope) != nil else {
            return false
        }
        switch mode {
        case .h1DopplerShare:
            return target == shareTarget && handle == "doppler"
                && (identityHeaderName == nil
                    || identityHeaderName == "X-HackerOne-Research")
        case .valS26Race:
            return target == valTarget && handle.isEmpty
        default:
            return false
        }
    }

    static func profile(
        mode: BehavioralOneClickMode, target: String, handle: String,
        hasBountyJSON: Bool, manualScope: [String],
        envelope: FoundryAuthorizationEnvelope?, expectedEnvelopeId: String? = nil,
        identityHeaderName: String? = nil
    ) -> BehavioralOneClickProfile? {
        guard configurationValid(
            mode: mode, target: target, handle: handle,
            hasBountyJSON: hasBountyJSON, manualScope: manualScope,
            identityHeaderName: identityHeaderName
        ), let envelope,
              (expectedEnvelopeId == nil || envelope.envelopeId == expectedEnvelopeId),
              envelope.isApproved, !envelope.isExpired,
              envelope.authorizedOrigins == [
                mode == .h1DopplerShare ? shareOrigin : valOrigin
              ],
              envelope.targetHandle == (mode == .h1DopplerShare ? "doppler" : "owned-val"),
              requiredWorkflows(for: mode).allSatisfy({ envelope.permits(workflow: $0) })
        else { return nil }
        return BehavioralOneClickProfile(
            mode: mode, completion: .behavioralPhaseOnly,
            envelopeId: envelope.envelopeId
        )
    }
}

enum H1CaptureScanSelection {
    static func admits(
        envelope: FoundryAuthorizationEnvelope,
        envelopeId: String,
        target: String,
        handle: String,
        sourcePersonaId: String,
        peerPersonaId: String,
        peerTargetURL: String
    ) -> Bool {
        guard !handle.isEmpty,
              sourcePersonaId != peerPersonaId,
              envelope.envelopeId == envelopeId,
              envelope.isApproved, !envelope.isExpired,
              envelope.targetHandle == handle,
              envelope.authorizes(urlOrOrigin: target),
              envelope.permits(workflow: "behavioral_object_authorization"),
              envelope.bindsH1CapturePersona(sourcePersonaId, at: target),
              envelope.bindsH1CapturePersona(peerPersonaId, at: target)
        else { return false }
        let signed = envelope.h1CaptureURLsByOriginAndPersona ?? [:]
        if signed.isEmpty { return peerTargetURL.isEmpty }
        return !peerTargetURL.isEmpty && envelope.bindsH1CaptureURLPair(
            sourcePersonaId: sourcePersonaId, sourceURL: target,
            peerPersonaId: peerPersonaId, peerURL: peerTargetURL
        )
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
    @State private var accountFlowEnabled = false
    @State private var behavioralProfileMode: BehavioralOneClickMode = .pairedPersona
    @State private var behavioralPhaseOnly = false
    @State private var behavioralEnvelopeId = ""
    @State private var selectedBehavioralEnvelope: FoundryAuthorizationEnvelope?
    @State private var h1ScopeReviewEnvelopeId = ""
    @State private var crossPrincipalElectionEnvelopeId = ""
    @State private var signupExecutionEnvelopeId = ""
    @State private var behavioralSourcePersonaId = ""
    @State private var behavioralPeerPersonaId = ""
    @State private var behavioralPeerTargetURL = ""
    @State private var behavioralRoleMonotonicityJSON = ""
    @State private var selectedH1Lead: H1ArtifactLeadHandoff?
    @State private var selectedInitialDiscovery: H1InitialDiscoveryHandoff?
    /// Researcher attribution choices stay in sync with AdvancedScanConfigView.
    @AppStorage("h1_research_handle") private var researchHandle: String = ""
    @AppStorage("h1_research_header_name") private var researchHeaderName = "X-HackerOne-Research"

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

    private var behavioralPhaseTarget: String? {
        if appState.engineStatus?.scanState?.behavioralOneClick != nil {
            return appState.engineStatus?.scanState?.target
        }
        guard !appState.isScanRunning else { return nil }
        return appState.apiResults?.scan?.target
    }

    private var behavioralPhaseScanID: String? {
        if appState.engineStatus?.scanState?.behavioralOneClick != nil {
            return appState.engineStatus?.scanState?.sessionId
        }
        guard !appState.isScanRunning else { return nil }
        return appState.apiResults?.scan?.sessionId
    }

    private var pendingSignupJobId: String? {
        if let current = appState.engineStatus?.scanState?.crossPrincipalElection {
            return current.pendingSignupJobId
        }
        return appState.apiResults?.crossPrincipalElection?.pendingSignupJobId
    }

    private var pendingRecoveryAttemptId: String? {
        if let current = appState.engineStatus?.scanState?.crossPrincipalElection {
            return current.pendingRecoveryAttemptId
        }
        return appState.apiResults?.crossPrincipalElection?.pendingRecoveryAttemptId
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

            if let scanStartError = appState.scanStartError {
                Text(scanStartError)
                    .font(.caption)
                    .foregroundColor(.orange)
                    .textSelection(.enabled)
                    .padding(.horizontal)
            }

            if let p0 = appState.activeP0Alert {
                P0AlertBanner(alert: p0) { appState.activeP0Alert = nil }
            }
            if let waf = appState.wafStatus {
                WAFStatusBanner(waf: waf) { appState.wafStatus = nil }
            }

            if let behavioral = behavioralPhaseSummary {
                BehavioralOneClickStatusBanner(
                    summary: behavioral, sourceScanTarget: behavioralPhaseTarget,
                    sourceScanId: behavioralPhaseScanID,
                    onReviewLead: { selectedH1Lead = $0 },
                    onInitialDiscovery: { selectedInitialDiscovery = $0 }
                )
            }

            if let jobId = pendingSignupJobId {
                HStack(alignment: .top, spacing: 12) {
                    Image(systemName: "person.crop.circle.badge.questionmark")
                        .foregroundColor(.orange)
                    VStack(alignment: .leading, spacing: 4) {
                        Text("Scan paused for signup verification")
                            .font(.caption.weight(.semibold))
                        Text("Signup job \(jobId)")
                            .font(.system(size: 10, design: .monospaced))
                            .textSelection(.enabled)
                        Text("Open Persona Foundry → Signup Jobs, find this job, then review and verify the account identity. Resume scanning after the account and native window are verified.")
                            .font(.caption2)
                            .foregroundColor(.secondary)
                    }
                    Spacer()
                    Button("Open Persona Foundry") {
                        appState.foundryNavigationRequested = true
                    }
                    .buttonStyle(.bordered)
                }
                .padding(10)
                .background(Color.orange.opacity(0.1))
                .padding(.horizontal)
            }

            if let attemptId = pendingRecoveryAttemptId {
                HStack(alignment: .top, spacing: 12) {
                    Image(systemName: "person.crop.circle.badge.exclamationmark")
                        .foregroundColor(.orange)
                    VStack(alignment: .leading, spacing: 4) {
                        Text("Earlier signup attempt needs recovery")
                            .font(.caption.weight(.semibold))
                        Text("Counted attempt \(attemptId)")
                            .font(.system(size: 10, design: .monospaced))
                            .textSelection(.enabled)
                        Text("Keep this attempt ID for the reviewed account recovery flow. Sentinel will not resubmit signup or reset its count during this scan.")
                            .font(.caption2)
                            .foregroundColor(.secondary)
                    }
                    Spacer()
                    Button("Copy attempt ID") {
                        NSPasteboard.general.clearContents()
                        NSPasteboard.general.setString(attemptId, forType: .string)
                    }
                    .buttonStyle(.bordered)
                }
                .padding(10)
                .background(Color.orange.opacity(0.1))
                .padding(.horizontal)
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
                        accountFlowEnabled = false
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
                        behavioralPhaseOnly: $behavioralPhaseOnly,
                        behavioralEnvelopeId: $behavioralEnvelopeId,
                        selectedBehavioralEnvelope: $selectedBehavioralEnvelope,
                        h1ScopeReviewEnvelopeId: $h1ScopeReviewEnvelopeId,
                        crossPrincipalElectionEnvelopeId:
                            $crossPrincipalElectionEnvelopeId,
                        signupExecutionEnvelopeId: $signupExecutionEnvelopeId,
                        behavioralSourcePersonaId: $behavioralSourcePersonaId,
                        behavioralPeerPersonaId: $behavioralPeerPersonaId,
                        behavioralPeerTargetURL: $behavioralPeerTargetURL,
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
                            || (toolSelectionMode == .custom && selectedTools.isEmpty
                                && !(selectedMode == .bugBounty && behavioralEnabled
                                    && behavioralProfileMode.isBoundedAccountless))
                            || (behavioralEnabled && behavioralProfile == nil)
                            || accountFlowConflict != nil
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

            if selectedMode == .bugBounty {
                VStack(alignment: .leading, spacing: 4) {
                    Toggle("Reuse or create Foundry test accounts", isOn: $accountFlowEnabled)
                        .toggleStyle(.switch)
                        .disabled(isScanning)
                    Text("Matches the URL to current HackerOne scope and uses a saved target profile and its existing authorization. Reuses owned accounts or creates an account with a recorded signup flow when permitted; no program handle is needed.")
                        .font(.caption)
                        .foregroundColor(.secondary)
                    if let conflict = accountFlowConflict {
                        Text(conflict).font(.caption).foregroundColor(.orange)
                    }
                }
                .padding(.horizontal)
                .padding(.bottom, 10)
            }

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
        .sheet(item: $selectedH1Lead) { lead in
            H1GuidedCaptureSheet(lead: lead)
        }
        .sheet(item: $selectedInitialDiscovery) { source in
            H1InitialDiscoverySheet(source: source)
        }
    }

    private var accountFlowConflict: String? {
        guard accountFlowEnabled else { return nil }
        let manual = [personasJSON, appState.bountyJSONConfig, h1ScopeReviewEnvelopeId,
                      crossPrincipalElectionEnvelopeId, signupExecutionEnvelopeId]
        if behavioralEnabled || manual.contains(where: {
            !$0.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        }) {
            return "Clear manual personas, normalized scope JSON, behavioral profiles, and envelope selections in Advanced Scan Config to use the saved target account profile."
        }
        return nil
    }

    private func startScan() {
        if let conflict = accountFlowConflict {
            appState.scanStartError = conflict
            showAdvancedConfig = true
            return
        }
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
            let boundedAccountless = selectedMode == .bugBounty
                && behavioralEnabled && behavioralProfileMode.isBoundedAccountless
            if toolSelectionMode == .custom && selectedTools.isEmpty
                && !boundedAccountless {
                showToolConfig = true
                return
            }
            let modules: [String]
            // Switch over value.
            switch boundedAccountless ? .scheduler : toolSelectionMode {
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
            if !boundedAccountless && !personasTrimmed.isEmpty && parsedPersonas == nil {
                print("[ScanControlView] Aborting startScan: invalid Personas JSON")
                return
            }

            let oobTrimmed = oobJSON.trimmingCharacters(in: .whitespacesAndNewlines)
            let parsedOob = parseJSONDict(oobJSON)
            if !boundedAccountless && !oobTrimmed.isEmpty && parsedOob == nil {
                print("[ScanControlView] Aborting startScan: invalid OOB JSON")
                return
            }

            // Collect non-blank scope rules from appState
            let scopeLines = AccountlessScanSelection.manualRules(appState.scopeRules)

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
                    appState.scanStartError =
                        "Normalized HackerOne scope must be a JSON object with handle, in_scope, and out_of_scope."
                    showAdvancedConfig = true
                    return
                }
            }

            // Scope / bounty inputs apply to Bug Bounty scans ONLY. For Standard (and
            // other non-bounty modes) send none of them, so a lingering scope rule or
            // strict toggle from a prior bounty run can't wrongly deny the target
            // (e.g. a local lab like localhost:3002 resolving out-of-scope).
            let isBounty = (selectedMode == .bugBounty)
            if isBounty && !bountyHandle.isEmpty && parsedBountyJSON != nil {
                appState.scanStartError =
                    "Choose a HackerOne program handle or normalized scope JSON, not both."
                showAdvancedConfig = true
                return
            }
            // Use the exact attribution header named by the reviewed program.
            // The picker is limited to supported names; storage cannot inject
            // arbitrary request headers into a scan.
            let researchHandleTrimmed = researchHandle.trimmingCharacters(in: .whitespacesAndNewlines)
            let attributionHeader = researchHeaderName == "X-Bug-Bounty"
                ? "X-Bug-Bounty" : "X-HackerOne-Research"
            let identityHeaders: [String: String]? =
                (isBounty && !researchHandleTrimmed.isEmpty)
                ? [attributionHeader: researchHandleTrimmed]
                : nil
            if behavioralEnabled && behavioralProfile == nil {
                print("[ScanControlView] Aborting startScan: behavioral profile is incomplete")
                showAdvancedConfig = true
                return
            }
            let electionEnvelopeId = (isBounty && !behavioralEnabled)
                ? crossPrincipalElectionEnvelopeId : ""
            if !electionEnvelopeId.isEmpty && parsedPersonas?.isEmpty == false {
                appState.scanStartError =
                    "Cross-principal election uses the signed Foundry account sources. Clear explicit Personas JSON."
                showAdvancedConfig = true
                return
            }
            appState.startScan(
                target: scanTarget,
                modules: modules,
                mode: selectedMode,
                personas: boundedAccountless ? nil : parsedPersonas,
                oob: boundedAccountless ? nil : parsedOob,
                scope: boundedAccountless
                    ? AccountlessScanSelection.effectiveScope(
                        for: behavioralProfileMode, manualScope: scopeLines
                      )
                    : ((isBounty && !scopeLines.isEmpty) ? scopeLines : nil),
                scopeStrict: boundedAccountless ? true
                    : (isBounty ? appState.scopeStrict : false),
                bountyHandle: (isBounty && !bountyHandle.isEmpty) ? bountyHandle : nil,
                bountyJSON: isBounty ? parsedBountyJSON : nil,
                h1ScopeReviewEnvelopeId: (isBounty && !behavioralEnabled
                    && electionEnvelopeId.isEmpty && !h1ScopeReviewEnvelopeId.isEmpty)
                    ? h1ScopeReviewEnvelopeId : nil,
                authorizationEnvelopeId: electionEnvelopeId.isEmpty
                    ? nil : electionEnvelopeId,
                signupExecutionEnvelopeId: (electionEnvelopeId.isEmpty
                    || signupExecutionEnvelopeId.isEmpty)
                    ? nil : signupExecutionEnvelopeId,
                identityHeaders: boundedAccountless && behavioralProfileMode == .valS26Race
                    ? nil : identityHeaders,
                behavioralOneClick: isBounty ? behavioralProfile : nil,
                accountFlow: isBounty && accountFlowEnabled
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
        if behavioralProfileMode.isBoundedAccountless {
            return AccountlessScanSelection.profile(
                mode: behavioralProfileMode, target: scanTarget,
                handle: appState.bountyHandle.trimmingCharacters(
                    in: .whitespacesAndNewlines
                ),
                hasBountyJSON: !appState.bountyJSONConfig.trimmingCharacters(
                    in: .whitespacesAndNewlines
                ).isEmpty,
                manualScope: AccountlessScanSelection.manualRules(appState.scopeRules),
                envelope: selectedBehavioralEnvelope,
                expectedEnvelopeId: behavioralEnvelopeId,
                identityHeaderName: researchHandle.trimmingCharacters(
                    in: .whitespacesAndNewlines
                ).isEmpty ? nil : researchHeaderName
            )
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
        if behavioralProfileMode == .h1DerivedArtifactCapture {
            let handle = appState.bountyHandle.trimmingCharacters(
                in: .whitespacesAndNewlines
            )
            let peerURL = behavioralPeerTargetURL.trimmingCharacters(
                in: .whitespacesAndNewlines
            )
            guard let selectedBehavioralEnvelope,
                  H1CaptureScanSelection.admits(
                    envelope: selectedBehavioralEnvelope,
                    envelopeId: behavioralEnvelopeId,
                    target: scanTarget,
                    handle: handle,
                    sourcePersonaId: behavioralSourcePersonaId,
                    peerPersonaId: behavioralPeerPersonaId,
                    peerTargetURL: peerURL
                  ) else { return nil }
            return BehavioralOneClickProfile(
                mode: .h1DerivedArtifactCapture,
                completion: .behavioralPhaseOnly,
                envelopeId: behavioralEnvelopeId,
                sourcePersonaId: behavioralSourcePersonaId,
                peerPersonaId: behavioralPeerPersonaId,
                peerTargetURL: peerURL.isEmpty ? nil : peerURL
            )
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
            completion: behavioralPhaseOnly ? .behavioralPhaseOnly : .continueScan,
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
    let sourceScanTarget: String?
    let sourceScanId: String?
    let onReviewLead: (H1ArtifactLeadHandoff) -> Void
    let onInitialDiscovery: (H1InitialDiscoveryHandoff) -> Void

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
            if let lineage = summary.nativeArtifactLineage,
               lineage.status == "analyzed", lineage.candidateCount > 0 {
                return ("H1 artifact leads captured", "link.circle", .blue)
            }
            if summary.nativeArtifactLineage != nil {
                return ("H1 artifact capture found no leads", "link.circle", .blue)
            }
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
            return summary.ownedStatePossible == true
                ? ("Behavioral phase aborted; owned state may remain", "stop.circle.fill", .orange)
                : ("Behavioral phase aborted", "stop.circle.fill", .orange)
        default:
            return ("Behavioral phase failed", "xmark.octagon.fill", .red)
        }
    }

    private var detail: String? {
        if summary.profileMode == "h1_doppler_share" {
            switch summary.resultStatus {
            case "paired_read_denied_observed":
                return "One owned read succeeded; the paired read was denied. No finding or cleanup proof."
            case "concurrent_double_read_candidate_cleanup_unverified":
                return "Two owned reads returned. Candidate only; server overlap and cleanup are unverified."
            case "aborted":
                return summary.ownedStatePossible == true
                    ? "Attempt aborted; an owned Share may remain. Review the private receipt."
                    : "Attempt aborted before a confirmed effect. Review the private receipt."
            default:
                break
            }
        }
        if summary.profileMode == "val_s26_race" {
            switch summary.observationClassification {
            case "one_use_honored_under_overlap":
                return "Owned lab: one-use access held under the paired read. No bounty finding."
            case "concurrent_double_reveal_observed_cleanup_unverified":
                return "Owned lab: both paired reads returned the canary. No bounty finding."
            default:
                break
            }
        }
        if let reason = summary.reason, !reason.isEmpty {
            return reason
        }
        if let findingType = summary.findingType {
            return findingType
        }
        if let lineage = summary.nativeArtifactLineage {
            if lineage.status == "analyzed" {
                return "Captured \(lineage.candidateCount) artifact lead(s) for review. No active proof or finding was run."
            }
            return "No qualifying cross-account artifact was captured. No active proof or finding was run."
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
            if let lineage = summary.nativeArtifactLineage,
               let sourceScanTarget,
               let sourceScanId,
               lineage.status == "analyzed",
               lineage.leadManifestDigest != nil,
               !lineage.candidates.isEmpty {
                Menu("Guided recapture") {
                    ForEach(lineage.candidates, id: \.candidateId) { candidate in
                        if let lead = H1ArtifactLeadHandoff(
                            lineage: lineage, lead: candidate,
                            sourceScanTarget: sourceScanTarget,
                            sourceScanId: sourceScanId,
                            accountResearch: summary.accountFlowResearch
                        ) {
                            Button(String(candidate.candidateId.prefix(30))) {
                                onReviewLead(lead)
                            }
                        }
                    }
                }
                .help("Review an H1 lead and start a separate operator-guided capture")
            }
            if let sourceScanId, let sourceScanTarget,
               let source = H1InitialDiscoveryHandoff(
                   summary: summary, scanId: sourceScanId, target: sourceScanTarget
               ) {
                Button("Continue guided discovery") { onInitialDiscovery(source) }
                    .help("Observe a separate owned workflow while preserving the completed scan")
            }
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

private struct H1InitialDiscoverySheet: View {
    @Environment(\.dismiss) private var dismiss
    let source: H1InitialDiscoveryHandoff
    @State private var originalEnvelopeId = ""
    @State private var peerTargetURL = ""
    @State private var envelopeId = ""
    @State private var programHandle = ""
    @State private var ownerPersonaId = ""
    @State private var memberPersonaId = ""
    @State private var identityURL = ""
    @State private var dwellSeconds = 20
    @State private var progress: H1GuidedCaptureProgress?
    @State private var retainedLead: H1ArtifactLeadHandoff?
    @State private var reviewLead: H1ArtifactLeadHandoff?
    @State private var retirementLead: H1ArtifactLeadHandoff?
    @State private var cleanupRef: String?
    @State private var cleanupState: String?
    @State private var cleanupVerification: H1InitialCleanupVerification?
    @State private var statusLoaded = false
    @State private var isBusy = false
    @State private var startAttempted = false
    @State private var phaseFailed = false
    @State private var finishAttempted = false
    @State private var errorText: String?

    init(source: H1InitialDiscoveryHandoff) {
        self.source = source
        let accounts = source.accountResearch
        _originalEnvelopeId = State(initialValue: accounts?.envelopeId ?? "")
        _programHandle = State(initialValue: accounts?.programHandle ?? "")
        _ownerPersonaId = State(initialValue: accounts?.sourcePersonaId ?? "")
        _memberPersonaId = State(initialValue: accounts?.peerPersonaId ?? "")
        _identityURL = State(initialValue: accounts?.identityURL ?? "")
    }

    private var canStart: Bool {
        statusLoaded && !isBusy && !startAttempted && cleanupRef == nil
            && retainedLead == nil && !programHandle.isEmpty
            && originalEnvelopeId.count == 32 && envelopeId.count == 32
            && originalEnvelopeId != envelopeId
            && !ownerPersonaId.isEmpty && !memberPersonaId.isEmpty
            && ownerPersonaId != memberPersonaId && !identityURL.isEmpty
    }

    private var phaseInstruction: String {
        switch progress?.phaseIndex {
        case 0: return "Owner: create one synthetic resource."
        case 1: return "Owner: issue one derived handle for that resource."
        case 2: return "Member: use that handle for one baseline read."
        default: return "Three operations were observed. Retain the lead for review."
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("Continue guided discovery").font(.title2.weight(.semibold))
            Text("The URL scan captured no artifact lead. Observe one separate owner creation → handle issuance → member read workflow. The completed scan and its no-finding receipt stay unchanged.")
            ScrollView {
                VStack(alignment: .leading, spacing: 12) {
                    GroupBox("Original scan") {
                        VStack(alignment: .leading, spacing: 4) {
                            Text(source.sourceScanTarget)
                            Text("Scan: \(source.sourceScanId)")
                            Text("Receipt: \(source.originalReceiptId)")
                        }.font(.caption.monospaced()).textSelection(.enabled)
                            .frame(maxWidth: .infinity, alignment: .leading)
                    }
                    if let cleanupRef {
                        GroupBox("Owned resource cleanup") {
                            VStack(alignment: .leading, spacing: 5) {
                                Text("Obligation: \(cleanupRef)").font(.caption.monospaced())
                                Text("State: \(cleanupState ?? "open")")
                                if let cleanupVerification {
                                    Text("Verified receipt: \(cleanupVerification.verifiedReceiptId)")
                                    Text("Owner baseline, retirement, and independent absence are bound to the retained lead. The existing proof workflow can continue.")
                                } else {
                                    Text("Retire the initial synthetic resource with its owner and independently verify its absence. Closing this window does not perform cleanup. A pending obligation holds any later report.")
                                }
                            }.textSelection(.enabled).frame(maxWidth: .infinity, alignment: .leading)
                        }
                    }
                    if let retainedLead {
                        GroupBox("Guided lead retained") {
                            VStack(alignment: .leading, spacing: 6) {
                                Text("Capture: \(retainedLead.sourceCaptureRef)")
                                Text("Candidate: \(retainedLead.sourceCandidateId)")
                                Text("This is a lead for review, with no finding or promotion authority. A later proof needs its own reviewed setup and verified cleanup.").font(.callout)
                                if cleanupVerification == nil {
                                    Button("Verify initial resource retirement") { retirementLead = retainedLead }
                                        .disabled(isBusy || cleanupRef == nil)
                                }
                                Button("Continue existing proof") { reviewLead = retainedLead }
                                    .disabled(isBusy || cleanupVerification == nil)
                            }.font(.caption.monospaced()).textSelection(.enabled)
                                .frame(maxWidth: .infinity, alignment: .leading)
                        }
                    } else if let progress {
                        GroupBox("Guided observation") {
                            VStack(alignment: .leading, spacing: 8) {
                                Text(phaseInstruction)
                                if progress.phaseIndex < 3 {
                                    Text("Press Observe, then perform exactly one action in the existing \(progress.nextActor ?? "selected") native account window within \(dwellSeconds) seconds.")
                                    Stepper("Capture window: \(dwellSeconds) seconds", value: $dwellSeconds, in: 5...30, step: 5)
                                    Button("Observe phase \(progress.phaseIndex + 1) of 3", action: observe)
                                        .disabled(isBusy || phaseFailed || finishAttempted)
                                } else {
                                    Button("Retain guided lead", action: finish)
                                        .disabled(isBusy || phaseFailed || finishAttempted)
                                }
                                Button("Cancel observation", action: cancel).disabled(isBusy)
                            }.frame(maxWidth: .infinity, alignment: .leading)
                        }
                    } else if cleanupRef == nil && !startAttempted {
                        GroupBox("Reviewed workflow setup") {
                            VStack(alignment: .leading, spacing: 8) {
                                Text("Use the original scan's program, accounts, envelope, and optional peer URL. The new observation requires a fresh signed controlled-only envelope. The server rechecks the saved scan and current scope before each phase.").font(.callout)
                                TextField("Original scan envelope ID", text: $originalEnvelopeId)
                                TextField("Original peer URL, if used", text: $peerTargetURL)
                                TextField("Fresh controlled-only envelope ID", text: $envelopeId)
                                TextField("HackerOne program handle", text: $programHandle)
                                TextField("Owner persona ID", text: $ownerPersonaId)
                                TextField("Member persona ID", text: $memberPersonaId)
                                TextField("JSON identity URL returning each account's email", text: $identityURL)
                                Button("Start guided discovery", action: start).disabled(!canStart)
                            }.textFieldStyle(.roundedBorder)
                        }
                    }
                    if let errorText {
                        Text(errorText).foregroundColor(.orange).textSelection(.enabled)
                    }
                }
            }
            HStack {
                if isBusy { ProgressView().controlSize(.small) }
                Button("Refresh saved lead and cleanup", action: refresh).disabled(isBusy)
                Spacer()
                Button(progress == nil ? "Close" : "Close and keep cleanup pending") { dismiss() }
                    .disabled(isBusy)
            }
        }
        .padding(20).frame(width: 690, height: 650)
        .interactiveDismissDisabled(isBusy || progress != nil)
        .task { refresh() }
        .sheet(item: $reviewLead) { lead in H1GuidedCaptureSheet(lead: lead) }
        .sheet(item: $retirementLead, onDismiss: refresh) { lead in
            if let cleanupRef {
                H1InitialRetirementSheet(
                    source: source, lead: lead, obligationRef: cleanupRef,
                    programHandle: programHandle, ownerPersonaId: ownerPersonaId,
                    memberPersonaId: memberPersonaId, identityURL: identityURL
                )
            }
        }
    }

    private func refresh() {
        guard !isBusy else { return }
        isBusy = true
        cleanupVerification = nil
        errorText = nil
        Task { @MainActor in
            defer { isBusy = false }
            do {
                let saved = try await FoundryAPIClient.shared.h1GuidedScanLeads(scanId: source.sourceScanId)
                guard saved.sessionId == source.sourceScanId,
                      !saved.findingAuthority, !saved.promotionAuthority,
                      saved.cleanupObligation == nil || saved.cleanupObligation?.sourceScanId == source.sourceScanId
                else { throw FoundryAPIError.decodingFailed("Saved discovery changed the original scan") }
                if !saved.leads.isEmpty {
                    guard let lead = source.retainedLead(saved) else {
                        throw FoundryAPIError.decodingFailed("Saved guided lead has invalid scan or cleanup bindings")
                    }
                    retainedLead = lead
                }
                cleanupRef = saved.cleanupObligation?.obligationRef
                cleanupState = saved.cleanupObligation?.state
                cleanupVerification = source.verifiedRetirement(saved)
                if cleanupState == "verified", cleanupVerification == nil {
                    throw FoundryAPIError.decodingFailed("Cleanup has no valid receipt and independent proof binding")
                }
                statusLoaded = true
            } catch {
                statusLoaded = false
                errorText = "Saved discovery is unavailable: \(error.localizedDescription)"
            }
        }
    }

    private func start() {
        guard canStart else { return }
        startAttempted = true
        isBusy = true
        errorText = nil
        Task { @MainActor in
            defer { isBusy = false }
            do {
                let started = try await FoundryAPIClient.shared.startH1GuidedCapture(
                    envelopeId: envelopeId, programHandle: programHandle, identityURL: identityURL,
                    ownerPersonaId: ownerPersonaId, memberPersonaId: memberPersonaId,
                    captureRole: .initialScanLead, sourceScanId: source.sourceScanId,
                    sourceScanEnvelopeId: originalEnvelopeId,
                    sourcePeerTargetURL: peerTargetURL.isEmpty ? nil : peerTargetURL
                )
                progress = started
                guard source.accepts(started, envelopeId: originalEnvelopeId) else {
                    phaseFailed = true
                    throw FoundryAPIError.decodingFailed("Guided session changed the original scan binding")
                }
                cleanupRef = started.cleanupObligationRef
                cleanupState = cleanupRef == nil ? nil : "open"
            } catch {
                errorText = "Discovery start failed: \(error.localizedDescription). Refresh the saved state before taking further action."
            }
        }
    }

    private func observe() {
        guard let previous = progress, previous.phaseIndex < 3,
              !isBusy, !phaseFailed, !finishAttempted else { return }
        isBusy = true
        phaseFailed = true
        errorText = nil
        Task { @MainActor in
            defer { isBusy = false }
            do {
                let observed = try await FoundryAPIClient.shared.observeH1GuidedCapturePhase(
                    sessionRef: previous.sessionRef, phaseIndex: previous.phaseIndex,
                    dwellSeconds: Double(dwellSeconds)
                )
                guard source.accepts(observed, envelopeId: originalEnvelopeId),
                      observed.sessionRef == previous.sessionRef,
                      observed.phaseIndex == previous.phaseIndex + 1,
                      observed.cleanupObligationRef?.isEmpty == false else {
                    throw FoundryAPIError.decodingFailed("Observation changed the scan, phase, or cleanup binding")
                }
                progress = observed
                cleanupRef = observed.cleanupObligationRef
                cleanupState = "open"
                phaseFailed = false
            } catch {
                errorText = "Observation stopped: \(error.localizedDescription). Do not repeat the action. Refresh the cleanup record and retire any resource created."
            }
        }
    }

    private func finish() {
        guard let progress, progress.phaseIndex == 3, !isBusy,
              !phaseFailed, !finishAttempted else { return }
        finishAttempted = true
        isBusy = true
        errorText = nil
        Task { @MainActor in
            defer { isBusy = false }
            do {
                let result = try await FoundryAPIClient.shared.finishH1GuidedCapture(sessionRef: progress.sessionRef)
                guard let lead = source.retainedLead(result, envelopeId: originalEnvelopeId) else {
                    throw FoundryAPIError.decodingFailed("Retained lead changed the original scan or cleanup binding")
                }
                retainedLead = lead
                cleanupRef = result.cleanupObligationRef
                cleanupState = "open"
                self.progress = nil
            } catch {
                errorText = H1GuidedFinishFailure.message(for: error, capture: "Initial discovery")
            }
        }
    }

    private func cancel() {
        guard let progress, !isBusy else { return }
        isBusy = true
        Task { @MainActor in
            defer { isBusy = false }
            do {
                _ = try await FoundryAPIClient.shared.cancelH1GuidedCapture(sessionRef: progress.sessionRef)
                self.progress = nil
                cleanupState = cleanupRef == nil ? nil : "abandoned"
            } catch {
                errorText = "Cancellation could not be verified: \(error.localizedDescription). Keep any created resource's cleanup obligation open."
            }
        }
    }
}

private struct H1InitialRetirementSheet: View {
    @Environment(\.dismiss) private var dismiss
    let source: H1InitialDiscoveryHandoff
    let lead: H1ArtifactLeadHandoff
    let obligationRef: String
    @State var programHandle: String
    @State var ownerPersonaId: String
    @State var memberPersonaId: String
    @State var identityURL: String
    @State private var envelopeId = ""
    @State private var selectionJSON = H1InitialRetirementSelection.template
    @State private var dwellSeconds = 20
    @State private var progress: H1InitialRetirementProgress?
    @State private var receiptId: String?
    @State private var verification: H1InitialCleanupVerification?
    @State private var stateLoaded = false
    @State private var isBusy = false
    @State private var actionUncertain = false
    @State private var errorText: String?

    private var sessionKey: String { "h1.initialRetirement.session.\(source.sourceScanId)" }
    private var canStart: Bool {
        stateLoaded && !isBusy && progress == nil && receiptId == nil && verification == nil
            && !actionUncertain && envelopeId.count == 32 && !programHandle.isEmpty
            && !ownerPersonaId.isEmpty && !memberPersonaId.isEmpty
            && ownerPersonaId != memberPersonaId && lead.acceptsIdentityURL(identityURL)
            && (try? H1InitialRetirementSelection.validatedObject(from: selectionJSON)) != nil
    }

    private var instruction: String {
        switch progress?.phaseIndex {
        case 0: return "Owner: read the initial synthetic resource directly. Confirm its resource ID and synthetic marker."
        case 1: return "Owner: retire that same initial synthetic resource."
        case 2: return "Owner: independently read the same direct URL again and observe that the resource is absent."
        default: return "Three owner operations are recorded. Verify their bindings and close the cleanup obligation."
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Verify initial resource retirement").font(.title2.weight(.semibold))
            Text("Observe the owner baseline, retirement, and a separate absence read for the resource retained by guided discovery. This produces cleanup evidence for the existing proof workflow.")
            ScrollView {
                VStack(alignment: .leading, spacing: 12) {
                    GroupBox("Retained lead and cleanup") {
                        VStack(alignment: .leading, spacing: 4) {
                            Text("Scan: \(source.sourceScanId)")
                            Text("Capture: \(lead.sourceCaptureRef)")
                            Text("Candidate: \(lead.sourceCandidateId)")
                            Text("Obligation: \(obligationRef)")
                            if let receiptId { Text("Retirement receipt: \(receiptId)") }
                        }.font(.caption.monospaced()).textSelection(.enabled)
                            .frame(maxWidth: .infinity, alignment: .leading)
                    }
                    if let verification {
                        GroupBox("Retirement verified") {
                            VStack(alignment: .leading, spacing: 5) {
                                Text("The completed receipt and all three independent phase references match this retained lead.")
                                Text("Receipt: \(verification.verifiedReceiptId)")
                                Text("Capture digest: \(verification.captureDigest)")
                                ForEach(verification.phaseRefs, id: \.self) { Text($0) }
                                Button("Return to existing proof") { dismiss() }
                            }.font(.caption).textSelection(.enabled)
                                .frame(maxWidth: .infinity, alignment: .leading)
                        }
                    } else if let progress {
                        GroupBox("Owner retirement observation") {
                            VStack(alignment: .leading, spacing: 8) {
                                Text("Status: \(progress.status) · \(progress.completedPhases) of 3 phases retained")
                                Text(instruction)
                                if H1InitialRetirementBinding.canObserve(progress) {
                                    Text("Press Observe, then perform exactly one action in the existing owner account window. Do not repeat a retirement action after an uncertain response.")
                                    Stepper("Capture window: \(dwellSeconds) seconds", value: $dwellSeconds, in: 5...30, step: 5)
                                    Button("Observe retirement phase \(progress.phaseIndex + 1) of 3", action: observe)
                                        .disabled(isBusy || actionUncertain)
                                } else if progress.phaseIndex == 3 && !progress.complete && !progress.failedAttempt {
                                    Button("Verify retirement and close cleanup", action: finish)
                                        .disabled(isBusy || actionUncertain)
                                }
                                if progress.failedAttempt || actionUncertain {
                                    Text("Observation is held. Refresh the saved status before any further action. A failed or incomplete observation cannot close cleanup.").foregroundColor(.orange)
                                }
                            }.frame(maxWidth: .infinity, alignment: .leading)
                        }
                    } else if receiptId == nil {
                        GroupBox("Reviewed retirement setup") {
                            VStack(alignment: .leading, spacing: 8) {
                                Text("Use a fresh signed controlled-only envelope with the original program and accounts. Select the exact typed resource and marker paths from the initial capture and planned owner operations.").font(.callout)
                                TextField("Fresh retirement envelope ID", text: $envelopeId)
                                TextField("HackerOne program handle", text: $programHandle)
                                TextField("Owner persona ID", text: $ownerPersonaId)
                                TextField("Member persona ID", text: $memberPersonaId)
                                TextField("JSON identity URL returning each account's email", text: $identityURL)
                                Text("Typed locator selection").font(.headline)
                                TextEditor(text: $selectionJSON).font(.caption.monospaced()).frame(minHeight: 245)
                                    .accessibilityLabel("Retirement locator selection JSON")
                                Button("Start verified retirement", action: start).disabled(!canStart)
                            }.textFieldStyle(.roundedBorder)
                        }
                    }
                    if receiptId != nil && verification == nil {
                        Text("Receipt reconciliation rechecks retained local evidence without repeating target actions. It closes cleanup only when the completed receipt proves all three owner phases.").font(.callout)
                        Button("Reconcile retained retirement receipt", action: reconcile).disabled(isBusy)
                    }
                    if let errorText { Text(errorText).foregroundColor(.orange).textSelection(.enabled) }
                }
            }
            HStack {
                if isBusy { ProgressView().controlSize(.small) }
                Button("Refresh retirement state", action: resume).disabled(isBusy)
                Spacer()
                Button(verification == nil ? "Close and keep cleanup pending" : "Close") { dismiss() }
                    .disabled(isBusy)
            }
        }.padding(20).frame(width: 760, height: 720)
            .interactiveDismissDisabled(isBusy)
            .task { resume() }
    }

    @MainActor
    private func loadSaved() async throws {
        let saved = try await FoundryAPIClient.shared.h1GuidedScanLeads(scanId: source.sourceScanId)
        guard source.retainedLead(saved) == lead,
              saved.cleanupObligation?.obligationRef == obligationRef else {
            throw FoundryAPIError.decodingFailed("Saved retirement changed the retained lead or cleanup obligation")
        }
        receiptId = saved.cleanupObligation?.retirementReceiptId
        verification = source.verifiedRetirement(saved)
        if saved.cleanupObligation?.state == "verified", verification == nil {
            throw FoundryAPIError.decodingFailed("Cleanup has no valid completed receipt and independent proof")
        }
        stateLoaded = true
        if verification != nil { UserDefaults.standard.removeObject(forKey: sessionKey) }
    }

    @MainActor
    private func accept(_ value: H1InitialRetirementProgress, previous: H1InitialRetirementProgress? = nil) throws {
        guard H1InitialRetirementBinding.accepts(value, lead: lead, obligationRef: obligationRef, previous: previous),
              receiptId == nil || receiptId == value.receiptId else {
            throw FoundryAPIError.decodingFailed("Retirement changed the original lead, receipt, phase, or cleanup binding")
        }
        progress = value
        receiptId = value.receiptId
        if let sessionRef = value.sessionRef, !sessionRef.isEmpty {
            UserDefaults.standard.set(sessionRef, forKey: sessionKey)
        }
    }

    private func resume() {
        guard !isBusy else { return }
        isBusy = true
        actionUncertain = true
        stateLoaded = false
        verification = nil
        errorText = nil
        Task { @MainActor in
            defer { isBusy = false }
            do {
                try await loadSaved()
                guard verification == nil else { return }
                if let session = UserDefaults.standard.string(forKey: sessionKey) {
                    let saved = try await FoundryAPIClient.shared.h1InitialRetirementStatus(sessionRef: session)
                    try accept(saved, previous: progress)
                    actionUncertain = saved.failedAttempt || saved.phaseLive
                } else {
                    actionUncertain = receiptId != nil
                }
            } catch {
                errorText = "Saved retirement status is unavailable: \(error.localizedDescription). A retained completed receipt can still be reconciled locally."
            }
        }
    }

    private func start() {
        guard canStart else { return }
        isBusy = true
        actionUncertain = true
        errorText = nil
        Task { @MainActor in
            defer { isBusy = false }
            do {
                let selection = try H1InitialRetirementSelection.validatedObject(from: selectionJSON)
                let started = try await FoundryAPIClient.shared.startH1InitialRetirement(
                    envelopeId: envelopeId, programHandle: programHandle, identityURL: identityURL,
                    ownerPersonaId: ownerPersonaId, memberPersonaId: memberPersonaId,
                    originalScanLead: lead.originalScanLead, selection: selection
                )
                try accept(started)
                actionUncertain = false
            } catch {
                errorText = "Retirement start was not confirmed: \(error.localizedDescription). Refresh saved state before continuing."
            }
        }
    }

    private func observe() {
        guard let previous = progress, let sessionRef = previous.sessionRef,
              H1InitialRetirementBinding.canObserve(previous),
              !isBusy, !actionUncertain else { return }
        isBusy = true
        actionUncertain = true
        errorText = nil
        Task { @MainActor in
            defer { isBusy = false }
            do {
                let observed = try await FoundryAPIClient.shared.observeH1InitialRetirementPhase(
                    sessionRef: sessionRef, phaseIndex: previous.phaseIndex,
                    dwellSeconds: Double(dwellSeconds)
                )
                guard observed.phaseIndex == previous.phaseIndex + 1 else {
                    throw FoundryAPIError.decodingFailed("Retirement observation did not advance exactly one phase")
                }
                try accept(observed, previous: previous)
                actionUncertain = observed.failedAttempt
            } catch {
                errorText = "Observation stopped: \(error.localizedDescription). Do not repeat the action; refresh the saved state."
            }
        }
    }

    private func finish() {
        guard let previous = progress, let sessionRef = previous.sessionRef, previous.phaseIndex == 3,
              !isBusy, !actionUncertain, !previous.failedAttempt else { return }
        isBusy = true
        actionUncertain = true
        errorText = nil
        Task { @MainActor in
            defer { isBusy = false }
            do {
                let result = try await FoundryAPIClient.shared.finishH1InitialRetirement(sessionRef: sessionRef)
                try accept(result, previous: previous)
                try await loadSaved()
                guard verification != nil else {
                    throw FoundryAPIError.decodingFailed("Retirement receipt has not closed the saved cleanup obligation")
                }
                actionUncertain = false
            } catch {
                errorText = "Cleanup closure was not confirmed: \(error.localizedDescription). Reconcile the retained receipt; do not repeat target actions."
            }
        }
    }

    private func reconcile() {
        guard let receiptId, !isBusy else { return }
        isBusy = true
        errorText = nil
        Task { @MainActor in
            defer { isBusy = false }
            do {
                let result = try await FoundryAPIClient.shared.reconcileH1InitialRetirement(
                    sourceScanId: source.sourceScanId, receiptId: receiptId
                )
                try accept(result)
                try await loadSaved()
                guard verification != nil else {
                    throw FoundryAPIError.decodingFailed("Retained receipt has no verified cleanup closure")
                }
                actionUncertain = false
            } catch {
                errorText = "Receipt reconciliation did not close cleanup: \(error.localizedDescription). The obligation remains pending."
            }
        }
    }
}

private struct H1GuidedCaptureSheet: View {
    @Environment(\.dismiss) private var dismiss

    let lead: H1ArtifactLeadHandoff
    @State private var programHandle = ""
    @State private var envelopeId = ""
    @State private var executionEnvelopeId = ""
    @State private var reviewedEnvelopeId = ""
    @State private var ownerPersonaId = ""
    @State private var memberPersonaId = ""
    @State private var identityURL = ""
    @State private var dwellSeconds = 20
    @State private var exemplarKind: H1GuidedCaptureRole = .secureExemplar
    @State private var progress: H1GuidedCaptureProgress?
    @State private var secureFinishAttempted = false
    @State private var result: H1GuidedCaptureResult?
    @State private var exemplarProgress: H1DerivedExemplarProgress?
    @State private var exemplarCanceled = false
    @State private var freshProgress: H1GuidedCaptureProgress?
    @State private var freshFinishAttempted = false
    @State private var freshResult: H1GuidedCaptureResult?
    @State private var freshCanceled = false
    @State private var selectionJSON = H1ExemplarSelection.template
    @State private var locatorSuggestions: H1DerivedLocatorSuggestions?
    @State private var locatorSuggestionError: String?
    @State private var proposal: H1DerivedExemplarProposal?
    @State private var proposalAttempted = false
    @State private var reviewedProfile: H1DerivedReviewedProfile?
    @State private var experimentBinding: H1ReviewedExperimentBinding?
    @State private var experimentAttempted = false
    @State private var experimentResult: DerivedArtifactExperimentResult?
    @State private var experimentReport: BountyReportResponse?
    @State private var reportLookupError: String?
    @State private var abandonedProposal: H1DerivedProposalAbandon?
    @State private var cancellationResult: H1GuidedCaptureCancel?
    @State private var isBusy = false
    @State private var errorText: String?
    @State private var cancelFailed = false
    @State private var exemplarCancelFailed = false
    @State private var freshCancelFailed = false
    @State private var abandonFailed = false
    @State private var showAbandonAlert = false
    @State private var continuityRefused = false

    init(lead: H1ArtifactLeadHandoff) {
        self.lead = lead
        let accounts = lead.accountResearch
        _programHandle = State(initialValue: accounts?.programHandle ?? "")
        _ownerPersonaId = State(initialValue: accounts?.sourcePersonaId ?? "")
        _memberPersonaId = State(initialValue: accounts?.peerPersonaId ?? "")
        _identityURL = State(initialValue: accounts?.identityURL ?? "")
    }

    private func requireLeadBinding(_ valid: Bool, _ reason: String) throws {
        guard valid else {
            continuityRefused = true
            throw FoundryAPIError.decodingFailed(reason)
        }
    }

    private var exemplarPhaseCount: Int {
        exemplarKind == .vulnerableExemplar ? 7 : 6
    }

    private var exemplarName: String {
        exemplarKind == .vulnerableExemplar ? "vulnerable" : "secure"
    }

    private func acceptsExemplarCompletion(
        secure: String?, vulnerable: String?, expected: String?
    ) -> Bool {
        guard let expected, !expected.isEmpty else { return false }
        switch exemplarKind {
        case .secureExemplar:
            return secure == expected && vulnerable == nil
        case .vulnerableExemplar:
            return vulnerable == expected && secure == nil
        case .freshForExperiment, .initialScanLead:
            return false
        }
    }

    private func acceptsExemplarProposal(_ proposed: H1DerivedExemplarProposal) -> Bool {
        guard acceptsExemplarCompletion(
            secure: proposed.secureCompletionRef,
            vulnerable: proposed.vulnerableCompletionRef,
            expected: result?.guidedCompletionRef
        ) else { return false }
        switch exemplarKind {
        case .secureExemplar:
            return proposed.exemplarKind == nil && proposed.exemplarCleanupProofRef == nil
        case .vulnerableExemplar:
            return proposed.exemplarKind == exemplarKind.rawValue
                && proposed.exemplarCleanupProofRef?.isEmpty == false
        case .freshForExperiment, .initialScanLead:
            return false
        }
    }

    private var canStart: Bool {
        guard lead.acceptsIdentityURL(identityURL.trimmingCharacters(
            in: .whitespacesAndNewlines
        )) else { return false }
        let values = [programHandle, envelopeId, ownerPersonaId, memberPersonaId]
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
        return values.allSatisfy { !$0.isEmpty }
            && values[2] != values[3]
    }

    private var phaseInstruction: String {
        guard let progress else { return "" }
        switch progress.nextPhase {
        case "create_synthetic_resource":
            return "Create one synthetic owned resource in the owner window."
        case "produce_derived_handle":
            return "Produce its derived handle in the owner window."
        case "member_baseline_read":
            return "Read that handle with the member's own account window."
        default:
            return "Review the next phase before capturing."
        }
    }

    private var exemplarPhaseInstruction: String {
        switch exemplarProgress?.nextPhase {
        case "direct_before":
            return "Read the owned resource directly with the member account before revocation."
        case "revoke":
            return "Revoke this member's access in the owner account."
        case "stale_read":
            return "Read the existing derived handle with the member account after revocation."
        case "direct_after":
            return "Read the resource directly with the member account after revocation."
        case "cleanup":
            return "Retire the synthetic resource with the owner account."
        case "post_cleanup":
            return "Read the old derived handle with the member account after cleanup."
        case "owner_absence":
            return "Verify the retired resource is absent with the owner account at the same direct URL."
        default:
            return "Review the next lifecycle phase before capturing."
        }
    }

    private var reviewedProfileJSON: String? {
        guard let profile = reviewedProfile?.privateProfile,
              let data = try? JSONSerialization.data(
                  withJSONObject: profile, options: [.prettyPrinted, .sortedKeys]
              )
        else { return nil }
        return String(data: data, encoding: .utf8)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("\(exemplarKind == .vulnerableExemplar ? "Vulnerable" : "Secure") exemplar capture")
                .font(.title2.weight(.semibold))
            Text(lead.isGuidedInitialLead
                ? "This lead came from guided actions after the URL scan. Its initial resource retirement was verified before this handoff. The original scan remains a no-finding result."
                : "This URL scan lead is analysis only. This guided capture records a new, separate owner creation → handle → member read sequence. It does not reuse or promote the lead candidate.")
                .font(.callout)

            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    GroupBox(lead.isGuidedInitialLead ? "Guided lead · original scan preserved" : "Original URL lead · read only") {
                        VStack(alignment: .leading, spacing: 5) {
                            Text("Scanned URL: \(lead.sourceScanTarget)")
                            Text("Scan: \(lead.sourceScanId)")
                            Text("Capture: \(lead.sourceCaptureRef)")
                            Text("Candidate: \(lead.sourceCandidateId)")
                            Text("Lead manifest: \(lead.leadManifestDigest)")
                            ForEach(lead.requiredSourceRefs, id: \.self) { ref in
                                Text("Source: \(ref)")
                            }
                        }
                        .font(.system(.caption, design: .monospaced))
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                    }

                    if let result {
                        GroupBox("New guided capture") {
                            VStack(alignment: .leading, spacing: 6) {
                                Text("Capture: \(result.captureRef)")
                                Text("Candidate: \(result.candidateId)")
                                Text("These refs identify the new \(exemplarName) exemplar, separate from the URL lead. Continue below with a distinct signed execution envelope while this private capture is live.")
                                    .font(.callout)
                                if result.ownedCleanupRequiredIfAbandoned {
                                    Text("Retire the synthetic owned resource if you abandon the review.")
                                        .foregroundColor(.orange)
                                }
                            }
                            .textSelection(.enabled)
                            .frame(maxWidth: .infinity, alignment: .leading)
                        }
                    } else if let cancellationResult {
                        GroupBox("Capture session canceled") {
                            Text(cancellationResult.ownedCleanupRequiredIfAbandoned
                                ? "The capture session was canceled. Target cleanup was not performed; retire any synthetic owned resource you created."
                                : "The capture session was canceled.")
                                .frame(maxWidth: .infinity, alignment: .leading)
                        }
                    } else if let progress {
                        GroupBox(progress.phaseIndex < 3
                            ? "Operator observation · phase \(progress.phaseIndex + 1) of 3"
                            : "Capture ready to retain") {
                            VStack(alignment: .leading, spacing: 8) {
                                Text("Session time remaining at last update: \(progress.expiresInSeconds) seconds")
                                    .font(.caption)
                                if progress.phaseIndex < 3 {
                                    Text(phaseInstruction)
                                    Text("Press Observe, then perform exactly one action in the existing \(progress.nextActor ?? "selected") native persona window within \(dwellSeconds) seconds.")
                                        .font(.callout)
                                    Stepper("Capture window: \(dwellSeconds) seconds", value: $dwellSeconds, in: 5...30, step: 5)
                                } else {
                                    Text("Three operations were observed. Retain the new private capture to get its exact refs.")
                                }
                                if progress.ownedCleanupRequiredIfAbandoned {
                                    Text("If you abandon the synthetic resource, perform owned cleanup in the target.")
                                        .font(.caption)
                                        .foregroundColor(.orange)
                                }
                            }
                            .frame(maxWidth: .infinity, alignment: .leading)
                        }
                    } else {
                        GroupBox("New capture setup") {
                            VStack(alignment: .leading, spacing: 8) {
                                Text("Enter this capture's H1 program, provisioned signed-in native accounts, and a signed controlled-only envelope. Values from the editable scan form are not reused. The identity URL must share the scanned URL's origin; the backend rechecks current H1 scope and both accounts.")
                                    .font(.callout)
                                Picker("Observed exemplar", selection: $exemplarKind) {
                                    Text("Secure after revocation").tag(H1GuidedCaptureRole.secureExemplar)
                                    Text("Stale access after revocation").tag(H1GuidedCaptureRole.vulnerableExemplar)
                                }
                                .pickerStyle(.segmented)
                                Text("Choose the outcome to document. The later observations must prove it; this choice does not create a finding.")
                                    .font(.caption)
                                TextField("HackerOne program handle", text: $programHandle)
                                TextField("Controlled-only envelope ID", text: $envelopeId)
                                TextField("Owner persona ID", text: $ownerPersonaId)
                                TextField("Member persona ID", text: $memberPersonaId)
                                TextField("JSON identity URL returning each account's email", text: $identityURL)
                                Text("The capture begins only after you press Start. Sentinel observes each action when you press Observe; it does not perform those actions for you.")
                                    .font(.caption)
                            }
                            .textFieldStyle(.roundedBorder)
                            .frame(maxWidth: .infinity, alignment: .leading)
                        }
                    }
                    continuationContent
                }
                .padding(.vertical, 2)
            }

            if let errorText {
                Text(errorText)
                    .font(.callout)
                    .foregroundColor(.orange)
                    .textSelection(.enabled)
            }
            HStack {
                if isBusy { ProgressView().controlSize(.small) }
                Spacer()
                actionButtons
            }
        }
        .padding(18)
        .frame(width: 700, height: 580)
        .interactiveDismissDisabled(
            progress != nil || freshProgress != nil || exemplarProgress != nil
                || (proposal != nil && reviewedProfile == nil && abandonedProposal == nil)
        )
        .alert("Leave with cancellation unverified?", isPresented: $showAbandonAlert) {
            Button("Keep this view", role: .cancel) {}
            Button("Abandon UI session", role: .destructive) {
                progress = nil
                freshProgress = nil
                exemplarProgress = nil
                dismiss()
            }
        } message: {
            Text("The server may still hold a capture or proposal. Cancellation, profile revocation, and target cleanup were not verified. Inspect the target, retire synthetic owned resources, and independently verify retirement.")
        }
    }

    @ViewBuilder
    private var actionButtons: some View {
        if let progress {
            Button("Cancel capture") { cancelCapture() }.disabled(isBusy)
            if cancelFailed { localAbandonButton }
            if progress.phaseIndex < 3 {
                Button("Observe next phase") { observePhase() }
                    .disabled(isBusy || continuityRefused)
            } else {
                Button("Retain \(exemplarName) capture") { finishCapture() }
                    .disabled(isBusy || continuityRefused || secureFinishAttempted)
            }
        } else if let freshProgress {
            Button("Cancel fresh capture") { cancelFreshCapture() }.disabled(isBusy)
            if freshCancelFailed { localAbandonButton }
            if freshProgress.phaseIndex < 3 {
                Button("Observe next phase") { observeFreshPhase() }
                    .disabled(isBusy || continuityRefused)
            } else {
                Button("Retain fresh capture") { finishFreshCapture() }
                    .disabled(isBusy || continuityRefused || freshFinishAttempted)
            }
        } else if proposal != nil {
            if abandonedProposal == nil {
                Button("Abandon proposal") { abandonProposal() }.disabled(isBusy)
                if abandonFailed { localAbandonButton }
                if reviewedProfile == nil {
                    Button("Release reviewed profile") { releaseReviewedProfile() }
                        .disabled(isBusy || continuityRefused || reviewedEnvelopeId.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                } else if experimentBinding != nil && !experimentAttempted {
                    Button("Run bounded H1 experiment") { runH1Experiment() }
                        .disabled(isBusy || continuityRefused)
                }
            }
            if experimentResult?.scanOutcomeBinding?.state == "bound",
               experimentReport == nil, reportLookupError != nil {
                Button("Retry URL scan report lookup") {
                    retryH1Report(sessionId: lead.sourceScanId)
                }
                    .disabled(isBusy)
            }
            if reviewedProfile != nil || abandonedProposal != nil {
                Button("Done") { dismiss() }.disabled(isBusy)
            }
        } else if let exemplarProgress {
            Button("Cancel exemplar") { cancelExemplar() }.disabled(isBusy)
            if exemplarCancelFailed || freshCancelFailed { localAbandonButton }
            if exemplarProgress.phaseIndex < exemplarPhaseCount {
                Button("Observe lifecycle phase") { observeExemplarPhase() }
                    .disabled(isBusy || continuityRefused)
            } else if freshResult != nil && !proposalAttempted {
                Button("Propose profile") { finishExemplar() }
                    .disabled(isBusy || continuityRefused)
            } else if freshResult == nil && !freshCanceled {
                Button("Start fresh capture") { startFreshCapture() }
                    .disabled(isBusy || continuityRefused)
            }
        } else if result != nil && !exemplarCanceled {
            Button("Done") { dismiss() }.disabled(isBusy)
            Button("Start \(exemplarPhaseCount)-phase exemplar") { startExemplar() }
                .disabled(isBusy || continuityRefused || executionEnvelopeId.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
        } else if result == nil && cancellationResult == nil {
            Button("Close") { dismiss() }.disabled(isBusy)
            Button("Start independent capture") { startCapture() }
                .disabled(isBusy || !canStart)
        } else {
            Button("Done") { dismiss() }.disabled(isBusy)
        }
    }

    private var localAbandonButton: some View {
        Button("Abandon locally") { showAbandonAlert = true }
            .disabled(isBusy)
            .help("Server closure and target cleanup remain unverified")
    }

    @ViewBuilder
    private var continuationContent: some View {
        if result != nil && exemplarProgress == nil && !exemplarCanceled
            && proposal == nil && abandonedProposal == nil {
            GroupBox("\(exemplarPhaseCount)-phase exemplar setup") {
                VStack(alignment: .leading, spacing: 8) {
                    Text("Enter a distinct signed envelope for the same H1 program, accounts, and origin. This envelope must allow both controlled observation and the derived-artifact workflow. The backend rechecks the live H1 review and both native sessions.")
                    TextField("Controlled + derived-artifact envelope ID", text: $executionEnvelopeId)
                        .textFieldStyle(.roundedBorder)
                    Text("Starting binds the \(exemplarName) capture to \(exemplarPhaseCount) operator-observed lifecycle actions. It does not run the active experiment.")
                }
                .font(.callout)
                .frame(maxWidth: .infinity, alignment: .leading)
            }
        }

        if let exemplarProgress {
            GroupBox(exemplarProgress.phaseIndex < exemplarPhaseCount
                ? "\(exemplarName.capitalized) lifecycle · phase \(exemplarProgress.phaseIndex + 1) of \(exemplarPhaseCount)"
                : "\(exemplarName.capitalized) lifecycle complete") {
                VStack(alignment: .leading, spacing: 8) {
                    Text("Session time remaining at last update: \(exemplarProgress.expiresInSeconds) seconds")
                        .font(.caption)
                    if exemplarProgress.phaseIndex < exemplarPhaseCount {
                        Text(exemplarPhaseInstruction)
                        Text("Press Observe, then perform exactly one action in the existing \(exemplarProgress.nextActor ?? "selected") native persona window within \(dwellSeconds) seconds.")
                        Stepper("Capture window: \(dwellSeconds) seconds", value: $dwellSeconds, in: 5...30, step: 5)
                    } else {
                        Text("The \(exemplarPhaseCount) \(exemplarName) observations are retained. Start a distinct fresh capture with the execution envelope below.")
                    }
                    if exemplarProgress.ownedCleanupRequiredIfAbandoned {
                        Text("If this sequence stops before verified owner cleanup, retire the synthetic resource yourself.")
                            .foregroundColor(.orange)
                    }
                }
                .font(.callout)
                .frame(maxWidth: .infinity, alignment: .leading)
            }
        }

        if exemplarProgress?.phaseIndex == exemplarPhaseCount && freshResult == nil && !freshCanceled {
            if let freshProgress {
                GroupBox(freshProgress.phaseIndex < 3
                    ? "Fresh experiment capture · phase \(freshProgress.phaseIndex + 1) of 3"
                    : "Fresh capture ready to retain") {
                    VStack(alignment: .leading, spacing: 8) {
                        Text("Session time remaining at last update: \(freshProgress.expiresInSeconds) seconds")
                            .font(.caption)
                        if freshProgress.phaseIndex < 3 {
                            Text(freshPhaseInstruction)
                            Text("Press Observe, then perform one action in the \(freshProgress.nextActor ?? "selected") native persona window within \(dwellSeconds) seconds.")
                            Stepper("Capture window: \(dwellSeconds) seconds", value: $dwellSeconds, in: 5...30, step: 5)
                        } else {
                            Text("Three new operations were observed. Retain the private capture before selecting locators.")
                        }
                        Text("Fresh owned state requires owner cleanup if this review is abandoned.")
                            .foregroundColor(.orange)
                    }
                    .font(.callout)
                    .frame(maxWidth: .infinity, alignment: .leading)
                }
            } else {
                GroupBox("Distinct fresh capture") {
                    Text("Use the same signed execution envelope and provisioned native accounts. Create a second synthetic resource, produce its derived handle, and read it with the member account. This capture is separate from the \(exemplarName) exemplar and URL lead.")
                        .font(.callout)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
            }
        }

        if let freshResult {
            GroupBox("Fresh capture · private refs") {
                VStack(alignment: .leading, spacing: 5) {
                    Text("Capture: \(freshResult.captureRef)")
                    Text("Candidate: \(freshResult.candidateId)")
                    Text("This fresh synthetic resource needs owner cleanup if no experiment retires it.")
                        .foregroundColor(.orange)
                }
                .font(.system(.caption, design: .monospaced))
                .textSelection(.enabled)
                .frame(maxWidth: .infinity, alignment: .leading)
            }
        }

        if freshResult != nil && proposal == nil && exemplarProgress != nil {
            GroupBox("Select observed fields") {
                VStack(alignment: .leading, spacing: 8) {
                    Text("Review suggested value-free paths or fill the 14 fields from the exact captured requests and responses. Use a JSON pointer beginning with / and one locator kind: request_json, request_form, request_path, request_query, or response_json. Sentinel resolves every selection against its private records; no raw capture is accepted from this form.")
                    Button("Suggest field paths") { loadLocatorSuggestions() }
                        .disabled(isBusy || proposalAttempted)
                    Text("Suggestions contain paths and hashed source refs, not observed values. A unique path is still a suggestion. Choose Apply for each field you accept, inspect the JSON, then explicitly propose the profile.")
                        .font(.caption)
                    if let locatorSuggestionError {
                        Text(locatorSuggestionError)
                            .font(.caption)
                            .foregroundColor(.orange)
                    }
                    suggestedFieldsContent
                    DisclosureGroup("Field guide") {
                        Text("creation_marker: owner creation request marker; creation_resource: owner creation response ID; producer_resource: owner handle request resource; baseline_resource: member baseline response resource; producer_member: handle response member ID; producer_recipient: handle request recipient; revoke_resource/member: owner revocation request; direct_resource: member direct request; cleanup_resource: owner cleanup request. effect, revoke, cleanup, and denial pointers select values from the corresponding response JSON bodies.")
                            .font(.caption)
                    }
                    TextEditor(text: $selectionJSON)
                        .font(.system(.caption, design: .monospaced))
                        .frame(height: 290)
                        .border(.secondary)
                    Text("The profile proposal remains nonexecuting and requires a separate signed review. Do not submit a placeholder pointer.")
                        .foregroundColor(.orange)
                }
                .font(.callout)
                .frame(maxWidth: .infinity, alignment: .leading)
            }
        }

        if let proposal, abandonedProposal == nil {
            GroupBox("Nonexecuting profile proposal") {
                VStack(alignment: .leading, spacing: 7) {
                    Text("Proposal: \(proposal.proposal.proposalRef)")
                    Text("Profile: \(proposal.profileRef)")
                    Text("Review expires: \(proposal.reviewExpiresAt)")
                    Text("Enter a separate signed envelope bound to this exact profile and fresh capture. Releasing the private profile still grants no finding or promotion authority.")
                        .font(.callout)
                    if reviewedProfile == nil {
                        TextField("Separate reviewed-profile envelope ID", text: $reviewedEnvelopeId)
                            .textFieldStyle(.roundedBorder)
                    }
                    if proposal.freshCleanupRequiredIfAbandoned {
                        Text("Abandoning closes only this private proposal. Owner cleanup and independent retirement verification remain your responsibility.")
                            .font(.callout)
                            .foregroundColor(.orange)
                    }
                    if proposal.durableCleanupObligationBound == true {
                        Text("Fresh owned state is recorded in the durable cleanup obligation journal.")
                            .font(.callout)
                    } else {
                        Text("Durable cleanup tracking was not confirmed. Treat the fresh resource as an untracked manual cleanup obligation until independent retirement is verified.")
                            .font(.callout)
                            .foregroundColor(.orange)
                    }
                }
                .font(.system(.caption, design: .monospaced))
                .textSelection(.enabled)
                .frame(maxWidth: .infinity, alignment: .leading)
            }
        }

        if let reviewedProfile {
            GroupBox("Reviewed private profile") {
                VStack(alignment: .leading, spacing: 8) {
                    Text("Profile: \(reviewedProfile.profileRef)")
                    Text("Fresh capture: \(reviewedProfile.captureRef)")
                    Text("Fresh candidate: \(reviewedProfile.candidateId)")
                    Text("The private JSON below is the exact reviewed profile. Run the bounded H1 experiment explicitly to obtain a receipt and cleanup result. The originating scan report includes a verified no-finding outcome; a draft requires promotion of a confirmed effect.")
                        .font(.callout)
                    if let reviewedProfileJSON {
                        Text(reviewedProfileJSON)
                            .font(.system(.caption2, design: .monospaced))
                            .textSelection(.enabled)
                    }
                    Text("Keep the profile private. Retire the fresh owned resource if you do not complete a verified experiment cleanup.")
                        .foregroundColor(.orange)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            }
        }

        if let experimentResult {
            GroupBox("H1 experiment result") {
                VStack(alignment: .leading, spacing: 7) {
                    Text("Receipt: \(experimentResult.receiptId ?? "unavailable")")
                    Text("Verdict: \(experimentResult.verdict)")
                    Text("Receipt state: \(experimentResult.receiptState ?? "unavailable")")
                    if let scanBinding = experimentResult.scanOutcomeBinding {
                        Text("URL scan outcome binding: \(scanBinding.state)")
                        if let outcomeRef = scanBinding.outcomeRef {
                            Text("Scan outcome: \(outcomeRef)")
                        }
                        if scanBinding.state == "blocked" {
                            Text("The target experiment receipt is spent, but its URL scan outcome could not be bound locally (\(scanBinding.reason ?? "unknown")). Do not rerun the target experiment. Keep the receipt and reconcile the local evidence binding.")
                                .foregroundColor(.orange)
                        }
                    }
                    Text("Owner cleanup verified: \(experimentResult.cleanupVerified ? "yes" : "no")")
                    if !experimentResult.cleanupVerified {
                        Text("The fresh owned resource still needs owner cleanup and independent retirement verification.")
                            .foregroundColor(.orange)
                    }
                    if experimentResult.cleanupVerified
                        && experimentResult.durableCleanupObligationVerified == true {
                        Text("Durable cleanup obligation closed with this receipt.")
                    } else if experimentResult.cleanupObligationReconciliationRequired == true {
                        Text("Cleanup receipt \(experimentResult.receiptId ?? "unavailable") is present, but durable obligation closure needs reconciliation. Do not treat the obligation as closed.")
                            .foregroundColor(.orange)
                        if let reason = experimentResult.cleanupObligationReconciliationReason {
                            Text("Reconciliation reason: \(reason)")
                                .foregroundColor(.orange)
                        }
                        if let route = experimentResult.cleanupObligationReconciliationRoute {
                            Text("Reconciliation route: \(route)")
                                .foregroundColor(.orange)
                        }
                    } else {
                        Text("Durable cleanup obligation closure is unverified. Check the pending obligation journal and independently verify retirement.")
                            .foregroundColor(.orange)
                    }
                    Text("Canonical promotion: \(experimentResult.canonicalPromotion.state)")
                    if let reason = experimentResult.canonicalPromotion.reason {
                        Text("Promotion reason: \(reason)")
                    }
                    if let sessionId = experimentResult.canonicalPromotion.assessmentSessionId {
                        Text("Assessment session: \(sessionId)")
                    }
                    if let reportLookupError {
                        Text(reportLookupError).foregroundColor(.orange)
                    }
                    if let experimentReport {
                        Text(experimentReport.count > 0
                            ? "H1 report draft entries: \(experimentReport.count)"
                            : "No eligible H1 report draft. The returned report explains any hold or empty result.")
                        Text(experimentReport.markdown)
                            .font(.system(.caption, design: .monospaced))
                            .textSelection(.enabled)
                    }
                }
                .font(.callout)
                .textSelection(.enabled)
                .frame(maxWidth: .infinity, alignment: .leading)
            }
        } else if experimentAttempted {
            GroupBox("Experiment outcome uncertain") {
                Text("The experiment request was sent, but no completed receipt was returned here. Do not retry automatically. Check the fresh owned resource with the owner account and verify retirement.")
                    .font(.callout)
                    .foregroundColor(.orange)
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
        }

        if let abandonedProposal {
            GroupBox("Proposal abandoned") {
                Text(abandonedProposal.manualOwnerCleanupRequired
                    ? "The private proposal was closed. Target cleanup was not verified. Retire the fresh owned resource with the owner account and independently verify retirement. A previously released profile cannot be revoked by this action."
                    : "The private proposal was closed; review the returned cleanup obligation.")
                    .font(.callout)
                    .foregroundColor(.orange)
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
        }

        if exemplarCanceled || freshCanceled {
            GroupBox("Session canceled") {
                Text("Cancellation closed a local observation session only. It did not retire any synthetic target resource. Perform owner cleanup and verify retirement independently.")
                    .font(.callout)
                    .foregroundColor(.orange)
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
        }
    }

    @ViewBuilder
    private var suggestedFieldsContent: some View {
        if let locatorSuggestions {
            ForEach(
                H1ExemplarSelection.locatorFields + H1ExemplarSelection.assertionFields,
                id: \.self
            ) { name in
                if let field = locatorSuggestions.fields[name] {
                    DisclosureGroup("\(name) · \(field.status) · \(field.candidateCount) candidate(s)") {
                        if field.candidates.isEmpty {
                            Text("No path was found in the retained observations. Inspect the captured operation and enter this field manually; Sentinel will verify it before a proposal.")
                                .font(.caption)
                                .foregroundColor(.orange)
                        }
                        ForEach(Array(field.candidates.enumerated()), id: \.offset) { index, candidate in
                            VStack(alignment: .leading, spacing: 3) {
                                Text("\(candidate.kind ?? "response JSON pointer") · \(candidate.pointer)")
                                    .font(.system(.caption, design: .monospaced))
                                Text("Evidence: \(candidate.evidenceSourceRefs.joined(separator: ", "))")
                                    .font(.system(.caption2, design: .monospaced))
                                    .textSelection(.enabled)
                                Button("Apply path \(index + 1) to \(name)") {
                                    applySuggestedCandidate(name: name, index: index)
                                }
                                .disabled(isBusy || proposalAttempted)
                            }
                            .frame(maxWidth: .infinity, alignment: .leading)
                        }
                        if field.candidates.count < field.candidateCount {
                            Text("Showing \(field.candidates.count) of \(field.candidateCount) candidate paths. Resolve the remaining ambiguity from your own observations.")
                                .font(.caption)
                        }
                    }
                }
            }
        }
    }

    private var freshPhaseInstruction: String {
        switch freshProgress?.nextPhase {
        case "create_synthetic_resource":
            return "Create a distinct synthetic resource in the owner account."
        case "produce_derived_handle":
            return "Produce the new resource's derived handle in the owner account."
        case "member_baseline_read":
            return "Read the new handle with the member account."
        default:
            return "Review the next fresh-capture phase."
        }
    }

    private func loadLocatorSuggestions() {
        guard let exemplarProgress, exemplarProgress.phaseIndex == exemplarPhaseCount,
              let freshResult, !isBusy, !proposalAttempted
        else { return }
        isBusy = true
        locatorSuggestionError = nil
        Task { @MainActor in
            defer { isBusy = false }
            do {
                let suggested = try await FoundryAPIClient.shared.suggestH1DerivedExemplarLocators(
                    sessionRef: exemplarProgress.sessionRef,
                    freshCaptureRef: freshResult.captureRef,
                    freshCandidateId: freshResult.candidateId
                )
                guard suggested.isBound(
                    to: exemplarProgress.sessionRef,
                    freshCaptureRef: freshResult.captureRef,
                    freshCandidateId: freshResult.candidateId
                ) else {
                    throw FoundryAPIError.decodingFailed("locator suggestions changed capture or claimed authority")
                }
                locatorSuggestions = suggested
            } catch {
                locatorSuggestions = nil
                locatorSuggestionError = "No suggestions available: \(error.localizedDescription). Keep the exact capture and cleanup obligations in view; enter observed paths manually if appropriate."
            }
        }
    }

    private func applySuggestedCandidate(name: String, index: Int) {
        guard let suggestions = locatorSuggestions,
              let exemplarProgress, let freshResult,
              suggestions.isBound(
                  to: exemplarProgress.sessionRef,
                  freshCaptureRef: freshResult.captureRef,
                  freshCandidateId: freshResult.candidateId
              ),
              let field = suggestions.fields[name],
              field.candidates.indices.contains(index), !isBusy, !proposalAttempted
        else { return }
        do {
            selectionJSON = try H1ExemplarSelection.applying(
                field.candidates[index], to: name, in: selectionJSON
            )
            locatorSuggestionError = nil
        } catch {
            locatorSuggestionError = "Could not apply \(name): \(error.localizedDescription)"
        }
    }

    private func startCapture() {
        guard canStart, !isBusy else { return }
        isBusy = true
        errorText = nil
        Task { @MainActor in
            defer { isBusy = false }
            do {
                let started = try await FoundryAPIClient.shared.startH1GuidedCapture(
                    envelopeId: envelopeId.trimmingCharacters(in: .whitespacesAndNewlines),
                    programHandle: programHandle.trimmingCharacters(in: .whitespacesAndNewlines),
                    identityURL: identityURL.trimmingCharacters(in: .whitespacesAndNewlines),
                    ownerPersonaId: ownerPersonaId.trimmingCharacters(in: .whitespacesAndNewlines),
                    memberPersonaId: memberPersonaId.trimmingCharacters(in: .whitespacesAndNewlines),
                    captureRole: exemplarKind,
                    originalScanLead: lead.originalScanLead
                )
                progress = started
                try requireLeadBinding(
                    lead.accepts(started)
                        && started.captureRole == exemplarKind.rawValue,
                    "exemplar capture start changed the URL scan lead or role"
                )
                cancelFailed = false
            } catch {
                errorText = "Guided capture start failed: \(error.localizedDescription)"
            }
        }
    }

    private func observePhase() {
        guard let progress, progress.phaseIndex < 3, !isBusy else { return }
        isBusy = true
        errorText = nil
        Task { @MainActor in
            defer { isBusy = false }
            do {
                let observed = try await FoundryAPIClient.shared.observeH1GuidedCapturePhase(
                    sessionRef: progress.sessionRef,
                    phaseIndex: progress.phaseIndex,
                    dwellSeconds: Double(dwellSeconds)
                )
                try requireLeadBinding(
                    lead.accepts(observed)
                        && observed.sessionRef == progress.sessionRef
                        && observed.captureRole == exemplarKind.rawValue,
                    "exemplar capture phase changed the URL scan lead or role"
                )
                self.progress = observed
                cancelFailed = false
            } catch {
                errorText = "Observation failed: \(error.localizedDescription). Cancel this session if possible. A new capture with the same envelope and accounts may remain reserved for 15 minutes; use a fresh signed envelope or wait for expiry."
            }
        }
    }

    private func finishCapture() {
        guard let progress, progress.phaseIndex == 3,
              !secureFinishAttempted, !isBusy else { return }
        secureFinishAttempted = true
        isBusy = true
        errorText = nil
        Task { @MainActor in
            defer { isBusy = false }
            do {
                let retained = try await FoundryAPIClient.shared.finishH1GuidedCapture(
                    sessionRef: progress.sessionRef
                )
                try requireLeadBinding(
                    lead.accepts(retained)
                        && retained.captureRole == exemplarKind.rawValue
                        && retained.captureRef != lead.sourceCaptureRef,
                    "exemplar capture changed the URL scan lead, role, or completion"
                )
                result = retained
                self.progress = nil
            } catch {
                errorText = H1GuidedFinishFailure.message(
                    for: error, capture: "\(exemplarName.capitalized) capture"
                )
            }
        }
    }

    private func cancelCapture() {
        guard let progress, !isBusy else { return }
        isBusy = true
        errorText = nil
        Task { @MainActor in
            defer { isBusy = false }
            do {
                cancellationResult = try await FoundryAPIClient.shared.cancelH1GuidedCapture(
                    sessionRef: progress.sessionRef
                )
                self.progress = nil
                cancelFailed = false
            } catch {
                cancelFailed = true
                errorText = "Capture cancel failed: \(error.localizedDescription). Server cancellation and owned cleanup are unverified. You may abandon this UI session locally after reviewing that obligation."
            }
        }
    }

    private func startExemplar() {
        guard let result, exemplarProgress == nil, !isBusy,
              !executionEnvelopeId.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        else { return }
        isBusy = true
        errorText = nil
        Task { @MainActor in
            defer { isBusy = false }
            do {
                let started = try await FoundryAPIClient.shared.startH1DerivedExemplar(
                    envelopeId: executionEnvelopeId.trimmingCharacters(in: .whitespacesAndNewlines),
                    exemplarCaptureEnvelopeId: envelopeId.trimmingCharacters(in: .whitespacesAndNewlines),
                    programHandle: programHandle.trimmingCharacters(in: .whitespacesAndNewlines),
                    identityURL: identityURL.trimmingCharacters(in: .whitespacesAndNewlines),
                    captureRef: result.captureRef,
                    candidateId: result.candidateId,
                    ownerPersonaId: ownerPersonaId.trimmingCharacters(in: .whitespacesAndNewlines),
                    memberPersonaId: memberPersonaId.trimmingCharacters(in: .whitespacesAndNewlines),
                    exemplarKind: exemplarKind,
                    originalScanLead: lead.originalScanLead
                )
                exemplarProgress = started
                try requireLeadBinding(
                    lead.accepts(started)
                        && acceptsExemplarCompletion(
                            secure: started.secureCompletionRef,
                            vulnerable: started.vulnerableCompletionRef,
                            expected: result.guidedCompletionRef
                        ),
                    "exemplar start changed the URL scan lead or completion"
                )
                exemplarCancelFailed = false
            } catch {
                errorText = "Exemplar start failed: \(error.localizedDescription). The synthetic resource still requires owner cleanup if this review stops."
            }
        }
    }

    private func observeExemplarPhase() {
        guard let exemplarProgress, exemplarProgress.phaseIndex < exemplarPhaseCount,
              !isBusy else { return }
        isBusy = true
        errorText = nil
        Task { @MainActor in
            defer { isBusy = false }
            do {
                let observed = try await FoundryAPIClient.shared.observeH1DerivedExemplarPhase(
                    sessionRef: exemplarProgress.sessionRef,
                    phaseIndex: exemplarProgress.phaseIndex,
                    dwellSeconds: Double(dwellSeconds)
                )
                try requireLeadBinding(
                    lead.accepts(observed)
                        && observed.sessionRef == exemplarProgress.sessionRef
                        && acceptsExemplarCompletion(
                            secure: observed.secureCompletionRef,
                            vulnerable: observed.vulnerableCompletionRef,
                            expected: result?.guidedCompletionRef
                        ),
                    "exemplar phase changed the URL scan lead or completion"
                )
                self.exemplarProgress = observed
                exemplarCancelFailed = false
            } catch {
                errorText = "Lifecycle observation failed: \(error.localizedDescription). This phase may be consumed. Cancel the exemplar if possible and verify owner cleanup; do not repeat the action in this session."
            }
        }
    }

    private func cancelExemplar() {
        guard let exemplarProgress, !isBusy else { return }
        isBusy = true
        errorText = nil
        Task { @MainActor in
            defer { isBusy = false }
            do {
                _ = try await FoundryAPIClient.shared.cancelH1DerivedExemplar(
                    sessionRef: exemplarProgress.sessionRef
                )
                self.exemplarProgress = nil
                exemplarCanceled = true
                exemplarCancelFailed = false
            } catch {
                exemplarCancelFailed = true
                errorText = "Exemplar cancellation failed: \(error.localizedDescription). Server closure and owned-resource retirement are unverified."
            }
        }
    }

    private func startFreshCapture() {
        guard exemplarProgress?.phaseIndex == exemplarPhaseCount,
              freshProgress == nil, freshResult == nil, !freshCanceled, !isBusy
        else { return }
        isBusy = true
        errorText = nil
        Task { @MainActor in
            defer { isBusy = false }
            do {
                let started = try await FoundryAPIClient.shared.startH1GuidedCapture(
                    envelopeId: executionEnvelopeId.trimmingCharacters(in: .whitespacesAndNewlines),
                    programHandle: programHandle.trimmingCharacters(in: .whitespacesAndNewlines),
                    identityURL: identityURL.trimmingCharacters(in: .whitespacesAndNewlines),
                    ownerPersonaId: ownerPersonaId.trimmingCharacters(in: .whitespacesAndNewlines),
                    memberPersonaId: memberPersonaId.trimmingCharacters(in: .whitespacesAndNewlines),
                    captureRole: .freshForExperiment,
                    originalScanLead: lead.originalScanLead
                )
                freshProgress = started
                try requireLeadBinding(
                    lead.accepts(started)
                        && started.captureRole == H1GuidedCaptureRole.freshForExperiment.rawValue,
                    "fresh capture start changed the URL scan lead"
                )
                freshCancelFailed = false
            } catch {
                errorText = "Fresh capture start failed: \(error.localizedDescription). The existing exemplar remains subject to its session deadline and owner cleanup obligation."
            }
        }
    }

    private func observeFreshPhase() {
        guard let freshProgress, freshProgress.phaseIndex < 3, !isBusy else { return }
        isBusy = true
        errorText = nil
        Task { @MainActor in
            defer { isBusy = false }
            do {
                let observed = try await FoundryAPIClient.shared.observeH1GuidedCapturePhase(
                    sessionRef: freshProgress.sessionRef,
                    phaseIndex: freshProgress.phaseIndex,
                    dwellSeconds: Double(dwellSeconds)
                )
                try requireLeadBinding(
                    lead.accepts(observed)
                        && observed.sessionRef == freshProgress.sessionRef
                        && observed.captureRole == H1GuidedCaptureRole.freshForExperiment.rawValue,
                    "fresh capture phase changed the URL scan lead"
                )
                self.freshProgress = observed
                freshCancelFailed = false
            } catch {
                errorText = "Fresh observation failed: \(error.localizedDescription). The phase may be consumed. Cancel this fresh session if possible and verify owner cleanup."
            }
        }
    }

    private func finishFreshCapture() {
        guard let freshProgress, freshProgress.phaseIndex == 3,
              !freshFinishAttempted, !isBusy else { return }
        freshFinishAttempted = true
        isBusy = true
        errorText = nil
        Task { @MainActor in
            defer { isBusy = false }
            do {
                let retained = try await FoundryAPIClient.shared.finishH1GuidedCapture(
                    sessionRef: freshProgress.sessionRef
                )
                try requireLeadBinding(
                    lead.accepts(retained)
                        && retained.captureRole == H1GuidedCaptureRole.freshForExperiment.rawValue
                        && retained.captureRef != result?.captureRef,
                    "fresh capture changed the URL scan lead or completion"
                )
                freshResult = retained
                self.freshProgress = nil
            } catch {
                errorText = H1GuidedFinishFailure.message(for: error, capture: "Fresh capture")
            }
        }
    }

    private func cancelFreshCapture() {
        guard let freshProgress, !isBusy else { return }
        isBusy = true
        errorText = nil
        Task { @MainActor in
            defer { isBusy = false }
            do {
                _ = try await FoundryAPIClient.shared.cancelH1GuidedCapture(
                    sessionRef: freshProgress.sessionRef
                )
                self.freshProgress = nil
                freshCanceled = true
                freshCancelFailed = false
            } catch {
                freshCancelFailed = true
                errorText = "Fresh cancellation failed: \(error.localizedDescription). Server closure and target cleanup remain unverified."
            }
        }
    }

    private func finishExemplar() {
        guard let exemplarProgress, exemplarProgress.phaseIndex == exemplarPhaseCount,
              let freshResult, !proposalAttempted, !isBusy
        else { return }
        let selection: [String: Any]
        do {
            selection = try H1ExemplarSelection.validatedObject(from: selectionJSON)
        } catch {
            errorText = "Selection is incomplete: \(error.localizedDescription)"
            return
        }
        proposalAttempted = true
        isBusy = true
        errorText = nil
        Task { @MainActor in
            defer { isBusy = false }
            do {
                let proposed = try await FoundryAPIClient.shared.finishH1DerivedExemplar(
                    sessionRef: exemplarProgress.sessionRef,
                    freshCaptureRef: freshResult.captureRef,
                    freshCandidateId: freshResult.candidateId,
                    selection: selection
                )
                try requireLeadBinding(
                    lead.accepts(proposed)
                        && proposed.captureRef == freshResult.captureRef
                        && proposed.candidateId == freshResult.candidateId
                        && acceptsExemplarProposal(proposed)
                        && proposed.freshCompletionRef == freshResult.guidedCompletionRef,
                    "profile proposal changed the URL scan lead or guided completions"
                )
                proposal = proposed
                self.exemplarProgress = nil
            } catch {
                if case FoundryAPIError.httpError(let code, let body) = error,
                   code == 409,
                   let data = body.data(using: .utf8),
                   let payload = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
                   let detail = payload["detail"] as? String,
                   detail.hasPrefix("exemplar_") {
                    // The compiler declined this selection before its one-shot
                    // identity check. A corrected operator submission is possible.
                    proposalAttempted = false
                }
                errorText = terminalFinishMessage(error)
            }
        }
    }

    private func terminalFinishMessage(_ error: Error) -> String {
        if case FoundryAPIError.httpError(_, let body) = error,
           let data = body.data(using: .utf8),
           let payload = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
           let detail = payload["detail"] as? [String: Any],
           detail["status"] as? String == "terminal_finish_refused" {
            let reason = detail["reason"] as? String ?? "unknown"
            let owner = detail["owner_persona_id"] as? String ?? "the owner account"
            let capture = detail["fresh_capture_ref"] as? String ?? "the fresh capture"
            return "Proposal failed after its one-shot finish began (\(reason)). Do not retry this session. Fresh capture \(capture) may still represent an owned resource. Use \(owner) to retire it and independently verify retirement; no proposal or cleanup was verified."
        }
        return "Proposal finish failed: \(error.localizedDescription). The request outcome may be uncertain. Do not retry automatically. Verify the fresh owned resource with the owner account and cancel this session if possible."
    }

    private func releaseReviewedProfile() {
        guard let proposal, reviewedProfile == nil, !isBusy else { return }
        let reviewedId = reviewedEnvelopeId.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !reviewedId.isEmpty else { return }
        isBusy = true
        errorText = nil
        Task { @MainActor in
            defer { isBusy = false }
            do {
                let released = try await FoundryAPIClient.shared.releaseH1DerivedReviewedProfile(
                    proposalRef: proposal.proposal.proposalRef,
                    reviewedProfileEnvelopeId: reviewedId
                )
                guard released.proposalRef == proposal.proposal.proposalRef,
                      released.profileRef == proposal.profileRef,
                      released.captureRef == proposal.captureRef,
                      released.candidateId == proposal.candidateId,
                      released.reviewedProfileEnvelopeId == reviewedId,
                      lead.accepts(released),
                      released.exemplarKind == proposal.exemplarKind,
                      released.secureCompletionRef == proposal.secureCompletionRef,
                      released.vulnerableCompletionRef == proposal.vulnerableCompletionRef,
                      released.exemplarCleanupProofRef == proposal.exemplarCleanupProofRef,
                      released.freshCompletionRef == proposal.freshCompletionRef,
                      released.privateProfile != nil,
                      let freshResult,
                      let binding = H1ReviewedExperimentBinding(
                          lead: lead,
                          programHandle: programHandle,
                          identityURL: identityURL,
                          captureEnvelopeId: executionEnvelopeId,
                          ownerPersonaId: ownerPersonaId,
                          memberPersonaId: memberPersonaId,
                          freshCapture: freshResult,
                          reviewedProfile: released,
                          exemplarKind: exemplarKind
                      ) else {
                    continuityRefused = true
                    throw FoundryAPIError.decodingFailed("reviewed profile binding changed")
                }
                experimentBinding = binding
                reviewedProfile = released
            } catch {
                errorText = "Reviewed profile release failed: \(error.localizedDescription). No experiment was started. The fresh owned resource still needs cleanup if abandoned."
            }
        }
    }

    private func runH1Experiment() {
        guard let binding = experimentBinding,
              let reviewedProfile,
              binding.requestBody(for: reviewedProfile) != nil,
              !experimentAttempted, !isBusy else { return }
        experimentAttempted = true
        isBusy = true
        errorText = nil
        reportLookupError = nil
        Task { @MainActor in
            defer { isBusy = false }
            do {
                let result = try await FoundryAPIClient.shared
                    .runH1ReviewedDerivedArtifactExperiment(
                        binding: binding, reviewedProfile: reviewedProfile
                    )
                experimentResult = result
                try requireLeadBinding(
                    lead.accepts(result.originalScanLead,
                                 manifestDigest: result.leadManifestDigest)
                        && result.scanOutcomeBinding?.isValidForScanLead == true,
                    "experiment response changed the URL scan lead or omitted its outcome binding"
                )
                if result.scanOutcomeBinding?.state == "blocked" {
                    return
                }
                if result.receiptId?.isEmpty != false {
                    reportLookupError = "The experiment response did not include a receipt ID. Inspect the server receipt and owned resource before treating this run as complete."
                    return
                }
                if result.scanOutcomeBinding?.state == "bound" {
                    await fetchH1Report(sessionId: lead.sourceScanId)
                }
            } catch {
                errorText = "H1 experiment request failed: \(error.localizedDescription). The target action outcome may be uncertain. Do not retry automatically; inspect the fresh owned resource and verify owner cleanup."
            }
        }
    }

    private func retryH1Report(sessionId: String) {
        guard experimentResult?.scanOutcomeBinding?.state == "bound",
              lead.sourceScanId == sessionId,
              experimentReport == nil, !isBusy else { return }
        isBusy = true
        reportLookupError = nil
        Task { @MainActor in
            defer { isBusy = false }
            await fetchH1Report(sessionId: sessionId)
        }
    }

    private func fetchH1Report(sessionId: String) async {
        do {
            let report = try await SentinelAPIClient().fetchBountyReport(
                sessionId: sessionId, minSeverity: "LOW",
                format: "markdown", platform: "hackerone"
            )
            guard report.sessionId == sessionId else {
                throw FoundryAPIError.decodingFailed("H1 report session changed")
            }
            experimentReport = report
        } catch {
            reportLookupError = "URL scan report retrieval failed for \(sessionId): \(error.localizedDescription). The experiment receipt remains available."
        }
    }

    private func abandonProposal() {
        guard let proposal, abandonedProposal == nil, !isBusy else { return }
        isBusy = true
        errorText = nil
        Task { @MainActor in
            defer { isBusy = false }
            do {
                abandonedProposal = try await FoundryAPIClient.shared.abandonH1DerivedProposal(
                    proposalRef: proposal.proposal.proposalRef,
                    profileRef: proposal.profileRef,
                    captureRef: proposal.captureRef,
                    candidateId: proposal.candidateId
                )
                abandonFailed = false
            } catch {
                abandonFailed = true
                errorText = "Proposal abandonment failed: \(error.localizedDescription). Server closure, profile revocation, and fresh-object retirement remain unverified."
            }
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
    @Binding var behavioralPhaseOnly: Bool
    @Binding var behavioralEnvelopeId: String
    @Binding var selectedBehavioralEnvelope: FoundryAuthorizationEnvelope?
    @Binding var h1ScopeReviewEnvelopeId: String
    @Binding var crossPrincipalElectionEnvelopeId: String
    @Binding var signupExecutionEnvelopeId: String
    @Binding var behavioralSourcePersonaId: String
    @Binding var behavioralPeerPersonaId: String
    @Binding var behavioralPeerTargetURL: String
    @Binding var behavioralRoleMonotonicityJSON: String

    /// Which tab is visible inside the popover
    @State private var tab: Int = 0
    /// Ephemeral text for the new-rule input field
    @State private var newRuleText: String = ""
    
    // Foundry integration
    @State private var availablePersonas: [FoundryPersona] = []
    @State private var availableEnvelopes: [FoundryAuthorizationEnvelope] = []
    @State private var availableRecipes: [FoundryRecipeSummary] = []
    @State private var isFetchingPersonas = false
    @State private var isFetchingBehavioralOptions = false
    @State private var isFetchingH1Envelopes = false
    @State private var h1EnvelopesError: String?
    @State private var behavioralOptionsError: String?
    @State private var showAddPersona = false
    /// Same storage keys as ScanControlView so the chosen header is sent.
    @AppStorage("h1_research_handle") private var researchHandle: String = ""
    @AppStorage("h1_research_header_name") private var researchHeaderName = "X-HackerOne-Research"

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
                    behavioralPhaseOnly = false
                    behavioralEnvelopeId = ""
                    selectedBehavioralEnvelope = nil
                    h1ScopeReviewEnvelopeId = ""
                    crossPrincipalElectionEnvelopeId = ""
                    signupExecutionEnvelopeId = ""
                    behavioralSourcePersonaId = ""
                    behavioralPeerPersonaId = ""
                    behavioralPeerTargetURL = ""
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
    private static let valOwnedCleanupWorkflow = "val_owned_capture_cleanup"

    private var requiredBehavioralWorkflows: [String] {
        switch behavioralProfileMode {
        case .h1DopplerShare, .valS26Race:
            return AccountlessScanSelection.requiredWorkflows(for: behavioralProfileMode)
        case .anonymousPassive:
            return [Self.passiveVisibilityWorkflow]
        case .roleMonotonicity:
            return [
                Self.controlledBehavioralWorkflow,
                Self.roleMonotonicityWorkflow,
            ]
        case .h1DerivedArtifactCapture:
            return [Self.controlledBehavioralWorkflow]
        case .pairedPersona:
            return [Self.controlledBehavioralWorkflow]
        }
    }

    private var eligibleBehavioralEnvelopes: [FoundryAuthorizationEnvelope] {
        availableEnvelopes.filter { envelope in
            if behavioralProfileMode.isBoundedAccountless {
                return AccountlessScanSelection.profile(
                    mode: behavioralProfileMode, target: scanTarget,
                    handle: appState.bountyHandle.trimmingCharacters(
                        in: .whitespacesAndNewlines
                    ),
                    hasBountyJSON: !appState.bountyJSONConfig.trimmingCharacters(
                        in: .whitespacesAndNewlines
                    ).isEmpty,
                    manualScope: AccountlessScanSelection.manualRules(appState.scopeRules),
                    envelope: envelope,
                    identityHeaderName: researchHandle.trimmingCharacters(
                        in: .whitespacesAndNewlines
                    ).isEmpty ? nil : researchHeaderName
                ) != nil
            }
            return envelope.isApproved
                && !envelope.isExpired
                && envelope.authorizes(urlOrOrigin: scanTarget)
                && (behavioralProfileMode != .h1DerivedArtifactCapture
                    || envelope.targetHandle == appState.bountyHandle.trimmingCharacters(in: .whitespacesAndNewlines))
                && requiredBehavioralWorkflows.allSatisfy {
                    envelope.permits(workflow: $0)
                }
        }
    }

    private var h1ProgramHandle: String? {
        let entered = appState.bountyHandle.trimmingCharacters(in: .whitespacesAndNewlines)
        if !entered.isEmpty { return entered }
        guard let data = appState.bountyJSONConfig.data(using: .utf8),
              let scope = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let handle = scope["handle"] as? String else {
            return nil
        }
        let normalized = handle.trimmingCharacters(in: .whitespacesAndNewlines)
        return normalized.isEmpty ? nil : normalized
    }

    private var eligibleH1ReviewEnvelopes: [FoundryAuthorizationEnvelope] {
        guard let handle = h1ProgramHandle else { return [] }
        return availableEnvelopes.filter { envelope in
            envelope.isApproved && !envelope.isExpired
                && envelope.targetHandle == handle
                && envelope.authorizes(urlOrOrigin: scanTarget)
        }
    }

    private var eligibleCrossPrincipalEnvelopes: [FoundryAuthorizationEnvelope] {
        guard let handle = h1ProgramHandle else { return [] }
        return availableEnvelopes.filter {
            CrossPrincipalScanEnvelopeSelection.admitsElection(
                $0, target: scanTarget, handle: handle
            )
        }
    }

    private var selectedCrossPrincipalEnvelope: FoundryAuthorizationEnvelope? {
        eligibleCrossPrincipalEnvelopes.first {
            $0.envelopeId == crossPrincipalElectionEnvelopeId
        }
    }

    private var selectedSignupRecipe: FoundryRecipeSummary? {
        guard let election = selectedCrossPrincipalEnvelope,
              let origin = CrossPrincipalScanEnvelopeSelection.targetOrigin(scanTarget),
              let recipeId = election.signupRecipeIdsByOrigin?[origin] else {
            return nil
        }
        return availableRecipes.first { $0.recipeId == recipeId }
    }

    private var selectedElectionNeedsSignup: Bool {
        guard let election = selectedCrossPrincipalEnvelope,
              let selected = CrossPrincipalScanEnvelopeSelection.selectedSignupPersonaIds(
                election: election, target: scanTarget
              ) else { return false }
        return !selected.isEmpty
    }

    private var eligibleSignupExecutionEnvelopes: [FoundryAuthorizationEnvelope] {
        guard let election = selectedCrossPrincipalEnvelope,
              let handle = h1ProgramHandle else { return [] }
        return availableEnvelopes.filter {
            CrossPrincipalScanEnvelopeSelection.admitsSignupExecution(
                $0, election: election, recipe: selectedSignupRecipe,
                target: scanTarget, handle: handle
            )
        }
    }

    private func revalidateH1ReviewSelection() {
        if !h1ScopeReviewEnvelopeId.isEmpty
            && !eligibleH1ReviewEnvelopes.contains(where: {
                $0.envelopeId == h1ScopeReviewEnvelopeId
            }) {
            h1ScopeReviewEnvelopeId = ""
        }
        if !crossPrincipalElectionEnvelopeId.isEmpty
            && selectedCrossPrincipalEnvelope == nil {
            crossPrincipalElectionEnvelopeId = ""
        }
        if !signupExecutionEnvelopeId.isEmpty
            && !eligibleSignupExecutionEnvelopes.contains(where: {
                $0.envelopeId == signupExecutionEnvelopeId
            }) {
            signupExecutionEnvelopeId = ""
        }
    }

    private func fetchH1ReviewEnvelopes() {
        isFetchingH1Envelopes = true
        h1EnvelopesError = nil
        Task {
            do {
                let envelopes = try await FoundryAPIClient.shared.listAuthorizationEnvelopes()
                let recipes = (try? await FoundryAPIClient.shared.listRecipes()) ?? []
                await MainActor.run {
                    availableEnvelopes = envelopes
                    availableRecipes = recipes
                    isFetchingH1Envelopes = false
                    revalidateH1ReviewSelection()
                }
            } catch {
                await MainActor.run {
                    h1EnvelopesError = error.localizedDescription
                    isFetchingH1Envelopes = false
                }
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
        if behavioralProfileMode.isBoundedAccountless &&
            !AccountlessScanSelection.configurationValid(
                mode: behavioralProfileMode, target: scanTarget,
                handle: appState.bountyHandle.trimmingCharacters(
                    in: .whitespacesAndNewlines
                ),
                hasBountyJSON: !appState.bountyJSONConfig.trimmingCharacters(
                    in: .whitespacesAndNewlines
                ).isEmpty,
                manualScope: AccountlessScanSelection.manualRules(appState.scopeRules),
                identityHeaderName: researchHandle.trimmingCharacters(
                    in: .whitespacesAndNewlines
                ).isEmpty ? nil : researchHeaderName
            ) {
            switch behavioralProfileMode {
            case .h1DopplerShare:
                return "Use Target https://share.doppler.com/, HackerOne handle doppler, and no extra scope rules or only https://share.doppler.com. Clear normalized HackerOne JSON; select X-HackerOne-Research if an attribution handle is set."
            case .valS26Race:
                return "Use Target https://app.sentinel-lab.test:8443/api/public-one-use, no HackerOne handle or JSON, and no extra scope rules or only the VAL origin."
            default:
                return nil
            }
        }
        if eligibleBehavioralEnvelopes.isEmpty {
            return "No approved envelope authorizes this target and behavioral workflow."
        }
        if behavioralEnvelopeId.isEmpty {
            return "Select an approved authorization envelope."
        }
        if behavioralProfileMode.isBoundedAccountless {
            return nil
        }
        if behavioralProfileMode == .anonymousPassive {
            return nil
        }
        if behavioralProfileMode == .h1DerivedArtifactCapture,
           appState.bountyHandle.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            return "Enter a current HackerOne program handle for artifact discovery."
        }
        if behavioralSourcePersonaId.isEmpty || behavioralPeerPersonaId.isEmpty {
            return "Select both the source and peer research personas."
        }
        if behavioralSourcePersonaId == behavioralPeerPersonaId {
            return "Source and peer must be distinct research personas."
        }
        if behavioralProfileMode == .h1DerivedArtifactCapture,
           let envelope = eligibleBehavioralEnvelopes.first(where: {
               $0.envelopeId == behavioralEnvelopeId
           }),
           (!envelope.bindsH1CapturePersona(behavioralSourcePersonaId, at: scanTarget)
            || !envelope.bindsH1CapturePersona(behavioralPeerPersonaId, at: scanTarget)) {
            return "The H1 capture envelope must bind both accounts and their exact signup recipes, if used, to this origin."
        }
        if behavioralProfileMode == .h1DerivedArtifactCapture,
           let envelope = eligibleBehavioralEnvelopes.first(where: {
               $0.envelopeId == behavioralEnvelopeId
           }) {
            let peerURL = behavioralPeerTargetURL.trimmingCharacters(
                in: .whitespacesAndNewlines
            )
            let handle = appState.bountyHandle.trimmingCharacters(
                in: .whitespacesAndNewlines
            )
            if !H1CaptureScanSelection.admits(
                envelope: envelope, envelopeId: behavioralEnvelopeId,
                target: scanTarget, handle: handle,
                sourcePersonaId: behavioralSourcePersonaId,
                peerPersonaId: behavioralPeerPersonaId, peerTargetURL: peerURL
            ) {
                return "The source target and peer URL must match the exact account URLs signed in this H1 envelope."
            }
        }
        if behavioralProfileMode == .pairedPersona,
           let envelope = eligibleBehavioralEnvelopes.first(where: {
               $0.envelopeId == behavioralEnvelopeId
           }),
           envelope.permits(workflow: Self.valOwnedCleanupWorkflow),
           (!envelope.bindsProvisionedPersona(
               behavioralSourcePersonaId, at: scanTarget
           ) || !envelope.bindsProvisionedPersona(
               behavioralPeerPersonaId, at: scanTarget
           )) {
            return "The VAL cleanup envelope must bind both personas to this exact origin."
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
            .pickerStyle(.menu)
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

            if behavioralProfileMode != .anonymousPassive
                && !behavioralProfileMode.isBoundedAccountless {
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
                if behavioralProfileMode == .h1DerivedArtifactCapture {
                    TextField(
                        "Peer owned page URL (leave blank for a shared target URL)",
                        text: $behavioralPeerTargetURL
                    )
                    .textFieldStyle(.roundedBorder)
                    .disabled(!behavioralEnabled)
                    Text("For different owned pages, enter the exact peer URL signed with these two personas in the Foundry envelope. The main Target field is the source URL.")
                        .font(.caption2)
                        .foregroundColor(.secondary)
                }
            } else if behavioralProfileMode == .anonymousPassive {
                Label(
                    "No persona or authenticated session will be used. The backend permits only bounded same-origin GET requests.",
                    systemImage: "eye"
                )
                .font(.caption2)
                .foregroundColor(.secondary)
            } else {
                Label(
                    "Uses one signed envelope and bounded accountless HTTP requests. No personas, ordinary tools, or native browser window are started by this profile.",
                    systemImage: "link"
                )
                .font(.caption2)
                .foregroundColor(.secondary)
            }

            if behavioralProfileMode == .pairedPersona {
                Toggle(
                    "Stop after the paired proof and render any verified finding",
                    isOn: $behavioralPhaseOnly
                )
                .disabled(!behavioralEnabled)
                Text("Runs the authorized paired proof without starting ordinary scan tools. The report is available in Reports after the scan completes.")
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
        .onChange(of: behavioralEnvelopeId) { _, _ in
            revalidateBehavioralSelection()
        }
    }

    private var behavioralProfileDescription: String {
        switch behavioralProfileMode {
        case .h1DopplerShare:
            return "Creates one owned, one-view Doppler Share and measures one paired first read under current HackerOne scope."
        case .valS26Race:
            return "Measures the paired one-use read on the owned VAL lab, then retires its synthetic artifact."
        case .anonymousPassive:
            return "Observes already-public same-origin pages without authentication, adaptive execution, or ordinary scan tools."
        case .roleMonotonicity:
            return "Runs the bounded role and membership lifecycle through exact retained native sessions, then stops before ordinary scan tools."
        case .h1DerivedArtifactCapture:
            return "Captures two H1 account views and returns private artifact lineage leads. Signup accounts require exact verified recipe and native session bindings. It stops before an active proof or report."
        case .pairedPersona:
            return "Runs the authorized paired-persona behavioral phase before ordinary scan tools."
        }
    }

    private var behavioralReadyDescription: String {
        switch behavioralProfileMode {
        case .h1DopplerShare:
            return "Ready for one bounded Share create and paired read. A denial or abort is not a finding; cleanup is unverified."
        case .valS26Race:
            return "Ready for the owned lab paired read under its exact origin scope and five-request budget."
        case .anonymousPassive:
            return "Ready. The backend will revalidate the origin, passive workflow, scope, and 15-request zero-mutation budget before traffic."
        case .roleMonotonicity:
            return "Ready. The backend will revalidate both workflows, exact sessions, role actions, receipts, budgets, and cleanup before traffic."
        case .h1DerivedArtifactCapture:
            return "Ready. The backend will recheck H1 scope, both account bindings, native capture, and the one-use witness receipt before traffic."
        case .pairedPersona:
            return "Ready. The backend will still revalidate origin, workflows, personas, policy, and budgets before traffic."
        }
    }

    private var behavioralAuthorityDescription: String {
        switch behavioralProfileMode {
        case .h1DopplerShare:
            return "The backend rechecks the signed workflows, exact Share scope, current HackerOne policy, and each request. A double read remains a candidate pending independent proof."
        case .valS26Race:
            return "The backend accepts only the owned VAL origin and signed race workflows. Lab observations do not become bounty findings."
        case .anonymousPassive:
            return "This selection does not create authority. It passes only the existing signed envelope; passive observations cannot become adaptive findings or receipts."
        case .roleMonotonicity:
            return "This selection does not create authority or sessions. It binds an existing signed envelope, exact vault identities, and retained native session IDs to the strict backend contract."
        case .h1DerivedArtifactCapture:
            return "This selection uses the signed H1 review and bound accounts for observation only. Leads cannot execute or become findings without a separate reviewed experiment."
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
        selectedBehavioralEnvelope = eligibleBehavioralEnvelopes.first {
            $0.envelopeId == behavioralEnvelopeId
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
        ScrollView {
            VStack(alignment: .leading, spacing: 10) {
            Text("HackerOne Integration")
                .font(.subheadline).bold()
            Text(
                "Enter a program handle to load current HackerOne scope, or paste normalized scope JSON with handle, in_scope, and out_of_scope. Choose one source."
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
            Picker("Attribution header", selection: $researchHeaderName) {
                Text("X-HackerOne-Research").tag("X-HackerOne-Research")
                Text("X-Bug-Bounty").tag("X-Bug-Bounty")
            }
            .pickerStyle(.menu)
            Text("Choose the header required by the program's reviewed instructions. The research handle is sent on bounty requests and saved for later scans.")
                .font(.caption2)
                .foregroundColor(.secondary)
                .fixedSize(horizontal: false, vertical: true)

            HStack {
                Picker("Scope review", selection: $h1ScopeReviewEnvelopeId) {
                    Text("No review envelope").tag("")
                    ForEach(eligibleH1ReviewEnvelopes) { envelope in
                        Text("\(envelope.targetHandle) · \(envelope.envelopeId.prefix(8))")
                            .tag(envelope.envelopeId)
                    }
                }
                .pickerStyle(.menu)
                .disabled(behavioralEnabled || !crossPrincipalElectionEnvelopeId.isEmpty)
                Button(action: { fetchH1ReviewEnvelopes() }) {
                    if isFetchingH1Envelopes {
                        ProgressView().controlSize(.small)
                    } else {
                        Image(systemName: "arrow.triangle.2.circlepath")
                    }
                }
                .buttonStyle(.plain)
                .help("Refresh approved authorization envelopes")
            }
            Text("Review the current program policy and scope in Foundry. Include the exact h1_review_sha256 marker shown by the backend for a program handle, or h1_scope_sha256 for normalized JSON, in the approved envelope's authorization basis. Behavioral scans and cross-principal election use their selected envelopes.")
                .font(.caption2)
                .foregroundColor(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            if let h1EnvelopesError {
                Text(h1EnvelopesError).font(.caption2).foregroundColor(.orange)
            }

            Divider()
            Text("Cross-principal account election")
                .font(.subheadline).bold()
            Picker("Election envelope", selection: $crossPrincipalElectionEnvelopeId) {
                Text("No cross-principal election").tag("")
                ForEach(eligibleCrossPrincipalEnvelopes) { envelope in
                    Text("\(envelope.targetHandle) · \(envelope.envelopeId.prefix(8))")
                        .tag(envelope.envelopeId)
                }
            }
            .pickerStyle(.menu)
            .disabled(scanMode != .bugBounty || behavioralEnabled)
            .onChange(of: crossPrincipalElectionEnvelopeId) { _, selected in
                if !selected.isEmpty { h1ScopeReviewEnvelopeId = "" }
                signupExecutionEnvelopeId = ""
            }

            if selectedElectionNeedsSignup {
                Picker("Signup execution", selection: $signupExecutionEnvelopeId) {
                    Text("Select a separate envelope").tag("")
                    ForEach(eligibleSignupExecutionEnvelopes) { envelope in
                        Text("\(envelope.targetHandle) · \(envelope.envelopeId.prefix(8))")
                            .tag(envelope.envelopeId)
                    }
                }
                .pickerStyle(.menu)
                .disabled(behavioralEnabled)
                if signupExecutionEnvelopeId.isEmpty {
                    Label(
                        selectedSignupRecipe == nil
                            ? "The signed signup recipe is unavailable in Foundry. Refresh the envelope list."
                            : "Select a distinct approved signup execution envelope for the elected accounts.",
                        systemImage: "exclamationmark.triangle.fill"
                    )
                    .font(.caption2)
                    .foregroundColor(.orange)
                }
            }
            Text("The election envelope selects owned accounts for a native witness. When signup is selected, its separate execution envelope must bind the same recipe and account IDs. The backend rechecks both approvals and current HackerOne scope before traffic.")
                .font(.caption2)
                .foregroundColor(.secondary)
                .fixedSize(horizontal: false, vertical: true)

            Text("Or paste normalized scope JSON:")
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

            }
            .padding()
        }
        .onAppear {
            if availableEnvelopes.isEmpty { fetchH1ReviewEnvelopes() }
            else { revalidateH1ReviewSelection() }
        }
        .onChange(of: scanTarget) { _, _ in revalidateH1ReviewSelection() }
        .onChange(of: appState.bountyHandle) { _, _ in revalidateH1ReviewSelection() }
        .onChange(of: appState.bountyJSONConfig) { _, _ in revalidateH1ReviewSelection() }
        .onChange(of: h1ScopeReviewEnvelopeId) { _, selected in
            if !selected.isEmpty {
                crossPrincipalElectionEnvelopeId = ""
                signupExecutionEnvelopeId = ""
            }
        }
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
    @EnvironmentObject var appState: HelixAppState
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

                Button("Open in Verify") {
                    appState.openFindingInVerify(finding.id)
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .disabled(appState.apiResults?.canonicalRevision == nil)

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
