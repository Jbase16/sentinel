//
//  VerifyConsoleView.swift
//  SentinelForgeUI — Phase 5-VC4
//
//  The operator-facing surface for the Verify Console. Three panels:
//    * Top — scope banner (read-only allowlist + Add-Scope button) +
//            finding context (vuln class, payload, target URL).
//    * Left — request builder (method, URL, headers, body) with a
//            big Send button. Errors (notably 403 out-of-scope) get
//            an inline banner with a one-click "Add to scope" CTA.
//    * Right — transcript of captured exchanges. Each row has a
//            checkbox so the operator can select which exchanges
//            retain as receipt-bound candidate evidence. The Promote
//            button replaces the active selection set and renders the
//            deterministic SubmissionCandidate draft.
//
//  The Verify Console deliberately doesn't try to replace the
//  long-running-tool TerminalView — they coexist. Verify Console is
//  for SURGICAL HTTP probes against a confirmed finding; TerminalView
//  is for streaming output of nuclei/nmap/etc.
//

import SwiftUI

public struct VerifyConsoleView: View {
    @StateObject private var vm = VerifyConsoleViewModel()
    private let request: VerifyFindingRequest?
    private let onOpenReport: ((VerifyPromoteResult) -> Void)?

    public init() {
        request = nil
        onOpenReport = nil
    }

    init(request: VerifyFindingRequest?, onOpenReport: ((VerifyPromoteResult) -> Void)? = nil) {
        self.request = request
        self.onOpenReport = onOpenReport
    }

    public var body: some View {
        VStack(spacing: 0) {
            topBar
            scopeBar

            Divider()

            HStack(spacing: 0) {
                requestBuilderPane
                    .frame(width: 360)
                    .background(Color.black.opacity(0.25))

                Divider()

                transcriptPane
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            }
        }
        .foregroundColor(.white)
        .onAppear { vm.start() }
        .onDisappear { vm.stop() }
        .task(id: request?.id) {
            if let request {
                await vm.openFinding(canonicalSessionId: request.canonicalSessionId,
                                     findingId: request.findingId,
                                     sourceRevision: request.sourceRevision)
            } else {
                vm.clearSelection()
            }
        }
        .sheet(item: $vm.promoteResult) { result in
            PromoteResultSheet(
                result: result,
                onOpenReport: reportAction(for: result),
                onClose: { vm.promoteResult = nil }
            )
        }
        .alert("Scope violation", isPresented: $vm.scopeAlertVisible) {
            Button("Add to scope") {
                Task { await vm.confirmAddRejectedToScope() }
            }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text(vm.scopeAlertMessage)
        }
    }

    private func reportAction(for result: VerifyPromoteResult) -> ((VerifyPromoteResult) -> Void)? {
        guard let request,
              result.sourceSessionId == request.canonicalSessionId,
              result.findingId == request.findingId,
              result.sourceRevision == request.sourceRevision else { return nil }
        return onOpenReport
    }

    // MARK: top bar

    private var topBar: some View {
        HStack(spacing: 16) {
            Image(systemName: "checkmark.shield.fill")
                .foregroundColor(.cyberCyan)
                .font(.system(size: 16))
            VStack(alignment: .leading, spacing: 2) {
                Text("VERIFY CONSOLE")
                    .font(.system(size: 14, weight: .bold, design: .monospaced))
                    .foregroundColor(.cyberCyan)
                if let f = vm.session?.originalFindingSummary {
                    Text("\(f.vulnClass ?? "?") · \(f.payload ?? "no payload") · conf \(String(format: "%.2f", f.confidence ?? 0))")
                        .font(.system(size: 11, design: .monospaced))
                        .foregroundColor(.white.opacity(0.65))
                } else if vm.session != nil {
                    Text("legacy session (not a Candidate Workbench)")
                        .font(.system(size: 11, design: .monospaced))
                        .foregroundColor(.white.opacity(0.5))
                }
            }
            Spacer()

            Picker("Session", selection: Binding(
                get: { vm.selectedSessionId },
                set: { id in Task { await vm.selectSession(id) } }
            )) {
                Text("Open Candidate Workbench…").tag(String?.none)
                ForEach(vm.sessions) { s in
                    Text("\(s.findingId ?? "legacy") · \(s.targetUrl)")
                        .tag(s.sessionId as String?)
                }
            }
            .pickerStyle(.menu)
            .frame(maxWidth: 360)

            if vm.isOpening { ProgressView().controlSize(.small) }
            Button("View Candidate Report") {
                Task { await vm.loadCandidate() }
            }
            .disabled(vm.session?.canonicalSessionId == nil || vm.isOpening || vm.isLoadingCandidate || vm.isPromoting || vm.isSending)

            Button { Task { await vm.openNewSessionSheet() } } label: {
                Image(systemName: "plus.circle.fill")
            }
            .buttonStyle(.plain)
            .help("Open a canonical session/finding Candidate Workbench")
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 10)
        .background(Color.black.opacity(0.4))
    }

    // MARK: scope bar

    private var scopeBar: some View {
        HStack(spacing: 12) {
            Image(systemName: "lock.shield.fill")
                .foregroundColor(.green)
                .font(.system(size: 12))
            Text("SCOPE")
                .font(.system(size: 10, weight: .bold, design: .monospaced))
                .foregroundColor(.white.opacity(0.65))
            if let s = vm.session {
                ForEach(s.allowedOrigins, id: \.self) { origin in
                    Text(origin)
                        .font(.system(size: 11, design: .monospaced))
                        .foregroundColor(.green)
                        .padding(.horizontal, 6)
                        .padding(.vertical, 2)
                        .background(Color.green.opacity(0.12))
                        .cornerRadius(4)
                }
            } else {
                Text("(no session)")
                    .font(.system(size: 11, design: .monospaced))
                    .foregroundColor(.white.opacity(0.4))
            }
            Spacer()
            Button {
                Task { await vm.openAddScopeSheet() }
            } label: {
                Label("Add origin", systemImage: "plus.rectangle")
                    .font(.system(size: 11, design: .monospaced))
            }
            .buttonStyle(.bordered)
            .controlSize(.small)
            .disabled(vm.session == nil)
            .help("Explicitly extend scope to another origin (the only way to grow it)")
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 8)
    }

    // MARK: request builder

    private var requestBuilderPane: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("REQUEST")
                .font(.system(size: 11, weight: .bold, design: .monospaced))
                .foregroundColor(.white.opacity(0.65))
                .padding(.top, 12)
                .padding(.horizontal, 16)

            HStack(spacing: 8) {
                Picker("Method", selection: $vm.requestMethod) {
                    ForEach(["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"], id: \.self) { Text($0) }
                }
                .pickerStyle(.menu)
                .frame(width: 100)
                TextField("URL (e.g. https://target/api/users/2)", text: $vm.requestURL)
                    .textFieldStyle(.roundedBorder)
                    .font(.system(size: 12, design: .monospaced))
            }
            .padding(.horizontal, 16)

            VStack(alignment: .leading, spacing: 4) {
                Text("HEADERS (one per line: Name: Value)")
                    .font(.system(size: 10, design: .monospaced))
                    .foregroundColor(.white.opacity(0.5))
                TextEditor(text: $vm.requestHeadersRaw)
                    .font(.system(size: 12, design: .monospaced))
                    .frame(minHeight: 70, maxHeight: 100)
                    .border(Color.white.opacity(0.15))
            }
            .padding(.horizontal, 16)

            VStack(alignment: .leading, spacing: 4) {
                Text("BODY (raw)")
                    .font(.system(size: 10, design: .monospaced))
                    .foregroundColor(.white.opacity(0.5))
                TextEditor(text: $vm.requestBody)
                    .font(.system(size: 12, design: .monospaced))
                    .frame(minHeight: 80, maxHeight: 150)
                    .border(Color.white.opacity(0.15))
            }
            .padding(.horizontal, 16)

            HStack {
                if vm.isSending {
                    ProgressView().controlSize(.small)
                    Text("sending…").font(.system(size: 11, design: .monospaced)).foregroundColor(.white.opacity(0.65))
                }
                Spacer()
                Button {
                    Task { await vm.sendRequest() }
                } label: {
                    Label("Send", systemImage: "paperplane.fill")
                }
                .buttonStyle(.borderedProminent)
                .tint(.green)
                .disabled(vm.session == nil || vm.requestURL.isEmpty || vm.isSending || vm.isPromoting)
            }
            .padding(.horizontal, 16)

            if let err = vm.errorMessage {
                Text(err)
                    .font(.system(size: 11, design: .monospaced))
                    .foregroundColor(.red)
                    .padding(.horizontal, 16)
                    .padding(.bottom, 8)
            }

            Spacer()
        }
    }

    // MARK: transcript

    private var transcriptPane: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack {
                Text("TRANSCRIPT")
                    .font(.system(size: 11, weight: .bold, design: .monospaced))
                    .foregroundColor(.white.opacity(0.65))
                Text("\(vm.session?.transcript.count ?? 0) exchange(s)")
                    .font(.system(size: 11, design: .monospaced))
                    .foregroundColor(.white.opacity(0.45))
                Spacer()
                if !vm.selectedExchangeIndices.isEmpty {
                    Text("\(vm.selectedExchangeIndices.count) selected")
                        .font(.system(size: 11, design: .monospaced))
                        .foregroundColor(.cyberCyan)
                }
                Button {
                    Task { await vm.promoteSelected() }
                } label: {
                    Label("Promote to Repro", systemImage: "doc.text.fill")
                }
                .buttonStyle(.borderedProminent)
                .tint(.purple)
                .controlSize(.regular)
                .disabled(vm.selectedExchangeIndices.isEmpty || vm.isOpening || vm.isPromoting || vm.isLoadingCandidate || vm.isSending)
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 10)

            Divider()

            if let s = vm.session, !s.transcript.isEmpty {
                ScrollView {
                    LazyVStack(spacing: 6) {
                        ForEach(Array(s.transcript.enumerated()), id: \.offset) { idx, ex in
                            ExchangeRow(
                                index: idx,
                                exchange: ex,
                                isSelected: vm.selectedExchangeIndices.contains(idx),
                                onToggle: {
                                    if vm.selectedExchangeIndices.contains(idx) {
                                        vm.selectedExchangeIndices.remove(idx)
                                    } else {
                                        vm.selectedExchangeIndices.insert(idx)
                                    }
                                }
                            )
                        }
                    }
                    .padding(16)
                }
            } else {
                VStack(spacing: 8) {
                    Image(systemName: "tray")
                        .font(.system(size: 32))
                        .foregroundColor(.white.opacity(0.2))
                    Text(vm.candidate == nil ? "No exchanges yet" : "Retained proof available")
                        .font(.system(size: 13, design: .monospaced))
                        .foregroundColor(.white.opacity(0.45))
                    Text(vm.candidate == nil
                         ? "Build a request on the left and hit Send. Out-of-scope URLs are rejected before any I/O."
                         : "Use View Candidate Report to read the retained proof. No new request is needed.")
                        .font(.system(size: 11))
                        .foregroundColor(.white.opacity(0.35))
                        .multilineTextAlignment(.center)
                        .padding(.horizontal, 24)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            }
        }
    }
}


// MARK: - View model

@MainActor
final class VerifyConsoleViewModel: ObservableObject {
    @Published var sessions: [VerifySessionSummary] = []
    @Published private(set) var selectedSessionId: String? = nil
    @Published var session: VerifySession?

    @Published var requestMethod: String = "GET"
    @Published var requestURL: String = ""
    @Published var requestHeadersRaw: String = ""
    @Published var requestBody: String = ""

    @Published var selectedExchangeIndices: Set<Int> = []
    @Published var isSending: Bool = false
    @Published var errorMessage: String?

    @Published var promoteResult: VerifyPromoteResult?
    @Published private(set) var candidate: VerifyPromoteResult?
    @Published private(set) var isOpening = false
    @Published private(set) var isLoadingCandidate = false
    @Published private(set) var isPromoting = false

    @Published var scopeAlertVisible: Bool = false
    @Published var scopeAlertMessage: String = ""
    private var pendingScopeURL: String?

    private struct FindingBinding {
        let canonicalSessionId: String
        let findingId: String
        let sourceRevision: String?
    }

    private let client: VerifyAPIClient
    private var pollTask: Task<Void, Never>?
    private var binding: FindingBinding?
    private var contextGeneration: UInt = 0
    private var refreshGeneration: UInt = 0
    private var candidateGeneration: UInt = 0

    init(client: VerifyAPIClient = .shared) {
        self.client = client
    }

    func start() {
        guard pollTask == nil else { return }
        pollTask = Task { [weak self] in
            while !Task.isCancelled {
                await self?.refresh()
                try? await Task.sleep(nanoseconds: 3_000_000_000)
            }
        }
    }

    func stop() {
        pollTask?.cancel()
        pollTask = nil
        contextGeneration &+= 1
        isOpening = false
        isLoadingCandidate = false
        isSending = false
        isPromoting = false
    }

    func clearSelection() {
        contextGeneration &+= 1
        binding = nil
        selectedSessionId = nil
        session = nil
        requestMethod = "GET"
        requestURL = ""
        requestHeadersRaw = ""
        requestBody = ""
        selectedExchangeIndices = []
        candidate = nil
        promoteResult = nil
        pendingScopeURL = nil
        scopeAlertVisible = false
        scopeAlertMessage = ""
        errorMessage = nil
        isOpening = false
        isLoadingCandidate = false
        isSending = false
        isPromoting = false
    }

    private func isCurrent(_ generation: UInt, sessionId: String? = nil) -> Bool {
        !Task.isCancelled && generation == contextGeneration
            && (sessionId == nil || sessionId == selectedSessionId)
    }

    private func validate(_ value: VerifySession, id: String, workbenchId: String?) throws {
        guard value.sessionId == id, value.workbenchId == workbenchId else {
            throw VerifyAPIError.decodingFailed("The server returned a different workbench.")
        }
        if let binding {
            guard value.canonicalSessionId == binding.canonicalSessionId,
                  value.findingId == binding.findingId,
                  value.workbenchId == id else {
                throw VerifyAPIError.decodingFailed("The workbench does not belong to the selected finding and scan.")
            }
        }
    }

    func openFinding(canonicalSessionId: String, findingId: String, sourceRevision: String? = nil) async {
        clearSelection()
        guard !canonicalSessionId.isEmpty, !findingId.isEmpty,
              sourceRevision == nil || sourceRevision?.isEmpty == false else {
            errorMessage = "Choose a finding from a current scan to open its workbench."
            return
        }
        binding = FindingBinding(canonicalSessionId: canonicalSessionId, findingId: findingId,
                                 sourceRevision: sourceRevision)
        let generation = contextGeneration
        isOpening = true
        defer { if generation == contextGeneration { isOpening = false } }
        do {
            let listed = try await client.listSessions()
            guard isCurrent(generation) else { return }
            sessions = listed
            let matching = listed.filter {
                $0.canonicalSessionId == canonicalSessionId && $0.findingId == findingId
            }
            guard matching.count <= 1 else {
                throw VerifyAPIError.decodingFailed("More than one workbench matched this finding.")
            }
            let id: String
            let workbenchId: String
            if let existing = matching.first {
                guard let existingWorkbench = existing.workbenchId,
                      existingWorkbench == existing.sessionId else {
                    throw VerifyAPIError.decodingFailed("The existing workbench binding is incomplete.")
                }
                id = existing.sessionId
                workbenchId = existingWorkbench
            } else {
                let created = try await client.createSession(
                    canonicalSessionId: canonicalSessionId, findingId: findingId
                )
                guard isCurrent(generation) else { return }
                guard created.canonicalSessionId == canonicalSessionId,
                      created.findingId == findingId,
                      created.sessionId == created.workbenchId,
                      !created.sourceRevision.isEmpty,
                      sourceRevision == nil || created.sourceRevision == sourceRevision else {
                    throw VerifyAPIError.decodingFailed("The finding changed before its workbench opened. Refresh scan results.")
                }
                id = created.sessionId
                workbenchId = created.workbenchId
            }
            let opened = try await client.getSession(id)
            guard isCurrent(generation) else { return }
            try validate(opened, id: id, workbenchId: workbenchId)
            selectedSessionId = id
            session = opened
            requestURL = opened.targetUrl
            if !sessions.contains(where: { $0.sessionId == id }) {
                sessions.append(VerifySessionSummary(
                    sessionId: opened.sessionId, canonicalSessionId: opened.canonicalSessionId,
                    workbenchId: opened.workbenchId, findingId: opened.findingId,
                    targetUrl: opened.targetUrl, allowedOrigins: opened.allowedOrigins,
                    personaName: opened.personaName, hasPersonaAuth: opened.hasPersonaAuth,
                    transcriptLength: opened.transcriptLength, createdAt: opened.createdAt,
                    lastActivityAt: opened.lastActivityAt
                ))
            }
            isOpening = false
            await loadCandidate(present: false)
        } catch {
            guard isCurrent(generation) else { return }
            errorMessage = "Open workbench: \(error.localizedDescription)"
        }
    }

    func selectSession(_ id: String?) async {
        let summary = sessions.first { $0.sessionId == id }
        clearSelection()
        guard let id, let summary else { return }
        if let canonical = summary.canonicalSessionId, let finding = summary.findingId {
            await openFinding(canonicalSessionId: canonical, findingId: finding)
            return
        }
        let generation = contextGeneration
        do {
            let selected = try await client.getSession(id)
            guard isCurrent(generation) else { return }
            try validate(selected, id: id, workbenchId: summary.workbenchId)
            selectedSessionId = id
            session = selected
            requestURL = selected.targetUrl
        } catch {
            guard isCurrent(generation) else { return }
            errorMessage = "Open session: \(error.localizedDescription)"
        }
    }

    func refresh() async {
        guard !isOpening else { return }
        let generation = contextGeneration
        let id = selectedSessionId
        let workbenchId = binding == nil ? session?.workbenchId : selectedSessionId
        refreshGeneration &+= 1
        let request = refreshGeneration
        do {
            let listed = try await client.listSessions()
            guard isCurrent(generation), request == refreshGeneration, id == selectedSessionId else { return }
            sessions = listed
            if let id {
                let refreshed = try await client.getSession(id)
                guard isCurrent(generation, sessionId: id), request == refreshGeneration else { return }
                try validate(refreshed, id: id, workbenchId: workbenchId)
                session = refreshed
            }
        } catch {
            guard isCurrent(generation), request == refreshGeneration, id == selectedSessionId else { return }
            session = nil
            candidateGeneration &+= 1
            isLoadingCandidate = false
            candidate = nil
            promoteResult = nil
            errorMessage = "Refresh: \(error.localizedDescription)"
        }
    }

    private func acceptCandidate(_ result: VerifyPromoteResult, for selected: VerifySession) throws {
        guard let binding,
              result.sourceSessionId == binding.canonicalSessionId,
              result.findingId == binding.findingId,
              result.workbenchId == selected.workbenchId,
              result.workbenchId == selected.sessionId,
              !result.sourceRevision.isEmpty,
              binding.sourceRevision == nil || result.sourceRevision == binding.sourceRevision,
              !result.candidateDigest.isEmpty, !result.renderDigest.isEmpty,
              !result.lineageDigest.isEmpty, !result.submissionMarkdown.isEmpty,
              result.entryCount == result.entries.count,
              (result.reproductionKind == "replayable_recipe" && result.replayable
                && !result.entries.isEmpty && result.attestation == nil)
                || (result.reproductionKind == "evidence_attestation" && !result.replayable
                    && result.entries.isEmpty && result.attestation != nil) else {
            throw VerifyAPIError.decodingFailed("Candidate binding or evidence changed. Refresh the finding before opening its report.")
        }
        candidate = result
    }

    func loadCandidate(present: Bool = true) async {
        guard let id = selectedSessionId, let selected = session, binding != nil,
              selected.sessionId == id, !isOpening, !isPromoting, !isSending else { return }
        let generation = contextGeneration
        candidateGeneration &+= 1
        let request = candidateGeneration
        isLoadingCandidate = true
        candidate = nil
        promoteResult = nil
        defer { if generation == contextGeneration, request == candidateGeneration { isLoadingCandidate = false } }
        do {
            let result = try await client.getCandidate(sessionId: id)
            guard isCurrent(generation, sessionId: id), request == candidateGeneration,
                  session?.sessionId == id else { return }
            try acceptCandidate(result, for: selected)
            errorMessage = nil
            if present { promoteResult = result }
        } catch {
            guard isCurrent(generation, sessionId: id), request == candidateGeneration else { return }
            errorMessage = "Candidate unavailable: \(error.localizedDescription)"
        }
    }

    // MARK: actions

    func openNewSessionSheet() async {
        // The clipboard accepts two identifiers separated by whitespace:
        // canonical_session_id then finding_id. Target-only sessions are
        // intentionally unavailable.
        let pasteboard = NSPasteboard.general
        let raw = pasteboard.string(forType: .string) ?? ""
        let identifiers = raw.split(whereSeparator: { $0.isWhitespace }).map(String.init)
        guard identifiers.count == 2 else {
            errorMessage = "Copy the canonical session ID and finding ID (separated by whitespace) to open a Candidate Workbench."
            return
        }
        await openFinding(canonicalSessionId: identifiers[0], findingId: identifiers[1])
    }

    func openAddScopeSheet() async {
        // Quick path: pull from clipboard. Same operator-habit hook.
        let raw = NSPasteboard.general.string(forType: .string) ?? ""
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, let id = selectedSessionId else { return }
        let generation = contextGeneration
        do {
            let r = try await client.addScope(sessionId: id, urlOrOrigin: trimmed)
            guard isCurrent(generation, sessionId: id) else { return }
            if r.added {
                await refresh()
                guard isCurrent(generation, sessionId: id) else { return }
                errorMessage = "Scope expanded: \(r.allowedOrigins.joined(separator: ", "))"
            } else {
                errorMessage = "Already in scope."
            }
        } catch {
            guard isCurrent(generation, sessionId: id) else { return }
            errorMessage = "Add scope: \(error.localizedDescription)"
        }
    }

    func confirmAddRejectedToScope() async {
        guard let url = pendingScopeURL, let id = selectedSessionId else { return }
        let generation = contextGeneration
        do {
            _ = try await client.addScope(sessionId: id, urlOrOrigin: url)
            guard isCurrent(generation, sessionId: id) else { return }
            await refresh()
            guard isCurrent(generation, sessionId: id) else { return }
            pendingScopeURL = nil
            // Retry the request now that scope includes it.
            await sendRequest()
        } catch {
            guard isCurrent(generation, sessionId: id) else { return }
            errorMessage = "Add scope: \(error.localizedDescription)"
        }
    }

    func sendRequest() async {
        guard let id = selectedSessionId, session?.sessionId == id,
              !requestURL.isEmpty, !isSending, !isOpening, !isPromoting else { return }
        let generation = contextGeneration
        candidateGeneration &+= 1
        isLoadingCandidate = false
        candidate = nil
        promoteResult = nil
        isSending = true
        defer { if generation == contextGeneration { isSending = false } }
        errorMessage = nil
        let headers = parseHeaders(requestHeadersRaw)
        let bodyArg = requestBody.isEmpty ? nil : requestBody
        do {
            _ = try await client.sendExchange(
                sessionId: id,
                method: requestMethod,
                url: requestURL,
                headers: headers,
                body: bodyArg
            )
            guard isCurrent(generation, sessionId: id) else { return }
            await refresh()
        } catch let e as VerifyAPIError {
            guard isCurrent(generation, sessionId: id) else { return }
            switch e {
            case .httpError(403, _, let badURL?, let origins?):
                // Out-of-scope: prompt operator to add and retry.
                pendingScopeURL = badURL
                scopeAlertMessage = "URL `\(badURL)` is not in scope. Current allowlist: \(origins.joined(separator: ", "))"
                scopeAlertVisible = true
            default:
                errorMessage = e.localizedDescription
            }
        } catch {
            guard isCurrent(generation, sessionId: id) else { return }
            errorMessage = "Send: \(error.localizedDescription)"
        }
    }

    func promoteSelected() async {
        guard
            let id = selectedSessionId,
            let session,
            session.sessionId == id,
            !selectedExchangeIndices.isEmpty, !isPromoting, !isOpening, !isLoadingCandidate, !isSending
        else { return }
        guard session.availableProofBindings.count == 1,
              let binding = session.availableProofBindings.first else {
            errorMessage = "Promotion requires exactly one unambiguous active proof binding for this finding."
            return
        }
        let indices = Array(selectedExchangeIndices).sorted()
        let generation = contextGeneration
        candidateGeneration &+= 1
        let request = candidateGeneration
        isPromoting = true
        candidate = nil
        promoteResult = nil
        defer { if generation == contextGeneration { isPromoting = false } }
        do {
            let result = try await client.promote(
                sessionId: id,
                exchangeIndices: indices,
                evidenceBindings: indices.map { ($0, binding) }
            )
            guard isCurrent(generation, sessionId: id), request == candidateGeneration else { return }
            try acceptCandidate(result, for: session)
            promoteResult = result
        } catch {
            guard isCurrent(generation, sessionId: id), request == candidateGeneration else { return }
            errorMessage = "Promote: \(error.localizedDescription)"
        }
    }

    private func parseHeaders(_ raw: String) -> [String: String] {
        var out: [String: String] = [:]
        for line in raw.split(separator: "\n") {
            let parts = line.split(separator: ":", maxSplits: 1, omittingEmptySubsequences: false)
            guard parts.count == 2 else { continue }
            let k = parts[0].trimmingCharacters(in: .whitespaces)
            let v = parts[1].trimmingCharacters(in: .whitespaces)
            if !k.isEmpty { out[k] = v }
        }
        return out
    }
}


// MARK: - ExchangeRow

private struct ExchangeRow: View {
    let index: Int
    let exchange: VerifyExchange
    let isSelected: Bool
    let onToggle: () -> Void

    @State private var expanded: Bool = false

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 10) {
                Button(action: onToggle) {
                    Image(systemName: isSelected ? "checkmark.square.fill" : "square")
                        .foregroundColor(isSelected ? .cyberCyan : .white.opacity(0.4))
                        .font(.system(size: 14))
                }.buttonStyle(.plain)

                Text("[\(index)]")
                    .font(.system(size: 10, design: .monospaced))
                    .foregroundColor(.white.opacity(0.5))

                Text(exchange.method)
                    .font(.system(size: 11, weight: .bold, design: .monospaced))
                    .foregroundColor(.cyberCyan)
                    .frame(width: 50, alignment: .leading)

                Text(exchange.url)
                    .font(.system(size: 12, design: .monospaced))
                    .foregroundColor(.white.opacity(0.9))
                    .lineLimit(1)

                Spacer()

                statusPill(exchange.responseStatus)

                Button { withAnimation(.easeInOut(duration: 0.15)) { expanded.toggle() } } label: {
                    Image(systemName: expanded ? "chevron.up" : "chevron.down")
                        .foregroundColor(.white.opacity(0.5))
                }.buttonStyle(.plain)
            }

            if expanded {
                VStack(alignment: .leading, spacing: 6) {
                    if !exchange.requestBody.isEmpty {
                        Text("Request body")
                            .font(.system(size: 10, weight: .bold, design: .monospaced))
                            .foregroundColor(.white.opacity(0.55))
                        Text(exchange.requestBody)
                            .font(.system(size: 11, design: .monospaced))
                            .foregroundColor(.white.opacity(0.85))
                            .padding(8)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .background(Color.black.opacity(0.4))
                            .cornerRadius(4)
                    }
                    Text("Response body (HTTP \(exchange.responseStatus), \(Int(exchange.responseElapsedMs))ms)")
                        .font(.system(size: 10, weight: .bold, design: .monospaced))
                        .foregroundColor(.white.opacity(0.55))
                    Text(exchange.responseBody.isEmpty ? "(empty)" : exchange.responseBody)
                        .font(.system(size: 11, design: .monospaced))
                        .foregroundColor(.white.opacity(0.85))
                        .padding(8)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(Color.black.opacity(0.4))
                        .cornerRadius(4)
                }
                .padding(.leading, 32)
            }
        }
        .padding(.vertical, 8)
        .padding(.horizontal, 12)
        .background(
            isSelected
                ? Color.cyberBlue.opacity(0.18)
                : Color.white.opacity(0.04)
        )
        .cornerRadius(6)
    }

    private func statusPill(_ status: Int) -> some View {
        let color: Color = {
            switch status {
            case 0:        return .red
            case 200..<300: return .green
            case 300..<400: return .yellow
            case 400..<500: return .orange
            case 500..<600: return .red
            default:       return .gray
            }
        }()
        return Text("\(status)")
            .font(.system(size: 11, weight: .bold, design: .monospaced))
            .foregroundColor(color)
            .padding(.horizontal, 6)
            .padding(.vertical, 2)
            .background(color.opacity(0.15))
            .cornerRadius(4)
    }
}


// MARK: - Promote sheet

private struct PromoteResultSheet: View {
    let result: VerifyPromoteResult
    let onOpenReport: ((VerifyPromoteResult) -> Void)?
    let onClose: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Candidate Report")
                        .font(.system(size: 18, weight: .bold, design: .monospaced))
                        .foregroundColor(.cyberCyan)
                    Text("\(result.replayable ? "Request recipe" : "Evidence attestation") · target \(result.targetUrl)")
                        .font(.system(size: 12, design: .monospaced))
                        .foregroundColor(.white.opacity(0.65))
                }
                Spacer()
                Button("Copy Report") {
                    NSPasteboard.general.clearContents()
                    NSPasteboard.general.setString(result.submissionMarkdown, forType: .string)
                }
                if let onOpenReport {
                    Button("Open in Report Composer") {
                        onOpenReport(result)
                        onClose()
                    }
                }
                Button("Close") { onClose() }
            }
            .padding()

            Divider()

            if !result.placeholderLegend.isEmpty {
                VStack(alignment: .leading, spacing: 4) {
                    Text("Substitute before running:")
                        .font(.system(size: 10, weight: .bold, design: .monospaced))
                        .foregroundColor(.white.opacity(0.65))
                    ForEach(result.placeholderLegend.sorted(by: { $0.key < $1.key }), id: \.key) { kv in
                        Text("  \(kv.key) = \(kv.value)")
                            .font(.system(size: 11, design: .monospaced))
                            .foregroundColor(.white.opacity(0.85))
                    }
                }
                .padding()
                .background(Color.yellow.opacity(0.08))
            }

            ScrollView {
                LazyVStack(alignment: .leading, spacing: 12) {
                    if !result.replayable {
                        Text("This candidate records observed evidence. It does not contain a replayable request recipe.")
                            .font(.caption)
                            .foregroundColor(.white.opacity(0.7))
                    }
                    Text(result.submissionMarkdown)
                        .font(.system(size: 12, design: .monospaced))
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                    if !result.entries.isEmpty { Divider() }
                    ForEach(result.entries) { entry in
                        VStack(alignment: .leading, spacing: 8) {
                            Text("\(entry.index). \(entry.prose)")
                                .font(.system(size: 13, design: .monospaced))
                                .foregroundColor(.white)
                            Text(entry.curl)
                                .font(.system(size: 11, design: .monospaced))
                                .foregroundColor(.green.opacity(0.85))
                                .padding(8)
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .background(Color.black.opacity(0.45))
                                .cornerRadius(4)
                            if entry.responseStatus > 0 {
                                Text("Response (HTTP \(entry.responseStatus))")
                                    .font(.system(size: 10, weight: .bold, design: .monospaced))
                                    .foregroundColor(.white.opacity(0.5))
                                Text(entry.responseExcerpt)
                                    .font(.system(size: 11, design: .monospaced))
                                    .foregroundColor(.white.opacity(0.85))
                                    .padding(8)
                                    .frame(maxWidth: .infinity, alignment: .leading)
                                    .background(Color.black.opacity(0.4))
                                    .cornerRadius(4)
                            }
                        }
                        .padding(12)
                        .background(Color.white.opacity(0.04))
                        .cornerRadius(6)
                    }
                }
                .padding(16)
            }
        }
        .frame(minWidth: 800, minHeight: 600)
        .background(Color(red: 0.05, green: 0.05, blue: 0.08))
        .foregroundColor(.white)
    }
}
