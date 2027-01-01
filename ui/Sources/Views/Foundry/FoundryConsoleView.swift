//
//  FoundryConsoleView.swift
//  SentinelForgeUI — Phase 7-PF10
//
//  The operator-facing surface for the Persona Foundry. The hero of
//  this view is the CHALLENGE HANDOFF strip at the top: when a signup
//  hits an anti-bot wall, a "Sentinel needs you" card appears with the
//  page screenshot, the prompt, and a one-click resolve. That single
//  click is the whole innovation — the human spends one second on the
//  rare-but-hard step instead of thirty minutes on the whole signup.
//
//  Layout:
//    * Top — challenge handoff cards (only shown when challenges are
//            pending). The "Sentinel needs you" surface.
//    * Below — three panels:
//        - Account Plan (enter target + vuln classes → topology)
//        - Personas + Recipes (what's in the vault / recipe store)
//        - Signup Jobs (running / completed)
//
//  Polls /challenges + /signup every 2s while visible so the handoff
//  surfaces fast (a human solving a CAPTCHA won't notice a 2s delay).
//

import SwiftUI

public struct FoundryConsoleView: View {
    @StateObject private var vm = FoundryConsoleViewModel()
    @State private var showAddPersona = false
    @State private var showAddEnvelope = false
    @State private var showRecordRecipe = false
    @State private var showAuthorH1Recipe = false
    @State private var showH1ProvisionedLogin = false
    @State private var reviewedSignupRecipe: FoundryRecipeSummary?

    public init() {}

    public var body: some View {
        VStack(spacing: 0) {
            header

            // The hero: pending challenges. Only appears when there's a
            // handoff waiting.
            if !vm.challenges.isEmpty {
                challengeStrip
                    .transition(.move(edge: .top).combined(with: .opacity))
            }

            Divider()

            HStack(spacing: 0) {
                planPane
                    .frame(width: 340)
                    .background(Color.black.opacity(0.25))
                Divider()
                vaultPane
                    .frame(maxWidth: .infinity)
            }
        }
        .foregroundColor(.white)
        .onAppear { vm.start() }
        .onDisappear { vm.stop() }
        .sheet(isPresented: $showAddPersona) {
            AddPersonaSheet(onSaved: { Task { await vm.refresh() } })
        }
        .sheet(isPresented: $showAddEnvelope) {
            AddAuthorizationEnvelopeSheet(
                personas: vm.personas,
                recipes: vm.recipes,
                onSave: { draft in
                    try await vm.createEnvelope(draft)
                }
            )
        }
        .sheet(isPresented: $showRecordRecipe) {
            RecordRecipeSheet(
                isRecording: $vm.isRecording,
                personas: vm.personas,
                envelope: vm.selectedEnvelope,
                onRecord: { handle, name, origin, personaId, variant in
                    Task {
                        await vm.recordRecipe(
                            serviceHandle: handle,
                            name: name,
                            origin: origin,
                            personaId: personaId,
                            visualVariant: variant
                        )
                    }
                }
            )
        }
        .sheet(isPresented: $showAuthorH1Recipe) {
            H1SignupRecipeEditorSheet(envelope: vm.selectedEnvelope) { _ in
                await vm.refresh()
            }
        }
        .sheet(isPresented: $showH1ProvisionedLogin) {
            H1ProvisionedLoginSheet(personas: vm.personas)
        }
        .sheet(item: $vm.inspectedRecipe) { recipe in
            RecipeDetailSheet(recipe: recipe)
        }
        .sheet(item: $reviewedSignupRecipe) { recipe in
            H1SignupEnvelopeSheet(recipe: recipe, personas: vm.personas) { envelope in
                await vm.refresh()
                vm.selectedEnvelopeId = envelope.envelopeId
            }
        }
    }

    // MARK: header

    private var header: some View {
        HStack(spacing: 14) {
            Image(systemName: "person.badge.key.fill")
                .foregroundColor(.cyberCyan)
                .font(.system(size: 16))
            Text("PERSONA FOUNDRY")
                .font(.system(size: 14, weight: .bold, design: .monospaced))
                .foregroundColor(.cyberCyan)
            if !vm.challenges.isEmpty {
                Text("· \(vm.challenges.count) handoff(s) waiting")
                    .font(.system(size: 12, weight: .bold, design: .monospaced))
                    .foregroundColor(.orange)
            }
            Spacer()
            Button { Task { await vm.refresh() } } label: {
                Image(systemName: "arrow.clockwise")
            }.buttonStyle(.plain)
            if let err = vm.errorMessage {
                Text(err).font(.system(size: 11, design: .monospaced)).foregroundColor(.red)
            }
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 10)
        .background(Color.black.opacity(0.4))
    }

    // MARK: challenge strip (the hero)

    private var challengeStrip: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("🔔 SENTINEL NEEDS YOU")
                .font(.system(size: 12, weight: .black, design: .monospaced))
                .foregroundColor(.orange)
                .padding(.horizontal, 16)
                .padding(.top, 10)
            ScrollView(.horizontal, showsIndicators: false) {
                HStack(spacing: 12) {
                    ForEach(vm.challenges) { ch in
                        ChallengeCard(
                            challenge: ch,
                            onResolve: { value in
                                Task {
                                    await vm.resolve(
                                        ch,
                                        resolved: true,
                                        extractedValue: value
                                    )
                                }
                            },
                            onDecline: { Task { await vm.resolve(ch, resolved: false) } }
                        )
                    }
                }
                .padding(.horizontal, 16)
                .padding(.bottom, 12)
            }
        }
        .background(Color.orange.opacity(0.08))
    }

    // MARK: plan pane

    private var planPane: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("ACCOUNT PLAN")
                .font(.system(size: 11, weight: .bold, design: .monospaced))
                .foregroundColor(.white.opacity(0.65))
                .padding(.top, 12).padding(.horizontal, 16)

            VStack(alignment: .leading, spacing: 8) {
                TextField("target handle (e.g. airtable)", text: $vm.planTarget)
                    .textFieldStyle(.roundedBorder)
                    .font(.system(size: 12, design: .monospaced))
                Text("Vuln classes to test (toggle):")
                    .font(.system(size: 10, design: .monospaced))
                    .foregroundColor(.white.opacity(0.5))
                ForEach(vm.availableVulnClasses, id: \.self) { vc in
                    Toggle(isOn: vm.vulnBinding(vc)) {
                        Text(vc).font(.system(size: 11, design: .monospaced))
                    }
                    .toggleStyle(.checkbox)
                }
                Button { Task { await vm.computePlan() } } label: {
                    Label("Compute Plan", systemImage: "rectangle.3.group")
                }
                .buttonStyle(.borderedProminent)
                .tint(.purple)
                .disabled(vm.planTarget.isEmpty || vm.selectedVulnClasses.isEmpty)
            }
            .padding(.horizontal, 16)

            if let plan = vm.plan {
                Divider()
                ScrollView {
                    VStack(alignment: .leading, spacing: 8) {
                        Text(plan.summary)
                            .font(.system(size: 12, design: .monospaced))
                            .foregroundColor(.cyberCyan)
                            .fixedSize(horizontal: false, vertical: true)
                        ForEach(plan.accounts) { acct in
                            VStack(alignment: .leading, spacing: 3) {
                                Text("\(acct.label) — \(acct.role)")
                                    .font(.system(size: 12, weight: .bold, design: .monospaced))
                                Text("tenant: \(acct.tenantGroup)")
                                    .font(.system(size: 10, design: .monospaced))
                                    .foregroundColor(.white.opacity(0.5))
                                if let fp = acct.fingerprint {
                                    Text("plant: \(fp)")
                                        .font(.system(size: 10, design: .monospaced))
                                        .foregroundColor(.green)
                                }
                                ForEach(acct.setupActions, id: \.self) { a in
                                    Text("• \(a)")
                                        .font(.system(size: 10))
                                        .foregroundColor(.white.opacity(0.7))
                                        .fixedSize(horizontal: false, vertical: true)
                                }
                            }
                            .padding(8)
                            .background(Color.white.opacity(0.04))
                            .cornerRadius(6)
                        }
                    }
                    .padding(.horizontal, 16)
                }
            }
            Spacer()
        }
    }

    // MARK: vault pane

    private var vaultPane: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack {
                Text("VAULT & JOBS")
                    .font(.system(size: 11, weight: .bold, design: .monospaced))
                    .foregroundColor(.white.opacity(0.65))
                Spacer()
                Button(action: { showAddPersona = true }) {
                    HStack(spacing: 4) {
                        Image(systemName: "person.badge.plus")
                        Text("New Persona")
                    }
                }
                .buttonStyle(.plain)
                .help("Create a new persona in the Foundry vault")
                Button(action: { showAddEnvelope = true }) {
                    HStack(spacing: 4) {
                        Image(systemName: "checkmark.shield")
                        Text("New Envelope")
                    }
                }
                .buttonStyle(.plain)
                .help("Declare the authorization that gates Foundry execution")
                Button(action: { showH1ProvisionedLogin = true }) {
                    Label("H1 Test Login", systemImage: "person.crop.circle.badge.checkmark")
                }
                .buttonStyle(.plain)
                .help("Verify and retain one program-provided HackerOne test account")
            }
            .padding(.horizontal, 16).padding(.vertical, 10)
            Divider()
            ScrollView {
                VStack(alignment: .leading, spacing: 16) {
                    section("AUTHORIZATION (\(vm.envelopes.count))") {
                        if vm.envelopes.isEmpty {
                            emptyHint("Create an authorization envelope before replaying a recipe.")
                        } else {
                            Picker(
                                "Execution envelope",
                                selection: $vm.selectedEnvelopeId
                            ) {
                                Text("Select an envelope").tag("")
                                ForEach(vm.envelopes) { envelope in
                                    Text(vm.envelopeLabel(envelope))
                                        .tag(envelope.envelopeId)
                                }
                            }
                            .pickerStyle(.menu)

                            if let envelope = vm.selectedEnvelope {
                                HStack(spacing: 6) {
                                    Circle()
                                        .fill(envelope.isApproved && !envelope.isExpired ? Color.green : Color.red)
                                        .frame(width: 7, height: 7)
                                    Text(envelope.isApproved && !envelope.isExpired ? "APPROVED" : "NOT EXECUTABLE")
                                        .font(.system(size: 10, weight: .bold, design: .monospaced))
                                    Text(envelope.authorizedOrigins.joined(separator: ", "))
                                        .font(.system(size: 10, design: .monospaced))
                                        .foregroundColor(.white.opacity(0.55))
                                        .lineLimit(1)
                                    Spacer()
                                }
                            }
                        }
                    }
                    section("PERSONAS (\(vm.personas.count))") {
                        ForEach(vm.personas) { p in
                            HStack {
                                Image(systemName: "person.fill").foregroundColor(.cyberCyan)
                                    .font(.system(size: 11))
                                Text(p.label).font(.system(size: 12, design: .monospaced))
                                Text(p.email).font(.system(size: 11, design: .monospaced))
                                    .foregroundColor(.white.opacity(0.55))
                                Spacer()
                            }
                        }
                        if vm.personas.isEmpty { emptyHint("Add a research persona via the API to get started.") }
                    }
                    section("RECIPES (\(vm.recipes.count))") {
                        ForEach(vm.recipes) { r in
                            HStack {
                                Image(systemName: "doc.plaintext").foregroundColor(.white.opacity(0.6))
                                    .font(.system(size: 11))
                                Text("\(r.name) [\(r.serviceHandle)]")
                                    .font(.system(size: 12, design: .monospaced))
                                Text("\(r.stepCount) steps · \(r.challengeCount) walls")
                                    .font(.system(size: 10, design: .monospaced))
                                    .foregroundColor(.white.opacity(0.5))
                                Spacer()
                                Button("Inspect") {
                                    Task { await vm.inspectRecipe(recipeId: r.recipeId) }
                                }
                                .buttonStyle(.bordered).controlSize(.small)
                                if r.h1Reviewable == true {
                                    Button("Review signup") {
                                        reviewedSignupRecipe = r
                                    }
                                    .buttonStyle(.bordered).controlSize(.small)
                                }
                                Menu("Run") {
                                    ForEach(vm.personas, id: \.personaId) { p in
                                        Button(p.label) {
                                            Task {
                                                await vm.startSignup(
                                                    recipe: r,
                                                    personaId: p.personaId
                                                )
                                            }
                                        }
                                        .disabled(
                                            vm.selectedExecutableEnvelope(
                                                for: r, personaId: p.personaId
                                            ) == nil
                                        )
                                    }
                                }
                                .buttonStyle(.bordered).controlSize(.small)
                                .disabled(
                                    vm.personas.isEmpty
                                        || vm.selectedExecutableEnvelope(for: r) == nil
                                )
                                .help(vm.signupRunHelp(for: r))
                                Button(role: .destructive, action: { Task { await vm.deleteRecipe(recipeId: r.recipeId) } }) {
                                    Image(systemName: "trash")
                                }
                                .buttonStyle(.borderless)
                                .foregroundColor(.red.opacity(0.8))
                            }
                        }
                        if vm.recipes.isEmpty { emptyHint("Author an H1 signup recipe or record a non-H1 signup.") }

                        Button(action: { showAuthorH1Recipe = true }) {
                            Label("Author H1 Recipe", systemImage: "square.and.pencil")
                        }
                        .buttonStyle(.plain)
                        .foregroundColor(.cyberCyan)
                        .help("Store a reviewed H1 signup recipe locally; no target request or signup submit.")
                        
                        Button(action: { showRecordRecipe = true }) {
                            HStack(spacing: 4) {
                                Image(systemName: "record.circle")
                                Text(vm.isRecording ? "Recording in progress..." : "Record Recipe")
                            }
                        }
                        .buttonStyle(.plain)
                        .foregroundColor(vm.isRecording ? .red : .cyberCyan)
                        .disabled(
                            vm.isRecording
                                || vm.personas.isEmpty
                                || vm.selectedEnvelope == nil
                                || vm.selectedEnvelopeIsH1
                        )
                        .help(vm.recordRecipeHelp)
                    }
                    section("SIGNUP JOBS (\(vm.jobs.count))") {
                        ForEach(vm.jobs) { j in
                            VStack(alignment: .leading, spacing: 6) {
                                HStack {
                                    jobStatePill(j.state)
                                    Text(j.serviceHandle).font(.system(size: 12, design: .monospaced))
                                    if let e = j.error {
                                        Text(e).font(.system(size: 10, design: .monospaced)).foregroundColor(.red).lineLimit(1)
                                    }
                                    Spacer()
                                }
                                if j.state == "unverified" || j.state == "verified_pending_window" {
                                    SignupVerificationCard(job: j) { await vm.refresh() }
                                } else if j.state == "verified_window_lost" {
                                    Text("Account verified; sign in again in a new native window.")
                                        .font(.system(size: 10, design: .monospaced))
                                        .foregroundColor(.orange)
                                }
                            }
                        }
                        if vm.jobs.isEmpty { emptyHint("No signup jobs yet.") }
                    }
                }
                .padding(16)
            }
        }
    }

    private func section<Content: View>(_ title: String, @ViewBuilder content: () -> Content) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(title)
                .font(.system(size: 10, weight: .bold, design: .monospaced))
                .foregroundColor(.white.opacity(0.5))
            content()
        }
    }

    private func emptyHint(_ s: String) -> some View {
        Text(s).font(.system(size: 11)).foregroundColor(.white.opacity(0.35))
    }

    private func jobStatePill(_ state: String) -> some View {
        let color: Color = {
            switch state {
            case "completed", "verified": return .green
            case "running", "pending": return .cyan
            case "aborted", "unverified", "verified_pending_window", "verified_window_lost": return .yellow
            case "failed": return .red
            default: return .gray
            }
        }()
        return Text(state)
            .font(.system(size: 10, weight: .bold, design: .monospaced))
            .foregroundColor(color)
            .padding(.horizontal, 6).padding(.vertical, 2)
            .background(color.opacity(0.15)).cornerRadius(4)
    }
}

private struct H1SignupRecipeEditorSheet: View {
    @Environment(\.dismiss) private var dismiss
    let envelope: FoundryAuthorizationEnvelope?
    let onSaved: (FoundryAddedRecipe) async -> Void

    @State private var programHandle: String
    @State private var signupURL = ""
    @State private var serviceHandle = ""
    @State private var recipeName = ""
    @State private var stepsJSON = ""
    @State private var review: FoundryH1SignupEntryReview?
    @State private var discoveryExpanded = false
    @State private var resourceReview: FoundryH1ResourceReview?
    @State private var discoveryEntryURL: String
    @State private var discoveryReview: FoundryH1SignupEntryReview?
    @State private var discoveryObservation: FoundryH1SignupEntryObservation?
    @State private var working = false
    @State private var message: String?

    private let client = FoundryAPIClient.shared

    init(
        envelope: FoundryAuthorizationEnvelope?,
        onSaved: @escaping (FoundryAddedRecipe) async -> Void
    ) {
        self.envelope = envelope
        self.onSaved = onSaved
        let h1Basis = envelope?.authorizationBasis.split(separator: " ").contains {
            $0.hasPrefix("h1_active_review_sha256:")
                || $0.hasPrefix("h1_scope_sha256:")
                || $0.hasPrefix("h1_review_sha256:")
        } == true
        _programHandle = State(initialValue: h1Basis ? envelope?.targetHandle ?? "" : "")
        _discoveryEntryURL = State(initialValue:
            envelope?.authorizedOrigins.count == 1 ? (envelope?.authorizedOrigins.first ?? "") + "/" : ""
        )
    }

    private var discoveryInputsMatch: Bool {
        guard let discoveryReview else { return false }
        return programHandle.trimmingCharacters(in: .whitespacesAndNewlines) == discoveryReview.targetHandle
            && discoveryEntryURL.trimmingCharacters(in: .whitespacesAndNewlines) == discoveryReview.targetURL
    }

    private var reviewedInputsMatch: Bool {
        guard let review else { return false }
        return programHandle.trimmingCharacters(in: .whitespacesAndNewlines) == review.targetHandle
            && signupURL.trimmingCharacters(in: .whitespacesAndNewlines) == review.targetURL
    }

    private var draftIssue: String? {
        guard let review, reviewedInputsMatch else {
            return "Review the current H1 scope for this exact signup URL first."
        }
        if !review.permitsRecipeAuthoring {
            return "Observe and review an exact signup link before authoring a recipe."
        }
        if !review.nativeSignupSupported {
            return "This program requires a header on every target request; the native signup transport cannot guarantee it."
        }
        if review.targetOrigin == "https://stage.app.krisp.ai" {
            return "Krisp staging requires its dedicated recipe and signup API review."
        }
        if serviceHandle.range(of: "^[a-z0-9][a-z0-9_-]*$", options: .regularExpression) == nil {
            return "Use a lowercase service handle with letters, numbers, underscores, or hyphens."
        }
        if recipeName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            return "Name the recipe."
        }
        do {
            _ = try FoundryH1RecipeDraft.parseSteps(
                stepsJSON, reviewedURL: review.targetURL, origin: review.targetOrigin
            )
        } catch {
            return error.localizedDescription
        }
        return nil
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("AUTHOR HACKERONE SIGNUP RECIPE")
                .font(.system(size: 14, weight: .bold, design: .monospaced))
                .foregroundColor(.cyberCyan)
            Text("This saves local instructions only. Signup runs after exact recipe review and a separate signed envelope.")
                .foregroundColor(.white.opacity(0.7))
            ScrollView {
                VStack(alignment: .leading, spacing: 10) {
                    HStack {
                        TextField("H1 program handle", text: $programHandle)
                        TextField("Exact in-scope signup URL", text: $signupURL)
                    }
                    .textFieldStyle(.roundedBorder)
                    if let origin = envelope?.authorizedOrigins.first,
                       envelope?.authorizedOrigins.count == 1 {
                        Text("Selected envelope origin: \(origin)")
                            .foregroundColor(.white.opacity(0.5))
                    }
                    Button("Review current H1 scope and researcher identity") {
                        Task { await fetchReview() }
                    }
                    .disabled(working || programHandle.isEmpty || signupURL.isEmpty)
                    discoveryContent

                    if let review, reviewedInputsMatch {
                        Text("Reviewed origin: \(review.targetOrigin)")
                        Text("H1 researcher: \(review.researcherIdentity)")
                        Text("Scope marker: \(review.reviewMarker)").textSelection(.enabled)
                        if !review.nativeSignupSupported {
                            Text("Native signup unavailable under this program's request attribution rule.")
                                .foregroundColor(.orange)
                        }
                        if let programURL = URL(string: "https://hackerone.com/\(review.targetHandle)") {
                            Link("Read program scope and conduct", destination: programURL)
                        }
                    }

                    if let review, reviewedInputsMatch {
                        H1PageResourceReviewSection(
                            programHandle: review.targetHandle, pageURL: review.targetURL,
                            entryReview: review, resourceReview: $resourceReview
                        ).id(review.reviewRef)
                    }

                    HStack {
                        TextField("Service workflow, e.g. program_signup", text: $serviceHandle)
                        TextField("Recipe name", text: $recipeName)
                    }
                    .textFieldStyle(.roundedBorder)
                    Text("Steps JSON: navigate to the reviewed URL, use persona: bindings for owned account fields, and mark exactly one click with account_creation_submit: true. Replace every example selector.")
                        .foregroundColor(.white.opacity(0.7))
                    TextEditor(text: $stepsJSON)
                        .font(.system(size: 11, design: .monospaced))
                        .frame(height: 230)
                        .overlay(RoundedRectangle(cornerRadius: 4).stroke(Color.white.opacity(0.2)))
                    if let issue = draftIssue { Text(issue).foregroundColor(.orange) }
                    if let message { Text(message).foregroundColor(.orange) }
                }
            }
            HStack {
                Button("Cancel") { dismiss() }.disabled(working)
                Spacer()
                Button("Save local recipe") { Task { await save() } }
                    .buttonStyle(.borderedProminent)
                    .disabled(working || draftIssue != nil)
            }
        }
        .font(.system(size: 11, design: .monospaced))
        .padding(20)
        .frame(width: 760, height: 650)
        .interactiveDismissDisabled(working)
    }

    private var discoveryContent: some View {
        DisclosureGroup("Find a signup link on the program's site", isExpanded: $discoveryExpanded) {
            VStack(alignment: .leading, spacing: 8) {
                Text("Use this when the policy does not name a signup URL. Review an in-scope HTTPS origin root or an exact URL documented in the current program policy or eligible asset instructions, then observe its links. This reads at most three pages and creates no account.")
                TextField("In-scope program entry page URL", text: $discoveryEntryURL)
                    .textFieldStyle(.roundedBorder)
                Button("Review program entry page for read-only discovery") {
                    Task { await fetchDiscoveryReview() }
                }
                .disabled(working || programHandle.isEmpty || discoveryEntryURL.isEmpty)
                if let discoveryReview, discoveryInputsMatch {
                    Text("Reviewed entry page: \(discoveryReview.targetURL)").textSelection(.enabled)
                    if let programURL = URL(string: "https://hackerone.com/\(discoveryReview.targetHandle)") {
                        Link("Read program scope and conduct", destination: programURL)
                    }
                    Text("Observe signs a read-only envelope for this exact review and follows only admitted same-origin redirects. The later signup requires a separate reviewed recipe and signed envelope.")
                    Button("Observe signup links") { Task { await observeDiscovery() } }
                        .disabled(working)
                    if let observation = discoveryObservation {
                        Text("\(observation.targetRequestsSent ?? 0) request(s) · \(observation.observationStatus)")
                        if observation.eligibleSignupURLs.isEmpty {
                            Text("No exact signup link was retained. This observation does not authorize an invented signup URL.")
                                .foregroundColor(.orange)
                        } else if let observationRef = observation.observationRef {
                            ForEach(observation.eligibleSignupURLs, id: \.self) { url in
                                Button("Review signup link: \(url)") {
                                    signupURL = url
                                    Task { await fetchReview(sourceObservationRef: observationRef) }
                                }.disabled(working)
                            }
                        }
                    }
                }
            }.padding(.top, 6)
        }
    }

    @MainActor private func fetchDiscoveryReview() async {
        let handle = programHandle.trimmingCharacters(in: .whitespacesAndNewlines)
        let entryURL = discoveryEntryURL.trimmingCharacters(in: .whitespacesAndNewlines)
        working = true
        message = nil
        discoveryReview = nil
        discoveryObservation = nil
        defer { working = false }
        do {
            let result = try await client.reviewH1SignupEntry(
                programHandle: handle, targetURL: entryURL, discoveryOnly: true
            )
            guard programHandle.trimmingCharacters(in: .whitespacesAndNewlines) == handle,
                  discoveryEntryURL.trimmingCharacters(in: .whitespacesAndNewlines) == entryURL,
                  result.targetHandle == handle, result.targetURL == entryURL,
                  result.isDiscoveryOnly,
                  result.reviewMode == "scope_documented_entry_discovery_only"
                    || result.targetURL == result.targetOrigin + "/",
                  result.recipeAuthoringSupported == false, !result.nativeSignupSupported,
                  result.workflow?.isEmpty == false else {
                throw FoundryAPIError.decodingFailed("Entry-page discovery review changed or claimed signup authority")
            }
            discoveryReview = result
        } catch { message = error.localizedDescription }
    }

    @MainActor private func observeDiscovery() async {
        guard let reviewed = discoveryReview, discoveryInputsMatch,
              let workflow = reviewed.workflow else { return }
        working = true
        message = nil
        discoveryObservation = nil
        defer { working = false }
        do {
            let signed = try await client.createAuthorizationEnvelope(
                researcherIdentity: reviewed.researcherIdentity,
                targetHandle: reviewed.targetHandle,
                authorizedOrigins: [reviewed.targetOrigin],
                authorizationBasis: "Reviewed read-only signup-entry discovery \(reviewed.reviewMarker) \(reviewed.reviewRef)",
                allowedWorkflows: [workflow], disclosureAttestation: true,
                maxAccountsPerService: 0, ttlDays: 1
            )
            let observed = try await client.observeH1SignupEntry(
                review: reviewed, envelopeId: signed.envelopeId
            )
            guard discoveryInputsMatch,
                  discoveryReview?.reviewRef == reviewed.reviewRef,
                  observed.reviewRef == reviewed.reviewRef,
                  observed.reviewMode == reviewed.reviewMode,
                  observed.eligibleSignupURLs.isEmpty || observed.observationRef?.isEmpty == false else {
                throw FoundryAPIError.decodingFailed("Signup-link observation changed its reviewed entry page")
            }
            discoveryObservation = observed
        } catch { message = error.localizedDescription }
    }

    @MainActor private func fetchReview(sourceObservationRef: String? = nil) async {
        let handle = programHandle.trimmingCharacters(in: .whitespacesAndNewlines)
        let url = signupURL.trimmingCharacters(in: .whitespacesAndNewlines)
        working = true
        message = nil
        review = nil
        resourceReview = nil
        do {
            let result = try await client.reviewH1SignupEntry(
                programHandle: handle, targetURL: url, sourceObservationRef: sourceObservationRef
            )
            guard programHandle.trimmingCharacters(in: .whitespacesAndNewlines) == handle,
                  signupURL.trimmingCharacters(in: .whitespacesAndNewlines) == url,
                  result.targetHandle == handle,
                  result.targetURL == url, result.permitsRecipeAuthoring,
                  sourceObservationRef == nil || (
                    discoveryInputsMatch && result.reviewMode == "observed_signup_candidate"
                        && result.sourceObservationRef == sourceObservationRef
                        && result.reviewMarker == discoveryReview?.reviewMarker
                        && discoveryObservation?.observationRef == sourceObservationRef
                        && discoveryObservation?.eligibleSignupURLs.contains(url) == true
                  ) else {
                throw FoundryAPIError.decodingFailed("Signup review changed while loading")
            }
            review = result
            if serviceHandle.isEmpty {
                serviceHandle = handle.replacingOccurrences(of: "-", with: "_") + "_signup"
            }
            if recipeName.isEmpty { recipeName = "\(handle) owned-account signup" }
            if stepsJSON.isEmpty {
                let example: [[String: Any]] = [
                    ["kind": "navigate", "label": "Open reviewed signup URL", "url": result.targetURL],
                    ["kind": "fill", "label": "Enter owned H1 alias email",
                     "selector": ["by": "css", "value": "REPLACE_WITH_REVIEWED_SELECTOR"],
                     "value_binding": "persona:email", "semantic_key": "email"],
                    ["kind": "click", "label": "Submit signup",
                     "selector": ["by": "css", "value": "REPLACE_WITH_REVIEWED_SELECTOR"],
                     "metadata": ["account_creation_submit": true]],
                ]
                let data = try JSONSerialization.data(
                    withJSONObject: example, options: [.prettyPrinted, .sortedKeys]
                )
                stepsJSON = String(decoding: data, as: UTF8.self)
            }
        } catch {
            message = error.localizedDescription
        }
        working = false
    }

    @MainActor private func save() async {
        guard let review, reviewedInputsMatch, draftIssue == nil else { return }
        working = true
        message = nil
        do {
            let steps = try FoundryH1RecipeDraft.parseSteps(
                stepsJSON, reviewedURL: review.targetURL, origin: review.targetOrigin
            )
            let created = try await client.addH1SignupRecipe(
                serviceHandle: serviceHandle,
                name: recipeName.trimmingCharacters(in: .whitespacesAndNewlines),
                review: review,
                steps: steps, resourceReview: resourceReview
            )
            await onSaved(created)
            dismiss()
        } catch {
            message = error.localizedDescription
        }
        working = false
    }
}

private struct H1SignupEnvelopeSheet: View {
    @Environment(\.dismiss) private var dismiss
    let recipe: FoundryRecipeSummary
    let personas: [FoundryPersona]
    let onSaved: (FoundryAuthorizationEnvelope) async -> Void

    @State private var targetHandle = ""
    @State private var reviewedHandle = ""
    @State private var basisNote = ""
    @State private var selectedPersonaIds: Set<String> = []
    @State private var attested = false
    @State private var review: FoundryH1SignupReview?
    @State private var working = false
    @State private var message: String?

    private let client = FoundryAPIClient.shared

    init(
        recipe: FoundryRecipeSummary, personas: [FoundryPersona],
        onSaved: @escaping (FoundryAuthorizationEnvelope) async -> Void
    ) {
        self.recipe = recipe
        self.personas = personas
        self.onSaved = onSaved
        _targetHandle = State(initialValue:
            recipe.serviceHandle == "mender_staging_signup" ? "northerntechhq" : ""
        )
    }

    private var eligiblePersonas: [FoundryPersona] {
        personas.filter { persona in
            guard (recipe.requiredPersonaFields?.contains("password") != true
                    || persona.hasPassword == true),
                  persona.email.lowercased().hasSuffix("@wearehackerone.com")
            else { return false }
            guard recipe.serviceHandle == "mender_staging_signup",
                  let review else { return true }
            let local = persona.email.lowercased().split(separator: "@", maxSplits: 1)
                .first.map(String.init) ?? ""
            let username = review.researcherIdentity.lowercased()
            return local == username || local.hasPrefix(username + "+")
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("REVIEW HACKERONE SIGNUP")
                .font(.system(size: 14, weight: .bold, design: .monospaced))
            Text(recipe.name).font(.system(size: 12, design: .monospaced))
            TextField("HackerOne program handle", text: $targetHandle)
                .textFieldStyle(.roundedBorder)
            Button("Fetch current scope and recipe review") {
                Task { await prepareReview() }
            }
            .disabled(working || targetHandle.isEmpty)

            if let review {
                Text("\(review.targetHandle) · \(review.targetOrigin)")
                Text("Signup URL: \(review.reviewedURL)")
                Text("H1 researcher: \(review.researcherIdentity)")
                Text("Scope review: \(review.reviewMarker)")
                    .textSelection(.enabled)
                if let apiOrigin = review.apiOrigin,
                   let apiReviewMarker = review.apiReviewMarker {
                    Text("Signup API: \(apiOrigin)")
                    Text("API scope review: \(apiReviewMarker)")
                        .textSelection(.enabled)
                    ForEach(review.apiSignupURLs ?? [], id: \.self) { url in
                        Text("API submit path: \(url)")
                            .textSelection(.enabled)
                    }
                }
                Text("Recipe: \(review.recipeToken)")
                    .textSelection(.enabled)
                if let programURL = URL(string: "https://hackerone.com/\(review.targetHandle)") {
                    Link("Read program scope and conduct", destination: programURL)
                }
                Text("Select owned H1 alias accounts to create with this exact recipe:")
                ForEach(eligiblePersonas) { persona in
                    Toggle(
                        "\(persona.label) · \(persona.email)",
                        isOn: Binding(
                            get: { selectedPersonaIds.contains(persona.personaId) },
                            set: { value in
                                if value { selectedPersonaIds.insert(persona.personaId) }
                                else { selectedPersonaIds.remove(persona.personaId) }
                            }
                        )
                    )
                }
                TextField("What authorizes this signup?", text: $basisNote, axis: .vertical)
                    .lineLimit(2...4)
                Toggle("I reviewed this program's current signup rules and authorize these accounts.",
                       isOn: $attested)
                Button("Sign signup envelope") {
                    Task { await signEnvelope(review) }
                }
                .buttonStyle(.borderedProminent)
                .disabled(
                    working || !attested || targetHandle != reviewedHandle
                        || basisNote.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                        || selectedPersonaIds.isEmpty
                        || !selectedPersonaIds.isSubset(
                            of: Set(eligiblePersonas.map(\.personaId))
                        )
                )
            }
            if let message { Text(message).foregroundColor(.orange) }
            Spacer()
        }
        .font(.system(size: 11, design: .monospaced))
        .padding(20)
        .frame(width: 610, height: 620)
    }

    @MainActor private func prepareReview() async {
        working = true
        message = nil
        review = nil
        selectedPersonaIds.removeAll()
        do {
            let result = try await client.reviewH1SignupRecipe(
                recipeId: recipe.recipeId,
                targetHandle: targetHandle.trimmingCharacters(in: .whitespacesAndNewlines)
            )
            guard result.recipeId == recipe.recipeId,
                  result.serviceHandle == recipe.serviceHandle,
                  result.targetOrigin == recipe.origin else {
                throw FoundryAPIError.decodingFailed("Signup review changed")
            }
            reviewedHandle = targetHandle
            review = result
        } catch {
            message = error.localizedDescription
        }
        working = false
    }

    @MainActor private func signEnvelope(_ reviewed: FoundryH1SignupReview) async {
        working = true
        message = nil
        do {
            var signedOrigins = [reviewed.targetOrigin]
            var signedMarkers = [reviewed.reviewMarker]
            if let resourceDigest = reviewed.nativeResourceManifestDigest {
                signedMarkers.append(resourceDigest)
            }
            if reviewed.serviceHandle == "krisp_staging_signup" {
                guard reviewed.targetOrigin == "https://stage.app.krisp.ai",
                      reviewed.apiOrigin == "https://stage.api.krisp.ai",
                      let apiMarker = reviewed.apiReviewMarker,
                      reviewed.apiSignupURLs == [
                          "https://stage.api.krisp.ai/v2/auth/email/web-sign-up",
                          "https://stage.api.krisp.ai/v2/auth/web-sign-up/enterprise/"
                      ] else {
                    throw FoundryAPIError.decodingFailed("Krisp staging API review changed")
                }
                signedOrigins.append("https://stage.api.krisp.ai")
                signedMarkers.append(apiMarker)
            }
            let signed = try await client.createAuthorizationEnvelope(
                researcherIdentity: reviewed.researcherIdentity,
                targetHandle: reviewed.targetHandle,
                authorizedOrigins: signedOrigins,
                authorizationBasis: "\(basisNote.trimmingCharacters(in: .whitespacesAndNewlines)) \(signedMarkers.joined(separator: " ")) \(reviewed.recipeToken)",
                allowedWorkflows: [reviewed.serviceHandle],
                signupPersonaIdsByOrigin: [
                    reviewed.targetOrigin: selectedPersonaIds.sorted()
                ],
                signupRecipeIdsByOrigin: [
                    reviewed.targetOrigin: reviewed.recipeId
                ],
                disclosureAttestation: true,
                maxAccountsPerService: selectedPersonaIds.count,
                ttlDays: 1
            )
            await onSaved(signed)
            dismiss()
        } catch {
            message = error.localizedDescription
        }
        working = false
    }
}

private struct SignupVerificationCard: View {
    let job: FoundrySignupJob
    let onUpdated: () async -> Void

    @State private var confirmationURL = ""
    @State private var reviewedConfirmationURL = ""
    @State private var confirmationReview: FoundryH1EmailConfirmationReview?
    @State private var identityURL = ""
    @State private var emailPointer = "/email"
    @State private var authMode = "cookie_only"
    @State private var reviewedURL = ""
    @State private var reviewedPointer = ""
    @State private var reviewedAuthMode = ""
    @State private var review: FoundryH1AccountVerificationReview?
    @State private var working = false
    @State private var message: String?

    private let client = FoundryAPIClient.shared

    init(job: FoundrySignupJob, onUpdated: @escaping () async -> Void) {
        self.job = job
        self.onUpdated = onUpdated
        if let defaults = job.airtableVerificationDefaults {
            _identityURL = State(initialValue: defaults.url)
            _emailPointer = State(initialValue: defaults.emailPointer)
            _authMode = State(initialValue: defaults.authMode)
        } else if job.serviceHandle == "mender_staging_signup" {
            _identityURL = State(initialValue: MenderStageOwnUserJWTPolicy.ownUserURL)
            _authMode = State(initialValue: MenderStageOwnUserJWTPolicy.authMode)
        } else if job.serviceHandle == "krisp_staging_signup" {
            _identityURL = State(initialValue: KrispStageUserProfileBearerPolicy.identityURL)
            _authMode = State(initialValue: KrispStageUserProfileBearerPolicy.authMode)
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            if job.state == "verified_pending_window" {
                Text("Account email matched; native window binding needs a retry.")
                    .foregroundColor(.orange)
                Button("Retry local window binding") {
                    Task { await retryWindow() }
                }
                .disabled(working)
            } else {
                if job.airtableVerificationDefaults != nil {
                    emailConfirmationControls
                }
                Text("Account identity review needed. Choose one scoped profile read.")
                    .foregroundColor(.orange)
                TextField("Exact own-account identity URL", text: $identityURL)
                    .textFieldStyle(.roundedBorder)
                TextField("JSON email pointer", text: $emailPointer)
                    .textFieldStyle(.roundedBorder)
                Picker("Identity authentication", selection: $authMode) {
                    Text("Browser cookies").tag("cookie_only")
                    if let defaults = job.airtableVerificationDefaults {
                        Text("Airtable account with confirmed email")
                            .tag(defaults.authMode)
                    } else if job.serviceHandle == "mender_staging_signup" {
                        Text("Mender staging JWT in this window")
                            .tag("mender_stage_own_user_jwt")
                    } else if job.serviceHandle == "krisp_staging_signup" {
                        Text("Krisp staging token in this window")
                            .tag(KrispStageUserProfileBearerPolicy.authMode)
                    }
                }
                .pickerStyle(.menu)
                if job.airtableVerificationDefaults != nil {
                    Text("Confirm this account's email before verifying its identity.")
                        .foregroundColor(.secondary)
                }
                Button("Review identity read") {
                    Task { await prepareReview() }
                }
                .disabled(working || identityURL.isEmpty || emailPointer.isEmpty)
                if let review {
                    Text("\(review.targetHandle) · \(review.targetOrigin)")
                    Text("GET \(reviewedURL) · email \(reviewedPointer)")
                    Text("Authentication: \(review.authMode)")
                    Text(review.profileRef)
                        .textSelection(.enabled)
                    Text(review.reviewMarker)
                        .textSelection(.enabled)
                    Button("Sign review and verify account") {
                        Task { await verifyAccount(review) }
                    }
                    .disabled(
                        working || identityURL != reviewedURL
                            || emailPointer != reviewedPointer
                            || authMode != reviewedAuthMode
                    )
                }
            }
            if let message {
                Text(message).foregroundColor(.orange)
            }
        }
        .font(.system(size: 10, design: .monospaced))
        .buttonStyle(.bordered)
        .padding(8)
        .background(Color.orange.opacity(0.07))
        .cornerRadius(6)
    }

    private var emailConfirmationControls: some View {
        VStack(alignment: .leading, spacing: 6) {
            SecureField("Owned account's email confirmation link", text: $confirmationURL)
                .textFieldStyle(.roundedBorder)
                .disabled(working)
                .onChange(of: confirmationURL) { _ in
                    confirmationReview = nil
                    reviewedConfirmationURL = ""
                }
            Button("Review confirmation") {
                Task { await prepareEmailConfirmation() }
            }
            .disabled(working || confirmationURL.isEmpty)
            if let confirmationReview {
                Text("POST https://staging.airtable.com/auth/verifyEmail")
                Text("Confirms the email for this owned account.")
                    .foregroundColor(.secondary)
                Button("Confirm owned email") {
                    Task { await confirmEmail(confirmationReview) }
                }
                .disabled(working || confirmationURL != reviewedConfirmationURL)
            }
        }
    }

    @MainActor private func prepareEmailConfirmation() async {
        working = true
        message = nil
        confirmationReview = nil
        reviewedConfirmationURL = ""
        let link = confirmationURL
        do {
            let result = try await client.reviewH1SignupEmailConfirmation(
                jobId: job.jobId, confirmationURL: link
            )
            guard result.personaId == job.personaId, confirmationURL == link else {
                throw FoundryAPIError.decodingFailed("Owned account confirmation changed")
            }
            reviewedConfirmationURL = link
            confirmationReview = result
        } catch {
            message = "Email confirmation review failed. Check the owned account's link and try again."
        }
        working = false
    }

    @MainActor private func confirmEmail(_ reviewed: FoundryH1EmailConfirmationReview) async {
        guard confirmationURL == reviewedConfirmationURL, !reviewedConfirmationURL.isEmpty,
              reviewed.personaId == job.personaId else { return }
        working = true
        message = nil
        review = nil
        let link = reviewedConfirmationURL
        do {
            let signed = try await client.createAuthorizationEnvelope(
                researcherIdentity: reviewed.researcherIdentity,
                targetHandle: reviewed.targetHandle,
                authorizedOrigins: [reviewed.targetOrigin],
                authorizationBasis: "Reviewed H1 owned email confirmation \(reviewed.reviewMarker) \(reviewed.profileRef)",
                allowedWorkflows: [reviewed.workflow],
                disclosureAttestation: true,
                maxAccountsPerService: 0,
                ttlDays: 1
            )
            let result = try await client.confirmH1SignupEmail(
                jobId: job.jobId, confirmationURL: link,
                profileRef: reviewed.profileRef, envelopeId: signed.envelopeId
            )
            confirmationURL = ""
            reviewedConfirmationURL = ""
            confirmationReview = nil
            message = result.outcome == "already_confirmed"
                ? "Email is already confirmed. Verify the account identity next."
                : "Email confirmation submitted. Verify the account identity next."
            await onUpdated()
        } catch {
            message = "Email confirmation could not be completed. The account identity remains unverified."
        }
        working = false
    }

    @MainActor private func prepareReview() async {
        working = true
        message = nil
        review = nil
        do {
            let result = try await client.reviewH1SignupAccount(
                jobId: job.jobId, identityURL: identityURL,
                emailPointer: emailPointer, authMode: authMode
            )
            guard result.personaId == job.personaId,
                  result.authMode == authMode else {
                throw FoundryAPIError.decodingFailed("Identity review changed")
            }
            reviewedURL = identityURL
            reviewedPointer = emailPointer
            reviewedAuthMode = authMode
            review = result
        } catch {
            message = error.localizedDescription
        }
        working = false
    }

    @MainActor private func verifyAccount(
        _ reviewed: FoundryH1AccountVerificationReview
    ) async {
        working = true
        message = nil
        do {
            let signed = try await client.createAuthorizationEnvelope(
                researcherIdentity: reviewed.researcherIdentity,
                targetHandle: reviewed.targetHandle,
                authorizedOrigins: [reviewed.targetOrigin],
                authorizationBasis: "Reviewed H1 account identity \(reviewed.reviewMarker) \(reviewed.profileRef)",
                allowedWorkflows: [reviewed.workflow],
                disclosureAttestation: true,
                maxAccountsPerService: 1,
                ttlDays: 1
            )
            let result = try await client.verifyH1SignupAccount(
                jobId: job.jobId, identityURL: reviewedURL,
                emailPointer: reviewedPointer, profileRef: reviewed.profileRef,
                envelopeId: signed.envelopeId, authMode: reviewed.authMode
            )
            message = result.state == "verified"
                ? "Account identity verified and native window bound."
                : "Identity verified; native window binding needs a retry."
            await onUpdated()
        } catch {
            message = error.localizedDescription
        }
        working = false
    }

    @MainActor private func retryWindow() async {
        working = true
        message = nil
        do {
            let result = try await client.retryH1SignupWindow(jobId: job.jobId)
            message = result.state == "verified"
                ? "Native window bound to the verified account."
                : "Native window binding is still unavailable."
            await onUpdated()
        } catch {
            message = error.localizedDescription
        }
        working = false
    }
}

private struct AuthorizationEnvelopeDraft {
    let researcherIdentity: String
    let targetHandle: String
    let authorizedOrigins: [String]
    let authorizationBasis: String
    let allowedWorkflows: [String]
    let provisionedPersonaIdsByOrigin: [String: [String]]
    let signupPersonaIdsByOrigin: [String: [String]]
    let signupRecipeIdsByOriginAndPersona: [String: [String: String]]
    let h1CaptureURLsByOriginAndPersona: [String: [String: String]]
    let disclosureAttestation: Bool
    let maxAccountsPerService: Int
    let legalPosture: String
    let ttlDays: Int
}

private struct AddAuthorizationEnvelopeSheet: View {
    @Environment(\.dismiss) private var dismiss
    let personas: [FoundryPersona]
    let recipes: [FoundryRecipeSummary]
    let onSave: (AuthorizationEnvelopeDraft) async throws -> Void

    @State private var researcherIdentity = ""
    @State private var targetHandle = ""
    @State private var authorizedOrigins = "https://"
    @State private var authorizationBasis = ""
    @State private var allowedWorkflows = ""
    @State private var provisionedPersonaIdsByOrigin: [String: Set<String>] = [:]
    @State private var signupRecipeIdsByOriginAndPersona: [String: [String: String]] = [:]
    @State private var h1CaptureURLsByOriginAndPersona: [String: [String: String]] = [:]
    @State private var disclosureAttestation = false
    @State private var maxAccountsPerService = 3
    @State private var legalPosture = ""
    @State private var ttlDays = 30
    @State private var isSaving = false
    @State private var errorText: String?

    private var originValues: [String] {
        splitLines(authorizedOrigins)
    }

    private var workflowValues: [String] {
        splitLines(allowedWorkflows)
    }

    private func exactOrigin(_ value: String) -> String? {
        guard let components = URLComponents(string: value),
              let scheme = components.scheme?.lowercased(),
              let host = components.host?.lowercased(),
              ["http", "https"].contains(scheme),
              !host.contains("*"),
              components.user == nil,
              components.password == nil,
              components.path.isEmpty || components.path == "/",
              components.query == nil,
              components.fragment == nil
        else { return nil }
        let defaultPort = scheme == "https" ? 443 : 80
        let port = components.port.flatMap { $0 == defaultPort ? nil : ":\($0)" } ?? ""
        return "\(scheme)://\(host)\(port)"
    }

    private func pageOrigin(_ value: String) -> String? {
        guard var components = URLComponents(string: value) else { return nil }
        components.path = ""
        components.query = nil
        components.fragment = nil
        guard let origin = components.string else { return nil }
        return exactOrigin(origin)
    }

    private var bindableOrigins: [String] {
        Array(Set(originValues.compactMap(exactOrigin))).sorted()
    }

    private var selectedProvisionedPersonas: [String: [String]] {
        var selected: [String: [String]] = [:]
        for origin in bindableOrigins {
            let ids = provisionedPersonaIdsByOrigin[origin] ?? []
            if !ids.isEmpty {
                selected[origin] = ids.sorted()
            }
        }
        return selected
    }

    private var selectedSignupRecipes: [String: [String: String]] {
        var selected: [String: [String: String]] = [:]
        for origin in bindableOrigins {
            let allowed = Set(recipes.filter {
                $0.origin == origin && $0.h1Reviewable == true
            }.map(\.recipeId))
            let bindings = signupRecipeIdsByOriginAndPersona[origin] ?? [:]
            let valid = bindings.filter { allowed.contains($0.value) }
            if !valid.isEmpty { selected[origin] = valid }
        }
        return selected
    }

    private var selectedSignupPersonas: [String: [String]] {
        selectedSignupRecipes.mapValues { $0.keys.sorted() }
    }

    private func selectedAccountIds(at origin: String) -> [String] {
        Array(Set(selectedProvisionedPersonas[origin] ?? [])
            .union(selectedSignupPersonas[origin] ?? [])).sorted()
    }

    private var selectedH1CaptureURLs: [String: [String: String]] {
        var selected: [String: [String: String]] = [:]
        for origin in bindableOrigins {
            let accountIds = Set(selectedAccountIds(at: origin))
            let entered = (h1CaptureURLsByOriginAndPersona[origin] ?? [:])
                .filter { accountIds.contains($0.key) }
                .mapValues { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
                .filter { !$0.value.isEmpty }
            if !entered.isEmpty { selected[origin] = entered }
        }
        return selected
    }

    private func personaBinding(origin: String, personaId: String) -> Binding<Bool> {
        Binding(
            get: { provisionedPersonaIdsByOrigin[origin]?.contains(personaId) == true },
            set: { selected in
                var ids = provisionedPersonaIdsByOrigin[origin] ?? []
                if selected { ids.insert(personaId) } else { ids.remove(personaId) }
                provisionedPersonaIdsByOrigin[origin] = ids
            }
        )
    }

    private func signupRecipeBinding(origin: String, personaId: String) -> Binding<String> {
        Binding(
            get: { signupRecipeIdsByOriginAndPersona[origin]?[personaId] ?? "" },
            set: { recipeId in
                var bindings = signupRecipeIdsByOriginAndPersona[origin] ?? [:]
                if recipeId.isEmpty { bindings.removeValue(forKey: personaId) }
                else { bindings[personaId] = recipeId }
                signupRecipeIdsByOriginAndPersona[origin] = bindings
            }
        )
    }

    private func h1CaptureURLBinding(origin: String, personaId: String) -> Binding<String> {
        Binding(
            get: { h1CaptureURLsByOriginAndPersona[origin]?[personaId] ?? "" },
            set: { url in
                var bindings = h1CaptureURLsByOriginAndPersona[origin] ?? [:]
                if url.isEmpty { bindings.removeValue(forKey: personaId) }
                else { bindings[personaId] = url }
                h1CaptureURLsByOriginAndPersona[origin] = bindings
            }
        )
    }

    private var validationIssue: String? {
        if researcherIdentity.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            return "Enter the researcher identity."
        }
        if targetHandle.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            return "Enter the target or program handle."
        }
        if originValues.isEmpty {
            return "Enter at least one authorized origin, including its https:// scheme."
        }
        if workflowValues.isEmpty {
            return "Enter at least one allowed workflow."
        }
        if selectedProvisionedPersonas.values.contains(where: {
            $0.count > maxAccountsPerService
        }) {
            return "An origin has more selected personas than its account budget."
        }
        for origin in bindableOrigins {
            let provisioned = Set(selectedProvisionedPersonas[origin] ?? [])
            let signup = Set(selectedSignupPersonas[origin] ?? [])
            if !provisioned.isDisjoint(with: signup) {
                return "An account cannot be both provisioned and signup bound."
            }
            if provisioned.count + signup.count > maxAccountsPerService {
                return "An origin has more account sources than its signed budget."
            }
            if let urls = selectedH1CaptureURLs[origin] {
                let accountIds = provisioned.union(signup)
                if accountIds.count != 2 || Set(urls.keys) != accountIds {
                    return "Bind exact owned page URLs for both selected H1 accounts."
                }
                if urls.values.contains(where: { url in
                    guard let components = URLComponents(string: url),
                          let urlOrigin = pageOrigin(url),
                          urlOrigin == origin,
                          !components.path.isEmpty,
                          components.query == nil,
                          components.fragment == nil,
                          components.user == nil,
                          components.password == nil
                    else { return true }
                    return false
                }) {
                    return "Each H1 capture URL must be an exact page at its signed origin, without a query or fragment."
                }
            }
        }
        if workflowValues.contains("val_owned_capture_cleanup"),
           !bindableOrigins.contains(where: {
               ($0 == "https://app.sentinel-lab.test"
                   || $0 == "https://app.sentinel-lab.test:8443")
                   && (selectedProvisionedPersonas[$0]?.count ?? 0) >= 2
           }) {
            return "Owned VAL cleanup requires two already provisioned personas at the exact VAL origin."
        }
        if authorizationBasis.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            return "Enter the authorization basis."
        }
        return nil
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("NEW AUTHORIZATION ENVELOPE")
                .font(.system(size: 14, weight: .bold, design: .monospaced))
                .foregroundColor(.cyberCyan)

            Text("This is an execution gate, not a target profile. Enter only authority you have already reviewed.")
                .font(.system(size: 11))
                .foregroundColor(.secondary)

            Form {
                TextField("Researcher identity (required)", text: $researcherIdentity)
                TextField("Target or program handle (required)", text: $targetHandle)

                VStack(alignment: .leading, spacing: 4) {
                    Text("Authorized origins — one per line (required)")
                    TextEditor(text: $authorizedOrigins)
                        .font(.system(size: 11, design: .monospaced))
                        .frame(minHeight: 52)
                }

                VStack(alignment: .leading, spacing: 4) {
                    Text("Allowed workflows — one per line (required)")
                    TextEditor(text: $allowedWorkflows)
                        .font(.system(size: 11, design: .monospaced))
                        .frame(minHeight: 72)
                    if originValues == ["https://app.sentinel-lab.test"]
                        || originValues == ["https://app.sentinel-lab.test:8443"]
                    {
                        Button("Add owned VAL read and cleanup workflows") {
                            let workflows = Set(workflowValues).union([
                                "behavioral_object_authorization",
                                "val_owned_capture_cleanup",
                            ])
                            allowedWorkflows = workflows.sorted().joined(separator: "\n")
                        }
                        .buttonStyle(.link)
                    }
                }

                if !personas.isEmpty && !bindableOrigins.isEmpty {
                    VStack(alignment: .leading, spacing: 6) {
                        Text("Already provisioned accounts by exact origin")
                        Text("Select only accounts already owned at that origin. Their vault IDs, not credentials, are signed into this envelope.")
                            .font(.caption)
                            .foregroundColor(.secondary)
                        ForEach(bindableOrigins, id: \.self) { origin in
                            VStack(alignment: .leading, spacing: 2) {
                                Text(origin).font(.caption.monospaced())
                                ForEach(personas) { persona in
                                    Toggle(
                                        persona.label,
                                        isOn: personaBinding(
                                            origin: origin,
                                            personaId: persona.personaId
                                        )
                                    )
                                }
                            }
                        }
                    }
                }

                if !personas.isEmpty && !bindableOrigins.isEmpty {
                    VStack(alignment: .leading, spacing: 6) {
                        Text("H1 signup accounts by exact recipe")
                        Text("Select the reviewed recipe that created each account. Sentinel checks the verification audit and retained native session before capture.")
                            .font(.caption)
                            .foregroundColor(.secondary)
                        ForEach(bindableOrigins, id: \.self) { origin in
                            let options = recipes.filter {
                                $0.origin == origin && $0.h1Reviewable == true
                            }
                            if !options.isEmpty {
                                Text(origin).font(.caption.monospaced())
                                ForEach(personas) { persona in
                                    Picker(
                                        "\(persona.label) · \(persona.email)",
                                        selection: signupRecipeBinding(
                                            origin: origin, personaId: persona.personaId
                                        )
                                    ) {
                                        Text("No signup binding").tag("")
                                        ForEach(options) { recipe in
                                            Text("\(recipe.name) · \(recipe.recipeId.prefix(8))")
                                                .tag(recipe.recipeId)
                                        }
                                    }
                                }
                            }
                        }
                    }
                }

                if !personas.isEmpty && !bindableOrigins.isEmpty {
                    VStack(alignment: .leading, spacing: 6) {
                        Text("H1 owned page URLs for paired capture (optional)")
                        Text("If the two accounts have different owned pages, bind each exact URL to its selected account. The scan Target and peer URL must match this signed pair.")
                            .font(.caption)
                            .foregroundColor(.secondary)
                        ForEach(bindableOrigins, id: \.self) { origin in
                            ForEach(selectedAccountIds(at: origin), id: \.self) { personaId in
                                let label = personas.first(where: {
                                    $0.personaId == personaId
                                })?.label ?? personaId
                                TextField(
                                    "\(label) owned page URL at \(origin)",
                                    text: h1CaptureURLBinding(
                                        origin: origin, personaId: personaId
                                    )
                                )
                                .textFieldStyle(.roundedBorder)
                            }
                        }
                    }
                }

                TextField("Authorization basis (required)", text: $authorizationBasis, axis: .vertical)
                    .lineLimit(2...4)
                TextField("Legal posture or policy reference", text: $legalPosture, axis: .vertical)
                    .lineLimit(1...3)
                Stepper(
                    "Maximum accounts per service: \(maxAccountsPerService)",
                    value: $maxAccountsPerService,
                    in: 1...20
                )
                Stepper("Expires after \(ttlDays) days", value: $ttlDays, in: 1...365)
                Toggle(
                    "I attest this work is covered by the disclosed authorization above.",
                    isOn: $disclosureAttestation
                )
                .toggleStyle(.checkbox)
            }
            .formStyle(.grouped)

            if !disclosureAttestation {
                Text("Without the attestation this envelope is stored as unapproved and cannot authorize execution.")
                    .font(.system(size: 10))
                    .foregroundColor(.orange)
            }

            if let errorText {
                Text(errorText)
                    .font(.system(size: 10))
                    .foregroundColor(.red)
            }

            HStack {
                Button("Cancel") { dismiss() }
                    .buttonStyle(.bordered)
                    .disabled(isSaving)
                Spacer()
                Button(action: save) {
                    if isSaving {
                        ProgressView().controlSize(.small)
                    } else {
                        Text("Save Envelope")
                    }
                }
                .buttonStyle(.borderedProminent)
                .tint(.cyberCyan)
                .disabled(isSaving)
            }
        }
        .padding(20)
        .frame(width: 560, height: 650)
    }

    private func splitLines(_ value: String) -> [String] {
        value
            .components(separatedBy: .newlines)
            .flatMap { $0.components(separatedBy: ",") }
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty && $0 != "https://" }
    }

    private func save() {
        if let validationIssue {
            errorText = validationIssue
            return
        }

        let draft = AuthorizationEnvelopeDraft(
            researcherIdentity: researcherIdentity.trimmingCharacters(in: .whitespacesAndNewlines),
            targetHandle: targetHandle.trimmingCharacters(in: .whitespacesAndNewlines),
            authorizedOrigins: originValues,
            authorizationBasis: authorizationBasis.trimmingCharacters(in: .whitespacesAndNewlines),
            allowedWorkflows: workflowValues,
            provisionedPersonaIdsByOrigin: selectedProvisionedPersonas,
            signupPersonaIdsByOrigin: selectedSignupPersonas,
            signupRecipeIdsByOriginAndPersona: selectedSignupRecipes,
            h1CaptureURLsByOriginAndPersona: selectedH1CaptureURLs,
            disclosureAttestation: disclosureAttestation,
            maxAccountsPerService: maxAccountsPerService,
            legalPosture: legalPosture.trimmingCharacters(in: .whitespacesAndNewlines),
            ttlDays: ttlDays
        )
        isSaving = true
        errorText = nil
        Task {
            do {
                try await onSave(draft)
                dismiss()
            } catch {
                isSaving = false
                errorText = error.localizedDescription
            }
        }
    }
}

// MARK: - Record Recipe Sheet

private struct RecordRecipeSheet: View {
    @Environment(\.dismiss) private var dismiss
    @Binding var isRecording: Bool
    let personas: [FoundryPersona]
    let envelope: FoundryAuthorizationEnvelope?
    let onRecord: (String, String, String, String, String) -> Void

    @State private var serviceHandle = ""
    @State private var name = ""
    @State private var origin = "https://"
    @State private var personaId = ""
    @State private var visualVariant = "classic"

    private let variants = [
        "classic", "wizard", "modal", "identity_first", "progressive",
        "narrow", "reordered",
    ]

    private var authorizationIssue: String? {
        guard let envelope else { return "Select an authorization envelope first." }
        guard envelope.isApproved && !envelope.isExpired else {
            return "The selected envelope is unapproved or expired."
        }
        guard envelope.authorizes(urlOrOrigin: origin) else {
            return "The selected envelope does not authorize this origin."
        }
        guard envelope.permits(workflow: serviceHandle) else {
            return "The selected envelope does not permit this service workflow."
        }
        return nil
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text("RECORD SIGNUP RECIPE")
                .font(.system(size: 14, weight: .bold, design: .monospaced))
                .foregroundColor(.cyberCyan)

            VStack(alignment: .leading, spacing: 8) {
                Text("Service Handle").font(.system(size: 10, weight: .bold, design: .monospaced))
                TextField("e.g. tiktok", text: $serviceHandle)
                    .textFieldStyle(.roundedBorder)

                Text("Recipe Name").font(.system(size: 10, weight: .bold, design: .monospaced))
                TextField("e.g. standard signup", text: $name)
                    .textFieldStyle(.roundedBorder)

                Text("Origin URL").font(.system(size: 10, weight: .bold, design: .monospaced))
                TextField("e.g. https://tiktok.com/signup", text: $origin)
                    .textFieldStyle(.roundedBorder)

                Picker("Recording Persona", selection: $personaId) {
                    Text("Select a persona").tag("")
                    ForEach(personas) { persona in
                        Text("\(persona.label) · \(persona.email)")
                            .tag(persona.personaId)
                    }
                }

                Picker("Visual Variant", selection: $visualVariant) {
                    ForEach(variants, id: \.self) { variant in
                        Text(variant).tag(variant)
                    }
                }
            }
            .font(.system(size: 12, design: .monospaced))

            if let issue = authorizationIssue {
                Label(issue, systemImage: "exclamationmark.triangle.fill")
                    .font(.caption)
                    .foregroundColor(.orange)
            } else if let envelope {
                Label(
                    "Authorized by \(envelope.envelopeId.prefix(8)) for this exact origin and workflow.",
                    systemImage: "checkmark.shield.fill"
                )
                .font(.caption)
                .foregroundColor(.green)
            }

            HStack {
                Button("Cancel") { dismiss() }
                    .buttonStyle(.bordered)
                Spacer()
                Button("Start Recording") {
                    onRecord(serviceHandle, name, origin, personaId, visualVariant)
                    dismiss()
                }
                .buttonStyle(.borderedProminent)
                .tint(.cyberCyan)
                .disabled(
                    serviceHandle.isEmpty
                        || name.isEmpty
                        || origin == "https://"
                        || personaId.isEmpty
                        || authorizationIssue != nil
                )
            }
        }
        .padding(20)
        .frame(width: 400)
    }
}


private struct RecipeDetailSheet: View {
    @Environment(\.dismiss) private var dismiss
    let recipe: FoundryRecipeDetail

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text(recipe.name)
                        .font(.headline)
                    Text("\(recipe.serviceHandle) · \(recipe.origin)")
                        .font(.caption.monospaced())
                        .foregroundColor(.secondary)
                }
                Spacer()
                Button("Done") { dismiss() }
            }

            HStack(spacing: 18) {
                detailPill("VARIANT", recipe.visualVariant ?? "not recorded")
                detailPill("SOURCE", recipe.source)
                detailPill("SECRET AUDIT", recipe.secretAudit["status"]?.stringValue ?? "not run")
            }

            GroupBox("Provenance") {
                Text(jsonText(recipe.provenance))
                    .font(.system(size: 10, design: .monospaced))
                    .textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)
            }

            Text("Recipe Steps")
                .font(.subheadline.bold())
            ScrollView {
                LazyVStack(alignment: .leading, spacing: 8) {
                    ForEach(Array(recipe.steps.enumerated()), id: \.offset) { index, step in
                        VStack(alignment: .leading, spacing: 4) {
                            Text("\(index + 1). \(step.kind.uppercased()) — \(step.label)")
                                .font(.system(size: 11, weight: .bold, design: .monospaced))
                            if let semantic = step.semanticKey {
                                Text("semantic: \(semantic)")
                                    .foregroundColor(.cyan)
                            }
                            if let binding = step.valueBinding {
                                Text("binding: \(binding)")
                            }
                            if let challenge = step.challengeKind {
                                Text("challenge boundary: \(challenge)")
                                    .foregroundColor(.orange)
                            }
                            if let url = step.url { Text("url: \(url)") }
                            if let selector = step.selector {
                                Text("selector: \(selector["by"] ?? "?") = \(selector["value"] ?? "?")")
                                    .foregroundColor(.secondary)
                            }
                        }
                        .font(.system(size: 10, design: .monospaced))
                        .textSelection(.enabled)
                        .padding(8)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(Color.white.opacity(0.04))
                        .cornerRadius(6)
                    }
                }
            }
        }
        .padding(18)
        .frame(width: 760, height: 720)
    }

    private func detailPill(_ label: String, _ value: String) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(label).font(.caption2).foregroundColor(.secondary)
            Text(value).font(.caption.monospaced()).bold()
        }
    }

    private func jsonText(_ value: [String: AnyCodable]) -> String {
        let object = value.mapValues(\.value)
        guard JSONSerialization.isValidJSONObject(object),
              let data = try? JSONSerialization.data(
                  withJSONObject: object,
                  options: [.prettyPrinted, .sortedKeys]
              ) else { return "{}" }
        return String(data: data, encoding: .utf8) ?? "{}"
    }
}


// MARK: - Challenge card

private struct ChallengeCard: View {
    let challenge: FoundryChallenge
    let onResolve: (String?) -> Void
    let onDecline: () -> Void
    @State private var valueDraft = ""

    private var submittedValue: String {
        valueDraft.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Image(systemName: iconFor(challenge.kind))
                    .foregroundColor(.orange)
                Text(challenge.kind.uppercased())
                    .font(.system(size: 11, weight: .bold, design: .monospaced))
                    .foregroundColor(.orange)
                Spacer()
                Text(challenge.serviceHandle)
                    .font(.system(size: 10, design: .monospaced))
                    .foregroundColor(.white.opacity(0.5))
            }
            // Screenshot (if present) — the human sees the wall.
            if let b64 = challenge.screenshotB64,
               let data = Data(base64Encoded: b64),
               let img = NSImage(data: data) {
                Image(nsImage: img)
                    .resizable()
                    .aspectRatio(contentMode: .fit)
                    .frame(maxWidth: 280, maxHeight: 140)
                    .cornerRadius(4)
            }
            Text(challenge.prompt)
                .font(.system(size: 12))
                .foregroundColor(.white.opacity(0.9))
                .fixedSize(horizontal: false, vertical: true)
            Text(challenge.contextUrl)
                .font(.system(size: 10, design: .monospaced))
                .foregroundColor(.white.opacity(0.45))
                .lineLimit(1)

            // For verification challenges, capture the human's value.
            if challenge.needsValue {
                TextField("paste the code / link here", text: $valueDraft)
                    .textFieldStyle(.roundedBorder)
                    .font(.system(size: 12, design: .monospaced))
            }

            HStack {
                Button(action: {
                    onResolve(challenge.needsValue ? submittedValue : nil)
                }) {
                    Label(challenge.needsValue ? "Submit" : "Done", systemImage: "checkmark.circle.fill")
                }
                .buttonStyle(.borderedProminent)
                .tint(.green)
                .disabled(challenge.needsValue && submittedValue.isEmpty)
                Button(action: onDecline) {
                    Label("Skip", systemImage: "xmark.circle")
                }
                .buttonStyle(.bordered)
                .tint(.red)
            }
        }
        .padding(12)
        .frame(width: 300)
        .background(Color.black.opacity(0.5))
        .cornerRadius(8)
        .overlay(RoundedRectangle(cornerRadius: 8).stroke(Color.orange.opacity(0.4), lineWidth: 1))
    }

    private func iconFor(_ kind: String) -> String {
        switch kind {
        case "captcha": return "checkerboard.shield"
        case "email_link", "email_code": return "envelope.fill"
        case "sms_code": return "message.fill"
        case "payment_3ds": return "creditcard.fill"
        case "tos_scroll": return "doc.text.fill"
        default: return "hand.raised.fill"
        }
    }
}


// MARK: - View model

@MainActor
final class FoundryConsoleViewModel: ObservableObject {
    @Published var challenges: [FoundryChallenge] = []
    @Published var personas: [FoundryPersona] = []
    @Published var envelopes: [FoundryAuthorizationEnvelope] = []
    @Published var selectedEnvelopeId: String = ""
    @Published var recipes: [FoundryRecipeSummary] = []
    @Published var jobs: [FoundrySignupJob] = []
    @Published var plan: FoundryAccountPlan?
    @Published var errorMessage: String?
    @Published var isRecording: Bool = false
    @Published var inspectedRecipe: FoundryRecipeDetail?

    @Published var planTarget: String = "airtable"
    @Published var selectedVulnClasses: Set<String> = ["idor_cross_principal"]
    let availableVulnClasses = [
        "idor_cross_principal",
        "idor_horizontal",
        "privilege_escalation",
        "mass_assignment",
        "csrf",
        "open_redirect",
    ]

    private let client = FoundryAPIClient.shared
    private var pollTask: Task<Void, Never>?

    var selectedEnvelope: FoundryAuthorizationEnvelope? {
        envelopes.first { $0.envelopeId == selectedEnvelopeId }
    }

    var selectedEnvelopeIsH1: Bool {
        guard let envelope = selectedEnvelope else { return false }
        return ["krisp", "northerntechhq", "smtp2go"].contains(envelope.targetHandle)
            || envelope.authorizationBasis.split(separator: " ").contains {
                $0.hasPrefix("h1_active_review_sha256:")
                    || $0.hasPrefix("h1_scope_sha256:")
                    || $0.hasPrefix("h1_review_sha256:")
                    || $0.hasPrefix("h1_signup_acquisition_sha256:")
            }
    }

    func start() {
        pollTask = Task { [weak self] in
            while !Task.isCancelled {
                await self?.refresh()
                try? await Task.sleep(nanoseconds: 2_000_000_000)
            }
        }
    }
    func stop() { pollTask?.cancel(); pollTask = nil }

    func refresh() async {
        var failures: [String] = []
        do { challenges = try await client.listChallenges() }
        catch { failures.append("Challenges: \(error.localizedDescription)") }
        do { personas = try await client.listPersonas() }
        catch { failures.append("Personas: \(error.localizedDescription)") }
        do { envelopes = try await client.listAuthorizationEnvelopes() }
        catch { failures.append("Envelopes: \(error.localizedDescription)") }
        do { recipes = try await client.listRecipes() }
        catch { failures.append("Recipes: \(error.localizedDescription)") }
        do { jobs = try await client.listSignupJobs() }
        catch { failures.append("Signup jobs: \(error.localizedDescription)") }
        if !selectedEnvelopeId.isEmpty
            && !envelopes.contains(where: { $0.envelopeId == selectedEnvelopeId })
        {
            selectedEnvelopeId = ""
        }
        errorMessage = failures.isEmpty ? nil : failures.joined(separator: "\n")
    }

    func vulnBinding(_ vc: String) -> Binding<Bool> {
        Binding(
            get: { self.selectedVulnClasses.contains(vc) },
            set: { on in
                if on { self.selectedVulnClasses.insert(vc) }
                else { self.selectedVulnClasses.remove(vc) }
            }
        )
    }

    func computePlan() async {
        do {
            plan = try await client.plan(
                targetHandle: planTarget,
                vulnClasses: Array(selectedVulnClasses).sorted())
            errorMessage = nil
        } catch {
            errorMessage = "Plan: \(error.localizedDescription)"
        }
    }

    func envelopeLabel(_ envelope: FoundryAuthorizationEnvelope) -> String {
        let status = envelope.isApproved && !envelope.isExpired ? "approved" : "blocked"
        return "\(envelope.targetHandle) · \(status) · \(envelope.envelopeId.prefix(8))"
    }

    func selectedExecutableEnvelope(
        for recipe: FoundryRecipeSummary, personaId: String? = nil
    ) -> FoundryAuthorizationEnvelope? {
        guard let envelope = selectedEnvelope,
              envelope.isApproved,
              !envelope.isExpired,
              let origin = recipe.origin,
              envelope.authorizes(urlOrOrigin: origin),
              envelope.permits(workflow: recipe.serviceHandle)
        else {
            return nil
        }
        if recipe.h1Reviewable == true {
            guard envelope.authorizedOrigins == [origin],
                  envelope.allowedWorkflows == [recipe.serviceHandle],
                  envelope.signupRecipeIdsByOrigin?[origin] == recipe.recipeId,
                  let bound = envelope.signupPersonaIdsByOrigin?[origin],
                  !bound.isEmpty
            else { return nil }
            if let personaId, !bound.contains(personaId) { return nil }
        }
        return envelope
    }

    func signupRunHelp(for recipe: FoundryRecipeSummary) -> String {
        if personas.isEmpty {
            return "Create a research persona before replaying this recipe."
        }
        guard let envelope = selectedEnvelope else {
            return "Select an approved authorization envelope."
        }
        guard envelope.isApproved && !envelope.isExpired else {
            return "The selected envelope is unapproved or expired."
        }
        guard let origin = recipe.origin,
              envelope.authorizes(urlOrOrigin: origin)
        else {
            return "The selected envelope does not authorize this recipe origin."
        }
        guard envelope.permits(workflow: recipe.serviceHandle) else {
            return "The selected envelope does not permit this recipe workflow."
        }
        if recipe.h1Reviewable == true,
           selectedExecutableEnvelope(for: recipe) == nil {
            return "Review signup and sign an envelope for this exact recipe and owned personas."
        }
        return "Replay this recipe under the selected authorization envelope."
    }

    var recordRecipeHelp: String {
        if personas.isEmpty { return "Create a research persona before recording." }
        guard let envelope = selectedEnvelope else {
            return "Select an approved authorization envelope before recording."
        }
        guard envelope.isApproved && !envelope.isExpired else {
            return "The selected envelope is unapproved or expired."
        }
        if selectedEnvelopeIsH1 {
            return "Author an H1 recipe locally, then review and sign its exact execution envelope."
        }
        return "Record a human-driven signup under the selected envelope."
    }

    fileprivate func createEnvelope(_ draft: AuthorizationEnvelopeDraft) async throws {
        do {
            let created = try await client.createAuthorizationEnvelope(
                researcherIdentity: draft.researcherIdentity,
                targetHandle: draft.targetHandle,
                authorizedOrigins: draft.authorizedOrigins,
                authorizationBasis: draft.authorizationBasis,
                allowedWorkflows: draft.allowedWorkflows,
                provisionedPersonaIdsByOrigin: draft.provisionedPersonaIdsByOrigin,
                signupPersonaIdsByOrigin: draft.signupPersonaIdsByOrigin,
                signupRecipeIdsByOriginAndPersona: (
                    draft.signupRecipeIdsByOriginAndPersona
                ),
                h1CaptureURLsByOriginAndPersona: (
                    draft.h1CaptureURLsByOriginAndPersona
                ),
                disclosureAttestation: draft.disclosureAttestation,
                maxAccountsPerService: draft.maxAccountsPerService,
                legalPosture: draft.legalPosture,
                ttlDays: draft.ttlDays
            )
            await refresh()
            selectedEnvelopeId = created.envelopeId
            errorMessage = nil
        } catch {
            errorMessage = "Envelope: \(error.localizedDescription)"
            throw error
        }
    }

    func startSignup(recipe: FoundryRecipeSummary, personaId: String) async {
        guard let envelope = selectedExecutableEnvelope(
            for: recipe, personaId: personaId
        ) else {
            errorMessage = signupRunHelp(for: recipe)
            return
        }
        do {
            let started = try await client.startSignup(
                recipeId: recipe.recipeId,
                personaId: personaId,
                envelopeId: envelope.envelopeId
            )
            jobs.removeAll { $0.jobId == started.jobId }
            jobs.insert(started, at: 0)
            await refresh()
        } catch {
            errorMessage = "Signup: \(error.localizedDescription)"
        }
    }
    
    func recordRecipe(
        serviceHandle: String,
        name: String,
        origin: String,
        personaId: String,
        visualVariant: String
    ) async {
        isRecording = true
        errorMessage = nil
        do {
            guard let envelope = selectedEnvelope,
                  envelope.isApproved,
                  !envelope.isExpired,
                  envelope.authorizes(urlOrOrigin: origin),
                  envelope.permits(workflow: serviceHandle) else {
                errorMessage = "Record: selected envelope does not authorize this origin and workflow"
                isRecording = false
                return
            }
            _ = try await client.recordRecipe(
                serviceHandle: serviceHandle,
                name: name,
                origin: origin,
                envelopeId: envelope.envelopeId,
                personaId: personaId,
                visualVariant: visualVariant
            )
            await refresh()
        } catch {
            errorMessage = "Record: \(error.localizedDescription)"
        }
        isRecording = false
    }

    func inspectRecipe(recipeId: String) async {
        do {
            inspectedRecipe = try await client.getRecipe(recipeId: recipeId)
            errorMessage = nil
        } catch {
            errorMessage = "Recipe detail: \(error.localizedDescription)"
        }
    }

    // Challenge handoff
    @MainActor
    func deleteRecipe(recipeId: String) async {
        do {
            try await FoundryAPIClient.shared.deleteRecipe(recipeId: recipeId)
            await refresh()
        } catch {
            self.errorMessage = "Delete error: \(error.localizedDescription)"
        }
    }

    func resolve(
        _ challenge: FoundryChallenge,
        resolved: Bool,
        extractedValue: String? = nil
    ) async {
        do {
            _ = try await client.resolveChallenge(
                challenge.challengeId,
                resolved: resolved,
                extractedValue: challenge.needsValue ? extractedValue : nil
            )
            await refresh()
        } catch {
            errorMessage = "Resolve: \(error.localizedDescription)"
        }
    }
}


private struct H1ProvisionedLoginSheet: View {
    @Environment(\.dismiss) private var dismiss
    let personas: [FoundryPersona]

    @State private var programHandle = ""
    @State private var personaId = ""
    @State private var loginURL = ""
    @State private var identityURL = ""
    @State private var emailPointer = "/email"
    @State private var authMode = "cookie_only"
    @State private var conductNote = ""
    @State private var attested = false
    @State private var review: H1ProvisionedLoginReview?
    @State private var resourceReview: FoundryH1ResourceReview?
    @State private var envelope: FoundryAuthorizationEnvelope?
    @State private var loginSession: H1ProvisionedLoginSession?
    @State private var workspaceReview: H1AuthenticatedResourceReview?
    @State private var workspaceResources: FoundryH1ResourceReview?
    @State private var isBusy = false
    @State private var errorText: String?

    private var canReview: Bool {
        !programHandle.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            && !personaId.isEmpty
            && !loginURL.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            && !identityURL.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            && emailPointer.hasPrefix("/")
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                HStack {
                    Text("HACKERONE TEST ACCOUNT LOGIN")
                        .font(.system(size: 14, weight: .bold, design: .monospaced))
                    Spacer()
                    Button("Done") { dismiss() }
                }
                Text("Use an existing owned test account or credentials supplied by the program, saved as a Foundry persona. This flow opens one native login window and independently verifies its own email before retaining it.")
                    .font(.caption)
                    .foregroundColor(.secondary)

                Picker("Vault persona", selection: $personaId) {
                    Text("Select account").tag("")
                    ForEach(personas) { persona in
                        Text("\(persona.label) · \(persona.email)")
                            .tag(persona.personaId)
                    }
                }
                .disabled(review != nil)
                TextField("HackerOne program handle", text: $programHandle)
                    .disabled(review != nil)
                TextField("Exact in-scope login URL", text: $loginURL)
                    .disabled(review != nil)
                TextField("Same-origin account identity URL", text: $identityURL)
                    .disabled(review != nil)
                Picker("Account identity format", selection: $authMode) {
                    Text("JSON account email").tag("cookie_only")
                    Text("Airtable staging account").tag("airtable_hydration_cookie")
                }
                .disabled(review != nil)
                .onChange(of: authMode) { value in
                    resourceReview = nil
                    if value == "airtable_hydration_cookie" {
                        programHandle = "airtable"
                        loginURL = "https://staging.airtable.com/login"
                        identityURL = "https://staging.airtable.com/"
                        emailPointer = "/resolveLiveappDataPromise/rawUsers/{sessionUserId}/email"
                    } else {
                        emailPointer = "/email"
                    }
                }
                TextField("Account email pointer", text: $emailPointer)
                    .disabled(review != nil)

                if review == nil {
                    H1PageResourceReviewSection(
                        programHandle: programHandle.trimmingCharacters(in: .whitespacesAndNewlines),
                        pageURL: loginURL.trimmingCharacters(in: .whitespacesAndNewlines),
                        entryReview: nil, resourceReview: $resourceReview
                    )
                }

                if let review {
                    GroupBox("Current program review") {
                        VStack(alignment: .leading, spacing: 5) {
                            Text("Origin: \(review.targetOrigin)")
                            Text("Researcher: \(review.researcherIdentity)")
                            Text("Scope marker: \(review.reviewMarker)")
                            Text("Workflow: \(review.workflow)")
                            Text("The credential source is operator supplied; Sentinel has not claimed or verified the HackerOne credential grant.")
                                .foregroundColor(.orange)
                        }
                        .font(.caption.monospaced())
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                    }

                    if envelope == nil {
                        TextField("Program conduct and credential claim note", text: $conductNote)
                        Toggle("I reviewed this program's current account and testing rules", isOn: $attested)
                        Button("Sign login envelope") { signEnvelope(review) }
                            .disabled(isBusy || !attested || conductNote.trimmingCharacters(
                                in: .whitespacesAndNewlines
                            ).isEmpty)
                    }
                }

                if let envelope, let review {
                    Text("Login envelope: \(envelope.envelopeId)")
                        .font(.caption.monospaced())
                        .textSelection(.enabled)
                    if loginSession == nil {
                        Button("Open reviewed native login") { startLogin(review, envelope: envelope) }
                            .disabled(isBusy)
                    }
                }

                if let loginSession {
                    GroupBox("Native account binding") {
                        VStack(alignment: .leading, spacing: 7) {
                            Text("State: \(loginSession.state)")
                            Text("Session: \(loginSession.sessionRef)")
                                .textSelection(.enabled)
                            if loginSession.state == "pending_identity" {
                                Text("Sign in to this account in the new native window. Keep it open, then verify the account email.")
                                Button("Verify account and retain window") { verifyLogin(loginSession) }
                                    .disabled(isBusy)
                            } else if loginSession.state == "verified_pending_window" {
                                Text("Identity proof passed. Retry the local window handoff.")
                                Button("Retry window handoff") { retryRekey(loginSession) }
                                    .disabled(isBusy)
                            } else if loginSession.state == "verified" {
                                Text("The verified window is ready for a separately reviewed capture envelope.")
                                    .foregroundColor(.green)
                                Button("Review signed-in page resources") {
                                    reviewWorkspaceResources(loginSession)
                                }.disabled(isBusy)
                                if let workspaceReview {
                                    H1PageResourceReviewSection(
                                        programHandle: workspaceReview.targetHandle,
                                        pageURL: workspaceReview.pageURL,
                                        entryReview: nil, resourceReview: $workspaceResources,
                                        authenticatedSessionRef: loginSession.sessionRef
                                    )
                                    .id(workspaceReview.reviewRef)
                                    Text("This observes and reviews the signed-in page. A new resource manifest requires a separately reviewed window handoff.")
                                        .foregroundColor(.secondary)
                                }
                            }
                            if let evidence = loginSession.identityEvidenceRef {
                                Text("Evidence: \(evidence)").textSelection(.enabled)
                            }
                        }
                        .font(.caption)
                        .frame(maxWidth: .infinity, alignment: .leading)
                    }
                }

                if let errorText {
                    Text(errorText).font(.caption).foregroundColor(.red)
                }
                if review == nil {
                    Button("Review current H1 scope") { reviewScope() }
                        .disabled(isBusy || !canReview)
                }
            }
            .padding(20)
        }
        .frame(width: 700, height: 680)
    }

    private func reviewScope() {
        isBusy = true
        errorText = nil
        Task {
            do {
                let value = try await FoundryAPIClient.shared.reviewH1ProvisionedLogin(
                    programHandle: programHandle.trimmingCharacters(in: .whitespacesAndNewlines),
                    personaId: personaId,
                    loginURL: loginURL.trimmingCharacters(in: .whitespacesAndNewlines),
                    identityURL: identityURL.trimmingCharacters(in: .whitespacesAndNewlines),
                    emailPointer: emailPointer.trimmingCharacters(in: .whitespacesAndNewlines),
                    resourceReview: resourceReview, authMode: authMode
                )
                await MainActor.run { review = value; isBusy = false }
            } catch {
                await MainActor.run { errorText = error.localizedDescription; isBusy = false }
            }
        }
    }

    private func signEnvelope(_ review: H1ProvisionedLoginReview) {
        isBusy = true
        errorText = nil
        Task {
            do {
                let signed = try await FoundryAPIClient.shared.createAuthorizationEnvelope(
                    researcherIdentity: review.researcherIdentity,
                    targetHandle: review.targetHandle,
                    authorizedOrigins: [review.targetOrigin],
                    authorizationBasis: "\(conductNote) \(review.reviewMarker) \(review.reviewRef) \(review.nativeResourceManifestDigest ?? "")",
                    allowedWorkflows: [review.workflow],
                    provisionedPersonaIdsByOrigin: [review.targetOrigin: [review.personaId]],
                    disclosureAttestation: true,
                    maxAccountsPerService: 2,
                    legalPosture: conductNote,
                    ttlDays: 1
                )
                await MainActor.run { envelope = signed; isBusy = false }
            } catch {
                await MainActor.run { errorText = error.localizedDescription; isBusy = false }
            }
        }
    }

    private func startLogin(
        _ review: H1ProvisionedLoginReview, envelope: FoundryAuthorizationEnvelope
    ) {
        isBusy = true
        errorText = nil
        Task {
            do {
                let started = try await FoundryAPIClient.shared.startH1ProvisionedLogin(
                    review: review, envelopeId: envelope.envelopeId,
                    loginURL: loginURL.trimmingCharacters(in: .whitespacesAndNewlines),
                    identityURL: identityURL.trimmingCharacters(in: .whitespacesAndNewlines),
                    emailPointer: emailPointer.trimmingCharacters(in: .whitespacesAndNewlines),
                    resourceReview: resourceReview, authMode: authMode
                )
                await MainActor.run { loginSession = started; isBusy = false }
            } catch {
                await MainActor.run { errorText = error.localizedDescription; isBusy = false }
            }
        }
    }

    private func reviewWorkspaceResources(_ session: H1ProvisionedLoginSession) {
        isBusy = true
        errorText = nil
        Task {
            do {
                let reviewed = try await FoundryAPIClient.shared.reviewH1AuthenticatedResources(
                    sessionRef: session.sessionRef
                )
                guard reviewed.personaId == session.personaId,
                      reviewed.targetOrigin == session.targetOrigin else {
                    throw FoundryAPIError.decodingFailed("Verified login resource binding changed")
                }
                await MainActor.run { workspaceReview = reviewed; workspaceResources = nil; isBusy = false }
            } catch {
                await MainActor.run { errorText = error.localizedDescription; isBusy = false }
            }
        }
    }

    private func verifyLogin(_ session: H1ProvisionedLoginSession) {
        isBusy = true
        errorText = nil
        Task {
            do {
                let verified = try await FoundryAPIClient.shared.verifyH1ProvisionedLogin(
                    sessionRef: session.sessionRef
                )
                await MainActor.run { loginSession = verified; isBusy = false }
            } catch {
                await MainActor.run { errorText = error.localizedDescription; isBusy = false }
            }
        }
    }

    private func retryRekey(_ session: H1ProvisionedLoginSession) {
        isBusy = true
        errorText = nil
        Task {
            do {
                let updated = try await FoundryAPIClient.shared.retryH1ProvisionedLoginRekey(
                    sessionRef: session.sessionRef
                )
                await MainActor.run { loginSession = updated; isBusy = false }
            } catch {
                await MainActor.run { errorText = error.localizedDescription; isBusy = false }
            }
        }
    }
}


private struct H1PageResourceReviewSection: View {
    private struct ObservedPageContext: Identifiable {
        let sourceURL: String
        let observationRef: String
        let reviewMarker: String
        let targetOrigin: String
        var id: String { observationRef }
    }
    let programHandle: String
    let pageURL: String
    let entryReview: FoundryH1SignupEntryReview?
    @Binding var resourceReview: FoundryH1ResourceReview?
    var authenticatedSessionRef: String? = nil
    @State private var expanded = false
    @State private var observation: FoundryH1SignupEntryObservation?
    @State private var selected: Set<String> = []
    @State private var observedReview: FoundryH1SignupEntryReview?
    @State private var contextPageURL = ""
    @State private var recentPageContexts: [ObservedPageContext] = []
    @State private var selectedContextRefs: Set<String> = []
    @State private var handoffReview: H1AuthenticatedResourceHandoffReview?
    @State private var handoffEnvelopeID: String?
    @State private var handoffResult: H1AuthenticatedResourceHandoffResult?
    @State private var handoffNeedsReconciliation = false
    @State private var moduleCollectionEnvelopeID: String?
    @State private var moduleCollectionResult: FoundryH1ModuleCollectionResult?
    @State private var working = false
    @State private var message: String?

    private var moduleCollectionInProgress: Bool {
        moduleCollectionEnvelopeID != nil
    }

    var body: some View {
        DisclosureGroup("Review page resources", isExpanded: $expanded) {
            VStack(alignment: .leading, spacing: 8) {
                Text("Observe this page's scripts, styles, images, and fonts, then select the resources it needs. Selecting a resource outside the target scope approves that exact page dependency for loading on this page. It does not authorize navigation or security testing on its host, and creates no account.")
                Button("Observe this page's resources") { Task { await observe() } }
                    .disabled(working || handoffNeedsReconciliation || moduleCollectionInProgress || programHandle.isEmpty || pageURL.isEmpty)
                if let observation {
                    if let requests = observation.targetRequestsSent {
                        Text("\(requests) request(s) · \(observation.observationStatus)")
                    } else if let navigations = observation.navigationCount {
                        Text("\(navigations) native page navigation(s); subresource count not measured.")
                    } else {
                        Text("Native page observed; request count not measured.")
                    }
                    Button("Select in-scope startup resources") {
                        selected.formUnion((observation.resourceCandidates ?? []).filter { $0.isInScopeStartupResource }.map { $0.id })
                        resourceReview = nil
                    }.disabled(working || handoffNeedsReconciliation || moduleCollectionInProgress)
                    ForEach(observation.resourceCandidates ?? []) { resource in
                        Toggle(isOn: Binding(
                            get: { selected.contains(resource.id) },
                            set: { value in
                                if value { selected.insert(resource.id) } else { selected.remove(resource.id) }
                                resourceReview = nil
                            }
                        )) {
                            Text("\(resource.resourceType): \(resource.url)\(resource.scopeEligible ? " — in target scope" : " — approve page dependency only")\(resource.isDeferred ? " — optional deferred import" : "")")
                                .textSelection(.enabled)
                        }.disabled(working || handoffNeedsReconciliation || moduleCollectionInProgress)
                    }
                    Text("Additional exact pages")
                        .font(.headline)
                    Text("If this workflow needs another URL, observe that exact page and select it here to permit the same reviewed resources there.")
                    TextField("Exact continuation page URL", text: $contextPageURL)
                        .textFieldStyle(.roundedBorder)
                        .disabled(working || handoffNeedsReconciliation || moduleCollectionInProgress)
                    Button("Observe additional page") { Task { await observeContext() } }
                        .disabled(working || handoffNeedsReconciliation || moduleCollectionInProgress || contextPageURL.isEmpty || contextPageURL == pageURL)
                    ForEach(recentPageContexts) { context in
                        Toggle(isOn: Binding(
                            get: { selectedContextRefs.contains(context.observationRef) },
                            set: { value in
                                if value { selectedContextRefs.insert(context.observationRef) }
                                else { selectedContextRefs.remove(context.observationRef) }
                                resourceReview = nil
                            }
                        )) {
                            Text(context.sourceURL).textSelection(.enabled)
                        }.disabled(working || handoffNeedsReconciliation || moduleCollectionInProgress)
                    }
                    Button("Review selected page resources") { Task { await reviewSelection() } }
                        .disabled(working || handoffNeedsReconciliation || moduleCollectionInProgress || selected.isEmpty)
                }
                if let resourceReview {
                    Text("Page resources reviewed and bound to this exact page.")
                        .foregroundColor(.green)
                    Text(resourceReview.nativeResourceManifestDigest).textSelection(.enabled)
                    if resourceReview.moduleCollectionWorkflow != nil {
                        Button(moduleCollectionInProgress
                               ? (moduleCollectionResult == nil ? "Recover module collection" : "Continue module collection")
                               : "Observe module dependencies") { Task { await observeModules() } }
                            .disabled(working || handoffNeedsReconciliation)
                        Text("Reads the reviewed scripts and their eligible imports in bounded batches. Continue until the complete graph is ready, then select and review its resources.")
                        if moduleCollectionInProgress, let progress = moduleCollectionResult {
                            Text("\(progress.targetRequestsSent) source request(s) completed; \(progress.pendingCount) queued. Resources become reviewable only after collection finishes.")
                            Text(progress.collectionRef).textSelection(.enabled)
                        }
                    }
                    if authenticatedSessionRef != nil {
                        Button("Review resource handoff") { Task { await reviewHandoff() } }
                            .disabled(working || handoffNeedsReconciliation || moduleCollectionInProgress || handoffResult != nil)
                        Text("Review a separate signed transition before applying these resources to the verified window. Applying preserves its account session and does not navigate or reload the page.")
                        if let handoffReview {
                            Text("Current policy: \(handoffReview.previousNativeResourceManifestDigest ?? "none")")
                                .textSelection(.enabled)
                            Text("Reviewed replacement: \(handoffReview.nativeResourceManifestDigest)")
                                .textSelection(.enabled)
                            if handoffNeedsReconciliation {
                                Button("Reconcile resource handoff") { Task { await applyHandoff(reconcile: true) } }
                                    .disabled(working)
                                Text("Check the existing transition without reinstalling it.")
                            } else if handoffResult == nil {
                                Button("Sign and apply reviewed resource handoff") { Task { await applyHandoff(reconcile: false) } }
                                    .disabled(working || handoffNeedsReconciliation || moduleCollectionInProgress)
                            }
                        }
                        if let handoffResult {
                            Text("Reviewed resource policy applied; the verified session is preserved.")
                                .foregroundColor(.green)
                            Text(handoffResult.receiptRef).textSelection(.enabled)
                            Text("No navigation or reload was performed.")
                        }
                    }
                }
                if let message { Text(message).foregroundColor(.orange) }
            }.padding(.top, 6)
        }
        .onChange(of: programHandle) { _ in reset() }
        .onChange(of: pageURL) { _ in reset() }
        .onChange(of: authenticatedSessionRef) { _ in reset() }
        .onChange(of: resourceReview?.nativeResourceManifestDigest) { _ in resetHandoff() }
    }

    private func resetHandoff() {
        handoffReview = nil
        handoffEnvelopeID = nil
        handoffResult = nil
        handoffNeedsReconciliation = false
    }

    private func reset(keepingContexts: Bool = false) {
        observation = nil
        observedReview = nil
        resourceReview = nil
        selected = []
        message = nil
        moduleCollectionEnvelopeID = nil
        moduleCollectionResult = nil
        resetHandoff()
        if !keepingContexts {
            contextPageURL = ""
            recentPageContexts = []
            selectedContextRefs = []
        }
    }

    @MainActor private func reviewHandoff() async {
        guard let authenticatedSessionRef, let resourceReview else { return }
        let page = pageURL
        let handle = programHandle
        resetHandoff()
        working = true
        message = nil
        defer { working = false }
        do {
            let reviewed = try await FoundryAPIClient.shared.reviewH1AuthenticatedResourceHandoff(
                sessionRef: authenticatedSessionRef, resourceReview: resourceReview
            )
            guard self.authenticatedSessionRef == authenticatedSessionRef,
                  programHandle == handle, pageURL == page,
                  reviewed.targetHandle == handle, reviewed.pageURL == page,
                  self.resourceReview?.nativeResourceManifestDigest == resourceReview.nativeResourceManifestDigest else {
                throw FoundryAPIError.decodingFailed("The signed-in page or resource selection changed")
            }
            handoffReview = reviewed
        } catch { message = error.localizedDescription }
    }

    @MainActor private func applyHandoff(reconcile: Bool) async {
        guard !moduleCollectionInProgress, let handoffReview, let resourceReview,
              authenticatedSessionRef == handoffReview.loginSessionRef else { return }
        working = true
        message = nil
        defer { working = false }
        do {
            let client = FoundryAPIClient.shared
            let envelopeID: String
            if reconcile {
                guard let existing = handoffEnvelopeID, handoffNeedsReconciliation else { return }
                envelopeID = existing
            } else {
                let signed = try await client.createAuthorizationEnvelope(
                    researcherIdentity: handoffReview.researcherIdentity,
                    targetHandle: handoffReview.targetHandle,
                    authorizedOrigins: [handoffReview.targetOrigin],
                    authorizationBasis: "Reviewed authenticated resource handoff \(handoffReview.reviewMarker) \(handoffReview.reviewRef) \(handoffReview.nativeResourceManifestDigest)",
                    allowedWorkflows: [handoffReview.workflow], disclosureAttestation: true,
                    maxAccountsPerService: 0, ttlDays: 1
                )
                envelopeID = signed.envelopeId
                handoffEnvelopeID = envelopeID
                handoffNeedsReconciliation = true
            }
            let result = try await (reconcile
                ? client.reconcileH1AuthenticatedResourceHandoff(review: handoffReview, resourceReview: resourceReview, envelopeId: envelopeID)
                : client.applyH1AuthenticatedResourceHandoff(review: handoffReview, resourceReview: resourceReview, envelopeId: envelopeID))
            guard self.authenticatedSessionRef == result.loginSessionRef,
                  pageURL == result.pageURL,
                  self.resourceReview?.nativeResourceManifestDigest == result.nativeResourceManifestDigest else {
                throw FoundryAPIError.decodingFailed("Resource handoff completed for a changed view; reconcile its receipt")
            }
            handoffResult = result
            handoffNeedsReconciliation = false
        } catch { message = error.localizedDescription }
    }

    @MainActor private func observe() async {
        let handle = programHandle
        let page = pageURL
        reset(keepingContexts: true)
        working = true
        defer { working = false }
        do {
            let client = FoundryAPIClient.shared
            let authenticatedReview: H1AuthenticatedResourceReview?
            let reviewed: FoundryH1SignupEntryReview
            if let authenticatedSessionRef {
                let value = try await client.reviewH1AuthenticatedResources(sessionRef: authenticatedSessionRef)
                guard value.targetHandle == handle, value.pageURL == page else {
                    throw FoundryAPIError.decodingFailed("The signed-in page changed; review it again")
                }
                authenticatedReview = value
                reviewed = value.pageReview
            } else {
                authenticatedReview = nil
                reviewed = try await client.reviewH1SignupEntry(
                    programHandle: handle, targetURL: page, resourceDiscoveryOnly: true
                )
            }
            if let entryReview {
                guard entryReview.targetHandle == reviewed.targetHandle,
                      entryReview.targetOrigin == reviewed.targetOrigin,
                      entryReview.targetURL == reviewed.targetURL,
                      entryReview.reviewMarker == reviewed.reviewMarker else {
                    throw FoundryAPIError.decodingFailed("Program scope changed; review the signup page again")
                }
            }
            guard reviewed.targetHandle == handle, reviewed.targetURL == page,
                  reviewed.isResourceDiscoveryOnly,
                  let workflow = reviewed.workflow else {
                throw FoundryAPIError.decodingFailed("Page review changed")
            }
            let signed = try await client.createAuthorizationEnvelope(
                researcherIdentity: reviewed.researcherIdentity,
                targetHandle: handle, authorizedOrigins: [reviewed.targetOrigin],
                authorizationBasis: "Reviewed page resource observation \(reviewed.reviewMarker) \(reviewed.reviewRef)",
                allowedWorkflows: [workflow], disclosureAttestation: true,
                maxAccountsPerService: 0, ttlDays: 1
            )
            let value: FoundryH1SignupEntryObservation
            if let authenticatedReview {
                value = try await client.observeH1AuthenticatedResources(
                    review: authenticatedReview, envelopeId: signed.envelopeId
                )
            } else {
                value = try await client.observeH1PageResources(review: reviewed, envelopeId: signed.envelopeId)
            }
            guard programHandle == handle, pageURL == page,
                  value.reviewRef == reviewed.reviewRef, value.sourceURL == page else {
                throw FoundryAPIError.decodingFailed("Observed page changed; review its exact destination first")
            }
            observedReview = reviewed
            observation = value
            recentPageContexts.removeAll {
                $0.reviewMarker != reviewed.reviewMarker || $0.targetOrigin != reviewed.targetOrigin
            }
            selectedContextRefs.formIntersection(recentPageContexts.map { $0.observationRef })
        } catch { message = error.localizedDescription }
    }

    @MainActor private func reviewSelection() async {
        guard let observation, let observedReview,
              let ref = observation.observationRef else { return }
        let handle = programHandle
        let page = pageURL
        let selection = selected
        let contextSelection = selectedContextRefs
        let contextRefs = recentPageContexts.filter { contextSelection.contains($0.observationRef) }.map { $0.observationRef }
        working = true
        resourceReview = nil
        message = nil
        defer { working = false }
        do {
            let value = try await FoundryAPIClient.shared.reviewH1PageResources(
                programHandle: handle, observationRef: ref,
                resources: (observation.resourceCandidates ?? []).filter { selection.contains($0.id) },
                approvedPageDependencyIDs: Set((observation.resourceCandidates ?? []).filter {
                    selection.contains($0.id) && !$0.scopeEligible
                }.map { $0.id }),
                additionalContextObservationRefs: contextRefs
            )
            guard programHandle == handle, pageURL == page, selected == selection,
                  selectedContextRefs == contextSelection,
                  !value.accountCreationAuthority, value.sourceObservationRef == ref,
                  (value.additionalContextObservationRefs ?? []) == contextRefs,
                  value.reviewMarker == observedReview.reviewMarker,
                  value.targetOrigin == observedReview.targetOrigin,
                  value.manifestValue["source_url"] as? String == page else {
                throw FoundryAPIError.decodingFailed("Page resource review changed")
            }
            resourceReview = value
        } catch { message = error.localizedDescription }
    }

    @MainActor private func observeContext() async {
        guard let observedReview else { return }
        let handle = programHandle
        let primaryPage = pageURL
        let contextPage = contextPageURL
        working = true
        message = nil
        defer { working = false }
        do {
            let client = FoundryAPIClient.shared
            let reviewed = try await client.reviewH1SignupEntry(
                programHandle: handle, targetURL: contextPage, resourceDiscoveryOnly: true
            )
            guard reviewed.targetHandle == handle, reviewed.targetURL == contextPage,
                  reviewed.targetOrigin == observedReview.targetOrigin,
                  reviewed.reviewMarker == observedReview.reviewMarker,
                  reviewed.isResourceDiscoveryOnly, let workflow = reviewed.workflow else {
                throw FoundryAPIError.decodingFailed("The additional page must match this program's current origin and review")
            }
            let signed = try await client.createAuthorizationEnvelope(
                researcherIdentity: reviewed.researcherIdentity,
                targetHandle: handle, authorizedOrigins: [reviewed.targetOrigin],
                authorizationBasis: "Reviewed exact additional page observation \(reviewed.reviewMarker) \(reviewed.reviewRef)",
                allowedWorkflows: [workflow], disclosureAttestation: true,
                maxAccountsPerService: 0, ttlDays: 1
            )
            let value = try await client.observeH1PageResources(review: reviewed, envelopeId: signed.envelopeId)
            guard programHandle == handle, pageURL == primaryPage, contextPageURL == contextPage,
                  self.observedReview?.reviewMarker == reviewed.reviewMarker,
                  value.reviewRef == reviewed.reviewRef, value.sourceURL == contextPage,
                  let reference = value.observationRef else {
                throw FoundryAPIError.decodingFailed("The observed additional page changed")
            }
            recentPageContexts.removeAll { $0.sourceURL == contextPage }
            recentPageContexts.append(ObservedPageContext(
                sourceURL: contextPage, observationRef: reference,
                reviewMarker: reviewed.reviewMarker, targetOrigin: reviewed.targetOrigin
            ))
            recentPageContexts = Array(recentPageContexts.suffix(7))
            selectedContextRefs.formIntersection(recentPageContexts.map { $0.observationRef })
            resourceReview = nil
            message = "Additional page observed. Select it above to include its exact URL in the resource review."
        } catch { message = error.localizedDescription }
    }

    @MainActor private func observeModules() async {
        guard let resourceReview, let observedReview,
              let workflow = resourceReview.moduleCollectionWorkflow,
              observation?.observationRef == resourceReview.sourceObservationRef else { return }
        let handle = programHandle
        let page = pageURL
        working = true
        message = "Reading the next bounded batch of module dependencies…"
        defer { working = false }
        do {
            let client = FoundryAPIClient.shared
            let envelopeID: String
            if let existing = moduleCollectionEnvelopeID { envelopeID = existing }
            else {
                let signed = try await client.createAuthorizationEnvelope(
                    researcherIdentity: observedReview.researcherIdentity,
                    targetHandle: handle, authorizedOrigins: [resourceReview.targetOrigin],
                    authorizationBasis: "Reviewed bounded module collection \(resourceReview.reviewMarker) \(resourceReview.sourceObservationRef) \(resourceReview.nativeResourceManifestDigest)",
                    allowedWorkflows: [workflow], disclosureAttestation: true,
                    maxAccountsPerService: 0, ttlDays: 1
                )
                envelopeID = signed.envelopeId
                moduleCollectionEnvelopeID = envelopeID
                moduleCollectionResult = nil
            }
            let previous = moduleCollectionResult
            let progress: FoundryH1ModuleCollectionResult
            if let previous {
                progress = try await client.continueH1ModuleCollection(collectionRef: previous.collectionRef)
            } else {
                // Repeating start with this exact envelope recovers its receipt;
                // the backend does not repeat a batch or allocate another budget.
                progress = try await client.startH1ModuleCollection(
                    programHandle: handle, review: resourceReview, envelopeId: envelopeID
                )
            }
            guard programHandle == handle, pageURL == page,
                  self.resourceReview?.nativeResourceManifestDigest == resourceReview.nativeResourceManifestDigest,
                  previous == nil || (previous?.collectionRef == progress.collectionRef
                    && (previous?.targetRequestsSent ?? 0) <= progress.targetRequestsSent) else {
                throw FoundryAPIError.decodingFailed("Module observation changed; review the page again")
            }
            guard let value = progress.observation else {
                moduleCollectionResult = progress
                message = "Batch saved. Continue this collection to complete the dependency graph."
                return
            }
            guard value.reviewRef == observedReview.reviewRef, value.sourceURL == page else {
                throw FoundryAPIError.decodingFailed("Completed module observation changed")
            }
            moduleCollectionResult = progress
            observation = value
            moduleCollectionEnvelopeID = nil
            self.resourceReview = nil
            let candidates = Set((value.resourceCandidates ?? []).map { $0.id })
            selected.formIntersection(candidates)
            message = "Module dependencies observed. Select and review the resources this page needs."
        } catch { message = error.localizedDescription }
    }
}
