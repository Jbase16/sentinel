import Foundation

// MARK: - Core Entities

public struct FindingDTO: Identifiable, Codable, Equatable {
    public let id: String
    public let title: String?
    public let message: String?
    public let tool: String?
    public let type: String
    public let severity: String
    public let description: String?
    // Canonical /v1/scans/results finding views do not include a timestamp.
    public let created_at: Double?
    // Populated by bounty-report endpoint; nil during live scan stream
    public let target: String?
    public let asset: String?
    public let duplicateInfo: DuplicateInfo?

    enum CodingKeys: String, CodingKey {
        case id, title, message, tool, type, severity, description, created_at, target, asset
        case duplicateInfo = "duplicate_info"
    }
}

// MARK: - Dedup / Bounty Report Models

/// Duplicate-detection annotation attached to a finding by the bounty-report endpoint.
public struct DuplicateInfo: Codable, Equatable {
    public let isDuplicate: Bool
    public let firstSeenAt: String?
    public let firstSession: String?
    public let seenCount: Int
    public let annotation: String?   // e.g. "NEW" or "DUPLICATE (first seen …, 3x)"

    enum CodingKeys: String, CodingKey {
        case isDuplicate  = "is_duplicate"
        case firstSeenAt  = "first_seen_at"
        case firstSession = "first_session"
        case seenCount    = "seen_count"
        case annotation
    }
}

/// One entry in the `reports` array returned by GET /v1/scans/bounty-report.
public struct BountyFindingReport: Decodable, Identifiable {
    public var id: String {
        canonicalSessionId.map { "\($0):\(findingId)" } ?? findingId
    }
    public let findingId: String
    public let canonicalSessionId: String?
    public let sourceRevision: String?
    public let title: String
    public let severity: String
    public let cvssScore: Double?
    public let cvssVector: String?
    public let cvssLabel: String?
    public let asset: String?
    public let summary: String?
    public let stepsToReproduce: [String]?
    public let impact: String?
    public let remediation: String?
    public let markdown: String
    public let duplicateInfo: DuplicateInfo?

    enum CodingKeys: String, CodingKey {
        case title, severity, asset, summary, impact, remediation, markdown
        case findingId      = "finding_id"
        case canonicalSessionId = "canonical_session_id"
        case sourceRevision = "source_revision"
        case cvssScore      = "cvss_score"
        case cvssVector     = "cvss_vector"
        case cvssLabel      = "cvss_label"
        case stepsToReproduce = "steps_to_reproduce"
        case duplicateInfo  = "duplicate_info"
    }
}

/// One navigation request for an exact finding in a reviewed source snapshot.
public struct VerifyFindingRequest: Identifiable, Equatable {
    public let id: UUID
    public let canonicalSessionId: String
    public let findingId: String
    public let sourceRevision: String

    public init(
        id: UUID = UUID(), canonicalSessionId: String,
        findingId: String, sourceRevision: String
    ) {
        self.id = id
        self.canonicalSessionId = canonicalSessionId
        self.findingId = findingId
        self.sourceRevision = sourceRevision
    }
}

/// Top-level response from GET /v1/scans/bounty-report.
public struct BountyReportResponse: Decodable {
    public let sessionId: String?
    public let canonicalRevision: String?
    public let target: String?
    public let count: Int
    public let markdown: String       // Full combined Markdown document
    public let reports: [BountyFindingReport]

    enum CodingKeys: String, CodingKey {
        case count, markdown, reports, target
        case sessionId = "session_id"
        case canonicalRevision = "canonical_revision"
    }

    // Explicit init so we can construct empty responses (e.g. HTTP 204)
    public init(sessionId: String?, target: String?, count: Int, markdown: String, reports: [BountyFindingReport], canonicalRevision: String? = nil) {
        self.sessionId = sessionId
        self.canonicalRevision = canonicalRevision
        self.target = target
        self.count = count
        self.markdown = markdown
        self.reports = reports
    }
}

// MARK: - Sentinel Results

public struct SentinelResults: Decodable {
    public let canonicalRevision: String?
    public let scan: ScanSummary?
    public let summary: ResultsSummary?
    public let findings: [FindingDTO]?
    public let issues: [JSONDict]?
    public let killchain: Killchain?
    public let phaseResults: [String: [JSONDict]]?
    public let evidence: [EvidenceSummary]?
    public let behavioralOneClick: BehavioralOneClickPhaseSummary?
    public let crossPrincipalElection: CrossPrincipalElectionStatus?
    public let logs: [String]?

    enum CodingKeys: String, CodingKey {
        case scan, summary, findings, issues, killchain, logs, evidence
        case canonicalRevision = "canonical_revision"
        case phaseResults = "phase_results"
        case behavioralOneClick = "behavioral_one_click"
        case crossPrincipalElection = "cross_principal_election"
    }
}

public struct CrossPrincipalElectionStatus: Decodable {
    public let status: String
    public let reason: String?
    public let signupJobId: String?
    public let signupAttemptId: String?

    public var pendingSignupJobId: String? {
        guard status == "blocked",
              reason == "signup_account_verification_pending",
              let signupJobId, !signupJobId.isEmpty else { return nil }
        return signupJobId
    }

    public var pendingRecoveryAttemptId: String? {
        guard status == "blocked",
              reason == "h1_signup_attempt_recovery_required",
              let signupAttemptId, !signupAttemptId.isEmpty else { return nil }
        return signupAttemptId
    }

    enum CodingKeys: String, CodingKey {
        case status, reason
        case signupJobId = "signup_job_id"
        case signupAttemptId = "signup_attempt_id"
    }
}

public struct BehavioralOneClickPhaseSummary: Decodable, Equatable {
    public let status: String
    public let resultStatus: String?
    public let findingId: String?
    public let findingType: String?
    public let receiptId: String?
    public let receiptState: String?
    public let receiptReused: Bool?
    public let cleanupStatus: String?
    public let cleanupStepsCompleted: Int?
    public let profileMode: String?
    public let observationClassification: String?
    public let ownedStatePossible: Bool?
    public let observationCount: Int?
    public let adaptiveExecutionStatus: String?
    public let independentProofStatus: String?
    public let nativeArtifactLineage: NativeArtifactLineageSummary?
    public let accountFlowResearch: H1AccountResearchContext?
    public let reason: String?

    enum CodingKeys: String, CodingKey {
        case status, reason
        case resultStatus = "result_status"
        case findingId = "finding_id"
        case findingType = "finding_type"
        case receiptId = "receipt_id"
        case receiptState = "receipt_state"
        case receiptReused = "receipt_reused"
        case cleanupStatus = "cleanup_status"
        case cleanupStepsCompleted = "cleanup_steps_completed"
        case profileMode = "profile_mode"
        case observationClassification = "observation_classification"
        case ownedStatePossible = "owned_state_possible"
        case observationCount = "observation_count"
        case adaptiveExecutionStatus = "adaptive_execution_status"
        case independentProofStatus = "independent_proof_status"
        case nativeArtifactLineage = "native_artifact_lineage"
        case accountFlowResearch = "account_flow_research"
    }
}

/// Server-bound account context for continuing a scan; it grants no action authority.
public struct H1AccountResearchContext: Decodable, Equatable {
    public let mode: String
    public let programHandle: String
    public let origin: String
    public let identityURL: String
    public let emailPointer: String
    public let authMode: String
    public let envelopeId: String
    public let sourcePersonaId: String
    public let peerPersonaId: String

    enum CodingKeys: String, CodingKey {
        case mode, origin
        case programHandle = "program_handle"
        case identityURL = "identity_url"
        case emailPointer = "email_pointer"
        case authMode = "auth_mode"
        case envelopeId = "envelope_id"
        case sourcePersonaId = "source_persona_id"
        case peerPersonaId = "peer_persona_id"
    }

    func isBound(to target: String) -> Bool {
        mode == "h1_derived_artifact_capture"
            && programHandle.range(of: "^[a-z0-9][a-z0-9_-]{0,127}\\z", options: .regularExpression) != nil
            && GhostNativeResourceManifest.canonicalURLOrigin(origin + "/") == origin
            && GhostNativeResourceManifest.canonicalPageURLOrigin(target) == origin
            && GhostNativeResourceManifest.canonicalURLOrigin(identityURL) == origin
            && URLComponents(string: identityURL)?.query == nil
            && ["cookie_only", "airtable_hydration_cookie"].contains(authMode)
            && (2...256).contains(emailPointer.count) && emailPointer.hasPrefix("/")
            && !emailPointer.unicodeScalars.contains(where: { $0.value < 32 || $0.value == 127 })
            && sourcePersonaId != peerPersonaId
            && [envelopeId, sourcePersonaId, peerPersonaId].allSatisfy {
                $0.range(of: "^[0-9a-f]{32}\\z", options: .regularExpression) != nil
            }
    }
}

public struct NativeArtifactLineageSummary: Decodable, Equatable {
    public let status: String
    public let captureRef: String?
    public let leadManifestDigest: String?
    public let candidateCount: Int
    public let candidates: [NativeArtifactLeadSummary]
    public let executable: Bool
    public let findingAuthority: Bool
    public let promotionAuthority: Bool

    enum CodingKeys: String, CodingKey {
        case status, executable, candidates
        case captureRef = "capture_ref"
        case leadManifestDigest = "lead_manifest_digest"
        case candidateCount = "candidate_count"
        case findingAuthority = "finding_authority"
        case promotionAuthority = "promotion_authority"
    }
}

public struct NativeArtifactLeadSummary: Decodable, Equatable {
    public let candidateId: String
    public let requiredSourceRefs: [String]?

    enum CodingKeys: String, CodingKey {
        case candidateId = "candidate_id"
        case requiredSourceRefs = "required_source_refs"
    }
}

/// Freezes the completed zero-lead scan before any separate operator action.
struct H1InitialDiscoveryHandoff: Identifiable, Equatable {
    let sourceScanId: String
    let sourceScanTarget: String
    let originalReceiptId: String
    let accountResearch: H1AccountResearchContext?
    var id: String { sourceScanId }

    init?(summary: BehavioralOneClickPhaseSummary, scanId: String, target: String) {
        guard UUID(uuidString: scanId) != nil,
              let url = URLComponents(string: target),
              ["http", "https"].contains(url.scheme?.lowercased() ?? ""),
              url.host != nil, url.user == nil, url.password == nil,
              summary.status == "completed_no_finding",
              summary.receiptState == "completed", summary.receiptReused == false,
              let receiptId = summary.receiptId, !receiptId.isEmpty,
              let lineage = summary.nativeArtifactLineage,
              lineage.status == "analyzed", lineage.candidateCount == 0,
              lineage.candidates.isEmpty, lineage.leadManifestDigest == nil,
              lineage.captureRef?.isEmpty == false,
              !lineage.executable, !lineage.findingAuthority, !lineage.promotionAuthority,
              summary.accountFlowResearch == nil || (
                  summary.profileMode == summary.accountFlowResearch?.mode
                    && summary.accountFlowResearch?.isBound(to: target) == true
              )
        else { return nil }
        sourceScanId = scanId
        sourceScanTarget = target
        originalReceiptId = receiptId
        accountResearch = summary.accountFlowResearch
    }

    func accepts(_ progress: H1GuidedCaptureProgress, envelopeId: String) -> Bool {
        progress.captureRole == H1GuidedCaptureRole.initialScanLead.rawValue
            && progress.sourceScanId == sourceScanId
            && progress.sourceScanEnvelopeId == envelopeId
            && progress.originalScanLead == nil
    }

    func retainedLead(_ result: H1GuidedCaptureResult, envelopeId: String) -> H1ArtifactLeadHandoff? {
        guard result.status == "retained_complete_discovery",
              result.captureRole == H1GuidedCaptureRole.initialScanLead.rawValue,
              result.sourceScanId == sourceScanId,
              result.sourceScanEnvelopeId == envelopeId,
              result.findingAuthority == false, result.promotionAuthority == false,
              result.witnessReceiptId?.isEmpty == false,
              result.cleanupObligationRef?.isEmpty == false,
              let original = result.originalScanLead,
              original.scanId == sourceScanId,
              original.captureRef == result.captureRef,
              original.candidateId == result.candidateId,
              let digest = result.leadManifestDigest
        else { return nil }
        return makeLead(captureRef: result.captureRef, candidateId: result.candidateId, digest: digest)
    }

    func retainedLead(_ response: H1GuidedScanLeads) -> H1ArtifactLeadHandoff? {
        guard response.sessionId == sourceScanId,
              !response.findingAuthority, !response.promotionAuthority,
              response.leads.count == 1, let lead = response.leads.first,
              lead.scanId == sourceScanId, !lead.witnessReceiptId.isEmpty,
              let obligation = response.cleanupObligation,
              obligation.sourceScanId == sourceScanId,
              lead.cleanupObligationRef == obligation.obligationRef
        else { return nil }
        return makeLead(captureRef: lead.captureRef, candidateId: lead.candidateId,
                        digest: lead.leadManifestDigest)
    }

    func verifiedRetirement(_ response: H1GuidedScanLeads) -> H1InitialCleanupVerification? {
        guard let lead = retainedLead(response), let obligation = response.cleanupObligation,
              let proof = response.cleanupVerification,
              obligation.state == "verified", proof.state == "verified", proof.cleanupVerified,
              proof.sourceScanId == sourceScanId, proof.obligationRef == obligation.obligationRef,
              proof.captureRef == lead.sourceCaptureRef, proof.candidateId == lead.sourceCandidateId,
              proof.manifestDigest == lead.leadManifestDigest,
              proof.verifiedReceiptId == obligation.verifiedReceiptId,
              proof.verifiedReceiptId == obligation.retirementReceiptId,
              proof.verifiedReceiptId.range(of: "^behavioral-[0-9a-f]{64}$", options: .regularExpression) != nil,
              proof.captureDigest.range(of: "^capture_set:[0-9a-f]{64}$", options: .regularExpression) != nil,
              proof.phaseRefs.count == 3, Set(proof.phaseRefs).count == 3,
              proof.phaseRefs.allSatisfy({ $0.range(of: "^source_ref:[0-9a-f]{64}$", options: .regularExpression) != nil })
        else { return nil }
        return proof
    }

    private func makeLead(captureRef: String, candidateId: String, digest: String) -> H1ArtifactLeadHandoff? {
        guard captureRef.range(of: "^native_ordered_capture:[0-9a-f]{64}$", options: .regularExpression) != nil,
              candidateId.range(of: "^artifact_lineage_candidate:[0-9a-f]{64}$", options: .regularExpression) != nil
        else { return nil }
        let candidate = NativeArtifactLeadSummary(candidateId: candidateId, requiredSourceRefs: nil)
        let lineage = NativeArtifactLineageSummary(
            status: "analyzed", captureRef: captureRef, leadManifestDigest: digest,
            candidateCount: 1, candidates: [candidate], executable: false,
            findingAuthority: false, promotionAuthority: false
        )
        return H1ArtifactLeadHandoff(
            lineage: lineage, lead: candidate, sourceScanTarget: sourceScanTarget,
            sourceScanId: sourceScanId, isGuidedInitialLead: true,
            accountResearch: accountResearch
        )
    }
}

/// Retirement observes a separate owner-only sequence. Its response must stay
/// bound to the retained lead and never authorizes a finding or promotion.
enum H1InitialRetirementBinding {
    static func accepts(
        _ progress: H1InitialRetirementProgress, lead: H1ArtifactLeadHandoff,
        obligationRef: String, previous: H1InitialRetirementProgress? = nil
    ) -> Bool {
        guard progress.originalScanLead == lead.originalScanLead,
              progress.cleanupObligationRef == obligationRef,
              !progress.findingAuthority, !progress.promotionAuthority,
              progress.receiptId.range(of: "^behavioral-[0-9a-f]{64}$", options: .regularExpression) != nil,
              (0...3).contains(progress.phaseIndex),
              progress.completedPhases == progress.phaseIndex,
              progress.attemptedPhases >= progress.completedPhases,
              progress.attemptedPhases <= 3 else { return false }
        if let previous {
            return progress.sessionRef == previous.sessionRef
                && progress.receiptId == previous.receiptId
                && progress.phaseIndex >= previous.phaseIndex
        }
        return true
    }

    static func canObserve(_ progress: H1InitialRetirementProgress) -> Bool {
        progress.sessionRef != nil && !progress.failedAttempt && !progress.phaseLive && !progress.complete
            && !progress.cleanupVerified && progress.phaseIndex < 3
            && progress.attemptedPhases == progress.completedPhases
    }
}

enum H1InitialRetirementSelection {
    static let locatorKinds: [String: Set<String>] = [
        "creation_resource_locator": ["response_json"],
        "creation_marker_locator": ["request_json"],
        "producer_resource_locator": ["request_path", "request_query", "request_json"],
        "baseline_resource_locator": ["response_json"],
        "owner_read_resource_locator": ["request_path", "request_query"],
        "owner_response_resource_locator": ["response_json"],
        "retirement_resource_locator": ["request_path", "request_query", "request_json"],
    ]
    static let assertionFields = ["marker_pointer", "retirement_pointer"]
    static let template = """
    {
      "creation_resource_locator": {"kind":"response_json","pointer":"/replace-me"},
      "creation_marker_locator": {"kind":"request_json","pointer":"/replace-me"},
      "producer_resource_locator": {"kind":"request_path","pointer":"/replace-me"},
      "baseline_resource_locator": {"kind":"response_json","pointer":"/replace-me"},
      "owner_read_resource_locator": {"kind":"request_path","pointer":"/replace-me"},
      "owner_response_resource_locator": {"kind":"response_json","pointer":"/replace-me"},
      "retirement_resource_locator": {"kind":"request_path","pointer":"/replace-me"},
      "marker_pointer": "/replace-me",
      "retirement_pointer": "/replace-me"
    }
    """

    static func validatedObject(from raw: String) throws -> [String: Any] {
        guard let data = raw.data(using: .utf8),
              let value = try JSONSerialization.jsonObject(with: data) as? [String: Any],
              Set(value.keys) == Set(locatorKinds.keys).union(assertionFields) else {
            throw FoundryAPIError.decodingFailed("Retirement selection requires exactly seven typed locators and two response pointers.")
        }
        for (field, kinds) in locatorKinds {
            guard let locator = value[field] as? [String: String],
                  Set(locator.keys) == Set(["kind", "pointer"]),
                  let kind = locator["kind"], kinds.contains(kind),
                  let pointer = locator["pointer"], validPointer(pointer) else {
                throw FoundryAPIError.decodingFailed("\(field) needs its supported locator kind and a resolved absolute pointer.")
            }
        }
        for field in assertionFields {
            guard let pointer = value[field] as? String, validPointer(pointer) else {
                throw FoundryAPIError.decodingFailed("\(field) needs a resolved response JSON pointer.")
            }
        }
        return value
    }

    private static func validPointer(_ value: String) -> Bool {
        value.hasPrefix("/") && value.count <= 1024 && !value.contains("replace-me")
            && !value.unicodeScalars.contains(where: { $0.value < 32 || $0.value == 127 })
    }
}

/// Preserves the exact read-only URL lead while a separate guided capture runs.
struct H1ArtifactLeadHandoff: Identifiable, Equatable {
    let sourceScanId: String
    let sourceScanTarget: String
    let sourceCaptureRef: String
    let sourceCandidateId: String
    let leadManifestDigest: String
    let requiredSourceRefs: [String]
    let isGuidedInitialLead: Bool
    let accountResearch: H1AccountResearchContext?

    var id: String { "\(sourceScanId):\(sourceCaptureRef):\(sourceCandidateId)" }

    var originalScanLead: H1OriginalScanLead {
        H1OriginalScanLead(
            scanId: sourceScanId,
            captureRef: sourceCaptureRef,
            candidateId: sourceCandidateId
        )
    }

    init?(
        lineage: NativeArtifactLineageSummary,
        lead: NativeArtifactLeadSummary,
        sourceScanTarget: String,
        sourceScanId: String,
        isGuidedInitialLead: Bool = false,
        accountResearch: H1AccountResearchContext? = nil
    ) {
        let source = URLComponents(string: sourceScanTarget)
        guard lineage.status == "analyzed",
              UUID(uuidString: sourceScanId) != nil,
              let source,
              let scheme = source.scheme?.lowercased(),
              scheme == "https" || scheme == "http",
              source.host != nil,
              let captureRef = lineage.captureRef,
              !captureRef.isEmpty,
              let manifestDigest = lineage.leadManifestDigest,
              manifestDigest.count == 64,
              manifestDigest.allSatisfy({ "0123456789abcdef".contains($0) }),
              !lineage.executable,
              !lineage.findingAuthority,
              !lineage.promotionAuthority,
              lineage.candidates.contains(lead),
              accountResearch == nil || accountResearch?.isBound(to: sourceScanTarget) == true
        else { return nil }
        self.sourceScanId = sourceScanId
        self.sourceScanTarget = sourceScanTarget
        self.sourceCaptureRef = captureRef
        self.sourceCandidateId = lead.candidateId
        self.leadManifestDigest = manifestDigest
        self.requiredSourceRefs = lead.requiredSourceRefs ?? []
        self.isGuidedInitialLead = isGuidedInitialLead
        self.accountResearch = accountResearch
    }

    func accepts(_ original: H1OriginalScanLead?, manifestDigest: String?) -> Bool {
        original == originalScanLead && manifestDigest == leadManifestDigest
    }

    func accepts(_ progress: H1GuidedCaptureProgress) -> Bool {
        accepts(progress.originalScanLead, manifestDigest: progress.leadManifestDigest)
    }

    func accepts(_ result: H1GuidedCaptureResult) -> Bool {
        accepts(result.originalScanLead, manifestDigest: result.leadManifestDigest)
            && result.guidedCompletionRef?.isEmpty == false
    }

    func accepts(_ progress: H1DerivedExemplarProgress) -> Bool {
        accepts(progress.originalScanLead, manifestDigest: progress.leadManifestDigest)
    }

    func accepts(_ proposal: H1DerivedExemplarProposal) -> Bool {
        accepts(proposal.originalScanLead, manifestDigest: proposal.leadManifestDigest)
    }

    func accepts(_ reviewed: H1DerivedReviewedProfile) -> Bool {
        accepts(reviewed.originalScanLead, manifestDigest: reviewed.leadManifestDigest)
    }

    func acceptsIdentityURL(_ value: String) -> Bool {
        guard let source = URLComponents(string: sourceScanTarget),
              let identity = URLComponents(string: value),
              let sourceScheme = source.scheme?.lowercased(),
              let identityScheme = identity.scheme?.lowercased(),
              let sourceHost = source.host?.lowercased(),
              let identityHost = identity.host?.lowercased(),
              sourceScheme == identityScheme,
              sourceHost == identityHost,
              source.port == identity.port,
              identity.user == nil,
              identity.password == nil
        else { return false }
        return true
    }

    var sourceOrigin: String? {
        guard let source = URLComponents(string: sourceScanTarget),
              let scheme = source.scheme?.lowercased(),
              let host = source.host?.lowercased()
        else { return nil }
        var origin = URLComponents()
        origin.scheme = scheme
        origin.host = host
        origin.port = source.port
        return origin.string
    }
}

/// Freezes nonsecret H1 request bindings after a separately reviewed profile
/// is released. The private profile stays in the sheet's memory and is placed
/// into the request body only when the operator starts the experiment.
public struct H1ReviewedExperimentBinding {
    let programHandle: String
    let targetOrigin: String
    let identityURL: String
    let captureEnvelopeId: String
    let reviewedEnvelopeId: String
    let ownerPersonaId: String
    let memberPersonaId: String
    let captureRef: String
    let candidateId: String
    let profileRef: String
    let originalScanLead: H1OriginalScanLead
    let leadManifestDigest: String
    let exemplarKind: H1GuidedCaptureRole
    let exemplarCompletionRef: String
    let exemplarCleanupProofRef: String?
    let freshCompletionRef: String
    let profileBindingDigest: String

    init?(
        lead: H1ArtifactLeadHandoff,
        programHandle: String,
        identityURL: String,
        captureEnvelopeId: String,
        ownerPersonaId: String,
        memberPersonaId: String,
        freshCapture: H1GuidedCaptureResult,
        reviewedProfile: H1DerivedReviewedProfile,
        exemplarKind: H1GuidedCaptureRole = .secureExemplar
    ) {
        let program = programHandle.trimmingCharacters(in: .whitespacesAndNewlines)
        let identity = identityURL.trimmingCharacters(in: .whitespacesAndNewlines)
        let envelope = captureEnvelopeId.trimmingCharacters(in: .whitespacesAndNewlines)
        let owner = ownerPersonaId.trimmingCharacters(in: .whitespacesAndNewlines)
        let member = memberPersonaId.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let origin = lead.sourceOrigin,
              lead.acceptsIdentityURL(identity),
              !program.isEmpty, !envelope.isEmpty,
              !owner.isEmpty, !member.isEmpty, owner != member,
              freshCapture.captureRole == H1GuidedCaptureRole.freshForExperiment.rawValue,
              lead.accepts(freshCapture.originalScanLead,
                           manifestDigest: freshCapture.leadManifestDigest),
              let freshCompletionRef = freshCapture.guidedCompletionRef,
              !freshCompletionRef.isEmpty,
              freshCapture.captureRef == reviewedProfile.captureRef,
              freshCapture.candidateId == reviewedProfile.candidateId,
              lead.accepts(reviewedProfile.originalScanLead,
                           manifestDigest: reviewedProfile.leadManifestDigest),
              reviewedProfile.freshCompletionRef == freshCompletionRef,
              let profileBindingDigest = reviewedProfile.profileBindingDigest,
              !profileBindingDigest.isEmpty,
              reviewedProfile.status == "reviewed_profile_available",
              !reviewedProfile.reviewedProfileEnvelopeId.isEmpty,
              !reviewedProfile.profileRef.isEmpty,
              reviewedProfile.privateProfile != nil
        else { return nil }
        let completionRef: String
        let cleanupProofRef: String?
        switch exemplarKind {
        case .secureExemplar:
            guard reviewedProfile.exemplarKind == nil,
                  reviewedProfile.vulnerableCompletionRef == nil,
                  reviewedProfile.exemplarCleanupProofRef == nil,
                  let secure = reviewedProfile.secureCompletionRef,
                  !secure.isEmpty else { return nil }
            completionRef = secure
            cleanupProofRef = nil
        case .vulnerableExemplar:
            guard reviewedProfile.exemplarKind == exemplarKind.rawValue,
                  reviewedProfile.secureCompletionRef == nil,
                  let vulnerable = reviewedProfile.vulnerableCompletionRef,
                  !vulnerable.isEmpty,
                  let proof = reviewedProfile.exemplarCleanupProofRef,
                  !proof.isEmpty else { return nil }
            completionRef = vulnerable
            cleanupProofRef = proof
        case .freshForExperiment, .initialScanLead:
            return nil
        }
        self.programHandle = program
        self.targetOrigin = origin
        self.identityURL = identity
        self.captureEnvelopeId = envelope
        self.reviewedEnvelopeId = reviewedProfile.reviewedProfileEnvelopeId
        self.ownerPersonaId = owner
        self.memberPersonaId = member
        self.captureRef = reviewedProfile.captureRef
        self.candidateId = reviewedProfile.candidateId
        self.profileRef = reviewedProfile.profileRef
        self.originalScanLead = lead.originalScanLead
        self.leadManifestDigest = lead.leadManifestDigest
        self.exemplarKind = exemplarKind
        self.exemplarCompletionRef = completionRef
        self.exemplarCleanupProofRef = cleanupProofRef
        self.freshCompletionRef = freshCompletionRef
        self.profileBindingDigest = profileBindingDigest
    }

    func requestBody(for reviewedProfile: H1DerivedReviewedProfile) -> [String: Any]? {
        guard reviewedProfile.status == "reviewed_profile_available",
              reviewedProfile.captureRef == captureRef,
              reviewedProfile.candidateId == candidateId,
              reviewedProfile.profileRef == profileRef,
              reviewedProfile.reviewedProfileEnvelopeId == reviewedEnvelopeId,
              reviewedProfile.originalScanLead == originalScanLead,
              reviewedProfile.leadManifestDigest == leadManifestDigest,
              reviewedProfile.exemplarKind == (
                  exemplarKind == .vulnerableExemplar ? exemplarKind.rawValue : nil
              ),
              reviewedProfile.secureCompletionRef == (
                  exemplarKind == .secureExemplar ? exemplarCompletionRef : nil
              ),
              reviewedProfile.vulnerableCompletionRef == (
                  exemplarKind == .vulnerableExemplar ? exemplarCompletionRef : nil
              ),
              reviewedProfile.exemplarCleanupProofRef == exemplarCleanupProofRef,
              reviewedProfile.freshCompletionRef == freshCompletionRef,
              reviewedProfile.profileBindingDigest == profileBindingDigest,
              let profile = reviewedProfile.privateProfile
        else { return nil }
        return [
            "envelope_id": captureEnvelopeId,
            "reviewed_profile_envelope_id": reviewedEnvelopeId,
            "h1_program_handle": programHandle,
            "target_origin": targetOrigin,
            "capture_ref": captureRef,
            "candidate_id": candidateId,
            "owner_persona_id": ownerPersonaId,
            "member_persona_id": memberPersonaId,
            "identity_url": identityURL,
            "credential_mode": "native_cookie",
            "reviewed_profile_ref": profileRef,
            "original_scan_lead": originalScanLead.requestBody,
            "profile": profile,
            "promote_confirmed_effect": true,
        ]
    }
}

/// The operator selects paths in the captured exchanges. The server resolves
/// and checks every value against its private native records before proposing
/// a profile; this JSON never grants execution authority on its own.
enum H1ExemplarSelection {
    static let locatorFields = [
        "creation_marker_locator", "creation_resource_locator",
        "producer_resource_locator", "baseline_resource_locator",
        "producer_member_locator", "producer_recipient_locator",
        "revoke_resource_locator", "revoke_member_locator",
        "direct_resource_locator", "cleanup_resource_locator",
    ]
    static let assertionFields = [
        "effect_pointer", "revoke_pointer", "cleanup_pointer", "denial_pointer",
    ]
    private static let locatorKinds: Set<String> = [
        "request_json", "request_form", "request_path", "request_query", "response_json",
    ]

    static let template = """
    {
      "creation_marker_locator": {"kind":"request_json","pointer":"/replace-me"},
      "creation_resource_locator": {"kind":"response_json","pointer":"/replace-me"},
      "producer_resource_locator": {"kind":"request_path","pointer":"/replace-me"},
      "baseline_resource_locator": {"kind":"response_json","pointer":"/replace-me"},
      "producer_member_locator": {"kind":"response_json","pointer":"/replace-me"},
      "producer_recipient_locator": {"kind":"request_json","pointer":"/replace-me"},
      "revoke_resource_locator": {"kind":"request_path","pointer":"/replace-me"},
      "revoke_member_locator": {"kind":"request_path","pointer":"/replace-me"},
      "direct_resource_locator": {"kind":"request_path","pointer":"/replace-me"},
      "cleanup_resource_locator": {"kind":"request_path","pointer":"/replace-me"},
      "effect_pointer": "/replace-me",
      "revoke_pointer": "/replace-me",
      "cleanup_pointer": "/replace-me",
      "denial_pointer": "/replace-me"
    }
    """

    static func validatedObject(from raw: String) throws -> [String: Any] {
        let value = try selectionObject(from: raw)
        for field in locatorFields {
            guard let locator = value[field] as? [String: String],
                  Set(locator.keys) == Set(["kind", "pointer"]),
                  let kind = locator["kind"], locatorKinds.contains(kind),
                  let pointer = locator["pointer"], validPointer(pointer, maxLength: 1024)
            else { throw SelectionError("\(field) needs a supported kind and an absolute pointer.") }
        }
        for field in assertionFields {
            guard let pointer = value[field] as? String,
                  validPointer(pointer, maxLength: 256)
            else { throw SelectionError("\(field) needs an absolute response JSON pointer.") }
        }
        return value
    }

    static func applying(
        _ candidate: H1DerivedLocatorSuggestionCandidate,
        to field: String,
        in raw: String
    ) throws -> String {
        var selection = try selectionObject(from: raw)
        guard !candidate.evidenceSourceRefs.isEmpty,
              candidate.evidenceSourceRefs.allSatisfy({ $0.hasPrefix("source_ref:") })
        else { throw SelectionError("Suggested path has no bound source evidence.") }
        if locatorFields.contains(field) {
            guard let kind = candidate.kind, locatorKinds.contains(kind),
                  validPointer(candidate.pointer, maxLength: 1024)
            else { throw SelectionError("Suggested locator is invalid for \(field).") }
            selection[field] = ["kind": kind, "pointer": candidate.pointer]
        } else if assertionFields.contains(field) {
            guard candidate.kind == nil,
                  validPointer(candidate.pointer, maxLength: 256)
            else { throw SelectionError("Suggested response pointer is invalid for \(field).") }
            selection[field] = candidate.pointer
        } else {
            throw SelectionError("Suggestion field is not part of this selection.")
        }
        let data = try JSONSerialization.data(
            withJSONObject: selection, options: [.prettyPrinted, .sortedKeys]
        )
        guard let updated = String(data: data, encoding: .utf8) else {
            throw SelectionError("Could not render the updated selection.")
        }
        return updated
    }

    private static func selectionObject(from raw: String) throws -> [String: Any] {
        guard let data = raw.data(using: .utf8),
              let value = try JSONSerialization.jsonObject(with: data) as? [String: Any]
        else { throw SelectionError("Enter a JSON object with the 14 selection fields.") }
        guard Set(value.keys) == Set(locatorFields + assertionFields) else {
            throw SelectionError("Selection must contain exactly the 10 locator and 4 assertion fields shown in the template.")
        }
        return value
    }

    private static func validPointer(_ pointer: String, maxLength: Int) -> Bool {
        pointer.hasPrefix("/") && pointer.count <= maxLength
            && !pointer.contains("replace-me")
            && !pointer.unicodeScalars.contains(where: { $0.value < 32 || $0.value == 127 })
    }

    private struct SelectionError: LocalizedError {
        let message: String
        init(_ message: String) { self.message = message }
        var errorDescription: String? { message }
    }
}

extension H1DerivedLocatorSuggestions {
    func isBound(to sessionRef: String, freshCaptureRef: String, freshCandidateId: String) -> Bool {
        guard schemaVersion == 1, status == "review_required",
              self.sessionRef == sessionRef,
              self.freshCaptureRef == freshCaptureRef,
              self.freshCandidateId == freshCandidateId,
              !targetTrafficSent, !executable, !findingAuthority, !promotionAuthority,
              Set(fields.keys) == Set(H1ExemplarSelection.locatorFields + H1ExemplarSelection.assertionFields)
        else { return false }
        return fields.allSatisfy { entry in
            let name = entry.key
            let field = entry.value
            let expectedStatus = field.candidateCount == 0 ? "missing"
                : field.candidateCount == 1 ? "unique" : "ambiguous"
            guard field.status == expectedStatus,
                  field.candidateCount >= field.candidates.count,
                  (field.candidateCount == 0) == field.candidates.isEmpty
            else { return false }
            return field.candidates.allSatisfy { candidate in
                let locator = H1ExemplarSelection.locatorFields.contains(name)
                return candidate.pointer.hasPrefix("/")
                    && (locator ? candidate.kind != nil : candidate.kind == nil)
                    && !candidate.evidenceSourceRefs.isEmpty
            }
        }
    }
}

public struct ScanSummary: Decodable {
    public let target: String?
    public let modules: [String]?
    public let status: String?
    public let startedAt: String?
    public let finishedAt: String?
    public let durationMs: Int?
    public let error: String?
    public let sessionId: String?

    enum CodingKeys: String, CodingKey {
        case target, modules, status, error
        case startedAt = "started_at"
        case finishedAt = "finished_at"
        case durationMs = "duration_ms"
        case sessionId = "session_id"
    }
}

public struct ResultsSummary: Decodable {
    public let counts: ResultCounts?
    public let ai: AIStatus?
}

public struct ResultCounts: Decodable {
    public let findings: Int
    public let issues: Int
    public let killchainEdges: Int
    public let logs: Int
    public let phaseResults: [String: Int]

    enum CodingKeys: String, CodingKey {
        case findings, issues, logs
        case killchainEdges = "killchain_edges"
        case phaseResults = "phase_results"
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        findings = try container.decodeIfPresent(Int.self, forKey: .findings) ?? 0
        issues = try container.decodeIfPresent(Int.self, forKey: .issues) ?? 0
        killchainEdges = try container.decodeIfPresent(Int.self, forKey: .killchainEdges) ?? 0
        logs = try container.decodeIfPresent(Int.self, forKey: .logs) ?? 0
        phaseResults =
            try container.decodeIfPresent([String: Int].self, forKey: .phaseResults) ?? [:]
    }
}

public struct Killchain: Decodable {
    public let edges: [JSONDict]?
    public let attackPaths: [[String]]?
    public let graphAttackPaths: [[String]]?
    public let degradedPaths: [[String]]?
    public let recommendedPhases: [String]?

    enum CodingKeys: String, CodingKey {
        case edges
        case attackPaths = "attack_paths"
        case graphAttackPaths = "graph_attack_paths"
        case degradedPaths = "degraded_paths"
        case recommendedPhases = "recommended_phases"
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        edges = try container.decodeIfPresent([JSONDict].self, forKey: .edges)

        let canonical = try container.decodeIfPresent([[String]].self, forKey: .graphAttackPaths)
        let legacy = try container.decodeIfPresent([[String]].self, forKey: .attackPaths)
        graphAttackPaths = canonical ?? legacy
        attackPaths = legacy ?? canonical

        degradedPaths = try container.decodeIfPresent([[String]].self, forKey: .degradedPaths)
        recommendedPhases = try container.decodeIfPresent([String].self, forKey: .recommendedPhases)
    }
}

public struct EvidenceSummary: Decodable {
    public let id: String
    public let tool: String?
    public let target: String?
    public let exitCode: Int?
    public let summary: String?
    public let metadata: JSONDict?
    public let rawPreview: String?
    public let rawBytes: Int?
    public let findingCount: Int?

    enum CodingKeys: String, CodingKey {
        case id, tool, target, summary, metadata
        case exitCode = "exit_code"
        case rawPreview = "raw_preview"
        case rawBytes = "raw_bytes"
        case findingCount = "finding_count"
    }
}

// MARK: - JSON Types

public enum JSONValue: Decodable {
    case string(String)
    case number(Double)
    case bool(Bool)
    case object([String: JSONValue])
    case array([JSONValue])
    case null

    public init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        if container.decodeNil() {
            self = .null
        } else if let b = try? container.decode(Bool.self) {
            self = .bool(b)
        } else if let n = try? container.decode(Double.self) {
            self = .number(n)
        } else if let s = try? container.decode(String.self) {
            self = .string(s)
        } else if let arr = try? container.decode([JSONValue].self) {
            self = .array(arr)
        } else if let obj = try? container.decode([String: JSONValue].self) {
            self = .object(obj)
        } else {
            self = .null
        }
    }
}

public typealias JSONDict = [String: JSONValue]

extension JSONValue {
    public var stringValue: String? {
        switch self {
        case .string(let s): return s
        case .number(let n): return String(n)
        case .bool(let b): return String(b)
        default: return nil
        }
    }
}

// MARK: - Shared DTOs

public struct InstallResult: Decodable, Identifiable {
    public var id: String { tool }
    public let tool: String
    public let status: String
    public let message: String?
}

public struct SSEEvent {
    public let type: String
    public let data: String
}

public struct LogBatch: Decodable {
    public let lines: [String]
}

public struct EngineStatus: Decodable {
    public let status: String
    public let scanRunning: Bool
    public let latestTarget: String?
    public let ai: AIStatus?
    public let tools: ToolStatus?
    public let scanState: ScanStateDTO?
    public let cancelRequested: Bool?

    enum CodingKeys: String, CodingKey {
        case status, ai, tools
        case scanRunning = "scan_running"
        case latestTarget = "latest_target"
        case scanState = "scan_state"
        case cancelRequested = "cancel_requested"
    }
}

public struct ToolStatus: Decodable {
    public let installed: [String]
    public let missing: [String]
    public let countInstalled: Int
    public let countTotal: Int

    enum CodingKeys: String, CodingKey {
        case installed, missing
        case countInstalled = "count_installed"
        case countTotal = "count_total"
    }
}

public struct ScanStateDTO: Decodable {
    public let target: String?
    public let modules: [String]?
    public let status: String?
    public let startedAt: String?
    public let finishedAt: String?
    public let durationMs: Int?
    public let error: String?
    public let sessionId: String?
    public let behavioralOneClick: BehavioralOneClickPhaseSummary?
    public let crossPrincipalElection: CrossPrincipalElectionStatus?

    enum CodingKeys: String, CodingKey {
        case target, modules, status, error
        case startedAt = "started_at"
        case finishedAt = "finished_at"
        case durationMs = "duration_ms"
        case sessionId = "session_id"
        case behavioralOneClick = "behavioral_one_click"
        case crossPrincipalElection = "cross_principal_election"
    }
}

public struct AIStatus: Decodable {
    public let provider: String?
    public let model: String?
    public let connected: Bool
    public let fallbackEnabled: Bool
    public let availableModels: [String]?
    public let circuitBreaker: CircuitBreakerState?

    enum CodingKeys: String, CodingKey {
        case provider, model, connected
        case fallbackEnabled = "fallback_enabled"
        case availableModels = "available_models"
        case circuitBreaker = "circuit_breaker"
    }
}

public struct CircuitBreakerState: Decodable {
    public let failureCount: Int
    public let threshold: Int
    public let isOpen: Bool
    public let openUntil: Double?
    public let timeRemaining: Double

    enum CodingKeys: String, CodingKey {
        case threshold
        case failureCount = "failure_count"
        case isOpen = "is_open"
        case openUntil = "open_until"
        case timeRemaining = "time_remaining"
    }
}

public struct AIStatusResponse: Decodable {
    public let provider: String
    public let model: String
    public let connected: Bool
    public let circuitBreaker: CircuitBreakerState

    enum CodingKeys: String, CodingKey {
        case provider, model, connected
        case circuitBreaker = "circuit_breaker"
    }
}

// MARK: - Errors

public enum APIError: Error, Equatable {
    case badStatus
    case unauthorized
    case tokenNotFound
    case toolFailed(tool: String, exitCode: Int, stderr: String)
    case scanTimeout(duration: TimeInterval)
    case connectionRefused
    case serverError(code: String, message: String)

    var userMessage: String {
        switch self {
        case .badStatus:
            return "API Error: unexpected server response."
        case .unauthorized:
            return "Unauthorized. Please restart Sentinel to refresh credentials."
        case .tokenNotFound:
            return "Authentication token missing. Restart the backend to regenerate."
        case .toolFailed(let tool, let exitCode, _):
            return
                "Tool '\(tool)' failed (exit code \(exitCode)). Check installation and permissions."
        case .scanTimeout(let duration):
            return "Scan exceeded timeout of \(Int(duration))s. Target may be slow or unreachable."
        case .connectionRefused:
            return "Cannot connect to backend. Make sure Sentinel is running."
        case .serverError(_, let message):
            return message
        }
    }
}

extension APIError: LocalizedError {
    public var errorDescription: String? { userMessage }
}
