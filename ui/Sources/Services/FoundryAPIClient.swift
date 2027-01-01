//
//  FoundryAPIClient.swift
//  SentinelForgeUI — Phase 7-PF10
//
//  Typed async/await client for /v1/foundry/*. Mirrors Ghost/Verify
//  client structure (Bearer auth from ~/.sentinelforge/api_token, one
//  Swift method per endpoint, decoded DTOs).
//
//  The methods that matter most for the handoff UX:
//    listChallenges()  — poll the pending "Sentinel needs you" walls
//    resolveChallenge() — the 1-click resolution
//

import Foundation

// MARK: - DTOs

public struct FoundryChallenge: Codable, Identifiable, Equatable {
    public let challengeId: String
    public let kind: String
    public let prompt: String
    public let contextUrl: String
    public let recipeId: String
    public let personaId: String
    public let serviceHandle: String
    public let screenshotB64: String?
    public let needsValueFor: String?
    public let createdAt: Double

    public var id: String { challengeId }

    enum CodingKeys: String, CodingKey {
        case challengeId = "challenge_id"
        case kind, prompt
        case contextUrl = "context_url"
        case recipeId = "recipe_id"
        case personaId = "persona_id"
        case serviceHandle = "service_handle"
        case screenshotB64 = "screenshot_b64"
        case needsValueFor = "needs_value_for"
        case createdAt = "created_at"
    }

    /// True if this challenge expects the human to supply a value (an
    /// email link / code), as opposed to a solve-in-place CAPTCHA.
    public var needsValue: Bool { needsValueFor != nil }
}

public struct FoundryAccountRequirement: Codable, Identifiable {
    public let role: String
    public let label: String
    public let tenantGroup: String
    public let setupActions: [String]
    public let rationale: String
    public let fingerprint: String?

    public var id: String { "\(label)-\(role)" }

    enum CodingKeys: String, CodingKey {
        case role, label, rationale, fingerprint
        case tenantGroup = "tenant_group"
        case setupActions = "setup_actions"
    }
}

public struct FoundryAccountPlan: Codable {
    public let targetHandle: String
    public let vulnClasses: [String]
    public let accountCount: Int
    public let tenantCount: Int
    public let accounts: [FoundryAccountRequirement]
    public let relationships: [String]
    public let summary: String

    enum CodingKeys: String, CodingKey {
        case targetHandle = "target_handle"
        case vulnClasses = "vuln_classes"
        case accountCount = "account_count"
        case tenantCount = "tenant_count"
        case accounts, relationships, summary
    }
}

public struct FoundryPersona: Codable, Identifiable {
    public let personaId: String
    public let label: String
    public let email: String
    public let hasPassword: Bool?

    public var id: String { personaId }

    enum CodingKeys: String, CodingKey {
        case personaId = "persona_id"
        case label, email
        case hasPassword = "has_password"
    }
}

public struct H1ProvisionedLoginReview: Decodable {
    public let reviewRef: String
    public let reviewMarker: String
    public let workflow: String
    public let targetOrigin: String
    public let targetHandle: String
    public let researcherIdentity: String
    public let personaId: String
    public let credentialSource: String
    public let nativeResourceManifestDigest: String?
    public let authMode: String?

    enum CodingKeys: String, CodingKey {
        case reviewRef = "review_ref"
        case reviewMarker = "review_marker"
        case workflow
        case targetOrigin = "target_origin"
        case targetHandle = "target_handle"
        case researcherIdentity = "researcher_identity"
        case personaId = "persona_id"
        case credentialSource = "credential_source"
        case nativeResourceManifestDigest = "native_resource_manifest_digest"
        case authMode = "auth_mode"
    }
}

public struct H1ProvisionedLoginSession: Decodable {
    public let sessionRef: String
    public let personaId: String
    public let targetOrigin: String
    public let state: String
    public let identityEvidenceRef: String?
    public let identityCapsuleId: String?
    public let identityCapsuleSHA256: String?
    public let authMode: String?

    enum CodingKeys: String, CodingKey {
        case sessionRef = "session_ref"
        case personaId = "persona_id"
        case targetOrigin = "target_origin"
        case state
        case identityEvidenceRef = "identity_evidence_ref"
        case identityCapsuleId = "identity_capsule_id"
        case identityCapsuleSHA256 = "identity_capsule_sha256"
        case authMode = "auth_mode"
    }
}

public struct H1AuthenticatedResourceReview: Decodable {
    public let reviewRef: String
    public let workflow: String
    public let reviewMarker: String
    public let targetOrigin: String
    public let targetHandle: String
    public let researcherIdentity: String
    public let personaId: String
    public let loginSessionRef: String
    public let pageURL: String
    public let nativeResourceManifestDigest: String?

    public var pageReview: FoundryH1SignupEntryReview {
        FoundryH1SignupEntryReview(
            targetHandle: targetHandle, targetURL: pageURL, targetOrigin: targetOrigin,
            researcherIdentity: researcherIdentity, reviewMarker: reviewMarker,
            reviewRef: reviewRef, nativeSignupSupported: false,
            reviewMode: "scope_resource_discovery_only", workflow: workflow,
            recipeAuthoringSupported: false, sourceObservationRef: nil
        )
    }

    enum CodingKeys: String, CodingKey {
        case reviewRef = "review_ref"
        case workflow
        case reviewMarker = "review_marker"
        case targetOrigin = "target_origin"
        case targetHandle = "target_handle"
        case researcherIdentity = "researcher_identity"
        case personaId = "persona_id"
        case loginSessionRef = "login_session_ref"
        case pageURL = "page_url"
        case nativeResourceManifestDigest = "native_resource_manifest_digest"
    }
}

public struct H1AuthenticatedResourceHandoffReview: Decodable {
    public let reviewRef: String
    public let workflow: String
    public let reviewMarker: String
    public let targetOrigin: String
    public let targetHandle: String
    public let researcherIdentity: String
    public let personaId: String
    public let nativeSessionId: String
    public let loginSessionRef: String
    public let pageURL: String
    public let previousNativeResourceManifestDigest: String?
    public let nativeResourceManifestDigest: String
    public let nativeResourceManifest: [String: AnyCodable]
    public let sourceObservationRef: String

    enum CodingKeys: String, CodingKey {
        case reviewRef = "review_ref", workflow, reviewMarker = "review_marker"
        case targetOrigin = "target_origin", targetHandle = "target_handle"
        case researcherIdentity = "researcher_identity", personaId = "persona_id"
        case nativeSessionId = "native_session_id", loginSessionRef = "login_session_ref"
        case pageURL = "page_url"
        case previousNativeResourceManifestDigest = "previous_native_resource_manifest_digest"
        case nativeResourceManifestDigest = "native_resource_manifest_digest"
        case nativeResourceManifest = "native_resource_manifest"
        case sourceObservationRef = "source_observation_ref"
    }
}

public struct H1AuthenticatedResourceHandoffResult: Decodable {
    public let reviewRef: String
    public let receiptRef: String
    public let state: String
    public let personaId: String
    public let nativeSessionId: String
    public let loginSessionRef: String
    public let pageURL: String
    public let previousNativeResourceManifestDigest: String?
    public let nativeResourceManifestDigest: String
    public let sourceObservationRef: String
    public let targetRequestsSent: Int
    public let navigationCount: Int
    public let resourcePolicyChanges: Int
    public let sessionPreserved: Bool

    enum CodingKeys: String, CodingKey {
        case reviewRef = "review_ref", receiptRef = "receipt_ref", state
        case personaId = "persona_id", nativeSessionId = "native_session_id"
        case loginSessionRef = "login_session_ref", pageURL = "page_url"
        case previousNativeResourceManifestDigest = "previous_native_resource_manifest_digest"
        case nativeResourceManifestDigest = "native_resource_manifest_digest"
        case sourceObservationRef = "source_observation_ref"
        case targetRequestsSent = "target_requests_sent", navigationCount = "navigation_count"
        case resourcePolicyChanges = "resource_policy_changes", sessionPreserved = "session_preserved"
    }
}

public struct FoundryAuthorizationEnvelope: Codable, Identifiable {
    public let envelopeId: String
    public let researcherIdentity: String
    public let targetHandle: String
    public let authorizedOrigins: [String]
    public let allowedWorkflows: [String]
    public let provisionedPersonaIdsByOrigin: [String: [String]]?
    public let signupPersonaIdsByOrigin: [String: [String]]?
    public let signupRecipeIdsByOrigin: [String: String]?
    public let signupRecipeIdsByOriginAndPersona: [String: [String: String]]?
    public let h1CaptureURLsByOriginAndPersona: [String: [String: String]]?
    public let authorizationBasis: String
    public let disclosureAttestation: Bool
    public let maxAccountsPerService: Int
    public let rateLimitWindowDays: Int?
    public let legalPosture: String
    public let createdAt: Double
    public let expiresAt: Double
    public let context: String

    public var id: String { envelopeId }
    public var isApproved: Bool { context == "approved" }
    public var isExpired: Bool { Date().timeIntervalSince1970 >= expiresAt }

    enum CodingKeys: String, CodingKey {
        case context
        case envelopeId = "envelope_id"
        case researcherIdentity = "researcher_identity"
        case targetHandle = "target_handle"
        case authorizedOrigins = "authorized_origins"
        case allowedWorkflows = "allowed_workflows"
        case provisionedPersonaIdsByOrigin = "provisioned_persona_ids_by_origin"
        case signupPersonaIdsByOrigin = "signup_persona_ids_by_origin"
        case signupRecipeIdsByOrigin = "signup_recipe_ids_by_origin"
        case signupRecipeIdsByOriginAndPersona = "signup_recipe_ids_by_origin_and_persona"
        case h1CaptureURLsByOriginAndPersona = "h1_capture_urls_by_origin_and_persona"
        case authorizationBasis = "authorization_basis"
        case disclosureAttestation = "disclosure_attestation"
        case maxAccountsPerService = "max_accounts_per_service"
        case rateLimitWindowDays = "rate_limit_window_days"
        case legalPosture = "legal_posture"
        case createdAt = "created_at"
        case expiresAt = "expires_at"
    }

    public func permits(workflow: String) -> Bool {
        allowedWorkflows.contains(workflow)
    }

    public func bindsProvisionedPersona(_ personaId: String, at urlOrOrigin: String) -> Bool {
        guard let origin = Self.normalizedOrigin(urlOrOrigin) else { return false }
        return (provisionedPersonaIdsByOrigin?[origin] ?? []).contains(personaId)
    }

    public func bindsSignupPersona(_ personaId: String, at urlOrOrigin: String) -> Bool {
        guard let origin = Self.normalizedOrigin(urlOrOrigin) else { return false }
        return (signupPersonaIdsByOrigin?[origin] ?? []).contains(personaId)
    }

    public func bindsH1CapturePersona(_ personaId: String, at urlOrOrigin: String) -> Bool {
        guard let origin = Self.normalizedOrigin(urlOrOrigin) else { return false }
        let legacy = signupRecipeIdsByOrigin ?? [:]
        let perPersona = signupRecipeIdsByOriginAndPersona ?? [:]
        if !legacy.isEmpty && !perPersona.isEmpty { return false }
        if !perPersona.isEmpty {
            let signupIds = Set(signupPersonaIdsByOrigin?[origin] ?? [])
            guard Set(perPersona.keys) == Set([origin]),
                  let exact = perPersona[origin],
                  !signupIds.isEmpty,
                  Set(exact.keys) == signupIds else { return false }
        }
        if bindsProvisionedPersona(personaId, at: origin) { return true }
        guard bindsSignupPersona(personaId, at: origin) else { return false }
        guard let recipeId = perPersona[origin]?[personaId] ?? legacy[origin]
        else { return false }
        return recipeId.range(of: "^[0-9a-f]{32}$", options: .regularExpression) != nil
    }

    public func bindsH1CaptureURLPair(
        sourcePersonaId: String, sourceURL: String,
        peerPersonaId: String, peerURL: String
    ) -> Bool {
        guard let origin = Self.normalizedOrigin(sourceURL),
              Self.normalizedOrigin(peerURL) == origin else { return false }
        return h1CaptureURLsByOriginAndPersona?[origin] == [
            sourcePersonaId: sourceURL,
            peerPersonaId: peerURL,
        ]
    }

    public func authorizes(urlOrOrigin: String) -> Bool {
        guard let requested = Self.normalizedOrigin(urlOrOrigin) else { return false }
        return authorizedOrigins.contains { allowed in
            guard let normalized = Self.normalizedOrigin(allowed) else { return false }
            if normalized == requested {
                return true
            }
            guard allowed.contains("*."),
                  let allowedHost = URLComponents(string: normalized)?.host,
                  let requestedHost = URLComponents(string: requested)?.host
            else {
                return false
            }
            let suffix = allowedHost.replacingOccurrences(of: "*.", with: "")
            return requestedHost != suffix && requestedHost.hasSuffix(".\(suffix)")
        }
    }

    private static func normalizedOrigin(_ value: String) -> String? {
        let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        let candidate = trimmed.contains("://") ? trimmed : "https://\(trimmed)"
        guard let components = URLComponents(string: candidate),
              let scheme = components.scheme?.lowercased(),
              let host = components.host?.lowercased(),
              ["http", "https"].contains(scheme)
        else {
            return nil
        }
        let port = components.port.map { ":\($0)" } ?? ""
        return "\(scheme)://\(host)\(port)"
    }
}

/// Operator-private output of the owned VAL exemplar capture. The proposal is
/// not execution authority; its complete profile is shown before separate
/// review and is passed unchanged to the reviewed experiment endpoint.
public struct VALDerivedExemplarProposal: Decodable {
    public let status: String
    public let proposal: VALDerivedExemplarSummary
    public let profileRef: String
    public let captureRef: String
    public let candidateId: String
    public let profile: AnyCodable
    public let reviewExpiresAt: String
    public let exemplarCleanupVerified: Bool
    public let freshOwnedStateRetained: Bool
    public let executable: Bool
    public let findingAuthority: Bool
    public let promotionAuthority: Bool

    enum CodingKeys: String, CodingKey {
        case status, proposal, profile, executable
        case profileRef = "profile_ref"
        case captureRef = "capture_ref"
        case candidateId = "candidate_id"
        case reviewExpiresAt = "review_expires_at"
        case exemplarCleanupVerified = "exemplar_cleanup_verified"
        case freshOwnedStateRetained = "fresh_owned_state_retained"
        case findingAuthority = "finding_authority"
        case promotionAuthority = "promotion_authority"
    }

    public var privateProfile: [String: Any]? {
        profile.value as? [String: Any]
    }
}

public struct VALDerivedExemplarDiscard: Decodable {
    public let status: String
    public let captureRef: String
    public let cleanupVerified: Bool
    public let orphanPossible: Bool

    enum CodingKeys: String, CodingKey {
        case status
        case captureRef = "capture_ref"
        case cleanupVerified = "cleanup_verified"
        case orphanPossible = "orphan_possible"
    }
}

public struct VALDerivedExemplarSummary: Decodable {
    public let kind: String
    public let proposalRef: String
    public let limitation: String
    public let executable: Bool
    public let findingAuthority: Bool
    public let promotionAuthority: Bool

    enum CodingKeys: String, CodingKey {
        case kind, limitation, executable
        case proposalRef = "proposal_ref"
        case findingAuthority = "finding_authority"
        case promotionAuthority = "promotion_authority"
    }
}

public struct DerivedArtifactExperimentResult: Decodable {
    public let receiptId: String?
    public let receiptState: String?
    public let verdict: String
    public let cleanupVerified: Bool
    public let orphanedOwnedStatePossible: Bool?
    public let durableCleanupObligationVerified: Bool?
    public let cleanupObligationReconciliationRequired: Bool?
    public let cleanupObligationReconciliationReason: String?
    public let cleanupObligationReconciliationRoute: String?
    public let canonicalPromotion: DerivedArtifactCanonicalPromotion
    public let originalScanLead: H1OriginalScanLead?
    public let leadManifestDigest: String?
    public let scanOutcomeBinding: H1ScanOutcomeBinding?

    enum CodingKeys: String, CodingKey {
        case verdict
        case receiptId = "receipt_id"
        case receiptState = "receipt_state"
        case cleanupVerified = "cleanup_verified"
        case orphanedOwnedStatePossible = "orphaned_owned_state_possible"
        case durableCleanupObligationVerified = "durable_cleanup_obligation_verified"
        case cleanupObligationReconciliationRequired = "cleanup_obligation_reconciliation_required"
        case cleanupObligationReconciliationReason = "cleanup_obligation_reconciliation_reason"
        case cleanupObligationReconciliationRoute = "cleanup_obligation_reconciliation_route"
        case canonicalPromotion = "canonical_promotion"
        case originalScanLead = "original_scan_lead"
        case leadManifestDigest = "lead_manifest_digest"
        case scanOutcomeBinding = "scan_outcome_binding"
    }
}

public struct H1ScanOutcomeBinding: Decodable {
    public let state: String
    public let outcomeRef: String?
    public let reason: String?

    enum CodingKeys: String, CodingKey {
        case state, reason
        case outcomeRef = "outcome_ref"
    }

    public var isValidForScanLead: Bool {
        switch state {
        case "bound": return outcomeRef?.isEmpty == false
        case "ineligible", "blocked": return reason?.isEmpty == false
        default: return false
        }
    }
}

public struct DerivedArtifactCanonicalPromotion: Decodable {
    public let state: String
    public let reason: String?
    public let assessmentSessionId: String?

    enum CodingKeys: String, CodingKey {
        case state, reason
        case assessmentSessionId = "assessment_session_id"
    }
}

public enum H1GuidedCaptureRole: String {
    case initialScanLead = "initial_scan_lead"
    case secureExemplar = "secure_exemplar"
    case vulnerableExemplar = "vulnerable_exemplar"
    case freshForExperiment = "fresh_for_experiment"
}

public struct H1OriginalScanLead: Codable, Equatable {
    public let scanId: String
    public let captureRef: String
    public let candidateId: String

    public init(scanId: String, captureRef: String, candidateId: String) {
        self.scanId = scanId
        self.captureRef = captureRef
        self.candidateId = candidateId
    }

    enum CodingKeys: String, CodingKey {
        case scanId = "scan_id"
        case captureRef = "capture_ref"
        case candidateId = "candidate_id"
    }

    public var requestBody: [String: String] {
        ["scan_id": scanId, "capture_ref": captureRef, "candidate_id": candidateId]
    }
}

public struct H1GuidedCaptureProgress: Decodable {
    public let sessionRef: String
    public let captureRole: String
    public let status: String
    public let phaseIndex: Int
    public let nextPhase: String?
    public let nextActor: String?
    public let captureLive: Bool
    public let expiresInSeconds: Int
    public let ownedCleanupRequiredIfAbandoned: Bool
    public let sourceScanId: String?
    public let sourceScanEnvelopeId: String?
    public let cleanupObligationRef: String?
    public let originalScanLead: H1OriginalScanLead?
    public let leadManifestDigest: String?

    enum CodingKeys: String, CodingKey {
        case status
        case sessionRef = "session_ref"
        case captureRole = "capture_role"
        case phaseIndex = "phase_index"
        case nextPhase = "next_phase"
        case nextActor = "next_actor"
        case captureLive = "capture_live"
        case expiresInSeconds = "expires_in_seconds"
        case ownedCleanupRequiredIfAbandoned = "owned_cleanup_required_if_abandoned"
        case sourceScanId = "source_scan_id"
        case sourceScanEnvelopeId = "source_scan_envelope_id"
        case cleanupObligationRef = "cleanup_obligation_ref"
        case originalScanLead = "original_scan_lead"
        case leadManifestDigest = "lead_manifest_digest"
    }
}

public struct H1GuidedCaptureResult: Decodable {
    public let status: String
    public let captureRole: String
    public let captureRef: String
    public let candidateId: String
    public let ownedCleanupRequiredIfAbandoned: Bool
    public let sourceScanId: String?
    public let sourceScanEnvelopeId: String?
    public let cleanupObligationRef: String?
    public let originalScanLead: H1OriginalScanLead?
    public let leadManifestDigest: String?
    public let guidedCompletionRef: String?
    public let witnessReceiptId: String?
    public let findingAuthority: Bool?
    public let promotionAuthority: Bool?

    enum CodingKeys: String, CodingKey {
        case status
        case captureRole = "capture_role"
        case captureRef = "capture_ref"
        case candidateId = "candidate_id"
        case ownedCleanupRequiredIfAbandoned = "owned_cleanup_required_if_abandoned"
        case sourceScanId = "source_scan_id"
        case sourceScanEnvelopeId = "source_scan_envelope_id"
        case cleanupObligationRef = "cleanup_obligation_ref"
        case originalScanLead = "original_scan_lead"
        case leadManifestDigest = "lead_manifest_digest"
        case guidedCompletionRef = "guided_completion_ref"
        case witnessReceiptId = "witness_receipt_id"
        case findingAuthority = "finding_authority"
        case promotionAuthority = "promotion_authority"
    }
}

public struct H1GuidedScanLead: Decodable {
    public let scanId: String
    public let captureRef: String
    public let candidateId: String
    public let leadManifestDigest: String
    public let witnessReceiptId: String
    public let cleanupObligationRef: String?

    enum CodingKeys: String, CodingKey {
        case scanId = "scan_id"
        case captureRef = "capture_ref"
        case candidateId = "candidate_id"
        case leadManifestDigest = "lead_manifest_digest"
        case witnessReceiptId = "witness_receipt_id"
        case cleanupObligationRef = "cleanup_obligation_ref"
    }
}

public struct H1InitialCleanupObligation: Decodable {
    public let obligationRef: String
    public let state: String
    public let sourceScanId: String
    public let retirementReceiptId: String?
    public let verifiedReceiptId: String?

    enum CodingKeys: String, CodingKey {
        case state
        case obligationRef = "obligation_ref"
        case sourceScanId = "source_scan_id"
        case retirementReceiptId = "retirement_receipt_id"
        case verifiedReceiptId = "verified_receipt_id"
    }
}

public struct H1InitialCleanupVerification: Decodable {
    public let obligationRef: String
    public let sourceScanId: String
    public let state: String
    public let captureRef: String
    public let candidateId: String
    public let verifiedReceiptId: String
    public let manifestDigest: String
    public let captureDigest: String
    public let phaseRefs: [String]
    public let cleanupVerified: Bool

    enum CodingKeys: String, CodingKey {
        case state
        case obligationRef = "obligation_ref"
        case sourceScanId = "source_scan_id"
        case captureRef = "capture_ref"
        case candidateId = "candidate_id"
        case verifiedReceiptId = "verified_receipt_id"
        case manifestDigest = "manifest_digest"
        case captureDigest = "capture_digest"
        case phaseRefs = "phase_refs"
        case cleanupVerified = "cleanup_verified"
    }
}

public struct H1InitialRetirementProgress: Decodable {
    public let sessionRef: String?
    public let status: String
    public let originalScanLead: H1OriginalScanLead
    public let cleanupObligationRef: String
    public let receiptId: String
    public let phaseIndex: Int
    public let phaseLabel: String?
    public let phaseLive: Bool
    public let completedPhases: Int
    public let attemptedPhases: Int
    public let complete: Bool
    public let cleanupVerified: Bool
    public let reconcileAvailable: Bool
    public let failedAttempt: Bool
    public let cleanupProofRef: String?
    public let findingAuthority: Bool
    public let promotionAuthority: Bool

    enum CodingKeys: String, CodingKey {
        case status, complete
        case sessionRef = "session_ref"
        case originalScanLead = "original_scan_lead"
        case cleanupObligationRef = "cleanup_obligation_ref"
        case receiptId = "receipt_id"
        case phaseIndex = "phase_index"
        case phaseLabel = "phase_label"
        case phaseLive = "phase_live"
        case completedPhases = "completed_phases"
        case attemptedPhases = "attempted_phases"
        case cleanupVerified = "cleanup_verified"
        case reconcileAvailable = "reconcile_available"
        case failedAttempt = "failed_attempt"
        case cleanupProofRef = "cleanup_proof_ref"
        case findingAuthority = "finding_authority"
        case promotionAuthority = "promotion_authority"
    }
}

public struct H1GuidedScanLeads: Decodable {
    public let sessionId: String
    public let status: String
    public let findingAuthority: Bool
    public let promotionAuthority: Bool
    public let leads: [H1GuidedScanLead]
    public let cleanupObligation: H1InitialCleanupObligation?
    public let cleanupVerification: H1InitialCleanupVerification?

    enum CodingKeys: String, CodingKey {
        case status, leads
        case sessionId = "session_id"
        case findingAuthority = "finding_authority"
        case promotionAuthority = "promotion_authority"
        case cleanupObligation = "cleanup_obligation"
        case cleanupVerification = "cleanup_verification"
    }
}

public struct H1GuidedCaptureCancel: Decodable {
    public let status: String
    public let ownedCleanupRequiredIfAbandoned: Bool

    enum CodingKeys: String, CodingKey {
        case status
        case ownedCleanupRequiredIfAbandoned = "owned_cleanup_required_if_abandoned"
    }
}

/// A finish response can be terminal even when the private capture was not
/// retained. Keep the owner cleanup obligation visible to the operator.
enum H1GuidedFinishFailure {
    static func message(for error: Error, capture: String) -> String {
        guard case FoundryAPIError.httpError(let code, let body) = error,
              code == 409,
              let data = body.data(using: .utf8),
              let payload = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let detail = payload["detail"] as? [String: Any],
              detail["status"] as? String == "terminal_finish_refused"
        else {
            return "\(capture) retention failed: \(error.localizedDescription). The request outcome may be uncertain. Do not retry this finish. Cancel the session if possible, retire the owned resource with the owner account, and independently verify retirement."
        }

        let reason = detail["reason"] as? String ?? "unknown"
        let owner = detail["owner_persona_id"] as? String ?? "the owner account"
        let retained = detail["capture_retained"] as? Bool
        let retention = retained.map { $0 ? "yes" : "no" } ?? "unknown"
        let references = [
            ("Session", "session_ref"),
            ("Capture", "capture_ref"),
            ("Candidate", "candidate_id"),
            ("Cleanup obligation", "cleanup_obligation_ref"),
        ].compactMap { label, key -> String? in
            guard let value = detail[key] as? String, !value.isEmpty else { return nil }
            return "\(label): \(value)."
        }.joined(separator: " ")
        return "\(capture) retention was terminally refused (\(reason)). Do not retry this finish. Private capture retained at finish attempt: \(retention). \(references) Use \(owner) to retire the owned resource and independently verify retirement. Cancel the session to record abandonment if available."
    }
}

public struct H1DerivedExemplarProgress: Decodable {
    public let sessionRef: String
    public let status: String
    public let phaseIndex: Int
    public let nextPhase: String?
    public let nextActor: String?
    public let captureLive: Bool
    public let expiresInSeconds: Int
    public let ownedCleanupRequiredIfAbandoned: Bool
    public let originalScanLead: H1OriginalScanLead?
    public let leadManifestDigest: String?
    public let secureCompletionRef: String?
    public let vulnerableCompletionRef: String?

    enum CodingKeys: String, CodingKey {
        case status
        case sessionRef = "session_ref"
        case phaseIndex = "phase_index"
        case nextPhase = "next_phase"
        case nextActor = "next_actor"
        case captureLive = "capture_live"
        case expiresInSeconds = "expires_in_seconds"
        case ownedCleanupRequiredIfAbandoned = "owned_cleanup_required_if_abandoned"
        case originalScanLead = "original_scan_lead"
        case leadManifestDigest = "lead_manifest_digest"
        case secureCompletionRef = "secure_completion_ref"
        case vulnerableCompletionRef = "vulnerable_completion_ref"
    }
}

public struct H1DerivedLocatorSuggestionCandidate: Decodable {
    public let kind: String?
    public let pointer: String
    public let evidenceSourceRefs: [String]

    enum CodingKeys: String, CodingKey {
        case kind, pointer
        case evidenceSourceRefs = "evidence_source_refs"
    }
}

public struct H1DerivedLocatorSuggestionField: Decodable {
    public let status: String
    public let candidates: [H1DerivedLocatorSuggestionCandidate]
    public let candidateCount: Int

    enum CodingKeys: String, CodingKey {
        case status, candidates
        case candidateCount = "candidate_count"
    }
}

public struct H1DerivedLocatorSuggestions: Decodable {
    public let schemaVersion: Int
    public let status: String
    public let sessionRef: String
    public let freshCaptureRef: String
    public let freshCandidateId: String
    public let fields: [String: H1DerivedLocatorSuggestionField]
    public let targetTrafficSent: Bool
    public let executable: Bool
    public let findingAuthority: Bool
    public let promotionAuthority: Bool

    enum CodingKeys: String, CodingKey {
        case status, fields, executable
        case schemaVersion = "schema_version"
        case sessionRef = "session_ref"
        case freshCaptureRef = "fresh_capture_ref"
        case freshCandidateId = "fresh_candidate_id"
        case targetTrafficSent = "target_traffic_sent"
        case findingAuthority = "finding_authority"
        case promotionAuthority = "promotion_authority"
    }
}

public struct H1DerivedExemplarProposal: Decodable {
    public struct Summary: Decodable {
        public let proposalRef: String
        public let limitation: String

        enum CodingKeys: String, CodingKey {
            case limitation
            case proposalRef = "proposal_ref"
        }
    }

    public let status: String
    public let proposal: Summary
    public let profileRef: String
    public let captureRef: String
    public let candidateId: String
    public let reviewExpiresAt: String
    public let freshCleanupRequiredIfAbandoned: Bool
    public let durableCleanupObligationBound: Bool?
    public let originalScanLead: H1OriginalScanLead?
    public let leadManifestDigest: String?
    public let secureCompletionRef: String?
    public let vulnerableCompletionRef: String?
    public let exemplarKind: String?
    public let exemplarCleanupProofRef: String?
    public let freshCompletionRef: String?

    enum CodingKeys: String, CodingKey {
        case status, proposal
        case profileRef = "profile_ref"
        case captureRef = "capture_ref"
        case candidateId = "candidate_id"
        case reviewExpiresAt = "review_expires_at"
        case freshCleanupRequiredIfAbandoned = "fresh_cleanup_required_if_abandoned"
        case durableCleanupObligationBound = "durable_cleanup_obligation_bound"
        case originalScanLead = "original_scan_lead"
        case leadManifestDigest = "lead_manifest_digest"
        case secureCompletionRef = "secure_completion_ref"
        case vulnerableCompletionRef = "vulnerable_completion_ref"
        case exemplarKind = "exemplar_kind"
        case exemplarCleanupProofRef = "exemplar_cleanup_proof_ref"
        case freshCompletionRef = "fresh_completion_ref"
    }
}

public struct H1DerivedReviewedProfile: Decodable {
    public let status: String
    public let proposalRef: String
    public let profileRef: String
    public let captureRef: String
    public let candidateId: String
    public let profile: AnyCodable
    public let reviewedProfileEnvelopeId: String
    public let freshCleanupRequiredIfAbandoned: Bool
    public let originalScanLead: H1OriginalScanLead?
    public let leadManifestDigest: String?
    public let secureCompletionRef: String?
    public let vulnerableCompletionRef: String?
    public let exemplarKind: String?
    public let exemplarCleanupProofRef: String?
    public let freshCompletionRef: String?
    public let profileBindingDigest: String?

    enum CodingKeys: String, CodingKey {
        case status, profile
        case proposalRef = "proposal_ref"
        case profileRef = "profile_ref"
        case captureRef = "capture_ref"
        case candidateId = "candidate_id"
        case reviewedProfileEnvelopeId = "reviewed_profile_envelope_id"
        case freshCleanupRequiredIfAbandoned = "fresh_cleanup_required_if_abandoned"
        case originalScanLead = "original_scan_lead"
        case leadManifestDigest = "lead_manifest_digest"
        case secureCompletionRef = "secure_completion_ref"
        case vulnerableCompletionRef = "vulnerable_completion_ref"
        case exemplarKind = "exemplar_kind"
        case exemplarCleanupProofRef = "exemplar_cleanup_proof_ref"
        case freshCompletionRef = "fresh_completion_ref"
        case profileBindingDigest = "profile_binding_digest"
    }

    public var privateProfile: [String: Any]? { profile.value as? [String: Any] }
}

public struct H1DerivedProposalAbandon: Decodable {
    public let status: String
    public let profilePreviouslyReleased: Bool
    public let freshOwnedStateRetirementUnverified: Bool
    public let cleanupVerified: Bool
    public let orphanPossible: Bool
    public let manualOwnerCleanupRequired: Bool
    public let manualIndependentRetirementVerificationRequired: Bool

    enum CodingKeys: String, CodingKey {
        case status
        case profilePreviouslyReleased = "profile_previously_released"
        case freshOwnedStateRetirementUnverified = "fresh_owned_state_retirement_unverified"
        case cleanupVerified = "cleanup_verified"
        case orphanPossible = "orphan_possible"
        case manualOwnerCleanupRequired = "manual_owner_cleanup_required"
        case manualIndependentRetirementVerificationRequired = "manual_independent_retirement_verification_required"
    }
}


public struct BehavioralAuthorizationPlan: Codable {
    public let selectedProposalId: String?

    enum CodingKeys: String, CodingKey {
        case selectedProposalId = "selected_proposal_id"
    }
}

public struct BehavioralAuthorizationExecution: Codable {
    public let legacyVerdict: String

    enum CodingKeys: String, CodingKey {
        case legacyVerdict = "legacy_verdict"
    }
}

public struct BehavioralReadExploration: Codable {
    public let status: String
    public let pairsCompleted: Int
    public let requestsSent: Int
    public let selectedAfterPair: Int

    enum CodingKeys: String, CodingKey {
        case status
        case pairsCompleted = "pairs_completed"
        case requestsSent = "requests_sent"
        case selectedAfterPair = "selected_after_pair"
    }
}

public struct BehavioralAuthorizationResponse: Codable {
    public let status: String
    public let plan: BehavioralAuthorizationPlan
    public let execution: BehavioralAuthorizationExecution?
    public let readExploration: BehavioralReadExploration?

    enum CodingKeys: String, CodingKey {
        case status, plan, execution
        case readExploration = "read_exploration"
    }
}

public struct OwnedReadProofReceipt: Codable {
    public let receiptId: String
    public let state: String
    public let reused: Bool

    enum CodingKeys: String, CodingKey {
        case state, reused
        case receiptId = "receipt_id"
    }
}

public struct OwnedReadProofEvidence: Codable {
    public let proofId: String
    public let artifactRef: String
    public let correlationIds: [String]

    enum CodingKeys: String, CodingKey {
        case proofId = "proof_id"
        case artifactRef = "artifact_ref"
        case correlationIds = "correlation_ids"
    }
}

public struct OwnedReadProofResponse: Codable {
    public let status: String
    public let receipt: OwnedReadProofReceipt
    public let proof: OwnedReadProofEvidence
}

public struct OwnedStateTransitionProofEvidence: Codable {
    public let proofId: String
    public let confirmationStatus: String
    public let sourceState: String
    public let prerequisiteState: String
    public let targetState: String
    public let correlationIds: [String]
    public let artifactRefs: [String]
    public let findingRef: String?
    public let cleanupComplete: Bool

    enum CodingKeys: String, CodingKey {
        case proofId = "proof_id"
        case confirmationStatus = "confirmation_status"
        case sourceState = "source_state"
        case prerequisiteState = "prerequisite_state"
        case targetState = "target_state"
        case correlationIds = "correlation_ids"
        case artifactRefs = "artifact_refs"
        case findingRef = "finding_ref"
        case cleanupComplete = "cleanup_complete"
    }
}

public struct OwnedStateTransitionProofResponse: Codable {
    public let status: String
    public let receipt: OwnedReadProofReceipt
    public let proof: OwnedStateTransitionProofEvidence
}

public struct FoundryRecipeSummary: Codable, Identifiable {
    public let recipeId: String
    public let serviceHandle: String
    public let name: String
    public let origin: String?
    public let stepCount: Int
    public let challengeCount: Int
    public let requiredPersonaFields: [String]?
    public let source: String?
    public let visualVariant: String?
    public let secretAuditStatus: String?
    public let h1Reviewable: Bool?

    public var id: String { recipeId }

    enum CodingKeys: String, CodingKey {
        case name, origin, source
        case recipeId = "recipe_id"
        case serviceHandle = "service_handle"
        case stepCount = "step_count"
        case challengeCount = "challenge_count"
        case requiredPersonaFields = "required_persona_fields"
        case visualVariant = "visual_variant"
        case secretAuditStatus = "secret_audit_status"
        case h1Reviewable = "h1_reviewable"
    }
}

public struct FoundryH1SignupReview: Codable {
    public let recipeId: String
    public let serviceHandle: String
    public let targetHandle: String
    public let targetOrigin: String
    public let reviewedURL: String
    public let researcherIdentity: String
    public let reviewMarker: String
    public let apiOrigin: String?
    public let apiReviewMarker: String?
    public let apiSignupURLs: [String]?
    public let recipeToken: String
    public let nativeResourceManifestDigest: String?

    enum CodingKeys: String, CodingKey {
        case recipeId = "recipe_id"
        case serviceHandle = "service_handle"
        case targetHandle = "target_handle"
        case targetOrigin = "target_origin"
        case reviewedURL = "reviewed_url"
        case researcherIdentity = "researcher_identity"
        case reviewMarker = "review_marker"
        case apiOrigin = "api_origin"
        case apiReviewMarker = "api_review_marker"
        case apiSignupURLs = "api_signup_urls"
        case recipeToken = "recipe_token"
        case nativeResourceManifestDigest = "native_resource_manifest_digest"
    }
}

public struct FoundryH1SignupEntryReview: Codable {
    public let targetHandle: String
    public let targetURL: String
    public let targetOrigin: String
    public let researcherIdentity: String
    public let reviewMarker: String
    public let reviewRef: String
    public let nativeSignupSupported: Bool
    public let reviewMode: String?
    public let workflow: String?
    public let recipeAuthoringSupported: Bool?
    public let sourceObservationRef: String?

    public var isDiscoveryOnly: Bool {
        reviewMode == "scope_root_discovery_only" || reviewMode == "scope_documented_entry_discovery_only"
    }

    public var isResourceDiscoveryOnly: Bool {
        reviewMode == "scope_resource_discovery_only"
    }

    public var permitsRecipeAuthoring: Bool {
        recipeAuthoringSupported != false && !isDiscoveryOnly && !isResourceDiscoveryOnly
            && (reviewMode != "observed_signup_candidate" || sourceObservationRef?.isEmpty == false)
    }

    enum CodingKeys: String, CodingKey {
        case targetHandle = "target_handle"
        case targetURL = "target_url"
        case targetOrigin = "target_origin"
        case researcherIdentity = "researcher_identity"
        case reviewMarker = "review_marker"
        case reviewRef = "review_ref"
        case nativeSignupSupported = "native_signup_supported"
        case reviewMode = "review_mode"
        case workflow
        case recipeAuthoringSupported = "recipe_authoring_supported"
        case sourceObservationRef = "source_observation_ref"
    }
}

public struct FoundryH1SignupEntryObservation: Codable {
    public let reviewRef: String
    public let reviewMode: String
    public let observationRef: String?
    public let observationStatus: String
    public let targetRequestsSent: Int?
    public let navigationCount: Int?
    public let eligibleSignupURLs: [String]
    public let sourceURL: String?
    public let resourceCandidates: [FoundryH1ResourceCandidate]?
    public let sourceAuthentication: String?
    public let accountCreationAuthority: Bool?

    enum CodingKeys: String, CodingKey {
        case reviewRef = "review_ref"
        case reviewMode = "review_mode"
        case observationRef = "observation_ref"
        case observationStatus = "observation_status"
        case targetRequestsSent = "target_requests_sent"
        case navigationCount = "navigation_count"
        case eligibleSignupURLs = "eligible_signup_urls"
        case sourceURL = "source_url"
        case resourceCandidates = "resource_candidates"
        case sourceAuthentication = "source_authentication"
        case accountCreationAuthority = "account_creation_authority"
    }
}

/// An unfinished graph is progress only; it cannot supply reviewable resources.
public struct FoundryH1ModuleCollectionResult: Decodable {
    public let collectionRef: String
    public let collectionStatus: String
    public let targetRequestsSent: Int
    public let batchRequestsSent: Int
    public let pendingCount: Int
    public let observation: FoundryH1SignupEntryObservation?

    enum CodingKeys: String, CodingKey {
        case collectionRef = "collection_ref"
        case collectionStatus = "collection_status"
        case targetRequestsSent = "target_requests_sent"
        case batchRequestsSent = "batch_requests_sent"
        case pendingCount = "pending_count"
        case accountCreationAuthority = "account_creation_authority"
        case navigationCount = "navigation_count"
        case observationRef = "observation_ref"
        case resourceCandidates = "resource_candidates"
    }

    public init(from decoder: Decoder) throws {
        let values = try decoder.container(keyedBy: CodingKeys.self)
        collectionRef = try values.decode(String.self, forKey: .collectionRef)
        collectionStatus = try values.decode(String.self, forKey: .collectionStatus)
        targetRequestsSent = try values.decode(Int.self, forKey: .targetRequestsSent)
        batchRequestsSent = try values.decode(Int.self, forKey: .batchRequestsSent)
        pendingCount = try values.decode(Int.self, forKey: .pendingCount)
        guard collectionRef.range(of: "^h1_native_module_collection:[0-9a-f]{64}$", options: .regularExpression) != nil,
              (0...2048).contains(targetRequestsSent), (0...128).contains(batchRequestsSent),
              batchRequestsSent <= targetRequestsSent, (0...8192).contains(pendingCount),
              try values.decode(Bool.self, forKey: .accountCreationAuthority) == false,
              try values.decode(Int.self, forKey: .navigationCount) == 0 else {
            throw FoundryAPIError.decodingFailed("Module collection binding or request counts changed")
        }
        switch collectionStatus {
        case "incomplete":
            guard pendingCount > 0, !values.contains(.observationRef), !values.contains(.resourceCandidates) else {
                throw FoundryAPIError.decodingFailed("An incomplete module collection cannot authorize resources")
            }
            observation = nil
        case "complete":
            let completed = try FoundryH1SignupEntryObservation(from: decoder)
            guard pendingCount == 0, completed.observationStatus == "native_module_resources_observed",
                  completed.observationRef?.range(of: "^h1_signup_entry_observation:[0-9a-f]{64}$", options: .regularExpression) != nil,
                  completed.accountCreationAuthority == false,
                  completed.eligibleSignupURLs.isEmpty,
                  completed.resourceCandidates != nil,
                  (completed.resourceCandidates?.count ?? 0) <= 8192 else {
                throw FoundryAPIError.decodingFailed("Completed module observation changed")
            }
            observation = completed
        default:
            throw FoundryAPIError.decodingFailed("Unknown module collection state")
        }
    }
}

public struct FoundryH1ResourceCandidate: Codable, Identifiable {
    public let url: String
    public let resourceType: String
    public let topPageURL: String
    public let scopeEligible: Bool
    public let deferred: Bool?
    public var id: String { resourceType + ":" + url }
    public var isDeferred: Bool { deferred ?? false }
    public var isInScopeStartupResource: Bool { scopeEligible && !isDeferred }
    public init(
        url: String, resourceType: String, topPageURL: String,
        scopeEligible: Bool, deferred: Bool? = nil
    ) {
        self.url = url
        self.resourceType = resourceType
        self.topPageURL = topPageURL
        self.scopeEligible = scopeEligible
        self.deferred = deferred
    }
    public var requestValue: [String: String] {
        ["url": url, "resource_type": resourceType, "top_page_url": topPageURL]
    }
    enum CodingKeys: String, CodingKey {
        case url
        case resourceType = "resource_type"
        case topPageURL = "top_page_url"
        case scopeEligible = "scope_eligible"
        case deferred
    }
}

public struct FoundryH1ResourceReview: Codable {
    public let nativeResourceManifest: [String: AnyCodable]
    public let nativeResourceManifestDigest: String
    public let reviewMarker: String
    public let targetOrigin: String
    public let sourceObservationRef: String
    public let accountCreationAuthority: Bool
    public let moduleObservationWorkflow: String?
    public let moduleCollectionWorkflow: String?
    public let additionalContextObservationRefs: [String]?
    public var manifestValue: [String: Any] {
        nativeResourceManifest.mapValues { $0.value }
    }
    enum CodingKeys: String, CodingKey {
        case nativeResourceManifest = "native_resource_manifest"
        case nativeResourceManifestDigest = "native_resource_manifest_digest"
        case reviewMarker = "review_marker"
        case targetOrigin = "target_origin"
        case sourceObservationRef = "source_observation_ref"
        case accountCreationAuthority = "account_creation_authority"
        case moduleObservationWorkflow = "module_observation_workflow"
        case moduleCollectionWorkflow = "module_collection_workflow"
        case additionalContextObservationRefs = "additional_context_observation_refs"
    }
}

public struct FoundryAddedRecipe: Codable {
    public let recipeId: String
    public let serviceHandle: String
    public let stepCount: Int
    public let requiredPersonaFields: [String]

    enum CodingKeys: String, CodingKey {
        case recipeId = "recipe_id"
        case serviceHandle = "service_handle"
        case stepCount = "step_count"
        case requiredPersonaFields = "required_persona_fields"
    }
}

public enum FoundryH1RecipeDraft {
    public static func parseSteps(
        _ text: String, reviewedURL: String, origin: String
    ) throws -> [[String: Any]] {
        let data = Data(text.utf8)
        guard let steps = try JSONSerialization.jsonObject(with: data) as? [[String: Any]],
              !steps.isEmpty,
              steps.first?["kind"] as? String == "navigate",
              steps.first?["url"] as? String == reviewedURL else {
            throw FoundryAPIError.decodingFailed("Steps must start by navigating to the reviewed signup URL")
        }
        var submitIndex: Int?
        for (index, step) in steps.enumerated() {
            guard let kind = step["kind"] as? String,
                  ["navigate", "fill", "click", "wait_for", "extract", "challenge"].contains(kind)
            else {
                throw FoundryAPIError.decodingFailed("Step \(index + 1) has an unsupported kind")
            }
            if kind == "navigate" {
                guard let url = step["url"] as? String,
                      let parts = URLComponents(string: url),
                      parts.user == nil, parts.password == nil,
                      parts.query == nil, parts.fragment == nil,
                      let scheme = parts.scheme, let host = parts.host,
                      "\(scheme)://\(host)\(parts.port.map { ":\($0)" } ?? "")" == origin
                else {
                    throw FoundryAPIError.decodingFailed("Step \(index + 1) navigates outside the reviewed origin")
                }
            }
            if kind == "fill" {
                guard let binding = step["value_binding"] as? String,
                      binding == "literal:true" || [
                        "persona:", "generated:", "verification:", "extracted:"
                      ].contains(where: { binding.hasPrefix($0) && binding.count > $0.count })
                else {
                    throw FoundryAPIError.decodingFailed("Step \(index + 1) needs a non-secret value binding")
                }
            }
            if ["fill", "click", "wait_for", "extract"].contains(kind) {
                guard let selector = step["selector"] as? [String: String],
                      let by = selector["by"],
                      ["css", "label", "name", "placeholder", "role"].contains(by),
                      let value = selector["value"], !value.isEmpty else {
                    throw FoundryAPIError.decodingFailed("Step \(index + 1) needs a supported selector")
                }
                if value.contains("REPLACE_WITH_REVIEWED_SELECTOR") {
                    throw FoundryAPIError.decodingFailed("Replace every example selector before saving")
                }
            }
            if let metadata = step["metadata"] as? [String: Any],
               let submit = metadata["account_creation_submit"] {
                guard kind == "click", submit as? Bool == true, submitIndex == nil else {
                    throw FoundryAPIError.decodingFailed("Mark exactly one signup submit click")
                }
                submitIndex = index
            }
        }
        guard let submitIndex else {
            throw FoundryAPIError.decodingFailed("Mark one click with account_creation_submit: true")
        }
        if steps.dropFirst(submitIndex + 1).contains(where: {
            ["fill", "click"].contains($0["kind"] as? String ?? "")
        }) {
            throw FoundryAPIError.decodingFailed("No fill or click may follow signup submit")
        }
        return steps
    }
}

public struct FoundryRecipeStep: Codable, Identifiable {
    public let kind: String
    public let label: String
    public let url: String?
    public let selector: [String: String]?
    public let valueBinding: String?
    public let semanticKey: String?
    public let challengeKind: String?
    public let challengePrompt: String?
    public let metadata: [String: AnyCodable]

    public var id: String {
        "\(kind):\(label):\(url ?? ""):\(selector?["value"] ?? "")"
    }

    enum CodingKeys: String, CodingKey {
        case kind, label, url, selector, metadata
        case valueBinding = "value_binding"
        case semanticKey = "semantic_key"
        case challengeKind = "challenge_kind"
        case challengePrompt = "challenge_prompt"
    }
}

public struct FoundryRecipeDetail: Codable, Identifiable {
    public let recipeId: String
    public let serviceHandle: String
    public let name: String
    public let origin: String
    public let version: Int
    public let requiredPersonaFields: [String]
    public let source: String
    public let notes: String
    public let visualVariant: String?
    public let provenance: [String: AnyCodable]
    public let secretAudit: [String: AnyCodable]
    public let steps: [FoundryRecipeStep]

    public var id: String { recipeId }

    enum CodingKeys: String, CodingKey {
        case name, origin, version, source, notes, provenance, steps
        case recipeId = "recipe_id"
        case serviceHandle = "service_handle"
        case requiredPersonaFields = "required_persona_fields"
        case visualVariant = "visual_variant"
        case secretAudit = "secret_audit"
    }
}

public struct FoundrySignupJob: Codable, Identifiable {
    public let jobId: String
    public let recipeId: String
    public let personaId: String
    public let serviceHandle: String
    public let state: String
    public let error: String?
    public let nativeSessionId: String?

    public var id: String { jobId }
    // Display defaults only; the backend review binds the actual H1 program and origin.
    public var airtableVerificationDefaults: (url: String, emailPointer: String, authMode: String)? {
        guard serviceHandle == "airtable-staging-signup" else { return nil }
        return ("https://staging.airtable.com/",
                "/resolveLiveappDataPromise/rawUsers/{sessionUserId}/email",
                "airtable_hydration_cookie")
    }

    enum CodingKeys: String, CodingKey {
        case jobId = "job_id"
        case recipeId = "recipe_id"
        case personaId = "persona_id"
        case serviceHandle = "service_handle"
        case state, error
        case nativeSessionId = "native_session_id"
    }
}

public struct FoundryH1EmailConfirmationReview: Codable {
    public let profileRef: String
    public let workflow: String
    public let reviewMarker: String
    public let targetOrigin: String
    public let targetHandle: String
    public let researcherIdentity: String
    public let personaId: String
    public let pendingWindowId: String
    public let confirmationEndpoint: String

    enum CodingKeys: String, CodingKey {
        case profileRef = "profile_ref"
        case workflow
        case reviewMarker = "review_marker"
        case targetOrigin = "target_origin"
        case targetHandle = "target_handle"
        case researcherIdentity = "researcher_identity"
        case personaId = "persona_id"
        case pendingWindowId = "pending_window_id"
        case confirmationEndpoint = "confirmation_endpoint"
    }
}

public struct FoundryH1EmailConfirmationResult: Codable {
    public let jobId: String
    public let outcome: String
    public let receiptId: String
    public let accountVerified: Bool

    enum CodingKeys: String, CodingKey {
        case jobId = "job_id"
        case outcome
        case receiptId = "receipt_id"
        case accountVerified = "account_verified"
    }
}

public struct FoundryH1AccountVerificationReview: Codable {
    public let profileRef: String
    public let workflow: String
    public let reviewMarker: String
    public let targetOrigin: String
    public let targetHandle: String
    public let researcherIdentity: String
    public let pendingWindowId: String
    public let personaId: String
    public let authMode: String

    enum CodingKeys: String, CodingKey {
        case profileRef = "profile_ref"
        case workflow
        case reviewMarker = "review_marker"
        case targetOrigin = "target_origin"
        case targetHandle = "target_handle"
        case researcherIdentity = "researcher_identity"
        case pendingWindowId = "pending_window_id"
        case personaId = "persona_id"
        case authMode = "auth_mode"
    }
}


// MARK: - Errors

public enum FoundryAPIError: Error, LocalizedError {
    case httpError(code: Int, message: String)
    case decodingFailed(String)
    case networkError(String)

    public var errorDescription: String? {
        switch self {
        case .httpError(let c, let m): return "HTTP \(c): \(m)"
        case .decodingFailed(let s): return "Decode error: \(s)"
        case .networkError(let s): return "Network error: \(s)"
        }
    }
}


// MARK: - Client

public final class FoundryAPIClient {
    public static let shared = FoundryAPIClient()

    private let session: URLSession
    private let baseURL: URL

    public init(
        baseURL: URL = SentinelRuntimeEndpoint.httpBaseURL,
        session: URLSession = .shared
    ) {
        self.baseURL = baseURL
        self.session = session
    }

    private static func readToken() -> String? {
        let p = SentinelRuntimePaths.file("api_token")
        return try? String(contentsOf: p).trimmingCharacters(in: .whitespacesAndNewlines)
    }

    private func authed(_ path: String, method: String = "GET") -> URLRequest {
        var req = URLRequest(url: URL(string: path, relativeTo: baseURL)!)
        req.httpMethod = method
        if let t = Self.readToken() {
            req.setValue("Bearer \(t)", forHTTPHeaderField: "Authorization")
        }
        req.setValue("application/json", forHTTPHeaderField: "Accept")
        return req
    }

    private func send<T: Decodable>(_ req: URLRequest, as: T.Type) async throws -> T {
        do {
            let (data, resp) = try await session.data(for: req)
            guard let http = resp as? HTTPURLResponse else {
                throw FoundryAPIError.networkError("non-HTTP response")
            }
            if http.statusCode >= 400 {
                throw FoundryAPIError.httpError(
                    code: http.statusCode,
                    message: String(data: data, encoding: .utf8) ?? "")
            }
            do { return try JSONDecoder().decode(T.self, from: data) }
            catch { throw FoundryAPIError.decodingFailed("\(error)") }
        } catch let e as FoundryAPIError { throw e }
        catch { throw FoundryAPIError.networkError("\(error)") }
    }

    private func postJSON<T: Decodable>(
        _ path: String, body: [String: Any], as: T.Type, timeout: TimeInterval? = nil
    ) async throws -> T {
        var req = authed(path, method: "POST")
        if let timeout { req.timeoutInterval = timeout }
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.httpBody = try JSONSerialization.data(withJSONObject: body)
        return try await send(req, as: T.self)
    }

    // MARK: plan

    public func plan(targetHandle: String, vulnClasses: [String]) async throws -> FoundryAccountPlan {
        try await postJSON("/v1/foundry/plan",
            body: ["target_handle": targetHandle, "vuln_classes": vulnClasses],
            as: FoundryAccountPlan.self)
    }

    // MARK: personas / recipes

    public func listPersonas() async throws -> [FoundryPersona] {
        try await send(authed("/v1/foundry/personas"), as: [FoundryPersona].self)
    }

    public func listAuthorizationEnvelopes() async throws -> [FoundryAuthorizationEnvelope] {
        try await send(
            authed("/v1/foundry/envelopes"),
            as: [FoundryAuthorizationEnvelope].self
        )
    }

    public func getRecipe(recipeId: String) async throws -> FoundryRecipeDetail {
        try await send(
            authed("/v1/foundry/recipes/\(recipeId)"),
            as: FoundryRecipeDetail.self
        )
    }

    public func reviewH1SignupRecipe(
        recipeId: String, targetHandle: String
    ) async throws -> FoundryH1SignupReview {
        try await postJSON(
            "/v1/foundry/recipes/\(recipeId)/h1-signup-review",
            body: ["target_handle": targetHandle],
            as: FoundryH1SignupReview.self
        )
    }

    public func reviewH1SignupEntry(
        programHandle: String, targetURL: String,
        discoveryOnly: Bool = false, sourceObservationRef: String? = nil,
        resourceDiscoveryOnly: Bool = false
    ) async throws -> FoundryH1SignupEntryReview {
        guard !discoveryOnly || !resourceDiscoveryOnly else {
            throw FoundryAPIError.decodingFailed("Choose one page observation mode")
        }
        var body: [String: Any] = [
            "h1_program_handle": programHandle, "target_url": targetURL,
        ]
        if discoveryOnly { body["discovery_only"] = true }
        if resourceDiscoveryOnly { body["resource_discovery_only"] = true }
        if let sourceObservationRef { body["source_observation_ref"] = sourceObservationRef }
        return try await postJSON(
            "/v1/foundry/h1-signup-entry/review", body: body,
            as: FoundryH1SignupEntryReview.self
        )
    }

    public func observeH1SignupEntry(
        review: FoundryH1SignupEntryReview, envelopeId: String
    ) async throws -> FoundryH1SignupEntryObservation {
        guard review.isDiscoveryOnly,
              review.recipeAuthoringSupported == false else {
            throw FoundryAPIError.decodingFailed("A read-only entry-page review is required")
        }
        return try await postJSON(
            "/v1/foundry/h1-signup-entry/observe",
            body: [
                "h1_program_handle": review.targetHandle,
                "target_url": review.targetURL, "discovery_only": true,
                "review_ref": review.reviewRef, "envelope_id": envelopeId,
            ], as: FoundryH1SignupEntryObservation.self
        )
    }

    public func observeH1PageResources(
        review: FoundryH1SignupEntryReview, envelopeId: String
    ) async throws -> FoundryH1SignupEntryObservation {
        guard review.isResourceDiscoveryOnly, review.recipeAuthoringSupported == false else {
            throw FoundryAPIError.decodingFailed("A separate resource-only page review is required")
        }
        var body: [String: Any] = [
            "h1_program_handle": review.targetHandle, "target_url": review.targetURL,
            "discovery_only": review.isDiscoveryOnly,
            "review_ref": review.reviewRef, "envelope_id": envelopeId,
        ]
        if review.isResourceDiscoveryOnly { body["resource_discovery_only"] = true }
        if let source = review.sourceObservationRef { body["source_observation_ref"] = source }
        return try await postJSON(
            "/v1/foundry/h1-signup-entry/resources/observe-native", body: body,
            as: FoundryH1SignupEntryObservation.self
        )
    }

    public func reviewH1PageResources(
        programHandle: String, observationRef: String,
        resources: [FoundryH1ResourceCandidate],
        approvedPageDependencyIDs: Set<String> = [],
        additionalContextObservationRefs: [String] = []
    ) async throws -> FoundryH1ResourceReview {
        let dependencyIDs = Set(resources.filter { !$0.scopeEligible }.map { $0.id })
        guard !resources.isEmpty, resources.count <= GhostNativeResourceManifest.maximumResources,
              dependencyIDs == approvedPageDependencyIDs,
              additionalContextObservationRefs.count <= 7,
              Set(additionalContextObservationRefs).count == additionalContextObservationRefs.count,
              !additionalContextObservationRefs.contains(observationRef) else {
            throw FoundryAPIError.decodingFailed("Explicitly approve each observed page dependency outside the target scope")
        }
        let selected = resources.map { resource -> [String: String] in
            var value = resource.requestValue
            if !dependencyIDs.isEmpty {
                value["permission_basis"] = resource.scopeEligible ? "h1_scope" : "observed_page_dependency"
            }
            return value
        }
        return try await postJSON(
            "/v1/foundry/h1-signup-entry/resources/review",
            body: ["h1_program_handle": programHandle,
                   "source_observation_ref": observationRef,
                   "resources": selected,
                   "additional_context_observation_refs": additionalContextObservationRefs],
            as: FoundryH1ResourceReview.self
        )
    }

    public func observeH1ModuleResources(
        programHandle: String, review: FoundryH1ResourceReview, envelopeId: String
    ) async throws -> FoundryH1SignupEntryObservation {
        guard review.moduleObservationWorkflow != nil,
              review.manifestValue["h1_program_handle"] as? String == programHandle,
              !review.accountCreationAuthority else {
            throw FoundryAPIError.decodingFailed("A native page resource review is required for module observation")
        }
        return try await postJSON(
            "/v1/foundry/h1-signup-entry/resources/observe-modules",
            body: ["h1_program_handle": programHandle,
                   "source_observation_ref": review.sourceObservationRef,
                   "native_resource_manifest": review.manifestValue,
                   "native_resource_manifest_digest": review.nativeResourceManifestDigest,
                   "envelope_id": envelopeId],
            as: FoundryH1SignupEntryObservation.self, timeout: 900
        )
    }

    public func startH1ModuleCollection(
        programHandle: String, review: FoundryH1ResourceReview, envelopeId: String
    ) async throws -> FoundryH1ModuleCollectionResult {
        guard review.moduleCollectionWorkflow?.range(of: "^h1_native_module_collection_v2:[0-9a-f]{64}$", options: .regularExpression) != nil,
              review.manifestValue["h1_program_handle"] as? String == programHandle,
              !review.accountCreationAuthority else {
            throw FoundryAPIError.decodingFailed("A separately reviewed module collection is required")
        }
        return try await postJSON(
            "/v1/foundry/h1-signup-entry/resources/module-collections/start",
            body: ["h1_program_handle": programHandle,
                   "source_observation_ref": review.sourceObservationRef,
                   "native_resource_manifest": review.manifestValue,
                   "native_resource_manifest_digest": review.nativeResourceManifestDigest,
                   "envelope_id": envelopeId],
            as: FoundryH1ModuleCollectionResult.self, timeout: 240
        )
    }

    public func continueH1ModuleCollection(collectionRef: String) async throws -> FoundryH1ModuleCollectionResult {
        guard collectionRef.range(of: "^h1_native_module_collection:[0-9a-f]{64}$", options: .regularExpression) != nil else {
            throw FoundryAPIError.decodingFailed("Invalid module collection reference")
        }
        let result = try await postJSON(
            "/v1/foundry/h1-signup-entry/resources/module-collections/continue",
            body: ["collection_ref": collectionRef], as: FoundryH1ModuleCollectionResult.self, timeout: 240
        )
        guard result.collectionRef == collectionRef else {
            throw FoundryAPIError.decodingFailed("Module collection reference changed")
        }
        return result
    }

    public func addH1SignupRecipe(
        serviceHandle: String, name: String,
        review: FoundryH1SignupEntryReview, steps: [[String: Any]],
        resourceReview: FoundryH1ResourceReview? = nil
    ) async throws -> FoundryAddedRecipe {
        guard review.permitsRecipeAuthoring else {
            throw FoundryAPIError.decodingFailed("Entry discovery does not authorize a signup recipe")
        }
        var provenance: [String: Any] = [
            "h1_review_marker": review.reviewMarker,
            "h1_researcher_username": review.researcherIdentity,
            "reviewed_url": review.targetURL,
        ]
        if let sourceObservationRef = review.sourceObservationRef {
            provenance["source_observation_ref"] = sourceObservationRef
        }
        if let resourceReview {
            guard !resourceReview.accountCreationAuthority,
                  resourceReview.reviewMarker == review.reviewMarker,
                  resourceReview.targetOrigin == review.targetOrigin,
                  resourceReview.manifestValue["source_url"] as? String == review.targetURL else {
                throw FoundryAPIError.decodingFailed("Page resource review changed")
            }
            provenance["native_resource_manifest"] = resourceReview.manifestValue
            provenance["native_resource_manifest_digest"] = resourceReview.nativeResourceManifestDigest
        }
        return try await postJSON(
            "/v1/foundry/recipes",
            body: ["recipe": [
                "service_handle": serviceHandle,
                "name": name,
                "origin": review.targetOrigin,
                "source": "hand-written",
                "provenance": provenance,
                "steps": steps,
            ]],
            as: FoundryAddedRecipe.self
        )
    }

    public func reviewH1AuthenticatedResources(
        sessionRef: String
    ) async throws -> H1AuthenticatedResourceReview {
        let review = try await postJSON(
            "/v1/foundry/h1-provisioned-login/resources/review",
            body: ["session_ref": sessionRef], as: H1AuthenticatedResourceReview.self
        )
        guard review.loginSessionRef == sessionRef,
              review.reviewRef.range(of: "^h1_authenticated_resource_review:[0-9a-f]{64}$", options: .regularExpression) != nil,
              review.workflow == "h1_authenticated_resource_observation_v1:" + String(review.reviewRef.suffix(64)),
              let origin = URL(string: review.targetOrigin), let page = URL(string: review.pageURL),
              origin.scheme == "https", page.scheme == origin.scheme,
              page.host == origin.host, page.port == origin.port else {
            throw FoundryAPIError.decodingFailed("Authenticated page resource review changed")
        }
        return review
    }

    public func observeH1AuthenticatedResources(
        review: H1AuthenticatedResourceReview, envelopeId: String
    ) async throws -> FoundryH1SignupEntryObservation {
        let observation = try await postJSON(
            "/v1/foundry/h1-provisioned-login/resources/observe",
            body: ["session_ref": review.loginSessionRef, "review_ref": review.reviewRef,
                   "envelope_id": envelopeId], as: FoundryH1SignupEntryObservation.self
        )
        guard observation.reviewRef == review.reviewRef, observation.sourceURL == review.pageURL,
              observation.reviewMode == "scope_resource_discovery_only",
              observation.sourceAuthentication == "verified_native_session",
              observation.accountCreationAuthority == false,
              observation.targetRequestsSent == 0, observation.navigationCount == 0,
              observation.eligibleSignupURLs.isEmpty, observation.observationRef != nil else {
            throw FoundryAPIError.decodingFailed("Authenticated page observation changed")
        }
        return observation
    }

    private func authenticatedResourceHandoffBody(
        sessionRef: String, resourceReview: FoundryH1ResourceReview
    ) throws -> [String: Any] {
        guard !resourceReview.accountCreationAuthority,
              let resources = resourceReview.manifestValue["resources"] as? [[String: Any]],
              !resources.isEmpty, resources.count <= GhostNativeResourceManifest.maximumResources else {
            throw FoundryAPIError.decodingFailed("Select and review the exact resources before a window handoff")
        }
        return ["session_ref": sessionRef,
                "source_observation_ref": resourceReview.sourceObservationRef,
                "resources": resources,
                "additional_context_observation_refs": resourceReview.additionalContextObservationRefs ?? []]
    }

    public func reviewH1AuthenticatedResourceHandoff(
        sessionRef: String, resourceReview: FoundryH1ResourceReview
    ) async throws -> H1AuthenticatedResourceHandoffReview {
        let review = try await postJSON(
            "/v1/foundry/h1-provisioned-login/resources/handoff-review",
            body: try authenticatedResourceHandoffBody(sessionRef: sessionRef, resourceReview: resourceReview),
            as: H1AuthenticatedResourceHandoffReview.self
        )
        guard review.loginSessionRef == sessionRef,
              review.reviewRef.range(of: "^h1_authenticated_resource_handoff_review:[0-9a-f]{64}$", options: .regularExpression) != nil,
              review.workflow == "h1_authenticated_resource_handoff_v1:" + String(review.reviewRef.suffix(64)),
              !review.nativeSessionId.isEmpty, !review.personaId.isEmpty,
              review.sourceObservationRef == resourceReview.sourceObservationRef,
              review.targetOrigin == resourceReview.targetOrigin,
              review.reviewMarker == resourceReview.reviewMarker,
              review.targetHandle == resourceReview.manifestValue["h1_program_handle"] as? String,
              review.pageURL == resourceReview.manifestValue["source_url"] as? String,
              review.nativeResourceManifestDigest == resourceReview.nativeResourceManifestDigest,
              NSDictionary(dictionary: review.nativeResourceManifest.mapValues { $0.value })
                .isEqual(to: resourceReview.manifestValue) else {
            throw FoundryAPIError.decodingFailed("Authenticated resource handoff review changed")
        }
        return review
    }

    public func applyH1AuthenticatedResourceHandoff(
        review: H1AuthenticatedResourceHandoffReview,
        resourceReview: FoundryH1ResourceReview, envelopeId: String
    ) async throws -> H1AuthenticatedResourceHandoffResult {
        try await authenticatedResourceHandoff(
            review: review, resourceReview: resourceReview, envelopeId: envelopeId, reconcile: false
        )
    }

    public func reconcileH1AuthenticatedResourceHandoff(
        review: H1AuthenticatedResourceHandoffReview,
        resourceReview: FoundryH1ResourceReview, envelopeId: String
    ) async throws -> H1AuthenticatedResourceHandoffResult {
        try await authenticatedResourceHandoff(
            review: review, resourceReview: resourceReview, envelopeId: envelopeId, reconcile: true
        )
    }

    private func authenticatedResourceHandoff(
        review: H1AuthenticatedResourceHandoffReview, resourceReview: FoundryH1ResourceReview,
        envelopeId: String, reconcile: Bool
    ) async throws -> H1AuthenticatedResourceHandoffResult {
        guard review.nativeResourceManifestDigest == resourceReview.nativeResourceManifestDigest,
              review.sourceObservationRef == resourceReview.sourceObservationRef,
              review.reviewMarker == resourceReview.reviewMarker,
              NSDictionary(dictionary: review.nativeResourceManifest.mapValues { $0.value })
                .isEqual(to: resourceReview.manifestValue) else {
            throw FoundryAPIError.decodingFailed("The reviewed resource handoff selection changed")
        }
        var body = try authenticatedResourceHandoffBody(sessionRef: review.loginSessionRef, resourceReview: resourceReview)
        body["review_ref"] = review.reviewRef
        body["envelope_id"] = envelopeId
        let result = try await postJSON(
            "/v1/foundry/h1-provisioned-login/resources/" + (reconcile ? "handoff-reconcile" : "handoff"),
            body: body, as: H1AuthenticatedResourceHandoffResult.self
        )
        guard result.reviewRef == review.reviewRef,
              result.receiptRef.range(of: "^h1_authenticated_resource_handoff_receipt:[0-9a-f]{64}$", options: .regularExpression) != nil,
              result.state == (reconcile ? "reconciled" : "applied"),
              result.personaId == review.personaId, result.nativeSessionId == review.nativeSessionId,
              result.loginSessionRef == review.loginSessionRef, result.pageURL == review.pageURL,
              result.previousNativeResourceManifestDigest == review.previousNativeResourceManifestDigest,
              result.nativeResourceManifestDigest == review.nativeResourceManifestDigest,
              result.sourceObservationRef == review.sourceObservationRef,
              result.targetRequestsSent == 0, result.navigationCount == 0,
              result.resourcePolicyChanges == 1, result.sessionPreserved else {
            throw FoundryAPIError.decodingFailed("Authenticated resource handoff result changed; reconcile its receipt")
        }
        return result
    }

    public func reviewH1ProvisionedLogin(
        programHandle: String, personaId: String,
        loginURL: String, identityURL: String, emailPointer: String,
        resourceReview: FoundryH1ResourceReview? = nil, authMode: String = "cookie_only"
    ) async throws -> H1ProvisionedLoginReview {
        guard ["cookie_only", "airtable_hydration_cookie"].contains(authMode) else {
            throw FoundryAPIError.decodingFailed("Unsupported login identity format")
        }
        var body: [String: Any] = [
            "h1_program_handle": programHandle, "persona_id": personaId,
            "login_url": loginURL, "identity_url": identityURL,
            "email_pointer": emailPointer,
        ]
        if authMode != "cookie_only" { body["auth_mode"] = authMode }
        if let resourceReview {
            body["native_resource_manifest"] = resourceReview.manifestValue
            body["native_resource_manifest_digest"] = resourceReview.nativeResourceManifestDigest
        }
        let reviewed = try await postJSON(
            "/v1/foundry/h1-provisioned-login/review", body: body,
            as: H1ProvisionedLoginReview.self
        )
        guard (reviewed.authMode ?? "cookie_only") == authMode,
              reviewed.personaId == personaId, reviewed.targetHandle == programHandle else {
            throw FoundryAPIError.decodingFailed("Login identity review changed")
        }
        return reviewed
    }

    public func startH1ProvisionedLogin(
        review: H1ProvisionedLoginReview, envelopeId: String,
        loginURL: String, identityURL: String, emailPointer: String,
        resourceReview: FoundryH1ResourceReview? = nil, authMode: String = "cookie_only"
    ) async throws -> H1ProvisionedLoginSession {
        guard ["cookie_only", "airtable_hydration_cookie"].contains(authMode),
              (review.authMode ?? "cookie_only") == authMode,
              review.nativeResourceManifestDigest == resourceReview?.nativeResourceManifestDigest else {
            throw FoundryAPIError.decodingFailed("Login page resource review changed")
        }
        var body: [String: Any] = [
            "h1_program_handle": review.targetHandle,
            "persona_id": review.personaId,
            "login_url": loginURL, "identity_url": identityURL,
            "email_pointer": emailPointer, "review_ref": review.reviewRef,
            "envelope_id": envelopeId,
        ]
        if authMode != "cookie_only" { body["auth_mode"] = authMode }
        if let resourceReview {
            body["native_resource_manifest"] = resourceReview.manifestValue
            body["native_resource_manifest_digest"] = resourceReview.nativeResourceManifestDigest
        }
        return try await postJSON(
            "/v1/foundry/h1-provisioned-login/start", body: body,
            as: H1ProvisionedLoginSession.self
        )
    }

    public func verifyH1ProvisionedLogin(
        sessionRef: String
    ) async throws -> H1ProvisionedLoginSession {
        try await postJSON(
            "/v1/foundry/h1-provisioned-login/verify",
            body: ["session_ref": sessionRef],
            as: H1ProvisionedLoginSession.self
        )
    }

    public func retryH1ProvisionedLoginRekey(
        sessionRef: String
    ) async throws -> H1ProvisionedLoginSession {
        try await postJSON(
            "/v1/foundry/h1-provisioned-login/retry-window-rekey",
            body: ["session_ref": sessionRef],
            as: H1ProvisionedLoginSession.self
        )
    }

    public func createAuthorizationEnvelope(
        researcherIdentity: String,
        targetHandle: String,
        authorizedOrigins: [String],
        authorizationBasis: String,
        allowedWorkflows: [String],
        provisionedPersonaIdsByOrigin: [String: [String]] = [:],
        signupPersonaIdsByOrigin: [String: [String]] = [:],
        signupRecipeIdsByOrigin: [String: String] = [:],
        signupRecipeIdsByOriginAndPersona: [String: [String: String]] = [:],
        h1CaptureURLsByOriginAndPersona: [String: [String: String]] = [:],
        disclosureAttestation: Bool,
        maxAccountsPerService: Int = 3,
        legalPosture: String = "",
        ttlDays: Int = 30
    ) async throws -> FoundryAuthorizationEnvelope {
        try await postJSON(
            "/v1/foundry/envelopes",
            body: [
                "researcher_identity": researcherIdentity,
                "target_handle": targetHandle,
                "authorized_origins": authorizedOrigins,
                "authorization_basis": authorizationBasis,
                "allowed_workflows": allowedWorkflows,
                "provisioned_persona_ids_by_origin": provisionedPersonaIdsByOrigin,
                "signup_persona_ids_by_origin": signupPersonaIdsByOrigin,
                "signup_recipe_ids_by_origin": signupRecipeIdsByOrigin,
                "signup_recipe_ids_by_origin_and_persona": signupRecipeIdsByOriginAndPersona,
                "h1_capture_urls_by_origin_and_persona": h1CaptureURLsByOriginAndPersona,
                "disclosure_attestation": disclosureAttestation,
                "max_accounts_per_service": maxAccountsPerService,
                "legal_posture": legalPosture,
                "ttl_days": ttlDays,
            ],
            as: FoundryAuthorizationEnvelope.self
        )
    }

    public func runBehavioralAuthorization(
        targetOrigin: String,
        envelopeId: String,
        sourcePersonaId: String,
        peerPersonaId: String,
        sourceRecords: [[String: Any]],
        peerRecords: [[String: Any]],
        scriptURLs: [String] = []
    ) async throws -> BehavioralAuthorizationResponse {
        try await postJSON(
            "/v1/foundry/behavioral-authorization",
            body: [
                "target_origin": targetOrigin,
                "envelope_id": envelopeId,
                "source_persona_id": sourcePersonaId,
                "peer_persona_id": peerPersonaId,
                "source_records": sourceRecords,
                "peer_records": peerRecords,
                "script_urls": scriptURLs,
            ],
            as: BehavioralAuthorizationResponse.self
        )
    }

    public func runBehavioralAuthorizationFromURL(
        targetURL: String,
        envelopeId: String,
        sourcePersonaId: String,
        peerPersonaId: String
    ) async throws -> BehavioralAuthorizationResponse {
        var request = authed(
            "/v1/foundry/behavioral-authorization-from-url",
            method: "POST"
        )
        request.timeoutInterval = 900
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.httpBody = try JSONSerialization.data(
            withJSONObject: [
                "target_url": targetURL,
                "envelope_id": envelopeId,
                "source_persona_id": sourcePersonaId,
                "peer_persona_id": peerPersonaId,
            ]
        )
        return try await send(request, as: BehavioralAuthorizationResponse.self)
    }

    public func prepareVALDerivedExemplar(
        envelopeId: String,
        ownerPersonaId: String,
        memberPersonaId: String
    ) async throws -> VALDerivedExemplarProposal {
        var request = authed(
            "/v1/foundry/val-s24-derived-exemplar-proposal", method: "POST"
        )
        request.timeoutInterval = 180
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.httpBody = try JSONSerialization.data(withJSONObject: [
            "envelope_id": envelopeId,
            "owner_persona_id": ownerPersonaId,
            "member_persona_id": memberPersonaId,
        ])
        return try await send(request, as: VALDerivedExemplarProposal.self)
    }

    public func discardVALDerivedExemplar(
        envelopeId: String,
        captureRef: String,
        ownerPersonaId: String,
        memberPersonaId: String
    ) async throws -> VALDerivedExemplarDiscard {
        var request = authed(
            "/v1/foundry/val-s24-derived-exemplar-discard", method: "POST"
        )
        request.timeoutInterval = 60
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.httpBody = try JSONSerialization.data(withJSONObject: [
            "envelope_id": envelopeId,
            "capture_ref": captureRef,
            "owner_persona_id": ownerPersonaId,
            "member_persona_id": memberPersonaId,
        ])
        return try await send(request, as: VALDerivedExemplarDiscard.self)
    }

    public func runReviewedDerivedArtifactExperiment(
        captureEnvelopeId: String,
        reviewedEnvelopeId: String,
        proposal: VALDerivedExemplarProposal,
        ownerPersonaId: String,
        memberPersonaId: String
    ) async throws -> DerivedArtifactExperimentResult {
        guard let profile = proposal.privateProfile else {
            throw FoundryAPIError.decodingFailed("private profile unavailable")
        }
        var request = authed(
            "/v1/foundry/behavioral-derived-artifact-experiment", method: "POST"
        )
        request.timeoutInterval = 180
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.httpBody = try JSONSerialization.data(withJSONObject: [
            "envelope_id": captureEnvelopeId,
            "reviewed_profile_envelope_id": reviewedEnvelopeId,
            "target_origin": "https://app.sentinel-lab.test:8443",
            "capture_ref": proposal.captureRef,
            "candidate_id": proposal.candidateId,
            "owner_persona_id": ownerPersonaId,
            "member_persona_id": memberPersonaId,
            "identity_url": "https://app.sentinel-lab.test:8443/settings",
            "credential_mode": "native_cookie",
            "reviewed_profile_ref": proposal.profileRef,
            "profile": profile,
            "promote_confirmed_effect": true,
        ])
        return try await send(request, as: DerivedArtifactExperimentResult.self)
    }

    public func h1GuidedScanLeads(scanId: String) async throws -> H1GuidedScanLeads {
        guard UUID(uuidString: scanId) != nil else {
            throw FoundryAPIError.decodingFailed("Invalid original scan ID")
        }
        return try await send(
            authed("/v1/scans/sessions/\(scanId)/h1-guided-leads"),
            as: H1GuidedScanLeads.self
        )
    }

    public func startH1InitialRetirement(
        envelopeId: String, programHandle: String, identityURL: String,
        ownerPersonaId: String, memberPersonaId: String,
        originalScanLead: H1OriginalScanLead, selection: [String: Any]
    ) async throws -> H1InitialRetirementProgress {
        try await postJSON(
            "/v1/foundry/h1-initial-retirement-start",
            body: [
                "envelope_id": envelopeId, "h1_program_handle": programHandle,
                "identity_url": identityURL, "owner_persona_id": ownerPersonaId,
                "member_persona_id": memberPersonaId,
                "original_scan_lead": originalScanLead.requestBody, "selection": selection,
            ], as: H1InitialRetirementProgress.self
        )
    }

    public func h1InitialRetirementStatus(sessionRef: String) async throws -> H1InitialRetirementProgress {
        guard sessionRef.range(of: "^h1_initial_retirement_session:[0-9a-f]{64}$", options: .regularExpression) != nil else {
            throw FoundryAPIError.decodingFailed("Invalid retirement session reference")
        }
        return try await send(
            authed("/v1/foundry/h1-initial-retirement/\(sessionRef)/status"),
            as: H1InitialRetirementProgress.self
        )
    }

    public func observeH1InitialRetirementPhase(
        sessionRef: String, phaseIndex: Int, dwellSeconds: Double
    ) async throws -> H1InitialRetirementProgress {
        try await postJSON(
            "/v1/foundry/h1-initial-retirement-observe-phase",
            body: ["session_ref": sessionRef, "phase_index": phaseIndex, "dwell_seconds": dwellSeconds],
            as: H1InitialRetirementProgress.self
        )
    }

    public func finishH1InitialRetirement(sessionRef: String) async throws -> H1InitialRetirementProgress {
        try await postJSON(
            "/v1/foundry/h1-initial-retirement-finish", body: ["session_ref": sessionRef],
            as: H1InitialRetirementProgress.self
        )
    }

    public func reconcileH1InitialRetirement(
        sourceScanId: String, receiptId: String
    ) async throws -> H1InitialRetirementProgress {
        try await postJSON(
            "/v1/foundry/h1-initial-retirement-reconcile",
            body: ["source_scan_id": sourceScanId, "receipt_id": receiptId],
            as: H1InitialRetirementProgress.self
        )
    }

    public func startH1GuidedCapture(
        envelopeId: String,
        programHandle: String,
        identityURL: String,
        ownerPersonaId: String,
        memberPersonaId: String,
        captureRole: H1GuidedCaptureRole = .secureExemplar,
        originalScanLead: H1OriginalScanLead? = nil,
        sourceScanId: String? = nil,
        sourceScanEnvelopeId: String? = nil,
        sourcePeerTargetURL: String? = nil
    ) async throws -> H1GuidedCaptureProgress {
        var body: [String: Any] = [
            "envelope_id": envelopeId,
            "capture_role": captureRole.rawValue,
            "h1_program_handle": programHandle,
            "identity_url": identityURL,
            "owner_persona_id": ownerPersonaId,
            "member_persona_id": memberPersonaId,
        ]
        if let originalScanLead {
            body["original_scan_lead"] = originalScanLead.requestBody
        }
        if let sourceScanId { body["source_scan_id"] = sourceScanId }
        if let sourceScanEnvelopeId { body["source_scan_envelope_id"] = sourceScanEnvelopeId }
        if let sourcePeerTargetURL { body["source_peer_target_url"] = sourcePeerTargetURL }
        return try await postJSON(
            "/v1/foundry/h1-derived-guided-capture-start",
            body: body,
            as: H1GuidedCaptureProgress.self
        )
    }

    public func observeH1GuidedCapturePhase(
        sessionRef: String, phaseIndex: Int, dwellSeconds: Double
    ) async throws -> H1GuidedCaptureProgress {
        try await postJSON(
            "/v1/foundry/h1-derived-guided-capture-observe-phase",
            body: [
                "session_ref": sessionRef,
                "phase_index": phaseIndex,
                "dwell_seconds": dwellSeconds,
            ],
            as: H1GuidedCaptureProgress.self
        )
    }

    public func finishH1GuidedCapture(
        sessionRef: String
    ) async throws -> H1GuidedCaptureResult {
        try await postJSON(
            "/v1/foundry/h1-derived-guided-capture-finish",
            body: ["session_ref": sessionRef],
            as: H1GuidedCaptureResult.self
        )
    }

    public func cancelH1GuidedCapture(
        sessionRef: String
    ) async throws -> H1GuidedCaptureCancel {
        try await postJSON(
            "/v1/foundry/h1-derived-guided-capture-cancel",
            body: ["session_ref": sessionRef],
            as: H1GuidedCaptureCancel.self
        )
    }

    public func startH1DerivedExemplar(
        envelopeId: String,
        exemplarCaptureEnvelopeId: String,
        programHandle: String,
        identityURL: String,
        captureRef: String,
        candidateId: String,
        ownerPersonaId: String,
        memberPersonaId: String,
        exemplarKind: H1GuidedCaptureRole = .secureExemplar,
        originalScanLead: H1OriginalScanLead? = nil
    ) async throws -> H1DerivedExemplarProgress {
        var body: [String: Any] = [
            "envelope_id": envelopeId,
            "exemplar_capture_envelope_id": exemplarCaptureEnvelopeId,
            "h1_program_handle": programHandle,
            "identity_url": identityURL,
            "exemplar_capture_ref": captureRef,
            "exemplar_candidate_id": candidateId,
            "owner_persona_id": ownerPersonaId,
            "member_persona_id": memberPersonaId,
            "exemplar_kind": exemplarKind.rawValue,
        ]
        if let originalScanLead {
            body["original_scan_lead"] = originalScanLead.requestBody
        }
        return try await postJSON(
            "/v1/foundry/h1-derived-exemplar-start",
            body: body,
            as: H1DerivedExemplarProgress.self
        )
    }

    public func observeH1DerivedExemplarPhase(
        sessionRef: String, phaseIndex: Int, dwellSeconds: Double
    ) async throws -> H1DerivedExemplarProgress {
        try await postJSON(
            "/v1/foundry/h1-derived-exemplar-observe-phase",
            body: [
                "session_ref": sessionRef,
                "phase_index": phaseIndex,
                "dwell_seconds": dwellSeconds,
            ],
            as: H1DerivedExemplarProgress.self
        )
    }

    public func suggestH1DerivedExemplarLocators(
        sessionRef: String, freshCaptureRef: String, freshCandidateId: String
    ) async throws -> H1DerivedLocatorSuggestions {
        try await postJSON(
            "/v1/foundry/h1-derived-exemplar-suggest-locators",
            body: [
                "session_ref": sessionRef,
                "fresh_capture_ref": freshCaptureRef,
                "fresh_candidate_id": freshCandidateId,
            ],
            as: H1DerivedLocatorSuggestions.self
        )
    }

    public func finishH1DerivedExemplar(
        sessionRef: String,
        freshCaptureRef: String,
        freshCandidateId: String,
        selection: [String: Any]
    ) async throws -> H1DerivedExemplarProposal {
        try await postJSON(
            "/v1/foundry/h1-derived-exemplar-finish",
            body: [
                "session_ref": sessionRef,
                "fresh_capture_ref": freshCaptureRef,
                "fresh_candidate_id": freshCandidateId,
                "selection": selection,
            ],
            as: H1DerivedExemplarProposal.self
        )
    }

    public func cancelH1DerivedExemplar(sessionRef: String) async throws -> H1GuidedCaptureCancel {
        try await postJSON(
            "/v1/foundry/h1-derived-exemplar-cancel",
            body: ["session_ref": sessionRef],
            as: H1GuidedCaptureCancel.self
        )
    }

    public func releaseH1DerivedReviewedProfile(
        proposalRef: String, reviewedProfileEnvelopeId: String
    ) async throws -> H1DerivedReviewedProfile {
        try await postJSON(
            "/v1/foundry/h1-derived-exemplar-reviewed-profile",
            body: [
                "proposal_ref": proposalRef,
                "reviewed_profile_envelope_id": reviewedProfileEnvelopeId,
            ],
            as: H1DerivedReviewedProfile.self
        )
    }

    public func abandonH1DerivedProposal(
        proposalRef: String, profileRef: String,
        captureRef: String, candidateId: String
    ) async throws -> H1DerivedProposalAbandon {
        try await postJSON(
            "/v1/foundry/h1-derived-exemplar-abandon",
            body: [
                "proposal_ref": proposalRef,
                "profile_ref": profileRef,
                "capture_ref": captureRef,
                "candidate_id": candidateId,
            ],
            as: H1DerivedProposalAbandon.self
        )
    }

    public func runH1ReviewedDerivedArtifactExperiment(
        binding: H1ReviewedExperimentBinding,
        reviewedProfile: H1DerivedReviewedProfile
    ) async throws -> DerivedArtifactExperimentResult {
        guard let body = binding.requestBody(for: reviewedProfile) else {
            throw FoundryAPIError.decodingFailed("reviewed H1 profile binding changed")
        }
        var request = authed(
            "/v1/foundry/behavioral-derived-artifact-experiment", method: "POST"
        )
        request.timeoutInterval = 180
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.httpBody = try JSONSerialization.data(withJSONObject: body)
        return try await send(request, as: DerivedArtifactExperimentResult.self)
    }


    public func runOwnedReadProof(
        proofURL: String,
        envelopeId: String,
        personaId: String
    ) async throws -> OwnedReadProofResponse {
        var request = authed(
            "/v1/foundry/behavioral-owned-read-proof",
            method: "POST"
        )
        request.timeoutInterval = 120
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.httpBody = try JSONSerialization.data(
            withJSONObject: [
                "proof_url": proofURL,
                "envelope_id": envelopeId,
                "persona_id": personaId,
            ]
        )
        return try await send(request, as: OwnedReadProofResponse.self)
    }

    public func runOwnedStateTransitionProof(
        collectionURL: String,
        envelopeId: String,
        personaId: String,
        initialState: String,
        prerequisiteAction: String,
        prerequisiteState: String,
        terminalAction: String,
        terminalState: String,
        cleanupAction: String
    ) async throws -> OwnedStateTransitionProofResponse {
        var request = authed(
            "/v1/foundry/behavioral-owned-state-transition-proof",
            method: "POST"
        )
        request.timeoutInterval = 180
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.httpBody = try JSONSerialization.data(
            withJSONObject: [
                "collection_url": collectionURL,
                "envelope_id": envelopeId,
                "persona_id": personaId,
                "initial_state": initialState,
                "prerequisite_action": prerequisiteAction,
                "prerequisite_state": prerequisiteState,
                "terminal_action": terminalAction,
                "terminal_state": terminalState,
                "cleanup_action": cleanupAction,
            ]
        )
        return try await send(request, as: OwnedStateTransitionProofResponse.self)
    }

    /// Create a research persona in the vault. The password is stored server-side
    /// (0600) and never echoed back — the returned FoundryPersona carries only
    /// `hasPassword`. This is the missing bootstrap: nothing else could populate
    /// the vault from the UI.
    public func createPersona(
        label: String, email: String, password: String = "",
        firstName: String = "", lastName: String = "", phone: String = ""
    ) async throws -> FoundryPersona {
        try await postJSON("/v1/foundry/personas",
            body: [
                "label": label, "email": email, "password": password,
                "first_name": firstName, "last_name": lastName, "phone": phone,
            ],
            as: FoundryPersona.self)
    }

    public func listRecipes() async throws -> [FoundryRecipeSummary] {
        try await send(authed("/v1/foundry/recipes"), as: [FoundryRecipeSummary].self)
    }

    /// Record a signup recipe in a live Playwright session.
    /// Uses a custom long-lived URLSession since the human has to actually sign up.
    public func deleteRecipe(recipeId: String) async throws {
        var req = authed("/v1/foundry/recipes/\(recipeId)", method: "DELETE")
        let (data, res) = try await URLSession.shared.data(for: req)
        guard let http = res as? HTTPURLResponse, (200...299).contains(http.statusCode) else {
            let errStr = String(data: data, encoding: .utf8) ?? "Unknown HTTP error"
            throw NSError(domain: "Foundry", code: (res as? HTTPURLResponse)?.statusCode ?? 500,
                          userInfo: [NSLocalizedDescriptionKey: "Failed to delete recipe: \(errStr)"])
        }
    }

    public func recordRecipe(
        serviceHandle: String,
        name: String,
        origin: String,
        envelopeId: String,
        personaId: String,
        visualVariant: String
    ) async throws -> FoundryRecipeSummary {
        var req = authed("/v1/foundry/record", method: "POST")
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        let body: [String: Any] = [
            "service_handle": serviceHandle,
            "name": name,
            "origin": origin,
            "envelope_id": envelopeId,
            "persona_id": personaId,
            "visual_variant": visualVariant,
        ]
        req.httpBody = try JSONSerialization.data(withJSONObject: body)
        
        let config = URLSessionConfiguration.default
        config.timeoutIntervalForRequest = 900 // 15 mins for manual recording
        config.timeoutIntervalForResource = 900
        let longSession = URLSession(configuration: config)
        
        do {
            let (data, resp) = try await longSession.data(for: req)
            guard let http = resp as? HTTPURLResponse else {
                throw FoundryAPIError.networkError("non-HTTP response")
            }
            if http.statusCode >= 400 {
                throw FoundryAPIError.httpError(
                    code: http.statusCode,
                    message: String(data: data, encoding: .utf8) ?? "")
            }
            return try JSONDecoder().decode(FoundryRecipeSummary.self, from: data)
        } catch let e as FoundryAPIError { throw e }
        catch { throw FoundryAPIError.networkError("\(error)") }
    }

    // MARK: signup

    public func startSignup(
        recipeId: String,
        personaId: String,
        envelopeId: String
    ) async throws -> FoundrySignupJob {
        try await postJSON("/v1/foundry/signup",
            body: [
                "recipe_id": recipeId,
                "persona_id": personaId,
                "envelope_id": envelopeId,
            ],
            as: FoundrySignupJob.self)
    }

    public func listSignupJobs() async throws -> [FoundrySignupJob] {
        try await send(authed("/v1/foundry/signup"), as: [FoundrySignupJob].self)
    }

    public func reviewH1SignupEmailConfirmation(
        jobId: String, confirmationURL: String
    ) async throws -> FoundryH1EmailConfirmationReview {
        do {
            let result = try await postJSON(
                "/v1/foundry/signup/\(jobId)/email-confirmation-review",
                body: ["confirmation_url": confirmationURL],
                as: FoundryH1EmailConfirmationReview.self
            )
            guard result.targetHandle == "airtable",
                  result.targetOrigin == "https://staging.airtable.com",
                  result.confirmationEndpoint == "https://staging.airtable.com/auth/verifyEmail" else {
                throw FoundryAPIError.decodingFailed("Email confirmation review changed")
            }
            return result
        } catch FoundryAPIError.httpError(let code, _) {
            // Server validation bodies can contain the submitted secret link.
            throw FoundryAPIError.httpError(code: code, message: "Email confirmation review was refused.")
        } catch {
            throw FoundryAPIError.networkError("Email confirmation review could not be completed.")
        }
    }

    public func confirmH1SignupEmail(
        jobId: String, confirmationURL: String, profileRef: String, envelopeId: String
    ) async throws -> FoundryH1EmailConfirmationResult {
        do {
            let result = try await postJSON(
                "/v1/foundry/signup/\(jobId)/confirm-email",
                body: ["confirmation_url": confirmationURL,
                       "profile_ref": profileRef, "envelope_id": envelopeId],
                as: FoundryH1EmailConfirmationResult.self
            )
            guard result.jobId == jobId, !result.accountVerified,
                  ["submitted", "already_confirmed"].contains(result.outcome),
                  result.receiptId.range(
                    of: "^h1_email_confirmation_receipt:[0-9a-f]{64}\\z", options: .regularExpression
                  ) != nil else {
                throw FoundryAPIError.decodingFailed("Email confirmation result changed")
            }
            return result
        } catch FoundryAPIError.httpError(let code, _) {
            throw FoundryAPIError.httpError(code: code, message: "Email confirmation was refused.")
        } catch {
            throw FoundryAPIError.networkError("Email confirmation could not be completed.")
        }
    }

    public func reviewH1SignupAccount(
        jobId: String, identityURL: String, emailPointer: String,
        authMode: String
    ) async throws -> FoundryH1AccountVerificationReview {
        try await postJSON(
            "/v1/foundry/signup/\(jobId)/verification-review",
            body: [
                "identity_url": identityURL,
                "email_pointer": emailPointer,
                "auth_mode": authMode,
            ],
            as: FoundryH1AccountVerificationReview.self
        )
    }

    public func verifyH1SignupAccount(
        jobId: String, identityURL: String, emailPointer: String,
        profileRef: String, envelopeId: String, authMode: String
    ) async throws -> FoundrySignupJob {
        try await postJSON(
            "/v1/foundry/signup/\(jobId)/verify-account",
            body: [
                "identity_url": identityURL,
                "email_pointer": emailPointer,
                "profile_ref": profileRef,
                "envelope_id": envelopeId,
                "auth_mode": authMode,
            ],
            as: FoundrySignupJob.self
        )
    }

    public func retryH1SignupWindow(jobId: String) async throws -> FoundrySignupJob {
        try await postJSON(
            "/v1/foundry/signup/\(jobId)/retry-window-rekey",
            body: [:], as: FoundrySignupJob.self
        )
    }

    // MARK: challenges (the handoff)

    public func listChallenges() async throws -> [FoundryChallenge] {
        try await send(authed("/v1/foundry/challenges"), as: [FoundryChallenge].self)
    }

    /// The 1-click resolution. For verification challenges, pass the
    /// human-supplied value (email link / code) as extractedValue.
    @discardableResult
    public func resolveChallenge(
        _ challengeId: String,
        resolved: Bool = true,
        extractedValue: String? = nil
    ) async throws -> Bool {
        var body: [String: Any] = ["resolved": resolved]
        if let v = extractedValue { body["extracted_value"] = v }
        struct R: Codable { let resolved: Bool }
        let r = try await postJSON(
            "/v1/foundry/challenges/\(challengeId)/resolve",
            body: body, as: R.self)
        return r.resolved
    }
}
