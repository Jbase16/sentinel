"""Deterministic, receipt-gated reporting owner for one canonical finding.

``SubmissionCandidate`` is a draft artifact only.  It has no transport and no
submission authority. Its claim surface comes exclusively from one canonical
finding. Reproduction uses retained captured requests or an explicitly
non-replayable evidence attestation, projected through the disposable Workbench.
"""

from __future__ import annotations

import json
import re
import shlex
import hashlib
from dataclasses import dataclass, replace
from typing import Any, Dict, Mapping, Optional, Tuple
from urllib.parse import urlsplit

from core.behavior.normalize import stable_hash
from core.behavior.receipts import (
    COMPLETED, BehavioralExecutionReceipt, ReceiptStoreError, re_full_sha256,
)
from core.epistemic.ledger import (
    CanonicalSessionReadModel, ObservationEnvelope, _canonical_finding_commitment,
)
from core.identity import CredentialFreshness
from core.verify.promoter import ArtifactSanitizer
from core.verify.workbench import (
    CandidateWorkbenchStore,
    ReproEvidenceSelection,
)


def _prefixed_sha256(value: str, prefix: str) -> bool:
    return isinstance(value, str) and value.startswith(prefix) and re_full_sha256(
        value[len(prefix) :]
    )


_H1_SCAN_ADMISSION_ID = re.compile(r"h1_active_review_sha256:([0-9a-f]{64}):([0-9a-f]{64})\Z")
_H1_BASIS_MARKER = re.compile(r"h1_active_review_sha256:([0-9a-f]{64})\Z")
_FOUNDRY_ENVELOPE_ID = re.compile(r"[0-9a-f]{32}\Z")


def _h1_review_digest_for_observations(observations: Tuple[ObservationEnvelope, ...]) -> str | None:
    """Recover H1 review provenance from each cited canonical identity."""

    from core.foundry.authorization import get_envelope

    digests: set[str] = set()
    h1_observations = 0
    for observation in observations:
        identity = observation.identity
        envelope_id = identity.authorization_envelope_id
        if envelope_id.startswith("h1_active_review"):
            marker = _H1_SCAN_ADMISSION_ID.fullmatch(envelope_id)
            if marker is None or identity.authorization_envelope_ref != (
                f"authorization_envelope:{hashlib.sha256(envelope_id.encode()).hexdigest()}"
            ):
                raise ValueError("SubmissionCandidate H1 scan review binding is invalid")
            digests.add(marker.group(1))
            h1_observations += 1
        elif _FOUNDRY_ENVELOPE_ID.fullmatch(envelope_id):
            envelope = get_envelope(envelope_id)
            if (
                envelope is None
                or envelope.envelope_id != envelope_id
                or not envelope.is_approved()
                or identity.authorization_envelope_ref
                != f"authorization_envelope:{envelope.attestation_signature}"
                or not envelope.authorizes_origin(identity.target_origin)
            ):
                raise ValueError("SubmissionCandidate Foundry authorization is unavailable")
            markers = [
                item for item in envelope.authorization_basis.split()
                if item.startswith("h1_active_review_sha256:")
            ]
            if markers:
                if len(markers) != 1 or _H1_BASIS_MARKER.fullmatch(markers[0]) is None:
                    raise ValueError("SubmissionCandidate H1 Foundry review binding is invalid")
                digests.add(markers[0].split(":", 1)[1])
                h1_observations += 1
    if len(digests) > 1 or (digests and h1_observations != len(observations)):
        raise ValueError("SubmissionCandidate H1 review bindings disagree")
    return next(iter(digests)) if digests else None


@dataclass(frozen=True)
class CandidateProofBinding:
    observation_id: str
    receipt_id: str
    provenance_root: str

    def __post_init__(self) -> None:
        if (
            not _prefixed_sha256(self.observation_id, "obs-")
            or not _prefixed_sha256(self.receipt_id, "behavioral-")
            or not re_full_sha256(self.provenance_root)
        ):
            raise ValueError("SubmissionCandidate proof binding is invalid")

    def to_dict(self) -> Dict[str, str]:
        return {
            "observation_id": self.observation_id,
            "receipt_id": self.receipt_id,
            "provenance_root": self.provenance_root,
        }


@dataclass(frozen=True)
class CandidateStep:
    exchange_index: int
    method: str
    sanitized_url: str
    sanitized_headers: Tuple[Tuple[str, str], ...]
    request_shape_json: str
    response_status: int
    response_shape_json: str
    response_body_sha256: str
    proof: CandidateProofBinding
    selection_commitment: str
    request_body_template: str = ""
    capture_commitment: str = ""
    dependency_refs: Tuple[str, ...] = ()

    @classmethod
    def from_selection(cls, selection: ReproEvidenceSelection) -> "CandidateStep":
        return cls(
            exchange_index=selection.exchange_index,
            method=selection.method,
            sanitized_url=selection.sanitized_url,
            sanitized_headers=selection.sanitized_headers,
            request_shape_json=json.dumps(
                selection.request_shape,
                sort_keys=True,
                separators=(",", ":"),
            ),
            response_status=selection.response_status,
            response_shape_json=json.dumps(
                selection.response_shape,
                sort_keys=True,
                separators=(",", ":"),
            ),
            response_body_sha256=selection.response_body_sha256,
            proof=CandidateProofBinding(
                observation_id=selection.observation_id,
                receipt_id=selection.receipt_id,
                provenance_root=selection.provenance_root,
            ),
            selection_commitment=selection.selection_commitment,
            request_body_template=selection.request_body_template,
            capture_commitment=selection.capture_commitment,
            dependency_refs=selection.dependency_refs,
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "exchange_index": self.exchange_index,
            "method": self.method,
            "sanitized_url": self.sanitized_url,
            "sanitized_headers": dict(self.sanitized_headers),
            "request_shape": json.loads(self.request_shape_json),
            "response_status": self.response_status,
            "response_shape": json.loads(self.response_shape_json),
            "response_body_sha256": self.response_body_sha256,
            "proof": self.proof.to_dict(),
            "selection_commitment": self.selection_commitment,
            "request_body_template": self.request_body_template,
            "capture_commitment": self.capture_commitment,
            "dependency_refs": list(self.dependency_refs),
        }


@dataclass(frozen=True)
class SubmissionCandidate:
    candidate_digest: str
    canonical_session_id: str
    canonical_revision: str
    finding_id: str
    finding_commitment: str
    workbench_id: str
    title: str
    severity: str
    summary: str
    remediation: Optional[str]
    confirmation_level: str
    target_url: str
    citation_observation_ids: Tuple[str, ...]
    active_proof: Tuple[CandidateProofBinding, ...]
    steps: Tuple[CandidateStep, ...]
    reproduction_kind: str
    lineage_digest: str
    attestation_json: Optional[str]
    impact: str
    effect_class: str

    @property
    def replayable(self) -> bool:
        return self.reproduction_kind == "replayable_recipe"

    @property
    def attestation(self) -> Optional[Dict[str, Any]]:
        return json.loads(self.attestation_json) if self.attestation_json else None

    def __post_init__(self) -> None:
        if self.canonical_session_id == "global_scan":
            raise ValueError("SubmissionCandidate cannot use global_scan")
        if self.reproduction_kind not in {"replayable_recipe", "evidence_attestation"}:
            raise ValueError("SubmissionCandidate reproduction kind is invalid")
        if self.replayable != bool(self.steps) or self.replayable == bool(self.attestation_json):
            raise ValueError("SubmissionCandidate reproduction shape is invalid")
        expected = stable_hash("submission_candidate", _candidate_material(self))
        if self.candidate_digest != expected:
            raise ValueError("SubmissionCandidate digest mismatch")

    def to_dict(self) -> Dict[str, Any]:
        return {
            **_candidate_material(self),
            "candidate_digest": self.candidate_digest,
        }


def _candidate_material(candidate: SubmissionCandidate) -> Dict[str, Any]:
    return _candidate_material_from_values({
        "canonical_session_id": candidate.canonical_session_id,
        "canonical_revision": candidate.canonical_revision,
        "finding_id": candidate.finding_id,
        "finding_commitment": candidate.finding_commitment,
        "workbench_id": candidate.workbench_id,
        "title": candidate.title,
        "severity": candidate.severity,
        "summary": candidate.summary,
        "remediation": candidate.remediation,
        "confirmation_level": candidate.confirmation_level,
        "target_url": candidate.target_url,
        "citation_observation_ids": candidate.citation_observation_ids,
        "active_proof": candidate.active_proof,
        "steps": candidate.steps,
        "reproduction_kind": candidate.reproduction_kind,
        "lineage_digest": candidate.lineage_digest,
        "attestation_json": candidate.attestation_json,
        "impact": candidate.impact,
        "effect_class": candidate.effect_class,
    })


def _candidate_material_from_values(values: Mapping[str, Any]) -> Dict[str, Any]:
    return {
        "schema_version": 2,
        "canonical_session_id": values["canonical_session_id"],
        "canonical_revision": values["canonical_revision"],
        "finding_id": values["finding_id"],
        "finding_commitment": values["finding_commitment"],
        "workbench_id": values["workbench_id"],
        "claims": {
            "title": values["title"],
            "severity": values["severity"],
            "summary": values["summary"],
            "remediation": values["remediation"],
            "confirmation_level": values["confirmation_level"],
            "target_url": values["target_url"],
        },
        "citation_observation_ids": list(values["citation_observation_ids"]),
        "active_proof": [item.to_dict() for item in values["active_proof"]],
        "steps": [item.to_dict() for item in values["steps"]],
        "reproduction_kind": values["reproduction_kind"],
        "replayable": values["reproduction_kind"] == "replayable_recipe",
        "lineage_digest": values["lineage_digest"],
        "attestation": json.loads(values["attestation_json"]) if values["attestation_json"] else None,
        "impact": values["impact"],
        "effect_class": values["effect_class"],
    }


def _contains(value: Any, key: str, expected: Any) -> bool:
    if isinstance(value, Mapping):
        return value.get(key) == expected or any(
            _contains(item, key, expected) for item in value.values()
        )
    if isinstance(value, (tuple, list)):
        return any(_contains(item, key, expected) for item in value)
    return False


def _legacy_bola_attestation(read_model, finding, receipt, observation, provenance):
    """Check the exact canonical TOOL claim against one completed BOLA receipt."""
    from core.reporting.bola_attestation import (
        BolaEvidenceAttestation, bola_finding_claim_sha256,
    )

    outcome = receipt.outcome
    execution = outcome.get("execution")
    plan = outcome.get("plan")
    cleanup = outcome.get("val_owned_cleanup")
    if (
        outcome.get("kind") is not None
        or outcome.get("status") != "completed"
        or outcome.get("finding_confirmed") is not True
        or not isinstance(execution, Mapping)
        or execution.get("status") != "completed"
        or execution.get("legacy_verdict") != "BOLA_CONFIRMED"
        or execution.get("finding_confirmed") is not True
        or execution.get("provenance_root") != provenance
        or not isinstance(plan, Mapping)
        or not isinstance(cleanup, Mapping)
        or not isinstance(outcome.get("bola_evidence_attestation"), Mapping)
    ):
        raise ValueError("SubmissionCandidate BOLA receipt is not attested")
    try:
        evidence = BolaEvidenceAttestation.from_mapping(
            outcome["bola_evidence_attestation"]
        )
    except (TypeError, ValueError) as exc:
        raise ValueError("SubmissionCandidate BOLA attestation is invalid") from exc
    identity = observation.identity
    raw = finding.metadata.get("scanner_finding")
    raw_metadata = raw.get("metadata") if isinstance(raw, Mapping) else None
    if not isinstance(raw_metadata, Mapping):
        raise ValueError("SubmissionCandidate BOLA claim has no raw finding")
    target = raw.get("target")
    raw_method = raw_metadata.get("method")
    if not isinstance(target, str) or not isinstance(raw_method, str):
        raise ValueError("SubmissionCandidate BOLA target is invalid")
    prefix = f"{raw_method} "
    if not target.startswith(prefix):
        raise ValueError("SubmissionCandidate BOLA operation label is invalid")
    object_url, separator, label = target[len(prefix):].rpartition(" [")
    if not separator or not label.endswith("]") or len(label) <= 1 or len(label) > 257:
        raise ValueError("SubmissionCandidate BOLA operation label is invalid")
    try:
        parts = urlsplit(object_url)
    except (TypeError, ValueError) as exc:
        raise ValueError("SubmissionCandidate BOLA target is invalid") from exc
    markers = raw_metadata.get("leaked_markers")
    resolver = raw_metadata.get("behavioral_closed_loop_resolver")
    expected_metadata = {
        "tool": "behavioral_proof",
        "type": raw.get("type"),
        "scanner_finding": dict(raw),
        "session_id": read_model.session_id,
    }
    expected_title = str(raw.get("title") or raw.get("type") or "Scanner finding")
    expected_description = str(
        raw.get("description") or raw.get("message")
        or raw.get("value") or raw.get("proof")
        or "Deterministic scanner classification."
    )
    expected_remediation = (
        str(raw["remediation"]) if raw.get("remediation") is not None else None
    )
    expected_stdout = json.dumps(
        {
            "schema_version": 1,
            "receipt_id": receipt.receipt_id,
            "state": receipt.state,
            "outcome": receipt.outcome,
        },
        sort_keys=True, separators=(",", ":"),
    ).encode("utf-8")
    delete_statuses = cleanup.get("delete_statuses")
    opaque_cleanup = cleanup.get("opaque_redirects_verified")
    cleanup_confirmed = (
        (delete_statuses == [303, 303] and opaque_cleanup is False)
        or (delete_statuses == [0, 0] and opaque_cleanup is True)
    )
    if (
        observation.tool.name != "behavioral_proof"
        or observation.operation_family.method != "TOOL"
        or observation.blob_hash != hashlib.sha256(expected_stdout).hexdigest()
        or receipt.context.source_persona_ref
        != stable_hash("behavioral_receipt_persona", identity.persona_id)
        or receipt.context.source_persona_ref == receipt.context.peer_persona_ref
        or evidence.source_receipt_id != receipt.receipt_id
        or evidence.assessment_session_id != read_model.session_id
        or evidence.provenance_root != provenance
        or evidence.selected_proposal_id != plan.get("selected_proposal_id")
        or evidence.finding_claim_sha256 != bola_finding_claim_sha256(raw)
        or cleanup.get("verified") is not True
        or cleanup.get("account_binding_verified") is not True
        or cleanup.get("orphaned_owned_state_possible") is not False
        or cleanup.get("evidence_ref") != evidence.cleanup_evidence_ref
        or cleanup.get("requests_attempted") != 6
        or cleanup.get("delete_dispatched") != [True, True]
        or cleanup.get("policy_skips") != 0
        or not cleanup_confirmed
        or cleanup.get("verification_statuses") != [404, 404]
        or raw.get("tool") != "bola"
        or raw_metadata.get("vuln_class") != "bola"
        or raw_metadata.get("object_ref") != target
        or raw_metadata.get("sentinel_provenance_root") != provenance
        or not isinstance(resolver, Mapping)
        or resolver.get("resolution_kind") != "authorization_proposal"
        or resolver.get("resolution_ref") != evidence.selected_proposal_id
        or not isinstance(raw_method, str)
        or raw_method not in {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"}
        or not isinstance(markers, list)
        or not markers
        or any(not isinstance(item, str) or not item for item in markers)
        or parts.scheme not in {"http", "https"}
        or not parts.netloc
        or parts.username is not None
        or parts.password is not None
        or parts.fragment
        or f"{parts.scheme}://{parts.netloc}" != identity.target_origin
        or finding.title != expected_title
        or finding.severity != str(raw.get("severity") or "INFO").upper()
        or finding.description != expected_description
        or finding.remediation != expected_remediation
        or finding.metadata != expected_metadata
    ):
        raise ValueError("SubmissionCandidate BOLA attestation differs from canonical proof")
    return evidence


def _document_operation_template(raw: Mapping[str, Any]) -> Optional[str]:
    """Describe a verified document route shape without its object ID."""
    metadata = raw.get("metadata")
    target = raw.get("target")
    if not isinstance(metadata, Mapping) or metadata.get("method") != "GET":
        return None
    if not isinstance(target, str) or not target.startswith("GET "):
        return None
    object_url, separator, _label = target[4:].rpartition(" [")
    if not separator:
        return None
    parts = urlsplit(object_url)
    segments = parts.path.split("/")
    if (
        parts.scheme == "https"
        and parts.hostname
        and not parts.query
        and segments[:3] == ["", "api", "documents"]
        and len(segments) == 4
        and bool(segments[3])
    ):
        return "GET /api/documents/{OWNER_DOCUMENT_ID}"
    return None


def _proof_source(read_model, finding, store):
    """Read existing claim eligibility; never promote or reinterpret an oracle."""
    if (
        finding.session_id != read_model.session_id
        or finding.confirmation_level != "confirmed"
        or finding.commitment != _canonical_finding_commitment(finding)
    ):
        raise ValueError("SubmissionCandidate canonical claim is invalid")
    proofs = tuple(finding.active_proof)
    lineages = {(item.receipt_id, item.provenance_root) for item in proofs}
    if len(lineages) != 1:
        raise ValueError("SubmissionCandidate requires exactly one active receipt lineage")
    if len(proofs) != len(set(proofs)):
        raise ValueError("SubmissionCandidate proof bindings are ambiguous")
    cited_ids = {item.observation_id for item in finding.citations}
    if cited_ids != {item.observation_id for item in proofs}:
        raise ValueError("SubmissionCandidate citations require complete proof binding")
    observations = tuple(sorted(
        (item for item in read_model.observations if item.id in cited_ids),
        key=lambda item: item.id,
    ))
    if len(observations) != len(cited_ids) or not observations:
        raise ValueError("SubmissionCandidate finding citations are inactive")
    receipt_id, provenance = next(iter(lineages))
    try:
        loaded = store.receipt_store.load(receipt_id.removeprefix("behavioral-"))
        if not isinstance(loaded, BehavioralExecutionReceipt):
            raise ValueError("SubmissionCandidate active proof receipt is unavailable")
        receipt = BehavioralExecutionReceipt.from_dict(loaded.to_dict())
    except (OSError, ReceiptStoreError, TypeError, KeyError) as exc:
        raise ValueError("SubmissionCandidate active proof receipt is unavailable") from exc
    if receipt.state != COMPLETED or not receipt.outcome or receipt.receipt_id != receipt_id:
        raise ValueError("SubmissionCandidate active proof receipt is not completed")
    for observation in observations:
        if (
            not isinstance(observation, ObservationEnvelope)
            or observation.session_id != read_model.session_id
            or observation.identity.credential_freshness is CredentialFreshness.STALE
            or (
                observation.operation_family.method != "LOCAL"
                and observation.identity.credential_freshness is not CredentialFreshness.FRESH
                and not (
                    observation.tool.name == "behavioral_proof"
                    and observation.operation_family.method == "TOOL"
                    and observation.identity.credential_freshness is CredentialFreshness.UNKNOWN
                )
            )
        ):
            raise ValueError("SubmissionCandidate proof identity is stale or cross-session")
        identity = observation.identity
        if (
            receipt.context.target_ref != stable_hash("behavioral_receipt_target", identity.target_origin)
            or receipt.context.envelope_ref != stable_hash("behavioral_receipt_envelope", identity.authorization_envelope_id)
            or stable_hash("behavioral_receipt_persona", identity.persona_id) not in {
                receipt.context.source_persona_ref, receipt.context.peer_persona_ref,
            }
        ):
            raise ValueError("SubmissionCandidate receipt identity does not match")

    local = any(item.operation_family.method == "LOCAL" for item in observations)
    evidence = None
    if local:
        from core.behavior.capability_effect_evidence import (
            CapabilityEffectEvidence, evaluate_replay_leak, replay_leak_finding_material,
        )
        from core.behavior.workflow_effect_evidence import (
            WorkflowEffectEvidence,
            evaluate_workflow_effect_eligibility,
            workflow_invariant_finding_material,
        )
        from core.behavior.derived_artifact_canonical_evidence import (
            DerivedArtifactCanonicalEvidence,
            DerivedArtifactCanonicalEvidenceError,
            derived_artifact_finding_material,
        )
        from core.behavior.derived_artifact_one_use_canonical_evidence import (
            OneUseCanonicalEvidence,
            OneUseCanonicalEvidenceError,
            one_use_finding_material,
        )

        if len(observations) != 1 or observations[0].tool.name not in {
            "capability_effect_evidence", "workflow_effect_evidence",
            "derived_artifact_canonical_evidence",
            "derived_artifact_one_use_canonical_evidence",
        }:
            raise ValueError("SubmissionCandidate LOCAL proof has no supported attestation")
        observation = observations[0]
        try:
            if observation.tool.name == "capability_effect_evidence":
                evidence = CapabilityEffectEvidence.from_mapping(
                    receipt.outcome["capability_effect_evidence"]
                )
                eligible = evaluate_replay_leak(evidence).eligible
                material = replay_leak_finding_material(evidence) if eligible else None
            elif observation.tool.name == "workflow_effect_evidence":
                evidence = WorkflowEffectEvidence.from_mapping(
                    receipt.outcome["workflow_effect_evidence"]
                )
                eligible = evaluate_workflow_effect_eligibility(evidence).eligible
                material = workflow_invariant_finding_material(evidence) if eligible else None
            elif observation.tool.name == "derived_artifact_canonical_evidence":
                from core.epistemic.cas import ContentAddressableStorage

                blob = ContentAddressableStorage(store.config).load(
                    observation.blob_hash
                )
                evidence = DerivedArtifactCanonicalEvidence.from_json_bytes(blob)
                try:
                    evidence.verify_receipt(receipt)
                    eligible = True
                except DerivedArtifactCanonicalEvidenceError:
                    eligible = False
                material = derived_artifact_finding_material(evidence)
            else:
                from core.epistemic.cas import ContentAddressableStorage

                blob = ContentAddressableStorage(store.config).load(
                    observation.blob_hash
                )
                evidence = OneUseCanonicalEvidence.from_json_bytes(blob)
                try:
                    evidence.verify_receipt(receipt)
                    eligible = True
                except OneUseCanonicalEvidenceError:
                    eligible = False
                material = one_use_finding_material(evidence)
        except (KeyError, TypeError, ValueError) as exc:
            raise ValueError("SubmissionCandidate attestation evidence is unavailable") from exc
        if (
            not eligible
            or evidence.source_receipt_id != receipt_id
            or evidence.evidence_root != provenance
            or evidence.assessment_session_id != read_model.session_id
            or evidence.identity_binding != observation.identity.to_dict()
            or hashlib.sha256(evidence.to_json_bytes()).hexdigest() != observation.blob_hash
        ):
            raise ValueError("SubmissionCandidate attestation is not eligible")
        if any(getattr(finding, key) != material[key] for key in (
            "title", "severity", "description", "remediation", "confirmation_level", "metadata",
        )):
            raise ValueError("SubmissionCandidate attestation claim differs from canonical evidence")
    elif (
        len(observations) == 1
        and observations[0].tool.name == "behavioral_proof"
        and observations[0].operation_family.method == "TOOL"
    ):
        evidence = _legacy_bola_attestation(
            read_model, finding, receipt, observations[0], provenance,
        )
    else:
        outcome = receipt.outcome
        if (
            not _contains(outcome, "provenance_root", provenance)
            or _contains(outcome, "finding_confirmed", False)
            or _contains(outcome, "oracle_verdict", "refuted")
            or _contains(outcome, "oracle_verdict", "inconclusive")
            or _contains(outcome, "orphaned_owned_state_possible", True)
            or not (
                _contains(outcome, "finding_confirmed", True)
                or _contains(outcome, "oracle_verdict", "confirmed")
                or _contains(outcome, "status", "confirmed")
            )
        ):
            raise ValueError("SubmissionCandidate receipt does not support this claim")
    return receipt, observations, evidence


def build_submission_candidate(
    read_model: CanonicalSessionReadModel,
    *,
    workbench_id: str,
    workbench_store: CandidateWorkbenchStore,
) -> SubmissionCandidate:
    """Assemble a minimized draft from one currently eligible receipt lineage."""
    if read_model.session_id == "global_scan":
        raise ValueError("SubmissionCandidate forbids global_scan")
    from core.bounty.h1_report_review import require_h1_report_review_clear

    workbench = workbench_store.load(workbench_id, read_model=read_model)
    finding = next(
        (item for item in read_model.findings if item.id == workbench.finding_id), None,
    )
    if finding is None or not finding.commitment:
        raise ValueError("SubmissionCandidate canonical finding is unavailable")
    cited_ids = {item.observation_id for item in finding.citations}
    cited_observations = tuple(
        item for item in read_model.observations if item.id in cited_ids
    )
    if not cited_ids or len(cited_observations) != len(cited_ids):
        raise ValueError("SubmissionCandidate finding citations are inactive")
    require_h1_report_review_clear(
        read_model.session_id,
        expected_review_digest=_h1_review_digest_for_observations(cited_observations),
        finding_id=finding.id,
        finding_commitment=finding.commitment,
        original_envelope_id=(
            cited_observations[0].identity.authorization_envelope_id
            if len(cited_observations) == 1 else None
        ),
    )
    receipt, observations, evidence = _proof_source(read_model, finding, workbench_store)
    if evidence is None:
        # A draft is disposable, not a second evidence authority. Reproject the
        # retained capture each time so edits or stale draft selections cannot
        # turn into a different request attributed to the same receipt.
        workbench = workbench_store.populate_from_recorded(workbench, read_model=read_model)
    from core.reporting.bola_attestation import BolaEvidenceAttestation

    sensitive_values = ()
    if isinstance(evidence, BolaEvidenceAttestation):
        raw = finding.metadata["scanner_finding"]
        sensitive_values = tuple(raw["metadata"]["leaked_markers"])
    sanitizer = ArtifactSanitizer(
        secret_fingerprints=workbench.secret_fingerprints,
        sensitive_values=sensitive_values,
    )
    proof_bindings = tuple(sorted((
        CandidateProofBinding(item.observation_id, item.receipt_id, item.provenance_root)
        for item in finding.active_proof
    ), key=lambda item: (item.observation_id, item.receipt_id, item.provenance_root)))
    cited_ids = tuple(sorted({item.observation_id for item in finding.citations}))
    proof_set = {(item.observation_id, item.receipt_id, item.provenance_root) for item in proof_bindings}
    attestation = None
    steps = ()
    if evidence is not None:
        if workbench.selections:
            raise ValueError("SubmissionCandidate attestation cannot contain replay steps")
        from core.behavior.workflow_effect_evidence import WorkflowEffectEvidence
        from core.behavior.derived_artifact_canonical_evidence import (
            DerivedArtifactCanonicalEvidence,
        )
        from core.behavior.derived_artifact_one_use_canonical_evidence import (
            OneUseCanonicalEvidence,
        )

        if isinstance(evidence, BolaEvidenceAttestation):
            attestation = evidence.report_view()
            attestation["kind"] = "legacy_bola_receipt_attestation"
            operation_template = _document_operation_template(
                finding.metadata["scanner_finding"]
            )
            if operation_template:
                attestation["observed_operation_template"] = operation_template
            attestation["cleanup_confirmation"] = (
                "opaque manual redirect after dispatched owned cleanup POSTs; "
                "both owner reads returned HTTP 404"
                if receipt.outcome["val_owned_cleanup"]["opaque_redirects_verified"]
                else "owned cleanup POSTs returned HTTP 303; both owner reads returned HTTP 404"
            )
        elif isinstance(evidence, WorkflowEffectEvidence):
            attestation = {
                "replayable": False,
                "label": "Receipt-bound workflow evidence attestation (non-replayable)",
                "source_receipt_id": evidence.source_receipt_id,
                "evidence_root": evidence.evidence_root,
                "candidate_id": evidence.candidate_id,
                "result_id": evidence.result_id,
                "oracle": dict(evidence.oracle),
                "cleanup": {
                    "compensating_cleanup_verified": evidence.compensating_cleanup_verified,
                },
                "limitation": (
                    "Attests a retained, coherent workflow effect under the declared "
                    "aggregate limit with cleanup verified. No request endpoint or "
                    "replay recipe is retained; impact beyond this workflow is unassessed."
                ),
            }
        elif isinstance(evidence, DerivedArtifactCanonicalEvidence):
            attestation = {
                "kind": "derived_artifact_stale_effect_attestation",
                "replayable": False,
                "label": "Receipt-bound derived artifact evidence (non-replayable)",
                "source_receipt_id": evidence.source_receipt_id,
                "evidence_root": evidence.evidence_root,
                "capture_ref": evidence.capture_ref,
                "candidate_id": evidence.candidate_id,
                "plan_ref": evidence.plan_ref,
                "phase_evidence_ref": evidence.phase_evidence_ref,
                "independent_evidence_ref": evidence.independent_evidence_ref,
                "observed_phase_statuses": [
                    step["status"]
                    for step in receipt.outcome["phase_evidence"]["steps"]
                ],
                "cleanup": {
                    "verified": True,
                    "post_cleanup_denied": True,
                    "owner_direct_readable_before_cleanup": True,
                    "owner_direct_denied_after_cleanup": True,
                },
                "limitation": (
                    "Attests one controlled, owned stale artifact effect after "
                    "revocation, with direct denial and cleanup observed. The raw "
                    "phase bodies were not retained in this report; the exact "
                    "request recipe and impact beyond this artifact are unassessed."
                ),
            }
            if evidence.reproduction_template is not None:
                attestation["reviewed_profile_ref"] = evidence.reviewed_profile_ref
                attestation["reproduction_template"] = (
                    evidence.reproduction_template.to_dict()
                )
            if evidence.observed_constraints is not None:
                attestation["observed_constraints"] = dict(
                    evidence.observed_constraints
                )
                attestation["constraint_coverage_note"] = (
                    "Issue and use context do not establish enforced restrictions. "
                    "Only the revocation effect was tested; unknown axes remain "
                    "inconclusive."
                )
        elif isinstance(evidence, OneUseCanonicalEvidence):
            attestation = {
                "kind": "derived_artifact_one_use_attestation",
                "replayable": False,
                "label": "Receipt-bound one-use artifact evidence (non-replayable)",
                "source_receipt_id": evidence.source_receipt_id,
                "evidence_root": evidence.evidence_root,
                "capture_ref": evidence.capture_ref,
                "candidate_id": evidence.candidate_id,
                "plan_ref": evidence.plan_ref,
                "captured_first_use_ref": evidence.captured_first_use_ref,
                "phase_evidence_ref": evidence.phase_evidence_ref,
                "independent_evidence_ref": evidence.independent_evidence_ref,
                "reviewed_profile_ref": evidence.reviewed_profile_ref,
                "observed_phase_statuses": [
                    step["status"]
                    for step in receipt.outcome["phase_evidence"]["steps"]
                ],
                "observed_constraints": dict(evidence.observed_constraints),
                "cleanup": {
                    "verified": True,
                    "both_owned_resources_retired": True,
                    "member_export_denied_after_cleanup": True,
                },
                "limitation": (
                    "Attests one controlled replay of a member-bound artifact "
                    "whose issuance declared one use. The captured first read "
                    "succeeded and the same member's governed second read returned "
                    "the owned marker. Raw handles, bodies, and account identifiers "
                    "are absent from this draft; impact beyond this owned artifact "
                    "was not measured."
                ),
            }
        else:
            # All five phases and verified cleanup support the canonical D claim.
            # Omit producer/runtime/identity detail; retain their evidence-root binding.
            attestation = {
                "replayable": False,
                "label": "Receipt-bound evidence attestation (non-replayable)",
                "source_receipt_id": evidence.source_receipt_id,
                "evidence_root": evidence.evidence_root,
                "source_execution_id": evidence.source_execution_id,
                "observations": evidence.to_dict()["observations"],
                "oracle": evidence.to_dict()["oracle"],
                "cleanup": evidence.to_dict()["cleanup"],
                "limitation": (
                    "Attests retained target-reported protected-effect exposure only; "
                    "does not independently prove distinct backend state mutations. "
                    "No request endpoint or replay recipe is retained."
                ),
            }
        attestation = sanitizer.value(attestation)
    else:
        if not workbench.selections:
            raise ValueError("SubmissionCandidate requires receipt-bound workbench steps")
        retained = []
        seen = set()
        for selection in workbench.selections:
            key = (selection.observation_id, selection.receipt_id, selection.provenance_root)
            if key not in proof_set or not selection.capture_commitment:
                raise ValueError("SubmissionCandidate step is not active-proof bound")
            # A repeated rendering selection is disposable, but distinct captured
            # requests or distinct proof observations must never be merged.
            identity = (*key, selection.capture_commitment)
            if identity in seen:
                continue
            seen.add(identity)
            step = CandidateStep.from_selection(selection)
            material = step.to_dict()
            material.pop("exchange_index")
            material.pop("selection_commitment")
            retained.append(replace(
                step, exchange_index=len(retained),
                selection_commitment=stable_hash("candidate_minimal_step", material),
            ))
        steps = tuple(retained)
        if {item.proof.observation_id for item in steps} != set(cited_ids):
            raise ValueError("SubmissionCandidate reproduction omits cited proof evidence")
    lineage_digest = stable_hash("candidate_receipt_lineage", {
        "session_id": read_model.session_id,
        "receipt": receipt.to_dict(),
        "active_proof": [item.to_dict() for item in proof_bindings],
        "observations": [item.commitment for item in observations],
    })
    # Unrelated session events do not change this minimal claim's revision.
    revision = stable_hash("candidate_canonical_revision", {
        "finding": finding.commitment, "lineage": lineage_digest,
    })
    impact = finding.metadata.get("impact") or finding.metadata.get("impact_assessment")
    effect_class = finding.metadata.get("effect_class") or finding.metadata.get("finding_class")
    remediation = finding.remediation
    if isinstance(evidence, BolaEvidenceAttestation):
        object_type = (
            "document" if _document_operation_template(
                finding.metadata["scanner_finding"]
            ) else "object"
        )
        impact = (
            f"A second owned, authenticated account read one private {object_type} "
            "belonging to the first account. The response contained an "
            "owner-private marker absent from the reader's own baseline. "
            f"The proof establishes disclosure of that controlled {object_type}; "
            "it does not measure access to other users' data."
        )
        effect_class = "confidentiality: cross-account private-object read"
        remediation = (
            "Check the authenticated account's ownership of each requested "
            "object on the server before returning its content. Deny reads "
            "for objects owned by another account."
        )
    values = {
        "canonical_session_id": read_model.session_id,
        "canonical_revision": revision,
        "finding_id": finding.id,
        "finding_commitment": finding.commitment,
        "workbench_id": workbench.workbench_id,
        "title": sanitizer.text(finding.title),
        "severity": sanitizer.text(finding.severity),
        "summary": (
            "A second owned account retrieved another account's object; the "
            "response carried an owner-private marker."
            if isinstance(evidence, BolaEvidenceAttestation)
            else sanitizer.text(finding.description)
        ),
        "remediation": sanitizer.text(remediation) if remediation else None,
        "confirmation_level": finding.confirmation_level,
        "target_url": sanitizer.url(workbench.target_url),
        "citation_observation_ids": cited_ids,
        "active_proof": proof_bindings,
        "steps": steps,
        "reproduction_kind": "evidence_attestation" if evidence is not None else "replayable_recipe",
        "lineage_digest": lineage_digest,
        "attestation_json": json.dumps(attestation, sort_keys=True, separators=(",", ":")) if attestation else None,
        "impact": sanitizer.text(impact) if isinstance(impact, str) and impact else "unknown",
        "effect_class": sanitizer.text(effect_class) if isinstance(effect_class, str) and effect_class else "unknown",
    }
    material = _candidate_material_from_values(values)
    if sanitizer.contains_secret(material):
        raise ValueError("SubmissionCandidate artifact sanitization refused")
    return SubmissionCandidate(
        candidate_digest=stable_hash("submission_candidate", material), **values,
    )


def resolve_submission_candidate(
    read_model: CanonicalSessionReadModel,
    *,
    finding_id: Optional[str] = None,
    workbench_store: Optional[CandidateWorkbenchStore] = None,
) -> SubmissionCandidate:
    """Resolve one explicit candidate, or the sole valid session candidate."""

    store = workbench_store or CandidateWorkbenchStore()
    def workbench_for(finding_id: str) -> str:
        finding = next((item for item in read_model.findings if item.id == finding_id), None)
        if finding is None:
            raise ValueError("SubmissionCandidate canonical finding is unavailable")
        _receipt, _observations, evidence = _proof_source(read_model, finding, store)
        return store.open(read_model, finding_id=finding_id).workbench_id

    if finding_id:
        try:
            workbench_id = workbench_for(finding_id)
            return build_submission_candidate(
                read_model,
                workbench_id=workbench_id,
                workbench_store=store,
            )
        except ReceiptStoreError as exc:
            raise ValueError(
                "SubmissionCandidate receipt state is unavailable"
            ) from exc

    candidates = []
    for finding in sorted(read_model.findings, key=lambda item: item.id):
        try:
            workbench_id = workbench_for(finding.id)
            candidates.append(build_submission_candidate(
                read_model,
                workbench_id=workbench_id,
                workbench_store=store,
            ))
        except (ValueError, ReceiptStoreError):
            continue
    if len(candidates) != 1:
        raise ValueError(
            "Report generation requires one explicit finding_id or exactly one "
            "valid SubmissionCandidate"
        )
    return candidates[0]


@dataclass(frozen=True)
class RenderedCandidateStep:
    index: int
    method: str
    url: str
    prose: str
    curl: str
    response_status: int
    response_excerpt: str
    markdown: str
    observation_id: str
    receipt_id: str
    selection_commitment: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "index": self.index,
            "method": self.method,
            "url": self.url,
            "prose": self.prose,
            "curl": self.curl,
            "response_status": self.response_status,
            "response_excerpt": self.response_excerpt,
            "markdown": self.markdown,
            "observation_id": self.observation_id,
            "receipt_id": self.receipt_id,
            "selection_commitment": self.selection_commitment,
        }


@dataclass(frozen=True)
class SubmissionCandidateRender:
    candidate_digest: str
    render_digest: str
    steps: Tuple[RenderedCandidateStep, ...]
    placeholder_legend: Tuple[Tuple[str, str], ...]
    markdown: str

    @property
    def steps_to_reproduce(self) -> Tuple[str, ...]:
        return tuple(item.markdown for item in self.steps)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "candidate_digest": self.candidate_digest,
            "render_digest": self.render_digest,
            "steps_to_reproduce": list(self.steps_to_reproduce),
            "placeholder_legend": dict(self.placeholder_legend),
            "entries": [item.to_dict() for item in self.steps],
            "markdown": self.markdown,
        }


def _render_step(step: CandidateStep, *, index: int) -> RenderedCandidateStep:
    lines = [f"curl -X {shlex.quote(step.method)}"]
    for name, value in step.sanitized_headers:
        lines.append(f"  -H {shlex.quote(f'{name}: {value}')}")
    if step.request_body_template:
        lines.append(
            "  --data "
            + shlex.quote(step.request_body_template)
        )
    lines.append(f"  {shlex.quote(step.sanitized_url)}")
    curl = " \\\n".join(lines)
    response_excerpt = json.dumps(
        {
            "status": step.response_status,
            "shape": json.loads(step.response_shape_json),
            "body_sha256": step.response_body_sha256,
            "observation_id": step.proof.observation_id,
            "receipt_id": step.proof.receipt_id,
        },
        sort_keys=True,
        indent=2,
    )
    prose = f"Send the receipt-bound `{step.method}` request to `{step.sanitized_url}`."
    markdown = (
        f"{prose}\n\n```bash\n{curl}\n```\n\n"
        f"**Committed response evidence:**\n```json\n{response_excerpt}\n```"
    )
    return RenderedCandidateStep(
        index=index,
        method=step.method,
        url=step.sanitized_url,
        prose=prose,
        curl=curl,
        response_status=step.response_status,
        response_excerpt=response_excerpt,
        markdown=markdown,
        observation_id=step.proof.observation_id,
        receipt_id=step.proof.receipt_id,
        selection_commitment=step.selection_commitment,
    )


def _reviewer_validation_guidance(candidate: SubmissionCandidate) -> Tuple[str, ...]:
    """Give a fresh-object procedure, not a replay claim or retained secret."""
    attestation = candidate.attestation
    if not attestation:
        return ()
    if attestation.get("kind") == "derived_artifact_one_use_attestation":
        return (
            "Create two separate, low-privilege accounts that you own on the "
            "authorized target. As Account A, create a fresh private resource "
            "with a unique marker and a second disposable resource for the "
            "wrong-artifact control.",
            "As Account A, issue a member-bound export to Account B and confirm "
            "the target declares a one-use limit for that exact artifact.",
            "As Account B, read the fresh export once and confirm the owned "
            "marker and resource identity. Keep the handle and both account "
            "sessions private to this controlled test.",
            "Check that Account A cannot read B's member-bound export and that "
            "B cannot use the same handle with the second owned resource. Then "
            "repeat B's exact first read once with the same account and handle. "
            "The tested effect is a second successful response containing the "
            "owned marker despite the one-use declaration.",
            "Confirm A can read both owned resources, retire both through the "
            "reviewed cleanup actions, and verify that the export and both "
            "owner reads are denied afterward.",
        )
    if attestation.get("kind") == "derived_artifact_stale_effect_attestation":
        reviewed_routes = attestation.get("reproduction_template")
        if reviewed_routes is not None:
            from core.behavior.derived_artifact_reproduction import (
                DerivedArtifactReproductionTemplate,
            )

            template = DerivedArtifactReproductionTemplate.from_mapping(
                reviewed_routes
            )

            def operation(phase: str) -> str:
                item = getattr(template, phase)
                return f"`{item.method} {item.route_template}`"

            return (
                "Create separate, low-privilege Accounts A (owner) and B (member) "
                "that you control. Create a fresh private resource with a unique "
                "marker, grant B the minimum access needed to obtain a fresh "
                "derived handle, and replace each route placeholder with that "
                "run's owned value.",
                f"As Account B, send {operation('baseline')} and confirm the "
                "fresh derived handle returns the owned marker before revocation.",
                f"As Account B, send {operation('direct_control')} and confirm "
                "direct access works before revocation.",
                f"As Account A, send {operation('revoke')} using the program's "
                "reviewed revocation action for B's access to the owned resource.",
                f"As Account B, repeat {operation('direct_control')} and confirm "
                f"direct access is denied; then send {operation('stale_read')} "
                "with the previously issued handle. The tested effect occurs "
                "only if this stale read still returns the owned marker.",
                f"As Account A, send {operation('direct_control')} and confirm the "
                "owned resource is readable before cleanup. Then send "
                f"{operation('cleanup')} using the reviewed owned-resource cleanup "
                "action. As B, repeat the stale read and confirm it is denied. "
                "As A, repeat the same direct read and confirm it is denied.",
            )
        return (
            "Create two separate, low-privilege accounts that you own on the authorized target.",
            "With Account A, create an owned private resource containing a fresh, unique "
            "marker. Give Account B only the access needed to obtain its own derived "
            "artifact, then verify that the artifact returns the marker before revocation.",
            "Apply the reviewed revocation. With Account B, verify a direct resource read "
            "is denied, then repeat only its previously captured artifact read.",
            "A successful old-artifact response containing the marker while the direct read "
            "is denied reproduces the tested stale effect. A denial or response without "
            "the marker does not.",
            "Before cleanup, confirm Account A can still read the owned resource. "
            "Apply the reviewed owned-resource cleanup, then confirm both the old "
            "artifact read and Account A's direct resource read are denied.",
        )
    if attestation.get("kind") != "legacy_bola_receipt_attestation":
        return ()
    operation = attestation.get("observed_operation_template")
    reader_step = (
        f"As Account B, send `{operation}` with Account B's own session and "
        "Account A's fresh document ID. Keep the owner-private marker out of "
        "Account B's request."
        if operation else
        "As Account B, send the same object-read operation with Account B's "
        "own session and Account A's fresh object ID. Keep the owner-private "
        "marker out of Account B's request."
    )
    return (
        "Create separate, low-privilege Accounts A and B that you own on the "
        "authorized target.",
        "As Account A, create a private object containing a unique marker. "
        "Confirm Account A's own read returns that marker, and capture the "
        "object-read operation.",
        reader_step,
        "Compare Account B's response with a read of Account B's own object. "
        "A successful response containing Account A's marker reproduces the "
        "cross-account disclosure; a denial or response without that marker "
        "does not.",
    )


def render_submission_candidate(
    candidate: SubmissionCandidate,
) -> SubmissionCandidateRender:
    """Render only candidate-owned claims; no caller-provided prose is accepted."""

    expected = stable_hash("submission_candidate", _candidate_material(candidate))
    if candidate.candidate_digest != expected:
        raise ValueError("SubmissionCandidate digest mismatch")
    steps = tuple(
        _render_step(step, index=index)
        for index, step in enumerate(candidate.steps, start=1)
    )
    legend: Dict[str, str] = {
        "$VALUE": "a target-specific value supplied by the triager",
        "$REDACTED": "a sensitive request header value",
    }
    for step in candidate.steps:
        for _name, value in step.sanitized_headers:
            for placeholder in ("$TOKEN", "$CSRF_TOKEN", "$API_KEY", "$SESSION_ID"):
                if placeholder in value:
                    legend[placeholder] = "an operator-supplied credential placeholder"

    lines = [
        f"# {candidate.title}",
        "",
        f"**Draft candidate:** `{candidate.candidate_digest}`",
        f"**Severity:** {candidate.severity}",
        f"**Confirmation:** {candidate.confirmation_level}",
        f"**Target:** `{candidate.target_url}`",
        "",
        "## Summary",
        "",
        candidate.summary,
        "",
        "## Steps to Reproduce" if candidate.replayable else "## Evidence Attestation (non-replayable)",
        "",
    ]
    if not candidate.replayable:
        lines.extend((
            "This draft attests recorded evidence. It contains no replayable request recipe.",
            "", "```json", json.dumps(candidate.attestation, sort_keys=True, indent=2), "```", "",
        ))
        guidance = _reviewer_validation_guidance(candidate)
        if guidance:
            lines.extend((
                "## Reviewer Validation with Fresh Owned Objects", "",
                "The proof objects were removed after validation. These instructions "
                "describe a fresh test and do not replay the retained evidence.", "",
            ))
            for index, instruction in enumerate(guidance, start=1):
                lines.append(f"{index}. {instruction}")
            lines.append("")
    for step in steps:
        lines.extend((f"### {step.index}.", "", step.markdown, ""))
    lines.extend(("## Evidence Bindings", ""))
    for proof in candidate.active_proof:
        lines.append(
            f"- `{proof.observation_id}` / `{proof.receipt_id}` / "
            f"provenance `{proof.provenance_root}`"
        )
    if candidate.remediation:
        lines.extend(("", "## Suggested Remediation", "", candidate.remediation))
    lines.extend(("", "## Impact", "", candidate.impact,
                  "", f"Effect class: {candidate.effect_class}"))
    markdown = "\n".join(lines).strip() + "\n"
    material = {
        "candidate_digest": candidate.candidate_digest,
        "steps": [item.to_dict() for item in steps],
        "placeholder_legend": dict(sorted(legend.items())),
        "markdown": markdown,
    }
    return SubmissionCandidateRender(
        candidate_digest=candidate.candidate_digest,
        render_digest=stable_hash("submission_candidate_render", material),
        steps=steps,
        placeholder_legend=tuple(sorted(legend.items())),
        markdown=markdown,
    )


def candidate_report_payload(
    candidate: SubmissionCandidate,
    *,
    rendered: Optional[SubmissionCandidateRender] = None,
) -> Dict[str, Any]:
    """Return the sole endpoint-facing report shape for a candidate."""

    rendered = rendered or render_submission_candidate(candidate)
    if rendered.candidate_digest != candidate.candidate_digest:
        raise ValueError("SubmissionCandidate render binding mismatch")
    return {
        "candidate_digest": candidate.candidate_digest,
        "render_digest": rendered.render_digest,
        "canonical_session_id": candidate.canonical_session_id,
        "canonical_revision": candidate.canonical_revision,
        "finding_id": candidate.finding_id,
        "finding_commitment": candidate.finding_commitment,
        "workbench_id": candidate.workbench_id,
        "title": candidate.title,
        "severity": candidate.severity,
        "confirmation_level": candidate.confirmation_level,
        "target": candidate.target_url,
        "asset": candidate.target_url,
        "summary": candidate.summary,
        "steps_to_reproduce": list(rendered.steps_to_reproduce),
        "reviewer_validation_guidance": list(_reviewer_validation_guidance(candidate)),
        "impact": candidate.impact,
        "effect_class": candidate.effect_class,
        "reproduction_kind": candidate.reproduction_kind,
        "replayable": candidate.replayable,
        "lineage_digest": candidate.lineage_digest,
        "attestation": candidate.attestation,
        "remediation": candidate.remediation,
        "evidence": [item.to_dict() for item in candidate.active_proof],
        "markdown": rendered.markdown,
        "claims": _candidate_material(candidate)["claims"],
    }


def candidate_section_content(
    candidate: SubmissionCandidate,
    *,
    section: str,
) -> str:
    """Render a named report section without accepting caller or model claims."""

    rendered = render_submission_candidate(candidate)
    if section == "executive_summary":
        return f"## Executive Summary\n\n{candidate.summary}"
    if section == "attack_narrative":
        if not candidate.replayable:
            return rendered.markdown
        steps = "\n\n".join(rendered.steps_to_reproduce)
        return f"## Evidence-Bound Reproduction\n\n{steps}"
    if section == "technical_findings":
        return rendered.markdown
    if section == "risk_assessment":
        return (
            "## Risk Assessment\n\n"
            f"Severity: **{candidate.severity}**  \n"
            f"Confirmation: **{candidate.confirmation_level}**"
        )
    if section == "remediation_roadmap":
        remediation = candidate.remediation or "No canonical remediation is recorded."
        return f"## Remediation Roadmap\n\n{remediation}"
    raise ValueError("Unsupported candidate report section")


__all__ = [
    "CandidateProofBinding",
    "CandidateStep",
    "RenderedCandidateStep",
    "SubmissionCandidate",
    "SubmissionCandidateRender",
    "build_submission_candidate",
    "candidate_section_content",
    "candidate_report_payload",
    "render_submission_candidate",
    "resolve_submission_candidate",
]
