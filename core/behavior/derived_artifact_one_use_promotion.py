"""Explicit, target-free admission of a verified one-use artifact replay."""

from __future__ import annotations

import re
from typing import Tuple

from core.bounty.h1_active_admission import H1ActiveAdmission
from core.bounty.h1_report_review import require_h1_report_review_present
from core.epistemic.ledger import EvidenceLedger, Finding, ObservationEnvelope
from core.foundry.authorization import AuthorizationEnvelope
from core.identity import AssessmentIdentityContext, CredentialFreshness

from .derived_artifact_one_use import ONE_USE_ARTIFACT_WORKFLOW, OneUseArtifactPlan
from .derived_artifact_one_use_canonical_evidence import (
    OneUseCanonicalEvidenceError,
    build_one_use_canonical_evidence,
)
from .derived_artifact_one_use_independent_evidence import (
    OneUseIndependentEvidenceDenied,
    OneUsePhaseRecorder,
)
from .derived_artifact_promotion import _owned_local_origin
from .normalize import stable_hash
from .receipts import (
    BehavioralExecutionReceipt,
    BehavioralReceiptStore,
    ReceiptStoreError,
)


_RECEIPT_ID = re.compile(r"behavioral-[0-9a-f]{64}\Z")
_PROFILE_REF = re.compile(r"derived_one_use_profile:[0-9a-f]{64}\Z")


class OneUsePromotionDenied(ValueError):
    """The retained source does not support a one-use replay finding."""


class OneUsePromotionService:
    """Promote only while the private capture and phase recorder remain live."""

    def __init__(
        self, ledger: EvidenceLedger, receipt_store: BehavioralReceiptStore,
    ) -> None:
        if (
            not isinstance(ledger, EvidenceLedger)
            or not isinstance(receipt_store, BehavioralReceiptStore)
        ):
            raise TypeError("canonical ledger and receipt store are required")
        self.ledger = ledger
        self.receipt_store = receipt_store

    def promote(
        self,
        *,
        plan: OneUseArtifactPlan,
        recorder: OneUsePhaseRecorder,
        receipt_id: str,
        completed_receipt: BehavioralExecutionReceipt,
        assessment_session_id: str,
        reviewed_envelope: AuthorizationEnvelope,
        reviewed_profile_ref: str,
        h1_admission: H1ActiveAdmission | None = None,
    ) -> Tuple[ObservationEnvelope, Finding]:
        if (
            type(plan) is not OneUseArtifactPlan
            or type(recorder) is not OneUsePhaseRecorder
            or type(reviewed_envelope) is not AuthorizationEnvelope
            or type(receipt_id) is not str
            or _RECEIPT_ID.fullmatch(receipt_id) is None
            or type(completed_receipt) is not BehavioralExecutionReceipt
            or completed_receipt.receipt_id != receipt_id
            or type(reviewed_profile_ref) is not str
            or _PROFILE_REF.fullmatch(reviewed_profile_ref) is None
            or type(assessment_session_id) is not str
            or not assessment_session_id.strip()
            or assessment_session_id == "global_scan"
            or (
                h1_admission is None
                and not _owned_local_origin(plan.target_origin)
            )
            or (
                h1_admission is not None
                and type(h1_admission) is not H1ActiveAdmission
            )
        ):
            raise OneUsePromotionDenied("one-use promotion context invalid")
        try:
            plan.validate()
            capture_ref = stable_hash("native_ordered_capture", plan.capture_digest)
            if (
                reviewed_envelope.envelope_id != plan.envelope_id
                or reviewed_envelope.attestation_signature != plan.envelope_signature
                or not reviewed_envelope.signature_is_valid()
                or not reviewed_envelope.authorizes_origin(plan.target_origin)
                or not reviewed_envelope.permits_workflow(ONE_USE_ARTIFACT_WORKFLOW)
                or not reviewed_envelope.permits_workflow(
                    f"{ONE_USE_ARTIFACT_WORKFLOW}:{reviewed_profile_ref}"
                )
                or not reviewed_envelope.permits_workflow(
                    f"{ONE_USE_ARTIFACT_WORKFLOW}:{capture_ref}:"
                    f"{reviewed_profile_ref}"
                )
            ):
                raise OneUsePromotionDenied("reviewed one-use authority changed")
            if h1_admission is not None:
                if (
                    h1_admission.target_origin != plan.target_origin
                    or h1_admission.authorization_envelope_id
                    != reviewed_envelope.envelope_id
                    or h1_admission.authorization_signature
                    != reviewed_envelope.attestation_signature
                    or not all(
                        h1_admission.allows(item.url) for item in plan.phases
                    )
                ):
                    raise OneUsePromotionDenied("HackerOne one-use scope changed")
                try:
                    require_h1_report_review_present(
                        assessment_session_id,
                        expected_review_digest=h1_admission.review_digest,
                    )
                except ValueError as exc:
                    raise OneUsePromotionDenied(
                        "HackerOne report review is not clear"
                    ) from exc
            receipt = self.receipt_store.load(
                receipt_id.removeprefix("behavioral-")
            )
            if receipt is None or receipt.receipt_id != receipt_id:
                raise OneUsePromotionDenied("completed one-use receipt unavailable")
            if receipt.to_dict() != completed_receipt.to_dict():
                raise OneUsePromotionDenied("completed one-use receipt changed")
            outcome = receipt.outcome or {}
            if outcome.get("verdict") != "vulnerable_one_use_replay_effect":
                raise OneUsePromotionDenied("one-use replay effect not confirmed")
            native = outcome.get("native_binding")
            if not isinstance(native, dict):
                raise OneUsePromotionDenied("native account binding unavailable")
            identity = AssessmentIdentityContext(
                session_id=assessment_session_id,
                authorization_envelope_id=reviewed_envelope.envelope_id,
                authorization_envelope_ref=(
                    f"authorization_envelope:{reviewed_envelope.attestation_signature}"
                ),
                target_origin=plan.target_origin,
                target_reset_epoch=0,
                world_id=plan.member_persona_id,
                persona_id=plan.member_persona_id,
                target_actor_id=stable_hash("world", plan.member_persona_id),
                tenant_id=stable_hash("tenant", plan.target_origin),
                credential_source_ref=stable_hash("native_session_pair", {
                    "source": native.get("source_session_ref"),
                    "peer": native.get("peer_session_ref"),
                }),
                credential_epoch=0,
                credential_freshness=CredentialFreshness.FRESH,
                resource_id=plan.candidate.artifact_ref,
                representation_id=plan.plan_ref,
            )
            evidence = build_one_use_canonical_evidence(
                plan=plan, receipt=receipt, recorder=recorder,
                identity=identity, reviewed_profile_ref=reviewed_profile_ref,
            )
            return self.ledger.admit_one_use_artifact_finding(
                evidence=evidence, plan=plan, recorder=recorder,
                reviewed_profile_ref=reviewed_profile_ref,
            )
        except (
            OSError, ReceiptStoreError, OneUseCanonicalEvidenceError,
            OneUseIndependentEvidenceDenied,
        ) as exc:
            raise OneUsePromotionDenied(
                "one-use evidence is invalid or unavailable"
            ) from exc


__all__ = ["OneUsePromotionDenied", "OneUsePromotionService"]
