"""Explicit admission of a freshly observed derived-artifact effect.

No target request is sent here.  The private phase recorder must still be in
memory, and the completed receipt is reloaded from durable storage before the
canonical claim is admitted.  A secure or inconclusive outcome has no finding.
"""

from __future__ import annotations

import ipaddress
import re
import socket
from typing import Tuple

from core.epistemic.ledger import EvidenceLedger, Finding, ObservationEnvelope
from core.base.scope import canonical_origin
from core.bounty.h1_active_admission import H1ActiveAdmission
from core.bounty.h1_report_review import require_h1_report_review_present
from core.foundry.authorization import AuthorizationEnvelope
from core.identity import AssessmentIdentityContext, CredentialFreshness

from .derived_artifact_canonical_evidence import (
    DerivedArtifactCanonicalEvidenceError,
    build_derived_artifact_canonical_evidence,
)
from .derived_artifact_experiment import (
    DERIVED_ARTIFACT_WORKFLOW,
    DerivedArtifactExperimentPlan,
)
from .derived_artifact_independent_evidence import (
    DerivedArtifactPhaseRecorder, DerivedIndependentEvidenceDenied,
)
from .derived_artifact_reproduction import DerivedArtifactReproductionTemplate
from .normalize import stable_hash
from .receipts import (
    BehavioralExecutionReceipt, BehavioralReceiptStore, ReceiptStoreError,
)


_RECEIPT_ID = re.compile(r"behavioral-[0-9a-f]{64}\Z")
_PROFILE_REF = re.compile(r"derived_experiment_profile:[0-9a-f]{64}\Z")


def _owned_local_origin(value: str) -> bool:
    origin = canonical_origin(value)
    if origin is None or origin.as_url() != value:
        return False
    try:
        return ipaddress.ip_address(origin.host).is_loopback
    except ValueError:
        if origin.host != "localhost" and origin.host != "sentinel-lab.test" and not origin.host.endswith(".sentinel-lab.test"):
            return False
    try:
        addresses = socket.getaddrinfo(origin.host, None, type=socket.SOCK_STREAM)
        return bool(addresses) and all(
            ipaddress.ip_address(item[4][0]).is_loopback for item in addresses
        )
    except (OSError, ValueError):
        return False


class DerivedArtifactPromotionDenied(ValueError):
    """This source cannot be admitted as an owned artifact finding."""


class DerivedArtifactPromotionService:
    """Admit a receipt only while its private transport witness remains live."""

    def __init__(
        self, ledger: EvidenceLedger, receipt_store: BehavioralReceiptStore,
    ) -> None:
        if not isinstance(ledger, EvidenceLedger) or not isinstance(receipt_store, BehavioralReceiptStore):
            raise TypeError("canonical ledger and behavioral receipt store are required")
        self.ledger = ledger
        self.receipt_store = receipt_store

    def promote(
        self,
        *,
        plan: DerivedArtifactExperimentPlan,
        recorder: DerivedArtifactPhaseRecorder,
        receipt_id: str,
        completed_receipt: BehavioralExecutionReceipt,
        assessment_session_id: str,
        reviewed_envelope: AuthorizationEnvelope,
        reviewed_profile_ref: str,
        reproduction_template: DerivedArtifactReproductionTemplate | None = None,
        h1_admission: H1ActiveAdmission | None = None,
    ) -> Tuple[ObservationEnvelope, Finding]:
        if (
            type(plan) is not DerivedArtifactExperimentPlan
            or type(recorder) is not DerivedArtifactPhaseRecorder
            or type(reviewed_envelope) is not AuthorizationEnvelope
            or type(receipt_id) is not str
            or _RECEIPT_ID.fullmatch(receipt_id) is None
            or type(completed_receipt) is not BehavioralExecutionReceipt
            or completed_receipt.receipt_id != receipt_id
            or type(reviewed_profile_ref) is not str
            or _PROFILE_REF.fullmatch(reviewed_profile_ref) is None
            or (
                reproduction_template is not None
                and type(reproduction_template) is not DerivedArtifactReproductionTemplate
            )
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
            raise DerivedArtifactPromotionDenied("promotion context is invalid")
        try:
            plan.validate()
            capture_ref = stable_hash("native_ordered_capture", plan.capture_digest)
            if (
                reviewed_envelope.envelope_id != plan.envelope_id
                or reviewed_envelope.attestation_signature != plan.envelope_signature
                or not reviewed_envelope.signature_is_valid()
                or not reviewed_envelope.authorizes_origin(plan.target_origin)
                or not reviewed_envelope.permits_workflow(DERIVED_ARTIFACT_WORKFLOW)
                or not reviewed_envelope.permits_workflow(
                    f"{DERIVED_ARTIFACT_WORKFLOW}:{reviewed_profile_ref}"
                )
                or not reviewed_envelope.permits_workflow(
                    f"{DERIVED_ARTIFACT_WORKFLOW}:{capture_ref}:{reviewed_profile_ref}"
                )
            ):
                raise DerivedArtifactPromotionDenied("reviewed authority no longer matches")
            if h1_admission is not None:
                if (
                    h1_admission.target_origin != plan.target_origin
                    or h1_admission.authorization_envelope_id
                    != reviewed_envelope.envelope_id
                    or h1_admission.authorization_signature
                    != reviewed_envelope.attestation_signature
                    or not all(h1_admission.allows(item.url) for item in (
                        plan.baseline, plan.direct_control, plan.revoke,
                        plan.stale_read, plan.owner_control,
                        plan.cleanup, plan.cleanup_verify,
                        plan.owner_cleanup_verify,
                    ))
                ):
                    raise DerivedArtifactPromotionDenied("HackerOne proof scope changed")
                try:
                    require_h1_report_review_present(
                        assessment_session_id,
                        expected_review_digest=h1_admission.review_digest,
                    )
                except ValueError as exc:
                    raise DerivedArtifactPromotionDenied(
                        "HackerOne report review is not clear"
                    ) from exc
            receipt = self.receipt_store.load(receipt_id.removeprefix("behavioral-"))
            if receipt is None or receipt.receipt_id != receipt_id:
                raise DerivedArtifactPromotionDenied("completed receipt is unavailable")
            if receipt.to_dict() != completed_receipt.to_dict():
                raise DerivedArtifactPromotionDenied("completed receipt changed after execution")
            outcome = receipt.outcome or {}
            if outcome.get("verdict") != "vulnerable_stale_artifact_effect":
                raise DerivedArtifactPromotionDenied("not_confirmed_stale_effect")
            native = outcome.get("native_binding")
            if not isinstance(native, dict):
                raise DerivedArtifactPromotionDenied("native account binding is unavailable")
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
            evidence = build_derived_artifact_canonical_evidence(
                plan=plan, receipt=receipt, recorder=recorder, identity=identity,
                reviewed_profile_ref=(
                    reviewed_profile_ref if reproduction_template is not None else None
                ),
                reproduction_template=reproduction_template,
            )
            return self.ledger.admit_derived_artifact_finding(
                evidence=evidence, plan=plan, recorder=recorder,
                reviewed_profile_ref=(
                    reviewed_profile_ref if reproduction_template is not None else None
                ),
                reproduction_template=reproduction_template,
            )
        except (
            OSError, ReceiptStoreError, DerivedArtifactCanonicalEvidenceError,
            DerivedIndependentEvidenceDenied,
        ) as exc:
            raise DerivedArtifactPromotionDenied("derived artifact evidence is invalid or unavailable") from exc


__all__ = ["DerivedArtifactPromotionDenied", "DerivedArtifactPromotionService"]
