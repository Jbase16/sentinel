"""Receipt-bound canonical evidence for one consumed artifact replay.

Only a fresh private re-evaluation of the ten governed responses can create
this record. Its durable form contains references and constraints, never the
captured handle, owned marker, account names, or response bodies.
"""

from __future__ import annotations

import copy
import hashlib
import json
import re
from dataclasses import dataclass
from typing import Any, Mapping

from core.identity import AssessmentIdentityContext

from .capability_contract import ObservedCapabilityConstraints
from .derived_artifact_one_use import (
    OneUseArtifactPlan,
    one_use_receipt_fingerprint,
)
from .derived_artifact_one_use_independent_evidence import (
    OneUseIndependentEvidenceDenied,
    OneUsePhaseRecorder,
)
from .normalize import stable_hash
from .receipts import (
    COMPLETED,
    BehavioralExecutionReceipt,
    ReceiptStoreError,
)


_ROOT_DOMAIN = b"sentinelforge:derived-artifact-one-use-canonical-evidence:v1\x00"
_SHA = re.compile(r"[0-9a-f]{64}\Z")
_RECEIPT = re.compile(r"behavioral-[0-9a-f]{64}\Z")
_FIELDS = frozenset({
    "schema_version", "kind", "evidence_root", "source_receipt_id",
    "source_receipt_digest", "assessment_session_id", "identity_binding",
    "target_origin", "plan_ref", "candidate_id", "artifact_ref",
    "capture_ref", "captured_first_use_ref", "phase_evidence_ref",
    "assertions_ref", "independent_evidence_ref", "native_binding_ref",
    "source_provenance_root", "observed_constraints", "reviewed_profile_ref",
    "observed_at_epoch",
})
_REF_PREFIXES = {
    "plan_ref": "derived_artifact_one_use_plan:",
    "candidate_id": "artifact_lineage_candidate:",
    "artifact_ref": "derived_artifact:",
    "capture_ref": "native_ordered_capture:",
    "captured_first_use_ref": "derived_one_use_captured_first_use:",
    "phase_evidence_ref": "derived_one_use_phase_evidence:",
    "assertions_ref": "one_use_response_assertions:",
    "independent_evidence_ref": "derived_one_use_independent_evidence:",
    "native_binding_ref": "derived_native_binding:",
    "reviewed_profile_ref": "derived_one_use_profile:",
}


class OneUseCanonicalEvidenceError(ValueError):
    """The completed receipt and private witness cannot support this claim."""


def _json_bytes(value: Any) -> bytes:
    try:
        return json.dumps(
            value, sort_keys=True, separators=(",", ":"),
            ensure_ascii=False, allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError, UnicodeEncodeError) as exc:
        raise OneUseCanonicalEvidenceError("one-use evidence is not JSON-safe") from exc


def _receipt_digest(receipt: BehavioralExecutionReceipt) -> str:
    return hashlib.sha256(_json_bytes(receipt.to_dict())).hexdigest()


def _root(material: Mapping[str, Any]) -> str:
    return hashlib.sha256(_ROOT_DOMAIN + _json_bytes(material)).hexdigest()


@dataclass(frozen=True, repr=False)
class OneUseCanonicalEvidence:
    evidence_root: str
    source_receipt_id: str
    source_receipt_digest: str
    assessment_session_id: str
    identity_binding: Mapping[str, Any]
    target_origin: str
    plan_ref: str
    candidate_id: str
    artifact_ref: str
    capture_ref: str
    captured_first_use_ref: str
    phase_evidence_ref: str
    assertions_ref: str
    independent_evidence_ref: str
    native_binding_ref: str
    source_provenance_root: str
    observed_constraints: Mapping[str, Any]
    reviewed_profile_ref: str
    observed_at_epoch: float

    def _material(self) -> dict[str, Any]:
        return {
            "schema_version": 1,
            "kind": "derived_artifact_one_use_canonical_evidence",
            "source_receipt_id": self.source_receipt_id,
            "source_receipt_digest": self.source_receipt_digest,
            "assessment_session_id": self.assessment_session_id,
            "identity_binding": copy.deepcopy(dict(self.identity_binding)),
            "target_origin": self.target_origin,
            "plan_ref": self.plan_ref,
            "candidate_id": self.candidate_id,
            "artifact_ref": self.artifact_ref,
            "capture_ref": self.capture_ref,
            "captured_first_use_ref": self.captured_first_use_ref,
            "phase_evidence_ref": self.phase_evidence_ref,
            "assertions_ref": self.assertions_ref,
            "independent_evidence_ref": self.independent_evidence_ref,
            "native_binding_ref": self.native_binding_ref,
            "source_provenance_root": self.source_provenance_root,
            "observed_constraints": copy.deepcopy(dict(self.observed_constraints)),
            "reviewed_profile_ref": self.reviewed_profile_ref,
            "observed_at_epoch": self.observed_at_epoch,
        }

    def to_dict(self) -> dict[str, Any]:
        return {**self._material(), "evidence_root": self.evidence_root}

    def to_json_bytes(self) -> bytes:
        return _json_bytes(self.to_dict())

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any]) -> "OneUseCanonicalEvidence":
        if not isinstance(value, Mapping) or set(value) != _FIELDS:
            raise OneUseCanonicalEvidenceError("one-use canonical fields are invalid")
        if type(value["schema_version"]) is not int or value["schema_version"] != 1:
            raise OneUseCanonicalEvidenceError("one-use canonical schema is invalid")
        if value["kind"] != "derived_artifact_one_use_canonical_evidence":
            raise OneUseCanonicalEvidenceError("one-use canonical kind is invalid")
        for key in (
            "evidence_root", "source_receipt_digest", "source_provenance_root",
        ):
            if type(value[key]) is not str or _SHA.fullmatch(value[key]) is None:
                raise OneUseCanonicalEvidenceError(f"{key} is invalid")
        if (
            type(value["source_receipt_id"]) is not str
            or _RECEIPT.fullmatch(value["source_receipt_id"]) is None
        ):
            raise OneUseCanonicalEvidenceError("one-use receipt id is invalid")
        for key, prefix in _REF_PREFIXES.items():
            item = value[key]
            if (
                type(item) is not str
                or re.fullmatch(re.escape(prefix) + r"[0-9a-f]{64}", item) is None
            ):
                raise OneUseCanonicalEvidenceError(f"{key} is invalid")
        try:
            identity = AssessmentIdentityContext.from_dict(value["identity_binding"])
            constraints = ObservedCapabilityConstraints.from_mapping(
                value["observed_constraints"]
            )
        except (AttributeError, TypeError, KeyError, ValueError) as exc:
            raise OneUseCanonicalEvidenceError("one-use identity or constraints invalid") from exc
        if (
            dict(value["identity_binding"]) != identity.to_dict()
            or dict(value["observed_constraints"]) != constraints.to_dict()
            or identity.display_name
            or identity.session_id == "global_scan"
            or identity.session_id != value["assessment_session_id"]
            or identity.target_origin != value["target_origin"]
            or type(value["observed_at_epoch"]) not in (int, float)
            or value["observed_at_epoch"] <= 0
        ):
            raise OneUseCanonicalEvidenceError("one-use identity or time invalid")
        material = {key: value[key] for key in _FIELDS if key != "evidence_root"}
        if value["evidence_root"] != _root(material):
            raise OneUseCanonicalEvidenceError("one-use canonical root mismatch")
        return cls(**{
            key: (
                copy.deepcopy(dict(value[key]))
                if key in {"identity_binding", "observed_constraints"}
                else value[key]
            ) for key in cls.__dataclass_fields__
        })

    @classmethod
    def from_json_bytes(cls, value: bytes) -> "OneUseCanonicalEvidence":
        if not isinstance(value, bytes) or len(value) > 32 * 1024:
            raise OneUseCanonicalEvidenceError("one-use canonical bytes invalid")
        try:
            parsed = json.loads(value)
        except (TypeError, UnicodeDecodeError, ValueError) as exc:
            raise OneUseCanonicalEvidenceError("one-use canonical JSON invalid") from exc
        evidence = cls.from_mapping(parsed)
        if evidence.to_json_bytes() != value:
            raise OneUseCanonicalEvidenceError("one-use canonical encoding invalid")
        return evidence

    def verify_receipt(self, receipt: BehavioralExecutionReceipt) -> None:
        try:
            checked = BehavioralExecutionReceipt.from_dict(receipt.to_dict())
            identity = AssessmentIdentityContext.from_dict(self.identity_binding)
        except (AttributeError, TypeError, ValueError, ReceiptStoreError) as exc:
            raise OneUseCanonicalEvidenceError("one-use source receipt invalid") from exc
        outcome = checked.outcome or {}
        independent = outcome.get("independent_evidence")
        phase = outcome.get("phase_evidence")
        native = outcome.get("native_binding")
        if (
            checked.state != COMPLETED
            or checked.receipt_id != self.source_receipt_id
            or _receipt_digest(checked) != self.source_receipt_digest
            or checked.updated_at != self.observed_at_epoch
            or outcome.get("kind") != "derived_artifact_one_use_experiment"
            or outcome.get("verdict") != "vulnerable_one_use_replay_effect"
            or outcome.get("cleanup_verified") is not True
            or outcome.get("orphaned_owned_state_possible") is not False
            or not all(isinstance(item, Mapping) for item in (
                independent, phase, native,
            ))
            or independent.get("verdict") != outcome.get("verdict")
            or independent.get("cleanup_verified") is not True
            or independent.get("receipt_id") != checked.receipt_id
            or independent.get("evidence_ref") != self.independent_evidence_ref
            or independent.get("candidate_id") != self.candidate_id
            or independent.get("plan_ref") != self.plan_ref
            or independent.get("artifact_ref") != self.artifact_ref
            or independent.get("capture_ref") != self.capture_ref
            or independent.get("phase_evidence_ref") != self.phase_evidence_ref
            or independent.get("captured_first_use_ref") != self.captured_first_use_ref
            or independent.get("assertions_ref") != self.assertions_ref
            or native.get("binding_ref") != self.native_binding_ref
            or native.get("capture_ref") != self.capture_ref
            or phase.get("evidence_ref") != self.phase_evidence_ref
            or phase.get("captured_first_use_ref") != self.captured_first_use_ref
            or outcome.get("observed_constraints") != self.observed_constraints
            or outcome.get("provenance_root") != self.source_provenance_root
            or outcome.get("plan_ref") != self.plan_ref
            or outcome.get("artifact_ref") != self.artifact_ref
            or checked.context.target_ref != stable_hash(
                "behavioral_receipt_target", self.target_origin,
            )
            or checked.context.envelope_ref != stable_hash(
                "behavioral_receipt_envelope",
                identity.authorization_envelope_id,
            )
            or stable_hash("behavioral_receipt_persona", identity.persona_id)
            not in {
                checked.context.source_persona_ref,
                checked.context.peer_persona_ref,
            }
        ):
            raise OneUseCanonicalEvidenceError("one-use receipt no longer matches")


def build_one_use_canonical_evidence(
    *,
    plan: OneUseArtifactPlan,
    receipt: BehavioralExecutionReceipt,
    recorder: OneUsePhaseRecorder,
    identity: AssessmentIdentityContext,
    reviewed_profile_ref: str,
) -> OneUseCanonicalEvidence:
    """Admit only the exact fresh private witness of a vulnerable replay."""

    if (
        type(plan) is not OneUseArtifactPlan
        or type(recorder) is not OneUsePhaseRecorder
        or type(identity) is not AssessmentIdentityContext
        or identity.session_id == "global_scan"
        or type(reviewed_profile_ref) is not str
        or re.fullmatch(r"derived_one_use_profile:[0-9a-f]{64}", reviewed_profile_ref)
        is None
    ):
        raise OneUseCanonicalEvidenceError("one-use canonical context invalid")
    plan.validate()
    try:
        checked = BehavioralExecutionReceipt.from_dict(receipt.to_dict())
        independent = recorder.evaluate(checked)
    except (
        AttributeError, TypeError, ValueError, ReceiptStoreError,
        OneUseIndependentEvidenceDenied,
    ) as exc:
        raise OneUseCanonicalEvidenceError("one-use private re-evaluation failed") from exc
    outcome = checked.outcome or {}
    phase = outcome.get("phase_evidence")
    native = outcome.get("native_binding")
    if not isinstance(phase, Mapping) or not isinstance(native, Mapping):
        raise OneUseCanonicalEvidenceError("one-use phases or native binding absent")
    try:
        expected_constraints = plan.observed_constraints.with_use_count_effect(
            verdict=outcome.get("verdict"),
            phase_evidence_ref=phase.get("evidence_ref", ""),
        )
    except (TypeError, ValueError) as exc:
        raise OneUseCanonicalEvidenceError("one-use constraints invalid") from exc
    if (
        checked.state != COMPLETED
        or checked.fingerprint != one_use_receipt_fingerprint(plan)
        or checked.context != plan.receipt_context
        or outcome.get("plan_ref") != plan.plan_ref
        or outcome.get("artifact_ref") != plan.candidate.artifact_ref
        or outcome.get("verdict") != "vulnerable_one_use_replay_effect"
        or outcome.get("cleanup_verified") is not True
        or outcome.get("orphaned_owned_state_possible") is not False
        or outcome.get("independent_evidence") != independent.to_dict()
        or independent.verdict != "vulnerable_one_use_replay_effect"
        or outcome.get("observed_constraints") != expected_constraints.to_dict()
        or phase.get("captured_first_use_ref") != plan.captured_first_use_ref
        or not isinstance(phase.get("steps"), list)
        or len(phase["steps"]) != 10
        or any(
            step.get("request_ref") != item.request_ref
            or step.get("actor_ref") != stable_hash("world", item.actor_persona_id)
            for step, item in zip(phase["steps"], plan.phases)
        )
        or native.get("capture_ref") != stable_hash(
            "native_ordered_capture", plan.capture_digest,
        )
        or native.get("source_persona_ref") != stable_hash(
            "world", plan.owner_persona_id,
        )
        or native.get("peer_persona_ref") != stable_hash(
            "world", plan.member_persona_id,
        )
        or identity.target_origin != plan.target_origin
        or identity.authorization_envelope_id != plan.envelope_id
        or identity.authorization_envelope_ref
        != f"authorization_envelope:{plan.envelope_signature}"
        or identity.persona_id != plan.member_persona_id
        or identity.display_name
        or identity.resource_id != plan.candidate.artifact_ref
        or identity.representation_id != plan.plan_ref
        or not isinstance(outcome.get("provenance_root"), str)
        or _SHA.fullmatch(outcome["provenance_root"]) is None
    ):
        raise OneUseCanonicalEvidenceError("one-use effect is not eligible")
    material = {
        "schema_version": 1,
        "kind": "derived_artifact_one_use_canonical_evidence",
        "source_receipt_id": checked.receipt_id,
        "source_receipt_digest": _receipt_digest(checked),
        "assessment_session_id": identity.session_id,
        "identity_binding": identity.to_dict(),
        "target_origin": plan.target_origin,
        "plan_ref": plan.plan_ref,
        "candidate_id": plan.candidate.candidate_id,
        "artifact_ref": plan.candidate.artifact_ref,
        "capture_ref": native["capture_ref"],
        "captured_first_use_ref": phase["captured_first_use_ref"],
        "phase_evidence_ref": phase["evidence_ref"],
        "assertions_ref": independent.assertions_ref,
        "independent_evidence_ref": independent.evidence_ref,
        "native_binding_ref": native["binding_ref"],
        "source_provenance_root": outcome["provenance_root"],
        "observed_constraints": expected_constraints.to_dict(),
        "reviewed_profile_ref": reviewed_profile_ref,
        "observed_at_epoch": checked.updated_at,
    }
    return OneUseCanonicalEvidence.from_mapping({
        **material, "evidence_root": _root(material),
    })


def one_use_finding_material(evidence: OneUseCanonicalEvidence) -> dict[str, Any]:
    """Fixed claim reconstructed identically on admission and restore."""

    if type(evidence) is not OneUseCanonicalEvidence:
        raise TypeError("typed one-use evidence is required")
    return {
        "title": "One-use derived artifact remained readable after consumption",
        "severity": "medium",
        "description": (
            "In one controlled two-account run, the member's first read consumed "
            "an issued one-use artifact, but an exact second read returned the "
            "owned marker again. A different account and another valid owned "
            "resource were denied; both owner reads succeeded before cleanup. "
            "Cleanup and post-cleanup denials were observed. The result proves "
            "this replay effect for this artifact only."
        ),
        "remediation": (
            "Atomically enforce the issued use limit at the artifact read. Reject "
            "further reads after the first successful consumption, while keeping "
            "account and resource bindings intact."
        ),
        "confirmation_level": "confirmed",
        "metadata": {
            "finding_class": "derived_artifact_one_use_replay_v1",
            "impact": (
                "The member could read the controlled saved content a second "
                "time through a handle issued for one use. Other artifacts, "
                "accounts, and broader impact were not tested."
            ),
            "effect_class": "use-count failure in derived artifact access",
        },
    }


__all__ = [
    "OneUseCanonicalEvidence", "OneUseCanonicalEvidenceError",
    "build_one_use_canonical_evidence", "one_use_finding_material",
]
