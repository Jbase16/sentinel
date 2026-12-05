"""Receipt-bound canonical evidence for one owned derived-artifact effect.

The completed experiment receipt is deliberately non-promoting.  This module
admits a separate, redacted evidence record only while the private nine-phase
recorder is still present to re-evaluate the exact target responses.  A later
reader can verify the record against the immutable receipt digest, but cannot
replay the private responses from this redacted record.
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
from .derived_artifact_experiment import (
    DERIVED_ARTIFACT_WORKFLOW,
    DerivedArtifactExperimentPlan,
)
from .derived_artifact_independent_evidence import DerivedArtifactPhaseRecorder
from .derived_artifact_reproduction import (
    DerivedArtifactReproductionTemplate,
)
from .normalize import stable_hash
from .receipts import (
    COMPLETED,
    BehavioralExecutionReceipt,
    ReceiptStoreError,
    request_fingerprint,
)


_ROOT_DOMAINS = {
    1: b"sentinelforge:derived-artifact-canonical-evidence:v1\x00",
    2: b"sentinelforge:derived-artifact-canonical-evidence:v2\x00",
    3: b"sentinelforge:derived-artifact-canonical-evidence:v3\x00",
    4: b"sentinelforge:derived-artifact-canonical-evidence:v4\x00",
}
_SHA = re.compile(r"[0-9a-f]{64}\Z")
_RECEIPT = re.compile(r"behavioral-[0-9a-f]{64}\Z")
_FIELDS_V1 = frozenset({
    "schema_version", "kind", "evidence_root", "source_receipt_id",
    "source_receipt_digest", "assessment_session_id", "identity_binding",
    "target_origin", "plan_ref", "candidate_id", "artifact_ref",
    "capture_ref", "phase_evidence_ref", "assertions_ref",
    "independent_evidence_ref", "native_binding_ref", "source_provenance_root",
    "observed_at_epoch",
})
_FIELDS_V2 = _FIELDS_V1 | {"reviewed_profile_ref", "reproduction_template"}
_FIELDS_V3 = _FIELDS_V1 | {"observed_constraints"}
_FIELDS_V4 = _FIELDS_V2 | {"observed_constraints"}
_REF_PREFIXES = {
    "plan_ref": "derived_artifact_experiment_plan:",
    "candidate_id": "artifact_lineage_candidate:",
    "artifact_ref": "derived_artifact:",
    "capture_ref": "native_ordered_capture:",
    "phase_evidence_ref": "derived_artifact_phase_evidence:",
    "assertions_ref": "derived_response_assertions:",
    "independent_evidence_ref": "derived_independent_evidence:",
    "native_binding_ref": "derived_native_binding:",
}


class DerivedArtifactCanonicalEvidenceError(ValueError):
    """The source or binding cannot support this exact canonical claim."""


def _json_bytes(value: Any) -> bytes:
    try:
        return json.dumps(
            value, sort_keys=True, separators=(",", ":"),
            ensure_ascii=False, allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError, UnicodeEncodeError) as exc:
        raise DerivedArtifactCanonicalEvidenceError("evidence is not JSON-safe") from exc


def _receipt_digest(receipt: BehavioralExecutionReceipt) -> str:
    return hashlib.sha256(_json_bytes(receipt.to_dict())).hexdigest()


def _root(material: Mapping[str, Any]) -> str:
    return hashlib.sha256(
        _ROOT_DOMAINS[material["schema_version"]] + _json_bytes(material)
    ).hexdigest()


@dataclass(frozen=True, repr=False)
class DerivedArtifactCanonicalEvidence:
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
    phase_evidence_ref: str
    assertions_ref: str
    independent_evidence_ref: str
    native_binding_ref: str
    source_provenance_root: str
    observed_at_epoch: float
    reviewed_profile_ref: str | None = None
    reproduction_template: DerivedArtifactReproductionTemplate | None = None
    observed_constraints: Mapping[str, Any] | None = None

    def _material(self) -> dict[str, Any]:
        if self.observed_constraints is None:
            version = 2 if self.reproduction_template is not None else 1
        else:
            version = 4 if self.reproduction_template is not None else 3
        material = {
            "schema_version": version,
            "kind": "derived_artifact_canonical_evidence",
            "source_receipt_id": self.source_receipt_id,
            "source_receipt_digest": self.source_receipt_digest,
            "assessment_session_id": self.assessment_session_id,
            "identity_binding": dict(self.identity_binding),
            "target_origin": self.target_origin,
            "plan_ref": self.plan_ref,
            "candidate_id": self.candidate_id,
            "artifact_ref": self.artifact_ref,
            "capture_ref": self.capture_ref,
            "phase_evidence_ref": self.phase_evidence_ref,
            "assertions_ref": self.assertions_ref,
            "independent_evidence_ref": self.independent_evidence_ref,
            "native_binding_ref": self.native_binding_ref,
            "source_provenance_root": self.source_provenance_root,
            "observed_at_epoch": self.observed_at_epoch,
        }
        if self.reproduction_template is not None:
            material["reviewed_profile_ref"] = self.reviewed_profile_ref
            material["reproduction_template"] = self.reproduction_template.to_dict()
        if self.observed_constraints is not None:
            material["observed_constraints"] = copy.deepcopy(
                dict(self.observed_constraints)
            )
        return material

    def to_dict(self) -> dict[str, Any]:
        return {**self._material(), "evidence_root": self.evidence_root}

    def to_json_bytes(self) -> bytes:
        return _json_bytes(self.to_dict())

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any]) -> "DerivedArtifactCanonicalEvidence":
        if not isinstance(value, Mapping):
            raise DerivedArtifactCanonicalEvidenceError("canonical evidence fields are invalid")
        version = value.get("schema_version")
        if type(version) is not int or version not in _ROOT_DOMAINS:
            raise DerivedArtifactCanonicalEvidenceError("canonical evidence schema is invalid")
        fields = {
            1: _FIELDS_V1, 2: _FIELDS_V2,
            3: _FIELDS_V3, 4: _FIELDS_V4,
        }[version]
        if set(value) != fields:
            raise DerivedArtifactCanonicalEvidenceError("canonical evidence fields are invalid")
        if value.get("kind") != "derived_artifact_canonical_evidence":
            raise DerivedArtifactCanonicalEvidenceError("canonical evidence kind is invalid")
        for key in ("evidence_root", "source_receipt_digest", "source_provenance_root"):
            if type(value[key]) is not str or _SHA.fullmatch(value[key]) is None:
                raise DerivedArtifactCanonicalEvidenceError(f"{key} is invalid")
        if type(value["source_receipt_id"]) is not str or _RECEIPT.fullmatch(value["source_receipt_id"]) is None:
            raise DerivedArtifactCanonicalEvidenceError("source receipt id is invalid")
        for key, prefix in _REF_PREFIXES.items():
            item = value[key]
            if type(item) is not str or re.fullmatch(re.escape(prefix) + r"[0-9a-f]{64}", item) is None:
                raise DerivedArtifactCanonicalEvidenceError(f"{key} is invalid")
        if not isinstance(value["identity_binding"], Mapping):
            raise DerivedArtifactCanonicalEvidenceError("identity binding is invalid")
        try:
            identity = AssessmentIdentityContext.from_dict(value["identity_binding"])
        except (TypeError, KeyError, ValueError) as exc:
            raise DerivedArtifactCanonicalEvidenceError("identity binding is invalid") from exc
        if (
            dict(value["identity_binding"]) != identity.to_dict()
            or identity.display_name
            or identity.session_id == "global_scan"
            or identity.session_id != value["assessment_session_id"]
            or identity.target_origin != value["target_origin"]
            or type(value["observed_at_epoch"]) not in (int, float)
            or value["observed_at_epoch"] <= 0
        ):
            raise DerivedArtifactCanonicalEvidenceError("canonical identity or time is invalid")
        template = None
        if version in {2, 4}:
            if (
                type(value["reviewed_profile_ref"]) is not str
                or re.fullmatch(
                    r"derived_experiment_profile:[0-9a-f]{64}",
                    value["reviewed_profile_ref"],
                ) is None
            ):
                raise DerivedArtifactCanonicalEvidenceError("reviewed profile reference is invalid")
            try:
                template = DerivedArtifactReproductionTemplate.from_mapping(
                    value["reproduction_template"]
                )
            except ValueError as exc:
                raise DerivedArtifactCanonicalEvidenceError("reproduction template is invalid") from exc
            if value["reproduction_template"] != template.to_dict():
                raise DerivedArtifactCanonicalEvidenceError("reproduction template encoding is invalid")
        if version in {3, 4}:
            try:
                constraints = ObservedCapabilityConstraints.from_mapping(
                    value["observed_constraints"]
                )
            except (TypeError, ValueError) as exc:
                raise DerivedArtifactCanonicalEvidenceError(
                    "observed constraints are invalid"
                ) from exc
            if dict(value["observed_constraints"]) != constraints.to_dict():
                raise DerivedArtifactCanonicalEvidenceError(
                    "observed constraints encoding is invalid"
                )
        material = {key: value[key] for key in fields if key != "evidence_root"}
        if value["evidence_root"] != _root(material):
            raise DerivedArtifactCanonicalEvidenceError("canonical evidence root mismatch")
        return cls(**{
            key: (
                copy.deepcopy(dict(value[key])) if key in {"identity_binding", "observed_constraints"} and key in value else
                template if key == "reproduction_template" else value.get(key)
            )
            for key in cls.__dataclass_fields__
        })

    @classmethod
    def from_json_bytes(cls, value: bytes) -> "DerivedArtifactCanonicalEvidence":
        if not isinstance(value, bytes) or len(value) > 32 * 1024:
            raise DerivedArtifactCanonicalEvidenceError("canonical evidence bytes are invalid")
        try:
            parsed = json.loads(value)
        except (UnicodeDecodeError, ValueError, TypeError) as exc:
            raise DerivedArtifactCanonicalEvidenceError("canonical evidence JSON is invalid") from exc
        evidence = cls.from_mapping(parsed)
        if evidence.to_json_bytes() != value:
            raise DerivedArtifactCanonicalEvidenceError("canonical evidence encoding is invalid")
        return evidence

    def verify_receipt(self, receipt: BehavioralExecutionReceipt) -> None:
        try:
            checked = BehavioralExecutionReceipt.from_dict(receipt.to_dict())
        except (AttributeError, TypeError, ValueError, ReceiptStoreError) as exc:
            raise DerivedArtifactCanonicalEvidenceError("source receipt is invalid") from exc
        outcome = checked.outcome
        independent = outcome.get("independent_evidence") if outcome else None
        phase = outcome.get("phase_evidence") if outcome else None
        native = outcome.get("native_binding") if outcome else None
        constraints = outcome.get("observed_constraints") if outcome else None
        identity = AssessmentIdentityContext.from_dict(self.identity_binding)
        if (
            checked.state != COMPLETED
            or checked.receipt_id != self.source_receipt_id
            or _receipt_digest(checked) != self.source_receipt_digest
            or checked.updated_at != self.observed_at_epoch
            or not isinstance(independent, Mapping)
            or not isinstance(phase, Mapping)
            or not isinstance(native, Mapping)
            or outcome.get("verdict") != "vulnerable_stale_artifact_effect"
            or outcome.get("cleanup_verified") is not True
            or outcome.get("orphaned_owned_state_possible") is not False
            or independent.get("verdict") != "vulnerable_stale_artifact_effect"
            or independent.get("cleanup_verified") is not True
            or independent.get("receipt_id") != checked.receipt_id
            or independent.get("evidence_ref") != self.independent_evidence_ref
            or independent.get("candidate_id") != self.candidate_id
            or independent.get("plan_ref") != self.plan_ref
            or independent.get("artifact_ref") != self.artifact_ref
            or independent.get("capture_ref") != self.capture_ref
            or independent.get("phase_evidence_ref") != self.phase_evidence_ref
            or independent.get("assertions_ref") != self.assertions_ref
            or native.get("binding_ref") != self.native_binding_ref
            or phase.get("evidence_ref") != self.phase_evidence_ref
            or outcome.get("provenance_root") != self.source_provenance_root
            or (constraints is None) != (self.observed_constraints is None)
            or (self.observed_constraints is not None and constraints != self.observed_constraints)
            or checked.context.target_ref != stable_hash("behavioral_receipt_target", self.target_origin)
            or checked.context.envelope_ref != stable_hash("behavioral_receipt_envelope", identity.authorization_envelope_id)
            or stable_hash("behavioral_receipt_persona", identity.persona_id) not in {
                checked.context.source_persona_ref, checked.context.peer_persona_ref,
            }
        ):
            raise DerivedArtifactCanonicalEvidenceError("source receipt no longer matches canonical evidence")


def build_derived_artifact_canonical_evidence(
    *,
    plan: DerivedArtifactExperimentPlan,
    receipt: BehavioralExecutionReceipt,
    recorder: DerivedArtifactPhaseRecorder,
    identity: AssessmentIdentityContext,
    reviewed_profile_ref: str | None = None,
    reproduction_template: DerivedArtifactReproductionTemplate | None = None,
) -> DerivedArtifactCanonicalEvidence:
    """Admit only a fresh private re-evaluation of the exact completed run."""

    if (
        type(plan) is not DerivedArtifactExperimentPlan
        or type(recorder) is not DerivedArtifactPhaseRecorder
        or type(identity) is not AssessmentIdentityContext
        or identity.session_id == "global_scan"
    ):
        raise DerivedArtifactCanonicalEvidenceError("canonical admission context is invalid")
    plan.validate()
    if reproduction_template is not None:
        if (
            type(reproduction_template) is not DerivedArtifactReproductionTemplate
            or type(reviewed_profile_ref) is not str
            or re.fullmatch(
                r"derived_experiment_profile:[0-9a-f]{64}", reviewed_profile_ref,
            ) is None
        ):
            raise DerivedArtifactCanonicalEvidenceError("reviewed reproduction template is invalid")
        try:
            reproduction_template.validate_against_plan(plan)
        except ValueError as exc:
            raise DerivedArtifactCanonicalEvidenceError("reviewed reproduction template differs from executed plan") from exc
    elif reviewed_profile_ref is not None:
        raise DerivedArtifactCanonicalEvidenceError("reviewed reproduction template is unavailable")
    try:
        checked = BehavioralExecutionReceipt.from_dict(receipt.to_dict())
        independent = recorder.evaluate(checked)
    except (AttributeError, TypeError, ValueError, ReceiptStoreError) as exc:
        raise DerivedArtifactCanonicalEvidenceError("private source re-evaluation failed") from exc
    outcome = checked.outcome or {}
    native = outcome.get("native_binding")
    phase = outcome.get("phase_evidence")
    try:
        expected_constraints = plan.observed_constraints.with_revocation_effect(
            verdict=outcome.get("verdict"),
            phase_evidence_ref=phase.get("evidence_ref") if isinstance(phase, Mapping) else "",
        )
    except (TypeError, ValueError) as exc:
        raise DerivedArtifactCanonicalEvidenceError(
            "observed constraints are invalid"
        ) from exc
    fingerprint = request_fingerprint({
        "mode": DERIVED_ARTIFACT_WORKFLOW,
        "plan_ref": plan.plan_ref,
        "context": plan.receipt_context.to_dict(),
        "policy_digest": plan.policy_digest,
        "envelope_signature": plan.envelope_signature,
        "scope_ref": plan.scope_ref,
    })
    expected_phases = (
        plan.baseline, plan.direct_control, plan.revoke, plan.stale_read,
        plan.direct_control, plan.owner_control, plan.cleanup, plan.cleanup_verify,
        plan.owner_cleanup_verify,
    )
    steps = phase.get("steps") if isinstance(phase, Mapping) else None
    if (
        checked.state != COMPLETED
        or checked.fingerprint != fingerprint
        or checked.context != plan.receipt_context
        or outcome.get("plan_ref") != plan.plan_ref
        or outcome.get("artifact_ref") != plan.candidate.artifact_ref
        or outcome.get("verdict") != "vulnerable_stale_artifact_effect"
        or outcome.get("cleanup_verified") is not True
        or outcome.get("orphaned_owned_state_possible") is not False
        or outcome.get("independent_evidence") != independent.to_dict()
        or outcome.get("observed_constraints") != expected_constraints.to_dict()
        or independent.verdict != "vulnerable_stale_artifact_effect"
        or not isinstance(native, Mapping)
        or native.get("capture_ref") != stable_hash("native_ordered_capture", plan.capture_digest)
        or native.get("source_persona_ref") != stable_hash("world", plan.owner_persona_id)
        or native.get("peer_persona_ref") != stable_hash("world", plan.member_persona_id)
        or not isinstance(steps, list)
        or len(steps) != 9
        or any(step["request_ref"] != item.request_ref for step, item in zip(steps, expected_phases))
        or identity.target_origin != plan.target_origin
        or identity.authorization_envelope_id != plan.envelope_id
        or identity.authorization_envelope_ref != f"authorization_envelope:{plan.envelope_signature}"
        or identity.persona_id != plan.member_persona_id
        or identity.display_name
        or identity.resource_id != plan.candidate.artifact_ref
        or identity.representation_id != plan.plan_ref
        or not isinstance(outcome.get("provenance_root"), str)
        or _SHA.fullmatch(outcome["provenance_root"]) is None
    ):
        raise DerivedArtifactCanonicalEvidenceError("derived artifact is not eligible for canonical admission")
    material = {
        "schema_version": 4 if reproduction_template is not None else 3,
        "kind": "derived_artifact_canonical_evidence",
        "source_receipt_id": checked.receipt_id,
        "source_receipt_digest": _receipt_digest(checked),
        "assessment_session_id": identity.session_id,
        "identity_binding": identity.to_dict(),
        "target_origin": plan.target_origin,
        "plan_ref": plan.plan_ref,
        "candidate_id": plan.candidate.candidate_id,
        "artifact_ref": plan.candidate.artifact_ref,
        "capture_ref": native["capture_ref"],
        "phase_evidence_ref": phase["evidence_ref"],
        "assertions_ref": independent.assertions_ref,
        "independent_evidence_ref": independent.evidence_ref,
        "native_binding_ref": native["binding_ref"],
        "source_provenance_root": outcome["provenance_root"],
        "observed_constraints": expected_constraints.to_dict(),
        "observed_at_epoch": checked.updated_at,
    }
    if reproduction_template is not None:
        material["reviewed_profile_ref"] = reviewed_profile_ref
        material["reproduction_template"] = reproduction_template.to_dict()
    return DerivedArtifactCanonicalEvidence.from_mapping({
        **material, "evidence_root": _root(material),
    })


def reconstruct_derived_artifact_canonical_evidence(
    *, receipt: BehavioralExecutionReceipt, identity: AssessmentIdentityContext,
) -> DerivedArtifactCanonicalEvidence:
    """Rebuild an existing commitment for draft validation, never admission."""

    try:
        checked = BehavioralExecutionReceipt.from_dict(receipt.to_dict())
    except (AttributeError, TypeError, ValueError, ReceiptStoreError) as exc:
        raise DerivedArtifactCanonicalEvidenceError("source receipt is invalid") from exc
    outcome = checked.outcome or {}
    independent = outcome.get("independent_evidence")
    native = outcome.get("native_binding")
    phase = outcome.get("phase_evidence")
    if not all(isinstance(item, Mapping) for item in (independent, native, phase)):
        raise DerivedArtifactCanonicalEvidenceError("source attestation is unavailable")
    material = {
        "schema_version": 3 if "observed_constraints" in outcome else 1,
        "kind": "derived_artifact_canonical_evidence",
        "source_receipt_id": checked.receipt_id,
        "source_receipt_digest": _receipt_digest(checked),
        "assessment_session_id": identity.session_id,
        "identity_binding": identity.to_dict(),
        "target_origin": identity.target_origin,
        "plan_ref": independent.get("plan_ref"),
        "candidate_id": independent.get("candidate_id"),
        "artifact_ref": independent.get("artifact_ref"),
        "capture_ref": independent.get("capture_ref"),
        "phase_evidence_ref": phase.get("evidence_ref"),
        "assertions_ref": independent.get("assertions_ref"),
        "independent_evidence_ref": independent.get("evidence_ref"),
        "native_binding_ref": native.get("binding_ref"),
        "source_provenance_root": outcome.get("provenance_root"),
        "observed_at_epoch": checked.updated_at,
    }
    if "observed_constraints" in outcome:
        material["observed_constraints"] = outcome["observed_constraints"]
    evidence = DerivedArtifactCanonicalEvidence.from_mapping({
        **material, "evidence_root": _root(material),
    })
    evidence.verify_receipt(checked)
    return evidence


def derived_artifact_finding_material(
    evidence: DerivedArtifactCanonicalEvidence,
) -> dict[str, Any]:
    """Fixed, bounded claim reconstructed identically at restore and draft time."""

    if type(evidence) is not DerivedArtifactCanonicalEvidence:
        raise TypeError("typed derived artifact evidence is required")
    return {
        "title": "Revoked derived artifact remained accessible to an owned account",
        "severity": "medium",
        "description": (
            "In one controlled two-account run, the second owned account's previously "
            "issued artifact handle still returned the owned marker after revocation, "
            "while a direct read was denied. Cleanup and a post-cleanup denial were "
            "observed. The result establishes this stale artifact effect only."
        ),
        "remediation": (
            "Bind derived artifact access to current authorization and reject a handle "
            "after its authorization is revoked. Invalidate or recheck existing handles "
            "before serving protected content."
        ),
        "confirmation_level": "confirmed",
        "metadata": {
            "finding_class": "derived_artifact_stale_effect_v1",
            "impact": (
                "The second owned account retained access to the controlled marker "
                "through its old artifact handle after revocation. Other accounts, "
                "resources, and broader impact were not tested."
            ),
            "effect_class": "revocation failure in derived artifact access",
        },
    }
