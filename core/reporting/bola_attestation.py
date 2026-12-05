"""Strict, redacted receipt evidence for a non-replayable legacy BOLA draft.

This type does not promote a finding. It only lets reporting consume an already
canonical finding when the completed proof receipt retained exact claim,
independent witness, and cleanup correspondence.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from typing import Any, Mapping


_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_RECEIPT = re.compile(r"^behavioral-[0-9a-f]{64}$")
_PROPOSAL = re.compile(r"^authorization_proposal:[0-9a-f]{64}$")
_PROOF = re.compile(r"^bola_proof_evidence:[0-9a-f]{64}$")
_CLEANUP = re.compile(r"^bola_cleanup_evidence:[0-9a-f]{64}$")
_FIELDS = frozenset({
    "schema_version", "kind", "source_receipt_id", "assessment_session_id",
    "provenance_root", "selected_proposal_id", "finding_claim_sha256",
    "proof_evidence_ref", "owner_baseline_verified",
    "cross_principal_private_marker_verified", "independent_witness_verified",
    "cleanup_evidence_ref", "cleanup_verified",
    "orphaned_owned_state_possible",
})


def bola_finding_claim_sha256(raw_finding: Mapping[str, Any]) -> str:
    """Commit the exact raw scanner claim, without retaining its private marker."""
    if not isinstance(raw_finding, Mapping):
        raise ValueError("BOLA finding claim is invalid")
    try:
        encoded = json.dumps(
            dict(raw_finding), sort_keys=True, separators=(",", ":"),
            ensure_ascii=False, allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError, UnicodeEncodeError) as exc:
        raise ValueError("BOLA finding claim is not JSON-safe") from exc
    return hashlib.sha256(encoded).hexdigest()


@dataclass(frozen=True)
class BolaEvidenceAttestation:
    schema_version: int
    kind: str
    source_receipt_id: str
    assessment_session_id: str
    provenance_root: str
    selected_proposal_id: str
    finding_claim_sha256: str
    proof_evidence_ref: str
    owner_baseline_verified: bool
    cross_principal_private_marker_verified: bool
    independent_witness_verified: bool
    cleanup_evidence_ref: str
    cleanup_verified: bool
    orphaned_owned_state_possible: bool

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any]) -> "BolaEvidenceAttestation":
        if not isinstance(value, Mapping) or set(value) != _FIELDS:
            raise ValueError("BOLA attestation fields are invalid")
        return cls(**dict(value))

    def __post_init__(self) -> None:
        if type(self.schema_version) is not int or self.schema_version != 1:
            raise ValueError("BOLA attestation version is invalid")
        if self.kind != "legacy_bola_receipt_attestation":
            raise ValueError("BOLA attestation kind is invalid")
        if not isinstance(self.source_receipt_id, str) or not _RECEIPT.fullmatch(self.source_receipt_id):
            raise ValueError("BOLA attestation receipt is invalid")
        if (
            not isinstance(self.assessment_session_id, str)
            or not self.assessment_session_id
            or len(self.assessment_session_id) > 256
        ):
            raise ValueError("BOLA attestation session is invalid")
        for field, pattern in (
            ("provenance_root", _SHA256),
            ("selected_proposal_id", _PROPOSAL),
            ("finding_claim_sha256", _SHA256),
            ("proof_evidence_ref", _PROOF),
            ("cleanup_evidence_ref", _CLEANUP),
        ):
            item = getattr(self, field)
            if not isinstance(item, str) or not pattern.fullmatch(item):
                raise ValueError(f"BOLA attestation {field} is invalid")
        if (
            self.owner_baseline_verified is not True
            or self.cross_principal_private_marker_verified is not True
            or self.independent_witness_verified is not True
            or self.cleanup_verified is not True
            or self.orphaned_owned_state_possible is not False
        ):
            raise ValueError("BOLA attestation evidence or cleanup is unverified")

    def to_dict(self) -> dict[str, Any]:
        return {name: getattr(self, name) for name in _FIELDS}

    def report_view(self) -> dict[str, Any]:
        """Expose only receipt commitments and bounded verification results."""
        return {
            "replayable": False,
            "label": "Receipt-bound BOLA evidence attestation (non-replayable)",
            "source_receipt_id": self.source_receipt_id,
            "provenance_root": self.provenance_root,
            "proof_evidence_ref": self.proof_evidence_ref,
            "finding_claim_sha256": self.finding_claim_sha256,
            "owner_baseline_verified": True,
            "cross_principal_private_marker_verified": True,
            "independent_witness_verified": True,
            "cleanup_evidence_ref": self.cleanup_evidence_ref,
            "cleanup_verified": True,
            "limitation": (
                "No replayable request or private marker is retained in this draft. "
                "The bounded proof does not establish impact beyond the attested object."
            ),
        }
