"""An operator's category decision for one confirmed H1 finding.

The proposal is inert. Its reference binds the exact canonical finding,
current H1 policy, and every typed report-category exclusion. A separately
signed Foundry envelope must carry that reference before the decision is
recorded; model output never supplies report authority.
"""

from __future__ import annotations

import re
import math
from collections.abc import Mapping, Sequence
from typing import Any

from core.behavior.normalize import stable_hash
from core.base.scope import canonical_origin

from .h1_active_admission import H1ActiveSnapshot


_HEX = re.compile(r"[0-9a-f]{64}\Z")
_ENVELOPE_ID = re.compile(r"[0-9a-f]{32}\Z")
_FINDING_ID = re.compile(r"find-[0-9a-f]{64}\Z")
_STATES = frozenset({"applicable", "inapplicable", "unknown"})
_MATERIAL_FIELDS = frozenset({
    "schema_version", "source", "session_id", "finding_id",
    "finding_commitment", "finding_observed_at", "original_envelope_id",
    "handle", "target_origin", "review_digest", "scope_digest",
    "program_digest", "exclusions_digest", "report_prohibitions_count",
    "non_category_prohibitions_count", "decisions",
})
_RECORD_FIELDS = frozenset({
    "schema_version", "review_ref", "material", "operator_envelope_id",
    "operator_envelope_signature", "operator_identity", "report_hold",
})


class H1CategoryReviewDenied(ValueError):
    """The decision is incomplete or is not bound to this finding and policy."""


def _decision_rows(
    snapshot: H1ActiveSnapshot, decisions: Sequence[Mapping[str, Any]],
) -> list[dict[str, str | None]]:
    if (
        not isinstance(decisions, (tuple, list))
        or len(decisions) != len(snapshot.report_category_exclusions)
        or len(decisions) > 256
    ):
        raise H1CategoryReviewDenied("h1_category_decisions_incomplete")
    supplied: dict[str, Mapping[str, Any]] = {}
    for item in decisions:
        if (
            not isinstance(item, Mapping)
            or set(item) != {"exclusion_id", "applicability", "reason"}
            or not isinstance(item.get("exclusion_id"), str)
            or item["exclusion_id"] in supplied
            or item.get("applicability") not in _STATES
            or not isinstance(item.get("reason"), str)
            or not 1 <= len(item["reason"].strip()) <= 280
            or item["reason"] != item["reason"].strip()
            or any(ord(char) < 32 or ord(char) == 127 for char in item["reason"])
        ):
            raise H1CategoryReviewDenied("h1_category_decision_invalid")
        supplied[item["exclusion_id"]] = item
    expected = {item.exclusion_id for item in snapshot.report_category_exclusions}
    if set(supplied) != expected:
        raise H1CategoryReviewDenied("h1_category_decisions_incomplete")
    return [
        {
            "exclusion_id": item.exclusion_id,
            "category": item.category,
            "details": item.details,
            "applicability": supplied[item.exclusion_id]["applicability"],
            "reason": supplied[item.exclusion_id]["reason"],
        }
        for item in sorted(
            snapshot.report_category_exclusions, key=lambda value: value.exclusion_id
        )
    ]


def prepare_h1_category_review(
    snapshot: H1ActiveSnapshot, *, session_id: str, finding_id: str,
    finding_commitment: str, finding_observed_at: float,
    original_envelope_id: str, decisions: Sequence[Mapping[str, Any]],
) -> tuple[str, dict[str, Any], bool]:
    """Build a reference the operator can sign after inspecting the finding."""

    if (
        not isinstance(snapshot, H1ActiveSnapshot)
        or not isinstance(session_id, str)
        or not 1 <= len(session_id) <= 128
        or session_id != session_id.strip()
        or _FINDING_ID.fullmatch(finding_id or "") is None
        or not isinstance(finding_commitment, str)
        or not finding_commitment.startswith("evidence_finding:")
        or _HEX.fullmatch(finding_commitment.removeprefix("evidence_finding:")) is None
        or not isinstance(finding_observed_at, (int, float))
        or isinstance(finding_observed_at, bool)
        or not math.isfinite(finding_observed_at)
        or finding_observed_at <= 0
        or _ENVELOPE_ID.fullmatch(original_envelope_id or "") is None
    ):
        raise H1CategoryReviewDenied("h1_category_finding_binding_invalid")
    rows = _decision_rows(snapshot, decisions)
    material = {
        "schema_version": 1,
        "source": "h1_operator_category_review",
        "session_id": session_id,
        "finding_id": finding_id,
        "finding_commitment": finding_commitment,
        "finding_observed_at": float(finding_observed_at),
        "original_envelope_id": original_envelope_id,
        "handle": snapshot.handle,
        "target_origin": snapshot.target_origin,
        "review_digest": snapshot.review_digest,
        "scope_digest": snapshot.scope.digest,
        "program_digest": snapshot.program.digest,
        "exclusions_digest": snapshot.exclusions.digest,
        "report_prohibitions_count": snapshot.report_prohibitions_count,
        "non_category_prohibitions_count": len(snapshot.report_prohibitions),
        "decisions": rows,
    }
    held = bool(snapshot.report_prohibitions) or any(
        row["applicability"] != "inapplicable" for row in rows
    )
    return stable_hash("h1_report_category_review", material), material, held


def validate_h1_category_review_record(
    record: Mapping[str, Any], *, session_review_digest: str,
    session_prohibitions_count: int, expected_session_id: str,
    expected_finding_id: str, expected_finding_commitment: str,
    expected_original_envelope_id: str,
) -> bool:
    """Verify an immutable stored decision before any draft is assembled."""

    if not isinstance(record, Mapping) or set(record) != _RECORD_FIELDS:
        raise H1CategoryReviewDenied("h1_category_record_invalid")
    material = record.get("material")
    if (
        type(record.get("schema_version")) is not int
        or record["schema_version"] != 1
        or not isinstance(material, Mapping)
        or set(material) != _MATERIAL_FIELDS
        or type(material.get("schema_version")) is not int
        or material["schema_version"] != 1
        or material.get("source") != "h1_operator_category_review"
        or material.get("session_id") != expected_session_id
        or material.get("finding_id") != expected_finding_id
        or material.get("finding_commitment") != expected_finding_commitment
        or material.get("original_envelope_id") != expected_original_envelope_id
        or material.get("review_digest") != session_review_digest
        or type(material.get("report_prohibitions_count")) is not int
        or material["report_prohibitions_count"] != session_prohibitions_count
        or not isinstance(material.get("finding_observed_at"), (int, float))
        or isinstance(material["finding_observed_at"], bool)
        or not math.isfinite(material["finding_observed_at"])
        or material["finding_observed_at"] <= 0
        or not isinstance(material.get("handle"), str)
        or re.fullmatch(r"[a-z0-9][a-z0-9_-]*", material["handle"]) is None
        or not isinstance(material.get("target_origin"), str)
        or canonical_origin(material["target_origin"]) is None
        or canonical_origin(material["target_origin"]).as_url()
        != material["target_origin"]
        or any(
            not isinstance(material.get(key), str)
            or _HEX.fullmatch(material[key]) is None
            for key in ("scope_digest", "program_digest", "exclusions_digest")
        )
        or type(material.get("non_category_prohibitions_count")) is not int
        or not 0 <= material["non_category_prohibitions_count"] <= session_prohibitions_count
        or not isinstance(material.get("decisions"), list)
        or len(material["decisions"]) > 256
        or len(material["decisions"]) != (
            session_prohibitions_count - material["non_category_prohibitions_count"]
        )
        or record.get("review_ref") != stable_hash(
            "h1_report_category_review", material
        )
        or _ENVELOPE_ID.fullmatch(str(record.get("operator_envelope_id", ""))) is None
        or _HEX.fullmatch(str(record.get("operator_envelope_signature", ""))) is None
        or not isinstance(record.get("operator_identity"), str)
        or not record["operator_identity"].strip()
        or record["operator_identity"] != record["operator_identity"].strip()
        or type(record.get("report_hold")) is not bool
    ):
        raise H1CategoryReviewDenied("h1_category_record_invalid")
    seen: set[str] = set()
    for item in material["decisions"]:
        if (
            not isinstance(item, Mapping)
            or set(item) != {
                "exclusion_id", "category", "details", "applicability", "reason"
            }
            or not isinstance(item.get("exclusion_id"), str)
            or not 1 <= len(item["exclusion_id"]) <= 128
            or item["exclusion_id"] in seen
            or not isinstance(item.get("category"), str)
            or not item["category"]
            or (item.get("details") is not None and not isinstance(item["details"], str))
            or item.get("applicability") not in _STATES
            or not isinstance(item.get("reason"), str)
            or not 1 <= len(item["reason"].strip()) <= 280
            or item["reason"] != item["reason"].strip()
            or any(ord(char) < 32 or ord(char) == 127 for char in item["reason"])
        ):
            raise H1CategoryReviewDenied("h1_category_record_invalid")
        seen.add(item["exclusion_id"])
    held = material["non_category_prohibitions_count"] > 0 or any(
        item["applicability"] != "inapplicable" for item in material["decisions"]
    )
    if record["report_hold"] != held:
        raise H1CategoryReviewDenied("h1_category_record_invalid")
    from core.foundry.authorization import get_envelope

    original = get_envelope(material["original_envelope_id"])
    operator = get_envelope(record["operator_envelope_id"])
    marker = f"h1_active_review_sha256:{session_review_digest}"
    if (
        original is None or operator is None
        or not original.is_approved() or not operator.is_approved()
        or original.envelope_id == operator.envelope_id
        or original.target_handle != material["handle"]
        or operator.target_handle != material["handle"]
        or original.authorized_origins != [material["target_origin"]]
        or operator.authorized_origins != [material["target_origin"]]
        or original.researcher_identity != operator.researcher_identity
        or operator.researcher_identity != record["operator_identity"]
        or operator.attestation_signature != record["operator_envelope_signature"]
        or marker not in original.authorization_basis.split()
        or marker not in operator.authorization_basis.split()
        or operator.allowed_workflows != [record["review_ref"]]
        or operator.h1_capture_urls_by_origin_and_persona
        or operator.created_at < material["finding_observed_at"]
    ):
        raise H1CategoryReviewDenied("h1_category_operator_authority_invalid")
    return held


__all__ = [
    "H1CategoryReviewDenied", "prepare_h1_category_review",
    "validate_h1_category_review_record",
]
