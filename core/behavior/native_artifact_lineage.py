"""Analysis-only artifact leads from a sequential native persona capture pair.

The native driver completes the source capture before starting the peer
capture. Separate user-supplied capture arrays do not carry that ordering
guarantee and must not be passed to this helper as an inferred timeline.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from .compiler import OperationCatalogLimits
from .lineage import RehydrationDenied, ValueLineageLedger
from .normalize import stable_hash

_MAX_PUBLIC_CANDIDATES = 128
_MODE = "native_ordered_artifact_lineage_shadow_v1"


@dataclass(frozen=True, repr=False)
class PreparedNativeArtifactLineage:
    """Public lead plus private records admitted from one ordered capture."""

    summary: dict[str, Any]
    ordered_records: tuple[Mapping[str, Any], ...] = field(repr=False)

    def __repr__(self) -> str:
        return (
            "PreparedNativeArtifactLineage("
            f"status={self.summary.get('status')!r}, "
            f"capture_ref={self.summary.get('capture_ref')!r}, "
            "ordered_records=REDACTED)"
        )


def _skipped(reason: str) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "mode": _MODE,
        "status": "skipped",
        "reason_code": reason,
        "capture_ref": None,
        "candidate_count": 0,
        "candidates": [],
        "executable": False,
        "finding_authority": False,
        "promotion_authority": False,
    }


def prepare_native_ordered_artifact_leads(
    source_records: Sequence[Mapping[str, Any]],
    peer_records: Sequence[Mapping[str, Any]],
    *,
    source_persona_id: str,
    peer_persona_id: str,
    source_capture_persona_id: str,
    peer_capture_persona_id: str,
    source_limit_reached: bool,
    peer_limit_reached: bool,
    scope_filter: Callable[[str], bool],
) -> PreparedNativeArtifactLineage:
    """Return redacted leads and the exact admitted records for private handoff.

    This helper performs no target traffic. Its caller must be the sequential
    native capture handoff, not a route accepting arbitrary paired arrays.
    """

    if source_limit_reached or peer_limit_reached:
        return PreparedNativeArtifactLineage(_skipped("capture_limit_reached"), ())
    if (
        not isinstance(source_persona_id, str)
        or not source_persona_id
        or not isinstance(peer_persona_id, str)
        or not peer_persona_id
        or source_persona_id == peer_persona_id
        or source_capture_persona_id != source_persona_id
        or peer_capture_persona_id != peer_persona_id
    ):
        return PreparedNativeArtifactLineage(_skipped("capture_persona_mismatch"), ())
    if (
        not isinstance(source_records, Sequence)
        or isinstance(source_records, (str, bytes))
        or not isinstance(peer_records, Sequence)
        or isinstance(peer_records, (str, bytes))
        or not source_records
        or not peer_records
    ):
        return PreparedNativeArtifactLineage(_skipped("capture_pair_invalid"), ())

    ordered: list[Mapping[str, Any]] = []
    scoped_world_counts = [0, 0]
    max_records = OperationCatalogLimits().max_records
    for world_index, (records, persona_id) in enumerate(
        ((source_records, source_persona_id), (peer_records, peer_persona_id))
    ):
        for record in records:
            if not isinstance(record, Mapping) or record.get("persona_id") != persona_id:
                return PreparedNativeArtifactLineage(_skipped("capture_persona_mismatch"), ())
            url = record.get("url")
            if not isinstance(url, str) or not url:
                return PreparedNativeArtifactLineage(_skipped("capture_url_invalid"), ())
            try:
                in_scope = bool(scope_filter(url))
            except Exception:
                return PreparedNativeArtifactLineage(_skipped("capture_scope_unavailable"), ())
            if not in_scope:
                continue
            if any(
                bool(record.get(field))
                for field in (
                    "request_truncated",
                    "request_body_truncated",
                    "response_truncated",
                    "response_body_truncated",
                )
            ):
                return PreparedNativeArtifactLineage(_skipped("capture_truncated"), ())
            ordered.append(record)
            scoped_world_counts[world_index] += 1
            if len(ordered) > max_records:
                return PreparedNativeArtifactLineage(_skipped("capture_catalog_limit_exceeded"), ())
    if not all(scoped_world_counts):
        return PreparedNativeArtifactLineage(
            _skipped("complete_in_scope_pair_unavailable"), ()
        )

    try:
        ledger = ValueLineageLedger(ordered)
    except (TypeError, ValueError):
        return PreparedNativeArtifactLineage(_skipped("capture_lineage_unavailable"), ())
    source_ref = stable_hash("world", source_persona_id)
    peer_ref = stable_hash("world", peer_persona_id)
    allowed_world_pairs = {
        (source_ref, source_ref),
        (source_ref, peer_ref),
        (peer_ref, peer_ref),
    }
    candidates = tuple(
        candidate
        for candidate in ledger.artifact_candidates
        if (candidate.producer_world_ref, candidate.consumer_world_ref)
        in allowed_world_pairs
    )
    if len(candidates) > _MAX_PUBLIC_CANDIDATES:
        return PreparedNativeArtifactLineage(
            _skipped("capture_candidate_limit_exceeded"), ()
        )
    public_candidates = []
    for candidate in candidates:
        public_candidate = candidate.to_dict()
        try:
            required_sources = ledger.artifact_required_sources(candidate)
        except RehydrationDenied:
            public_candidate["dependency_chain_status"] = "ambiguous"
        else:
            public_candidate["dependency_chain_status"] = "bound"
            public_candidate["required_source_refs"] = list(required_sources)
        public_candidates.append(public_candidate)
    summary = {
        "schema_version": 1,
        "mode": _MODE,
        "status": "analyzed",
        "reason_code": None,
        "capture_ref": stable_hash("native_ordered_capture", ledger.capture_digest),
        "candidate_count": len(candidates),
        "candidates": public_candidates,
        "executable": False,
        "finding_authority": False,
        "promotion_authority": False,
    }
    return PreparedNativeArtifactLineage(summary, tuple(ordered))


def native_ordered_artifact_leads(
    source_records: Sequence[Mapping[str, Any]],
    peer_records: Sequence[Mapping[str, Any]],
    *,
    source_persona_id: str,
    peer_persona_id: str,
    source_capture_persona_id: str,
    peer_capture_persona_id: str,
    source_limit_reached: bool,
    peer_limit_reached: bool,
    scope_filter: Callable[[str], bool],
) -> dict[str, Any]:
    """Return only the redacted analysis; never expose private records."""

    return prepare_native_ordered_artifact_leads(
        source_records,
        peer_records,
        source_persona_id=source_persona_id,
        peer_persona_id=peer_persona_id,
        source_capture_persona_id=source_capture_persona_id,
        peer_capture_persona_id=peer_capture_persona_id,
        source_limit_reached=source_limit_reached,
        peer_limit_reached=peer_limit_reached,
        scope_filter=scope_filter,
    ).summary


__all__ = [
    "PreparedNativeArtifactLineage",
    "native_ordered_artifact_leads",
    "prepare_native_ordered_artifact_leads",
]
