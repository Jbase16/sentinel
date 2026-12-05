"""Short-lived private handoff for sequential native artifact captures.

The native URL route alone may put records here. A later caller can select a
redacted capture reference and rebuild its exact in-memory lineage ledger.
Raw HTTP records remain private, bounded, and lost on process restart.
"""

from __future__ import annotations

import copy
import json
import math
import re
import secrets
import threading
import time
from collections import OrderedDict
from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from typing import Any, Callable, Optional

from core.base.scope import canonical_origin

from .lineage import ArtifactLineageCandidate, ValueLineageLedger
from .native_artifact_lineage import PreparedNativeArtifactLineage
from .normalize import stable_hash


_CAPTURE_REF = re.compile(r"native_ordered_capture:[0-9a-f]{64}\Z")
_ENVELOPE_ID = re.compile(r"[0-9a-f]{32}\Z")
_ENVELOPE_SIGNATURE = re.compile(r"[0-9a-f]{64}\Z")
_MAX_PRIVATE_CAPTURE_BYTES = 4 * 1024 * 1024
_MAX_ENTRIES = 8
_TTL_SECONDS = 15 * 60
_MAX_LEASE_SECONDS = 14 * 60
_MAX_LEASE_RETENTION_SECONDS = 45 * 60


class NativeCaptureStoreError(RuntimeError):
    """The selected native capture is unavailable or no longer trustworthy."""


@dataclass(frozen=True, repr=False)
class LoadedNativeOrderedCapture:
    capture_ref: str
    target_origin: str = field(repr=False)
    source_persona_id: str = field(repr=False)
    peer_persona_id: str = field(repr=False)
    envelope_id: Optional[str] = field(repr=False)
    envelope_signature: Optional[str] = field(repr=False)
    source_session_id: Optional[str] = field(repr=False)
    peer_session_id: Optional[str] = field(repr=False)
    candidate_ids: tuple[str, ...]
    ordered_records: tuple[dict[str, Any], ...] = field(repr=False)

    def ledger(self) -> ValueLineageLedger:
        """Rebuild from a caller-isolated copy; do not reuse mutable state."""

        ledger = ValueLineageLedger(copy.deepcopy(self.ordered_records))
        if (
            stable_hash("native_ordered_capture", ledger.capture_digest)
            != self.capture_ref
            or tuple(item.candidate_id for item in ledger.artifact_candidates)
            != self.candidate_ids
        ):
            raise NativeCaptureStoreError("native_capture_integrity_invalid")
        return ledger

    def select_candidate(self, candidate_id: str) -> ArtifactLineageCandidate:
        if not isinstance(candidate_id, str) or candidate_id not in self.candidate_ids:
            raise NativeCaptureStoreError("native_capture_candidate_unavailable")
        return next(
            item for item in self.ledger().artifact_candidates
            if item.candidate_id == candidate_id
        )

    def __repr__(self) -> str:
        return (
            "LoadedNativeOrderedCapture("
            f"capture_ref={self.capture_ref!r}, "
            f"candidate_count={len(self.candidate_ids)}, "
            "ordered_records=REDACTED)"
        )


@dataclass(frozen=True, repr=False)
class _StoredCapture:
    target_origin: str
    source_persona_id: str
    peer_persona_id: str
    envelope_id: Optional[str]
    envelope_signature: Optional[str]
    source_session_id: Optional[str]
    peer_session_id: Optional[str]
    candidate_ids: tuple[str, ...]
    ordered_records: tuple[dict[str, Any], ...]
    expires_at: float
    first_retained_at: float
    reserved_until: float


class NativeOrderedCaptureStore:
    """An in-process, bounded bridge from native capture to experiment."""

    def __init__(
        self,
        *,
        max_entries: int = _MAX_ENTRIES,
        ttl_seconds: float = _TTL_SECONDS,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if (
            type(max_entries) is not int or not 1 <= max_entries <= _MAX_ENTRIES
            or not isinstance(ttl_seconds, (int, float))
            or not 0 < ttl_seconds <= _TTL_SECONDS
            or not callable(clock)
        ):
            raise ValueError("native capture store bounds are invalid")
        self.max_entries = max_entries
        self.ttl_seconds = float(ttl_seconds)
        self.clock = clock
        self._lock = threading.RLock()
        self._entries: OrderedDict[str, _StoredCapture] = OrderedDict()
        self._operation_claims: dict[str, str] = {}

    def _purge(self, now: float) -> None:
        for key in tuple(self._entries):
            if self._entries[key].expires_at <= now:
                del self._entries[key]

    def remember(
        self,
        prepared: PreparedNativeArtifactLineage,
        *,
        target_origin: str,
        source_persona_id: str,
        peer_persona_id: str,
        envelope_id: Optional[str] = None,
        envelope_signature: Optional[str] = None,
        source_session_id: Optional[str] = None,
        peer_session_id: Optional[str] = None,
    ) -> bool:
        """Retain only a complete, in-origin, analysis-only native capture."""

        if not isinstance(prepared, PreparedNativeArtifactLineage):
            raise NativeCaptureStoreError("native_capture_preparation_invalid")
        summary = prepared.summary
        if not isinstance(summary, Mapping) or summary.get("status") != "analyzed":
            return False
        capture_ref = summary.get("capture_ref")
        if not isinstance(capture_ref, str) or _CAPTURE_REF.fullmatch(capture_ref) is None:
            raise NativeCaptureStoreError("native_capture_reference_invalid")
        origin = canonical_origin(target_origin)
        if (
            origin is None
            or origin.as_url() != target_origin
            or not isinstance(source_persona_id, str)
            or not source_persona_id
            or not isinstance(peer_persona_id, str)
            or not peer_persona_id
            or source_persona_id == peer_persona_id
            or (envelope_id is None) != (envelope_signature is None)
            or (source_session_id is None) != (peer_session_id is None)
            or (source_session_id is not None and (
                not isinstance(source_session_id, str)
                or not 1 <= len(source_session_id) <= 512
                or any(ord(c) < 32 or ord(c) == 127 for c in source_session_id)
            ))
            or (peer_session_id is not None and (
                not isinstance(peer_session_id, str)
                or not 1 <= len(peer_session_id) <= 512
                or any(ord(c) < 32 or ord(c) == 127 for c in peer_session_id)
                or peer_session_id == source_session_id
            ))
            or (envelope_id is not None and (
                not isinstance(envelope_id, str)
                or _ENVELOPE_ID.fullmatch(envelope_id) is None
            ))
            or (envelope_signature is not None and (
                not isinstance(envelope_signature, str)
                or _ENVELOPE_SIGNATURE.fullmatch(envelope_signature) is None
            ))
            or summary.get("executable") is not False
            or summary.get("finding_authority") is not False
            or summary.get("promotion_authority") is not False
        ):
            raise NativeCaptureStoreError("native_capture_binding_invalid")
        records = prepared.ordered_records
        if not isinstance(records, tuple) or not 2 <= len(records) <= 4096:
            raise NativeCaptureStoreError("native_capture_records_invalid")
        seen_peer = False
        for record in records:
            if not isinstance(record, Mapping):
                raise NativeCaptureStoreError("native_capture_records_invalid")
            persona = record.get("persona_id")
            if persona == peer_persona_id:
                seen_peer = True
            elif persona != source_persona_id or seen_peer:
                raise NativeCaptureStoreError("native_capture_order_invalid")
            if (
                canonical_origin(str(record.get("url") or "")) != origin
                or any(bool(record.get(key)) for key in (
                    "request_truncated", "request_body_truncated",
                    "response_truncated", "response_body_truncated",
                ))
            ):
                raise NativeCaptureStoreError("native_capture_scope_or_truncation_invalid")
        if not seen_peer or records[0].get("persona_id") != source_persona_id:
            raise NativeCaptureStoreError("native_capture_order_invalid")
        try:
            copied = tuple(copy.deepcopy(dict(item)) for item in records)
            if len(json.dumps(copied).encode("utf-8")) > _MAX_PRIVATE_CAPTURE_BYTES:
                raise NativeCaptureStoreError("native_capture_size_limit_exceeded")
            ledger = ValueLineageLedger(copied)
        except (TypeError, ValueError, OverflowError) as exc:
            raise NativeCaptureStoreError("native_capture_lineage_invalid") from exc
        candidate_ids = tuple(item.candidate_id for item in ledger.artifact_candidates)
        summary_candidates = summary.get("candidates")
        summary_refs = (
            tuple((item.get("candidate_id"), item.get("artifact_ref"))
                  for item in summary_candidates)
            if isinstance(summary_candidates, list)
            and all(isinstance(item, Mapping) for item in summary_candidates)
            else None
        )
        actual_refs = tuple(
            (item.candidate_id, item.artifact_ref)
            for item in ledger.artifact_candidates
        )
        if (
            stable_hash("native_ordered_capture", ledger.capture_digest) != capture_ref
            or summary_refs != actual_refs
            or type(summary.get("candidate_count")) is not int
            or summary["candidate_count"] != len(candidate_ids)
        ):
            raise NativeCaptureStoreError("native_capture_integrity_invalid")
        with self._lock:
            now = self.clock()
            self._purge(now)
            if capture_ref in self._operation_claims:
                raise NativeCaptureStoreError("native_capture_operation_in_flight")
            existing = self._entries.get(capture_ref)
            if existing is not None and (
                existing.target_origin != target_origin
                or existing.source_persona_id != source_persona_id
                or existing.peer_persona_id != peer_persona_id
                or existing.envelope_id != envelope_id
                or existing.envelope_signature != envelope_signature
                or existing.source_session_id != source_session_id
                or existing.peer_session_id != peer_session_id
                or existing.candidate_ids != candidate_ids
            ):
                raise NativeCaptureStoreError("native_capture_binding_changed")
            first_retained_at = (
                existing.first_retained_at if existing is not None else now
            )
            expires_at = now + self.ttl_seconds
            if existing is not None:
                expires_at = min(
                    max(existing.expires_at, expires_at),
                    first_retained_at + _MAX_LEASE_RETENTION_SECONDS,
                )
            elif len(self._entries) >= self.max_entries:
                evictable = next((
                    ref for ref, entry in self._entries.items()
                    if entry.reserved_until <= now
                    and ref not in self._operation_claims
                ), None)
                if evictable is None:
                    raise NativeCaptureStoreError("native_capture_capacity_exceeded")
                del self._entries[evictable]
            self._entries[capture_ref] = _StoredCapture(
                target_origin=target_origin,
                source_persona_id=source_persona_id,
                peer_persona_id=peer_persona_id,
                envelope_id=envelope_id,
                envelope_signature=envelope_signature,
                source_session_id=source_session_id,
                peer_session_id=peer_session_id,
                candidate_ids=candidate_ids,
                ordered_records=copied,
                expires_at=expires_at,
                first_retained_at=first_retained_at,
                reserved_until=existing.reserved_until if existing is not None else 0.0,
            )
            self._entries.move_to_end(capture_ref)
        return True

    def load(
        self,
        capture_ref: str,
        *,
        expected_target_origin: Optional[str] = None,
        expected_source_persona_id: Optional[str] = None,
        expected_peer_persona_id: Optional[str] = None,
        expected_envelope_id: Optional[str] = None,
        expected_envelope_signature: Optional[str] = None,
        expected_source_session_id: Optional[str] = None,
        expected_peer_session_id: Optional[str] = None,
    ) -> LoadedNativeOrderedCapture:
        if not isinstance(capture_ref, str) or _CAPTURE_REF.fullmatch(capture_ref) is None:
            raise NativeCaptureStoreError("native_capture_reference_invalid")
        with self._lock:
            self._purge(self.clock())
            stored = self._entries.get(capture_ref)
            if stored is None:
                raise NativeCaptureStoreError("native_capture_unavailable")
            if (
                (expected_target_origin is not None and expected_target_origin != stored.target_origin)
                or (expected_source_persona_id is not None and expected_source_persona_id != stored.source_persona_id)
                or (expected_peer_persona_id is not None and expected_peer_persona_id != stored.peer_persona_id)
                or (expected_envelope_id is not None and expected_envelope_id != stored.envelope_id)
                or (expected_envelope_signature is not None and expected_envelope_signature != stored.envelope_signature)
                or (expected_source_session_id is not None and expected_source_session_id != stored.source_session_id)
                or (expected_peer_session_id is not None and expected_peer_session_id != stored.peer_session_id)
            ):
                raise NativeCaptureStoreError("native_capture_binding_mismatch")
            loaded = LoadedNativeOrderedCapture(
                capture_ref=capture_ref,
                target_origin=stored.target_origin,
                source_persona_id=stored.source_persona_id,
                peer_persona_id=stored.peer_persona_id,
                envelope_id=stored.envelope_id,
                envelope_signature=stored.envelope_signature,
                source_session_id=stored.source_session_id,
                peer_session_id=stored.peer_session_id,
                candidate_ids=stored.candidate_ids,
                ordered_records=copy.deepcopy(stored.ordered_records),
            )
        loaded.ledger()
        return loaded

    def lease(
        self,
        capture_ref: str,
        *,
        requested_seconds: float,
        expected_target_origin: str,
        expected_source_persona_id: str,
        expected_peer_persona_id: str,
        expected_envelope_id: str,
        expected_envelope_signature: str,
        expected_source_session_id: str,
        expected_peer_session_id: str,
    ) -> float:
        """Extend one live signed capture for a reviewed workflow window.

        The caller must independently recheck its scope, signed envelope, and
        native sessions before calling. A lease never restores an expired
        capture or moves its first-retention deadline.
        """

        if (
            not isinstance(requested_seconds, (int, float))
            or isinstance(requested_seconds, bool)
            or not math.isfinite(requested_seconds)
            or not 0 < requested_seconds <= _MAX_LEASE_SECONDS
        ):
            raise NativeCaptureStoreError("native_capture_lease_duration_invalid")
        if not isinstance(capture_ref, str) or _CAPTURE_REF.fullmatch(capture_ref) is None:
            raise NativeCaptureStoreError("native_capture_reference_invalid")
        with self._lock:
            now = self.clock()
            self._purge(now)
            stored = self._entries.get(capture_ref)
            if stored is None:
                raise NativeCaptureStoreError("native_capture_unavailable")
            if (
                stored.target_origin != expected_target_origin
                or stored.source_persona_id != expected_source_persona_id
                or stored.peer_persona_id != expected_peer_persona_id
                or stored.envelope_id != expected_envelope_id
                or stored.envelope_signature != expected_envelope_signature
                or stored.source_session_id != expected_source_session_id
                or stored.peer_session_id != expected_peer_session_id
                or not all((
                    stored.envelope_id, stored.envelope_signature,
                    stored.source_session_id, stored.peer_session_id,
                ))
            ):
                raise NativeCaptureStoreError("native_capture_binding_mismatch")
            if capture_ref in self._operation_claims:
                raise NativeCaptureStoreError("native_capture_operation_in_flight")
            hard_deadline = stored.first_retained_at + _MAX_LEASE_RETENTION_SECONDS
            requested_deadline = now + requested_seconds
            if requested_deadline > hard_deadline:
                raise NativeCaptureStoreError("native_capture_lease_limit_exceeded")
            expires_at = min(max(stored.expires_at, requested_deadline), hard_deadline)
            self._entries[capture_ref] = replace(
                stored,
                expires_at=expires_at,
                reserved_until=max(stored.reserved_until, requested_deadline),
            )
            return expires_at - now

    def claim_operation(self, capture_ref: str) -> str:
        """Reserve one private capture against concurrent experiment or discard."""

        if not isinstance(capture_ref, str) or _CAPTURE_REF.fullmatch(capture_ref) is None:
            raise NativeCaptureStoreError("native_capture_reference_invalid")
        with self._lock:
            self._purge(self.clock())
            if capture_ref not in self._entries:
                raise NativeCaptureStoreError("native_capture_unavailable")
            if capture_ref in self._operation_claims:
                raise NativeCaptureStoreError("native_capture_operation_in_flight")
            token = secrets.token_hex(16)
            self._operation_claims[capture_ref] = token
            return token

    def release_operation(self, capture_ref: str, operation_token: str) -> None:
        with self._lock:
            if self._operation_claims.get(capture_ref) != operation_token:
                raise NativeCaptureStoreError("native_capture_operation_claim_invalid")
            del self._operation_claims[capture_ref]

    def discard(
        self,
        capture_ref: str,
        *,
        operation_token: str,
        expected_target_origin: str,
        expected_source_persona_id: str,
        expected_peer_persona_id: str,
        expected_envelope_id: str,
        expected_envelope_signature: str,
        expected_source_session_id: str,
        expected_peer_session_id: str,
    ) -> None:
        """Invalidate one exact bound capture after its owned object is retired."""

        with self._lock:
            if self._operation_claims.get(capture_ref) != operation_token:
                raise NativeCaptureStoreError("native_capture_operation_claim_invalid")
            self.load(
                capture_ref,
                expected_target_origin=expected_target_origin,
                expected_source_persona_id=expected_source_persona_id,
                expected_peer_persona_id=expected_peer_persona_id,
                expected_envelope_id=expected_envelope_id,
                expected_envelope_signature=expected_envelope_signature,
                expected_source_session_id=expected_source_session_id,
                expected_peer_session_id=expected_peer_session_id,
            )
            del self._entries[capture_ref]


_NATIVE_CAPTURE_STORE = NativeOrderedCaptureStore()


def remember_native_ordered_capture(
    prepared: PreparedNativeArtifactLineage,
    *,
    target_origin: str,
    source_persona_id: str,
    peer_persona_id: str,
    envelope_id: Optional[str] = None,
    envelope_signature: Optional[str] = None,
    source_session_id: Optional[str] = None,
    peer_session_id: Optional[str] = None,
) -> bool:
    return _NATIVE_CAPTURE_STORE.remember(
        prepared,
        target_origin=target_origin,
        source_persona_id=source_persona_id,
        peer_persona_id=peer_persona_id,
        envelope_id=envelope_id,
        envelope_signature=envelope_signature,
        source_session_id=source_session_id,
        peer_session_id=peer_session_id,
    )


def load_native_ordered_capture(
    capture_ref: str,
    *,
    expected_target_origin: Optional[str] = None,
    expected_source_persona_id: Optional[str] = None,
    expected_peer_persona_id: Optional[str] = None,
    expected_envelope_id: Optional[str] = None,
    expected_envelope_signature: Optional[str] = None,
    expected_source_session_id: Optional[str] = None,
    expected_peer_session_id: Optional[str] = None,
) -> LoadedNativeOrderedCapture:
    return _NATIVE_CAPTURE_STORE.load(
        capture_ref,
        expected_target_origin=expected_target_origin,
        expected_source_persona_id=expected_source_persona_id,
        expected_peer_persona_id=expected_peer_persona_id,
        expected_envelope_id=expected_envelope_id,
        expected_envelope_signature=expected_envelope_signature,
        expected_source_session_id=expected_source_session_id,
        expected_peer_session_id=expected_peer_session_id,
    )


def lease_native_ordered_capture(
    capture_ref: str,
    *,
    requested_seconds: float,
    expected_target_origin: str,
    expected_source_persona_id: str,
    expected_peer_persona_id: str,
    expected_envelope_id: str,
    expected_envelope_signature: str,
    expected_source_session_id: str,
    expected_peer_session_id: str,
) -> float:
    return _NATIVE_CAPTURE_STORE.lease(
        capture_ref,
        requested_seconds=requested_seconds,
        expected_target_origin=expected_target_origin,
        expected_source_persona_id=expected_source_persona_id,
        expected_peer_persona_id=expected_peer_persona_id,
        expected_envelope_id=expected_envelope_id,
        expected_envelope_signature=expected_envelope_signature,
        expected_source_session_id=expected_source_session_id,
        expected_peer_session_id=expected_peer_session_id,
    )


def discard_native_ordered_capture(
    capture_ref: str,
    *,
    operation_token: str,
    expected_target_origin: str,
    expected_source_persona_id: str,
    expected_peer_persona_id: str,
    expected_envelope_id: str,
    expected_envelope_signature: str,
    expected_source_session_id: str,
    expected_peer_session_id: str,
) -> None:
    _NATIVE_CAPTURE_STORE.discard(
        capture_ref,
        operation_token=operation_token,
        expected_target_origin=expected_target_origin,
        expected_source_persona_id=expected_source_persona_id,
        expected_peer_persona_id=expected_peer_persona_id,
        expected_envelope_id=expected_envelope_id,
        expected_envelope_signature=expected_envelope_signature,
        expected_source_session_id=expected_source_session_id,
        expected_peer_session_id=expected_peer_session_id,
    )


def claim_native_ordered_capture_operation(capture_ref: str) -> str:
    return _NATIVE_CAPTURE_STORE.claim_operation(capture_ref)


def release_native_ordered_capture_operation(
    capture_ref: str, operation_token: str,
) -> None:
    _NATIVE_CAPTURE_STORE.release_operation(capture_ref, operation_token)


__all__ = [
    "LoadedNativeOrderedCapture",
    "NativeCaptureStoreError",
    "NativeOrderedCaptureStore",
    "claim_native_ordered_capture_operation",
    "discard_native_ordered_capture",
    "lease_native_ordered_capture",
    "load_native_ordered_capture",
    "release_native_ordered_capture_operation",
    "remember_native_ordered_capture",
]
