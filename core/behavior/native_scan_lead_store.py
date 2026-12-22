"""Private, content-free lineage from a registered H1 scan to native leads.

The scan manifest survives a server restart. HTTP records and artifact values do
not: a later operation must still load its exact short-lived native capture.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import uuid
import fcntl
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from core.base.private_storage import private_directory, private_file
from core.base.scope import canonical_origin

from .lineage import ArtifactLineageCandidate, RehydrationDenied
from .native_capture_store import LoadedNativeOrderedCapture
from .normalize import stable_hash
from .receipts import (
    COMPLETED, BehavioralReceiptStore, ReceiptStoreError,
    redacted_receipt_context, request_fingerprint,
)


_HEX32 = re.compile(r"[0-9a-f]{32}\Z")
_HEX64 = re.compile(r"[0-9a-f]{64}\Z")
_CAPTURE_REF = re.compile(r"native_ordered_capture:[0-9a-f]{64}\Z")
_CANDIDATE_ID = re.compile(r"artifact_lineage_candidate:[0-9a-f]{64}\Z")
_SHAPE_REF = re.compile(r"h1_operation_shape:[0-9a-f]{64}\Z")
_RECEIPT_ID = re.compile(r"behavioral-[0-9a-f]{64}\Z")
_MAX_BYTES = 64 * 1024
_ROLES = frozenset({
    "secure_exemplar", "vulnerable_exemplar", "fresh_for_experiment",
})


class H1NativeScanLeadDenied(ValueError):
    """A scan lead or its private, signed handoff is unavailable."""


@dataclass(frozen=True)
class H1NativeScanLead:
    scan_id: str
    capture_ref: str
    candidate_id: str
    shape_ref: str
    lead_manifest_digest: str
    witness_receipt_id: str
    program_handle: str
    review_digest: str
    envelope_id: str
    envelope_signature: str
    target_origin: str
    source_persona_id: str
    peer_persona_id: str
    source_session_id: str
    peer_session_id: str
    schema_version: int = 1
    original_witness_receipt_id: str | None = None
    original_envelope_id: str | None = None
    original_envelope_signature: str | None = None
    original_capture_ref: str | None = None
    original_lineage_digest: str | None = None
    cleanup_obligation_ref: str | None = None


@dataclass(frozen=True)
class H1NativeScanLeadManifest:
    scan_id: str
    scan_target_ref: str
    capture_ref: str
    lead_manifest_digest: str
    leads: tuple[H1NativeScanLead, ...]
    schema_version: int = 1
    original_witness_receipt_id: str | None = None
    original_envelope_id: str | None = None
    original_envelope_signature: str | None = None
    original_capture_ref: str | None = None
    original_lineage_digest: str | None = None
    cleanup_obligation_ref: str | None = None


@dataclass(frozen=True)
class H1GuidedCompletion:
    completion_ref: str
    parent_manifest_digest: str
    capture_role: str
    guided_capture_ref: str
    guided_candidate_id: str
    shape_ref: str
    guided_envelope_id: str
    guided_envelope_signature: str


def h1_operation_shape_ref(candidate: ArtifactLineageCandidate) -> str:
    """Hash normalized producer/consumer operations, never observed values."""

    if not isinstance(candidate, ArtifactLineageCandidate):
        raise H1NativeScanLeadDenied("h1_scan_lead_candidate_invalid")
    value = candidate.to_dict()
    return stable_hash("h1_operation_shape", {
        "producer_operation_id": value["producer_operation_id"],
        "consumer_operation_id": value["consumer_operation_id"],
        "producer_capability_ref": value["producer_capability_ref"],
        "consumer_capability_ref": value["consumer_capability_ref"],
        "producer_locator_ref": value["producer_locator_ref"],
        "consumer_locator_ref": value["consumer_locator_ref"],
    })


def _root() -> Path:
    data_dir = os.environ.get("SENTINEL_DATA_DIR")
    return (Path(data_dir) if data_dir else Path.home() / ".sentinelforge") / "h1_native_scan_leads"


def _path(scan_id: str, *, role: str | None = None,
          capture_ref: str | None = None, candidate_id: str | None = None) -> Path:
    if not isinstance(scan_id, str) or len(scan_id) > 128 or not scan_id:
        raise H1NativeScanLeadDenied("h1_scan_lead_scan_id_invalid")
    key = scan_id if role is None else f"{scan_id}:{capture_ref}:{candidate_id}:{role}"
    digest = hashlib.sha256(key.encode("utf-8")).hexdigest()
    name = f"{digest}.json" if role is None else f"guided-{digest}.json"
    return _root() / name


def _digest(value: dict[str, Any]) -> str:
    return hashlib.sha256(json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
    ).encode("ascii")).hexdigest()


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    value: dict[str, Any] = {}
    for key, item in pairs:
        if key in value:
            raise H1NativeScanLeadDenied("h1_scan_lead_manifest_duplicate_key")
        value[key] = item
    return value


def _write_once(path: Path, value: dict[str, Any]) -> None:
    serialized = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    if len(serialized) > _MAX_BYTES:
        raise H1NativeScanLeadDenied("h1_scan_lead_manifest_too_large")
    temporary: Path | None = None
    try:
        private_directory(path.parent, parents=True)
        lock_descriptor = private_file(path.parent / ".lead.lock")
        try:
            fcntl.flock(lock_descriptor, fcntl.LOCK_EX)
            temporary = path.parent / f".lead-{secrets.token_hex(16)}.tmp"
            descriptor = private_file(
                temporary, flags=os.O_WRONLY | os.O_CREAT | os.O_EXCL,
            )
            with os.fdopen(descriptor, "wb") as output:
                output.write(serialized)
                output.flush()
                os.fsync(output.fileno())
            try:
                path.lstat()
            except FileNotFoundError:
                pass
            else:
                raise H1NativeScanLeadDenied("h1_scan_lead_replay")
            os.replace(temporary, path)
            temporary = None
            directory = os.open(
                path.parent,
                os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
                | getattr(os, "O_NOFOLLOW", 0),
            )
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        finally:
            try:
                if temporary is not None:
                    try:
                        temporary.unlink()
                    except FileNotFoundError:
                        pass
            finally:
                try:
                    fcntl.flock(lock_descriptor, fcntl.LOCK_UN)
                finally:
                    os.close(lock_descriptor)
    except H1NativeScanLeadDenied:
        raise
    except OSError as exc:
        raise H1NativeScanLeadDenied("h1_scan_lead_storage_unsafe") from exc


def _read_optional(path: Path) -> dict[str, Any] | None:
    try:
        path.parent.lstat()
    except FileNotFoundError:
        return None
    try:
        private_directory(path.parent)
        descriptor = private_file(path, flags=os.O_RDONLY)
        with os.fdopen(descriptor, "rb") as source:
            payload = source.read(_MAX_BYTES + 1)
        if len(payload) > _MAX_BYTES:
            raise H1NativeScanLeadDenied("h1_scan_lead_manifest_too_large")
        value = json.loads(payload, object_pairs_hook=_no_duplicate_keys)
    except FileNotFoundError:
        return None
    except (OSError, UnicodeError, ValueError) as exc:
        raise H1NativeScanLeadDenied("h1_scan_lead_manifest_unavailable") from exc
    if not isinstance(value, dict):
        raise H1NativeScanLeadDenied("h1_scan_lead_manifest_invalid")
    return value


def _read(path: Path) -> dict[str, Any]:
    value = _read_optional(path)
    if value is None:
        raise H1NativeScanLeadDenied("h1_scan_lead_manifest_unavailable")
    return value


def _field(value: Any, pattern: re.Pattern[str], name: str) -> str:
    if not isinstance(value, str) or pattern.fullmatch(value) is None:
        raise H1NativeScanLeadDenied(f"h1_scan_lead_{name}_invalid")
    return value


def _bounded_text(value: Any, name: str, *, max_length: int = 512) -> str:
    if (not isinstance(value, str) or not 1 <= len(value) <= max_length
            or any(ord(c) < 32 or ord(c) == 127 for c in value)):
        raise H1NativeScanLeadDenied(f"h1_scan_lead_{name}_invalid")
    return value


_INITIAL_FIELDS = {
    "original_witness_receipt_id", "original_envelope_id",
    "original_envelope_signature", "original_capture_ref",
    "original_lineage_digest", "cleanup_obligation_ref",
}
_INITIAL_RECEIPT_FIELDS = _INITIAL_FIELDS | {
    "scan_id", "scan_target_ref", "program_handle", "review_digest",
    "envelope_id", "envelope_signature", "target_origin", "source_persona_id",
    "peer_persona_id", "source_session_id", "peer_session_id", "capture_ref",
    "candidate_id", "shape_ref",
}


def _version_fields(value: dict[str, Any]) -> dict[str, Any]:
    return {"schema_version": value["schema_version"],
            **{key: value.get(key) for key in _INITIAL_FIELDS}}


def h1_zero_lineage_digest(lineage: dict[str, Any]) -> str:
    """Bind the unchanged, analyzed zero-candidate scan witness."""

    if (not isinstance(lineage, dict) or lineage.get("status") != "analyzed"
            or type(lineage.get("candidate_count")) is not int
            or lineage["candidate_count"] != 0 or lineage.get("candidates") != []):
        raise H1NativeScanLeadDenied("h1_scan_initial_zero_lineage_required")
    _field(lineage.get("capture_ref"), _CAPTURE_REF, "original_capture_ref")
    keys = ("status", "capture_ref", "candidate_count", "candidates", "executable",
            "finding_authority", "promotion_authority")
    if any(lineage.get(key) is not False for key in keys[4:]):
        raise H1NativeScanLeadDenied("h1_scan_initial_zero_lineage_required")
    return _digest({key: lineage[key] for key in keys})


def h1_initial_guided_receipt_input(**bindings: Any) -> dict[str, Any]:
    """Content-free fingerprint input shared by the guided caller and loader."""

    if set(bindings) != _INITIAL_RECEIPT_FIELDS:
        raise H1NativeScanLeadDenied("h1_scan_initial_receipt_bindings_invalid")
    return {"mode": "h1_scan_guided_initial_witness_v1", **bindings}


def _initial_receipt_input(value: dict[str, Any]) -> dict[str, Any]:
    candidate = value["candidates"][0]
    return h1_initial_guided_receipt_input(**{
        **{key: value[key] for key in _INITIAL_RECEIPT_FIELDS - {"candidate_id", "shape_ref"}},
        "candidate_id": candidate["candidate_id"], "shape_ref": candidate["shape_ref"],
    })


def _verified_initial_receipts(value: dict[str, Any]) -> None:
    try:
        original = BehavioralReceiptStore().load(
            value["original_witness_receipt_id"].removeprefix("behavioral-")
        )
        guided = BehavioralReceiptStore().load(
            value["witness_receipt_id"].removeprefix("behavioral-")
        )
    except (OSError, ReceiptStoreError) as exc:
        raise H1NativeScanLeadDenied("h1_scan_lead_receipt_unavailable") from exc
    original_context = redacted_receipt_context(
        target_origin=value["target_origin"], envelope_id=value["original_envelope_id"],
        source_persona_id=value["source_persona_id"], peer_persona_id=value["peer_persona_id"],
    )
    if (original is None or original.state != COMPLETED
            or original.receipt_id != value["original_witness_receipt_id"]
            or original.context != original_context or not isinstance(original.outcome, dict)
            or original.outcome.get("kind") != "cross_principal_witness_only"
            or original.outcome.get("finding") is not None
            or any(original.outcome.get(key) is not False for key in (
                "finding_confirmed", "finding_authority", "promotion_authority"))):
        raise H1NativeScanLeadDenied("h1_scan_lead_original_receipt_mismatch")
    lineage = original.outcome.get("native_artifact_lineage")
    if (h1_zero_lineage_digest(lineage) != value["original_lineage_digest"]
            or lineage["capture_ref"] != value["original_capture_ref"]):
        raise H1NativeScanLeadDenied("h1_scan_lead_original_lineage_mismatch")
    fingerprint_input = _initial_receipt_input(value)
    outcome = {
        "kind": "h1_scan_guided_initial_witness", "finding": None,
        "finding_confirmed": False, "finding_authority": False, "promotion_authority": False,
        **{key: item for key, item in fingerprint_input.items() if key != "mode"},
    }
    context = redacted_receipt_context(
        target_origin=value["target_origin"], envelope_id=value["envelope_id"],
        source_persona_id=value["source_persona_id"], peer_persona_id=value["peer_persona_id"],
    )
    if (guided is None or guided.state != COMPLETED
            or guided.receipt_id != value["witness_receipt_id"]
            or guided.receipt_id != "behavioral-" + request_fingerprint(fingerprint_input)
            or guided.context != context or guided.outcome != outcome):
        raise H1NativeScanLeadDenied("h1_scan_lead_guided_receipt_mismatch")


def _verified_receipt(value: dict[str, Any]) -> None:
    if value.get("schema_version") == 2:
        _verified_initial_receipts(value)
        return
    receipt_id = _field(value.get("witness_receipt_id"), _RECEIPT_ID, "receipt")
    try:
        receipt = BehavioralReceiptStore().load(receipt_id.removeprefix("behavioral-"))
    except (OSError, ReceiptStoreError) as exc:
        raise H1NativeScanLeadDenied("h1_scan_lead_receipt_unavailable") from exc
    expected_context = redacted_receipt_context(
        target_origin=value["target_origin"], envelope_id=value["envelope_id"],
        source_persona_id=value["source_persona_id"],
        peer_persona_id=value["peer_persona_id"],
    )
    if (
        receipt is None or receipt.state != COMPLETED or receipt.receipt_id != receipt_id
        or receipt.context != expected_context or not isinstance(receipt.outcome, dict)
        or receipt.outcome.get("kind") != "cross_principal_witness_only"
        or receipt.outcome.get("finding") is not None
        or receipt.outcome.get("finding_confirmed") is not False
        or receipt.outcome.get("finding_authority") is not False
        or receipt.outcome.get("promotion_authority") is not False
    ):
        raise H1NativeScanLeadDenied("h1_scan_lead_receipt_mismatch")
    lineage = receipt.outcome.get("native_artifact_lineage")
    if not isinstance(lineage, dict) or lineage.get("status") != "analyzed" or lineage.get("capture_ref") != value["capture_ref"]:
        raise H1NativeScanLeadDenied("h1_scan_lead_receipt_mismatch")
    received = lineage.get("candidates")
    entries = value["candidates"]
    if (not isinstance(received, list) or len(received) != len(entries)
            or {item.get("candidate_id") for item in received if isinstance(item, dict)}
            != {item["candidate_id"] for item in entries}):
        raise H1NativeScanLeadDenied("h1_scan_lead_receipt_mismatch")
    by_id = {item["candidate_id"]: item for item in received}
    if any(by_id[entry["candidate_id"]].get("dependency_chain_status") != entry["chain_status"]
           for entry in entries):
        raise H1NativeScanLeadDenied("h1_scan_lead_receipt_mismatch")


def _validate_manifest(value: dict[str, Any]) -> dict[str, Any]:
    required = {
        "schema_version", "scan_id", "scan_target_ref", "program_handle",
        "review_digest", "envelope_id", "envelope_signature", "target_origin",
        "source_persona_id", "peer_persona_id", "source_session_id",
        "peer_session_id", "witness_receipt_id", "capture_ref", "candidates",
        "lead_manifest_digest",
    }
    version = value.get("schema_version")
    if type(version) is not int or version not in (1, 2):
        raise H1NativeScanLeadDenied("h1_scan_lead_manifest_invalid")
    if version == 2:
        required |= _INITIAL_FIELDS
    if set(value) != required:
        raise H1NativeScanLeadDenied("h1_scan_lead_manifest_invalid")
    _bounded_text(value["scan_id"], "scan_id", max_length=128)
    try:
        scan_uuid = uuid.UUID(value["scan_id"])
    except (TypeError, ValueError) as exc:
        raise H1NativeScanLeadDenied("h1_scan_lead_scan_id_invalid") from exc
    if scan_uuid.version != 4 or str(scan_uuid) != value["scan_id"]:
        raise H1NativeScanLeadDenied("h1_scan_lead_scan_id_invalid")
    _field(value["scan_target_ref"], re.compile(r"h1_scan_target:[0-9a-f]{64}\Z"), "scan_target_ref")
    _bounded_text(value["program_handle"], "program_handle", max_length=128)
    _field(value["review_digest"], _HEX64, "review_digest")
    _field(value["envelope_id"], _HEX32, "envelope_id")
    _field(value["envelope_signature"], _HEX64, "envelope_signature")
    origin = canonical_origin(value["target_origin"])
    if origin is None or origin.as_url() != value["target_origin"]:
        raise H1NativeScanLeadDenied("h1_scan_lead_origin_invalid")
    for name in ("source_persona_id", "peer_persona_id", "source_session_id", "peer_session_id"):
        _bounded_text(value[name], name)
    if (value["source_persona_id"] == value["peer_persona_id"]
            or value["source_session_id"] == value["peer_session_id"]):
        raise H1NativeScanLeadDenied("h1_scan_lead_pair_invalid")
    _field(value["witness_receipt_id"], _RECEIPT_ID, "receipt")
    _field(value["capture_ref"], _CAPTURE_REF, "capture_ref")
    candidates = value["candidates"]
    if not isinstance(candidates, list) or not 1 <= len(candidates) <= 128:
        raise H1NativeScanLeadDenied("h1_scan_lead_candidates_invalid")
    seen: set[str] = set()
    for entry in candidates:
        if not isinstance(entry, dict) or set(entry) != {"candidate_id", "shape_ref", "chain_status"}:
            raise H1NativeScanLeadDenied("h1_scan_lead_candidate_invalid")
        candidate_id = _field(entry["candidate_id"], _CANDIDATE_ID, "candidate_id")
        _field(entry["shape_ref"], _SHAPE_REF, "shape_ref")
        if candidate_id in seen or entry["chain_status"] not in {"bound", "ambiguous"}:
            raise H1NativeScanLeadDenied("h1_scan_lead_candidate_invalid")
        seen.add(candidate_id)
    if version == 2:
        for name, pattern in (
            ("original_witness_receipt_id", _RECEIPT_ID),
            ("original_envelope_id", _HEX32),
            ("original_envelope_signature", _HEX64),
            ("original_capture_ref", _CAPTURE_REF),
            ("original_lineage_digest", _HEX64),
            ("cleanup_obligation_ref", re.compile(r"h1_owned_cleanup_obligation:[0-9a-f]{64}\Z")),
        ):
            _field(value[name], pattern, name)
        if (len(candidates) != 1 or candidates[0]["chain_status"] != "bound"
                or value["envelope_id"] == value["original_envelope_id"]
                or value["witness_receipt_id"] == value["original_witness_receipt_id"]
                or value["capture_ref"] == value["original_capture_ref"]):
            raise H1NativeScanLeadDenied("h1_scan_lead_initial_binding_invalid")
    digest = value["lead_manifest_digest"]
    _field(digest, _HEX64, "manifest_digest")
    if digest != _digest({key: item for key, item in value.items() if key != "lead_manifest_digest"}):
        raise H1NativeScanLeadDenied("h1_scan_lead_manifest_digest_mismatch")
    return value


def _lead(value: dict[str, Any], entry: dict[str, str]) -> H1NativeScanLead:
    return H1NativeScanLead(
        scan_id=value["scan_id"], capture_ref=value["capture_ref"],
        candidate_id=entry["candidate_id"], shape_ref=entry["shape_ref"],
        lead_manifest_digest=value["lead_manifest_digest"],
        witness_receipt_id=value["witness_receipt_id"],
        program_handle=value["program_handle"], review_digest=value["review_digest"],
        envelope_id=value["envelope_id"], envelope_signature=value["envelope_signature"],
        target_origin=value["target_origin"],
        source_persona_id=value["source_persona_id"], peer_persona_id=value["peer_persona_id"],
        source_session_id=value["source_session_id"], peer_session_id=value["peer_session_id"],
        **_version_fields(value),
    )


def _verified_original_envelope(
    value: dict[str, Any], *, require_current: bool,
) -> None:
    from core.foundry.authorization import get_envelope

    if value.get("schema_version") == 2:
        _verified_original_envelope({
            **value, "schema_version": 1,
            "envelope_id": value["original_envelope_id"],
            "envelope_signature": value["original_envelope_signature"],
        }, require_current=False)
    envelope = get_envelope(value["envelope_id"])
    if (
        envelope is None or envelope.envelope_id != value["envelope_id"]
        or envelope.attestation_signature != value["envelope_signature"]
        or not envelope.signature_is_valid()
        or (require_current and envelope.is_expired())
        or envelope.target_handle != value["program_handle"]
        or envelope.authorized_origins != [value["target_origin"]]
    ):
        raise H1NativeScanLeadDenied("h1_scan_lead_original_envelope_unavailable")


def load_h1_scan_lead_manifest(scan_id: str) -> H1NativeScanLeadManifest:
    """Read an inert, receipt-verified manifest after native capture expiry."""

    manifest = load_h1_scan_lead_manifest_optional(scan_id)
    if manifest is None:
        raise H1NativeScanLeadDenied("h1_scan_lead_manifest_unavailable")
    return manifest


def load_h1_scan_lead_manifest_optional(
    scan_id: str,
) -> H1NativeScanLeadManifest | None:
    """Return None only when no parent manifest has ever been stored."""

    stored = _read_optional(_path(scan_id))
    if stored is None:
        return None
    value = _validate_manifest(stored)
    if value["scan_id"] != scan_id:
        raise H1NativeScanLeadDenied("h1_scan_lead_scan_mismatch")
    _verified_original_envelope(value, require_current=False)
    _verified_receipt(value)
    return H1NativeScanLeadManifest(
        scan_id=scan_id, scan_target_ref=value["scan_target_ref"],
        capture_ref=value["capture_ref"],
        lead_manifest_digest=value["lead_manifest_digest"],
        leads=tuple(_lead(value, entry) for entry in value["candidates"]),
        **_version_fields(value),
    )


def persist_h1_scan_lead_manifest(
    *, scan_id: str, scan_target_url: str, scan_peer_target_url: str | None = None,
    program_handle: str, review_digest: str,
    envelope_id: str, envelope_signature: str, target_origin: str,
    source_persona_id: str, peer_persona_id: str,
    source_session_id: str, peer_session_id: str, witness_receipt_id: str,
    capture: LoadedNativeOrderedCapture,
) -> H1NativeScanLeadManifest:
    if not isinstance(capture, LoadedNativeOrderedCapture):
        raise H1NativeScanLeadDenied("h1_scan_lead_capture_invalid")
    if (
        capture.target_origin != target_origin
        or capture.source_persona_id != source_persona_id
        or capture.peer_persona_id != peer_persona_id
        or capture.envelope_id != envelope_id
        or capture.envelope_signature != envelope_signature
        or capture.source_session_id != source_session_id
        or capture.peer_session_id != peer_session_id
        or canonical_origin(scan_target_url) is None
        or canonical_origin(scan_target_url).as_url() != target_origin
    ):
        raise H1NativeScanLeadDenied("h1_scan_lead_capture_binding_mismatch")
    ledger = capture.ledger()
    candidates = ledger.artifact_candidates
    if not candidates:
        raise H1NativeScanLeadDenied("h1_scan_lead_candidates_unavailable")
    fingerprint_input = {
        "mode": "h1_native_derived_artifact_capture_v1",
        "target_url": scan_target_url,
        "envelope_id": envelope_id,
        "source_persona_id": source_persona_id,
        "peer_persona_id": peer_persona_id,
        "h1_program_handle": program_handle,
        "h1_review_digest": review_digest,
        "scan_attempt_id": hashlib.sha256(
            f"h1_native_capture_scan:{scan_id}".encode("utf-8")
        ).hexdigest()[:32],
    }
    if scan_peer_target_url is not None:
        fingerprint_input["h1_peer_target_url"] = scan_peer_target_url
    if witness_receipt_id != "behavioral-" + request_fingerprint(fingerprint_input):
        raise H1NativeScanLeadDenied("h1_scan_lead_receipt_scan_mismatch")
    public_candidates = []
    for candidate in candidates:
        try:
            ledger.artifact_required_sources(candidate)
        except RehydrationDenied:
            chain_status = "ambiguous"
        else:
            chain_status = "bound"
        public_candidates.append({
            "candidate_id": candidate.candidate_id,
            "shape_ref": h1_operation_shape_ref(candidate),
            "chain_status": chain_status,
        })
    payload = {
        "schema_version": 1, "scan_id": scan_id,
        "scan_target_ref": stable_hash("h1_scan_target", scan_target_url),
        "program_handle": program_handle, "review_digest": review_digest,
        "envelope_id": envelope_id, "envelope_signature": envelope_signature,
        "target_origin": target_origin, "source_persona_id": source_persona_id,
        "peer_persona_id": peer_persona_id, "source_session_id": source_session_id,
        "peer_session_id": peer_session_id,
        "witness_receipt_id": witness_receipt_id, "capture_ref": capture.capture_ref,
        "candidates": public_candidates,
    }
    payload["lead_manifest_digest"] = _digest(payload)
    _validate_manifest(payload)
    _verified_receipt(payload)
    _write_once(_path(scan_id), payload)
    return H1NativeScanLeadManifest(
        scan_id=scan_id, scan_target_ref=payload["scan_target_ref"],
        capture_ref=capture.capture_ref,
        lead_manifest_digest=payload["lead_manifest_digest"],
        leads=tuple(_lead(payload, entry) for entry in payload["candidates"]),
    )


def persist_h1_initial_scan_lead_manifest(
    *, scan_id: str, scan_target_url: str, program_handle: str, review_digest: str,
    envelope_id: str, envelope_signature: str, target_origin: str,
    source_persona_id: str, peer_persona_id: str,
    source_session_id: str, peer_session_id: str, witness_receipt_id: str,
    capture: LoadedNativeOrderedCapture, original_witness_receipt_id: str,
    original_envelope_id: str, original_envelope_signature: str,
    original_capture_ref: str, original_lineage_digest: str,
    cleanup_obligation_ref: str, scan_peer_target_url: str | None = None,
) -> H1NativeScanLeadManifest:
    """Publish one guided lead without rewriting its original empty witness."""

    if not isinstance(capture, LoadedNativeOrderedCapture):
        raise H1NativeScanLeadDenied("h1_scan_lead_capture_invalid")
    if (capture.target_origin != target_origin
            or capture.source_persona_id != source_persona_id
            or capture.peer_persona_id != peer_persona_id
            or capture.envelope_id != envelope_id
            or capture.envelope_signature != envelope_signature
            or capture.source_session_id != source_session_id
            or capture.peer_session_id != peer_session_id
            or canonical_origin(scan_target_url) is None
            or canonical_origin(scan_target_url).as_url() != target_origin):
        raise H1NativeScanLeadDenied("h1_scan_lead_capture_binding_mismatch")
    ledger = capture.ledger()
    if len(ledger.artifact_candidates) != 1:
        raise H1NativeScanLeadDenied("h1_scan_initial_unique_candidate_required")
    candidate = ledger.artifact_candidates[0]
    try:
        ledger.artifact_required_sources(candidate)
    except RehydrationDenied as exc:
        raise H1NativeScanLeadDenied("h1_scan_initial_complete_candidate_required") from exc
    fingerprint_input = {
        "mode": "h1_native_derived_artifact_capture_v1", "target_url": scan_target_url,
        "envelope_id": original_envelope_id, "source_persona_id": source_persona_id,
        "peer_persona_id": peer_persona_id, "h1_program_handle": program_handle,
        "h1_review_digest": review_digest,
        "scan_attempt_id": hashlib.sha256(
            f"h1_native_capture_scan:{scan_id}".encode("utf-8")
        ).hexdigest()[:32],
    }
    if scan_peer_target_url is not None:
        fingerprint_input["h1_peer_target_url"] = scan_peer_target_url
    if original_witness_receipt_id != "behavioral-" + request_fingerprint(fingerprint_input):
        raise H1NativeScanLeadDenied("h1_scan_lead_receipt_scan_mismatch")
    payload = {
        "schema_version": 2, "scan_id": scan_id,
        "scan_target_ref": stable_hash("h1_scan_target", scan_target_url),
        "program_handle": program_handle, "review_digest": review_digest,
        "envelope_id": envelope_id, "envelope_signature": envelope_signature,
        "target_origin": target_origin, "source_persona_id": source_persona_id,
        "peer_persona_id": peer_persona_id, "source_session_id": source_session_id,
        "peer_session_id": peer_session_id, "witness_receipt_id": witness_receipt_id,
        "capture_ref": capture.capture_ref, "candidates": [{
            "candidate_id": candidate.candidate_id, "shape_ref": h1_operation_shape_ref(candidate),
            "chain_status": "bound",
        }],
        "original_witness_receipt_id": original_witness_receipt_id,
        "original_envelope_id": original_envelope_id,
        "original_envelope_signature": original_envelope_signature,
        "original_capture_ref": original_capture_ref,
        "original_lineage_digest": original_lineage_digest,
        "cleanup_obligation_ref": cleanup_obligation_ref,
    }
    payload["lead_manifest_digest"] = _digest(payload)
    _validate_manifest(payload)
    _verified_original_envelope(payload, require_current=True)
    _verified_receipt(payload)
    _write_once(_path(scan_id), payload)
    return load_h1_scan_lead_manifest(scan_id)


def load_h1_scan_lead(
    *, scan_id: str, capture_ref: str, candidate_id: str,
    expected_program_handle: str, expected_review_digest: str,
    expected_target_origin: str, expected_source_persona_id: str,
    expected_peer_persona_id: str, expected_source_session_id: str,
    expected_peer_session_id: str,
    expected_envelope_id: str | None = None,
    expected_envelope_signature: str | None = None,
) -> H1NativeScanLead:
    value = _validate_manifest(_read(_path(scan_id)))
    expected = {
        "scan_id": scan_id, "capture_ref": capture_ref,
        "program_handle": expected_program_handle,
        "review_digest": expected_review_digest,
        "target_origin": expected_target_origin,
        "source_persona_id": expected_source_persona_id,
        "peer_persona_id": expected_peer_persona_id,
        "source_session_id": expected_source_session_id,
        "peer_session_id": expected_peer_session_id,
    }
    if any(value[key] != item for key, item in expected.items()):
        raise H1NativeScanLeadDenied("h1_scan_lead_binding_mismatch")
    if (
        (expected_envelope_id is not None and value["envelope_id"] != expected_envelope_id)
        or (expected_envelope_signature is not None
            and value["envelope_signature"] != expected_envelope_signature)
    ):
        raise H1NativeScanLeadDenied("h1_scan_lead_envelope_mismatch")
    _verified_original_envelope(value, require_current=True)
    entry = next((entry for entry in value["candidates"] if entry["candidate_id"] == candidate_id), None)
    if entry is None or entry["chain_status"] != "bound":
        raise H1NativeScanLeadDenied("h1_scan_lead_candidate_unavailable")
    _verified_receipt(value)
    return _lead(value, entry)


def _guided_path(lead: H1NativeScanLead, capture_role: str) -> Path:
    if capture_role not in _ROLES:
        raise H1NativeScanLeadDenied("h1_guided_completion_role_invalid")
    return _path(lead.scan_id, role=capture_role, capture_ref=lead.capture_ref,
                 candidate_id=lead.candidate_id)


def _recheck_lead(lead: H1NativeScanLead) -> None:
    current = load_h1_scan_lead(
        scan_id=lead.scan_id, capture_ref=lead.capture_ref,
        candidate_id=lead.candidate_id, expected_program_handle=lead.program_handle,
        expected_review_digest=lead.review_digest,
        expected_envelope_id=lead.envelope_id,
        expected_envelope_signature=lead.envelope_signature,
        expected_target_origin=lead.target_origin,
        expected_source_persona_id=lead.source_persona_id,
        expected_peer_persona_id=lead.peer_persona_id,
        expected_source_session_id=lead.source_session_id,
        expected_peer_session_id=lead.peer_session_id,
    )
    if current != lead:
        raise H1NativeScanLeadDenied("h1_scan_lead_changed")


def _recheck_lead_historical(lead: H1NativeScanLead) -> None:
    manifest = load_h1_scan_lead_manifest(lead.scan_id)
    if lead not in manifest.leads:
        raise H1NativeScanLeadDenied("h1_scan_lead_changed")


def bind_guided_completion(
    *, lead: H1NativeScanLead, capture_role: str,
    guided_capture: LoadedNativeOrderedCapture, guided_candidate_id: str,
) -> H1GuidedCompletion:
    _recheck_lead(lead)
    if (
        not isinstance(guided_capture, LoadedNativeOrderedCapture)
        or guided_capture.target_origin != lead.target_origin
        or guided_capture.source_persona_id != lead.source_persona_id
        or guided_capture.peer_persona_id != lead.peer_persona_id
        or not isinstance(guided_capture.envelope_id, str)
        or _HEX32.fullmatch(guided_capture.envelope_id) is None
        or not isinstance(guided_capture.envelope_signature, str)
        or _HEX64.fullmatch(guided_capture.envelope_signature) is None
        or guided_capture.source_session_id != lead.source_session_id
        or guided_capture.peer_session_id != lead.peer_session_id
    ):
        raise H1NativeScanLeadDenied("h1_guided_completion_capture_mismatch")
    candidate = guided_capture.select_candidate(guided_candidate_id)
    shape_ref = h1_operation_shape_ref(candidate)
    if shape_ref != lead.shape_ref:
        raise H1NativeScanLeadDenied("h1_guided_completion_shape_mismatch")
    from core.foundry.authorization import get_envelope

    envelope = get_envelope(guided_capture.envelope_id)
    if (
        envelope is None
        or envelope.attestation_signature != guided_capture.envelope_signature
        or not envelope.signature_is_valid() or envelope.is_expired()
        or envelope.target_handle != lead.program_handle
        or envelope.authorized_origins != [lead.target_origin]
    ):
        raise H1NativeScanLeadDenied("h1_guided_completion_envelope_unavailable")
    payload = {
        "schema_version": 1, "parent_manifest_digest": lead.lead_manifest_digest,
        "scan_id": lead.scan_id, "parent_capture_ref": lead.capture_ref,
        "parent_candidate_id": lead.candidate_id, "capture_role": capture_role,
        "guided_capture_ref": guided_capture.capture_ref,
        "guided_candidate_id": guided_candidate_id, "shape_ref": shape_ref,
        "guided_envelope_id": guided_capture.envelope_id,
        "guided_envelope_signature": guided_capture.envelope_signature,
    }
    payload["completion_digest"] = _digest(payload)
    _write_once(_guided_path(lead, capture_role), payload)
    return H1GuidedCompletion(
        "h1_guided_completion:" + payload["completion_digest"],
        lead.lead_manifest_digest, capture_role,
        guided_capture.capture_ref, guided_candidate_id, shape_ref,
        guided_capture.envelope_id, guided_capture.envelope_signature,
    )


def load_guided_completion(
    *, lead: H1NativeScanLead, capture_role: str,
) -> H1GuidedCompletion:
    """Load a completion while both signed envelopes remain current."""

    return _load_guided_completion(
        lead=lead, capture_role=capture_role, require_current=True,
    )


def load_guided_completion_historical(
    *, lead: H1NativeScanLead, capture_role: str,
) -> H1GuidedCompletion:
    """Verify a spent completion without renewing expired execution authority."""

    return _load_guided_completion(
        lead=lead, capture_role=capture_role, require_current=False,
    )


def _load_guided_completion(
    *, lead: H1NativeScanLead, capture_role: str, require_current: bool,
) -> H1GuidedCompletion:
    if require_current:
        _recheck_lead(lead)
    else:
        _recheck_lead_historical(lead)
    payload = _read(_guided_path(lead, capture_role))
    if (
        set(payload) != {
            "schema_version", "parent_manifest_digest", "scan_id",
            "parent_capture_ref", "parent_candidate_id", "capture_role",
            "guided_capture_ref", "guided_candidate_id", "shape_ref",
            "guided_envelope_id", "guided_envelope_signature", "completion_digest",
        }
        or payload["schema_version"] != 1
        or payload["parent_manifest_digest"] != lead.lead_manifest_digest
        or payload["scan_id"] != lead.scan_id
        or payload["parent_capture_ref"] != lead.capture_ref
        or payload["parent_candidate_id"] != lead.candidate_id
        or payload["capture_role"] != capture_role
        or payload["shape_ref"] != lead.shape_ref
        or not isinstance(payload["completion_digest"], str)
        or payload["completion_digest"] != _digest({key: item for key, item in payload.items() if key != "completion_digest"})
    ):
        raise H1NativeScanLeadDenied("h1_guided_completion_binding_mismatch")
    _field(payload["guided_capture_ref"], _CAPTURE_REF, "guided_capture_ref")
    _field(payload["guided_candidate_id"], _CANDIDATE_ID, "guided_candidate_id")
    _field(payload["guided_envelope_id"], _HEX32, "guided_envelope_id")
    _field(payload["guided_envelope_signature"], _HEX64, "guided_envelope_signature")
    from core.foundry.authorization import get_envelope

    envelope = get_envelope(payload["guided_envelope_id"])
    if (
        envelope is None or envelope.attestation_signature != payload["guided_envelope_signature"]
        or not envelope.signature_is_valid()
        or (require_current and envelope.is_expired())
        or envelope.target_handle != lead.program_handle
        or envelope.authorized_origins != [lead.target_origin]
    ):
        raise H1NativeScanLeadDenied("h1_guided_completion_envelope_unavailable")
    return H1GuidedCompletion(
        "h1_guided_completion:" + payload["completion_digest"],
        lead.lead_manifest_digest, capture_role,
        payload["guided_capture_ref"], payload["guided_candidate_id"], payload["shape_ref"],
        payload["guided_envelope_id"], payload["guided_envelope_signature"],
    )
