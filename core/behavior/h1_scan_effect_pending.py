"""Durable, content-free intent for one scan-bound H1 effect receipt.

The intent is written before target traffic. Reconciliation only reads a spent
receipt and binds its inert outcome; it cannot run an experiment or promote a
finding. One original scan candidate can reserve one effect intent.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import fcntl
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from core.base.private_storage import private_directory, private_file
from core.foundry.authorization import get_envelope

from .h1_scan_effect_outcome_store import (
    H1ScanEffectOutcome, H1ScanEffectOutcomeDenied,
    bind_h1_scan_effect_outcome, load_h1_scan_effect_outcome,
)
from .h1_scan_profile_binding import (
    H1ScanProfileBinding, load_h1_scan_profile,
    load_h1_scan_profile_historical,
)
from .native_scan_lead_store import (
    H1NativeScanLead, load_h1_scan_lead_manifest,
)
from .normalize import stable_hash
from .receipts import BehavioralReceiptStore, COMPLETED, ReceiptStoreError


_RECEIPT = re.compile(r"behavioral-[0-9a-f]{64}\Z")
_PROFILE = re.compile(r"derived_experiment_profile:[0-9a-f]{64}\Z")
_CAPTURE = re.compile(r"native_ordered_capture:[0-9a-f]{64}\Z")
_CANDIDATE = re.compile(r"artifact_lineage_candidate:[0-9a-f]{64}\Z")
_COMPLETION = re.compile(r"h1_guided_completion:[0-9a-f]{64}\Z")
_EXEMPLAR_CLEANUP_PROOF = re.compile(r"h1_exemplar_cleanup_proof:[0-9a-f]{64}\Z")
_HEX32 = re.compile(r"[0-9a-f]{32}\Z")
_HEX64 = re.compile(r"[0-9a-f]{64}\Z")
_PENDING_REF = re.compile(r"h1_scan_effect_pending:[0-9a-f]{64}\Z")
_MAX_BYTES = 8192
_VERDICTS = frozenset({"secure_revocation_honored", "vulnerable_stale_artifact_effect"})


class H1ScanEffectPendingDenied(ValueError):
    """A one-shot effect intent or its spent receipt could not be reconciled."""


@dataclass(frozen=True)
class H1ScanEffectPending:
    pending_ref: str
    scan_id: str
    parent_candidate_id: str
    effect_receipt_id: str


def _matches(value: Any, pattern: re.Pattern[str]) -> bool:
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def _root() -> Path:
    data_dir = os.environ.get("SENTINEL_DATA_DIR")
    base = Path(data_dir) if data_dir else Path.home() / ".sentinelforge"
    return base / "h1_native_scan_effect_pending"


def _path(scan_id: str, candidate_id: str) -> Path:
    if not isinstance(scan_id, str) or not 1 <= len(scan_id) <= 128 or not _matches(candidate_id, _CANDIDATE):
        raise H1ScanEffectPendingDenied("h1_scan_effect_pending_identity_invalid")
    key = hashlib.sha256(f"{scan_id}:{candidate_id}".encode("utf-8")).hexdigest()
    return _root() / f"{key}.json"


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    value: dict[str, Any] = {}
    for key, item in pairs:
        if key in value:
            raise H1ScanEffectPendingDenied("h1_scan_effect_pending_duplicate_key")
        value[key] = item
    return value


def _read(path: Path) -> dict[str, Any]:
    try:
        private_directory(path.parent)
        descriptor = private_file(path, flags=os.O_RDONLY)
        with os.fdopen(descriptor, "rb") as source:
            raw = source.read(_MAX_BYTES + 1)
        if len(raw) > _MAX_BYTES:
            raise H1ScanEffectPendingDenied("h1_scan_effect_pending_too_large")
        value = json.loads(raw, object_pairs_hook=_no_duplicate_keys)
    except H1ScanEffectPendingDenied:
        raise
    except (OSError, UnicodeError, ValueError) as exc:
        raise H1ScanEffectPendingDenied("h1_scan_effect_pending_unavailable") from exc
    if not isinstance(value, dict):
        raise H1ScanEffectPendingDenied("h1_scan_effect_pending_invalid")
    return value


def _write_once(path: Path, value: dict[str, Any]) -> None:
    raw = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    if len(raw) > _MAX_BYTES:
        raise H1ScanEffectPendingDenied("h1_scan_effect_pending_too_large")
    temporary: Path | None = None
    try:
        private_directory(path.parent, parents=True)
        lock_descriptor = private_file(path.parent / ".pending.lock")
        try:
            fcntl.flock(lock_descriptor, fcntl.LOCK_EX)
            temporary = path.parent / f".pending-{secrets.token_hex(16)}.tmp"
            descriptor = private_file(
                temporary, flags=os.O_WRONLY | os.O_CREAT | os.O_EXCL,
            )
            with os.fdopen(descriptor, "wb") as output:
                output.write(raw)
                output.flush()
                os.fsync(output.fileno())
            try:
                path.lstat()
            except FileNotFoundError:
                pass
            else:
                raise H1ScanEffectPendingDenied("h1_scan_effect_pending_replayed")
            os.replace(temporary, path)
            temporary = None
            directory = os.open(
                path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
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
    except H1ScanEffectPendingDenied:
        raise
    except OSError as exc:
        raise H1ScanEffectPendingDenied("h1_scan_effect_pending_storage_unsafe") from exc


def _material(
    *, lead: H1NativeScanLead, profile_binding: H1ScanProfileBinding,
    effect_receipt_id: str,
) -> dict[str, Any]:
    secure_binding = (
        profile_binding.schema_version == 1
        and profile_binding.exemplar_kind == "secure_exemplar"
        and profile_binding.exemplar_completion_ref is None
        and profile_binding.exemplar_cleanup_proof_ref is None
        and _matches(profile_binding.secure_completion_ref, _COMPLETION)
        and profile_binding.secure_completion_ref != profile_binding.fresh_completion_ref
    ) if isinstance(profile_binding, H1ScanProfileBinding) else False
    vulnerable_binding = (
        profile_binding.schema_version == 2
        and profile_binding.exemplar_kind == "vulnerable_exemplar"
        and profile_binding.secure_completion_ref == ""
        and _matches(profile_binding.exemplar_completion_ref, _COMPLETION)
        and _matches(profile_binding.exemplar_cleanup_proof_ref, _EXEMPLAR_CLEANUP_PROOF)
        and profile_binding.exemplar_completion_ref != profile_binding.fresh_completion_ref
    ) if isinstance(profile_binding, H1ScanProfileBinding) else False
    if (
        not isinstance(lead, H1NativeScanLead)
        or not isinstance(profile_binding, H1ScanProfileBinding)
        or not _matches(effect_receipt_id, _RECEIPT)
        or profile_binding.scan_id != lead.scan_id
        or profile_binding.parent_manifest_digest != lead.lead_manifest_digest
        or not _matches(profile_binding.profile_ref, _PROFILE)
        or not (secure_binding or vulnerable_binding)
        or not _matches(profile_binding.fresh_completion_ref, _COMPLETION)
        or not _matches(profile_binding.fresh_capture_ref, _CAPTURE)
        or not _matches(profile_binding.fresh_candidate_id, _CANDIDATE)
        or not _matches(profile_binding.reviewed_envelope_id, _HEX32)
        or not _matches(profile_binding.reviewed_envelope_signature, _HEX64)
        or not _matches(profile_binding.binding_digest, _HEX64)
    ):
        raise H1ScanEffectPendingDenied("h1_scan_effect_pending_input_invalid")
    serialized_profile = asdict(profile_binding)
    if secure_binding:
        for name in (
            "schema_version", "exemplar_kind", "exemplar_completion_ref",
            "exemplar_cleanup_proof_ref",
        ):
            serialized_profile.pop(name)
    return {
        "schema_version": 1,
        "scan_id": lead.scan_id,
        "parent_capture_ref": lead.capture_ref,
        "parent_candidate_id": lead.candidate_id,
        "parent_manifest_digest": lead.lead_manifest_digest,
        "lead_ref": stable_hash("h1_scan_effect_pending_lead", asdict(lead)),
        "profile_binding": serialized_profile,
        "effect_receipt_id": effect_receipt_id,
    }


def _validated(value: dict[str, Any], *, path: Path) -> tuple[H1NativeScanLead, H1ScanProfileBinding]:
    profile_value = value.get("profile_binding")
    profile_fields = set(H1ScanProfileBinding.__dataclass_fields__)
    legacy_fields = profile_fields - {
        "schema_version", "exemplar_kind", "exemplar_completion_ref",
        "exemplar_cleanup_proof_ref",
    }
    if (
        set(value) != {
            "schema_version", "scan_id", "parent_capture_ref", "parent_candidate_id",
            "parent_manifest_digest", "lead_ref", "profile_binding",
            "effect_receipt_id", "pending_ref",
        }
        or value["schema_version"] != 1
        or not _matches(value["effect_receipt_id"], _RECEIPT)
        or not _matches(value["pending_ref"], _PENDING_REF)
        or not isinstance(profile_value, dict)
        or set(profile_value) not in (legacy_fields, profile_fields)
    ):
        raise H1ScanEffectPendingDenied("h1_scan_effect_pending_invalid")
    if value["pending_ref"] != stable_hash(
        "h1_scan_effect_pending", {key: item for key, item in value.items() if key != "pending_ref"},
    ):
        raise H1ScanEffectPendingDenied("h1_scan_effect_pending_changed")
    try:
        manifest = load_h1_scan_lead_manifest(value["scan_id"])
        matches = [item for item in manifest.leads if item.candidate_id == value["parent_candidate_id"]]
        if len(matches) != 1:
            raise H1ScanEffectPendingDenied("h1_scan_effect_pending_lead_changed")
        lead = matches[0]
        profile = H1ScanProfileBinding(**value["profile_binding"])
        expected = _material(
            lead=lead, profile_binding=profile,
            effect_receipt_id=value["effect_receipt_id"],
        )
        if path != _path(lead.scan_id, lead.candidate_id) or expected != {
            key: item for key, item in value.items() if key != "pending_ref"
        }:
            raise H1ScanEffectPendingDenied("h1_scan_effect_pending_binding_changed")
        reviewed = get_envelope(profile.reviewed_envelope_id)
        if (
            reviewed is None
            or reviewed.attestation_signature != profile.reviewed_envelope_signature
            or not reviewed.signature_is_valid()
            or reviewed.authorized_origins != [lead.target_origin]
            or reviewed.target_handle != lead.program_handle
        ):
            raise H1ScanEffectPendingDenied("h1_scan_effect_pending_review_changed")
        historical_profile = load_h1_scan_profile_historical(
            lead=lead, profile_ref=profile.profile_ref,
            reviewed_envelope_id=profile.reviewed_envelope_id,
            reviewed_envelope_signature=profile.reviewed_envelope_signature,
        )
        if historical_profile != profile:
            raise H1ScanEffectPendingDenied("h1_scan_effect_pending_profile_changed")
        return lead, profile
    except H1ScanEffectPendingDenied:
        raise
    except (OSError, TypeError, ValueError, KeyError) as exc:
        raise H1ScanEffectPendingDenied("h1_scan_effect_pending_binding_unavailable") from exc


def reserve_h1_scan_effect_pending(
    *, lead: H1NativeScanLead, profile_binding: H1ScanProfileBinding,
    effect_receipt_id: str,
) -> H1ScanEffectPending:
    """Reserve the exact candidate/receipt before the first effect request."""

    material = _material(
        lead=lead, profile_binding=profile_binding,
        effect_receipt_id=effect_receipt_id,
    )
    current = load_h1_scan_profile(
        lead=lead, profile_ref=profile_binding.profile_ref,
        reviewed_envelope_id=profile_binding.reviewed_envelope_id,
        reviewed_envelope_signature=profile_binding.reviewed_envelope_signature,
    )
    if current != profile_binding:
        raise H1ScanEffectPendingDenied("h1_scan_effect_pending_profile_changed")
    if load_h1_scan_effect_outcome(lead=lead) is not None:
        raise H1ScanEffectPendingDenied("h1_scan_effect_pending_already_completed")
    try:
        existing_receipt = BehavioralReceiptStore().load(
            effect_receipt_id.removeprefix("behavioral-")
        )
    except (OSError, ReceiptStoreError) as exc:
        raise H1ScanEffectPendingDenied(
            "h1_scan_effect_pending_receipt_unavailable"
        ) from exc
    if existing_receipt is not None:
        raise H1ScanEffectPendingDenied("h1_scan_effect_pending_receipt_already_spent")
    value = {**material, "pending_ref": stable_hash("h1_scan_effect_pending", material)}
    _write_once(_path(lead.scan_id, lead.candidate_id), value)
    return H1ScanEffectPending(
        pending_ref=value["pending_ref"], scan_id=lead.scan_id,
        parent_candidate_id=lead.candidate_id, effect_receipt_id=effect_receipt_id,
    )


def reconcile_pending(receipt_id: str) -> H1ScanEffectOutcome:
    """Bind a completed effect to its scan after restart, with no target I/O."""

    if not _matches(receipt_id, _RECEIPT):
        raise H1ScanEffectPendingDenied("h1_scan_effect_pending_receipt_invalid")
    root = _root()
    if not root.exists():
        raise H1ScanEffectPendingDenied("h1_scan_effect_pending_unavailable")
    try:
        private_directory(root)
        paths = tuple(root.glob("*.json"))
    except OSError as exc:
        raise H1ScanEffectPendingDenied("h1_scan_effect_pending_storage_unsafe") from exc
    found: tuple[H1NativeScanLead, H1ScanProfileBinding] | None = None
    for path in paths:
        value = _read(path)
        if value.get("effect_receipt_id") != receipt_id:
            continue
        if found is not None:
            raise H1ScanEffectPendingDenied("h1_scan_effect_pending_ambiguous")
        found = _validated(value, path=path)
    if found is None:
        raise H1ScanEffectPendingDenied("h1_scan_effect_pending_unavailable")
    lead, profile = found
    try:
        receipt = BehavioralReceiptStore().load(receipt_id.removeprefix("behavioral-"))
    except (OSError, ReceiptStoreError) as exc:
        raise H1ScanEffectPendingDenied("h1_scan_effect_pending_receipt_unavailable") from exc
    if (
        receipt is None or receipt.receipt_id != receipt_id
        or receipt.state != COMPLETED or not isinstance(receipt.outcome, dict)
        or receipt.outcome.get("verdict") not in _VERDICTS
    ):
        raise H1ScanEffectPendingDenied("h1_scan_effect_pending_receipt_incomplete")
    try:
        return bind_h1_scan_effect_outcome(
            lead=lead, profile_binding=profile,
            effect_receipt_id=receipt_id, verdict=receipt.outcome["verdict"],
            cleanup_verified=True,
        )
    except H1ScanEffectOutcomeDenied as exc:
        raise H1ScanEffectPendingDenied("h1_scan_effect_pending_receipt_invalid") from exc


__all__ = [
    "H1ScanEffectPending", "H1ScanEffectPendingDenied",
    "reserve_h1_scan_effect_pending", "reconcile_pending",
]
