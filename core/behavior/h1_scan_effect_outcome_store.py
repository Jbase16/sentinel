"""Inert, durable outcome of one scan-bound H1 derived-artifact experiment.

Only a completed, cleanup-verified effect receipt can become a report status.
This store carries references and hashes, never native records or artifact values.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import fcntl
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from core.base.private_storage import private_directory, private_file

from .h1_scan_profile_binding import H1ScanProfileBinding
from .native_scan_lead_store import (
    H1NativeScanLead, load_h1_scan_lead_manifest,
)
from .normalize import stable_hash
from .receipts import BehavioralReceiptStore, COMPLETED, ReceiptStoreError


_HEX64 = re.compile(r"[0-9a-f]{64}\Z")
_RECEIPT = re.compile(r"behavioral-[0-9a-f]{64}\Z")
_PROFILE = re.compile(r"derived_experiment_profile:[0-9a-f]{64}\Z")
_CAPTURE = re.compile(r"native_ordered_capture:[0-9a-f]{64}\Z")
_CANDIDATE = re.compile(r"artifact_lineage_candidate:[0-9a-f]{64}\Z")
_PHASE = re.compile(r"derived_artifact_phase_evidence:[0-9a-f]{64}\Z")
_RECEIPT_DIGEST = re.compile(r"h1_scan_effect_receipt:[0-9a-f]{64}\Z")
_OUTCOME_REF = re.compile(r"h1_scan_effect_outcome:[0-9a-f]{64}\Z")
_VERDICTS = frozenset({"secure_revocation_honored", "vulnerable_stale_artifact_effect"})
_MAX_BYTES = 8192


class H1ScanEffectOutcomeDenied(ValueError):
    """The spent effect receipt cannot be bound to this original scan lead."""


@dataclass(frozen=True)
class H1ScanEffectOutcome:
    outcome_ref: str
    scan_id: str
    parent_candidate_id: str
    lead_manifest_digest: str
    profile_ref: str
    profile_binding_digest: str
    fresh_capture_ref: str
    fresh_candidate_id: str
    effect_receipt_id: str
    effect_receipt_digest: str
    verdict: str
    cleanup_verified: bool
    cleanup_evidence_ref: str


def _matches(value: Any, pattern: re.Pattern[str]) -> bool:
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def _root() -> Path:
    data_dir = os.environ.get("SENTINEL_DATA_DIR")
    base = Path(data_dir) if data_dir else Path.home() / ".sentinelforge"
    return base / "h1_native_scan_effect_outcomes"


def _path(lead: H1NativeScanLead) -> Path:
    if not isinstance(lead, H1NativeScanLead):
        raise H1ScanEffectOutcomeDenied("h1_scan_effect_lead_invalid")
    key = hashlib.sha256(
        f"{lead.scan_id}:{lead.candidate_id}".encode("utf-8")
    ).hexdigest()
    return _root() / f"{key}.json"


def _digest(value: dict[str, Any]) -> str:
    return hashlib.sha256(json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
    ).encode("ascii")).hexdigest()


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    value: dict[str, Any] = {}
    for key, item in pairs:
        if key in value:
            raise H1ScanEffectOutcomeDenied("h1_scan_effect_duplicate_key")
        value[key] = item
    return value


def _read(path: Path) -> dict[str, Any] | None:
    try:
        path.parent.lstat()
    except FileNotFoundError:
        return None
    try:
        private_directory(path.parent)
        descriptor = private_file(path, flags=os.O_RDONLY)
        with os.fdopen(descriptor, "rb") as source:
            raw = source.read(_MAX_BYTES + 1)
        if len(raw) > _MAX_BYTES:
            raise H1ScanEffectOutcomeDenied("h1_scan_effect_record_too_large")
        value = json.loads(raw, object_pairs_hook=_no_duplicate_keys)
    except FileNotFoundError:
        return None
    except (OSError, UnicodeError, ValueError) as exc:
        raise H1ScanEffectOutcomeDenied("h1_scan_effect_storage_unavailable") from exc
    if not isinstance(value, dict):
        raise H1ScanEffectOutcomeDenied("h1_scan_effect_record_invalid")
    return value


def _write_once(path: Path, value: dict[str, Any]) -> None:
    raw = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    if len(raw) > _MAX_BYTES:
        raise H1ScanEffectOutcomeDenied("h1_scan_effect_record_too_large")
    temporary: Path | None = None
    try:
        private_directory(path.parent, parents=True)
        lock_descriptor = private_file(path.parent / ".effect.lock")
        try:
            fcntl.flock(lock_descriptor, fcntl.LOCK_EX)
            temporary = path.parent / f".effect-{secrets.token_hex(16)}.tmp"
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
                raise H1ScanEffectOutcomeDenied("h1_scan_effect_already_bound")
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
    except H1ScanEffectOutcomeDenied:
        raise
    except OSError as exc:
        raise H1ScanEffectOutcomeDenied("h1_scan_effect_storage_unsafe") from exc


def _verified_lead(lead: H1NativeScanLead) -> None:
    manifest = load_h1_scan_lead_manifest(lead.scan_id)
    if lead not in manifest.leads or lead.lead_manifest_digest != manifest.lead_manifest_digest:
        raise H1ScanEffectOutcomeDenied("h1_scan_effect_parent_lead_changed")


def _verified_effect_receipt(
    *, lead: H1NativeScanLead, fresh_capture_ref: str,
    fresh_candidate_id: str, receipt_id: str,
) -> tuple[str, str, str]:
    if not _matches(receipt_id, _RECEIPT):
        raise H1ScanEffectOutcomeDenied("h1_scan_effect_receipt_id_invalid")
    try:
        receipt = BehavioralReceiptStore().load(receipt_id.removeprefix("behavioral-"))
    except (OSError, ReceiptStoreError) as exc:
        raise H1ScanEffectOutcomeDenied("h1_scan_effect_receipt_unavailable") from exc
    if (
        receipt is None or receipt.receipt_id != receipt_id
        or receipt.state != COMPLETED or not isinstance(receipt.outcome, dict)
    ):
        raise H1ScanEffectOutcomeDenied("h1_scan_effect_receipt_incomplete")
    outcome = receipt.outcome
    native = outcome.get("native_binding")
    independent = outcome.get("independent_evidence")
    phase = outcome.get("phase_evidence")
    verdict = outcome.get("verdict")
    if (
        outcome.get("kind") != "derived_artifact_experiment"
        or outcome.get("status") != "completed"
        or verdict not in _VERDICTS
        or outcome.get("cleanup_verified") is not True
        or outcome.get("orphaned_owned_state_possible") is not False
        or outcome.get("cleanup_attention_required") is not False
        or outcome.get("finding_authority") is not False
        or outcome.get("promotion_authority") is not False
        or not isinstance(native, dict)
        or native.get("capture_ref") != fresh_capture_ref
        or native.get("source_persona_ref") != stable_hash("world", lead.source_persona_id)
        or native.get("peer_persona_ref") != stable_hash("world", lead.peer_persona_id)
        or native.get("source_session_ref") != stable_hash("native_session", lead.source_session_id)
        or native.get("peer_session_ref") != stable_hash("native_session", lead.peer_session_id)
        or not isinstance(phase, dict)
        or not _matches(phase.get("evidence_ref"), _PHASE)
        or not isinstance(independent, dict)
        or independent.get("receipt_id") != receipt_id
        or independent.get("capture_ref") != fresh_capture_ref
        or independent.get("candidate_id") != fresh_candidate_id
        or independent.get("verdict") != verdict
        or independent.get("cleanup_verified") is not True
        or independent.get("phase_evidence_ref") != phase["evidence_ref"]
    ):
        raise H1ScanEffectOutcomeDenied("h1_scan_effect_receipt_binding_mismatch")
    receipt_digest = stable_hash("h1_scan_effect_receipt", receipt.to_dict())
    return verdict, phase["evidence_ref"], receipt_digest


def _payload(
    *, lead: H1NativeScanLead, profile_binding: H1ScanProfileBinding,
    effect_receipt_id: str, verdict: str, cleanup_verified: bool,
) -> dict[str, Any]:
    if (
        not isinstance(profile_binding, H1ScanProfileBinding)
        or profile_binding.scan_id != lead.scan_id
        or profile_binding.parent_manifest_digest != lead.lead_manifest_digest
        or not _matches(profile_binding.profile_ref, _PROFILE)
        or not _matches(profile_binding.binding_digest, _HEX64)
        or not _matches(profile_binding.fresh_capture_ref, _CAPTURE)
        or not _matches(profile_binding.fresh_candidate_id, _CANDIDATE)
    ):
        raise H1ScanEffectOutcomeDenied("h1_scan_effect_profile_binding_mismatch")
    stored_verdict, cleanup_ref, receipt_digest = _verified_effect_receipt(
        lead=lead, fresh_capture_ref=profile_binding.fresh_capture_ref,
        fresh_candidate_id=profile_binding.fresh_candidate_id,
        receipt_id=effect_receipt_id,
    )
    if verdict != stored_verdict or cleanup_verified is not True:
        raise H1ScanEffectOutcomeDenied("h1_scan_effect_result_mismatch")
    value = {
        "schema_version": 1,
        "scan_id": lead.scan_id,
        "parent_capture_ref": lead.capture_ref,
        "parent_candidate_id": lead.candidate_id,
        "lead_manifest_digest": lead.lead_manifest_digest,
        "profile_ref": profile_binding.profile_ref,
        "profile_binding_digest": profile_binding.binding_digest,
        "fresh_capture_ref": profile_binding.fresh_capture_ref,
        "fresh_candidate_id": profile_binding.fresh_candidate_id,
        "effect_receipt_id": effect_receipt_id,
        "effect_receipt_digest": receipt_digest,
        "verdict": verdict,
        "cleanup_verified": True,
        "cleanup_evidence_ref": cleanup_ref,
    }
    value["outcome_ref"] = stable_hash("h1_scan_effect_outcome", value)
    return value


def _validated(value: dict[str, Any], *, lead: H1NativeScanLead) -> H1ScanEffectOutcome:
    fields = {
        "schema_version", "scan_id", "parent_capture_ref", "parent_candidate_id",
        "lead_manifest_digest", "profile_ref", "profile_binding_digest",
        "fresh_capture_ref", "fresh_candidate_id", "effect_receipt_id",
        "effect_receipt_digest", "verdict", "cleanup_verified",
        "cleanup_evidence_ref", "outcome_ref",
    }
    if set(value) != fields or value["schema_version"] != 1:
        raise H1ScanEffectOutcomeDenied("h1_scan_effect_record_invalid")
    if (
        value["scan_id"] != lead.scan_id
        or value["parent_capture_ref"] != lead.capture_ref
        or value["parent_candidate_id"] != lead.candidate_id
        or value["lead_manifest_digest"] != lead.lead_manifest_digest
        or not _matches(value["profile_ref"], _PROFILE)
        or not _matches(value["profile_binding_digest"], _HEX64)
        or not _matches(value["fresh_capture_ref"], _CAPTURE)
        or not _matches(value["fresh_candidate_id"], _CANDIDATE)
        or not _matches(value["effect_receipt_id"], _RECEIPT)
        or not _matches(value["effect_receipt_digest"], _RECEIPT_DIGEST)
        or value["verdict"] not in _VERDICTS
        or value["cleanup_verified"] is not True
        or not _matches(value["cleanup_evidence_ref"], _PHASE)
        or not _matches(value["outcome_ref"], _OUTCOME_REF)
        or value["outcome_ref"] != stable_hash(
            "h1_scan_effect_outcome",
            {key: item for key, item in value.items() if key != "outcome_ref"},
        )
    ):
        raise H1ScanEffectOutcomeDenied("h1_scan_effect_record_binding_mismatch")
    verdict, cleanup_ref, receipt_digest = _verified_effect_receipt(
        lead=lead, fresh_capture_ref=value["fresh_capture_ref"],
        fresh_candidate_id=value["fresh_candidate_id"],
        receipt_id=value["effect_receipt_id"],
    )
    if (
        verdict != value["verdict"] or cleanup_ref != value["cleanup_evidence_ref"]
        or receipt_digest != value["effect_receipt_digest"]
    ):
        raise H1ScanEffectOutcomeDenied("h1_scan_effect_receipt_changed")
    return H1ScanEffectOutcome(**{key: value[key] for key in H1ScanEffectOutcome.__dataclass_fields__})


def bind_h1_scan_effect_outcome(
    *, lead: H1NativeScanLead, profile_binding: H1ScanProfileBinding,
    effect_receipt_id: str, verdict: str, cleanup_verified: bool,
) -> H1ScanEffectOutcome:
    """Bind a spent, independently evidenced receipt once; exact retry is inert."""

    _verified_lead(lead)
    value = _payload(
        lead=lead, profile_binding=profile_binding,
        effect_receipt_id=effect_receipt_id, verdict=verdict,
        cleanup_verified=cleanup_verified,
    )
    path = _path(lead)
    try:
        _write_once(path, value)
    except H1ScanEffectOutcomeDenied as exc:
        if str(exc) != "h1_scan_effect_already_bound":
            raise
        existing = _read(path)
        if existing != value:
            raise H1ScanEffectOutcomeDenied("h1_scan_effect_conflicting_receipt") from exc
    return _validated(value, lead=lead)


def load_h1_scan_effect_outcome(
    *, lead: H1NativeScanLead,
) -> H1ScanEffectOutcome | None:
    """Read a historical outcome without restoring any execution authority."""

    _verified_lead(lead)
    value = _read(_path(lead))
    return _validated(value, lead=lead) if value is not None else None
