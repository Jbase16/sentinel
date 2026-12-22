"""Private, content-free binding of a reviewed H1 profile to a scan lead.

This is lineage, not experiment authority. The separate reviewed envelope,
native capture, scope, budget, receipt, and promotion checks still apply.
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
from core.data.h1_owned_cleanup_obligations import H1_OWNED_CLEANUP_OBLIGATIONS
from core.foundry.authorization import get_envelope

from .native_scan_lead_store import (
    H1GuidedCompletion,
    H1NativeScanLead,
    load_guided_completion,
    load_guided_completion_historical,
    load_h1_scan_lead,
    load_h1_scan_lead_manifest,
)


_PROFILE_REF = re.compile(r"derived_experiment_profile:[0-9a-f]{64}\Z")
_HEX32 = re.compile(r"[0-9a-f]{32}\Z")
_HEX64 = re.compile(r"[0-9a-f]{64}\Z")
_COMPLETION_REF = re.compile(r"h1_guided_completion:[0-9a-f]{64}\Z")
_CAPTURE_REF = re.compile(r"native_ordered_capture:[0-9a-f]{64}\Z")
_CANDIDATE_ID = re.compile(r"artifact_lineage_candidate:[0-9a-f]{64}\Z")
_EXEMPLAR_CLEANUP_PROOF = re.compile(r"h1_exemplar_cleanup_proof:[0-9a-f]{64}\Z")
_MAX_BYTES = 8192
_SECURE_KIND = "secure_exemplar"
_VULNERABLE_KIND = "vulnerable_exemplar"


class H1ScanProfileBindingDenied(ValueError):
    """The reviewed profile's scan lineage is unavailable or changed."""


@dataclass(frozen=True)
class H1ScanProfileBinding:
    scan_id: str
    parent_manifest_digest: str
    profile_ref: str
    secure_completion_ref: str
    fresh_completion_ref: str
    fresh_capture_ref: str
    fresh_candidate_id: str
    reviewed_envelope_id: str
    reviewed_envelope_signature: str
    binding_digest: str
    schema_version: int = 1
    exemplar_kind: str = _SECURE_KIND
    exemplar_completion_ref: str | None = None
    exemplar_cleanup_proof_ref: str | None = None


def _path(scan_id: str, profile_ref: str) -> Path:
    if not isinstance(scan_id, str) or not 1 <= len(scan_id) <= 128:
        raise H1ScanProfileBindingDenied("h1_scan_profile_scan_id_invalid")
    if not isinstance(profile_ref, str) or _PROFILE_REF.fullmatch(profile_ref) is None:
        raise H1ScanProfileBindingDenied("h1_scan_profile_ref_invalid")
    key = hashlib.sha256(f"{scan_id}:{profile_ref}".encode("utf-8")).hexdigest()
    data_dir = os.environ.get("SENTINEL_DATA_DIR")
    root = Path(data_dir) if data_dir else Path.home() / ".sentinelforge"
    return root / "h1_native_scan_profiles" / f"{key}.json"


def _digest(value: dict[str, Any]) -> str:
    serialized = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(serialized.encode("ascii")).hexdigest()


def _verified_cleanup_proof(
    exemplar: H1GuidedCompletion, expected_ref: str,
) -> None:
    try:
        actual = H1_OWNED_CLEANUP_OBLIGATIONS.verified_exemplar_proof(
            capture_ref=exemplar.guided_capture_ref,
            candidate_id=exemplar.guided_candidate_id,
        )
    except Exception as exc:
        raise H1ScanProfileBindingDenied(
            "h1_scan_profile_exemplar_cleanup_unavailable"
        ) from exc
    if actual != expected_ref:
        raise H1ScanProfileBindingDenied("h1_scan_profile_exemplar_cleanup_invalid")


def _lead_and_completions(
    lead: H1NativeScanLead,
    *, exemplar_kind: str = _SECURE_KIND,
    exemplar_completion: H1GuidedCompletion | None = None,
    fresh_completion: H1GuidedCompletion | None = None,
) -> tuple[H1GuidedCompletion, H1GuidedCompletion]:
    if not isinstance(exemplar_kind, str) or exemplar_kind not in {_SECURE_KIND, _VULNERABLE_KIND}:
        raise H1ScanProfileBindingDenied("h1_scan_profile_exemplar_kind_invalid")
    current = load_h1_scan_lead(
        scan_id=lead.scan_id, capture_ref=lead.capture_ref,
        candidate_id=lead.candidate_id,
        expected_program_handle=lead.program_handle,
        expected_review_digest=lead.review_digest,
        expected_target_origin=lead.target_origin,
        expected_source_persona_id=lead.source_persona_id,
        expected_peer_persona_id=lead.peer_persona_id,
        expected_source_session_id=lead.source_session_id,
        expected_peer_session_id=lead.peer_session_id,
    )
    if current != lead:
        raise H1ScanProfileBindingDenied("h1_scan_profile_lead_changed")
    exemplar = load_guided_completion(lead=lead, capture_role=exemplar_kind)
    fresh = load_guided_completion(lead=lead, capture_role="fresh_for_experiment")
    if (
        (exemplar_completion is not None and exemplar_completion != exemplar)
        or (fresh_completion is not None and fresh_completion != fresh)
        or exemplar.parent_manifest_digest != lead.lead_manifest_digest
        or fresh.parent_manifest_digest != lead.lead_manifest_digest
        or exemplar.shape_ref != lead.shape_ref
        or fresh.shape_ref != lead.shape_ref
        or exemplar.guided_capture_ref == fresh.guided_capture_ref
    ):
        raise H1ScanProfileBindingDenied("h1_scan_profile_guided_completion_changed")
    return exemplar, fresh


def _payload(
    *, lead: H1NativeScanLead, exemplar_kind: str,
    exemplar: H1GuidedCompletion,
    fresh: H1GuidedCompletion, profile_ref: str,
    reviewed_envelope_id: str, reviewed_envelope_signature: str,
    exemplar_cleanup_proof_ref: str | None = None,
) -> dict[str, Any]:
    if (
        not isinstance(profile_ref, str)
        or _PROFILE_REF.fullmatch(profile_ref) is None
        or not isinstance(reviewed_envelope_id, str)
        or _HEX32.fullmatch(reviewed_envelope_id) is None
        or not isinstance(reviewed_envelope_signature, str)
        or _HEX64.fullmatch(reviewed_envelope_signature) is None
    ):
        raise H1ScanProfileBindingDenied("h1_scan_profile_input_invalid")
    reviewed = get_envelope(reviewed_envelope_id)
    if (
        reviewed is None
        or reviewed.attestation_signature != reviewed_envelope_signature
        or not reviewed.is_approved()
        or reviewed.authorized_origins != [lead.target_origin]
        or reviewed.target_handle != lead.program_handle
    ):
        raise H1ScanProfileBindingDenied("h1_scan_profile_review_binding_changed")
    if (
        not isinstance(exemplar_kind, str)
        or exemplar_kind not in {_SECURE_KIND, _VULNERABLE_KIND}
        or exemplar.capture_role != exemplar_kind
    ):
        raise H1ScanProfileBindingDenied("h1_scan_profile_exemplar_kind_invalid")
    if exemplar_kind == _SECURE_KIND:
        if exemplar_cleanup_proof_ref is not None:
            raise H1ScanProfileBindingDenied("h1_scan_profile_exemplar_cleanup_invalid")
    else:
        if (
            not isinstance(exemplar_cleanup_proof_ref, str)
            or _EXEMPLAR_CLEANUP_PROOF.fullmatch(exemplar_cleanup_proof_ref) is None
        ):
            raise H1ScanProfileBindingDenied("h1_scan_profile_exemplar_cleanup_invalid")
        _verified_cleanup_proof(exemplar, exemplar_cleanup_proof_ref)
    value = {
        "schema_version": 1 if exemplar_kind == _SECURE_KIND else 2,
        "scan_id": lead.scan_id,
        "parent_capture_ref": lead.capture_ref,
        "parent_candidate_id": lead.candidate_id,
        "parent_manifest_digest": lead.lead_manifest_digest,
        "program_handle": lead.program_handle,
        "h1_review_digest": lead.review_digest,
        "target_origin": lead.target_origin,
        "source_persona_id": lead.source_persona_id,
        "peer_persona_id": lead.peer_persona_id,
        "source_session_id": lead.source_session_id,
        "peer_session_id": lead.peer_session_id,
        "fresh_completion_ref": fresh.completion_ref,
        "fresh_capture_ref": fresh.guided_capture_ref,
        "fresh_candidate_id": fresh.guided_candidate_id,
        "profile_ref": profile_ref,
        "reviewed_envelope_id": reviewed_envelope_id,
        "reviewed_envelope_signature": reviewed_envelope_signature,
    }
    if exemplar_kind == _SECURE_KIND:
        value.update({
            "secure_completion_ref": exemplar.completion_ref,
            "secure_capture_ref": exemplar.guided_capture_ref,
            "secure_candidate_id": exemplar.guided_candidate_id,
        })
    else:
        value.update({
            "exemplar_kind": _VULNERABLE_KIND,
            "exemplar_completion_ref": exemplar.completion_ref,
            "exemplar_capture_ref": exemplar.guided_capture_ref,
            "exemplar_candidate_id": exemplar.guided_candidate_id,
            "exemplar_cleanup_proof_ref": exemplar_cleanup_proof_ref,
        })
    value["binding_digest"] = _digest(value)
    return value


def _read(path: Path) -> dict[str, Any]:
    try:
        private_directory(path.parent)
        descriptor = private_file(path, flags=os.O_RDONLY)
        with os.fdopen(descriptor, "rb") as source:
            raw = source.read(_MAX_BYTES + 1)
        if len(raw) > _MAX_BYTES:
            raise H1ScanProfileBindingDenied("h1_scan_profile_record_too_large")
        value = json.loads(raw, object_pairs_hook=_no_duplicate_keys)
    except H1ScanProfileBindingDenied:
        raise
    except (OSError, UnicodeError, ValueError) as exc:
        raise H1ScanProfileBindingDenied("h1_scan_profile_unavailable") from exc
    if not isinstance(value, dict):
        raise H1ScanProfileBindingDenied("h1_scan_profile_invalid")
    return value


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    value: dict[str, Any] = {}
    for key, item in pairs:
        if key in value:
            raise H1ScanProfileBindingDenied("h1_scan_profile_duplicate_key")
        value[key] = item
    return value


def _binding(value: dict[str, Any]) -> H1ScanProfileBinding:
    vulnerable = value["schema_version"] == 2
    return H1ScanProfileBinding(
        scan_id=value["scan_id"],
        parent_manifest_digest=value["parent_manifest_digest"],
        profile_ref=value["profile_ref"],
        secure_completion_ref=("" if vulnerable else value["secure_completion_ref"]),
        fresh_completion_ref=value["fresh_completion_ref"],
        fresh_capture_ref=value["fresh_capture_ref"],
        fresh_candidate_id=value["fresh_candidate_id"],
        reviewed_envelope_id=value["reviewed_envelope_id"],
        reviewed_envelope_signature=value["reviewed_envelope_signature"],
        binding_digest=value["binding_digest"],
        schema_version=value["schema_version"],
        exemplar_kind=(_VULNERABLE_KIND if vulnerable else _SECURE_KIND),
        exemplar_completion_ref=(value["exemplar_completion_ref"] if vulnerable else None),
        exemplar_cleanup_proof_ref=(value["exemplar_cleanup_proof_ref"] if vulnerable else None),
    )


def _write_once(path: Path, raw: bytes) -> None:
    temporary: Path | None = None
    try:
        private_directory(path.parent, parents=True)
        lock_descriptor = private_file(path.parent / ".profile.lock")
        try:
            fcntl.flock(lock_descriptor, fcntl.LOCK_EX)
            temporary = path.parent / f".profile-{secrets.token_hex(16)}.tmp"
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
                raise H1ScanProfileBindingDenied("h1_scan_profile_already_bound")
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
    except H1ScanProfileBindingDenied:
        raise
    except OSError as exc:
        raise H1ScanProfileBindingDenied("h1_scan_profile_storage_unsafe") from exc


def bind_h1_scan_profile(
    *, lead: H1NativeScanLead, fresh_completion: H1GuidedCompletion, profile_ref: str,
    reviewed_envelope_id: str, reviewed_envelope_signature: str,
    secure_completion: H1GuidedCompletion | None = None,
    exemplar_kind: str = _SECURE_KIND,
    exemplar_completion: H1GuidedCompletion | None = None,
    exemplar_cleanup_proof_ref: str | None = None,
) -> H1ScanProfileBinding:
    if exemplar_kind == _SECURE_KIND:
        if exemplar_completion is None and secure_completion is None:
            raise H1ScanProfileBindingDenied("h1_scan_profile_exemplar_kind_invalid")
        if (
            exemplar_completion is not None and secure_completion is not None
            and exemplar_completion != secure_completion
        ):
            raise H1ScanProfileBindingDenied("h1_scan_profile_exemplar_changed")
        supplied = exemplar_completion or secure_completion
    else:
        if secure_completion is not None or exemplar_completion is None:
            raise H1ScanProfileBindingDenied("h1_scan_profile_exemplar_kind_invalid")
        supplied = exemplar_completion
    exemplar, fresh = _lead_and_completions(
        lead, exemplar_kind=exemplar_kind,
        exemplar_completion=supplied, fresh_completion=fresh_completion,
    )
    value = _payload(
        lead=lead, exemplar_kind=exemplar_kind, exemplar=exemplar,
        fresh=fresh, profile_ref=profile_ref,
        reviewed_envelope_id=reviewed_envelope_id,
        reviewed_envelope_signature=reviewed_envelope_signature,
        exemplar_cleanup_proof_ref=exemplar_cleanup_proof_ref,
    )
    path = _path(lead.scan_id, profile_ref)
    raw = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    if len(raw) > _MAX_BYTES:
        raise H1ScanProfileBindingDenied("h1_scan_profile_record_too_large")
    try:
        _write_once(path, raw)
    except H1ScanProfileBindingDenied as exc:
        if str(exc) != "h1_scan_profile_already_bound":
            raise
        if _read(path) != value:
            raise H1ScanProfileBindingDenied("h1_scan_profile_conflicting_review") from None
    return _binding(value)


def load_h1_scan_profile(
    *, lead: H1NativeScanLead, profile_ref: str,
    reviewed_envelope_id: str, reviewed_envelope_signature: str,
) -> H1ScanProfileBinding:
    actual = _read(_path(lead.scan_id, profile_ref))
    if actual.get("schema_version") == 1:
        exemplar_kind = _SECURE_KIND
    elif actual.get("schema_version") == 2 and actual.get("exemplar_kind") == _VULNERABLE_KIND:
        exemplar_kind = _VULNERABLE_KIND
    else:
        raise H1ScanProfileBindingDenied("h1_scan_profile_binding_changed")
    exemplar, fresh = _lead_and_completions(lead, exemplar_kind=exemplar_kind)
    expected = _payload(
        lead=lead, exemplar_kind=exemplar_kind, exemplar=exemplar,
        fresh=fresh, profile_ref=profile_ref,
        reviewed_envelope_id=reviewed_envelope_id,
        reviewed_envelope_signature=reviewed_envelope_signature,
        exemplar_cleanup_proof_ref=actual.get("exemplar_cleanup_proof_ref"),
    )
    if actual != expected:
        raise H1ScanProfileBindingDenied("h1_scan_profile_binding_changed")
    return _binding(actual)


def load_h1_scan_profile_historical(
    *, lead: H1NativeScanLead, profile_ref: str,
    reviewed_envelope_id: str, reviewed_envelope_signature: str,
) -> H1ScanProfileBinding:
    """Verify the original profile record for inert receipt reconciliation.

    This does not renew an expired envelope or admit a new target request.
    """

    if (
        not isinstance(lead, H1NativeScanLead)
        or not isinstance(profile_ref, str)
        or _PROFILE_REF.fullmatch(profile_ref) is None
        or not isinstance(reviewed_envelope_id, str)
        or _HEX32.fullmatch(reviewed_envelope_id) is None
        or not isinstance(reviewed_envelope_signature, str)
        or _HEX64.fullmatch(reviewed_envelope_signature) is None
    ):
        raise H1ScanProfileBindingDenied("h1_scan_profile_input_invalid")
    manifest = load_h1_scan_lead_manifest(lead.scan_id)
    if lead not in manifest.leads:
        raise H1ScanProfileBindingDenied("h1_scan_profile_lead_changed")
    actual = _read(_path(lead.scan_id, profile_ref))
    common_fields = {
        "schema_version", "scan_id", "parent_capture_ref", "parent_candidate_id",
        "parent_manifest_digest", "program_handle", "h1_review_digest",
        "target_origin", "source_persona_id", "peer_persona_id",
        "source_session_id", "peer_session_id", "fresh_completion_ref",
        "fresh_capture_ref", "fresh_candidate_id", "profile_ref",
        "reviewed_envelope_id", "reviewed_envelope_signature", "binding_digest",
    }
    version = actual.get("schema_version")
    if type(version) is not int or version not in {1, 2}:
        raise H1ScanProfileBindingDenied("h1_scan_profile_binding_changed")
    exemplar_fields = (
        {"secure_completion_ref", "secure_capture_ref", "secure_candidate_id"}
        if version == 1 else
        {"exemplar_kind", "exemplar_completion_ref", "exemplar_capture_ref", "exemplar_candidate_id", "exemplar_cleanup_proof_ref"}
    )
    completion_ref = (
        "secure_completion_ref" if version == 1 else "exemplar_completion_ref"
    )
    capture_ref = "secure_capture_ref" if version == 1 else "exemplar_capture_ref"
    candidate_id = "secure_candidate_id" if version == 1 else "exemplar_candidate_id"
    if (
        set(actual) != common_fields | exemplar_fields
        or (version == 2 and actual["exemplar_kind"] != _VULNERABLE_KIND)
        or actual["scan_id"] != lead.scan_id
        or actual["parent_capture_ref"] != lead.capture_ref
        or actual["parent_candidate_id"] != lead.candidate_id
        or actual["parent_manifest_digest"] != lead.lead_manifest_digest
        or actual["program_handle"] != lead.program_handle
        or actual["h1_review_digest"] != lead.review_digest
        or actual["target_origin"] != lead.target_origin
        or actual["source_persona_id"] != lead.source_persona_id
        or actual["peer_persona_id"] != lead.peer_persona_id
        or actual["source_session_id"] != lead.source_session_id
        or actual["peer_session_id"] != lead.peer_session_id
        or actual["profile_ref"] != profile_ref
        or actual["reviewed_envelope_id"] != reviewed_envelope_id
        or actual["reviewed_envelope_signature"] != reviewed_envelope_signature
        or not all(
            isinstance(actual[name], str) and pattern.fullmatch(actual[name]) is not None
            for name, pattern in (
                (completion_ref, _COMPLETION_REF),
                ("fresh_completion_ref", _COMPLETION_REF),
                (capture_ref, _CAPTURE_REF),
                ("fresh_capture_ref", _CAPTURE_REF),
                (candidate_id, _CANDIDATE_ID),
                ("fresh_candidate_id", _CANDIDATE_ID),
            )
        )
        or actual[completion_ref] == actual["fresh_completion_ref"]
        or actual[capture_ref] == actual["fresh_capture_ref"]
        or (version == 2 and (
            not isinstance(actual["exemplar_cleanup_proof_ref"], str)
            or _EXEMPLAR_CLEANUP_PROOF.fullmatch(actual["exemplar_cleanup_proof_ref"]) is None
        ))
        or not isinstance(actual["binding_digest"], str)
        or _HEX64.fullmatch(actual["binding_digest"]) is None
        or actual["binding_digest"] != _digest({
            key: item for key, item in actual.items() if key != "binding_digest"
        })
    ):
        raise H1ScanProfileBindingDenied("h1_scan_profile_binding_changed")
    reviewed = get_envelope(reviewed_envelope_id)
    if (
        reviewed is None
        or reviewed.attestation_signature != reviewed_envelope_signature
        or not reviewed.signature_is_valid()
        or reviewed.authorized_origins != [lead.target_origin]
        or reviewed.target_handle != lead.program_handle
    ):
        raise H1ScanProfileBindingDenied("h1_scan_profile_review_binding_changed")
    if version == 2:
        try:
            exemplar = load_guided_completion_historical(
                lead=lead, capture_role=_VULNERABLE_KIND,
            )
            fresh = load_guided_completion_historical(
                lead=lead, capture_role="fresh_for_experiment",
            )
        except ValueError as exc:
            raise H1ScanProfileBindingDenied(
                "h1_scan_profile_guided_completion_changed"
            ) from exc
        if (
            exemplar.completion_ref != actual[completion_ref]
            or exemplar.guided_capture_ref != actual[capture_ref]
            or exemplar.guided_candidate_id != actual[candidate_id]
            or fresh.completion_ref != actual["fresh_completion_ref"]
            or fresh.guided_capture_ref != actual["fresh_capture_ref"]
            or fresh.guided_candidate_id != actual["fresh_candidate_id"]
            or exemplar.parent_manifest_digest != lead.lead_manifest_digest
            or fresh.parent_manifest_digest != lead.lead_manifest_digest
            or exemplar.shape_ref != lead.shape_ref
            or fresh.shape_ref != lead.shape_ref
        ):
            raise H1ScanProfileBindingDenied(
                "h1_scan_profile_guided_completion_changed"
            )
        _verified_cleanup_proof(exemplar, actual["exemplar_cleanup_proof_ref"])
    return _binding(actual)
