"""Private, auditable restart receipt for an independently verified H1 signup.

This restores local job state only. It does not create an account or renew a
target session; the resume route must recheck the current H1 review and the
exact retained native window before registering the job.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import uuid
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from core.base.scope import canonical_origin
from core.replay.persistence import CapsuleLoader
from core.safety.provenance import body_hash

from .authorization import get_envelope
from .h1_airtable_anonymous import (
    AIRTABLE_ANONYMOUS_BODY, AIRTABLE_ANONYMOUS_BODY_SHA256,
    AIRTABLE_ANONYMOUS_REDIRECT, AIRTABLE_IDENTITY_URL, AirtableAnonymousControl,
)
from .h1_staged_signup import (
    h1_signup_recipe_review_token,
    is_reviewed_h1_signup_recipe,
)
from .recipe_store import load_recipe
from .signup import SignupJob, SignupJobState
from .vault import PersonaVault, _vault_dir


_ID = re.compile(r"[0-9a-f]{32}\Z")
_PROFILE = re.compile(r"h1_account_verification_profile:[0-9a-f]{64}\Z")
_AUTH_MODES = frozenset({
    "cookie_only", "mender_stage_own_user_jwt",
    "krisp_stage_user_profile_bearer",
    "cookie_only_xhr_login_redirect", "doppler_hydration_cookie",
    "airtable_hydration_cookie",
})
_PENDING_FIELDS = frozenset({
    "version", "job_id", "attempt_id", "recipe_id", "persona_id",
    "service_handle", "envelope_id", "native_session_id",
    "pending_window_id", "review_marker", "recipe_token",
    "envelope_signature", "persona_email_hash", "target_origin",
    "target_handle", "submit_at", "source",
})
_VERIFIED_FIELDS = frozenset({
    "version", "job_id", "attempt_id", "recipe_id", "persona_id",
    "service_handle", "envelope_id", "native_session_id",
    "pending_window_id", "review_marker", "recipe_token",
    "envelope_signature", "persona_email_hash", "target_origin",
    "target_handle", "submit_at", "verified_account_record_id",
    "identity_provenance_root", "identity_capsule_id",
    "identity_capsule_sha256", "verification_envelope_id",
    "verification_profile_ref", "verification_identity_url",
    "verification_email_pointer", "verification_auth_mode",
})


def _private_json(path: Path, *, fields: frozenset[str]) -> dict[str, Any]:
    parent = path.parent.lstat()
    info = path.lstat()
    if (
        not stat.S_ISDIR(parent.st_mode)
        or parent.st_uid != os.geteuid()
        or stat.S_IMODE(parent.st_mode) != 0o700
        or path.is_symlink()
        or not stat.S_ISREG(info.st_mode)
        or info.st_uid != os.geteuid()
        or stat.S_IMODE(info.st_mode) != 0o600
        or not 0 < info.st_size <= 8192
    ):
        raise ValueError("H1 signup receipt is not private")
    value = json.loads(path.read_text())
    if not isinstance(value, dict) or set(value) != fields:
        raise ValueError("H1 signup receipt is malformed")
    return value


def _pending_path(job_id: str) -> Path:
    root = os.environ.get("SENTINELFORGE_H1_PENDING_STORE")
    return (Path(root) if root else _vault_dir().parent / "h1_pending_signup") / f"job-{job_id}.json"


def _verified_path(job_id: str) -> Path:
    if not isinstance(job_id, str) or _ID.fullmatch(job_id) is None:
        raise ValueError("H1 verified job ID is invalid")
    return _vault_dir().parent / "h1_verified_signup" / f"job-{job_id}.json"


def _validated_receipt(
    status: dict[str, Any], *, verification_envelope_id: str,
    profile_ref: str, identity_url: str, email_pointer: str,
) -> dict[str, Any]:
    """Rebuild every material binding from signed, durable local records."""

    if (
        not isinstance(status, dict)
        or status.get("state") != SignupJobState.VERIFIED.value
        or status.get("h1_recovery") is not False
        or status.get("pending_window_id") is not None
        or not isinstance(profile_ref, str)
        or _PROFILE.fullmatch(profile_ref) is None
        or not isinstance(verification_envelope_id, str)
        or _ID.fullmatch(verification_envelope_id) is None
        or not isinstance(identity_url, str)
        or not isinstance(email_pointer, str)
        or status.get("account_verification_auth_mode") not in _AUTH_MODES
        or not email_pointer.startswith("/")
        or len(email_pointer) > 256
    ):
        raise ValueError("H1 verified job state is invalid")
    job_id = status.get("job_id")
    pending = _private_json(_pending_path(job_id), fields=_PENDING_FIELDS)
    if (
        pending["version"] != 1
        or pending["source"] not in {"native_job", "operator_live_status"}
        or pending["job_id"] != job_id
        or any(status.get(field) != pending[field] for field in (
            "job_id", "recipe_id", "persona_id", "service_handle",
            "envelope_id", "native_session_id",
        ))
        or status.get("h1_attempt_id") != pending["attempt_id"]
        or not isinstance(pending["native_session_id"], str)
        or not pending["native_session_id"]
        or any(_ID.fullmatch(pending[field]) is None for field in (
            "job_id", "attempt_id", "recipe_id", "persona_id",
            "envelope_id", "pending_window_id",
        ))
    ):
        raise ValueError("H1 verified job differs from original submit")
    recipe = load_recipe(pending["recipe_id"])
    vault = PersonaVault()
    persona = vault.get_persona(pending["persona_id"])
    original = get_envelope(pending["envelope_id"])
    verification = get_envelope(verification_envelope_id)
    origin = canonical_origin(identity_url)
    if (
        recipe is None or persona is None or original is None
        or verification is None or origin is None
        or origin.as_url() != pending["target_origin"]
        or recipe.origin != pending["target_origin"]
        or original.envelope_id == verification.envelope_id
        or original.researcher_identity != verification.researcher_identity
        or original.target_handle != pending["target_handle"]
        or verification.target_handle != pending["target_handle"]
        or original.authorized_origins != [recipe.origin]
        or verification.authorized_origins != [recipe.origin]
        or original.signup_recipe_ids_by_origin.get(recipe.origin) != recipe.recipe_id
        or persona.persona_id not in original.signup_persona_ids_by_origin.get(
            recipe.origin, [],
        )
        or not original.signature_is_valid()
        or not verification.signature_is_valid()
        or original.attestation_signature != pending["envelope_signature"]
        or verification.allowed_workflows != [
            "h1_account_verification_v1:" + profile_ref
        ]
        or verification.provisioned_persona_ids_by_origin
        or verification.signup_persona_ids_by_origin
        or verification.signup_recipe_ids_by_origin
        or verification.signup_recipe_ids_by_origin_and_persona
        or verification.h1_capture_urls_by_origin_and_persona
        or pending["review_marker"] not in verification.authorization_basis.split()
        or profile_ref not in verification.authorization_basis.split()
        or pending["review_marker"] != recipe.provenance.get("h1_review_marker")
        or pending["recipe_token"] != h1_signup_recipe_review_token(recipe)
        or pending["persona_email_hash"] != hashlib.sha256(
            persona.email.strip().casefold().encode("utf-8")
        ).hexdigest()
        or not is_reviewed_h1_signup_recipe(
            recipe, persona, original, pending["review_marker"],
            credential_username=original.researcher_identity,
        )
        or any(character.isspace() or ord(character) < 32 for character in identity_url)
        or urlsplit(identity_url).query or urlsplit(identity_url).fragment
    ):
        raise ValueError("H1 verified authority changed")
    successes = vault.verified_h1_account_successes(
        persona_id=persona.persona_id,
        service_handle=recipe.service_handle,
        recipe_id=recipe.recipe_id,
    )
    success = next(
        (record for record in successes
         if record.record_id == status.get("verified_account_record_id")
         and record.attempt_of == pending["attempt_id"]),
        None,
    )
    submits = [
        record for record in vault.audit_records(
            persona_id=persona.persona_id, service_handle=recipe.service_handle,
        )
        if record.attempt_of == pending["attempt_id"]
        and record.outcome == "submitted_unverified"
        and record.recipe_id == recipe.recipe_id
    ]
    if (
        success is None or len(submits) != 1
        or pending["submit_at"] != submits[0].created_at
        or not original.is_approved(now=submits[0].created_at)
        or not verification.is_approved(now=success.created_at)
    ):
        raise ValueError("H1 verified account audit changed")
    capsule_id = status.get("identity_capsule_id")
    capsule_sha = status.get("identity_capsule_sha256")
    root = status.get("identity_provenance_root")
    if not vault.verify_h1_identity_capsule(
        capsule_id=capsule_id, expected_sha256=capsule_sha,
        expected_root=root,
    ):
        raise ValueError("H1 verified identity capsule changed")
    manifest = CapsuleLoader.load(
        _vault_dir() / "h1_identity_capsules" / f"{capsule_id}.capsule"
    )
    airtable_control = None
    if status.get("account_verification_auth_mode") == "airtable_hydration_cookie":
        airtable_control = AirtableAnonymousControl(
            status=301, location=AIRTABLE_ANONYMOUS_REDIRECT, content_type="text/plain",
            body_bytes=len(AIRTABLE_ANONYMOUS_BODY), body_sha256=AIRTABLE_ANONYMOUS_BODY_SHA256,
            body_truncated=False,
        ).normalized()
        if (
            pending["target_handle"] != "airtable"
            or identity_url != AIRTABLE_IDENTITY_URL
            or email_pointer != "/resolveLiveappDataPromise/rawUsers/{sessionUserId}/email"
            or manifest.config.get("auth_mode") != "airtable_hydration_cookie"
            or manifest.config.get("profile_ref") != profile_ref
            or len(manifest.blocks) != 3
            or manifest.blocks[1].payload.get("response_body_hash") != body_hash(airtable_control)
        ):
            raise ValueError("H1 verified Airtable identity proof changed")
    if (
        len(manifest.blocks) != 3
        or any(block.payload.get("method") != "GET"
               for block in manifest.blocks[1:])
        or manifest.blocks[0].payload.get("target_origin") != recipe.origin
        or manifest.blocks[0].payload.get("policy_digest")
        != pending["review_marker"].split(":", 1)[-1]
        or any(
            block.payload.get("url_path") != urlsplit(identity_url).path
            or block.payload.get("actor_persona_id") != persona.persona_id
            for block in manifest.blocks[1:]
        )
        or manifest.blocks[1].payload.get("status") not in ({301} if airtable_control else {200, 401, 403})
        or manifest.blocks[2].payload.get("status") != 200
    ):
        raise ValueError("H1 verified identity proof changed")
    evidence_ref = body_hash({
        "profile_ref": profile_ref,
        "verification_envelope_id": verification_envelope_id,
        "verification_envelope_signature": verification.attestation_signature,
        "pending_window_id": pending["pending_window_id"],
        "native_session_id": pending["native_session_id"],
        "identity_body_hash": manifest.blocks[2].payload.get("response_body_hash"),
        "anonymous_control_status": manifest.blocks[1].payload.get("status"),
        **({"anonymous_control": airtable_control} if airtable_control else {}),
        "provenance_root": root,
        "capsule_id": capsule_id,
        "capsule_sha256": capsule_sha,
    })
    if evidence_ref is None or evidence_ref != success.evidence_ref:
        raise ValueError("H1 verified identity audit is unlinked")
    return {
        **{key: pending[key] for key in _PENDING_FIELDS - {"version", "source"}},
        "version": 1,
        "verified_account_record_id": success.record_id,
        "identity_provenance_root": root,
        "identity_capsule_id": capsule_id,
        "identity_capsule_sha256": capsule_sha,
        "verification_envelope_id": verification_envelope_id,
        "verification_profile_ref": profile_ref,
        "verification_identity_url": identity_url,
        "verification_email_pointer": email_pointer,
        "verification_auth_mode": status.get("account_verification_auth_mode"),
    }


def save_verified_h1_receipt(
    job: SignupJob, *, identity_url: str | None = None,
    email_pointer: str | None = None,
) -> Path:
    """Persist a verified job after native rekey, before process exit."""

    if not isinstance(job, SignupJob):
        raise ValueError("H1 verified job is invalid")
    return save_verified_h1_receipt_from_live_status(
        job.to_dict(),
        verification_envelope_id=job.verification_envelope_id or "",
        profile_ref=job.verification_profile_ref or "",
        identity_url=identity_url or job.verification_identity_url or "",
        email_pointer=email_pointer or job.verification_email_pointer or "",
    )


def save_verified_h1_receipt_from_live_status(
    status: dict[str, Any], *, verification_envelope_id: str,
    profile_ref: str, identity_url: str, email_pointer: str,
) -> Path:
    """One-time migration of a verified live job using durable proof records."""

    receipt = _validated_receipt(
        status, verification_envelope_id=verification_envelope_id,
        profile_ref=profile_ref, identity_url=identity_url,
        email_pointer=email_pointer,
    )
    path = _verified_path(receipt["job_id"])
    if path.exists():
        if load_verified_h1_receipt(receipt["job_id"]) != receipt:
            raise ValueError("H1 verified receipt already differs")
        return path
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    parent = path.parent.lstat()
    if (
        not stat.S_ISDIR(parent.st_mode)
        or parent.st_uid != os.geteuid()
        or stat.S_IMODE(parent.st_mode) != 0o700
    ):
        raise OSError("H1 verified receipt store is not private")
    temporary = path.parent / f".job-{receipt['job_id']}-{uuid.uuid4().hex}.tmp"
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(descriptor, "w") as stream:
            json.dump(receipt, stream, sort_keys=True, separators=(",", ":"))
            stream.flush()
            os.fsync(stream.fileno())
        os.link(temporary, path)
        directory_fd = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    finally:
        temporary.unlink(missing_ok=True)
    return path


def load_verified_h1_receipt(job_id: str) -> dict[str, Any]:
    """Reject a stale, modified, or unlinked verified-account receipt."""

    path = _verified_path(job_id)
    receipt = _private_json(path, fields=_VERIFIED_FIELDS)
    if receipt["version"] != 1 or receipt["job_id"] != job_id:
        raise ValueError("H1 verified receipt is malformed")
    status = {
        **receipt,
        "state": SignupJobState.VERIFIED.value,
        "h1_recovery": False,
        "h1_attempt_id": receipt["attempt_id"],
        "pending_window_id": None,
        "account_verification_auth_mode": receipt["verification_auth_mode"],
    }
    expected = _validated_receipt(
        status,
        verification_envelope_id=receipt["verification_envelope_id"],
        profile_ref=receipt["verification_profile_ref"],
        identity_url=receipt["verification_identity_url"],
        email_pointer=receipt["verification_email_pointer"],
    )
    if expected != receipt:
        raise ValueError("H1 verified receipt authority changed")
    return receipt


__all__ = [
    "save_verified_h1_receipt", "save_verified_h1_receipt_from_live_status",
    "load_verified_h1_receipt",
]
