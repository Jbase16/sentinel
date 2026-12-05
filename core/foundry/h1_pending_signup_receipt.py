"""Private restart receipt for an unverified HackerOne native signup window.

The receipt preserves the original attempt/window binding; it is never an
account-identity proof. A resumed job must still pass independent verification.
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

from core.foundry.authorization import get_envelope
from core.foundry.h1_staged_signup import (
    h1_signup_recipe_review_token,
    is_reviewed_h1_signup_recipe,
)
from core.foundry.h1_staged_email_code import reviewed_h1_email_code_suffix
from core.foundry.recipe_store import load_recipe
from core.foundry.recipe import StepKind
from core.foundry.signup import SignupJob, SignupJobState
from core.foundry.vault import PersonaVault, _vault_dir


_ID = re.compile(r"[0-9a-f]{32}\Z")
_REVIEW = re.compile(r"h1_active_review_sha256:[0-9a-f]{64}\Z")
_RECEIPT_FIELDS = frozenset({
    "version", "job_id", "attempt_id", "recipe_id", "persona_id",
    "service_handle", "envelope_id", "native_session_id",
    "pending_window_id", "review_marker", "recipe_token",
    "envelope_signature", "persona_email_hash", "target_origin",
    "target_handle", "submit_at", "source",
})


def _store_dir() -> Path:
    configured = os.environ.get("SENTINELFORGE_H1_PENDING_STORE")
    if configured:
        return Path(configured)
    return _vault_dir().parent / "h1_pending_signup"


def _path(job_id: str) -> Path:
    if not isinstance(job_id, str) or _ID.fullmatch(job_id) is None:
        raise ValueError("H1 pending job ID is invalid")
    return _store_dir() / f"job-{job_id}.json"


def _validated_material(
    *, job_id: str, attempt_id: str, recipe_id: str, persona_id: str,
    service_handle: str, envelope_id: str, native_session_id: str,
    pending_window_id: str,
) -> dict[str, Any]:
    """Reconstruct authority from durable records, never caller assertions."""

    for value in (job_id, attempt_id, recipe_id, persona_id, envelope_id,
                  pending_window_id):
        if not isinstance(value, str) or _ID.fullmatch(value) is None:
            raise ValueError("H1 pending receipt identifier is invalid")
    if (
        not isinstance(native_session_id, str)
        or not native_session_id
        or len(native_session_id) > 512
        or any(ord(character) < 32 for character in native_session_id)
        or not isinstance(service_handle, str)
        or not service_handle
        or len(service_handle) > 128
    ):
        raise ValueError("H1 pending receipt binding is invalid")
    vault = PersonaVault()
    original, submitted = vault.submitted_h1_attempt(
        attempt_id=attempt_id, service_handle=service_handle,
    )
    recipe = load_recipe(recipe_id)
    persona = vault.get_persona(persona_id)
    envelope = get_envelope(envelope_id)
    if (
        recipe is None or persona is None or envelope is None
        or original.persona_id != persona_id
        or original.recipe_id != recipe_id
        or recipe.service_handle != service_handle
        or envelope.signup_recipe_ids_by_origin.get(recipe.origin) != recipe_id
        or not envelope.is_approved(now=submitted.created_at)
        or not envelope.signature_is_valid()
        or not is_reviewed_h1_signup_recipe(
            recipe, persona, envelope,
            recipe.provenance.get("h1_review_marker", ""),
            credential_username=envelope.researcher_identity,
        )
        or _REVIEW.fullmatch(recipe.provenance["h1_review_marker"]) is None
    ):
        raise ValueError("H1 pending receipt authority changed")
    return {
        "version": 1,
        "job_id": job_id,
        "attempt_id": attempt_id,
        "recipe_id": recipe_id,
        "persona_id": persona_id,
        "service_handle": service_handle,
        "envelope_id": envelope_id,
        "native_session_id": native_session_id,
        "pending_window_id": pending_window_id,
        "review_marker": recipe.provenance["h1_review_marker"],
        "recipe_token": h1_signup_recipe_review_token(recipe),
        "envelope_signature": envelope.attestation_signature,
        "persona_email_hash": hashlib.sha256(
            persona.email.strip().casefold().encode("utf-8")
        ).hexdigest(),
        "target_origin": recipe.origin,
        "target_handle": envelope.target_handle,
        "submit_at": submitted.created_at,
    }


def _write_receipt(receipt: dict[str, Any]) -> Path:
    path = _path(receipt["job_id"])
    root = path.parent
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    root_info = root.lstat()
    if (
        not stat.S_ISDIR(root_info.st_mode)
        or root_info.st_uid != os.geteuid()
        or stat.S_IMODE(root_info.st_mode) != 0o700
    ):
        raise OSError("H1 pending receipt store is not private")
    temporary = root / f".job-{receipt['job_id']}-{uuid.uuid4().hex}.tmp"
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(descriptor, "w") as stream:
            json.dump(receipt, stream, sort_keys=True, separators=(",", ":"))
            stream.flush()
            os.fsync(stream.fileno())
        # Hard-link publication is atomic and refuses an existing destination;
        # os.replace would silently overwrite a concurrent receipt.
        os.link(temporary, path)
        directory_fd = os.open(root, os.O_RDONLY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    finally:
        temporary.unlink(missing_ok=True)
    return path


def save_pending_h1_receipt(job: SignupJob) -> Path:
    """Persist the exact submitted native job after its window is retained."""

    if (
        not isinstance(job, SignupJob)
        or job.state not in {SignupJobState.UNVERIFIED, SignupJobState.RUNNING}
        or job.h1_recovery
        or not job.h1_attempt_id
        or not job.envelope_id
        or not job.native_session_id
        or not job.pending_window_id
    ):
        raise ValueError("H1 pending job cannot be receipted")
    if job.state is SignupJobState.RUNNING:
        recipe = load_recipe(job.recipe_id)
        submit_indices = [
            index for index, step in enumerate(recipe.steps)
            if step.kind is StepKind.CLICK
            and step.metadata.get("account_creation_submit") is True
        ] if recipe is not None else []
        if (
            len(submit_indices) != 1
            or not reviewed_h1_email_code_suffix(recipe, submit_indices[0])
            or not any(
                step.metadata.get("email_code_confirmation_submit") is True
                for step in recipe.steps[submit_indices[0] + 1:]
            )
        ):
            raise ValueError("H1 pending running receipt lacks staged email code")
    expected = _validated_material(
        job_id=job.job_id, attempt_id=job.h1_attempt_id,
        recipe_id=job.recipe_id, persona_id=job.persona_id,
        service_handle=job.service_handle, envelope_id=job.envelope_id,
        native_session_id=job.native_session_id,
        pending_window_id=job.pending_window_id,
    )
    if (
        expected["review_marker"] != job.h1_review_marker
        or expected["recipe_token"] != job.h1_recipe_token
        or expected["envelope_signature"] != job.h1_envelope_signature
        or expected["persona_email_hash"] != job.h1_persona_email_hash
        or expected["target_origin"] != job.h1_target_origin
        or expected["target_handle"] != job.h1_target_handle
        or expected["submit_at"] != job.h1_submit_at
    ):
        raise ValueError("H1 pending job authority differs from audit")
    return _write_receipt({**expected, "source": "native_job"})


def save_pending_h1_receipt_from_live_status(status: dict[str, Any]) -> Path:
    """Recover an older live job from its local status before backend restart.

    This helper is for a one-time operator migration. The resume route still
    checks the pending native window and demands independent identity proof.
    """

    if (
        not isinstance(status, dict)
        or status.get("state") != SignupJobState.UNVERIFIED.value
        or status.get("h1_recovery") is not False
    ):
        raise ValueError("H1 live status is not an unverified signup")
    receipt = _validated_material(
        job_id=status.get("job_id"),
        attempt_id=status.get("h1_attempt_id"),
        recipe_id=status.get("recipe_id"),
        persona_id=status.get("persona_id"),
        service_handle=status.get("service_handle"),
        envelope_id=status.get("envelope_id"),
        native_session_id=status.get("native_session_id"),
        pending_window_id=status.get("pending_window_id"),
    )
    return _write_receipt({**receipt, "source": "operator_live_status"})


def load_pending_h1_receipt(job_id: str) -> dict[str, Any]:
    path = _path(job_id)
    info = path.lstat()
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_uid != os.geteuid()
        or stat.S_IMODE(info.st_mode) != 0o600
        or info.st_size > 8192
    ):
        raise ValueError("H1 pending receipt is not private")
    receipt = json.loads(path.read_text())
    if (
        not isinstance(receipt, dict)
        or set(receipt) != _RECEIPT_FIELDS
        or receipt.get("version") != 1
        or receipt.get("source") not in {"native_job", "operator_live_status"}
        or receipt.get("job_id") != job_id
    ):
        raise ValueError("H1 pending receipt is malformed")
    expected = _validated_material(**{
        field: receipt[field] for field in (
            "job_id", "attempt_id", "recipe_id", "persona_id",
            "service_handle", "envelope_id", "native_session_id",
            "pending_window_id",
        )
    })
    if any(receipt[field] != value for field, value in expected.items()):
        raise ValueError("H1 pending receipt authority changed")
    return receipt
