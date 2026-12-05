"""Private replay-completion receipt for one counted H1 staged signup.

Email-code replay completion is not account identity. It is only a durable
precondition for a bounded, same-session post-confirm setup step after a
backend restart.
"""

from __future__ import annotations

import json
import os
import stat
import uuid
from pathlib import Path
from typing import Any

from core.foundry.h1_pending_signup_receipt import load_pending_h1_receipt
from core.foundry.recipe_store import load_recipe
from core.foundry.replay import ReplayState
from core.foundry.signup import SignupJob, SignupJobState
from core.foundry.vault import _vault_dir


_BINDINGS = {
    "job_id": "job_id", "h1_attempt_id": "attempt_id",
    "recipe_id": "recipe_id", "persona_id": "persona_id",
    "service_handle": "service_handle", "envelope_id": "envelope_id",
    "native_session_id": "native_session_id",
    "pending_window_id": "pending_window_id",
}
_FIELDS = frozenset({
    "version", "job_id", "attempt_id", "recipe_id", "persona_id",
    "service_handle", "envelope_id", "native_session_id",
    "pending_window_id", "review_marker", "recipe_token",
    "envelope_signature", "steps_executed", "source",
})


def _path(job_id: str) -> Path:
    if not isinstance(job_id, str) or len(job_id) != 32 or any(
        character not in "0123456789abcdef" for character in job_id
    ):
        raise ValueError("H1 post-confirm job ID is invalid")
    return _vault_dir().parent / "h1_post_confirm" / f"job-{job_id}.json"


def _material(status: dict[str, Any], *, source: str) -> dict[str, Any]:
    if (
        not isinstance(status, dict)
        or status.get("state") != SignupJobState.UNVERIFIED.value
        or status.get("replay_state") != ReplayState.COMPLETED.value
        or status.get("error") is not None
        or status.get("h1_recovery") is not False
    ):
        raise ValueError("H1 post-confirm replay did not complete")
    pending = load_pending_h1_receipt(status.get("job_id"))
    recipe = load_recipe(pending["recipe_id"])
    if (
        recipe is None
        or status.get("steps_executed") != len(recipe.steps)
        or any(status.get(key) != pending[field] for key, field in _BINDINGS.items())
    ):
        raise ValueError("H1 post-confirm replay binding changed")
    return {
        "version": 1, "job_id": pending["job_id"],
        "attempt_id": pending["attempt_id"],
        "recipe_id": pending["recipe_id"],
        "persona_id": pending["persona_id"],
        "service_handle": pending["service_handle"],
        "envelope_id": pending["envelope_id"],
        "native_session_id": pending["native_session_id"],
        "pending_window_id": pending["pending_window_id"],
        "review_marker": pending["review_marker"],
        "recipe_token": pending["recipe_token"],
        "envelope_signature": pending["envelope_signature"],
        "steps_executed": len(recipe.steps), "source": source,
    }


def _save(receipt: dict[str, Any]) -> Path:
    path = _path(receipt["job_id"])
    root = path.parent
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = root.lstat()
    if (
        not stat.S_ISDIR(info.st_mode)
        or info.st_uid != os.geteuid()
        or stat.S_IMODE(info.st_mode) != 0o700
    ):
        raise ValueError("H1 post-confirm store is not private")
    temporary = root / f".job-{receipt['job_id']}-{uuid.uuid4().hex}.tmp"
    descriptor = os.open(
        temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
        0o600,
    )
    try:
        with os.fdopen(descriptor, "w") as stream:
            json.dump(receipt, stream, sort_keys=True, separators=(",", ":"))
            stream.flush()
            os.fsync(stream.fileno())
        os.link(temporary, path)
        directory_fd = os.open(root, os.O_RDONLY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    finally:
        temporary.unlink(missing_ok=True)
    return path


def save_post_confirm_h1_receipt(job: SignupJob) -> Path:
    if not isinstance(job, SignupJob) or job._outcome is None:
        raise ValueError("H1 post-confirm live job is invalid")
    return _save(_material(job.to_dict(), source="native_job"))


def save_post_confirm_h1_receipt_from_live_status(
    status: dict[str, Any],
) -> Path:
    """One-time operator migration from a still-live backend job status."""

    return _save(_material(status, source="operator_live_status"))


def load_post_confirm_h1_receipt(job_id: str) -> dict[str, Any]:
    path = _path(job_id)
    info = path.lstat()
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_uid != os.geteuid()
        or stat.S_IMODE(info.st_mode) != 0o600
        or not 0 < info.st_size <= 8192
    ):
        raise ValueError("H1 post-confirm receipt is not private")
    receipt = json.loads(path.read_text())
    if (
        not isinstance(receipt, dict)
        or set(receipt) != _FIELDS
        or receipt["version"] != 1
        or receipt["source"] not in {"native_job", "operator_live_status"}
        or receipt["job_id"] != job_id
    ):
        raise ValueError("H1 post-confirm receipt is malformed")
    pending = load_pending_h1_receipt(job_id)
    recipe = load_recipe(pending["recipe_id"])
    if (
        recipe is None
        or receipt["steps_executed"] != len(recipe.steps)
        or any(receipt[key] != pending[key] for key in _FIELDS - {
            "version", "steps_executed", "source",
        })
    ):
        raise ValueError("H1 post-confirm receipt authority changed")
    return receipt
