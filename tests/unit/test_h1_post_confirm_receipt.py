"""A completed email-code replay can be recovered without claiming identity."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from core.foundry import h1_post_confirm_receipt as completion


@pytest.fixture(autouse=True)
def _private_store(monkeypatch, tmp_path):
    monkeypatch.setenv("SENTINELFORGE_PERSONA_VAULT", str(tmp_path / "personas"))


def _status():
    return {
        "job_id": "a" * 32, "h1_attempt_id": "b" * 32,
        "recipe_id": "c" * 32, "persona_id": "d" * 32,
        "service_handle": "doppler_signup", "envelope_id": "e" * 32,
        "native_session_id": "native-session", "pending_window_id": "f" * 32,
        "state": "unverified", "replay_state": "completed",
        "steps_executed": 13, "error": None, "h1_recovery": False,
    }


def test_private_migration_is_bound_to_pending_receipt_and_step_count(monkeypatch):
    status = _status()
    pending = {
        "job_id": status["job_id"], "attempt_id": status["h1_attempt_id"],
        "recipe_id": status["recipe_id"], "persona_id": status["persona_id"],
        "service_handle": status["service_handle"],
        "envelope_id": status["envelope_id"],
        "native_session_id": status["native_session_id"],
        "pending_window_id": status["pending_window_id"],
        "review_marker": "h1_active_review_sha256:" + "1" * 64,
        "recipe_token": "signup_recipe_sha256:" + "2" * 64,
        "envelope_signature": "3" * 64,
    }
    monkeypatch.setattr(completion, "load_pending_h1_receipt", lambda _id: pending)
    monkeypatch.setattr(
        completion, "load_recipe",
        lambda _id: SimpleNamespace(steps=[None] * 13),
    )
    path = completion.save_post_confirm_h1_receipt_from_live_status(status)
    assert path.stat().st_mode & 0o777 == 0o600
    assert completion.load_post_confirm_h1_receipt(status["job_id"])["source"] == (
        "operator_live_status"
    )
    changed = {**status, "native_session_id": "other-session"}
    with pytest.raises(ValueError, match="binding changed"):
        completion.save_post_confirm_h1_receipt_from_live_status(changed)
    monkeypatch.setattr(
        completion, "load_recipe",
        lambda _id: SimpleNamespace(steps=[None] * 12),
    )
    with pytest.raises(ValueError, match="authority changed"):
        completion.load_post_confirm_h1_receipt(status["job_id"])
