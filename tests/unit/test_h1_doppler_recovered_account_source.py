"""A proved Doppler login can serve a paired capture after backend restart."""

from __future__ import annotations

import json
import time
from types import SimpleNamespace

import pytest

from core.foundry import h1_verified_signup_receipt
from core.server import h1_account_sources
from core.server.routers import driver, h1_doppler_owned_session_recovery as recovery


ORIGIN = "https://dashboard.doppler.com"
PERSONA = "a" * 32
JOB = "b" * 32
MARKER = "h1_active_review_sha256:" + "c" * 64


def _active_file(root, *, suffix, native_id):
    session_ref = "h1_doppler_owned_session:" + suffix * 64
    value = {
        "session_ref": session_ref, "job_id": JOB,
        "persona_id": PERSONA, "native_session_id": native_id,
    }
    path = root / ("active-" + suffix * 64 + ".json")
    path.write_text(json.dumps(value))
    path.chmod(0o600)
    return value


def test_recovered_catalog_selects_exact_live_native_session(
    monkeypatch, tmp_path,
):
    tmp_path.chmod(0o700)
    old = _active_file(tmp_path, suffix="1", native_id="old-native")
    fresh = _active_file(tmp_path, suffix="2", native_id="live-native")
    monkeypatch.setattr(recovery, "_private_root", lambda: tmp_path)
    calls = []

    def loaded(ref, *, job_id):
        calls.append((ref, job_id))
        return {**fresh, "verified_at": time.time() - 5}

    monkeypatch.setattr(recovery, "load_recovered_doppler_owned_session", loaded)
    result = recovery.load_recovered_doppler_session_for_native(
        persona_id=PERSONA, native_session_id="live-native",
    )
    assert result["session_ref"] == fresh["session_ref"]
    assert calls == [(fresh["session_ref"], JOB)]
    assert old["session_ref"] not in [ref for ref, _ in calls]

    _active_file(tmp_path, suffix="3", native_id="live-native")
    with pytest.raises(ValueError, match="unavailable"):
        recovery.load_recovered_doppler_session_for_native(
            persona_id=PERSONA, native_session_id="live-native",
        )


@pytest.mark.parametrize("changed", [
    "expired", "historical_session", "wrong_recipe", "wrong_marker",
    "wrong_success", "wrong_researcher",
])
@pytest.mark.asyncio
async def test_recovered_source_requires_exact_history_and_fresh_live_proof(
    monkeypatch, changed,
):
    native_id = "live-native"
    active = {
        "job_id": JOB, "persona_id": PERSONA,
        "native_session_id": native_id,
        "verified_account_record_id": "success-1", "review_marker": MARKER,
        "verified_at": time.time() - (7 * 3600 if changed == "expired" else 5),
    }
    if changed == "historical_session":
        active["native_session_id"] = "historical-native"
    if changed == "wrong_marker":
        active["review_marker"] = "h1_active_review_sha256:" + "d" * 64
    if changed == "wrong_success":
        active["verified_account_record_id"] = "other-success"
    receipt = {
        "envelope_id": "e" * 32, "target_handle": "doppler",
        "target_origin": ORIGIN, "persona_id": PERSONA,
        "recipe_id": "f" * 32 if changed != "wrong_recipe" else "0" * 32,
        "service_handle": "doppler_signup", "review_marker": MARKER,
        "verified_account_record_id": "success-1",
        "native_session_id": "historical-native",
    }
    source = SimpleNamespace(
        signature_is_valid=lambda: True,
        researcher_identity="other" if changed == "wrong_researcher" else "researcher",
    )
    envelope = SimpleNamespace(
        researcher_identity="researcher", authorization_basis=MARKER,
    )
    recipe = SimpleNamespace(
        service_handle="doppler_signup", provenance={"h1_review_marker": MARKER},
    )
    async def binding(_persona_id):
        return SimpleNamespace(session_id=native_id, current_url=ORIGIN + "/login/mfa/setup")

    monkeypatch.setattr(driver, "persona_session_binding", binding)
    monkeypatch.setattr(
        recovery, "load_recovered_doppler_session_for_native",
        lambda **_kwargs: active,
    )
    monkeypatch.setattr(h1_verified_signup_receipt, "load_verified_h1_receipt", lambda _job: receipt)
    monkeypatch.setattr(h1_account_sources, "load_recipe", lambda _id: recipe)
    monkeypatch.setattr(h1_account_sources, "get_envelope", lambda _id: source)
    vault = SimpleNamespace(verified_h1_account_successes=lambda **_kwargs: [
        SimpleNamespace(record_id="success-1"),
    ])
    persona = SimpleNamespace(persona_id=PERSONA)
    if changed:
        with pytest.raises(ValueError, match="recovered account source changed"):
            await h1_account_sources._checked_doppler_recovery_session(
                persona, recipe_id="f" * 32, target_origin=ORIGIN,
                envelope=envelope, vault=vault,
            )
    else:
        assert await h1_account_sources._checked_doppler_recovery_session(
            persona, recipe_id="f" * 32, target_origin=ORIGIN,
            envelope=envelope, vault=vault,
        ) == native_id


@pytest.mark.asyncio
async def test_recovered_source_admits_valid_proof(monkeypatch):
    # Exercise the positive branch of the same production validator above.
    native_id = "live-native"
    active = {
        "job_id": JOB, "persona_id": PERSONA,
        "native_session_id": native_id,
        "verified_account_record_id": "success-1", "review_marker": MARKER,
        "verified_at": time.time() - 5,
    }
    receipt = {
        "envelope_id": "e" * 32, "target_handle": "doppler",
        "target_origin": ORIGIN, "persona_id": PERSONA,
        "recipe_id": "f" * 32, "service_handle": "doppler_signup",
        "review_marker": MARKER, "verified_account_record_id": "success-1",
        "native_session_id": "historical-native",
    }
    async def binding(_persona_id):
        return SimpleNamespace(session_id=native_id, current_url=ORIGIN + "/login/mfa/setup")

    monkeypatch.setattr(driver, "persona_session_binding", binding)
    monkeypatch.setattr(recovery, "load_recovered_doppler_session_for_native", lambda **_kw: active)
    monkeypatch.setattr(h1_verified_signup_receipt, "load_verified_h1_receipt", lambda _id: receipt)
    monkeypatch.setattr(h1_account_sources, "load_recipe", lambda _id: SimpleNamespace(
        service_handle="doppler_signup", provenance={"h1_review_marker": MARKER},
    ))
    monkeypatch.setattr(h1_account_sources, "get_envelope", lambda _id: SimpleNamespace(
        signature_is_valid=lambda: True, researcher_identity="researcher",
    ))
    vault = SimpleNamespace(verified_h1_account_successes=lambda **_kw: [
        SimpleNamespace(record_id="success-1"),
    ])
    assert await h1_account_sources._checked_doppler_recovery_session(
        SimpleNamespace(persona_id=PERSONA), recipe_id="f" * 32,
        target_origin=ORIGIN,
        envelope=SimpleNamespace(researcher_identity="researcher", authorization_basis=MARKER),
        vault=vault,
    ) == native_id
