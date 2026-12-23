"""A backend restart cannot turn an unverified H1 signup into account proof."""

from __future__ import annotations

import hashlib
import json
import stat
from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from core.bounty.h1_native_resources import native_resource_manifest_digest
from core.foundry.authorization import save_envelope
from core.foundry.h1_pending_signup_receipt import (
    load_pending_h1_receipt,
    save_pending_h1_receipt,
    save_pending_h1_receipt_from_live_status,
)
from core.foundry.h1_staged_signup import h1_signup_recipe_review_token
from core.foundry.recipe_store import load_recipe, save_recipe
from core.foundry.signup import SignupJob, SignupJobState, SignupOrchestrator
from core.foundry.vault import PersonaVault
from core.server.routers import h1_pending_signup_resume as resume_router
from tests.unit.test_h1_staged_signup import MARKER, ORIGIN, SIGNUP_URL, USERNAME, _setup


@pytest.fixture(autouse=True)
def _private_foundry(monkeypatch, tmp_path):
    monkeypatch.setenv("SENTINELFORGE_PERSONA_VAULT", str(tmp_path / "personas"))
    monkeypatch.setenv("SENTINELFORGE_RECIPE_STORE", str(tmp_path / "recipes"))
    monkeypatch.setenv("SENTINELFORGE_AUTHZ_STORE", str(tmp_path / "authz"))
    monkeypatch.setenv("SENTINELFORGE_H1_PENDING_STORE", str(tmp_path / "pending"))


def _submitted_job(*, with_resource_manifest=False):
    _, recipe, persona, envelope = _setup()
    if with_resource_manifest:
        manifest = {
            "schema_version": 1, "h1_program_handle": "northerntechhq",
            "target_origin": ORIGIN, "h1_review_marker": MARKER,
            "source_url": SIGNUP_URL, "document_sha256": "c" * 64,
            "resources": [{
                "url": "https://static.example.test/signup.js",
                "resource_type": "script", "top_page_url": SIGNUP_URL,
            }],
        }
        digest = native_resource_manifest_digest(manifest)
        recipe.provenance.update({
            "native_resource_manifest": manifest,
            "native_resource_manifest_digest": digest,
        })
        save_recipe(recipe)
        envelope.authorization_basis = " ".join([
            MARKER, h1_signup_recipe_review_token(recipe), digest,
        ])
        envelope.sign()
        save_envelope(envelope)
    vault = PersonaVault()
    attempt = vault.reserve_h1_signup_attempt(
        persona_id=persona.persona_id,
        service_handle=recipe.service_handle,
        recipe_id=recipe.recipe_id,
        max_attempts=1, window_seconds=30 * 86400,
    )
    submitted = vault.transition_h1_signup_attempt(
        attempt_id=attempt.record_id,
        service_handle=recipe.service_handle,
        persona_id=persona.persona_id,
        recipe_id=recipe.recipe_id,
        outcome="submitted_unverified",
        evidence_ref=vault._h1_attempt_evidence(attempt.record_id, "submit", 1),
    )
    job = SignupJob(
        job_id="a" * 32,
        recipe_id=recipe.recipe_id,
        persona_id=persona.persona_id,
        service_handle=recipe.service_handle,
        state=SignupJobState.UNVERIFIED,
        envelope_id=envelope.envelope_id,
        native_session_id="native-session-1",
        h1_attempt_id=attempt.record_id,
        pending_window_id="b" * 32,
        h1_review_marker=MARKER,
        h1_recipe_token=h1_signup_recipe_review_token(recipe),
        h1_envelope_signature=envelope.attestation_signature,
        h1_persona_email_hash=hashlib.sha256(
            persona.email.strip().casefold().encode()
        ).hexdigest(),
        h1_target_origin=ORIGIN,
        h1_target_handle="northerntechhq",
        h1_submit_at=submitted.created_at,
    )
    return job, vault, persona


def test_private_receipt_round_trip_and_live_status_migration():
    job, _, persona = _submitted_job()
    path = save_pending_h1_receipt(job)
    loaded = load_pending_h1_receipt(job.job_id)
    assert path.exists()
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700
    assert loaded["source"] == "native_job"
    assert loaded["attempt_id"] == job.h1_attempt_id
    assert persona.email not in path.read_text()

    second = job.to_dict()
    second["job_id"] = "c" * 32
    migrated = save_pending_h1_receipt_from_live_status(second)
    assert load_pending_h1_receipt("c" * 32)["source"] == "operator_live_status"
    assert migrated.exists()


def test_receipt_refuses_tampering_and_completed_attempt():
    job, vault, _ = _submitted_job()
    path = save_pending_h1_receipt(job)
    changed = json.loads(path.read_text())
    changed["target_origin"] = "https://outside.example"
    path.write_text(json.dumps(changed))
    with pytest.raises(ValueError, match="authority changed"):
        load_pending_h1_receipt(job.job_id)

    path.unlink()
    save_pending_h1_receipt(job)
    vault.record_verified_h1_account(
        attempt_id=job.h1_attempt_id,
        service_handle=job.service_handle,
        persona_id=job.persona_id,
        recipe_id=job.recipe_id,
        evidence_ref="sha256:" + "1" * 64,
    )
    with pytest.raises(ValueError, match="submitted attempt"):
        load_pending_h1_receipt(job.job_id)


@pytest.mark.asyncio
async def test_resume_rebinds_exact_pending_session_without_account_proof(monkeypatch):
    job, vault, _ = _submitted_job()
    save_pending_h1_receipt(job)
    orch = SignupOrchestrator(vault=vault)
    monkeypatch.setattr(resume_router, "get_orchestrator", lambda: orch)
    monkeypatch.setattr(
        resume_router, "HackerOneClient",
        lambda: SimpleNamespace(credential_username=lambda: USERNAME),
    )
    calls = []

    class Snapshot:
        target_origin = ORIGIN
        target_url = SIGNUP_URL
        required_basis_marker = MARKER
        program = SimpleNamespace(policy="")

        def admit(self, envelope):
            calls.append(("admit", envelope.envelope_id))
            return SimpleNamespace(allows=lambda url: url == SIGNUP_URL)

    def fetch(_client, *, handle, target_url):
        calls.append(("review", handle, target_url))
        return Snapshot()

    async def binding(pending_id):
        calls.append(("binding", pending_id))
        return SimpleNamespace(
            session_id=job.native_session_id,
            current_url=ORIGIN + "/workplace/invites",
        )

    async def command(payload, timeout):
        calls.append(("native", payload["command"], payload["session_id"]))
        return {"form_count": 0}

    monkeypatch.setattr(resume_router, "fetch_h1_active_snapshot", fetch)
    monkeypatch.setattr(resume_router, "persona_session_binding", binding)
    monkeypatch.setattr(resume_router.node_manager, "send_command", command)
    result = await resume_router.resume_h1_pending_signup_endpoint(
        resume_router.H1PendingSignupResumeRequest(job_id=job.job_id), True,
    )
    assert result["state"] == "unverified"
    assert result["h1_resumed_from_receipt"] is True
    assert result["verified_account_record_id"] is None
    assert orch.get_job(job.job_id).h1_recovery is False
    assert calls == [
        ("review", "northerntechhq", SIGNUP_URL),
        ("admit", job.envelope_id),
        ("binding", job.pending_window_id),
        ("native", "h1_signup_page_diagnostic", job.native_session_id),
        ("binding", job.pending_window_id),
    ]
    with pytest.raises(HTTPException) as duplicate:
        await resume_router.resume_h1_pending_signup_endpoint(
            resume_router.H1PendingSignupResumeRequest(job_id=job.job_id), True,
        )
    assert duplicate.value.status_code == 409


@pytest.mark.asyncio
async def test_resume_refuses_changed_native_session_before_registration(monkeypatch):
    job, vault, _ = _submitted_job()
    save_pending_h1_receipt(job)
    orch = SignupOrchestrator(vault=vault)
    monkeypatch.setattr(resume_router, "get_orchestrator", lambda: orch)
    monkeypatch.setattr(
        resume_router, "HackerOneClient",
        lambda: SimpleNamespace(credential_username=lambda: USERNAME),
    )
    monkeypatch.setattr(resume_router, "fetch_h1_active_snapshot", lambda *_a, **_k:
                        SimpleNamespace(
                            target_origin=ORIGIN, target_url=SIGNUP_URL,
                            required_basis_marker=MARKER,
                            program=SimpleNamespace(policy=""),
                            admit=lambda _env: SimpleNamespace(allows=lambda _url: True),
                        ))

    async def wrong_binding(_pending_id):
        return SimpleNamespace(session_id="other-session", current_url=ORIGIN + "/")

    monkeypatch.setattr(resume_router, "persona_session_binding", wrong_binding)
    with pytest.raises(HTTPException) as refused:
        await resume_router.resume_h1_pending_signup_endpoint(
            resume_router.H1PendingSignupResumeRequest(job_id=job.job_id), True,
        )
    assert refused.value.detail == "h1_pending_signup_resume_unavailable"
    assert orch.get_job(job.job_id) is None


@pytest.mark.asyncio
@pytest.mark.parametrize("changed_at", [None, "before", "after"])
async def test_resume_pins_original_signed_resource_digest(monkeypatch, changed_at):
    job, vault, _ = _submitted_job(with_resource_manifest=True)
    save_pending_h1_receipt(job)
    digest = load_recipe(job.recipe_id).provenance["native_resource_manifest_digest"]
    orch = SignupOrchestrator(vault=vault)
    monkeypatch.setattr(resume_router, "get_orchestrator", lambda: orch)
    monkeypatch.setattr(
        resume_router, "HackerOneClient",
        lambda: SimpleNamespace(credential_username=lambda: USERNAME),
    )
    monkeypatch.setattr(resume_router, "fetch_h1_active_snapshot", lambda *_a, **_k:
                        SimpleNamespace(
                            target_origin=ORIGIN, target_url=SIGNUP_URL,
                            required_basis_marker=MARKER,
                            program=SimpleNamespace(policy=""),
                            admit=lambda _env: SimpleNamespace(allows=lambda _url: True),
                        ))
    bindings = 0
    commands = []

    async def binding(_pending_id):
        nonlocal bindings
        bindings += 1
        change = changed_at == ("before" if bindings == 1 else "after")
        return SimpleNamespace(
            session_id=job.native_session_id, current_url=SIGNUP_URL,
            native_resource_manifest_digest=(
                "h1_native_resource_sha256:" + "0" * 64 if change else digest
            ),
        )

    async def command(payload, timeout):
        commands.append(payload["command"])
        return {"form_count": 0}

    monkeypatch.setattr(resume_router, "persona_session_binding", binding)
    monkeypatch.setattr(resume_router.node_manager, "send_command", command)
    request = resume_router.H1PendingSignupResumeRequest(job_id=job.job_id)
    if changed_at is None:
        result = await resume_router.resume_h1_pending_signup_endpoint(request, True)
        assert result["state"] == "unverified"
        assert orch.get_job(job.job_id) is not None
    else:
        with pytest.raises(HTTPException) as refused:
            await resume_router.resume_h1_pending_signup_endpoint(request, True)
        assert refused.value.detail == "h1_pending_signup_resume_unavailable"
        assert orch.get_job(job.job_id) is None
    assert commands == ([] if changed_at == "before" else ["h1_signup_page_diagnostic"])
