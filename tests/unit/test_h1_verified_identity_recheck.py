"""A verified account may prove its retained own-user session once again."""

from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from core.foundry.authorization import create_envelope, get_envelope, save_envelope
from core.server.routers import h1_signup_verification as verify_router
from core.server.routers import h1_verified_identity_recheck as recheck
from core.wraith.bola_replay import (
    ReplayResponse, SessionBoundReplayResponse,
)
from tests.unit import test_h1_signup_verification as signup_tests
from tests.unit.test_h1_staged_signup import ORIGIN, USERNAME


@pytest.fixture(autouse=True)
def _isolated(monkeypatch, tmp_path):
    monkeypatch.setenv("SENTINELFORGE_PERSONA_VAULT", str(tmp_path / "personas"))
    monkeypatch.setenv("SENTINELFORGE_RECIPE_STORE", str(tmp_path / "recipes"))
    monkeypatch.setenv("SENTINELFORGE_AUTHZ_STORE", str(tmp_path / "authz"))
    verify_router._PACERS.clear()
    recheck._PACERS.clear()


def _verified(monkeypatch):
    identity_url = ORIGIN + "/workplace/" + "a" * 20 + "/getting-started"
    monkeypatch.setattr(signup_tests, "IDENTITY_URL", identity_url)
    monkeypatch.setattr(verify_router, "_DOPPLER_IDENTITY_ORIGIN", ORIGIN)
    monkeypatch.setattr(recheck, "_DOPPLER_ORIGIN", ORIGIN)
    email = USERNAME + "+alice@wearehackerone.com"
    html = (
        "<!doctype html><html><script>window.DOPPLER_CONFIG = "
        + json.dumps({"hydrationContext": {"user": {"email": email}}})
        + ";</script></html>"
    )
    job, persona, vault, calls = signup_tests._pending(
        monkeypatch, anonymous_status=200,
        anonymous_body='{"success":true,"next":"/login","csrf":"nonce"}',
        identity_body=html, authenticated_content_type="text/html; charset=utf-8",
    )
    original = get_envelope(job.envelope_id)
    original.target_handle = "doppler"
    original.sign()
    save_envelope(original)
    job.h1_envelope_signature = original.attestation_signature
    job.h1_target_handle = "doppler"
    pending_window_id = job.pending_window_id

    async def establish():
        request = verify_router.AccountVerificationRequest(
            identity_url=identity_url,
            email_pointer=verify_router._DOPPLER_EMAIL_POINTER,
            auth_mode="doppler_hydration_cookie",
        )
        review = await verify_router.review_h1_signup_account_endpoint(
            job.job_id, request, _=True,
        )
        envelope = create_envelope(
            researcher_identity=USERNAME, target_handle="doppler",
            authorized_origins=[ORIGIN],
            authorization_basis=review["review_marker"] + " " + review["profile_ref"],
            allowed_workflows=[review["workflow"]], disclosure_attestation=True,
        )
        return await verify_router.verify_h1_signup_account_endpoint(
            job.job_id,
            verify_router.VerifyAccountRequest(
                **request.model_dump(), profile_ref=review["profile_ref"],
                envelope_id=envelope.envelope_id,
            ), _=True,
        )

    result = asyncio.run(establish())
    assert result["state"] == "verified"
    receipt = {
        "job_id": job.job_id,
        "attempt_id": job.h1_attempt_id,
        "recipe_id": job.recipe_id,
        "persona_id": job.persona_id,
        "service_handle": job.service_handle,
        "envelope_id": job.envelope_id,
        "native_session_id": job.native_session_id,
        "pending_window_id": pending_window_id,
        "review_marker": job.h1_review_marker,
        "recipe_token": job.h1_recipe_token,
        "envelope_signature": job.h1_envelope_signature,
        "persona_email_hash": job.h1_persona_email_hash,
        "target_origin": job.h1_target_origin,
        "target_handle": job.h1_target_handle,
        "submit_at": job.h1_submit_at,
        "verified_account_record_id": job.verified_account_record_id,
        "identity_provenance_root": job.identity_provenance_root,
        "identity_capsule_id": job.identity_capsule_id,
        "identity_capsule_sha256": job.identity_capsule_sha256,
        "verification_envelope_id": job.verification_envelope_id,
        "verification_profile_ref": job.verification_profile_ref,
        "verification_identity_url": job.verification_identity_url,
        "verification_email_pointer": job.verification_email_pointer,
        "verification_auth_mode": job.verification_auth_mode,
    }
    monkeypatch.setattr(recheck, "load_verified_h1_receipt", lambda _: receipt)
    monkeypatch.setattr(recheck, "get_orchestrator", verify_router.get_orchestrator)
    monkeypatch.setattr(recheck, "persona_session_binding", verify_router.persona_session_binding)

    class NonpendingIdentityTransport(verify_router.SNDReplayTransport):
        async def send_bound(
            self, persona_id, session_id, request, *, omit_credentials=False,
            provisioned_identity_verification=False,
        ):
            assert provisioned_identity_verification is True
            response = await super().send_bound(
                persona_id, session_id, request,
                omit_credentials=omit_credentials, identity_verification=True,
            )
            return SessionBoundReplayResponse(
                response=response.response, persona=persona_id,
                session_id=session_id,
                auth_mode=(
                    "provisioned_anonymous_cookie_omit" if omit_credentials
                    else "provisioned_cookie_only"
                ),
            )

    monkeypatch.setattr(recheck, "SNDReplayTransport", NonpendingIdentityTransport)
    return job, persona, vault, calls, receipt


def _review_and_envelope(job):
    review = asyncio.run(recheck.review_verified_identity_recheck_endpoint(
        recheck.VerifiedIdentityRecheckRequest(job_id=job.job_id), _=True,
    ))
    envelope = create_envelope(
        researcher_identity=USERNAME, target_handle="doppler",
        authorized_origins=[ORIGIN],
        authorization_basis=review["review_marker"] + " " + review["review_ref"],
        allowed_workflows=[review["workflow"]], disclosure_attestation=True,
        max_accounts_per_service=0,
    )
    return review, envelope


def _execute(job, review, envelope):
    return asyncio.run(recheck.execute_verified_identity_recheck_endpoint(
        recheck.ExecuteVerifiedIdentityRecheckRequest(
            job_id=job.job_id, review_ref=review["review_ref"],
            envelope_id=envelope.envelope_id,
        ), _=True,
    ))


def test_recheck_proves_exact_alias_without_new_account_audit(monkeypatch):
    job, persona, vault, calls, _ = _verified(monkeypatch)
    before = vault.audit_records(persona_id=persona.persona_id)
    review, envelope = _review_and_envelope(job)

    result = _execute(job, review, envelope)

    assert result["state"] == "verified"
    assert result["proof_kind"] == "current_own_user_identity"
    assert result["reauth_completion_proven"] is False
    assert result["verified_account_record_id"] == job.verified_account_record_id
    assert result["identity_capsule_id"] != job.identity_capsule_id
    assert "native_session_id" not in result
    assert vault.verify_h1_identity_capsule(
        capsule_id=result["identity_capsule_id"],
        expected_sha256=result["identity_capsule_sha256"],
        expected_root=result["identity_provenance_root"],
    )
    assert vault.audit_records(persona_id=persona.persona_id) == before
    sends = [call for call in calls if call[0] == "send"]
    assert len(sends) == 4
    assert [call[5] for call in sends[-2:]] == [True, False]
    assert all(call[1] == job.persona_id for call in sends[-2:])
    assert all(call[3].url == review["identity_url"] for call in sends[-2:])
    assert all(call[3].redirect_mode == "manual" for call in sends[-2:])
    claim = recheck._claim_root() / f"claim-{envelope.envelope_id}.json"
    receipt = recheck._claim_root() / f"result-{envelope.envelope_id}.json"
    assert claim.stat().st_mode & 0o777 == 0o600
    assert receipt.stat().st_mode & 0o777 == 0o600
    assert persona.email not in receipt.read_text()

    with pytest.raises(HTTPException) as duplicate:
        _execute(job, review, envelope)
    assert duplicate.value.detail == "h1_verified_identity_recheck_envelope_used"
    assert len([call for call in calls if call[0] == "send"]) == 4


def test_recheck_wrong_workflow_refuses_before_target(monkeypatch):
    job, _, _, calls, _ = _verified(monkeypatch)
    review, envelope = _review_and_envelope(job)
    envelope.allowed_workflows = ["other"]
    envelope.sign()
    save_envelope(envelope)
    before = len([call for call in calls if call[0] == "send"])

    with pytest.raises(HTTPException) as denied:
        _execute(job, review, envelope)
    assert denied.value.status_code == 409
    assert len([call for call in calls if call[0] == "send"]) == before


def test_recheck_nonzero_account_budget_refuses_before_target(monkeypatch):
    job, _, _, calls, _ = _verified(monkeypatch)
    review, envelope = _review_and_envelope(job)
    envelope.max_accounts_per_service = 1
    envelope.sign()
    save_envelope(envelope)
    before = len([call for call in calls if call[0] == "send"])

    with pytest.raises(HTTPException) as denied:
        _execute(job, review, envelope)
    assert denied.value.status_code == 409
    assert len([call for call in calls if call[0] == "send"]) == before


def test_recheck_moved_native_window_refuses_before_target(monkeypatch):
    job, _, _, calls, _ = _verified(monkeypatch)
    review, envelope = _review_and_envelope(job)
    before = len([call for call in calls if call[0] == "send"])

    async def moved(_):
        return SimpleNamespace(session_id="another-session", current_url=ORIGIN + "/")

    monkeypatch.setattr(recheck, "persona_session_binding", moved)
    with pytest.raises(HTTPException) as denied:
        _execute(job, review, envelope)
    assert denied.value.status_code == 409
    assert len([call for call in calls if call[0] == "send"]) == before


def test_recheck_nonprivate_alias_file_refuses_before_target(monkeypatch):
    job, persona, vault, calls, _ = _verified(monkeypatch)
    review, envelope = _review_and_envelope(job)
    before = len([call for call in calls if call[0] == "send"])
    (vault._dir / f"persona-{persona.persona_id}.json").chmod(0o644)

    with pytest.raises(HTTPException) as denied:
        _execute(job, review, envelope)
    assert denied.value.status_code == 409
    assert len([call for call in calls if call[0] == "send"]) == before


def test_recheck_stale_h1_review_refuses_before_target(monkeypatch):
    job, _, _, calls, receipt = _verified(monkeypatch)
    review, envelope = _review_and_envelope(job)
    before = len([call for call in calls if call[0] == "send"])

    monkeypatch.setattr(
        verify_router, "fetch_h1_active_snapshot",
        lambda *_args, **_kwargs: SimpleNamespace(
            target_origin=ORIGIN,
            target_url=receipt["verification_identity_url"],
            required_basis_marker="h1_active_review_sha256:" + "0" * 64,
            review_digest="0" * 64,
            program=SimpleNamespace(policy=""),
        ),
    )
    with pytest.raises(HTTPException) as denied:
        _execute(job, review, envelope)
    assert denied.value.status_code == 409
    assert len([call for call in calls if call[0] == "send"]) == before


def test_recheck_public_identity_control_refuses_authenticated_get(monkeypatch):
    job, persona, _, calls, _ = _verified(monkeypatch)
    review, envelope = _review_and_envelope(job)
    original_transport = recheck.SNDReplayTransport

    class PublicControlTransport(original_transport):
        async def send_bound(self, pending_id, session_id, request, **kw):
            response = await super().send_bound(pending_id, session_id, request, **kw)
            if not kw.get("omit_credentials"):
                return response
            return SessionBoundReplayResponse(
                response=ReplayResponse(
                    status=200,
                    body=json.dumps({"email": persona.email}),
                    headers={"content-type": "application/json"},
                ),
                persona=pending_id, session_id=session_id,
                auth_mode="provisioned_anonymous_cookie_omit",
            )

    monkeypatch.setattr(recheck, "SNDReplayTransport", PublicControlTransport)
    with pytest.raises(HTTPException) as unproven:
        _execute(job, review, envelope)
    assert unproven.value.detail == "h1_verified_identity_recheck_public_or_unproven"
    assert len([call for call in calls if call[0] == "send"]) == 3


def test_recheck_different_authenticated_alias_consumes_envelope(monkeypatch):
    job, persona, vault, calls, _ = _verified(monkeypatch)
    review, envelope = _review_and_envelope(job)
    before_audit = vault.audit_records(persona_id=persona.persona_id)
    original_transport = recheck.SNDReplayTransport

    class OtherUserTransport(original_transport):
        async def send_bound(self, pending_id, session_id, request, **kw):
            response = await super().send_bound(pending_id, session_id, request, **kw)
            if kw.get("omit_credentials"):
                return response
            body = (
                "<html><script>window.DOPPLER_CONFIG = "
                + json.dumps({"hydrationContext": {
                    "user": {"email": "someone-else@example.test"},
                }}) + ";</script></html>"
            )
            return SessionBoundReplayResponse(
                response=ReplayResponse(
                    status=200, body=body, headers={"content-type": "text/html"},
                ), persona=pending_id, session_id=session_id,
                auth_mode="provisioned_cookie_only",
            )

    monkeypatch.setattr(recheck, "SNDReplayTransport", OtherUserTransport)
    with pytest.raises(HTTPException) as mismatch:
        _execute(job, review, envelope)
    assert mismatch.value.detail == "h1_verified_identity_recheck_mismatch"
    assert vault.audit_records(persona_id=persona.persona_id) == before_audit
    assert not (recheck._claim_root() / f"result-{envelope.envelope_id}.json").exists()
    assert len([call for call in calls if call[0] == "send"]) == 4
    with pytest.raises(HTTPException) as duplicate:
        _execute(job, review, envelope)
    assert duplicate.value.detail == "h1_verified_identity_recheck_envelope_used"
