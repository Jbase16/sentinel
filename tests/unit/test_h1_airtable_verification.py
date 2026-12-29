"""Only the exact Airtable two-transport identity contract can verify signup."""

import asyncio
from dataclasses import replace
import json
from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from core.foundry.authorization import AuthorizationEnvelope, create_envelope, get_envelope, save_envelope
from core.foundry.h1_airtable_anonymous import AIRTABLE_IDENTITY_URL
from core.foundry.h1_airtable_identity import MAX_AIRTABLE_IDENTITY_BYTES
from core.foundry.signup import SignupJobState
from core.server.routers import h1_signup_verification as router
from tests.unit import test_h1_signup_verification as existing
from tests.unit import test_h1_staged_signup as staged
from tests.unit.test_h1_airtable_anonymous import expected_control


@pytest.fixture(autouse=True)
def isolated(monkeypatch, tmp_path):
    monkeypatch.setenv("SENTINELFORGE_PERSONA_VAULT", str(tmp_path / "personas"))
    monkeypatch.setenv("SENTINELFORGE_RECIPE_STORE", str(tmp_path / "recipes"))
    monkeypatch.setenv("SENTINELFORGE_AUTHZ_STORE", str(tmp_path / "authz"))
    monkeypatch.setenv("SENTINELFORGE_H1_PENDING_STORE", str(tmp_path / "pending"))
    router._PACERS.clear()


def page(email, *, verified=True):
    return '<script>window.initData=' + json.dumps({"sessionUserId": "usrAlice"}) + ';window.resolveLiveappDataPromise(' + json.dumps({
        "sessionUserId": "usrAlice", "isLoggedIn": True, "isPubliclyShared": False,
        "rawUsers": {"usrAlice": {"id": "usrAlice", "email": email, "isEmailVerified": verified}},
    }) + ');</script>'


def pending(monkeypatch, *, verified=True, email=None, control=None, persist=False, **kwargs):
    origin = AIRTABLE_IDENTITY_URL[:-1]
    monkeypatch.setattr(existing, "ORIGIN", origin)
    monkeypatch.setattr(existing, "IDENTITY_URL", AIRTABLE_IDENTITY_URL)
    monkeypatch.setattr(staged, "ORIGIN", origin)
    monkeypatch.setattr(staged, "SIGNUP_URL", origin + "/signup")
    job, persona, vault, calls = existing._pending(monkeypatch,
        identity_body=page(email or staged.USERNAME + "+alice@wearehackerone.com", verified=verified),
        authenticated_content_type="text/html; charset=utf-8", persist_receipt=persist, **kwargs)
    original = get_envelope(job.envelope_id)
    original.target_handle = "airtable"
    original.sign()
    save_envelope(original)
    job.h1_envelope_signature = original.attestation_signature
    job.h1_target_handle = "airtable"
    job.h1_submit_at = vault.submitted_h1_attempt(
        attempt_id=job.h1_attempt_id, service_handle=job.service_handle,
    )[1].created_at

    async def anonymous(*, researcher_username, authorize_request):
        authorize_request()
        calls.append(("anonymous", researcher_username))
        return control or expected_control()
    monkeypatch.setattr(router, "fetch_airtable_anonymous_control", anonymous)
    class Pacer:
        async def before_request(self):
            return None
    router._PACERS["airtable"] = Pacer()
    if persist:
        from core.foundry.h1_pending_signup_receipt import save_pending_h1_receipt
        save_pending_h1_receipt(job)
    return job, persona, vault, calls


async def request_for(job):
    profile = router.AccountVerificationRequest(
        identity_url=AIRTABLE_IDENTITY_URL, email_pointer=router._AIRTABLE_EMAIL_POINTER,
        auth_mode="airtable_hydration_cookie",
    )
    review = await router.review_h1_signup_account_endpoint(job.job_id, profile, _=True)
    envelope = create_envelope(researcher_identity=staged.USERNAME, target_handle="airtable",
        authorized_origins=[AIRTABLE_IDENTITY_URL[:-1]],
        authorization_basis=review["review_marker"] + " " + review["profile_ref"],
        allowed_workflows=[review["workflow"]], disclosure_attestation=True, max_accounts_per_service=0)
    return router.VerifyAccountRequest(**profile.model_dump(),
        profile_ref=review["profile_ref"], envelope_id=envelope.envelope_id)


def test_airtable_identity_verifies_and_persists_exact_new_mode(monkeypatch):
    job, persona, vault, calls = pending(monkeypatch, persist=True)
    async def run():
        return await router.verify_h1_signup_account_endpoint(job.job_id, await request_for(job), _=True)
    result = asyncio.run(run())
    assert result["state"] == "verified"
    assert result["account_verification_auth_mode"] == "airtable_hydration_cookie"
    assert len(vault.active_account_successes(service_handle=job.service_handle)) == 1
    sends = [entry for entry in calls if entry[0] == "send"]
    assert len(sends) == 1 and not sends[0][5]
    assert sends[0][3].max_response_chars == MAX_AIRTABLE_IDENTITY_BYTES
    assert sends[0][3].headers == {"X-HackerOne-Research": staged.USERNAME}
    assert sends[0][3].redirect_mode == "manual"
    assert len([entry for entry in calls if entry[0] == "anonymous"]) == 1
    from core.foundry.h1_verified_signup_receipt import load_verified_h1_receipt
    receipt = load_verified_h1_receipt(job.job_id)
    assert receipt["verification_auth_mode"] == "airtable_hydration_cookie"
    capsule = (vault._dir / "h1_identity_capsules" / (job.identity_capsule_id + ".capsule")).read_text()
    assert persona.email not in capsule


@pytest.mark.parametrize("change", [
    {"status": 0}, {"status": 401}, {"status": 302},
    {"location": "https://staging.airtable.com/login"}, {"body_bytes": 0},
    {"body_sha256": "a" * 64}, {"content_type": "text/html"}, {"body_truncated": True},
])
def test_other_anonymous_responses_never_reach_authenticated_read(monkeypatch, change):
    job, _, vault, calls = pending(monkeypatch, control=replace(expected_control(), **change))
    async def run():
        with pytest.raises(HTTPException, match="h1_account_identity_public_or_unproven"):
            await router.verify_h1_signup_account_endpoint(job.job_id, await request_for(job), _=True)
    asyncio.run(run())
    assert not [entry for entry in calls if entry[0] in {"send", "rekey"}]
    assert vault.active_account_successes(service_handle=job.service_handle) == []


@pytest.mark.parametrize("change", [{"verified": False}, {"email": "other@example.test"}, {"body_truncated": True}])
def test_unconfirmed_mismatched_or_truncated_identity_never_records_account(monkeypatch, change):
    job, _, vault, calls = pending(monkeypatch, **change)
    async def run():
        with pytest.raises(HTTPException):
            await router.verify_h1_signup_account_endpoint(job.job_id, await request_for(job), _=True)
    asyncio.run(run())
    assert job.state is SignupJobState.UNVERIFIED
    assert not [entry for entry in calls if entry[0] == "rekey"]
    assert vault.active_account_successes(service_handle=job.service_handle) == []


@pytest.mark.parametrize("change", ["program", "origin", "path", "pointer"])
def test_airtable_mode_cannot_be_rebound_to_another_target(monkeypatch, change):
    job, _, _, calls = pending(monkeypatch)
    url, pointer = AIRTABLE_IDENTITY_URL, router._AIRTABLE_EMAIL_POINTER
    if change == "program":
        job.h1_target_handle = "other"
    elif change == "origin":
        job.h1_target_origin = "https://other.example.test"
        url = job.h1_target_origin + "/"
    elif change == "path":
        url += "account"
    else:
        pointer = "/email"
    with pytest.raises(ValueError, match="auth_mode_invalid"):
        router._review(job, identity_url=url, email_pointer=pointer, auth_mode="airtable_hydration_cookie")
    assert not [entry for entry in calls if entry[0] in {"send", "anonymous"}]


def test_window_change_after_anonymous_control_prevents_authenticated_read(monkeypatch):
    job, _, vault, calls = pending(monkeypatch)
    original = router.persona_session_binding
    async def binding(persona_id):
        if any(entry[0] == "anonymous" for entry in calls):
            return SimpleNamespace(session_id="changed", current_url=AIRTABLE_IDENTITY_URL)
        return await original(persona_id)
    monkeypatch.setattr(router, "persona_session_binding", binding)
    async def run():
        with pytest.raises(HTTPException, match="h1_account_identity_unavailable"):
            await router.verify_h1_signup_account_endpoint(job.job_id, await request_for(job), _=True)
    asyncio.run(run())
    assert not [entry for entry in calls if entry[0] in {"send", "rekey"}]
    assert vault.active_account_successes(service_handle=job.service_handle) == []


@pytest.mark.parametrize("after", ["anonymous", "send"])
def test_expiry_after_either_response_prevents_account_record(monkeypatch, after):
    job, _, vault, calls = pending(monkeypatch)
    expired = AuthorizationEnvelope.is_expired
    async def run():
        request = await request_for(job)
        def now_expired(envelope, *, now=None):
            if envelope.envelope_id == request.envelope_id and any(entry[0] == after for entry in calls):
                return True
            return expired(envelope, now=now)
        monkeypatch.setattr(AuthorizationEnvelope, "is_expired", now_expired)
        with pytest.raises(HTTPException, match="h1_account_identity_unavailable"):
            await router.verify_h1_signup_account_endpoint(job.job_id, request, _=True)
    asyncio.run(run())
    assert len([entry for entry in calls if entry[0] == "anonymous"]) == 1
    assert len([entry for entry in calls if entry[0] == "send"]) == (1 if after == "send" else 0)
    assert not [entry for entry in calls if entry[0] == "rekey"]
    assert vault.active_account_successes(service_handle=job.service_handle) == []


def test_profile_binds_both_transports_and_exact_anonymous_control(monkeypatch):
    job, _, _, _ = pending(monkeypatch)
    recorded = []
    original = router.stable_hash
    def observe(namespace, value):
        recorded.append(value)
        return original(namespace, value)
    monkeypatch.setattr(router, "stable_hash", observe)
    asyncio.run(request_for(job))
    profile = recorded[-1]
    assert profile["authentication_differential"] == "credential_free_httpx_exact_redirect_then_bound_native_cookie_hydration"
    contract = profile["airtable_identity_contract"]
    assert contract["anonymous_transport"] == "credential_free_httpx"
    assert contract["authenticated_transport"] == "session_bound_native_cookie"
    assert contract["request_headers"] == {"X-HackerOne-Research": staged.USERNAME}
    assert contract["anonymous_body_sha256"] == expected_control().body_sha256
    assert contract["require_email_verified"] is True
