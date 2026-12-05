"""A pending H1 signup gets a persona window only after independent identity proof."""

from __future__ import annotations

import asyncio
import hashlib
import json
import sys
import time
from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from core.foundry.authorization import create_envelope, get_envelope, save_envelope
from core.foundry.h1_staged_signup import h1_signup_recipe_review_token
from core.foundry.krisp_stage_recipe import (
    API_ORIGIN as KRISP_API_ORIGIN,
    API_SIGNUP_URLS as KRISP_API_SIGNUP_URLS,
    AUTHORIZED_ORIGINS as KRISP_AUTHORIZED_ORIGINS,
    ORIGIN as KRISP_APP_ORIGIN,
    SERVICE_HANDLE as KRISP_SERVICE_HANDLE,
    SIGNUP_URL as KRISP_SIGNUP_URL,
    build_krisp_stage_signup_recipe,
)
from core.foundry.recipe_store import save_recipe
from core.foundry.signup import SignupJob, SignupJobState, SignupOrchestrator
from core.foundry.vault import PersonaVault
from core.server.routers import h1_signup_verification as verify_router
from core.wraith.bola_replay import (
    ReplayRequest,
    ReplayResponse,
    SNDReplayTransport,
    SessionBoundReplayResponse,
)
from tests.unit.test_h1_staged_signup import MARKER, ORIGIN, USERNAME, _setup

IDENTITY_URL = ORIGIN + "/api/management/v1/useradm/users/me"
KRISP_IDENTITY_URL = KRISP_API_ORIGIN + "/v2/user/profile/2"
KRISP_APP_MARKER = "h1_active_review_sha256:" + "a" * 64
KRISP_API_MARKER = "h1_active_review_sha256:" + "b" * 64


@pytest.fixture(autouse=True)
def _isolated_foundry(monkeypatch, tmp_path):
    monkeypatch.setenv("SENTINELFORGE_PERSONA_VAULT", str(tmp_path / "personas"))
    monkeypatch.setenv("SENTINELFORGE_RECIPE_STORE", str(tmp_path / "recipes"))
    monkeypatch.setenv("SENTINELFORGE_AUTHZ_STORE", str(tmp_path / "authz"))
    verify_router._PACERS.clear()


def _pending(
    monkeypatch, *, identity_email=None, marker=MARKER, scope_allows=True,
    identity_status=200, identity_body=None, body_truncated=False,
    anonymous_status=401, anonymous_echo=False, anonymous_body=None,
    authenticated_content_type=None, policy="", persist_receipt=False,
):
    _, recipe, persona, original = _setup()
    vault = PersonaVault()
    attempt = vault.reserve_h1_signup_attempt(
        persona_id=persona.persona_id, service_handle=recipe.service_handle,
        recipe_id=recipe.recipe_id, max_attempts=1, window_seconds=30 * 86400,
    )
    vault.transition_h1_signup_attempt(
        attempt_id=attempt.record_id, service_handle=recipe.service_handle,
        persona_id=persona.persona_id, recipe_id=recipe.recipe_id,
        outcome="submitted_unverified",
        evidence_ref=vault._h1_attempt_evidence(attempt.record_id, "submit", 1),
    )
    job = SignupJob(
        job_id="a" * 32, recipe_id=recipe.recipe_id,
        persona_id=persona.persona_id, service_handle=recipe.service_handle,
        state=SignupJobState.UNVERIFIED,
        envelope_id=original.envelope_id,
        native_session_id="native-session-1",
        h1_attempt_id=attempt.record_id,
        pending_window_id="b" * 32,
        h1_review_marker=MARKER,
        h1_recipe_token=h1_signup_recipe_review_token(recipe),
        h1_envelope_signature=original.attestation_signature,
        h1_submit_at=time.time(),
        h1_persona_email_hash=hashlib.sha256(
            persona.email.strip().casefold().encode()
        ).hexdigest(),
        h1_target_origin=ORIGIN,
        h1_target_handle="northerntechhq",
    )
    orch = SignupOrchestrator(vault=vault)
    orch._jobs[job.job_id] = job
    monkeypatch.setattr(verify_router, "get_orchestrator", lambda: orch)
    monkeypatch.setattr(
        verify_router, "HackerOneClient",
        lambda: SimpleNamespace(credential_username=lambda: USERNAME),
    )
    calls = []

    class Admission:
        def allows(self, url):
            calls.append(("allows", url))
            return scope_allows and url == IDENTITY_URL

    class Snapshot:
        program = SimpleNamespace(policy=policy)
        required_basis_marker = marker
        review_digest = marker.split(":")[-1]
        target_origin = ORIGIN
        target_url = IDENTITY_URL

        def admit(self, envelope):
            calls.append(("admit", envelope.envelope_id))
            if marker not in envelope.authorization_basis.split():
                raise ValueError("marker absent")
            return Admission()

    def fetch(_client, *, handle, target_url):
        calls.append(("fetch", handle, target_url))
        if not scope_allows:
            raise verify_router.H1ActiveAdmissionError("h1_active_target_not_bounty_eligible")
        return Snapshot()

    monkeypatch.setattr(verify_router, "fetch_h1_active_snapshot", fetch)
    rekeyed = False

    async def binding(persona_id):
        calls.append(("binding", persona_id))
        if persona_id == job.pending_window_id and not rekeyed:
            return SimpleNamespace(session_id=job.native_session_id, current_url=ORIGIN + "/signup")
        if persona_id == job.persona_id and rekeyed:
            return SimpleNamespace(session_id=job.native_session_id, current_url=ORIGIN + "/dashboard")
        raise verify_router.PersonaWindowUnavailable("not registered")

    async def rekey(pending_window_id, persona_id, session_id):
        nonlocal rekeyed
        calls.append(("rekey", pending_window_id, persona_id, session_id))
        rekeyed = True

    monkeypatch.setattr(verify_router, "persona_session_binding", binding)
    monkeypatch.setattr(verify_router, "rekey_pending_persona_window", rekey)
    # These synthetic verification tests do not create the durable pending
    # receipt that production signup writes before its first submit.
    if not persist_receipt:
        monkeypatch.setattr(verify_router, "_persist_verified_resume_receipt", lambda job: None)

    class Transport:
        def __init__(self, *, scope_filter):
            self.scope_filter = scope_filter

        async def send_bound(
            self, pending_id, session_id, request, *,
            mender_stage_own_user_jwt=False, omit_credentials=False,
            identity_verification=False,
        ):
            calls.append((
                "send", pending_id, session_id, request,
                mender_stage_own_user_jwt, omit_credentials,
            ))
            assert self.scope_filter(request.url)
            assert identity_verification is True
            return SessionBoundReplayResponse(
                response=ReplayResponse(
                    status=(anonymous_status if omit_credentials else identity_status),
                    body=(
                        '{"email":"' + persona.email + '"}'
                        if omit_credentials and anonymous_echo
                        else anonymous_body if omit_credentials
                        and anonymous_body is not None
                        else "" if omit_credentials
                        else identity_body if identity_body is not None
                        else '{"email":"' + (identity_email or persona.email) + '"}'
                    ),
                    body_truncated=(False if omit_credentials else body_truncated),
                    headers=(
                        {"content-type": "application/json"}
                        if omit_credentials and anonymous_body is not None
                        else
                        {"content-type": authenticated_content_type}
                        if not omit_credentials and authenticated_content_type
                        else {}
                    ),
                ),
                persona=pending_id,
                session_id=session_id,
                auth_mode=(
                    "anonymous_cookie_omit" if omit_credentials else
                    "mender_stage_own_user_jwt" if mender_stage_own_user_jwt
                    else "cookie_only"
                ),
            )

    monkeypatch.setattr(verify_router, "SNDReplayTransport", Transport)
    return job, persona, vault, calls


def _pending_krisp(monkeypatch, *, api_marker=KRISP_API_MARKER,
                   authenticated_status=200, anonymous_status=401):
    persona = PersonaVault().add_persona(
        label="Krisp Alice", email="research+alice@wearehackerone.com",
    )
    recipe = build_krisp_stage_signup_recipe(
        KRISP_APP_MARKER, api_review_marker=KRISP_API_MARKER,
        researcher_username=USERNAME,
    )
    save_recipe(recipe)
    original = create_envelope(
        researcher_identity=USERNAME, target_handle="krisp",
        authorized_origins=list(KRISP_AUTHORIZED_ORIGINS),
        authorization_basis=(
            f"{KRISP_APP_MARKER} {KRISP_API_MARKER} "
            f"{h1_signup_recipe_review_token(recipe)}"
        ),
        allowed_workflows=[KRISP_SERVICE_HANDLE],
        signup_persona_ids_by_origin={KRISP_APP_ORIGIN: [persona.persona_id]},
        signup_recipe_ids_by_origin={KRISP_APP_ORIGIN: recipe.recipe_id},
        disclosure_attestation=True,
    )
    vault = PersonaVault()
    attempt = vault.reserve_h1_signup_attempt(
        persona_id=persona.persona_id, service_handle=recipe.service_handle,
        recipe_id=recipe.recipe_id, max_attempts=2, window_seconds=30 * 86400,
    )
    vault.transition_h1_signup_attempt(
        attempt_id=attempt.record_id, service_handle=recipe.service_handle,
        persona_id=persona.persona_id, recipe_id=recipe.recipe_id,
        outcome="submitted_unverified",
        evidence_ref=vault._h1_attempt_evidence(attempt.record_id, "submit", 1),
    )
    job = SignupJob(
        job_id="c" * 32, recipe_id=recipe.recipe_id,
        persona_id=persona.persona_id, service_handle=recipe.service_handle,
        state=SignupJobState.UNVERIFIED, envelope_id=original.envelope_id,
        native_session_id="native-krisp-session", h1_attempt_id=attempt.record_id,
        pending_window_id="d" * 32, h1_review_marker=KRISP_APP_MARKER,
        h1_recipe_token=h1_signup_recipe_review_token(recipe),
        h1_envelope_signature=original.attestation_signature,
        h1_submit_at=time.time(),
        h1_persona_email_hash=hashlib.sha256(
            persona.email.strip().casefold().encode()
        ).hexdigest(),
        h1_target_origin=KRISP_APP_ORIGIN, h1_target_handle="krisp",
    )
    orch = SignupOrchestrator(vault=vault)
    orch._jobs[job.job_id] = job
    monkeypatch.setattr(verify_router, "get_orchestrator", lambda: orch)
    monkeypatch.setattr(
        verify_router, "HackerOneClient",
        lambda: SimpleNamespace(credential_username=lambda: USERNAME),
    )
    calls = []

    class Admission:
        def allows(self, url):
            calls.append(("allows", url))
            return url == KRISP_IDENTITY_URL

    class Snapshot:
        program = SimpleNamespace(policy="")

        def __init__(self, url):
            self.target_url = url
            self.target_origin = (
                KRISP_APP_ORIGIN if url == KRISP_SIGNUP_URL else KRISP_API_ORIGIN
            )
            self.required_basis_marker = (
                KRISP_APP_MARKER if self.target_origin == KRISP_APP_ORIGIN
                else api_marker
            )
            self.review_digest = self.required_basis_marker.split(":")[-1]

        def admit(self, envelope):
            calls.append(("admit", envelope.envelope_id))
            if self.required_basis_marker not in envelope.authorization_basis.split():
                raise ValueError("review marker absent")
            return Admission()

    def fetch(_client, *, handle, target_url):
        calls.append(("fetch", handle, target_url))
        if target_url not in (
            KRISP_SIGNUP_URL, *KRISP_API_SIGNUP_URLS, KRISP_IDENTITY_URL,
        ):
            raise verify_router.H1ActiveAdmissionError("path outside scope")
        return Snapshot(target_url)

    monkeypatch.setattr(verify_router, "fetch_h1_active_snapshot", fetch)

    async def binding(persona_id):
        calls.append(("binding", persona_id))
        return SimpleNamespace(
            session_id=job.native_session_id,
            current_url=KRISP_APP_ORIGIN + "/verify",
        )

    async def rekey(pending_id, persona_id, session_id):
        calls.append(("rekey", pending_id, persona_id, session_id))

    monkeypatch.setattr(verify_router, "persona_session_binding", binding)
    monkeypatch.setattr(verify_router, "rekey_pending_persona_window", rekey)

    class Transport:
        def __init__(self, *, scope_filter):
            self.scope_filter = scope_filter

        async def send_bound(self, pending_id, session_id, request, *,
                             omit_credentials=False,
                             identity_verification=False,
                             krisp_stage_user_profile_bearer=False):
            calls.append((
                "send", pending_id, session_id, request,
                omit_credentials, identity_verification,
                krisp_stage_user_profile_bearer,
            ))
            assert self.scope_filter(request.url)
            assert request.headers == {}
            assert identity_verification is True
            return SessionBoundReplayResponse(
                response=ReplayResponse(
                    status=(anonymous_status if omit_credentials
                            else authenticated_status),
                    body=("" if omit_credentials
                          else '{"email":"' + persona.email + '"}'),
                ),
                persona=pending_id, session_id=session_id,
                auth_mode=("anonymous_cookie_omit" if omit_credentials
                           else "krisp_stage_user_profile_bearer"),
            )

    monkeypatch.setattr(verify_router, "SNDReplayTransport", Transport)
    return job, persona, vault, calls


async def _review_and_envelope(
    job, *, auth_mode="cookie_only", email_pointer="/email",
):
    request = verify_router.AccountVerificationRequest(
        identity_url=IDENTITY_URL, email_pointer=email_pointer,
        auth_mode=auth_mode,
    )
    review = await verify_router.review_h1_signup_account_endpoint(
        job.job_id, request, _=True,
    )
    verification = create_envelope(
        researcher_identity=USERNAME,
        target_handle="northerntechhq",
        authorized_origins=[ORIGIN],
        authorization_basis=f"{review['review_marker']} {review['profile_ref']}",
        allowed_workflows=[review["workflow"]],
        disclosure_attestation=True,
    )
    return verify_router.VerifyAccountRequest(
        identity_url=IDENTITY_URL, email_pointer=email_pointer,
        auth_mode=auth_mode, profile_ref=review["profile_ref"],
        envelope_id=verification.envelope_id,
    )


async def _krisp_review_and_envelope(job):
    request = verify_router.AccountVerificationRequest(
        identity_url=KRISP_IDENTITY_URL, email_pointer="/email",
        auth_mode="krisp_stage_user_profile_bearer",
    )
    review = await verify_router.review_h1_signup_account_endpoint(
        job.job_id, request, _=True,
    )
    assert review["target_origin"] == KRISP_API_ORIGIN
    verification = create_envelope(
        researcher_identity=review["researcher_identity"],
        target_handle=review["target_handle"],
        authorized_origins=[review["target_origin"]],
        authorization_basis=f"{review['review_marker']} {review['profile_ref']}",
        allowed_workflows=[review["workflow"]],
        disclosure_attestation=True,
    )
    return verify_router.VerifyAccountRequest(
        identity_url=KRISP_IDENTITY_URL, email_pointer="/email",
        auth_mode="krisp_stage_user_profile_bearer",
        profile_ref=review["profile_ref"], envelope_id=verification.envelope_id,
    )


def _krisp_recovery_setup(monkeypatch, *, authenticated_status=200):
    old, persona, vault, calls = _pending_krisp(
        monkeypatch, authenticated_status=authenticated_status,
    )
    orch = verify_router.get_orchestrator()
    orch._jobs.clear()  # The prior backend's in-memory signup job was lost.
    original_fetch = verify_router.fetch_h1_active_snapshot
    entry_url = KRISP_APP_ORIGIN + "/"

    def fetch(client, *, handle, target_url):
        if target_url == entry_url:
            return SimpleNamespace(
                target_url=entry_url,
                target_origin=KRISP_APP_ORIGIN,
                required_basis_marker=KRISP_APP_MARKER,
                admit=lambda _envelope: SimpleNamespace(
                    allows=lambda url: url == entry_url,
                ),
            )
        return original_fetch(client, handle=handle, target_url=target_url)

    monkeypatch.setattr(verify_router, "fetch_h1_active_snapshot", fetch)

    class Driver:
        session_id = "native-krisp-recovery-session"

        @classmethod
        async def launch(cls, *, headless):
            calls.append(("launch", headless))
            return cls()

        async def restrict_to_origins(
            self, origins, *, lockdown_mode, challenge_resource_profile,
        ):
            calls.append((
                "restrict", origins, lockdown_mode, challenge_resource_profile,
            ))

        def set_h1_research_username(self, username):
            calls.append(("username", username))

        async def navigate(self, url):
            calls.append(("navigate", url))

        async def current_url(self):
            return entry_url

        async def retain_for_persona(self, pending_id, *, pending_verification):
            calls.append(("retain", pending_id, pending_verification))

        async def close(self):
            calls.append(("close",))

    monkeypatch.setattr(verify_router, "GhostNativeDriver", Driver)

    async def binding(pending_id):
        job = next(iter(orch._jobs.values()))
        calls.append(("binding", pending_id))
        return SimpleNamespace(
            session_id=job.native_session_id,
            current_url=entry_url,
        )

    monkeypatch.setattr(verify_router, "persona_session_binding", binding)
    return old, persona, vault, calls


async def _start_krisp_recovery(attempt_id):
    review = await verify_router.review_krisp_account_recovery_endpoint(
        verify_router.KrispRecoveryReviewRequest(attempt_id=attempt_id), _=True,
    )
    envelope = create_envelope(
        researcher_identity=review["researcher_identity"],
        target_handle=review["target_handle"],
        authorized_origins=review["authorized_origins"],
        authorization_basis=(
            f"{review['entry_review_marker']} "
            f"{review['identity_review_marker']} {review['review_ref']}"
        ),
        allowed_workflows=[review["workflow"]],
        disclosure_attestation=True,
    )
    started = await verify_router.start_krisp_account_recovery_endpoint(
        verify_router.KrispRecoveryStartRequest(
            attempt_id=attempt_id, review_ref=review["review_ref"],
            envelope_id=envelope.envelope_id,
        ),
        _=True,
    )
    return review, started


def test_krisp_recovery_verifies_fresh_session_without_rewriting_counted_signup(
    monkeypatch,
):
    old, persona, vault, calls = _krisp_recovery_setup(monkeypatch)
    audit_before = [record.to_dict() for record in vault.audit_records()]

    async def scenario():
        review, started = await _start_krisp_recovery(old.h1_attempt_id)
        assert review["historical_signup_envelope_attribution"] == "unproven"
        assert review["submitted_attempt_remains_counted"] is True
        assert started["h1_recovery"] is True
        assert started["h1_attempt_id"] == old.h1_attempt_id
        assert started["state"] == "unverified"
        job = verify_router.get_orchestrator().get_job(started["job_id"])
        request = await _krisp_review_and_envelope(job)
        verified = await verify_router.verify_h1_signup_account_endpoint(
            job.job_id, request, _=True,
        )
        return verified

    result = asyncio.run(scenario())
    assert result["state"] == "verified"
    assert result["persona_id"] == persona.persona_id
    assert result["verified_account_record_id"] is None
    assert result["recovery_session_record_id"]
    assert result["recovery_session_evidence_ref"].startswith("sha256:")
    audit_after = vault.audit_records()
    assert [record.to_dict() for record in audit_after[:-1]] == audit_before
    assert audit_after[-1].outcome == "recovery_session_verified"
    assert audit_after[-1].record_id == result["recovery_session_record_id"]
    assert audit_after[-1].attempt_of == old.h1_attempt_id
    assert vault.submitted_h1_attempt(
        attempt_id=old.h1_attempt_id, service_handle=KRISP_SERVICE_HANDLE,
    )[0].record_id == old.h1_attempt_id
    assert vault.active_account_successes(service_handle=KRISP_SERVICE_HANDLE) == []
    assert [call[0] for call in calls if call[0] in {"launch", "navigate", "retain"}] == [
        "launch", "navigate", "retain",
    ]
    assert ("navigate", KRISP_APP_ORIGIN + "/") in calls
    assert ("restrict", list(KRISP_AUTHORIZED_ORIGINS), True,
            "krisp_stage_recaptcha") in calls
    assert len([call for call in calls if call[0] == "send"]) == 2
    assert len([call for call in calls if call[0] == "rekey"]) == 1


@pytest.mark.parametrize("change", [
    "stale_ref", "wrong_envelope", "completed_attempt", "malformed_audit",
])
def test_krisp_recovery_denies_before_native_navigation(monkeypatch, change):
    old, _, vault, calls = _krisp_recovery_setup(monkeypatch)

    async def scenario():
        review = await verify_router.review_krisp_account_recovery_endpoint(
            verify_router.KrispRecoveryReviewRequest(attempt_id=old.h1_attempt_id),
            _=True,
        )
        envelope = create_envelope(
            researcher_identity=USERNAME, target_handle="krisp",
            authorized_origins=(
                [KRISP_APP_ORIGIN] if change == "wrong_envelope"
                else list(KRISP_AUTHORIZED_ORIGINS)
            ),
            authorization_basis=(
                f"{review['entry_review_marker']} "
                f"{review['identity_review_marker']} {review['review_ref']}"
            ),
            allowed_workflows=[review["workflow"]],
            disclosure_attestation=True,
        )
        if change == "completed_attempt":
            vault.record_verified_h1_account(
                attempt_id=old.h1_attempt_id,
                service_handle=KRISP_SERVICE_HANDLE,
                persona_id=old.persona_id, recipe_id=old.recipe_id,
                evidence_ref="sha256:" + "a" * 64,
            )
        if change == "malformed_audit":
            with vault._audit_path().open("a") as stream:
                stream.write("{malformed\n")
        with pytest.raises(HTTPException) as refused:
            await verify_router.start_krisp_account_recovery_endpoint(
                verify_router.KrispRecoveryStartRequest(
                    attempt_id=old.h1_attempt_id,
                    review_ref=("h1_krisp_account_recovery_ref:" + "0" * 64
                                if change == "stale_ref" else review["review_ref"]),
                    envelope_id=envelope.envelope_id,
                ), _=True,
            )
        assert refused.value.status_code == 409

    asyncio.run(scenario())
    assert not any(call[0] == "launch" for call in calls)


def test_krisp_recovery_unproven_login_preserves_old_attempt(monkeypatch):
    old, _, vault, calls = _krisp_recovery_setup(
        monkeypatch, authenticated_status=401,
    )
    audit_before = [record.to_dict() for record in vault.audit_records()]

    async def scenario():
        _, started = await _start_krisp_recovery(old.h1_attempt_id)
        job = verify_router.get_orchestrator().get_job(started["job_id"])
        request = await _krisp_review_and_envelope(job)
        with pytest.raises(HTTPException) as refused:
            await verify_router.verify_h1_signup_account_endpoint(
                job.job_id, request, _=True,
            )
        assert refused.value.detail == "h1_account_identity_unavailable"
        assert job.state is SignupJobState.UNVERIFIED

    asyncio.run(scenario())
    assert [record.to_dict() for record in vault.audit_records()] == audit_before
    assert not any(call[0] == "rekey" for call in calls)


def test_krisp_recovery_audit_failure_cannot_rekey(monkeypatch):
    old, _, vault, calls = _krisp_recovery_setup(monkeypatch)

    async def scenario():
        _, started = await _start_krisp_recovery(old.h1_attempt_id)
        job = verify_router.get_orchestrator().get_job(started["job_id"])
        request = await _krisp_review_and_envelope(job)
        before = [record.to_dict() for record in vault.audit_records()]

        def unavailable(**_kwargs):
            raise OSError("synthetic audit failure")

        monkeypatch.setattr(vault, "record_h1_recovery_session", unavailable)
        with pytest.raises(HTTPException) as refused:
            await verify_router.verify_h1_signup_account_endpoint(
                job.job_id, request, _=True,
            )
        assert refused.value.detail == "h1_account_audit_unavailable"
        assert [record.to_dict() for record in vault.audit_records()] == before
        assert job.state is SignupJobState.UNVERIFIED

    asyncio.run(scenario())
    assert not any(call[0] == "rekey" for call in calls)


def test_krisp_recovery_rechecks_h1_before_navigation(monkeypatch):
    old, _, _, calls = _krisp_recovery_setup(monkeypatch)
    original_driver = verify_router.GhostNativeDriver
    original_fetch = verify_router.fetch_h1_active_snapshot

    class DriftDriver(original_driver):
        @classmethod
        async def launch(cls, *, headless):
            driver = await super().launch(headless=headless)

            def changed(client, *, handle, target_url):
                snapshot = original_fetch(client, handle=handle, target_url=target_url)
                if target_url == KRISP_APP_ORIGIN + "/":
                    snapshot.required_basis_marker = "h1_active_review_sha256:" + "e" * 64
                return snapshot

            monkeypatch.setattr(verify_router, "fetch_h1_active_snapshot", changed)
            return driver

    monkeypatch.setattr(verify_router, "GhostNativeDriver", DriftDriver)

    async def scenario():
        review = await verify_router.review_krisp_account_recovery_endpoint(
            verify_router.KrispRecoveryReviewRequest(attempt_id=old.h1_attempt_id),
            _=True,
        )
        envelope = create_envelope(
            researcher_identity=USERNAME, target_handle="krisp",
            authorized_origins=list(KRISP_AUTHORIZED_ORIGINS),
            authorization_basis=(
                f"{review['entry_review_marker']} "
                f"{review['identity_review_marker']} {review['review_ref']}"
            ),
            allowed_workflows=[review["workflow"]],
            disclosure_attestation=True,
        )
        with pytest.raises(HTTPException) as refused:
            await verify_router.start_krisp_account_recovery_endpoint(
                verify_router.KrispRecoveryStartRequest(
                    attempt_id=old.h1_attempt_id,
                    review_ref=review["review_ref"],
                    envelope_id=envelope.envelope_id,
                ), _=True,
            )
        assert refused.value.detail == "h1_krisp_recovery_window_unavailable"

    asyncio.run(scenario())
    assert any(call[0] == "launch" for call in calls)
    assert any(call[0] == "close" for call in calls)
    assert not any(call[0] in {"navigate", "retain"} for call in calls)


def test_krisp_review_signs_api_origin_and_proves_only_pending_bearer(monkeypatch):
    job, persona, vault, calls = _pending_krisp(monkeypatch)
    pending_window_id = job.pending_window_id

    async def scenario():
        request = await _krisp_review_and_envelope(job)
        return await verify_router.verify_h1_signup_account_endpoint(
            job.job_id, request, _=True,
        )

    result = asyncio.run(scenario())
    assert result["state"] == "verified"
    assert result["account_verification_auth_mode"] == "krisp_stage_user_profile_bearer"
    assert len(vault.active_account_successes(service_handle=job.service_handle)) == 1
    assert result["persona_id"] == persona.persona_id
    sends = [call for call in calls if call[0] == "send"]
    assert len(sends) == 2
    assert [call[4] for call in sends] == [True, False]
    assert [call[6] for call in sends] == [False, True]
    assert all(call[3].url == KRISP_IDENTITY_URL for call in sends)
    assert all(call[3].headers == {} for call in sends)
    assert all(call[3].redirect_mode == "manual" for call in sends)
    assert ("binding", pending_window_id) in calls
    assert any(call[0] == "rekey" for call in calls)
    from core.replay.persistence import CapsuleLoader

    capsule_path = (
        vault._dir / "h1_identity_capsules"
        / f"{result['identity_capsule_id']}.capsule"
    )
    capsule = capsule_path.read_text()
    assert persona.email not in capsule
    assert "Bearer " not in capsule
    assert CapsuleLoader.load(capsule_path).config["auth_mode"] == (
        "krisp_stage_user_profile_bearer"
    )


@pytest.mark.parametrize("change", [
    "wrong_mode", "wrong_identity_url", "wrong_pointer", "old_one_origin",
    "missing_signed_api_marker", "changed_api_marker", "changed_recipe",
    "wrong_verification_origin", "anonymous_public",
])
def test_krisp_identity_proof_refuses_changed_contract_before_success(
    monkeypatch, change,
):
    job, _, vault, calls = _pending_krisp(
        monkeypatch,
        api_marker=("h1_active_review_sha256:" + "e" * 64
                    if change == "changed_api_marker" else KRISP_API_MARKER),
        anonymous_status=200 if change == "anonymous_public" else 401,
    )
    original = get_envelope(job.envelope_id)
    if change == "old_one_origin":
        original.authorized_origins = [KRISP_APP_ORIGIN]
        save_envelope(original)
        job.h1_envelope_signature = original.attestation_signature
    if change == "missing_signed_api_marker":
        original.authorization_basis = (
            f"{KRISP_APP_MARKER} {job.h1_recipe_token}"
        )
        save_envelope(original)
        job.h1_envelope_signature = original.attestation_signature
    if change == "changed_recipe":
        recipe = verify_router.load_recipe(job.recipe_id)
        recipe.provenance["h1_api_review_marker"] = "h1_active_review_sha256:" + "e" * 64
        save_recipe(recipe)

    async def scenario():
        if change in {"wrong_mode", "wrong_identity_url", "wrong_pointer"}:
            request = verify_router.AccountVerificationRequest(
                identity_url=(KRISP_API_ORIGIN + "/v2/user/profile/3"
                              if change == "wrong_identity_url" else KRISP_IDENTITY_URL),
                email_pointer=("/data/email" if change == "wrong_pointer" else "/email"),
                auth_mode=("cookie_only" if change == "wrong_mode"
                           else "krisp_stage_user_profile_bearer"),
            )
            with pytest.raises(HTTPException):
                await verify_router.review_h1_signup_account_endpoint(
                    job.job_id, request, _=True,
                )
            return
        if change in {
            "old_one_origin", "missing_signed_api_marker", "changed_api_marker",
            "changed_recipe",
        }:
            with pytest.raises(HTTPException):
                await _krisp_review_and_envelope(job)
            return
        request = await _krisp_review_and_envelope(job)
        if change == "wrong_verification_origin":
            wrong = create_envelope(
                researcher_identity=USERNAME, target_handle="krisp",
                authorized_origins=[KRISP_APP_ORIGIN],
                authorization_basis=f"{KRISP_API_MARKER} {request.profile_ref}",
                allowed_workflows=["h1_account_verification_v1:" + request.profile_ref],
                disclosure_attestation=True,
            )
            request.envelope_id = wrong.envelope_id
        with pytest.raises(HTTPException):
            await verify_router.verify_h1_signup_account_endpoint(
                job.job_id, request, _=True,
            )

    asyncio.run(scenario())
    assert job.state is SignupJobState.UNVERIFIED
    assert vault.active_account_successes(service_handle=job.service_handle) == []
    assert not any(call[0] == "rekey" for call in calls)
    if change != "anonymous_public":
        assert not any(call[0] == "send" for call in calls)


def test_required_request_header_refuses_preexisting_native_identity_window(
    monkeypatch,
):
    job, _, vault, calls = _pending(
        monkeypatch, policy="Use X-Bug-Bounty: HackerOne-username in requests.",
    )

    async def scenario():
        request = await _review_and_envelope(job)
        with pytest.raises(HTTPException) as refused:
            await verify_router.verify_h1_signup_account_endpoint(
                job.job_id, request, _=True,
            )
        return refused.value

    error = asyncio.run(scenario())
    assert error.status_code == 409
    assert error.detail == "h1_native_per_request_attribution_unavailable"
    assert not any(call[0] == "send" for call in calls)
    assert vault.active_account_successes(service_handle=job.service_handle) == []


def test_verified_h1_account_appends_linked_success_then_rekeys(monkeypatch):
    job, persona, vault, calls = _pending(monkeypatch)

    async def scenario():
        request = await _review_and_envelope(job)
        result = await verify_router.verify_h1_signup_account_endpoint(
            job.job_id, request, _=True,
        )
        with pytest.raises(HTTPException) as replay:
            await verify_router.verify_h1_signup_account_endpoint(
                job.job_id, request, _=True,
            )
        assert replay.value.status_code == 409
        return result

    result = asyncio.run(scenario())
    assert result["state"] == "verified"
    assert result["pending_window_id"] is None
    assert result["identity_provenance_root"]
    assert result["identity_capsule_id"].startswith("h1_identity_")
    assert result["identity_capsule_sha256"].startswith("sha256:")
    successes = vault.active_account_successes(service_handle=job.service_handle)
    assert len(successes) == 1
    assert successes[0].attempt_of == job.h1_attempt_id
    assert successes[0].persona_id == persona.persona_id
    assert successes[0].evidence_ref.startswith("sha256:")
    capsule_path = (
        vault._dir / "h1_identity_capsules"
        / f"{result['identity_capsule_id']}.capsule"
    )
    assert capsule_path.stat().st_mode & 0o777 == 0o600
    capsule = capsule_path.read_text()
    assert persona.email not in capsule
    assert "Bearer " not in capsule
    from core.replay.persistence import CapsuleLoader

    assert CapsuleLoader.load(capsule_path).config["auth_mode"] == "cookie_only"
    assert vault.verify_h1_identity_capsule(
        capsule_id=result["identity_capsule_id"],
        expected_sha256=result["identity_capsule_sha256"],
        expected_root=result["identity_provenance_root"],
    )
    capsule_path.write_text(capsule + "tampered\n")
    assert not vault.verify_h1_identity_capsule(
        capsule_id=result["identity_capsule_id"],
        expected_sha256=result["identity_capsule_sha256"],
        expected_root=result["identity_provenance_root"],
    )
    assert [name for name, *_ in calls].count("send") == 2
    sends = [call for call in calls if call[0] == "send"]
    assert all(call[3].headers == {"X-HackerOne-Research": USERNAME} for call in sends)
    assert all(call[3].redirect_mode == "manual" for call in sends)
    assert [call[3].max_response_chars for call in sends] == [1024, 32768]
    assert [call[5] for call in sends] == [True, False]
    assert [name for name, *_ in calls].count("rekey") == 1
    with pytest.raises(ValueError, match="submitted attempt is unavailable"):
        vault.correct_h1_signup_attempt(
            attempt_id=job.h1_attempt_id, service_handle=job.service_handle,
            persona_id=job.persona_id, recipe_id=job.recipe_id,
            evidence_ref=vault._h1_attempt_evidence(job.h1_attempt_id, "no_account", 1),
        )


def test_xhr_login_redirect_control_verifies_exact_own_email(monkeypatch):
    job, persona, vault, calls = _pending(
        monkeypatch, anonymous_status=200,
        anonymous_body='{"success":true,"next":"/login","csrf":"nonce"}',
    )

    async def scenario():
        request = await _review_and_envelope(
            job, auth_mode="cookie_only_xhr_login_redirect",
        )
        return await verify_router.verify_h1_signup_account_endpoint(
            job.job_id, request, _=True,
        )

    result = asyncio.run(scenario())
    assert result["state"] == "verified"
    assert result["account_verification_auth_mode"] == (
        "cookie_only_xhr_login_redirect"
    )
    assert vault.active_account_successes(
        service_handle=job.service_handle,
    )[0].persona_id == persona.persona_id
    sends = [call for call in calls if call[0] == "send"]
    assert len(sends) == 2
    assert all(call[3].headers == {
        "X-HackerOne-Research": USERNAME,
        "X-Requested-With": "XMLHttpRequest",
        "Accept": "application/json",
    } for call in sends)


def test_doppler_hydration_verifies_exact_own_email(monkeypatch):
    identity_url = ORIGIN + "/workplace/" + "a" * 20 + "/getting-started"
    monkeypatch.setattr(sys.modules[__name__], "IDENTITY_URL", identity_url)
    monkeypatch.setattr(verify_router, "_DOPPLER_IDENTITY_ORIGIN", ORIGIN)
    html = (
        "<!doctype html><html><script>window.DOPPLER_CONFIG = "
        + json.dumps({
            "hydrationContext": {
                "user": {"email": f"{USERNAME}+alice@wearehackerone.com"},
            },
        }) + ";</script></html>"
    )
    job, persona, vault, calls = _pending(
        monkeypatch, anonymous_status=200,
        anonymous_body='{"success":true,"next":"/login","csrf":"nonce"}',
        identity_body=html, authenticated_content_type="text/html; charset=utf-8",
    )
    assert persona.email == f"{USERNAME}+alice@wearehackerone.com"
    original = get_envelope(job.envelope_id)
    original.target_handle = "doppler"
    original.sign()
    save_envelope(original)
    job.h1_envelope_signature = original.attestation_signature
    job.h1_target_handle = "doppler"

    async def scenario():
        request = verify_router.AccountVerificationRequest(
            identity_url=identity_url,
            email_pointer=verify_router._DOPPLER_EMAIL_POINTER,
            auth_mode="doppler_hydration_cookie",
        )
        review = await verify_router.review_h1_signup_account_endpoint(
            job.job_id, request, _=True,
        )
        verification = create_envelope(
            researcher_identity=USERNAME, target_handle="doppler",
            authorized_origins=[ORIGIN],
            authorization_basis=(
                review["review_marker"] + " " + review["profile_ref"]
            ),
            allowed_workflows=[review["workflow"]],
            disclosure_attestation=True,
        )
        return await verify_router.verify_h1_signup_account_endpoint(
            job.job_id,
            verify_router.VerifyAccountRequest(
                **request.model_dump(),
                profile_ref=review["profile_ref"],
                envelope_id=verification.envelope_id,
            ),
            _=True,
        )

    result = asyncio.run(scenario())
    assert result["state"] == "verified"
    assert result["account_verification_auth_mode"] == "doppler_hydration_cookie"
    assert vault.active_account_successes(
        service_handle=job.service_handle,
    )[0].persona_id == persona.persona_id
    assert [call[0] for call in calls].count("send") == 2


@pytest.mark.parametrize("control", [
    '{"success":true,"next":"/login","next":"/login"}',
    '{"success":true,"next":"/login","email":"echo@example.com"}',
    '{"success":true,"next":"/dashboard"}',
    '{"success":false,"next":"/login"}',
    '{"success":true,"next":"https://example.com/login"}',
])
def test_xhr_login_redirect_rejects_ambiguous_anonymous_control(
    monkeypatch, control,
):
    job, _, vault, calls = _pending(
        monkeypatch, anonymous_status=200, anonymous_body=control,
    )

    async def scenario():
        request = await _review_and_envelope(
            job, auth_mode="cookie_only_xhr_login_redirect",
        )
        with pytest.raises(HTTPException) as refused:
            await verify_router.verify_h1_signup_account_endpoint(
                job.job_id, request, _=True,
            )
        assert refused.value.detail == "h1_account_identity_public_or_unproven"

    asyncio.run(scenario())
    assert job.state is SignupJobState.UNVERIFIED
    assert vault.active_account_successes(service_handle=job.service_handle) == []
    assert [call[0] for call in calls].count("send") == 1


@pytest.mark.parametrize("anonymous_status", [200, 302, 500])
def test_public_or_ambiguous_identity_response_cannot_verify_account(
    monkeypatch, anonymous_status,
):
    job, _, vault, calls = _pending(
        monkeypatch, anonymous_status=anonymous_status,
        anonymous_echo=anonymous_status == 200,
    )

    async def scenario():
        request = await _review_and_envelope(job)
        with pytest.raises(HTTPException) as refused:
            await verify_router.verify_h1_signup_account_endpoint(
                job.job_id, request, _=True,
            )
        assert refused.value.detail == "h1_account_identity_public_or_unproven"

    asyncio.run(scenario())
    assert job.state is SignupJobState.UNVERIFIED
    assert vault.active_account_successes(service_handle=job.service_handle) == []
    assert [call[0] for call in calls].count("send") == 1
    assert [call[0] for call in calls].count("rekey") == 0


def test_mender_jwt_mode_is_explicitly_signed_and_sent_only_to_native(monkeypatch):
    job, _, vault, calls = _pending(monkeypatch)

    async def scenario():
        cookie_review = await verify_router.review_h1_signup_account_endpoint(
            job.job_id,
            verify_router.AccountVerificationRequest(
                identity_url=IDENTITY_URL, email_pointer="/email",
                auth_mode="cookie_only",
            ),
            _=True,
        )
        request = await _review_and_envelope(
            job, auth_mode="mender_stage_own_user_jwt",
        )
        assert request.profile_ref != cookie_review["profile_ref"]
        assert request.auth_mode == "mender_stage_own_user_jwt"
        return await verify_router.verify_h1_signup_account_endpoint(
            job.job_id, request, _=True,
        )

    result = asyncio.run(scenario())
    assert result["state"] == "verified"
    assert result["account_verification_auth_mode"] == "mender_stage_own_user_jwt"
    assert len(vault.active_account_successes(service_handle=job.service_handle)) == 1
    sent = [call for call in calls if call[0] == "send"]
    assert [call[5] for call in sent] == [True, False]
    sent = sent[1]
    assert sent[4] is True
    assert sent[3].headers == {"X-HackerOne-Research": USERNAME}
    assert "Authorization" not in sent[3].headers


@pytest.mark.parametrize("url,pointer", [
    (ORIGIN + "/api/management/v1/useradm/users", "/email"),
    (IDENTITY_URL, "/profile/email"),
])
def test_mender_jwt_mode_rejects_nonexact_identity_profile(monkeypatch, url, pointer):
    job, _, vault, calls = _pending(monkeypatch)
    with pytest.raises(HTTPException):
        asyncio.run(verify_router.review_h1_signup_account_endpoint(
            job.job_id,
            verify_router.AccountVerificationRequest(
                identity_url=url, email_pointer=pointer,
                auth_mode="mender_stage_own_user_jwt",
            ),
            _=True,
        ))
    assert not any(call[0] == "fetch" for call in calls)
    assert vault.active_account_successes(service_handle=job.service_handle) == []


@pytest.mark.parametrize("status,truncated,body", [
    (401, False, None),
    (302, False, None),
    (200, True, None),
    (200, False, '{"email":"first@example.test","email":"second@example.test"}'),
])
def test_unusable_identity_response_keeps_attempt_unverified(
    monkeypatch, status, truncated, body,
):
    job, _, vault, calls = _pending(
        monkeypatch, identity_status=status, body_truncated=truncated,
        identity_body=body,
    )

    async def scenario():
        request = await _review_and_envelope(job)
        with pytest.raises(HTTPException):
            await verify_router.verify_h1_signup_account_endpoint(
                job.job_id, request, _=True,
            )

    asyncio.run(scenario())
    assert job.state is SignupJobState.UNVERIFIED
    assert vault.active_account_successes(service_handle=job.service_handle) == []
    assert not any(call[0] == "rekey" for call in calls)


@pytest.mark.parametrize("failure", ["wrong_email", "path_excluded", "wrong_signer"])
def test_h1_account_verification_denies_without_success_or_rekey(monkeypatch, failure):
    job, _, vault, calls = _pending(
        monkeypatch,
        identity_email="different@wearehackerone.com" if failure == "wrong_email" else None,
        scope_allows=failure != "path_excluded",
    )

    async def scenario():
        if failure == "path_excluded":
            with pytest.raises(HTTPException):
                await verify_router.review_h1_signup_account_endpoint(
                    job.job_id,
                    verify_router.AccountVerificationRequest(
                        identity_url=IDENTITY_URL, email_pointer="/email",
                    ),
                    _=True,
                )
            return
        request = await _review_and_envelope(job)
        if failure == "wrong_signer":
            other = create_envelope(
                researcher_identity="someone_else", target_handle="northerntechhq",
                authorized_origins=[ORIGIN],
                authorization_basis=f"{MARKER} {request.profile_ref}",
                allowed_workflows=["h1_account_verification_v1:" + request.profile_ref],
                disclosure_attestation=True,
            )
            request.envelope_id = other.envelope_id
        with pytest.raises(HTTPException) as error:
            await verify_router.verify_h1_signup_account_endpoint(
                job.job_id, request, _=True,
            )
        assert error.value.status_code == 409

    asyncio.run(scenario())
    assert job.state is SignupJobState.UNVERIFIED
    assert vault.active_account_successes(service_handle=job.service_handle) == []
    assert not any(call[0] == "rekey" for call in calls)
    if failure != "wrong_email":
        assert not any(call[0] == "send" for call in calls)


def test_audit_failure_cannot_rekey_and_rekey_failure_retries_without_get(monkeypatch):
    job, _, vault, calls = _pending(monkeypatch)

    async def scenario():
        request = await _review_and_envelope(job)
        original_record = vault.record_verified_h1_account

        def audit_fails(**_kwargs):
            raise OSError("synthetic audit failure")

        monkeypatch.setattr(vault, "record_verified_h1_account", audit_fails)
        with pytest.raises(HTTPException) as error:
            await verify_router.verify_h1_signup_account_endpoint(
                job.job_id, request, _=True,
            )
        assert error.value.detail == "h1_account_audit_unavailable"
        assert vault.active_account_successes(service_handle=job.service_handle) == []
        assert not any(call[0] == "rekey" for call in calls)

        monkeypatch.setattr(vault, "record_verified_h1_account", original_record)
        request = await _review_and_envelope(job)
        first_rekey = True

        async def flaky_rekey(*_args):
            nonlocal first_rekey
            calls.append(("rekey_attempt",))
            if first_rekey:
                first_rekey = False
                raise verify_router.PersonaWindowUnavailable("synthetic rekey failure")

        monkeypatch.setattr(verify_router, "rekey_pending_persona_window", flaky_rekey)
        first = await verify_router.verify_h1_signup_account_endpoint(
            job.job_id, request, _=True,
        )
        assert first["state"] == "verified_pending_window"
        assert len(vault.active_account_successes(service_handle=job.service_handle)) == 1
        send_count = sum(call[0] == "send" for call in calls)

        def no_h1_fetch(*_args, **_kwargs):
            raise AssertionError("rekey retry must not re-fetch H1 policy")

        monkeypatch.setattr(verify_router, "fetch_h1_active_snapshot", no_h1_fetch)
        second = await verify_router.retry_h1_signup_window_rekey_endpoint(
            job.job_id, _=True,
        )
        assert second["state"] == "verified"
        assert sum(call[0] == "send" for call in calls) == send_count
        assert sum(call[0] == "rekey_attempt" for call in calls) == 2

    asyncio.run(scenario())


def test_capsule_write_failure_cannot_append_account_success_or_rekey(monkeypatch):
    job, _, vault, calls = _pending(monkeypatch)

    def write_fails(**_kwargs):
        raise OSError("synthetic capsule write failure")

    monkeypatch.setattr(vault, "persist_h1_identity_capsule", write_fails)

    async def scenario():
        request = await _review_and_envelope(job)
        with pytest.raises(HTTPException) as error:
            await verify_router.verify_h1_signup_account_endpoint(
                job.job_id, request, _=True,
            )
        assert error.value.detail == "h1_account_identity_capsule_unavailable"

    asyncio.run(scenario())
    assert job.state is SignupJobState.UNVERIFIED
    assert vault.active_account_successes(service_handle=job.service_handle) == []
    assert sum(call[0] == "send" for call in calls) == 2
    assert not any(call[0] == "rekey" for call in calls)


def test_verified_receipt_write_failure_retries_without_target_get(monkeypatch):
    from core.foundry.h1_pending_signup_receipt import save_pending_h1_receipt
    from core.foundry import h1_verified_signup_receipt as verified_receipts

    job, _, vault, calls = _pending(monkeypatch, persist_receipt=True)
    submitted = vault.submitted_h1_attempt(
        attempt_id=job.h1_attempt_id,
        service_handle=job.service_handle,
    )[1]
    job.h1_submit_at = submitted.created_at
    save_pending_h1_receipt(job)
    original_save = verified_receipts.save_verified_h1_receipt
    first_write = True

    def flaky_save(account_job):
        nonlocal first_write
        if first_write:
            first_write = False
            raise OSError("synthetic receipt write failure")
        return original_save(account_job)

    monkeypatch.setattr(verified_receipts, "save_verified_h1_receipt", flaky_save)

    async def scenario():
        request = await _review_and_envelope(job)
        with pytest.raises(HTTPException) as error:
            await verify_router.verify_h1_signup_account_endpoint(
                job.job_id, request, _=True,
            )
        assert error.value.detail == "h1_verified_signup_receipt_unavailable"
        assert job.state is SignupJobState.VERIFIED
        get_count = sum(call[0] == "send" for call in calls)
        assert get_count == 2
        retried = await verify_router.retry_h1_signup_window_rekey_endpoint(
            job.job_id, _=True,
        )
        assert retried["state"] == "verified"
        assert sum(call[0] == "send" for call in calls) == get_count

    asyncio.run(scenario())
    receipt = verified_receipts.load_verified_h1_receipt(job.job_id)
    assert receipt["verified_account_record_id"] == job.verified_account_record_id
    assert receipt["native_session_id"] == job.native_session_id
    assert len(vault.active_account_successes(service_handle=job.service_handle)) == 1
    receipt_path = verified_receipts._verified_path(job.job_id)
    altered = json.loads(receipt_path.read_text())
    altered["identity_capsule_sha256"] = "sha256:" + "0" * 64
    receipt_path.write_text(json.dumps(altered))
    with pytest.raises(ValueError, match="identity capsule changed"):
        verified_receipts.load_verified_h1_receipt(job.job_id)


def test_historical_signup_envelope_may_expire_before_fresh_identity_review(monkeypatch):
    job, _, vault, calls = _pending(
        monkeypatch, marker="h1_active_review_sha256:" + "c" * 64,
    )
    original = get_envelope(job.envelope_id)
    now = time.time()
    original.created_at = now - 1000
    original.expires_at = now - 10
    save_envelope(original)
    job.h1_envelope_signature = original.attestation_signature
    job.h1_submit_at = now - 100

    async def scenario():
        request = await _review_and_envelope(job)
        assert request.profile_ref.startswith("h1_account_verification_profile:")
        return await verify_router.verify_h1_signup_account_endpoint(
            job.job_id, request, _=True,
        )

    result = asyncio.run(scenario())
    assert result["state"] == "verified"
    assert len(vault.active_account_successes(service_handle=job.service_handle)) == 1
    assert sum(call[0] == "send" for call in calls) == 2


def test_verified_identity_with_closed_pending_window_is_explicitly_lost(monkeypatch):
    job, _, vault, calls = _pending(monkeypatch)
    rekey_started = False

    async def binding(persona_id):
        if not rekey_started and persona_id == job.pending_window_id:
            return SimpleNamespace(
                session_id=job.native_session_id, current_url=ORIGIN + "/signup",
            )
        raise verify_router.PersonaWindowUnavailable("native window is gone")

    async def failed_rekey(*_args):
        nonlocal rekey_started
        rekey_started = True
        raise verify_router.PersonaWindowUnavailable("native window is gone")

    monkeypatch.setattr(verify_router, "persona_session_binding", binding)
    monkeypatch.setattr(verify_router, "rekey_pending_persona_window", failed_rekey)

    async def scenario():
        request = await _review_and_envelope(job)
        result = await verify_router.verify_h1_signup_account_endpoint(
            job.job_id, request, _=True,
        )
        with pytest.raises(HTTPException):
            await verify_router.retry_h1_signup_window_rekey_endpoint(job.job_id, _=True)
        return result

    result = asyncio.run(scenario())
    assert result["state"] == "verified_window_lost"
    assert result["pending_window_id"] is None
    assert len(vault.active_account_successes(service_handle=job.service_handle)) == 1
    assert sum(call[0] == "send" for call in calls) == 2


def test_original_envelope_expired_at_submit_cannot_be_resurrected(monkeypatch):
    job, _, vault, calls = _pending(monkeypatch)
    original = get_envelope(job.envelope_id)
    original.expires_at = time.time() - 10
    save_envelope(original)
    job.h1_envelope_signature = original.attestation_signature
    job.h1_submit_at = time.time() - 5
    with pytest.raises(HTTPException):
        asyncio.run(verify_router.review_h1_signup_account_endpoint(
            job.job_id,
            verify_router.AccountVerificationRequest(
                identity_url=IDENTITY_URL, email_pointer="/email",
            ),
            _=True,
        ))
    assert not any(call[0] == "fetch" for call in calls)
    assert vault.active_account_successes(service_handle=job.service_handle) == []


def test_concurrent_verification_uses_one_get_and_one_success(monkeypatch):
    job, _, vault, calls = _pending(monkeypatch)

    async def scenario():
        request = await _review_and_envelope(job)
        results = await asyncio.gather(
            verify_router.verify_h1_signup_account_endpoint(job.job_id, request, _=True),
            verify_router.verify_h1_signup_account_endpoint(job.job_id, request, _=True),
            return_exceptions=True,
        )
        assert sum(isinstance(result, dict) for result in results) == 1
        assert sum(isinstance(result, HTTPException) for result in results) == 1

    asyncio.run(scenario())
    assert sum(call[0] == "send" for call in calls) == 2
    assert len(vault.active_account_successes(service_handle=job.service_handle)) == 1


@pytest.mark.parametrize("identity_url", [
    "https://other.example.test/api/management/v1/useradm/users/me",
    IDENTITY_URL + "?token=secret",
    ORIGIN + "/api/%6d/../users/me",
    ORIGIN + "/api//management/users/me",
])
def test_identity_url_is_exact_origin_and_nonambiguous(monkeypatch, identity_url):
    job, _, vault, calls = _pending(monkeypatch)
    with pytest.raises(HTTPException) as error:
        asyncio.run(verify_router.review_h1_signup_account_endpoint(
            job.job_id,
            verify_router.AccountVerificationRequest(
                identity_url=identity_url, email_pointer="/email",
            ),
            _=True,
        ))
    assert error.value.status_code == 409
    assert not any(call[0] == "fetch" for call in calls)
    assert vault.active_account_successes(service_handle=job.service_handle) == []


def test_native_rekey_command_requires_exact_attestation(monkeypatch):
    from core.server.routers import driver

    sent = []

    async def ready():
        pass

    async def send_command(payload, *, timeout):
        sent.append((payload, timeout))
        return {"persona_id": "c" * 32, "session_id": "native-session-1"}

    monkeypatch.setattr(driver, "_wait_for_node", ready)
    monkeypatch.setattr(driver.node_manager, "send_command", send_command)
    asyncio.run(driver.rekey_pending_persona_window(
        "b" * 32, "c" * 32, "native-session-1",
    ))
    assert sent[0][0]["command"] == "rekey_pending_window"
    assert sent[0][0]["args"] == {
        "pending_window_id": "b" * 32,
        "persona_id": "c" * 32,
        "session_id": "native-session-1",
    }
    assert sent[0][1] == 5.0

    async def wrong_attestation(_payload, *, timeout):
        return {"persona_id": "c" * 32, "session_id": "other-session"}

    monkeypatch.setattr(driver.node_manager, "send_command", wrong_attestation)
    with pytest.raises(driver.PersonaWindowUnavailable):
        asyncio.run(driver.rekey_pending_persona_window(
            "b" * 32, "c" * 32, "native-session-1",
        ))


def test_native_mender_jwt_flag_is_bounded_before_bridge(monkeypatch):
    from core.server.routers import driver

    sent = []

    async def send_command(payload, *, timeout):
        sent.append(payload)
        return {
            "status": 200, "body": "{}", "session_id": "native-session-1",
            "auth_mode": "mender_stage_own_user_jwt",
        }

    monkeypatch.setattr(driver.node_manager, "send_command", send_command)
    transport = SNDReplayTransport(scope_filter=lambda _url: True)
    request = ReplayRequest(
        "GET", IDENTITY_URL, headers={"X-HackerOne-Research": USERNAME},
        redirect_mode="manual",
    )
    asyncio.run(transport.send_bound(
        "b" * 32, "native-session-1", request,
        mender_stage_own_user_jwt=True,
    ))
    assert sent[0]["command"] == "session_replay"
    assert sent[0]["args"]["mender_stage_own_user_jwt"] is True
    assert "Authorization" not in sent[0]["args"]["headers"]
    for invalid in (
        ReplayRequest("POST", IDENTITY_URL),
        ReplayRequest("GET", ORIGIN + "/api/management/v1/useradm/users"),
        ReplayRequest("GET", IDENTITY_URL, headers={"authorization": "Bearer leaked"}),
        ReplayRequest("GET", IDENTITY_URL, body="{}"),
    ):
        with pytest.raises(ValueError, match="exact own-user"):
            asyncio.run(transport.send_bound(
                "b" * 32, "native-session-1", invalid,
                mender_stage_own_user_jwt=True,
            ))
    assert len(sent) == 1

    async def stale_node(_payload, *, timeout):
        return {"status": 200, "body": "{}", "session_id": "native-session-1"}

    monkeypatch.setattr(driver.node_manager, "send_command", stale_node)
    with pytest.raises(driver.DriverCommandError, match="auth mode attestation"):
        asyncio.run(transport.send_bound(
            "b" * 32, "native-session-1", request,
            mender_stage_own_user_jwt=True,
        ))


def test_verification_route_is_mounted_in_production_api():
    from core.server.api import app

    routes = app.openapi()["paths"]
    assert "/v1/foundry/recipes/{recipe_id}/h1-signup-review" in routes
    assert "/v1/foundry/signup/{job_id}/verification-review" in routes
    assert "/v1/foundry/signup/{job_id}/verify-account" in routes
    assert "/v1/foundry/signup/{job_id}/retry-window-rekey" in routes
    assert "/v1/foundry/signup/h1-krisp-recovery/review" in routes
    assert "/v1/foundry/signup/h1-krisp-recovery/start" in routes
