"""A verified H1 account survives backend restart only with its native session."""

from __future__ import annotations

import asyncio
from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from core.foundry.signup import SignupJobState, SignupOrchestrator
from core.server.routers import h1_verified_signup_resume as resume


def _receipt() -> dict:
    return {
        "job_id": "a" * 32,
        "attempt_id": "b" * 32,
        "recipe_id": "c" * 32,
        "persona_id": "d" * 32,
        "service_handle": "owned_signup",
        "envelope_id": "e" * 32,
        "native_session_id": "native-session",
        "pending_window_id": "f" * 32,
        "review_marker": "h1_active_review_sha256:" + "1" * 64,
        "recipe_token": "signup_recipe_sha256:" + "2" * 64,
        "envelope_signature": "signature",
        "persona_email_hash": "3" * 64,
        "target_origin": "https://example.test",
        "target_handle": "example",
        "submit_at": 123.0,
        "verified_account_record_id": "4" * 32,
        "identity_provenance_root": "5" * 64,
        "identity_capsule_id": "h1_identity_" + "6" * 32,
        "identity_capsule_sha256": "sha256:" + "7" * 64,
        "verification_envelope_id": "8" * 32,
        "verification_profile_ref": "h1_account_verification_profile:" + "9" * 64,
        "verification_identity_url": "https://example.test/me",
        "verification_email_pointer": "/email",
        "verification_auth_mode": "cookie_only",
    }


def _install(monkeypatch, *, url: str = "https://example.test/home") -> SignupOrchestrator:
    receipt = _receipt()
    orchestrator = SignupOrchestrator()
    monkeypatch.setattr(resume, "load_verified_h1_receipt", lambda _: receipt)
    monkeypatch.setattr(resume, "get_orchestrator", lambda: orchestrator)
    current = SimpleNamespace(
        required_basis_marker=receipt["review_marker"],
        target_origin=receipt["target_origin"],
        report_hold=False,
        program=SimpleNamespace(policy=""),
    )
    monkeypatch.setattr(
        resume, "_review",
        lambda *args, **kwargs: (
            receipt["verification_profile_ref"], current, None, "researcher",
        ),
    )

    async def binding(_: str):
        return SimpleNamespace(
            session_id=receipt["native_session_id"], current_url=url,
        )

    monkeypatch.setattr(resume, "persona_session_binding", binding)
    monkeypatch.setattr(
        resume, "required_per_request_header", lambda *args, **kwargs: None,
    )
    return orchestrator


def test_verified_job_restores_exact_audited_session_once(monkeypatch):
    orchestrator = _install(monkeypatch)
    request = resume.H1VerifiedSignupResumeRequest(job_id="a" * 32)
    result = asyncio.run(resume.resume_h1_verified_signup_endpoint(request, _=True))

    assert result["state"] == "verified"
    assert result["h1_verified_resumed_from_receipt"] is True
    job = orchestrator.get_job("a" * 32)
    assert job is not None
    assert job.state is SignupJobState.VERIFIED
    assert job.native_session_id == "native-session"
    assert job.pending_window_id is None
    with pytest.raises(HTTPException) as duplicate:
        asyncio.run(resume.resume_h1_verified_signup_endpoint(request, _=True))
    assert duplicate.value.status_code == 409


@pytest.mark.parametrize("url", [
    "https://other.test/home", "not-a-url",
])
def test_verified_restore_rejects_moved_window(monkeypatch, url):
    orchestrator = _install(monkeypatch, url=url)
    request = resume.H1VerifiedSignupResumeRequest(job_id="a" * 32)
    with pytest.raises(HTTPException) as denied:
        asyncio.run(resume.resume_h1_verified_signup_endpoint(request, _=True))
    assert denied.value.status_code == 409
    assert orchestrator.get_job("a" * 32) is None


def test_verified_restore_rejects_stale_review(monkeypatch):
    orchestrator = _install(monkeypatch)
    receipt = _receipt()
    stale = SimpleNamespace(
        required_basis_marker="h1_active_review_sha256:" + "0" * 64,
        target_origin=receipt["target_origin"], report_hold=False,
        program=SimpleNamespace(policy=""),
    )
    monkeypatch.setattr(
        resume, "_review",
        lambda *args, **kwargs: (
            receipt["verification_profile_ref"], stale, None, "researcher",
        ),
    )
    request = resume.H1VerifiedSignupResumeRequest(job_id="a" * 32)
    with pytest.raises(HTTPException) as denied:
        asyncio.run(resume.resume_h1_verified_signup_endpoint(request, _=True))
    assert denied.value.status_code == 409
    assert orchestrator.get_job("a" * 32) is None


def test_verified_restore_allows_report_category_hold(monkeypatch):
    orchestrator = _install(monkeypatch)
    receipt = _receipt()
    current = SimpleNamespace(
        required_basis_marker=receipt["review_marker"],
        target_origin=receipt["target_origin"], report_hold=True,
        program=SimpleNamespace(policy=""),
    )
    monkeypatch.setattr(
        resume, "_review",
        lambda *args, **kwargs: (
            receipt["verification_profile_ref"], current, None, "researcher",
        ),
    )
    result = asyncio.run(resume.resume_h1_verified_signup_endpoint(
        resume.H1VerifiedSignupResumeRequest(job_id="a" * 32), _=True,
    ))
    assert result["state"] == "verified"
    assert orchestrator.get_job("a" * 32) is not None
