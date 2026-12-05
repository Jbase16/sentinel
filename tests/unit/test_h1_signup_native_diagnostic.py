"""Read-only H1 signup diagnostics stay bound to one pending native window."""

from __future__ import annotations

from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from core.foundry.signup import SignupJob, SignupJobState, SignupOrchestrator
from core.server.routers import h1_signup_verification as router


ORIGIN = "https://scope.example"
SESSION = "native-session-1"
PENDING = "b" * 32
JOB_ID = "a" * 32
NATIVE_RESULT = {
    "form_count": 1,
    "input_count": 3,
    "email_input_count": 1,
    "password_input_count": 1,
    "visible_error_category": "visible_error",
    "verification_prompt_visible": False,
}


def _setup(monkeypatch, *, state=SignupJobState.UNVERIFIED, current_url=None,
           session=SESSION, native_result=None):
    job = SignupJob(
        job_id=JOB_ID, recipe_id="r" * 32, persona_id="p" * 32,
        service_handle="owned_h1_signup", state=state,
        envelope_id="e" * 32, native_session_id=SESSION,
        h1_attempt_id="c" * 32, pending_window_id=PENDING,
        h1_review_marker="h1_active_review_sha256:" + "d" * 64,
        h1_recipe_token="recipe_token", h1_envelope_signature="signature",
        h1_submit_at=100.0, h1_persona_email_hash="f" * 64,
        h1_target_origin=ORIGIN, h1_target_handle="example",
    )
    calls = []

    class Vault:
        def submitted_h1_attempt(self, *, attempt_id, service_handle):
            calls.append(("audit", attempt_id, service_handle))
            return (
                SimpleNamespace(persona_id=job.persona_id, recipe_id=job.recipe_id),
                SimpleNamespace(created_at=job.h1_submit_at),
            )

    orch = SignupOrchestrator(vault=Vault())
    orch._jobs[job.job_id] = job
    monkeypatch.setattr(router, "get_orchestrator", lambda: orch)
    monkeypatch.setattr(router, "get_envelope", lambda _: SimpleNamespace(
        attestation_signature="signature", is_approved=lambda **kw: True,
    ))

    async def binding(persona_id):
        calls.append(("binding", persona_id))
        return SimpleNamespace(
            session_id=session,
            current_url=current_url or ORIGIN + "/auth/secret-token?code=SECRET#private",
        )

    async def command(payload, timeout):
        calls.append(("command", payload, timeout))
        return NATIVE_RESULT if native_result is None else native_result

    monkeypatch.setattr(router, "persona_session_binding", binding)
    monkeypatch.setattr(router.node_manager, "send_command", command)
    return job, calls


@pytest.mark.asyncio
async def test_pending_diagnostic_returns_only_sanitized_page_shape(monkeypatch):
    job, calls = _setup(monkeypatch)

    result = await router.h1_signup_native_diagnostic_endpoint(job.job_id, True)

    assert result == {
        "job_id": JOB_ID,
        "path_template": "/auth/{opaque}",
        **NATIVE_RESULT,
        "identity_verification": "not_performed",
    }
    assert "SECRET" not in str(result)
    command = next(item for item in calls if item[0] == "command")
    assert command[1]["command"] == "h1_signup_page_diagnostic"
    assert command[1]["session_id"] == SESSION
    assert command[1]["args"] == {
        "persona": PENDING, "expected_origin": ORIGIN,
    }
    assert len([item for item in calls if item[0] == "binding"]) == 2


@pytest.mark.asyncio
@pytest.mark.parametrize("state", [SignupJobState.FAILED, SignupJobState.RUNNING,
                                     SignupJobState.VERIFIED_PENDING_WINDOW])
async def test_diagnostic_rejects_non_submitted_job(monkeypatch, state):
    job, calls = _setup(monkeypatch, state=state)

    with pytest.raises(HTTPException) as raised:
        await router.h1_signup_native_diagnostic_endpoint(job.job_id, True)

    assert raised.value.status_code == 409
    assert not any(item[0] == "command" for item in calls)


@pytest.mark.asyncio
@pytest.mark.parametrize("session,current_url", [
    ("other-session", ORIGIN + "/register"),
    (SESSION, "https://other.example/register"),
])
async def test_diagnostic_rejects_changed_window_before_read(
    monkeypatch, session, current_url,
):
    job, calls = _setup(
        monkeypatch, session=session, current_url=current_url,
    )

    with pytest.raises(HTTPException) as raised:
        await router.h1_signup_native_diagnostic_endpoint(job.job_id, True)

    assert raised.value.detail == "h1_signup_diagnostic_unavailable"
    assert not any(item[0] == "command" for item in calls)


@pytest.mark.asyncio
async def test_diagnostic_rejects_native_extra_field_without_echo(monkeypatch):
    job, _ = _setup(
        monkeypatch, native_result={**NATIVE_RESULT, "page_html": "SECRET"},
    )

    with pytest.raises(HTTPException) as raised:
        await router.h1_signup_native_diagnostic_endpoint(job.job_id, True)

    assert raised.value.status_code == 409
    assert "SECRET" not in str(raised.value)


@pytest.mark.asyncio
async def test_diagnostic_rejects_navigation_during_native_read(monkeypatch):
    job, calls = _setup(monkeypatch, current_url=ORIGIN + "/register")
    reads = 0

    async def changed_binding(persona_id):
        nonlocal reads
        reads += 1
        return SimpleNamespace(
            session_id=SESSION,
            current_url=ORIGIN + (
                "/register" if reads == 1 else "/dashboard"
            ),
        )

    monkeypatch.setattr(router, "persona_session_binding", changed_binding)

    with pytest.raises(HTTPException) as raised:
        await router.h1_signup_native_diagnostic_endpoint(job.job_id, True)

    assert raised.value.detail == "h1_signup_diagnostic_unavailable"
    assert any(item[0] == "command" for item in calls)
