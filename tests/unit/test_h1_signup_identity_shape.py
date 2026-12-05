"""A pending H1 identity probe returns structure, never account truth."""

from __future__ import annotations

import json
from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from core.foundry.authorization import create_envelope
from core.server.routers import h1_signup_identity_shape as shape
from core.server.routers import h1_signup_verification as verify_router
from core.wraith.bola_replay import ReplayResponse, SessionBoundReplayResponse
from tests.unit.test_h1_signup_verification import (
    IDENTITY_URL, ORIGIN, USERNAME, _pending,
)


@pytest.fixture(autouse=True)
def _isolated_foundry(monkeypatch, tmp_path):
    monkeypatch.setenv("SENTINELFORGE_PERSONA_VAULT", str(tmp_path / "personas"))
    monkeypatch.setenv("SENTINELFORGE_RECIPE_STORE", str(tmp_path / "recipes"))
    monkeypatch.setenv("SENTINELFORGE_AUTHZ_STORE", str(tmp_path / "authz"))
    verify_router._PACERS.clear()


def _setup(
    monkeypatch, *, status=200, body=None, truncated=False,
    content_type="application/json; charset=utf-8",
):
    job, persona, vault, _calls = _pending(monkeypatch)
    sent = []

    async def binding(persona_id):
        assert persona_id == job.pending_window_id
        return SimpleNamespace(
            session_id=job.native_session_id,
            current_url=ORIGIN + "/signup",
        )

    monkeypatch.setattr(shape, "persona_session_binding", binding)

    class Transport:
        def __init__(self, *, scope_filter):
            self.scope_filter = scope_filter

        async def send_bound(self, pending, session, request, **kwargs):
            assert self.scope_filter(request.url)
            sent.append((pending, session, request, kwargs))
            actual_body = body(persona) if callable(body) else body
            return SessionBoundReplayResponse(
                response=ReplayResponse(
                    status=status,
                    body=actual_body if actual_body is not None else json.dumps({
                        "rehydratedUser": {"email": persona.email},
                    }),
                    headers={"content-type": content_type},
                    body_truncated=truncated,
                ),
                persona=pending, session_id=session, auth_mode="cookie_only",
            )

    monkeypatch.setattr(shape, "SNDReplayTransport", Transport)
    return job, persona, vault, sent


@pytest.mark.asyncio
async def test_shape_probe_is_bounded_and_never_verifies(monkeypatch):
    job, persona, vault, sent = _setup(monkeypatch)
    review = await shape.review_h1_signup_identity_shape(
        job.job_id, shape.IdentityShapeReviewRequest(identity_url=IDENTITY_URL),
        _=True,
    )
    envelope = create_envelope(
        researcher_identity=USERNAME,
        target_handle="northerntechhq",
        authorized_origins=[ORIGIN],
        authorization_basis=review["review_marker"] + " " + review["probe_ref"],
        allowed_workflows=[review["workflow"]],
        disclosure_attestation=True,
        max_accounts_per_service=0,
    )
    result = await shape.probe_h1_signup_identity_shape(
        job.job_id,
        shape.IdentityShapeProbeRequest(
            identity_url=IDENTITY_URL, probe_ref=review["probe_ref"],
            envelope_id=envelope.envelope_id,
        ),
        _=True,
    )
    assert result["status"] == 200
    assert result["response_format"] == "json_object"
    assert result["email_like_paths"] == ["/rehydratedUser/email"]
    assert result["account_verified"] is False
    assert result["target_requests_sent"] == 1
    assert persona.email not in repr(result)
    assert len(sent) == 1
    assert sent[0][2].method == "GET"
    assert sent[0][2].url == IDENTITY_URL
    assert sent[0][2].redirect_mode == "manual"
    assert sent[0][2].headers["X-Requested-With"] == "XMLHttpRequest"
    assert sent[0][3] == {"identity_verification": True}
    assert vault.active_account_successes(service_handle=job.service_handle) == []


@pytest.mark.asyncio
async def test_wrong_envelope_refuses_before_target(monkeypatch):
    job, _persona, _vault, sent = _setup(monkeypatch)
    review = await shape.review_h1_signup_identity_shape(
        job.job_id, shape.IdentityShapeReviewRequest(identity_url=IDENTITY_URL),
        _=True,
    )
    wrong = create_envelope(
        researcher_identity=USERNAME, target_handle="northerntechhq",
        authorized_origins=[ORIGIN], authorization_basis=review["review_marker"],
        allowed_workflows=[review["workflow"]], disclosure_attestation=True,
        max_accounts_per_service=0,
    )
    with pytest.raises(HTTPException) as refused:
        await shape.probe_h1_signup_identity_shape(
            job.job_id,
            shape.IdentityShapeProbeRequest(
                identity_url=IDENTITY_URL, probe_ref=review["probe_ref"],
                envelope_id=wrong.envelope_id,
            ), _=True,
        )
    assert refused.value.status_code == 409
    assert sent == []


@pytest.mark.asyncio
async def test_truncation_refuses_without_account_claim(monkeypatch):
    job, _persona, _vault, sent = _setup(monkeypatch, truncated=True)
    review = await shape.review_h1_signup_identity_shape(
        job.job_id, shape.IdentityShapeReviewRequest(identity_url=IDENTITY_URL),
        _=True,
    )
    envelope = create_envelope(
        researcher_identity=USERNAME, target_handle="northerntechhq",
        authorized_origins=[ORIGIN],
        authorization_basis=review["review_marker"] + " " + review["probe_ref"],
        allowed_workflows=[review["workflow"]], disclosure_attestation=True,
        max_accounts_per_service=0,
    )
    with pytest.raises(HTTPException) as refused:
        await shape.probe_h1_signup_identity_shape(
            job.job_id,
            shape.IdentityShapeProbeRequest(
                identity_url=IDENTITY_URL, probe_ref=review["probe_ref"],
                envelope_id=envelope.envelope_id,
            ), _=True,
        )
    assert refused.value.status_code == 409
    assert len(sent) == 1


def test_email_field_paths_excludes_values_and_unsafe_keys():
    kind, paths = shape._email_field_paths(json.dumps({
        "user": {"email": "secret@example.com"},
        "secret@example.com": {"email": "secret@example.com"},
        "items": [{"userEmail": "secret@example.com"}],
        "metadata": {"token": "secret@example.com"},
    }))
    assert kind == "json_object"
    assert paths == ["/user/email", "/items/*/userEmail"]
    assert "secret@example.com" not in repr(paths)


@pytest.mark.asyncio
async def test_html_probe_reports_only_literal_locations_and_script_paths(monkeypatch):
    # The parser may locate evidence, but this route never treats it as proof.
    def html(persona):
        return (
            "<!doctype html><html><body><p>" + persona.email + "</p>"
            "<script>window.DOPPLER_CONFIG = {\"hydrationContext\":{\"user\":{"
            "\"email\":\"" + persona.email + "\"}}};</script>"
            "<script src='/public/assets/app-AbC123.js?token=should-not-appear'></script>"
            "<script src='https://other.example/app.js'></script>"
            "</body></html>"
        )

    job, persona, _vault, sent = _setup(
        monkeypatch, content_type="text/html; charset=utf-8", body=html,
    )
    review = await shape.review_h1_signup_identity_shape(
        job.job_id, shape.IdentityShapeReviewRequest(identity_url=IDENTITY_URL),
        _=True,
    )
    envelope = create_envelope(
        researcher_identity=USERNAME, target_handle="northerntechhq",
        authorized_origins=[ORIGIN],
        authorization_basis=review["review_marker"] + " " + review["probe_ref"],
        allowed_workflows=[review["workflow"]], disclosure_attestation=True,
        max_accounts_per_service=0,
    )
    result = await shape.probe_h1_signup_identity_shape(
        job.job_id,
        shape.IdentityShapeProbeRequest(
            identity_url=IDENTITY_URL, probe_ref=review["probe_ref"],
            envelope_id=envelope.envelope_id,
        ), _=True,
    )
    assert result["content_type"] == "text/html"
    assert result["response_format"] == "html_document"
    assert result["html_shape"] == {
        "exact_email_literal_in_html_text": True,
        "exact_email_literal_in_inline_script": True,
        "inline_config_email_paths": [
            "/DOPPLER_CONFIG/hydrationContext/user/email",
        ],
        "same_origin_script_paths": ["/public/assets/app-AbC123.js"],
    }
    assert result["account_verified"] is False
    assert len(sent) == 1
    assert persona.email not in repr(result)
    assert "should-not-appear" not in repr(result)


def test_html_shape_does_not_promote_hidden_or_unparseable_email():
    email = "researcher@example.test"
    body = (
        "<html><body><script>window.DOPPLER_CONFIG = "
        "{user: {email: '" + email + "'}};</script>"
        "<script src='//elsewhere.test/app.js'></script></body></html>"
    )
    observed = shape._html_shape(
        body, email=email, page_url=IDENTITY_URL, origin=ORIGIN,
    )
    assert observed["exact_email_literal_in_html_text"] is False
    assert observed["exact_email_literal_in_inline_script"] is True
    assert observed["inline_config_email_paths"] == []
    assert observed["same_origin_script_paths"] == []
