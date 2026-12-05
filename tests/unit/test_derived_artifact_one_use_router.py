"""The one-use operator path is mounted and refuses changed review before I/O."""

from __future__ import annotations

import asyncio
from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from core.server.api import app
from core.server.routers import derived_artifact_one_use as route
from core.wraith.bola_replay import ReplayResponse, SessionBoundReplayResponse


def test_one_use_operator_route_is_mounted():
    assert "/v1/foundry/behavioral-derived-artifact-one-use" in app.openapi()["paths"]


def test_changed_profile_reference_is_refused_before_context_or_target_io(monkeypatch):
    monkeypatch.setattr(
        route, "get_envelope",
        lambda _value: pytest.fail("changed profile accessed authorization context"),
    )
    req = SimpleNamespace(
        profile=SimpleNamespace(reference=lambda: "derived_one_use_profile:" + "a" * 64),
        reviewed_profile_ref="derived_one_use_profile:" + "b" * 64,
    )
    with pytest.raises(HTTPException) as raised:
        asyncio.run(route.run_one_use_artifact_endpoint(req, _token="test"))
    assert raised.value.status_code == 409
    assert raised.value.detail == "one_use_profile_reference_changed"


def test_h1_native_sender_attaches_bound_researcher_attribution():
    sent = []

    class Transport:
        async def send_bound(self, persona_id, session_id, request):
            sent.append((persona_id, session_id, request))
            return SessionBoundReplayResponse(
                ReplayResponse(200, '{"ok":true}'), persona_id, session_id,
            )

    sender = route._bound_sender(
        Transport(), "owner", "native-owner",
        h1_researcher_username="owned_h1_alias",
    )
    status, body = asyncio.run(sender(
        "GET", "https://target.example/api/owned", headers={"Accept": "application/json"},
    ))
    assert status == 200 and body == {"ok": True}
    assert dict(sent[0][2].headers) == {
        "Accept": "application/json",
        "X-HackerOne-Research": "owned_h1_alias",
    }

    invalid = route._bound_sender(
        Transport(), "owner", "native-owner",
        h1_researcher_username="bad\r\nheader",
    )
    with pytest.raises(route.DerivedArtifactExperimentDenied):
        asyncio.run(invalid(
            "GET", "https://target.example/api/owned", headers={},
        ))
    assert len(sent) == 1
