from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from core.base import action_dispatcher
from core.errors import SentinelError
from core.server.routers import ai


@pytest.mark.parametrize("decision, expected_status", [("approve", "approved"), ("deny", "denied")])
def test_native_action_decision_route_acknowledges_only_the_selected_pending_action(
    monkeypatch, decision, expected_status,
):
    dispatcher = action_dispatcher.ActionDispatcher()
    monkeypatch.setattr(
        action_dispatcher, "get_config",
        lambda: SimpleNamespace(scan=SimpleNamespace(safe_tools=(), restricted_tools=("nuclei",))),
    )
    monkeypatch.setattr(ai.ActionDispatcher, "instance", staticmethod(lambda: dispatcher))
    approved = []
    dispatcher.action_approved.connect(approved.append)
    for target in ("https://owned.example.test/one", "https://owned.example.test/two"):
        assert dispatcher.request_action(
            {"tool": "nuclei", "args": [target], "reason": "Owned fixture"}, target,
        ) == "PENDING"
    selected, untouched = dispatcher.get_pending()

    app = FastAPI()
    app.include_router(ai.router, prefix="/v1")
    app.dependency_overrides[ai.verify_token] = lambda: True
    with TestClient(app) as client:
        # The historical UI path must not accidentally count as a decision.
        assert client.post(f"/v1/actions/{selected['id']}/{decision}").status_code == 404
        assert len(dispatcher.get_pending()) == 2
        response = client.post(f"/v1/ai/actions/{selected['id']}/{decision}")
        assert response.status_code == 200
        assert response.json() == {"status": expected_status, "action_id": selected["id"]}
        assert dispatcher.get_pending() == [untouched]
        assert approved == ([selected] if decision == "approve" else [])
        with pytest.raises(SentinelError, match="not found or already processed"):
            client.post(f"/v1/ai/actions/{selected['id']}/{decision}")
        assert dispatcher.get_pending() == [untouched]
        assert approved == ([selected] if decision == "approve" else [])
