"""Recorded lifecycle configuration needs exact signed execution authority."""
from __future__ import annotations

import copy
import json
from dataclasses import replace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from core.foundry.authorization import get_envelope, save_envelope
from core.foundry.recorded_research import (
    PHASE_ACTORS, RECORDED_RESEARCH_WORKFLOW,
    recorded_research_digest, validate_recorded_research,
)
from core.foundry.target_accounts import load_target_account_profile, save_target_account_profile
from core.server.routers import target_accounts as router
from core.server.routers.auth import verify_sensitive_token
from tests.unit.test_foundry_target_accounts import isolated, profile_for  # noqa: F401


def recorded_config(origin="https://app.example.com"):
    selection = {
        "creation_resource_locator": {"kind": "response_json", "pointer": "/documentId"},
        "creation_marker_locator": {"kind": "request_json", "pointer": "/body"},
        "producer_resource_locator": {"kind": "request_path", "pointer": "/segments/2"},
        "baseline_resource_locator": {"kind": "response_json", "pointer": "/documentId"},
        "owner_read_resource_locator": {"kind": "request_path", "pointer": "/segments/2"},
        "owner_response_resource_locator": {"kind": "response_json", "pointer": "/id"},
        "retirement_resource_locator": {"kind": "request_path", "pointer": "/segments/2"},
        "marker_pointer": "/body", "retirement_pointer": "/deleted",
    }
    return {"phases": [{"phase": phase, "actor": actor, "steps": [
        {"kind": "navigate", "url": origin + "/research/" + phase,
         "metadata": {"query_bindings": {"counterpart": "peer:email"}}},
        {"kind": "wait_for", "selector": {"by": "css", "value": "#action"}},
        {"kind": "click", "selector": {"by": "css", "value": "#action"}},
    ]} for phase, actor in PHASE_ACTORS], "retirement_selection": selection}


def authorized_profile():
    profile, _, _ = profile_for()
    config = recorded_config(profile.origin)
    marker = recorded_research_digest(config, program_handle=profile.program_handle, origin=profile.origin)
    parent = get_envelope(profile.authorization_envelope_id)
    parent.allowed_workflows.append(RECORDED_RESEARCH_WORKFLOW)
    parent.authorization_basis += " " + marker
    parent.sign()
    save_envelope(parent)
    return replace(profile, research_mode="h1_derived_artifact_capture", recorded_research=config), marker


def test_normalization_is_stable_and_program_bound():
    config = recorded_config()
    normalized = validate_recorded_research(config, program_handle="example", origin="https://app.example.com")
    assert normalized != config
    assert normalized["phases"][0]["steps"][0]["metadata"] == config["phases"][0]["steps"][0]["metadata"]
    digest = recorded_research_digest(config, program_handle="example", origin="https://app.example.com")
    assert digest == recorded_research_digest(normalized, program_handle="example", origin="https://app.example.com")
    assert digest != recorded_research_digest(config, program_handle="other", origin="https://app.example.com")
    assert len(digest.split(":")[1]) == 64


@pytest.mark.parametrize("binding", ["persona:email", "persona:extra_username", "peer:email", "literal:owned document"])
def test_reviewed_form_fill_retains_parameterized_value(binding):
    config = recorded_config()
    config["phases"][0]["steps"].insert(2, {
        "kind": "fill", "selector": {"by": "css", "value": "#recipient"},
        "value_binding": binding,
    })
    reviewed = validate_recorded_research(config, program_handle="example", origin="https://app.example.com")
    assert reviewed["phases"][0]["steps"][2]["value_binding"] == binding


@pytest.mark.parametrize("change", [
    "wrong_actor", "reordered", "missing_phase", "extra", "early_click", "late_navigation",
    "off_origin", "query", "fragment", "unknown_query_binding", "query_key", "password_query",
    "metadata", "unknown_step_field", "selector", "selector_type", "timeout", "bool_timeout",
    "challenge", "extract", "password_fill", "bad_retirement",
])
def test_rejects_unreviewable_or_unbounded_actions(change):
    config = recorded_config()
    phase = config["phases"][0]
    first, _, last = phase["steps"]
    if change == "wrong_actor":
        phase["actor"] = "member"
    elif change == "reordered":
        config["phases"].reverse()
    elif change == "missing_phase":
        config["phases"].pop()
    elif change == "extra":
        config["unknown"] = True
    elif change == "early_click":
        phase["steps"].insert(1, copy.deepcopy(last))
    elif change == "late_navigation":
        phase["steps"].insert(1, copy.deepcopy(first))
    elif change == "off_origin":
        first["url"] = "https://outside.example.com/research"
    elif change in {"query", "fragment"}:
        first["url"] += "?peer=literal" if change == "query" else "#fragment"
    elif change in {"unknown_query_binding", "password_query"}:
        first["metadata"]["query_bindings"]["counterpart"] = "generated:email" if change == "unknown_query_binding" else "persona:password"
    elif change == "query_key":
        first["metadata"]["query_bindings"] = {"x&escape": "peer:email"}
    elif change == "metadata":
        last["metadata"] = {"account_creation_submit": True}
    elif change == "unknown_step_field":
        last["eval"] = "unreviewed"
    elif change == "selector":
        last["selector"]["value"] = "button\n#other"
    elif change == "selector_type":
        last["selector"]["by"] = []
    elif change in {"timeout", "bool_timeout"}:
        last["timeout_s"] = float("inf") if change == "timeout" else True
    elif change in {"challenge", "extract"}:
        last["kind"] = change
    elif change == "password_fill":
        phase["steps"].insert(1, {"kind": "fill", "selector": {"by": "css", "value": "#password"}, "value_binding": "persona:password"})
    else:
        config["retirement_selection"]["owner_read_resource_locator"]["kind"] = "response_json"
    with pytest.raises(ValueError):
        validate_recorded_research(config, program_handle="example", origin="https://app.example.com")


def test_profile_roundtrip_keeps_reviewed_content_and_legacy_none(tmp_path):
    profile, _ = authorized_profile()
    saved = save_target_account_profile(profile)
    assert load_target_account_profile(profile.program_handle, profile.origin) == saved
    assert saved.recorded_research["phases"][0]["steps"][0]["timeout_s"] == 15.0
    path = tmp_path / "target_account_profiles" / (saved.profile_id + ".json")
    stored = json.loads(path.read_text())
    del stored["recorded_research"]
    path.write_text(json.dumps(stored))
    assert load_target_account_profile(profile.program_handle, profile.origin).recorded_research is None


@pytest.mark.parametrize("change", ["mode", "workflow", "marker", "marker_prefix", "duplicate_marker", "modified_config", "revoked"])
def test_profile_rejects_missing_changed_or_revoked_authority(change):
    profile, marker = authorized_profile()
    if change == "mode":
        profile.research_mode = None
    elif change == "modified_config":
        profile.recorded_research["phases"][0]["steps"][-1]["selector"]["value"] = "#different"
    else:
        parent = get_envelope(profile.authorization_envelope_id)
        if change == "workflow":
            parent.allowed_workflows.remove(RECORDED_RESEARCH_WORKFLOW)
        elif change == "revoked":
            parent.disclosure_attestation = False
        elif change == "duplicate_marker":
            parent.authorization_basis += " " + marker
        else:
            parent.authorization_basis = parent.authorization_basis.replace(marker, "prefix" + marker if change == "marker_prefix" else "")
        parent.sign()
        save_envelope(parent)
    with pytest.raises(ValueError, match="authorization_invalid|research_mode_invalid"):
        save_target_account_profile(profile)


def test_editing_persisted_actions_breaks_signed_content_binding(tmp_path):
    profile, _ = authorized_profile()
    saved = save_target_account_profile(profile)
    path = tmp_path / "target_account_profiles" / (saved.profile_id + ".json")
    stored = json.loads(path.read_text())
    stored["recorded_research"]["phases"][2]["steps"][-1]["selector"]["value"] = "#different"
    path.write_text(json.dumps(stored))
    with pytest.raises(ValueError, match="invalid_or_stale"):
        load_target_account_profile(profile.program_handle, profile.origin)


def test_review_route_returns_marker_but_does_not_grant_authority():
    profile, _, _ = profile_for()
    app = FastAPI()
    app.include_router(router.router, prefix="/foundry")
    app.dependency_overrides[verify_sensitive_token] = lambda: True
    client = TestClient(app)
    response = client.post("/foundry/recorded-research-review", json={
        "program_handle": profile.program_handle, "origin": profile.origin,
        "recorded_research": recorded_config(profile.origin),
    })
    assert response.status_code == 200
    result = response.json()
    assert result["workflow"] == RECORDED_RESEARCH_WORKFLOW
    assert result["authorization_marker"] == recorded_research_digest(
        result["recorded_research"], program_handle=profile.program_handle, origin=profile.origin,
    )
    with pytest.raises(ValueError, match="authorization_invalid"):
        save_target_account_profile(replace(profile, research_mode="h1_derived_artifact_capture", recorded_research=result["recorded_research"]))
    assert client.post("/foundry/recorded-research-review", json={
        "program_handle": profile.program_handle, "origin": profile.origin,
        "recorded_research": {"phases": []},
    }).status_code == 422
    for invalid_kind in ([], {}):
        malformed = recorded_config(profile.origin)
        malformed["phases"][0]["steps"][-1]["selector"]["by"] = invalid_kind
        assert client.post("/foundry/recorded-research-review", json={
            "program_handle": profile.program_handle, "origin": profile.origin,
            "recorded_research": malformed,
        }).status_code == 422
