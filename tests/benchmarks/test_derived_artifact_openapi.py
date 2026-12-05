"""An OpenAPI document supplies route leads, never experiment authority."""

from __future__ import annotations

import json

import pytest

from core.behavior.affordances import ClientArtifact
from core.behavior.derived_artifact_openapi import (
    DerivedArtifactOpenAPIDenied,
    compile_derived_artifact_openapi_draft,
)
from tests.benchmarks.test_derived_artifact_experiment import _prepared_experiment


def _artifact(twin, document, *, source=None):
    return ClientArtifact(
        source=source or twin.base_url + "/openapi.json",
        text=json.dumps(document),
        kind="openapi",
    )


def _selected_ids(twin, document):
    prefix = twin.route_prefix
    paths = document["paths"]
    return {
        "revoke": paths[f"{prefix}/workspaces/{{workspace_id}}/members/{{member}}"]
        ["patch"]["operationId"],
        "direct_control": paths[f"{prefix}/workspaces/{{workspace_id}}/private-note"]
        ["get"]["operationId"],
        "cleanup": paths[f"{prefix}/workspaces/{{workspace_id}}"]
        ["patch"]["operationId"],
    }


@pytest.mark.parametrize("vulnerable", [False, True])
@pytest.mark.asyncio
async def test_fixture_openapi_maps_zero_and_multiple_parameter_routes_without_authority(
    tmp_path, vulnerable
):
    twin, client, _runner, plan, _envelope, ledger, *_ = await _prepared_experiment(
        tmp_path, vulnerable=vulnerable
    )
    try:
        document = twin.app.openapi()
        draft = compile_derived_artifact_openapi_draft(
            _artifact(twin, document), ledger, plan.candidate,
            target_origin=twin.base_url,
            owner_persona_id="owner",
            member_persona_id="member",
            creation_source_ref=plan.creation_source_ref,
            selected_operation_ids=_selected_ids(twin, document),
        )
    finally:
        await client.aclose()

    bindings = dict(draft.route_bindings)
    routes = {route.route_ref: route for route in draft.routes}
    assert routes[bindings["creation"]].path_parameters == ()
    assert routes[bindings["creation"]].method == "POST"
    assert routes[bindings["revoke"]].path_parameters == ("workspace_id", "member")
    assert routes[bindings["revoke"]].path_schema_complete
    assert routes[bindings["baseline"]].path_parameters == ("export_handle",)
    assert routes[bindings["producer"]].path_parameters == ("workspace_id",)
    assert len(draft.prerequisite_source_refs) == 5
    assert "effect_pointer_unverified" in draft.blockers
    assert "owner_account_binding_unverified" in draft.blockers
    assert "revoke_operation_unselected" not in draft.blockers
    assert draft.executable is False
    assert draft.finding_authority is False
    assert draft.promotion_authority is False
    assert "Bearer " not in json.dumps(draft.to_dict())
    assert "owned-canary-" not in json.dumps(draft.to_dict())


@pytest.mark.asyncio
async def test_unselected_effect_routes_remain_explicit_blockers(tmp_path):
    twin, client, _runner, plan, _envelope, ledger, *_ = await _prepared_experiment(
        tmp_path, vulnerable=True
    )
    try:
        draft = compile_derived_artifact_openapi_draft(
            _artifact(twin, twin.app.openapi()), ledger, plan.candidate,
            target_origin=twin.base_url,
            owner_persona_id="owner", member_persona_id="member",
        )
    finally:
        await client.aclose()

    assert dict(draft.route_bindings)["creation"] is None
    for code in (
        "owned_creation_source_unselected",
        "revoke_operation_unselected",
        "direct_control_operation_unselected",
        "cleanup_operation_unselected",
        "cleanup_reversibility_unverified",
    ):
        assert code in draft.blockers


@pytest.mark.asyncio
async def test_ambiguous_document_route_does_not_choose_consumer(tmp_path):
    twin, client, _runner, plan, _envelope, ledger, *_ = await _prepared_experiment(
        tmp_path, vulnerable=False
    )
    try:
        document = twin.app.openapi()
        existing = f"{twin.route_prefix}/exports/{{export_handle}}"
        duplicate = f"{twin.route_prefix}/exports/{{other_handle}}"
        document["paths"][duplicate] = json.loads(json.dumps(document["paths"][existing]))
        document["paths"][duplicate]["get"]["operationId"] = "alternate_export_read"
        document["paths"][duplicate]["get"]["parameters"][0]["name"] = "other_handle"
        draft = compile_derived_artifact_openapi_draft(
            _artifact(twin, document), ledger, plan.candidate,
            target_origin=twin.base_url, owner_persona_id="owner",
            member_persona_id="member", creation_source_ref=plan.creation_source_ref,
        )
    finally:
        await client.aclose()

    assert dict(draft.route_bindings)["baseline"] is None
    assert "baseline_operation_ambiguous" in draft.blockers
    assert draft.executable is False


@pytest.mark.parametrize("change", ["source", "server", "path", "size"])
@pytest.mark.asyncio
async def test_off_origin_ambiguous_or_unbounded_openapi_is_refused(
    tmp_path, change
):
    twin, client, _runner, plan, _envelope, ledger, *_ = await _prepared_experiment(
        tmp_path, vulnerable=False
    )
    try:
        document = twin.app.openapi()
        source = None
        if change == "source":
            source = "https://outside.test/openapi.json"
        elif change == "server":
            document["servers"] = [{"url": "https://outside.test/"}]
        elif change == "path":
            document["paths"]["/api/%2e%2e/private"] = {
                "get": {"operationId": "ambiguous_path", "responses": {"200": {}}}
            }
        elif change == "size":
            document["description"] = "x" * (256 * 1024)
        artifact = _artifact(twin, document, source=source)
        with pytest.raises(DerivedArtifactOpenAPIDenied):
            compile_derived_artifact_openapi_draft(
                artifact, ledger, plan.candidate,
                target_origin=twin.base_url, owner_persona_id="owner",
                member_persona_id="member",
            )
    finally:
        await client.aclose()


@pytest.mark.asyncio
async def test_missing_explicit_path_schema_is_a_blocker(tmp_path):
    twin, client, _runner, plan, _envelope, ledger, *_ = await _prepared_experiment(
        tmp_path, vulnerable=False
    )
    try:
        document = twin.app.openapi()
        revoke_path = f"{twin.route_prefix}/workspaces/{{workspace_id}}/members/{{member}}"
        selected = _selected_ids(twin, document)
        document["paths"][revoke_path]["patch"]["parameters"] = []
        draft = compile_derived_artifact_openapi_draft(
            _artifact(twin, document), ledger, plan.candidate,
            target_origin=twin.base_url, owner_persona_id="owner",
            member_persona_id="member",
            creation_source_ref=plan.creation_source_ref,
            selected_operation_ids=selected,
        )
    finally:
        await client.aclose()

    assert "revoke_path_schema_unverified" in draft.blockers
    assert dict(draft.route_bindings)["revoke"] is not None


@pytest.mark.asyncio
async def test_draft_rejects_wrong_member_and_invalid_selected_operation(tmp_path):
    twin, client, _runner, plan, _envelope, ledger, *_ = await _prepared_experiment(
        tmp_path, vulnerable=False
    )
    try:
        artifact = _artifact(twin, twin.app.openapi())
        with pytest.raises(DerivedArtifactOpenAPIDenied, match="persona_mismatch"):
            compile_derived_artifact_openapi_draft(
                artifact, ledger, plan.candidate,
                target_origin=twin.base_url, owner_persona_id="owner",
                member_persona_id="outsider",
            )
        with pytest.raises(DerivedArtifactOpenAPIDenied, match="selected_phase_operations_invalid"):
            compile_derived_artifact_openapi_draft(
                artifact, ledger, plan.candidate,
                target_origin=twin.base_url, owner_persona_id="owner",
                member_persona_id="member",
                selected_operation_ids={"revoke": ["not-a-string"]},
            )
    finally:
        await client.aclose()
