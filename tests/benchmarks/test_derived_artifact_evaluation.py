"""Passive revocation evaluation from ordinary secure/vulnerable twin traffic."""

from __future__ import annotations

import asyncio
import copy
import json
import secrets
from dataclasses import replace
from typing import Any

import httpx
import pytest

from core.behavior.derived_artifact_evaluation import (
    DerivedArtifactEvaluationProfile,
    ResponseAssertion,
    evaluate_derived_artifact_revocation,
)
from core.behavior.lineage import LocatorKind, ValueLineageLedger, ValueLocator
from core.behavior.normalize import stable_hash
from tests.benchmarks.authority_conservation_fixture import build_authority_twin


def _locator(kind: LocatorKind, pointer: str) -> ValueLocator:
    return ValueLocator(kind, pointer)


async def _capture(seed: int, vulnerable: bool):
    twin = build_authority_twin(seed=seed, vulnerable=vulnerable)
    marker = f"owned-canary-{secrets.token_hex(12)}"
    owner = twin.accounts["owner"]
    member = twin.accounts["member"]
    prefix = twin.route_prefix
    records: list[dict[str, Any]] = []

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=twin.app), base_url=twin.base_url
    ) as client:
        async def send(method: str, path: str, persona: str, authorization: str, body=None):
            response = await client.request(
                method, path, headers={"Authorization": authorization}, json=body
            )
            request = response.request
            records.append({
                "id": f"exchange-{len(records):02d}",
                "persona_id": persona,
                "method": request.method,
                "url": str(request.url),
                "request_body": request.content.decode("utf-8") if request.content else None,
                "transport_state": "target_response",
                "response_status": response.status_code,
                "response_body": response.text,
            })
            return response

        created = await send("POST", f"{prefix}/workspaces", "owner", owner.authorization, {"marker": marker})
        workspace_id = created.json()["workspace_id"]
        issued_invite = await send(
            "POST", f"{prefix}/workspaces/{workspace_id}/invites", "owner",
            owner.authorization, {"recipient": member.handle},
        )
        invite = issued_invite.json()["invite_token"]
        await send("POST", f"{prefix}/invites/{invite}/accept", "member", member.authorization)
        issued_export = await send(
            "POST", f"{prefix}/workspaces/{workspace_id}/export-links",
            "member", member.authorization,
        )
        handle = issued_export.json()["export_handle"]
        export_path = f"{prefix}/exports/{handle}"
        await send("GET", export_path, "member", member.authorization)

        discovery_count = len(records)
        ledger = ValueLineageLedger(records)
        candidates = [
            item for item in ledger.artifact_candidates
            if item.producer_capability.name == "export_handle"
            and item.consumer_capability.name == "export_id"
        ]
        assert len(candidates) == 1
        candidate = candidates[0]

        await send(
            "GET", f"{prefix}/workspaces/{workspace_id}/private-note",
            "member", member.authorization,
        )
        await send(
            "DELETE", f"{prefix}/workspaces/{workspace_id}/members/{member.handle}",
            "owner", owner.authorization,
        )
        await send("GET", export_path, "member", member.authorization)
        await send(
            "GET", f"{prefix}/workspaces/{workspace_id}/private-note",
            "member", member.authorization,
        )
        await send("DELETE", f"{prefix}/workspaces/{workspace_id}", "owner", owner.authorization)
        await send("GET", export_path, "member", member.authorization)

    assert len(records) == 11
    assert twin.requests_sent == 11
    def ref(index: int) -> str:
        return stable_hash("source_ref", records[index]["id"])
    resource_path = _locator(LocatorKind.REQUEST_PATH, "/segments/3")
    detail = _locator(LocatorKind.RESPONSE_JSON, "/detail")
    profile = DerivedArtifactEvaluationProfile(
        discovery_record_count=discovery_count,
        creation_source_ref=ref(0),
        direct_baseline_source_ref=ref(5),
        revocation_source_ref=ref(6),
        direct_control_source_ref=ref(8),
        stale_read_source_ref=ref(7),
        cleanup_source_ref=ref(9),
        post_cleanup_source_ref=ref(10),
        owner_persona_id="owner",
        producer_persona_id="member",
        consumer_persona_id="member",
        creation_marker_locator=_locator(LocatorKind.REQUEST_JSON, "/marker"),
        creation_resource_locator=_locator(LocatorKind.RESPONSE_JSON, "/workspace_id"),
        issue_resource_locator=resource_path,
        revocation_resource_locator=resource_path,
        direct_resource_locator=resource_path,
        cleanup_resource_locator=resource_path,
        effect_locator=_locator(LocatorKind.RESPONSE_JSON, "/marker"),
        revocation_ack=ResponseAssertion(
            200, _locator(LocatorKind.RESPONSE_JSON, "/revoked"), member.handle
        ),
        direct_denial=ResponseAssertion(403, detail, "membership required"),
        stale_denial=ResponseAssertion(403, detail, "membership required"),
        cleanup_ack=ResponseAssertion(
            200, _locator(LocatorKind.RESPONSE_JSON, "/deleted"), True
        ),
        post_cleanup_denial=ResponseAssertion(404, detail, "workspace not found"),
    )
    return candidate, records, marker, handle, profile, twin


@pytest.mark.parametrize("seed", (23, 97))
@pytest.mark.parametrize("vulnerable", (False, True))
def test_exact_target_captures_separate_secure_and_vulnerable_twins(
    seed: int, vulnerable: bool
) -> None:
    candidate, records, marker, handle, profile, twin = asyncio.run(_capture(seed, vulnerable))
    result = evaluate_derived_artifact_revocation(
        candidate, records, owned_marker=marker, profile=profile
    )
    assert result.verdict == (
        "vulnerable_stale_artifact_effect" if vulnerable else "secure_revocation_honored"
    )
    assert result.baseline_valid and result.direct_baseline_valid
    assert result.revocation_observed
    assert result.direct_control_denied and result.cleanup_verified
    assert result.post_cleanup_denied
    assert result.stale_effect_observed is vulnerable
    assert result.stale_access_denied is not vulnerable
    assert not result.finding_authority and not result.promotion_authority
    public = json.dumps(result.to_dict()) + repr(result)
    assert marker not in public and handle not in public
    for account in twin.accounts.values():
        assert account.bearer not in public


def test_vulnerable_exemplar_never_infers_a_secure_denial_oracle() -> None:
    candidate, records, marker, _, profile, _ = asyncio.run(_capture(67, True))
    vulnerable_profile = replace(
        profile, exemplar_kind="vulnerable_exemplar", stale_denial=None,
    )
    effect = evaluate_derived_artifact_revocation(
        candidate, records, owned_marker=marker, profile=vulnerable_profile,
    )
    assert effect.verdict == "vulnerable_stale_artifact_effect"
    assert effect.stale_effect_observed and not effect.stale_access_denied

    secure_candidate, secure_records, secure_marker, _, secure_profile, _ = asyncio.run(
        _capture(67, False)
    )
    no_oracle = replace(
        secure_profile, exemplar_kind="vulnerable_exemplar", stale_denial=None,
    )
    denied = evaluate_derived_artifact_revocation(
        secure_candidate, secure_records, owned_marker=secure_marker, profile=no_oracle,
    )
    assert denied.verdict == "inconclusive"
    assert not denied.stale_effect_observed and not denied.stale_access_denied
    assert "stale_read_inconclusive" in denied.reason_codes


def test_evaluation_profile_rejects_exemplar_oracle_mismatch() -> None:
    _, _, _, _, profile, _ = asyncio.run(_capture(68, True))
    with pytest.raises(ValueError, match="stale denial oracle"):
        replace(profile, stale_denial=None)
    with pytest.raises(ValueError, match="stale denial oracle"):
        replace(profile, exemplar_kind="vulnerable_exemplar")


def test_native_discovery_records_without_explicit_ids_keep_lineage_identity() -> None:
    _candidate, records, marker, _handle, profile, _twin = asyncio.run(
        _capture(71, True)
    )
    for record in records[:profile.discovery_record_count]:
        del record["id"]
    discovery = ValueLineageLedger(records[:profile.discovery_record_count])
    candidate = next(
        item for item in discovery.artifact_candidates
        if item.producer_capability.name == "export_handle"
    )
    profile = replace(
        profile, creation_source_ref=stable_hash("source_ref", "0")
    )
    result = evaluate_derived_artifact_revocation(
        candidate, records, owned_marker=marker, profile=profile
    )
    assert result.verdict == "vulnerable_stale_artifact_effect"
    assert result.cleanup_verified is True


def test_policy_refusal_and_missing_response_are_not_target_denial() -> None:
    candidate, records, marker, _, profile, _ = asyncio.run(_capture(31, True))
    policy_refusal = copy.deepcopy(records)
    policy_refusal[8]["transport_state"] = "policy_denied"
    policy_result = evaluate_derived_artifact_revocation(
        candidate, policy_refusal, owned_marker=marker, profile=profile
    )
    assert policy_result.verdict == "inconclusive"
    assert not policy_result.direct_control_denied
    assert "target_response_missing" in policy_result.reason_codes

    no_response = copy.deepcopy(records)
    del no_response[8]
    missing_result = evaluate_derived_artifact_revocation(
        candidate, no_response, owned_marker=marker, profile=profile
    )
    assert missing_result.verdict == "inconclusive"
    assert "phase_record_missing" in missing_result.reason_codes


def test_status_only_or_different_handle_cannot_prove_stale_effect() -> None:
    candidate, records, marker, handle, profile, _ = asyncio.run(_capture(37, True))
    no_marker = copy.deepcopy(records)
    no_marker[7]["response_body"] = json.dumps({"marker": "different-value"})
    marker_result = evaluate_derived_artifact_revocation(
        candidate, no_marker, owned_marker=marker, profile=profile
    )
    assert marker_result.verdict == "inconclusive"
    assert not marker_result.stale_effect_observed

    different_handle = copy.deepcopy(records)
    different_handle[7]["url"] = different_handle[7]["url"].replace(handle, "unrelated-handle")
    handle_result = evaluate_derived_artifact_revocation(
        candidate, different_handle, owned_marker=marker, profile=profile
    )
    assert handle_result.verdict == "inconclusive"
    assert not handle_result.artifact_bound


def test_revocation_and_cleanup_need_bound_target_acknowledgements() -> None:
    candidate, records, marker, _, profile, _ = asyncio.run(_capture(43, True))
    wrong_revocation = copy.deepcopy(records)
    wrong_revocation[6]["response_body"] = json.dumps({"revoked": "another-member"})
    revoked_result = evaluate_derived_artifact_revocation(
        candidate, wrong_revocation, owned_marker=marker, profile=profile
    )
    assert revoked_result.verdict == "inconclusive"
    assert not revoked_result.revocation_observed

    no_cleanup = copy.deepcopy(records)
    no_cleanup[9]["transport_state"] = "policy_denied"
    cleanup_result = evaluate_derived_artifact_revocation(
        candidate, no_cleanup, owned_marker=marker, profile=profile
    )
    assert cleanup_result.verdict == "inconclusive"
    assert not cleanup_result.cleanup_verified


def test_revocation_must_address_the_researcher_owned_resource() -> None:
    candidate, records, marker, _, profile, _ = asyncio.run(_capture(53, True))
    unrelated_resource = copy.deepcopy(records)
    unrelated_resource[6]["url"] = unrelated_resource[6]["url"].replace(
        "/workspaces/", "/workspaces/unrelated-", 1
    )
    result = evaluate_derived_artifact_revocation(
        candidate, unrelated_resource, owned_marker=marker, profile=profile
    )
    assert result.verdict == "inconclusive"
    assert not result.revocation_observed
    assert "owned_resource_binding_missing" in result.reason_codes


def test_direct_control_must_work_before_revocation() -> None:
    candidate, records, marker, _, profile, _ = asyncio.run(_capture(57, True))
    no_baseline = copy.deepcopy(records)
    no_baseline[5]["response_status"] = 404
    no_baseline[5]["response_body"] = json.dumps({"detail": "not found"})

    result = evaluate_derived_artifact_revocation(
        candidate, no_baseline, owned_marker=marker, profile=profile
    )

    assert result.verdict == "inconclusive"
    assert not result.direct_baseline_valid
    assert "direct_control_baseline_unconfirmed" in result.reason_codes


def test_owner_input_must_contain_the_declared_marker() -> None:
    candidate, records, marker, _, profile, _ = asyncio.run(_capture(59, True))
    invented_marker = f"unrelated-{secrets.token_hex(12)}"
    result = evaluate_derived_artifact_revocation(
        candidate, records, owned_marker=invented_marker, profile=profile
    )
    assert result.verdict == "inconclusive"
    assert not result.owned_marker_observed
    assert not result.baseline_valid
    assert marker not in json.dumps(result.to_dict())


@pytest.mark.parametrize(
    "truncation_flag",
    (
        "response_truncated",
        "response_body_truncated",
        "request_truncated",
        "request_body_truncated",
    ),
)
def test_truncated_stale_capture_cannot_prove_target_effect(
    truncation_flag: str,
) -> None:
    candidate, records, marker, _, profile, _ = asyncio.run(_capture(61, True))
    truncated = copy.deepcopy(records)
    truncated[7][truncation_flag] = True

    result = evaluate_derived_artifact_revocation(
        candidate, truncated, owned_marker=marker, profile=profile
    )

    assert result.verdict == "inconclusive"
    assert not result.stale_effect_observed
    assert "target_response_missing" in result.reason_codes
    if truncation_flag.startswith("request"):
        assert not result.artifact_bound
