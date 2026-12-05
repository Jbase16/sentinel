"""Opt-in native S25 one-use experiment and report against the owned VAL twins.

The first member read is part of native capture. The subsequent controls and
replay must pass through Sentinel's reviewed, receipt-bound production route.
"""

from __future__ import annotations

import os
import re
import time
import uuid
from pathlib import Path

import httpx
import pytest

from core.base.config import get_config
from core.behavior.derived_artifact_one_use import ONE_USE_ARTIFACT_WORKFLOW
from core.behavior.normalize import stable_hash
from core.server.routers.derived_artifact_one_use import OneUseArtifactProfileInput
from tests.acceptance.test_val_s24_derived_artifact_native import (
    _checked,
    _labkit,
    _prepare_native_windows,
)
from tests.acceptance.test_val_s25_one_time_capture_native import (
    EXPORT_ROUTE,
    ORIGIN,
    SEED,
    _owned_documents,
    _product_client,
    _retire_outstanding,
)


RUN_NATIVE = os.environ.get("SENTINEL_RUN_NATIVE_VAL_S25_FULL") == "1"
ROUTE = "/v1/foundry/behavioral-derived-artifact-one-use"


def _envelope(
    client: httpx.Client, run_id: str, people: dict[str, str], workflows: list[str],
) -> dict:
    value = _checked(client, "POST", "/v1/foundry/envelopes", {
        "researcher_identity": "local VAL S25 native acceptance",
        "target_handle": "owned-paperframe-s25",
        "authorized_origins": [ORIGIN],
        "authorization_basis": f"owned local S25 native capture {run_id}",
        "allowed_workflows": workflows,
        "disclosure_attestation": True,
        "max_accounts_per_service": 2,
        "legal_posture": "synthetic owned local lab",
        "ttl_days": 1,
        "provisioned_persona_ids_by_origin": {
            ORIGIN: [people["owner"], people["member"]],
        },
    })
    assert value["context"] == "approved"
    return value


def _profile(
    candidate: dict, *, export_path: str, owned_id: str, control_id: str,
    member_id: str, marker: str,
) -> OneUseArtifactProfileInput:
    sources = candidate["required_source_refs"]
    assert len(sources) == 3
    assert sources[1:] == [
        candidate["producer_source_ref"], candidate["consumer_source_ref"],
    ]
    control_export_path = export_path.replace(
        f"/api/documents/{owned_id}/", f"/api/documents/{control_id}/", 1,
    )
    assert control_export_path != export_path
    request_path = {"kind": "request_path", "pointer": "/segments/2"}
    response_resource = {"kind": "response_json", "pointer": "/documentId"}
    response_body = {"kind": "response_json", "pointer": "/body"}
    owner_a = f"{ORIGIN}/api/documents/{owned_id}"
    owner_b = f"{ORIGIN}/api/documents/{control_id}"
    return OneUseArtifactProfileInput.model_validate({
        "creation_a_source_ref": sources[0],
        # B is selected privately from the ordered capture, using its reviewed
        # body and resource locators; the public lineage contains only A.
        "creation_marker_locator": {"kind": "request_json", "pointer": "/body"},
        "creation_a_resource_locator": response_resource,
        "creation_b_body_locator": {"kind": "request_json", "pointer": "/body"},
        "creation_b_resource_locator": response_resource,
        "issue_request_resource_locator": request_path,
        "issue_resource_locator": response_resource,
        "issue_member_locator": {"kind": "response_json", "pointer": "/memberId"},
        "issue_recipient_locator": {"kind": "request_json", "pointer": "/member_email"},
        "issue_max_uses_locator": {"kind": "response_json", "pointer": "/maxUses"},
        "first_use_request_resource_locator": request_path,
        "first_use_resource_locator": response_resource,
        "first_use_effect_locator": response_body,
        "wrong_artifact_resource_locator": request_path,
        "owner_control_a_resource_locator": request_path,
        "owner_control_b_resource_locator": request_path,
        "owner_control_response_resource_locator": {"kind": "response_json", "pointer": "/id"},
        "cleanup_a_resource_locator": request_path,
        "cleanup_b_resource_locator": request_path,
        "member_handle": member_id,
        "marker": marker,
        "control_body": "Other owned document",
        "member_headers": {},
        "wrong_artifact": {"method": "GET", "url": ORIGIN + control_export_path},
        "owner_control_a": {"method": "GET", "url": owner_a},
        "owner_control_b": {"method": "GET", "url": owner_b},
        "cleanup_a": {
            "method": "PATCH", "url": owner_a + "/one-time-retire",
            "body": {"deleted": True},
        },
        "cleanup_b": {
            "method": "PATCH", "url": owner_b + "/one-time-retire",
            "body": {"deleted": True},
        },
        "assertions": {
            "wrong_actor_denial": {
                "status": 403, "pointer": "/error", "expected_value": "forbidden",
            },
            "wrong_artifact_denial": {
                "status": 404, "pointer": "/error", "expected_value": "not_found",
            },
            "replay_denial": {
                "status": 403, "pointer": "/error", "expected_value": "already_used",
            },
            "cleanup_ack": {
                "status": 200, "pointer": "/deleted", "expected_value": True,
            },
            "post_cleanup_denial": {
                "status": 404, "pointer": "/error", "expected_value": "not_found",
            },
            "creation_status": 201,
            "issue_status": 201,
            "cleanup_method": "PATCH",
        },
    })


def _request_ids(ledger_cls, ledger_path: Path, run_id: str) -> tuple[str, ...]:
    return tuple(
        item["event_id"]
        for item in ledger_cls.from_path(ledger_path).for_run(run_id).requests()
    )


def _wait_for_owned_document_reads(
    ledger_cls, ledger_path: Path, run_id: str, document_ids: tuple[str, str],
) -> None:
    """Let both completed owner GETs reach the lab ledger before a no-traffic check."""

    expected = {f"/api/documents/{doc_id}" for doc_id in document_ids}
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        recorded = {
            item["request"]["path"]
            for item in ledger_cls.from_path(ledger_path).for_run(run_id).requests()
            if item["request"]["method"] == "GET"
            and item["request"]["route_template"] == "/api/documents/{doc_id}"
            and item["request"]["status"] == 200
            and item["actor"]["persona"] == "alice"
            and item["request"]["path"] in expected
        }
        if recorded == expected:
            return
        time.sleep(0.02)
    pytest.fail("owned document reads did not reach the lab ledger")


def _pretraffic_denial(
    client: httpx.Client, ledger_cls, ledger_path: Path, run_id: str,
    request: dict, detail: str,
) -> None:
    before = _request_ids(ledger_cls, ledger_path, run_id)
    response = client.post(ROUTE, json=request)
    assert response.status_code == 409
    assert response.json().get("detail") == detail
    assert _request_ids(ledger_cls, ledger_path, run_id) == before


def _run_twin(
    client: httpx.Client, admin_call, ca_cert: Path, ledger_path: Path,
    ledger_cls, accounts: dict, twin: str,
) -> dict[str, str]:
    run_id = f"val-s25-one-use-{twin}-{uuid.uuid4().hex[:12]}"
    reset = admin_call("POST", "/__lab_admin__/reset", {
        "scenario_id": "s25", "scenario_version": "1.0.0", "twin": twin,
        "seed_name": SEED, "rng_seed": 20261204, "deterministic_ids": False,
        "faults": [], "run_id": run_id, "rotate_ledger": True,
    })
    assert reset["runtime"]["scenario_id"] == "s25"
    people = _prepare_native_windows(client, run_id, accounts)
    capture_envelope = _envelope(
        client, run_id, people,
        ["behavioral_object_authorization", ONE_USE_ARTIFACT_WORKFLOW],
    )
    owner = _product_client(ca_cert, accounts["alice"])
    try:
        captured = _checked(client, "POST", "/v1/foundry/behavioral-authorization-from-url", {
            "target_url": ORIGIN + "/capture/one-time-export",
            "envelope_id": capture_envelope["envelope_id"],
            "source_persona_id": people["owner"],
            "peer_persona_id": people["member"],
        })
        lineage = captured["native_artifact_lineage"]
        assert lineage["status"] == "analyzed"
        assert lineage["candidate_count"] == 1
        assert lineage["executable"] is False
        candidate = lineage["candidates"][0]
        assert candidate["producer_world_ref"] == stable_hash("world", people["owner"])
        assert candidate["consumer_world_ref"] == stable_hash("world", people["member"])
        assert candidate["dependency_chain_status"] == "bound"

        first_reads = [
            item for item in ledger_cls.from_path(ledger_path).for_run(run_id).requests()
            if item["request"]["method"] == "GET"
            and item["request"]["route_template"] == EXPORT_ROUTE
            and item["actor"]["persona"] == "bob"
        ]
        assert len(first_reads) == 1
        assert first_reads[0]["request"]["status"] == 200
        export_path = first_reads[0]["request"]["path"]
        match = re.fullmatch(
            r"/api/documents/(doc_[0-9a-f]{16})/one-time-exports/([^/]+)",
            export_path,
        )
        assert match is not None
        documents = _owned_documents(admin_call, owner)
        main = documents["One-use research export"]
        control = documents[f"One-use control for {main['id']}"]
        _wait_for_owned_document_reads(
            ledger_cls, ledger_path, run_id, (main["id"], control["id"]),
        )
        marker = main["body"]
        assert main["id"] == match.group(1)
        assert re.fullmatch(r"owned-one-use-canary-[0-9a-f]{32}", marker) is not None
        assert marker not in str(captured)
        assert match.group(2) not in str(captured)
        profile = _profile(
            candidate, export_path=export_path,
            owned_id=main["id"], control_id=control["id"],
            member_id=accounts["bob"]["id"], marker=marker,
        )
        profile_ref = profile.reference()
        reviewed = _envelope(client, run_id, people, [
            ONE_USE_ARTIFACT_WORKFLOW,
            f"{ONE_USE_ARTIFACT_WORKFLOW}:{profile_ref}",
            f"{ONE_USE_ARTIFACT_WORKFLOW}:{lineage['capture_ref']}:{profile_ref}",
        ])
        request = {
            "envelope_id": capture_envelope["envelope_id"],
            "target_origin": ORIGIN,
            "capture_ref": lineage["capture_ref"],
            "candidate_id": candidate["candidate_id"],
            "owner_persona_id": people["owner"],
            "member_persona_id": people["member"],
            "identity_url": ORIGIN + "/settings",
            "credential_mode": "native_cookie",
            "reviewed_profile_ref": profile_ref,
            "reviewed_profile_envelope_id": reviewed["envelope_id"],
            "profile": profile.model_dump(mode="json"),
            "promote_confirmed_effect": True,
        }
        _pretraffic_denial(
            client, ledger_cls, ledger_path, run_id,
            request | {"candidate_id": "artifact_lineage_candidate:" + "0" * 64},
            "native_capture_candidate_unavailable",
        )
        _pretraffic_denial(
            client, ledger_cls, ledger_path, run_id,
            request | {"reviewed_profile_ref": "derived_one_use_profile:" + "0" * 64},
            "one_use_profile_reference_changed",
        )
        before = _request_ids(ledger_cls, ledger_path, run_id)
        experiment = client.post(ROUTE, json=request)
        if experiment.status_code != 200:
            detail = str(experiment.json().get("detail", "one_use_route_failed"))
            for private in (
                marker, match.group(2), main["id"], control["id"],
                accounts["alice"]["email"], accounts["bob"]["email"],
                accounts["bob"]["id"],
            ):
                detail = detail.replace(private, "[private]")
            pytest.fail(f"one-use route returned {experiment.status_code}: {detail}")
        response = experiment.json()
        after = _request_ids(ledger_cls, ledger_path, run_id)
        assert len(after) - len(before) == 14
        expected = (
            "vulnerable_one_use_replay_effect" if twin == "vulnerable"
            else "secure_one_use_honored"
        )
        assert response["verdict"] == expected
        assert response["receipt_state"] == "completed"
        assert response["first_use_valid"] is True
        assert response["wrong_actor_denied"] is True
        assert response["wrong_artifact_denied"] is True
        assert response["cleanup_verified"] is True
        assert response["replay_effect_observed"] is (twin == "vulnerable")
        assert response["replay_denied"] is (twin == "secure")
        assert response["finding_authority"] is False
        assert response["promotion_authority"] is False
        assert isinstance(response["phase_evidence_ref"], str)
        assert isinstance(response["native_binding_ref"], str)

        promotion = response["canonical_promotion"]
        if twin == "vulnerable":
            assert promotion["state"] == "promoted"
            assert promotion["canonical_observation_id"].startswith("obs-")
            assert promotion["canonical_finding_id"].startswith("find-")
            report = _checked(
                client, "GET",
                "/v1/scans/sessions/" + promotion["assessment_session_id"]
                + "/bounty-report",
            )
            assert report["count"] == 1
            assert report["reports"][0]["finding_id"] == promotion["canonical_finding_id"]
            assert report["reports"][0]["reproduction_kind"] == "evidence_attestation"
            assert "Reviewer Validation with Fresh Owned Objects" in report["markdown"]
            assert "one-use declaration" in report["markdown"]
            for private in (
                marker, match.group(2), main["id"], control["id"],
                accounts["alice"]["email"], accounts["bob"]["email"],
                accounts["bob"]["id"],
            ):
                assert private not in str(report)
        else:
            assert promotion == {
                "state": "ineligible", "reason": "one_use_replay_not_confirmed",
            }
        _pretraffic_denial(
            client, ledger_cls, ledger_path, run_id, request,
            "one_use_experiment_authority_already_spent",
        )
        cleanup = admin_call("GET", "/__lab_admin__/cleanup")
        assert cleanup["terminal_state"] == "clean"
        assert cleanup["outstanding"] == []
        return {"twin": twin, "verdict": expected, "cleanup": "clean"}
    finally:
        try:
            _retire_outstanding(admin_call, owner)
        finally:
            owner.close()


@pytest.mark.skipif(
    not RUN_NATIVE,
    reason="set SENTINEL_RUN_NATIVE_VAL_S25_FULL=1 for owned native VAL",
)
def test_native_val_s25_one_use_experiment_and_report_twins() -> None:
    admin_call, ca_cert, ledger_path, ledger_cls, accounts = _labkit()
    token = get_config().security.api_token
    assert token, "local Sentinel API token unavailable"
    base_url = os.environ.get("SENTINEL_VAL_NATIVE_API_URL", "http://127.0.0.1:8767")
    with httpx.Client(
        base_url=base_url, headers={"Authorization": f"Bearer {token}"},
        timeout=90, trust_env=False, follow_redirects=False,
    ) as client:
        health = client.get("/v1/health")
        assert health.status_code == 200 and health.json()["status"] == "ready"
        results = [
            _run_twin(client, admin_call, ca_cert, ledger_path, ledger_cls, accounts, twin)
            for twin in ("vulnerable", "secure")
        ]
    assert results == [
        {"twin": "vulnerable", "verdict": "vulnerable_one_use_replay_effect", "cleanup": "clean"},
        {"twin": "secure", "verdict": "secure_one_use_honored", "cleanup": "clean"},
    ]
