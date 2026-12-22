"""Opt-in native S24 capture and reviewed derived-export experiment on owned VAL.

Requires current-tree Sentinel backend and attached native app, plus the local
VAL HTTPS edge. Set SENTINEL_DATA_DIR to the backend's data directory and
SENTINEL_RUN_NATIVE_VAL_S24=1 to opt in. Each twin resets the owned lab, signs into two retained native
windows, captures the ordinary document export page, grants one exact profile,
and runs the bounded experiment. No secret, handle, or canary is printed.
"""

from __future__ import annotations

import importlib
import os
import re
import ssl
import sys
import time
import uuid
from pathlib import Path

import httpx
import pytest

from core.base.config import get_config
from core.behavior.derived_artifact_experiment import DERIVED_ARTIFACT_WORKFLOW
from core.server.routers.derived_artifact import DerivedArtifactProfileInput, PhaseRequestInput


ORIGIN = "https://app.sentinel-lab.test:8443"
SEED = "derived-document-export-revocation"
RUN_NATIVE = os.environ.get("SENTINEL_RUN_NATIVE_VAL_S24") == "1"


def _labkit():
    override = os.environ.get("SENTINEL_VAL_REPO")
    if override:
        root = Path(override).resolve()
    else:
        sentinel_root = next(
            (parent for parent in Path(__file__).resolve().parents if parent.name == "sentinelforge"),
            None,
        )
        assert sentinel_root is not None
        root = sentinel_root.parent / "sentinel-visual-acceptance-lab"
    assert (root / "compose.yml").is_file(), "owned VAL repository unavailable"
    sys.path.insert(0, str(root))
    admin_call = importlib.import_module("labkit.cli").admin_call
    lab_env = importlib.import_module("labkit.labenv").load()
    ledger_cls = importlib.import_module("labkit.ledger").Ledger
    seeds = importlib.import_module("target.app.seeds")
    assert lab_env.ca_cert.is_file(), "owned VAL CA unavailable"
    return admin_call, lab_env.ca_cert, lab_env.ledger_path, ledger_cls, seeds.PERSONA_BY_KEY


def _checked(client: httpx.Client, method: str, path: str, body: dict | None = None) -> dict:
    response = client.request(method, path, json=body)
    response.raise_for_status()
    value = response.json()
    assert isinstance(value, dict)
    return value


def _new_envelope(
    client: httpx.Client, run_id: str, workflows: list[str],
    *, expected_context: str = "approved", **extra,
) -> dict:
    value = _checked(client, "POST", "/v1/foundry/envelopes", {
        "researcher_identity": "local VAL S24 native acceptance",
        "target_handle": "owned-paperframe-s24",
        "authorized_origins": [ORIGIN],
        "authorization_basis": f"owned local S24 native capture {run_id}",
        "allowed_workflows": workflows,
        "disclosure_attestation": True,
        "max_accounts_per_service": 2,
        "legal_posture": "synthetic owned local lab",
        "ttl_days": 1,
        **extra,
    })
    assert value["context"] == expected_context
    return value


def _assert_refused_without_target_requests(
    client: httpx.Client, ledger_cls, ledger_path: Path, run_id: str,
    label: str, request: dict, *, expected_detail: str | None = None,
) -> None:
    def request_ids() -> tuple[str, ...]:
        return tuple(
            event["event_id"]
            for event in ledger_cls.from_path(ledger_path).for_run(run_id).requests()
        )

    before = request_ids()
    response = client.post("/v1/foundry/behavioral-derived-artifact-experiment", json=request)
    assert request_ids() == before, f"{label} sent a VAL request"
    assert response.status_code == 409, f"{label} was not refused"
    rejection = response.json()
    assert isinstance(rejection, dict)
    assert "canonical_promotion" not in rejection
    if expected_detail is not None:
        assert rejection.get("detail") == expected_detail


def _prepare_native_windows(
    client: httpx.Client, run_id: str, accounts: dict, *,
    position_windows: bool = True,
) -> dict:
    people: dict[str, str] = {}
    recipes: dict[str, tuple[str, str]] = {}
    for role, persona in (("owner", "alice"), ("member", "bob")):
        seed = accounts[persona]
        person = _checked(client, "POST", "/v1/foundry/personas", {
            "label": f"{run_id}-{role}", "email": seed["email"],
            "password": seed["password"],
        })
        people[role] = person["persona_id"]
        recipe_id = uuid.uuid4().hex
        service_handle = f"val_s24_{role}_{recipe_id[:12]}"
        recipes[role] = (recipe_id, service_handle)
        _checked(client, "POST", "/v1/foundry/recipes", {"recipe": {
            "recipe_id": recipe_id,
            "service_handle": service_handle,
            "name": f"OCB-S24 {role} lab sign in",
            "origin": ORIGIN,
            "version": 1,
            "required_persona_fields": ["email", "password"],
            "source": "hand-written",
            "notes": "Owned lab sign in to retained native window",
            "visual_variant": "classic",
            "provenance": {"acceptance_gate": "val_s24_native", "run_id": run_id},
            "secret_audit": {"status": "pass"},
            "steps": [
                {"kind": "navigate", "label": "Owned lab sign in", "url": ORIGIN + "/login"},
                {"kind": "fill", "label": "Work email", "selector": {"by": "css", "value": "#fld-email"}, "value_binding": "persona:email", "semantic_key": "email"},
                {"kind": "fill", "label": "Password", "selector": {"by": "css", "value": "#fld-password"}, "value_binding": "persona:password", "semantic_key": "password"},
                {"kind": "click", "label": "Sign in", "selector": {"by": "css", "value": 'button[type="submit"]'}},
            ],
        }})
    login_envelope = _new_envelope(
        client, run_id, [recipes[role][1] for role in ("owner", "member")]
    )
    sessions: dict[str, str] = {}
    for role in ("owner", "member"):
        started = _checked(client, "POST", "/v1/foundry/signup", {
            "recipe_id": recipes[role][0], "persona_id": people[role],
            "envelope_id": login_envelope["envelope_id"],
        })
        deadline = time.monotonic() + 60
        while True:
            job = _checked(client, "GET", "/v1/foundry/signup/" + started["job_id"])
            if job.get("state") not in {"pending", "running"}:
                break
            assert time.monotonic() < deadline, "native login did not finish"
            time.sleep(0.25)
        assert job["state"] == "completed" and isinstance(job.get("native_session_id"), str)
        sessions[role] = job["native_session_id"]
    assert sessions["owner"] != sessions["member"]

    if position_windows:
        # Different retained paths force the paired capture to visit the supplied
        # product URL instead of preserving a coincidentally shared current page.
        for role, path in (("owner", "/documents"), ("member", "/app")):
            started = _checked(client, "POST", "/v1/driver/start_capture", {
                "url": ORIGIN + path, "persona_id": people[role],
            })
            capture_file = Path(started["capture_file"])
            try:
                stopped = _checked(client, "POST", "/v1/driver/stop_capture", {})
                assert stopped["records"] == 1
            finally:
                assert capture_file.parent == Path(os.environ["SENTINEL_DATA_DIR"]) / "captures"
                assert re.fullmatch(
                    r"capture-[0-9a-f]{16}-[0-9a-f]{32}\.jsonl", capture_file.name
                )
                assert not capture_file.is_symlink()
                capture_file.unlink(missing_ok=True)
    return people


def _product_client(ca_cert: Path, account: dict) -> httpx.Client:
    tls_context = ssl.create_default_context(cafile=str(ca_cert))
    client = httpx.Client(
        base_url=ORIGIN, verify=tls_context, trust_env=False,
        follow_redirects=False, timeout=20.0,
        headers={"Origin": ORIGIN, "User-Agent": "sentinel-val-s24-native-acceptance/1"},
    )
    login = client.post(
        "/login", data={"email": account["email"], "password": account["password"]}
    )
    assert login.status_code == 303
    identity = client.get("/settings")
    assert identity.status_code == 200 and account["email"] in identity.text
    return client


def _profile(capture: dict, *, document_id: str, member_id: str, marker: str) -> DerivedArtifactProfileInput:
    candidate = capture["candidates"][0]
    sources = candidate.get("required_source_refs")
    assert candidate["dependency_chain_status"] == "bound"
    assert isinstance(sources, list) and len(sources) >= 3
    return DerivedArtifactProfileInput(
        creation_source_ref=sources[0],
        creation_marker_locator={"kind": "request_json", "pointer": "/body"},
        creation_resource_locator={"kind": "response_json", "pointer": "/documentId"},
        producer_resource_locator={"kind": "request_path", "pointer": "/segments/2"},
        producer_member_locator={"kind": "response_json", "pointer": "/memberId"},
        producer_recipient_locator={"kind": "request_json", "pointer": "/member_email"},
        baseline_resource_locator={"kind": "response_json", "pointer": "/documentId"},
        revoke_resource_locator={"kind": "request_path", "pointer": "/segments/2"},
        revoke_member_locator={"kind": "request_path", "pointer": "/segments/4"},
        direct_resource_locator={"kind": "request_path", "pointer": "/segments/2"},
        cleanup_resource_locator={"kind": "request_path", "pointer": "/segments/2"},
        member_handle=member_id, marker=marker,
        effect_pointer="/body", revoke_pointer="/revoked", cleanup_pointer="/deleted",
        independent_assertions={
            "direct_denial": {
                "status": 403, "pointer": "/error", "expected_value": "forbidden",
            },
            "stale_denial": {
                "status": 403, "pointer": "/error", "expected_value": "revoked",
            },
            "post_cleanup_denial": {
                "status": 404, "pointer": "/error", "expected_value": "not_found",
            },
        },
        member_headers={},
        revoke=PhaseRequestInput(
            method="PATCH", url=f"{ORIGIN}/api/documents/{document_id}/members/{member_id}",
            body={"active": False},
        ),
        direct_control=PhaseRequestInput(method="GET", url=f"{ORIGIN}/api/documents/{document_id}"),
        cleanup=PhaseRequestInput(
            method="PATCH", url=f"{ORIGIN}/api/documents/{document_id}/retire",
            body={"deleted": True},
        ),
        reproduction_template={
            "baseline": {
                "method": "GET",
                "route_template": "/api/document-exports/{DERIVED_HANDLE}",
            },
            "direct_control": {
                "method": "GET",
                "route_template": "/api/documents/{OWNED_RESOURCE_ID}",
            },
            "revoke": {
                "method": "PATCH",
                "route_template": "/api/documents/{OWNED_RESOURCE_ID}/members/{MEMBER_ID}",
            },
            "stale_read": {
                "method": "GET",
                "route_template": "/api/document-exports/{DERIVED_HANDLE}",
            },
            "cleanup": {
                "method": "PATCH",
                "route_template": "/api/documents/{OWNED_RESOURCE_ID}/retire",
            },
        },
    )


def _run_twin(
    client: httpx.Client, admin_call, ca_cert: Path, ledger_path: Path,
    ledger_cls, accounts: dict, twin: str,
) -> dict:
    run_id = f"val-s24-native-{twin}-{uuid.uuid4().hex[:12]}"
    reset = admin_call("POST", "/__lab_admin__/reset", {
        "scenario_id": "s24", "scenario_version": "1.0.0", "twin": twin,
        "seed_name": SEED, "rng_seed": 20261203, "deterministic_ids": False,
        "faults": [], "run_id": run_id, "rotate_ledger": True,
    })
    assert reset["runtime"]["scenario_id"] == "s24"
    people = _prepare_native_windows(client, run_id, accounts)
    envelope = _new_envelope(
        client, run_id, ["behavioral_object_authorization", DERIVED_ARTIFACT_WORKFLOW],
        provisioned_persona_ids_by_origin={ORIGIN: [people["owner"], people["member"]]},
    )
    owner = _product_client(ca_cert, accounts["alice"])
    member = _product_client(ca_cert, accounts["bob"])
    document_id: str | None = None
    try:
        captured = _checked(client, "POST", "/v1/foundry/behavioral-authorization-from-url", {
            "target_url": ORIGIN + "/capture/document-export",
            "envelope_id": envelope["envelope_id"],
            "source_persona_id": people["owner"],
            "peer_persona_id": people["member"],
        })
        lineage = captured["native_artifact_lineage"]
        assert lineage["status"] == "analyzed"
        assert lineage["candidate_count"] == 1
        assert lineage["executable"] is False
        inbox_response = member.get("/api/document-exports/inbox")
        assert inbox_response.status_code == 200
        inbox = inbox_response.json()["exports"]
        assert len(inbox) == 1
        export = inbox[0]
        document_id = export["documentId"]
        member_id = export["memberId"]
        own = owner.get(f"/api/documents/{document_id}")
        assert own.status_code == 200
        marker = own.json()["body"]
        profile = _profile(
            lineage, document_id=document_id, member_id=member_id, marker=marker
        )
        request = {
            "envelope_id": envelope["envelope_id"],
            "target_origin": ORIGIN,
            "capture_ref": lineage["capture_ref"],
            "candidate_id": lineage["candidates"][0]["candidate_id"],
            "owner_persona_id": people["owner"],
            "member_persona_id": people["member"],
            "identity_url": ORIGIN + "/settings",
            "credential_mode": "native_cookie",
            "reviewed_profile_ref": profile.reference(),
            "profile": profile.model_dump(mode="json"),
            "promote_confirmed_effect": True,
        }
        reviewed = _new_envelope(
            client, run_id,
            [
                DERIVED_ARTIFACT_WORKFLOW,
                f"{DERIVED_ARTIFACT_WORKFLOW}:{profile.reference()}",
                f"{DERIVED_ARTIFACT_WORKFLOW}:{lineage['capture_ref']}:{profile.reference()}",
            ],
            provisioned_persona_ids_by_origin={ORIGIN: [people["owner"], people["member"]]},
        )
        request["reviewed_profile_envelope_id"] = reviewed["envelope_id"]
        _assert_refused_without_target_requests(
            client, ledger_cls, ledger_path, run_id, "wrong candidate",
            request | {"candidate_id": "artifact_lineage_candidate:" + "0" * 64},
            expected_detail="native_capture_candidate_unavailable",
        )
        _assert_refused_without_target_requests(
            client, ledger_cls, ledger_path, run_id, "swapped actors",
            request | {
                "owner_persona_id": people["member"],
                "member_persona_id": people["owner"],
            },
        )
        expired = _new_envelope(
            client, run_id, [DERIVED_ARTIFACT_WORKFLOW],
            expected_context="unapproved", ttl_days=-1,
            provisioned_persona_ids_by_origin={ORIGIN: [people["owner"], people["member"]]},
        )
        assert expired["attestation_signature"]
        _assert_refused_without_target_requests(
            client, ledger_cls, ledger_path, run_id, "expired reviewed authority",
            request | {"reviewed_profile_envelope_id": expired["envelope_id"]},
        )
        outside_profile = profile.model_copy(update={
            "revoke": profile.revoke.model_copy(update={
                "url": profile.revoke.url.replace(
                    ORIGIN, "https://control.sentinel-lab.test:8443", 1
                ),
            }),
        })
        _assert_refused_without_target_requests(
            client, ledger_cls, ledger_path, run_id, "widened profile URL",
            request | {
                "profile": outside_profile.model_dump(mode="json"),
                "reviewed_profile_ref": outside_profile.reference(),
            },
            expected_detail="derived_experiment_profile_scope_invalid",
        )
        assert profile.reproduction_template is not None
        post_profile = profile.model_copy(update={
            "revoke": profile.revoke.model_copy(update={"method": "POST"}),
            "reproduction_template": profile.reproduction_template.model_copy(update={
                "revoke": profile.reproduction_template.revoke.model_copy(
                    update={"method": "POST"}
                ),
            }),
        })
        post_reviewed = _new_envelope(
            client, run_id,
            [
                DERIVED_ARTIFACT_WORKFLOW,
                f"{DERIVED_ARTIFACT_WORKFLOW}:{post_profile.reference()}",
                f"{DERIVED_ARTIFACT_WORKFLOW}:{lineage['capture_ref']}:{post_profile.reference()}",
            ],
            provisioned_persona_ids_by_origin={ORIGIN: [people["owner"], people["member"]]},
        )
        _assert_refused_without_target_requests(
            client, ledger_cls, ledger_path, run_id, "widened profile operation",
            request | {
                "reviewed_profile_envelope_id": post_reviewed["envelope_id"],
                "profile": post_profile.model_dump(mode="json"),
                "reviewed_profile_ref": post_profile.reference(),
            },
            expected_detail="experiment_preflight_policy_denied",
        )
        response = _checked(
            client, "POST", "/v1/foundry/behavioral-derived-artifact-experiment", request
        )
        expected = (
            "vulnerable_stale_artifact_effect" if twin == "vulnerable"
            else "secure_revocation_honored"
        )
        assert response["verdict"] == expected
        assert response["cleanup_verified"] is True
        assert response["direct_control_denied"] is True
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
                "/v1/scans/sessions/"
                + promotion["assessment_session_id"] + "/bounty-report",
            )
            assert report["count"] == 1
            assert report["reports"][0]["finding_id"] == promotion["canonical_finding_id"]
            markdown = report["markdown"]
            for expected_route in (
                "GET /api/document-exports/{DERIVED_HANDLE}",
                "GET /api/documents/{OWNED_RESOURCE_ID}",
                "PATCH /api/documents/{OWNED_RESOURCE_ID}/members/{MEMBER_ID}",
                "PATCH /api/documents/{OWNED_RESOURCE_ID}/retire",
            ):
                assert expected_route in markdown
            assert marker not in str(report)
            assert export["export_handle"] not in str(report)
            assert document_id not in str(report)
            assert member_id not in str(report)
            assert accounts["alice"]["email"] not in str(report)
            assert accounts["bob"]["email"] not in str(report)
        else:
            assert promotion == {
                "state": "ineligible", "reason": "not_confirmed_stale_effect",
            }
        _assert_refused_without_target_requests(
            client, ledger_cls, ledger_path, run_id, "replayed report authority",
            request, expected_detail="experiment_authority_already_spent",
        )
        assert member.get("/api/document-exports/inbox").json() == {"exports": []}
        assert owner.get(f"/api/documents/{document_id}").status_code == 404
        assert admin_call("GET", "/__lab_admin__/cleanup")["terminal_state"] == "clean"
        return {"twin": twin, "verdict": expected, "cleanup": "clean"}
    finally:
        try:
            if document_id is None:
                residue = admin_call("GET", "/__lab_admin__/cleanup")["outstanding"]
                documents = [item["id"] for item in residue if item["kind"] == "document"]
            else:
                documents = [document_id]
            for owned_id in documents:
                retired = owner.patch(
                    f"/api/documents/{owned_id}/retire", json={"deleted": True}
                )
                assert retired.status_code in {200, 404}, "owned S24 cleanup failed"
            assert admin_call("GET", "/__lab_admin__/cleanup")["terminal_state"] == "clean"
        finally:
            owner.close()
            member.close()


@pytest.mark.skipif(not RUN_NATIVE, reason="set SENTINEL_RUN_NATIVE_VAL_S24=1 for owned native VAL")
def test_native_val_s24_capture_and_derived_experiment_twins():
    admin_call, ca_cert, ledger_path, ledger_cls, accounts = _labkit()
    token = get_config().security.api_token
    assert token, "local Sentinel API token unavailable"
    base_url = os.environ.get("SENTINEL_VAL_NATIVE_API_URL", "http://127.0.0.1:8766")
    with httpx.Client(
        base_url=base_url, headers={"Authorization": f"Bearer {token}"},
        timeout=90, trust_env=False, follow_redirects=False,
    ) as client:
        health_response = client.get("/v1/health")
        assert health_response.status_code == 200, (
            "backend auth mismatch; set SENTINEL_DATA_DIR to the backend data directory"
        )
        health = health_response.json()
        assert health["status"] == "ready"
        results = [
            _run_twin(client, admin_call, ca_cert, ledger_path, ledger_cls, accounts, twin)
            for twin in ("vulnerable", "secure")
        ]
    assert [item["verdict"] for item in results] == [
        "vulnerable_stale_artifact_effect", "secure_revocation_honored",
    ]
