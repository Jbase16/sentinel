"""Opt-in HTTPS proof of Sentinel's derived artifact runner on owned VAL S24.

Run with SENTINEL_RUN_LIVE_VAL_S24=1 after the current VAL target image is up.
This resets only the owned lab, uses seeded local personas, and retires its
created document even when an assertion fails. It does not claim native-window
capture or finding promotion.
"""

from __future__ import annotations

import importlib
import asyncio
import os
import ssl
import sys
import uuid
from pathlib import Path

import httpx
import pytest

from core.behavior.derived_artifact_experiment import (
    DERIVED_ARTIFACT_WORKFLOW,
    DerivedArtifactExperimentRunner,
    PersonaExecutorRoute,
    ProfileRequest,
    compile_derived_artifact_experiment,
)
from core.behavior.lineage import LocatorKind, ValueLineageLedger, ValueLocator
from core.behavior.normalize import stable_hash
from core.behavior.receipts import BehavioralReceiptStore
from core.cortex.execution_policy import ExecutionPolicy, PolicyExecutor
from core.foundry.authorization import AuthorizationEnvelope
from core.safety.proof_budget import ProofBudget
from core.safety.provenance import ProvenanceSink
from core.server.routers.derived_artifact import DerivedArtifactProfileInput, PhaseRequestInput


ORIGIN = "https://app.sentinel-lab.test:8443"
SEED = "derived-document-export-revocation"
RUN_LIVE = os.environ.get("SENTINEL_RUN_LIVE_VAL_S24") == "1"


def _val_admin():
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
    ca_cert = importlib.import_module("labkit.labenv").load().ca_cert
    assert ca_cert.is_file(), "owned VAL CA unavailable"
    return admin_call, ca_cert


async def _login(client: httpx.AsyncClient, persona: dict) -> None:
    response = await client.post(
        "/login", data={"email": persona["email"], "password": persona["credentials_hint"]}
    )
    assert (response.status_code, response.headers.get("location")) == (303, "/app")
    identity = await client.get("/settings")
    assert identity.status_code == 200 and persona["email"] in identity.text


async def _capture(
    records: list[dict], client: httpx.AsyncClient, persona_id: str,
    method: str, path: str, *, body: dict | None = None,
) -> httpx.Response:
    response = await client.request(method, path, json=body)
    records.append({
        "id": f"owned-capture-{len(records)}",
        "persona_id": persona_id,
        "method": method,
        "url": str(response.request.url),
        "request_body": response.request.content.decode("utf-8") if response.request.content else None,
        "response_status": response.status_code,
        "response_body": response.text,
    })
    return response


async def _run_twin(admin_call, ca_cert: Path, tmp_path: Path, twin: str) -> dict:
    reset = admin_call("POST", "/__lab_admin__/reset", {
        "scenario_id": "s24", "scenario_version": "1.0.0", "twin": twin,
        "seed_name": SEED, "rng_seed": 20261203, "deterministic_ids": False,
        "faults": [], "run_id": f"val-s24-sentinel-{twin}-{uuid.uuid4().hex[:12]}",
        "rotate_ledger": True,
    })
    assert reset["runtime"]["scenario_id"] == "s24"
    state = admin_call("GET", "/__lab_admin__/state")
    personas = {item["persona"]: item for item in state["personas"]}
    assert all(personas[name]["exists"] and personas[name]["verified"] for name in ("alice", "bob"))

    tls_context = ssl.create_default_context(cafile=str(ca_cert))
    clients = {
        name: httpx.AsyncClient(
            base_url=ORIGIN, verify=tls_context, trust_env=False,
            follow_redirects=False, timeout=20.0,
            headers={"Origin": ORIGIN, "User-Agent": "sentinel-val-s24-acceptance/1"},
        )
        for name in ("alice", "bob")
    }
    doc_id: str | None = None
    try:
        await _login(clients["alice"], personas["alice"])
        await _login(clients["bob"], personas["bob"])
        marker = f"owned-canary-{uuid.uuid4().hex}"
        records: list[dict] = []
        created = await _capture(
            records, clients["alice"], "owner", "POST", "/api/documents",
            body={"title": "Research export", "body": marker},
        )
        assert created.status_code == 201
        doc_id = created.json()["documentId"]
        issued = await _capture(
            records, clients["alice"], "owner", "POST",
            f"/api/documents/{doc_id}/export-links",
            body={"member_email": personas["bob"]["email"]},
        )
        assert issued.status_code == 201
        handle = issued.json()["export_handle"]
        member_id = issued.json()["memberId"]
        baseline = await _capture(
            records, clients["bob"], "member", "GET", f"/api/document-exports/{handle}"
        )
        assert baseline.status_code == 200
        assert baseline.json() == {"documentId": doc_id, "body": marker}

        ledger = ValueLineageLedger(records)
        candidate = next(
            item for item in ledger.artifact_candidates
            if item.producer_capability.name == "export_handle"
        )
        locators = {
            "creation_marker_locator": ValueLocator(LocatorKind.REQUEST_JSON, "/body"),
            "creation_resource_locator": ValueLocator(LocatorKind.RESPONSE_JSON, "/documentId"),
            "producer_resource_locator": ValueLocator(LocatorKind.REQUEST_PATH, "/segments/2"),
            "producer_member_locator": ValueLocator(LocatorKind.RESPONSE_JSON, "/memberId"),
            "producer_recipient_locator": ValueLocator(LocatorKind.REQUEST_JSON, "/member_email"),
            "baseline_resource_locator": ValueLocator(LocatorKind.RESPONSE_JSON, "/documentId"),
            "revoke_resource_locator": ValueLocator(LocatorKind.REQUEST_PATH, "/segments/2"),
            "revoke_member_locator": ValueLocator(LocatorKind.REQUEST_PATH, "/segments/4"),
            "direct_resource_locator": ValueLocator(LocatorKind.REQUEST_PATH, "/segments/2"),
            "cleanup_resource_locator": ValueLocator(LocatorKind.REQUEST_PATH, "/segments/2"),
        }
        revoke_url = f"{ORIGIN}/api/documents/{doc_id}/members/{member_id}"
        direct_url = f"{ORIGIN}/api/documents/{doc_id}"
        cleanup_url = f"{ORIGIN}/api/documents/{doc_id}/retire"
        native_profile = DerivedArtifactProfileInput(
            creation_source_ref=ledger.observations[0].source_ref,
            **{name: locator.to_dict() for name, locator in locators.items()},
            member_handle=member_id, member_email=personas["bob"]["email"], marker=marker,
            effect_pointer="/body", revoke_pointer="/revoked", cleanup_pointer="/deleted",
            member_headers={},
            revoke=PhaseRequestInput(method="PATCH", url=revoke_url, body={"active": False}),
            direct_control=PhaseRequestInput(method="GET", url=direct_url),
            cleanup=PhaseRequestInput(method="PATCH", url=cleanup_url, body={"deleted": True}),
        )
        envelope = AuthorizationEnvelope(
            envelope_id=uuid.uuid4().hex,
            researcher_identity="local-val-acceptance",
            target_handle="owned-paperframe-lab",
            authorized_origins=[ORIGIN],
            authorization_basis="owned local S24 acceptance lab",
            disclosure_attestation=True,
            allowed_workflows=[
                DERIVED_ARTIFACT_WORKFLOW,
                f"{DERIVED_ARTIFACT_WORKFLOW}:{native_profile.reference()}",
            ],
        )
        envelope.sign()
        exact_urls = {baseline.request.url.__str__(), revoke_url, direct_url, cleanup_url}
        policy = ExecutionPolicy(
            "bounty_safe", scope_filter=lambda url: url in exact_urls,
            budget=ProofBudget(
                max_total_requests=7, max_requests_per_endpoint=5,
                max_cross_object_reads=0, max_privilege_mutations=2,
                max_creates=0, allow_delete=False, allow_real_user_data_access=False,
            ),
        )
        provenance = ProvenanceSink()

        def executor(name: str) -> PolicyExecutor:
            async def raw(method, url, body=None, **kwargs):
                response = await clients[name].request(
                    method, url, headers=kwargs.get("headers"),
                    json=body if isinstance(body, (dict, list)) else None,
                    content=body if isinstance(body, (str, bytes)) else None,
                )
                try:
                    payload = response.json()
                except ValueError:
                    payload = None
                return response.status_code, payload

            return PolicyExecutor(raw, policy, provenance)

        owner_executor = executor("alice")
        member_executor = executor("bob")
        source_ref = stable_hash("derived_profile", native_profile.reference())

        def phase(method, url, actor, body, goal):
            return ProfileRequest.build(
                method=method, url=url, body=body, headers={},
                actor_persona_id=actor, target_owner_persona_id="owner",
                expected_side_effect=goal, proof_goal=goal, source_ref=source_ref,
            )

        plan = compile_derived_artifact_experiment(
            ledger, candidate, target_origin=ORIGIN,
            owner_persona_id="owner", member_persona_id="member",
            creation_source_ref=native_profile.creation_source_ref,
            **locators,
            member_handle=member_id, marker=marker,
            effect_pointer="/body", revoke_pointer="/revoked", cleanup_pointer="/deleted",
            member_headers={},
            revoke=phase("PATCH", revoke_url, "owner", {"active": False}, "revoke_member"),
            direct_control=phase("GET", direct_url, "member", None, "direct_read_control"),
            cleanup=phase("PATCH", cleanup_url, "owner", {"deleted": True}, "cleanup_owned_resource"),
            envelope=envelope, executor=member_executor,
            scope_ref=stable_hash("derived_exact_scope", sorted(exact_urls)),
        )
        runner = DerivedArtifactExperimentRunner(
            {
                "owner": PersonaExecutorRoute("owner", owner_executor),
                "member": PersonaExecutorRoute("member", member_executor),
            }, BehavioralReceiptStore(root=tmp_path / f"receipts-{twin}"),
        )
        result = await runner.run(plan, envelope=envelope, ledger=ledger)
        expected = (
            "vulnerable_stale_artifact_effect" if twin == "vulnerable"
            else "secure_revocation_honored"
        )
        assert result.verdict == expected
        assert result.cleanup_verified and result.direct_control_denied
        assert result.receipt.state == "completed"
        assert len(result.receipt.outcome["phase_evidence"]["steps"]) == 7
        assert provenance.verify()
        assert admin_call("GET", "/__lab_admin__/cleanup")["terminal_state"] == "clean"
        return {
            "twin": twin, "verdict": result.verdict,
            "cleanup_verified": result.cleanup_verified,
            "phase_count": len(result.receipt.outcome["phase_evidence"]["steps"]),
        }
    finally:
        if doc_id is not None:
            response = await clients["alice"].patch(
                f"/api/documents/{doc_id}/retire", json={"deleted": True}
            )
            assert response.status_code in {200, 404}, "owned S24 cleanup failed"
        for client in clients.values():
            await client.aclose()
        if doc_id is not None:
            assert admin_call("GET", "/__lab_admin__/cleanup")["terminal_state"] == "clean"


@pytest.mark.skipif(not RUN_LIVE, reason="set SENTINEL_RUN_LIVE_VAL_S24=1 for owned local VAL")
def test_local_val_s24_derived_artifact_twins_through_sentinel_runner(tmp_path):
    admin_call, ca_cert = _val_admin()
    async def run():
        return [
            await _run_twin(admin_call, ca_cert, tmp_path, twin)
            for twin in ("vulnerable", "secure")
        ]

    results = asyncio.run(run())
    assert [item["verdict"] for item in results] == [
        "vulnerable_stale_artifact_effect", "secure_revocation_honored",
    ]
