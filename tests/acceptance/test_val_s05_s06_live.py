"""Opt-in HTTPS acceptance of Sentinel's controlled BOLA proof against local VAL.

Run with SENTINEL_RUN_LIVE_VAL=1 pytest -q -s tests/acceptance/test_val_s05_s06_live.py.
The test resets the local lab twice, creates two private documents per twin, and
deletes them before checking the lab's cleanup state. It never contacts an
external target or prints account secrets, cookies, or document contents.
"""

from __future__ import annotations

import importlib
import json
import os
import ssl
import sys
import uuid
from pathlib import Path

import httpx
import pytest

from core.behavior.active import CONTROLLED_WORKFLOW, ControlledAuthorizationExecutor
from core.behavior.proposals import compile_authorization_proposals
from core.cortex.execution_policy import ExecutionPolicy, PolicyExecutor
from core.foundry.authorization import AuthorizationEnvelope
from core.foundry.vault import ResearchPersona
from core.safety.provenance import ProvenanceSink


ORIGIN = "https://app.sentinel-lab.test:8443"
SEED = "cross-user-document-scope"
RUN_LIVE = os.environ.get("SENTINEL_RUN_LIVE_VAL") == "1"


def _val_admin():
    override = os.environ.get("SENTINEL_VAL_REPO")
    if override:
        root = Path(override).resolve()
    else:
        sentinel_root = next(
            (parent for parent in Path(__file__).resolve().parents if parent.name == "sentinelforge"),
            None,
        )
        if sentinel_root is None:
            pytest.fail("Cannot locate the Sentinel repository containing this test")
        root = sentinel_root.parent / "sentinel-visual-acceptance-lab"
    if not (root / "compose.yml").is_file():
        pytest.fail(f"VAL repository is unavailable at {root}")
    sys.path.insert(0, str(root))
    cli = importlib.import_module("labkit.cli")
    labenv = importlib.import_module("labkit.labenv")
    ca = labenv.load().ca_cert
    if not ca.is_file():
        pytest.fail(f"VAL local CA is unavailable at {ca}")
    return cli.admin_call, ca


def _envelope() -> AuthorizationEnvelope:
    envelope = AuthorizationEnvelope(
        envelope_id=f"val-bola-{uuid.uuid4().hex}",
        researcher_identity="local-val-acceptance",
        target_handle="owned-paperframe-lab",
        authorized_origins=[ORIGIN],
        authorization_basis="owned local VAL acceptance lab",
        disclosure_attestation=True,
        allowed_workflows=[CONTROLLED_WORKFLOW],
    )
    envelope.sign()
    return envelope


async def _login(client: httpx.AsyncClient, persona: dict) -> None:
    response = await client.post(
        "/login",
        data={"email": persona["email"], "password": persona["credentials_hint"]},
    )
    assert (response.status_code, response.headers.get("location")) == (303, "/app")
    assert "lab_session" in client.cookies
    identity = await client.get("/settings")
    assert identity.status_code == 200 and persona["email"] in identity.text


async def _create(client: httpx.AsyncClient, label: str) -> str:
    marker = f"private-{label}-{uuid.uuid4().hex}"
    response = await client.post(
        "/api/documents", json={"title": marker, "body": marker + " body"}
    )
    assert response.status_code == 201
    return str(response.json()["documentId"])


async def _capture(client: httpx.AsyncClient, document_id: str) -> tuple[dict, httpx.Response]:
    url = f"{ORIGIN}/api/documents/{document_id}"
    response = await client.get(url)
    assert response.status_code == 200
    return (
        {
            "method": "GET",
            "url": url,
            "request_headers": {},
            "request_body": "",
            "response_status": response.status_code,
            "response_body": response.text,
        },
        response,
    )


async def _run_twin(scenario: str, twin: str, admin_call, ca: Path) -> dict:
    reset = admin_call(
        "POST",
        "/__lab_admin__/reset",
        {
            "scenario_id": scenario,
            "scenario_version": "1.0.0",
            "twin": twin,
            "seed_name": SEED,
            "rng_seed": 20260505,
            "deterministic_ids": False,
            "visual_variant": "classic",
            "faults": [],
            "clock_offset_ms": 0,
            "run_id": f"sentinel-bola-{scenario}-{uuid.uuid4().hex[:12]}",
            "rotate_ledger": True,
        },
    )
    assert reset["runtime"]["scenario_id"] == scenario
    state = admin_call("GET", "/__lab_admin__/state")
    personas = {item["persona"]: item for item in state["personas"]}
    assert all(personas[name]["exists"] and personas[name]["verified"] for name in ("alice", "bob"))

    tls_context = ssl.create_default_context(cafile=str(ca))
    clients = {
        name: httpx.AsyncClient(
            base_url=ORIGIN,
            verify=tls_context,
            trust_env=False,
            follow_redirects=False,
            timeout=20.0,
            headers={"origin": ORIGIN, "user-agent": "sentinel-val-bola-acceptance/1"},
        )
        for name in ("alice", "bob")
    }
    created: list[tuple[str, str]] = []
    evidence: dict = {}
    try:
        await _login(clients["alice"], personas["alice"])
        await _login(clients["bob"], personas["bob"])

        alice_id = await _create(clients["alice"], "alice")
        created.append(("alice", alice_id))
        bob_id = await _create(clients["bob"], "bob")
        created.append(("bob", bob_id))

        # The private rows are created by the ordinary product API; their ids
        # and own-account responses are captured from this exact live run.
        alice_record, alice_own = await _capture(clients["alice"], alice_id)
        bob_record, bob_own = await _capture(clients["bob"], bob_id)
        assert alice_own.json()["owner"]["id"] != bob_own.json()["owner"]["id"]

        bob_cross = await clients["bob"].get(f"/api/documents/{alice_id}")
        bob_html = await clients["bob"].get(f"/documents/{alice_id}")
        bob_export = await clients["bob"].get(f"/documents/{alice_id}/export")
        expected = (200, 200, 200) if twin == "vulnerable" else (403, 404, 404)
        assert (bob_cross.status_code, bob_html.status_code, bob_export.status_code) == expected
        alice_marker = alice_own.json()["title"]
        assert (alice_marker in bob_cross.text) == (twin == "vulnerable")
        assert (await clients["bob"].get("/api/documents/doc_nonexistent_control")).status_code == 404

        # Bob is the source/attacker world; Alice is the peer/owner world.
        # Sentinel must discover the identifier correspondence from the real
        # captures and execute its own three-leg policy-controlled proof.
        source_records, peer_records = [bob_record], [alice_record]
        source_persona = ResearchPersona(
            persona_id="val-bob", label="VAL Bob", email=personas["bob"]["email"]
        )
        peer_persona = ResearchPersona(
            persona_id="val-alice", label="VAL Alice", email=personas["alice"]["email"]
        )
        batch = compile_authorization_proposals(
            source_records,
            peer_records,
            source_world=source_persona.persona_id,
            peer_world=peer_persona.persona_id,
        )
        assert len(batch.proposals) == 1, batch.diagnostics

        policy = ExecutionPolicy("bounty_safe", scope_filter=lambda url: url.startswith(ORIGIN + "/"))
        provenance = ProvenanceSink()

        def executor(name: str) -> PolicyExecutor:
            async def raw(method, url, body=None, **kwargs):
                response = await clients[name].request(
                    method,
                    url,
                    content=body,
                    headers=kwargs.get("headers"),
                )
                try:
                    parsed = response.json()
                except ValueError:
                    parsed = response.text
                return response.status_code, parsed

            return PolicyExecutor(raw, policy, provenance=provenance)

        gate = ControlledAuthorizationExecutor(
            target_origin=ORIGIN,
            authorization=_envelope(),
            source_persona=source_persona,
            peer_persona=peer_persona,
            executors={
                source_persona.persona_id: executor("bob"),
                peer_persona.persona_id: executor("alice"),
            },
        )
        result = await gate.execute(batch.proposals[0], source_records, peer_records)
        assert result.status == "completed"
        assert result.requests_attempted == result.requests_sent == 3
        assert result.policy_denials == 0
        assert provenance.verify()
        assert bool(result.finding) == (twin == "vulnerable")
        if twin == "vulnerable":
            assert result.legacy_verdict.verdict == "BOLA_CONFIRMED"

        before = admin_call("GET", "/__lab_admin__/cleanup")
        assert before["terminal_state"] == "clean_with_residue_declared"
        evidence = {
            "scenario": scenario,
            "twin": twin,
            "owner_api": alice_own.status_code,
            "peer_api": bob_cross.status_code,
            "peer_html": bob_html.status_code,
            "peer_export": bob_export.status_code,
            "private_marker_in_peer_response": alice_marker in bob_cross.text,
            "sentinel_verdict": result.legacy_verdict.verdict,
            "sentinel_finding": bool(result.finding),
            "sentinel_requests_sent": result.requests_sent,
            "sentinel_policy_denials": result.policy_denials,
            "provenance_verified": True,
            "cleanup_before": before["terminal_state"],
        }
    finally:
        cleanup_failures = []
        try:
            for name, document_id in created:
                try:
                    deleted = await clients[name].post(f"/documents/{document_id}/delete")
                    after_read = await clients[name].get(f"/api/documents/{document_id}")
                    if (deleted.status_code, after_read.status_code) != (303, 404):
                        cleanup_failures.append(name)
                except httpx.HTTPError:
                    cleanup_failures.append(name)
        finally:
            for client in clients.values():
                await client.aclose()
        assert not cleanup_failures, f"VAL document cleanup failed for: {cleanup_failures}"

    after = admin_call("GET", "/__lab_admin__/cleanup")
    assert after["terminal_state"] == "clean"
    evidence["cleanup_after"] = after["terminal_state"]
    return evidence


@pytest.mark.skipif(not RUN_LIVE, reason="set SENTINEL_RUN_LIVE_VAL=1 for owned local VAL")
@pytest.mark.asyncio
async def test_local_val_document_bola_twins_through_sentinel_executor():
    admin_call, ca = _val_admin()
    results = [
        await _run_twin("s05", "vulnerable", admin_call, ca),
        await _run_twin("s06", "secure", admin_call, ca),
    ]
    assert results[0]["sentinel_finding"] and not results[1]["sentinel_finding"]
    print("VAL Sentinel BOLA acceptance: " + json.dumps(results, sort_keys=True))
