"""Opt-in native producer-to-consumer capture of owned VAL S25 one-use exports.

This checks a fresh first use and exact-value lineage through Foundry's existing
paired browser capture. The later direct lab requests are negative controls,
not a Sentinel experiment receipt, finding, or bounty report.
"""

from __future__ import annotations

import os
import re
import ssl
import uuid
from pathlib import Path

import httpx
import pytest

from core.base.config import get_config
from core.behavior.normalize import stable_hash
from tests.acceptance.test_val_s24_derived_artifact_native import (
    _checked,
    _labkit,
    _prepare_native_windows,
)


ORIGIN = "https://app.sentinel-lab.test:8443"
SEED = "derived-one-time-export-consumption"
RUN_NATIVE = os.environ.get("SENTINEL_RUN_NATIVE_VAL_S25") == "1"
EXPORT_ROUTE = "/api/documents/{doc_id}/one-time-exports/{handle}"


def _product_client(ca_cert: Path, account: dict) -> httpx.Client:
    tls_context = ssl.create_default_context(cafile=str(ca_cert))
    client = httpx.Client(
        base_url=ORIGIN, verify=tls_context, trust_env=False,
        follow_redirects=False, timeout=20.0,
        headers={"Origin": ORIGIN, "User-Agent": "sentinel-val-s25-native-acceptance/1"},
    )
    login = client.post(
        "/login", data={"email": account["email"], "password": account["password"]}
    )
    assert login.status_code == 303
    identity = client.get("/settings")
    assert identity.status_code == 200 and account["email"] in identity.text
    return client


def _capture_envelope(client: httpx.Client, run_id: str, people: dict[str, str]) -> dict:
    value = _checked(client, "POST", "/v1/foundry/envelopes", {
        "researcher_identity": "local VAL S25 native acceptance",
        "target_handle": "owned-paperframe-s25",
        "authorized_origins": [ORIGIN],
        "authorization_basis": f"owned local S25 native capture {run_id}",
        "allowed_workflows": ["behavioral_object_authorization"],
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


def _owned_documents(admin_call, owner: httpx.Client) -> dict[str, dict]:
    cleanup = admin_call("GET", "/__lab_admin__/cleanup")
    ids = [item["id"] for item in cleanup["outstanding"] if item["kind"] == "document"]
    assert len(ids) == 2
    documents = {}
    for doc_id in ids:
        response = owner.get(f"/api/documents/{doc_id}")
        assert response.status_code == 200
        document = response.json()
        assert document["id"] == doc_id
        documents[document["title"]] = document
    return documents


def _retire_outstanding(admin_call, owner: httpx.Client) -> None:
    cleanup = admin_call("GET", "/__lab_admin__/cleanup")
    for item in cleanup["outstanding"]:
        if item["kind"] == "document":
            response = owner.patch(
                f"/api/documents/{item['id']}/one-time-retire",
                json={"deleted": True},
            )
            assert response.status_code in {200, 404}
    final = admin_call("GET", "/__lab_admin__/cleanup")
    assert final["terminal_state"] == "clean"
    assert final["outstanding"] == []


def _run_twin(
    client: httpx.Client, admin_call, ca_cert: Path, ledger_path: Path,
    ledger_cls, accounts: dict, twin: str,
) -> dict[str, str]:
    run_id = f"val-s25-native-{twin}-{uuid.uuid4().hex[:12]}"
    reset = admin_call("POST", "/__lab_admin__/reset", {
        "scenario_id": "s25", "scenario_version": "1.0.0", "twin": twin,
        "seed_name": SEED, "rng_seed": 20261204,
        "deterministic_ids": False, "faults": [], "run_id": run_id,
        "rotate_ledger": True,
    })
    assert reset["runtime"]["scenario_id"] == "s25"
    people = _prepare_native_windows(client, run_id, accounts)
    envelope = _capture_envelope(client, run_id, people)
    owner = _product_client(ca_cert, accounts["alice"])
    member = _product_client(ca_cert, accounts["bob"])
    try:
        captured = _checked(client, "POST", "/v1/foundry/behavioral-authorization-from-url", {
            "target_url": ORIGIN + "/capture/one-time-export",
            "envelope_id": envelope["envelope_id"],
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
        assert len(candidate["required_source_refs"]) == 3
        assert candidate["finding_authority"] is False
        assert captured.get("finding_confirmed") is not True

        requests = ledger_cls.from_path(ledger_path).for_run(run_id).requests()
        first_reads = [
            item for item in requests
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
        marker = main["body"]
        assert re.fullmatch(r"owned-one-use-canary-[0-9a-f]{32}", marker) is not None
        assert main["id"] == match.group(1)
        assert marker not in str(captured)
        assert match.group(2) not in str(captured)

        # These lab controls use separate owned sessions after native capture.
        assert owner.get(export_path).status_code == 403
        wrong_path = export_path.replace(
            f"/api/documents/{main['id']}/", f"/api/documents/{control['id']}/", 1
        )
        assert member.get(wrong_path).status_code == 404
        replay = member.get(export_path)
        if twin == "vulnerable":
            assert replay.status_code == 200
            assert replay.json() == {"documentId": main["id"], "body": marker}
        else:
            assert replay.status_code == 403
            assert replay.json() == {"error": "already_used"}
            assert marker not in replay.text

        _retire_outstanding(admin_call, owner)
        assert member.get(export_path).status_code == 404
        assert owner.get(f"/api/documents/{main['id']}").status_code == 404
        return {"twin": twin, "lineage": "bound", "cleanup": "clean"}
    finally:
        try:
            _retire_outstanding(admin_call, owner)
        finally:
            owner.close()
            member.close()


@pytest.mark.skipif(
    not RUN_NATIVE,
    reason="set SENTINEL_RUN_NATIVE_VAL_S25=1 for owned native VAL",
)
def test_native_val_s25_first_use_capture_twins() -> None:
    admin_call, ca_cert, ledger_path, ledger_cls, accounts = _labkit()
    token = get_config().security.api_token
    assert token, "local Sentinel API token unavailable"
    base_url = os.environ.get("SENTINEL_VAL_NATIVE_API_URL", "http://127.0.0.1:8766")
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
        {"twin": "vulnerable", "lineage": "bound", "cleanup": "clean"},
        {"twin": "secure", "lineage": "bound", "cleanup": "clean"},
    ]
