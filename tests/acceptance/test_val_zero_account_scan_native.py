"""Opt-in native VAL proof of first-account acquisition by a URL scan."""

from __future__ import annotations

import importlib
import os
import secrets
import sys
import time
import uuid
from pathlib import Path

import httpx
import pytest

from core.base.config import get_config
from core.foundry.recipe_store import delete_recipe
from core.foundry.vault import PersonaVault
from tests.acceptance.test_val_foundry_signup_native import ORIGIN, _checked, _labkit
from tests.acceptance.test_val_s03_foundry_email_code_native import (
    _mail_code, _requests, _reset, _staged_recipe,
)


RUN_NATIVE = os.environ.get("SENTINEL_RUN_NATIVE_VAL_ZERO_ACCOUNT") == "1"
NO_AUTHORITY = (
    "finding_confirmed", "finding_authority", "promotion_authority",
    "owned_target_origin_bound", "live_observed", "real_concurrency_effect_observed",
)


@pytest.mark.skipif(
    not RUN_NATIVE,
    reason="set SENTINEL_RUN_NATIVE_VAL_ZERO_ACCOUNT=1 for owned native VAL",
)
def test_scan_signs_up_first_world_and_stops_before_second_without_indication():
    admin_call, lab_env = _labkit()
    sys.path.insert(0, str(lab_env.scenarios_dir.parent))
    ledger_cls = importlib.import_module("labkit.ledger").Ledger
    data_dir = Path(os.environ["SENTINEL_DATA_DIR"])
    assert data_dir.is_dir()
    run_id = "val-zero-account-" + uuid.uuid4().hex[:12]
    baseline = _reset(admin_call, run_id)
    service = "val_zero_account_" + run_id[-12:]
    recipe_id = uuid.uuid4().hex
    envelope_id = None
    scan_session_id = None
    scan_terminal = False
    people: list[dict[str, str]] = []
    token = get_config().security.api_token
    assert token
    backend_url = os.environ.get("SENTINEL_VAL_NATIVE_API_URL", "http://127.0.0.1:8766")
    with (
        httpx.Client(
            base_url=backend_url, headers={"Authorization": f"Bearer {token}"},
            timeout=120, trust_env=False, follow_redirects=False,
        ) as sentinel,
        httpx.Client(base_url=lab_env.mail_url, timeout=10, trust_env=False) as mail,
    ):
        try:
            assert _checked(sentinel, "GET", "/v1/health")["status"] == "ready"
            mail.delete("/api/v1/messages").raise_for_status()
            for role in ("alice", "bob"):
                email = f"{role}-{run_id[-12:]}@sentinel-lab.test"
                person = _checked(sentinel, "POST", "/v1/foundry/personas", {
                    "label": f"owned-zero-account-{role}-{run_id[-12:]}",
                    "email": email, "password": secrets.token_urlsafe(24),
                    "first_name": role.title(), "last_name": "Research",
                })
                people.append({"persona_id": person["persona_id"], "email": email})
            _checked(sentinel, "POST", "/v1/foundry/recipes", {
                "recipe": _staged_recipe(service, recipe_id),
            })
            envelope = _checked(sentinel, "POST", "/v1/foundry/envelopes", {
                "researcher_identity": "owned VAL zero-account acceptance",
                "target_handle": service, "authorized_origins": [ORIGIN],
                "authorization_basis": f"owned VAL S03 zero-account scan {run_id}",
                "allowed_workflows": ["behavioral_object_authorization", service],
                "signup_persona_ids_by_origin": {
                    ORIGIN: [person["persona_id"] for person in people],
                },
                "signup_recipe_ids_by_origin": {ORIGIN: recipe_id},
                "disclosure_attestation": True, "max_accounts_per_service": 2,
                "legal_posture": "synthetic owned local lab", "ttl_days": 1,
            })
            assert envelope["context"] == "approved"
            envelope_id = envelope["envelope_id"]
            start = sentinel.post("/v1/scans/start", json={
                "target": ORIGIN + "/settings", "force": True, "modules": [],
                "mode": "bug_bounty", "scope": [ORIGIN], "scope_strict": True,
                "authorization_envelope_id": envelope_id,
            })
            assert start.status_code == 202, start.json()
            session_id = start.json()["session_id"]
            scan_session_id = session_id

            deadline = time.monotonic() + 75
            while True:
                response = sentinel.get("/v1/foundry/challenges")
                response.raise_for_status()
                challenges = response.json()
                assert isinstance(challenges, list)
                challenge = next((
                    item for item in challenges
                    if item.get("persona_id") == people[0]["persona_id"]
                ), None)
                if challenge is not None:
                    break
                status = _checked(sentinel, "GET", "/v1/scans/status")
                if status["status"] in {"completed", "error", "cancelled"}:
                    scan_terminal = True
                assert status["status"] not in {"error", "cancelled"}, status
                assert time.monotonic() < deadline, "first signup challenge unavailable"
                time.sleep(0.25)
            assert challenge["kind"] == "email_code"
            assert challenge["needs_value_for"] == "verification:email_code"
            assert _requests(ledger_cls, lab_env.ledger_path, run_id, "/verify", "POST") == []
            _checked(sentinel, "POST", "/v1/foundry/challenges/" + challenge["challenge_id"] + "/resolve", {
                "resolved": True,
                "extracted_value": _mail_code(mail, people[0]["email"]),
            })

            deadline = time.monotonic() + 90
            while True:
                response = sentinel.get("/v1/scans/results")
                if response.status_code != 204:
                    response.raise_for_status()
                    results = response.json()
                    assert results["scan"]["session_id"] == session_id
                    election = results.get("cross_principal_election")
                else:
                    election = None
                if election is not None:
                    break
                status = _checked(sentinel, "GET", "/v1/scans/status")
                if status["status"] in {"completed", "error", "cancelled"}:
                    scan_terminal = True
                    pytest.fail("scan ended before recording account election")
                assert time.monotonic() < deadline, "zero-account election did not settle"
                time.sleep(0.25)
            assert election["status"] == "declined"
            assert election["reason"] == "ownership_indication_unavailable"
            assert election["trace"] == [
                "account_sources_authorized", "source_world_ready", "source_capture_complete",
            ]
            assert all(election[key] is False for key in NO_AUTHORITY)
            assert len(_requests(
                ledger_cls, lab_env.ledger_path, run_id, "/signup/{variant}", "POST",
            )) == 1
            assert len(_requests(
                ledger_cls, lab_env.ledger_path, run_id, "/verify", "POST",
            )) == 1
            assert _requests(ledger_cls, lab_env.ledger_path, run_id, "/settings", "GET")
            assert admin_call("GET", "/__lab_admin__/state")["counts"]["users"] == (
                baseline["counts"]["users"] + 1
            )
        finally:
            try:
                if scan_session_id is not None and not scan_terminal:
                    cancelled = sentinel.post("/v1/scans/cancel")
                    assert cancelled.status_code in {202, 409}, cancelled.text
                    deadline = time.monotonic() + 15
                    while True:
                        status = _checked(sentinel, "GET", "/v1/scans/status")
                        if status["status"] in {"completed", "error", "cancelled"}:
                            break
                        assert time.monotonic() < deadline, "scan cancellation did not settle"
                        time.sleep(0.25)
            finally:
                cleaned = _reset(admin_call, run_id + "-cleanup")
                assert cleaned["counts"]["users"] == baseline["counts"]["users"]
                assert admin_call("GET", "/__lab_admin__/cleanup")["terminal_state"] == "clean"
                mail.delete("/api/v1/messages").raise_for_status()
                delete_recipe(recipe_id)
                if envelope_id is not None:
                    (data_dir / "authorizations" / f"envelope-{envelope_id}.json").unlink(
                        missing_ok=True
                    )
                vault = PersonaVault()
                for person in people:
                    assert vault.remove_persona(person["persona_id"])
