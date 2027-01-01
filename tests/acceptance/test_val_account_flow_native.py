"""Real native URL account creation, retained reuse, and expiry recovery on VAL.

Only HackerOne snapshots are synthetic. The mail operator consumes real links
from VAL's sink; Foundry, native replay, identity controls, and the scan handoff
run in an isolated backend. Unrelated vulnerability discovery stops at handoff.
"""
from __future__ import annotations

import asyncio
import hashlib
import importlib
import json
import os
import plistlib
import signal
import ssl
import subprocess
import threading
import time
import uuid
from pathlib import Path

import httpx
import pytest

from tests.acceptance.test_val_foundry_signup_native import (
    _labkit, _message_link, _recipe, _reset,
)
from tests.acceptance.test_val_h1_scan_bound_native import (
    HANDLE, IDENTITY, ORIGIN, _app_pids, _checked, _free_port, _frontmost,
    _synthetic_h1,
)


def _configure(client, marker, *, research_mode=None, recorded_research=None):
    signup_id, login_id = uuid.uuid4().hex, uuid.uuid4().hex
    signup = _recipe(HANDLE, signup_id)
    signup["provenance"].update({
        "h1_review_marker": marker, "h1_researcher_username": "val_s24_researcher",
        "reviewed_url": ORIGIN + "/signup/classic",
    })
    signup["steps"][7]["metadata"] = {"account_creation_submit": True}
    signup["steps"].append({
        "kind": "challenge", "challenge_kind": "email_link",
        "challenge_prompt": "Confirm this owned account through its local mailbox.",
        "metadata": {"boundary_url": ORIGIN + "/verify"},
    })
    login = {
        "recipe_id": login_id, "service_handle": HANDLE, "origin": ORIGIN,
        "name": "Owned VAL recorded login", "provenance": {"purpose": "login"},
        "steps": [
            {"kind": "navigate", "url": ORIGIN + "/login"},
            {"kind": "fill", "selector": {"by": "css", "value": "#fld-email"},
             "value_binding": "persona:email"},
            {"kind": "fill", "selector": {"by": "css", "value": "#fld-password"},
             "value_binding": "persona:password"},
            {"kind": "click", "selector": {"by": "css", "value": 'form[action="/login"] button[type="submit"]'}},
            {"kind": "wait_for", "selector": {"by": "css", "value": 'form[action="/logout"]'},
             "timeout_s": 20.0},
        ],
    }
    for recipe in (signup, login):
        _checked(client, "POST", "/v1/foundry/recipes", {"recipe": recipe})
    workflows = ["h1_account_acquisition", "behavioral_object_authorization"]
    authorization_basis = "Owned VAL " + marker
    if recorded_research is not None:
        review = _checked(client, "POST", "/v1/foundry/recorded-research-review", {
            "program_handle": HANDLE, "origin": ORIGIN,
            "recorded_research": recorded_research,
        })
        recorded_research = review["recorded_research"]
        authorization_basis += " " + review["authorization_marker"]
        workflows.append(review["workflow"])
    grant = _checked(client, "POST", "/v1/foundry/envelopes", {
        "researcher_identity": "val_s24_researcher", "target_handle": HANDLE,
        "authorized_origins": [ORIGIN], "authorization_basis": authorization_basis,
        "allowed_workflows": workflows,
        "disclosure_attestation": True, "max_accounts_per_service": 2,
        "legal_posture": "synthetic owned local lab", "ttl_days": 1,
    })
    assert grant["context"] == "approved"
    profile = {
        "program_handle": HANDLE, "origin": ORIGIN,
        "login_recipe_id": login_id, "signup_recipe_id": signup_id,
        "identity_url": IDENTITY, "email_pointer": "/email",
        "authorization_envelope_id": grant["envelope_id"],
        "allow_signup": True, "max_accounts": 2,
    }
    if research_mode is not None:
        profile["research_mode"] = research_mode
    if recorded_research is not None:
        profile["recorded_research"] = recorded_research
    return _checked(client, "POST", "/v1/foundry/target-account-profiles", profile)


def _scan(client, mail, target, vault, *, timeout_seconds=180):
    started = _checked(client, "POST", "/v1/scans/start", {
        "target": ORIGIN + "/settings", "mode": "bug_bounty", "account_flow": True,
    })
    resolved = set()
    deadline = time.monotonic() + timeout_seconds
    while time.monotonic() < deadline:
        challenges = client.get("/v1/foundry/challenges")
        challenges.raise_for_status()
        for challenge in challenges.json():
            key = challenge["challenge_id"]
            if key in resolved:
                continue
            assert challenge["kind"] == "email_link"
            assert challenge["context_url"] == ORIGIN + "/verify"
            persona = vault.get_persona(challenge["persona_id"])
            assert persona is not None
            response = target.get(_message_link(mail, persona.email))
            assert response.status_code == 200 and "confirmed" in response.text.lower()
            _checked(client, "POST", f"/v1/foundry/challenges/{key}/resolve", {"resolved": True})
            resolved.add(key)
        result = _checked(client, "GET", "/v1/scans/status")
        assert result.get("session_id") == started["session_id"], "scan status changed sessions"
        if result.get("status") in {"completed", "error", "cancelled"}:
            assert result.get("account_flow", {}).get("status") == "ready", {
                "status": result.get("status"), "account_flow": result.get("account_flow"),
            }
            assert result["status"] == "completed"
            return result, len(resolved)
        time.sleep(0.2)
    raise AssertionError("VAL account scan did not settle: " + str(started.get("session_id")))


def _mail_messages(mail):
    messages = []
    while True:
        response = mail.get("/api/v1/messages", params={"start": len(messages), "limit": 100})
        response.raise_for_status()
        page = response.json()
        batch = page.get("messages", [])
        messages.extend(batch)
        if len(messages) >= page["total"]:
            return messages
        assert batch, "local mailbox pagination stopped before its declared total"


def _cleanup_run_mail(mail, recipients, initial_ids):
    messages = _mail_messages(mail)
    owned_ids = {
        message["ID"] for message in messages
        if message["ID"] not in initial_ids and any(
            item.get("Address", "").casefold() in recipients
            for item in message.get("To", [])
        )
    }
    if owned_ids:
        # Mailpit's served /api/v1/swagger.json documents this exact-ID body.
        # An empty IDs list deletes all mail, so never dispatch an empty set.
        response = mail.request("DELETE", "/api/v1/messages", json={"IDs": sorted(owned_ids)})
        response.raise_for_status()
    remaining = _mail_messages(mail)
    remaining_ids = {message["ID"] for message in remaining}
    assert not owned_ids & remaining_ids, "owned verification messages remain"
    assert initial_ids <= remaining_ids, "pre-existing mailbox messages changed"
    assert not any(
        item.get("Address", "").casefold() in recipients
        for message in remaining for item in message.get("To", [])
    ), "mail for a generated test recipient remains"
    return len(owned_ids)


def _authenticated_sessions(identity_requests):
    authenticated = [
        event for event in identity_requests
        if event["request"]["status"] == 200
        and event["actor"]["auth_state"] == "authenticated"
    ]
    sessions = {event["actor"].get("session_ref") for event in authenticated}
    assert None not in sessions, "authenticated identity evidence has no session reference"
    return sessions


@pytest.mark.skipif(
    os.environ.get("SENTINEL_RUN_NATIVE_VAL_ACCOUNT_FLOW") != "1",
    reason="set SENTINEL_RUN_NATIVE_VAL_ACCOUNT_FLOW=1 for owned native acceptance",
)
def test_val_url_account_creation_reuse_and_expired_session(monkeypatch, tmp_path):
    import uvicorn
    from core.base import config as config_module
    from core.base.config import SentinelConfig
    from core.data.blackbox import BlackBox
    from core.data.db import Database
    from core.foundry.vault import PersonaVault
    from core.server.state import ApplicationState, get_state
    from core.server.routers import driver, scans

    app_path = Path(os.environ["SENTINEL_VAL_H1_APP_PATH"]).resolve()
    executable = app_path / "Contents/MacOS/SentinelForge"
    with (app_path / "Contents/Info.plist").open("rb") as stream:
        bundle_id = plistlib.load(stream)["CFBundleIdentifier"]
    assert bundle_id.startswith("com.sentinel.SentinelForge.VALH1")
    assert executable.is_file() and not _app_pids(executable)
    admin, lab = _labkit()
    ledger_cls = importlib.import_module("labkit.ledger").Ledger
    initial_state = admin("GET", "/__lab_admin__/state")
    initial = initial_state["runtime"]
    assert admin("GET", "/__lab_admin__/cleanup")["terminal_state"] == "clean"
    assert initial_state["counts"]["users"] == 3, "pre-existing nonseed accounts must remain untouched"
    assert initial_state["counts"]["sessions"] == 0, "existing sessions must remain untouched"
    assert initial_state["counts"]["verifications"] == 0, "existing verification state must remain untouched"
    assert initial_state["counts"]["signup_audit"] == 0, "existing signup state must remain untouched"
    assert not initial["faults"], "existing armed faults must remain untouched"
    assert not initial["fault_state"], "consumed fault state cannot be restored by a reset"
    run_id = "val-account-flow-" + uuid.uuid4().hex[:12]
    data_root = tmp_path / "sentinel"
    data_root.mkdir(mode=0o700)
    port = _free_port()
    for key, value in {
        "SENTINEL_DATA_DIR": data_root, "SENTINEL_API_HOST": "127.0.0.1",
        "SENTINEL_API_PORT": port, "SENTINEL_VAL_CA_CERT": lab.ca_cert,
        "SENTINELFORGE_PERSONA_VAULT": data_root / "personas",
        "SENTINELFORGE_AUTHZ_STORE": data_root / "authorizations",
        "SENTINELFORGE_RECIPE_STORE": data_root / "recipes",
    }.items():
        monkeypatch.setenv(key, str(value))
    monkeypatch.setattr(config_module, "_config", SentinelConfig.from_env())
    Database._instance = BlackBox._instance = ApplicationState._instance = None
    snapshot = _synthetic_h1(monkeypatch)
    handoffs = []

    async def handoff(**_kwargs):
        assert get_state().scan_state["account_flow"]["status"] == "ready"
        handoffs.append(True)

    monkeypatch.setattr("core.cortex.reasoning.reasoning_engine.start_scan", handoff)
    monkeypatch.setattr(scans, "_should_run_active_verification", lambda *_a, **_k: False)
    from core.server.api import app
    server = uvicorn.Server(uvicorn.Config(
        app, host="127.0.0.1", port=port, lifespan="on", log_level="warning",
    ))
    thread = threading.Thread(target=server.run, daemon=True)
    launched = set()
    vault = PersonaVault()
    initial_mail_ids = set()
    evidence = {"run_id": run_id, "h1_snapshot": "synthetic", "native_bundle": bundle_id}
    try:
        baseline = _reset(admin, run_id)
        thread.start()
        deadline = time.monotonic() + 40
        while not server.started and time.monotonic() < deadline:
            time.sleep(0.05)
        assert server.started
        with (
            httpx.Client(base_url=f"http://127.0.0.1:{port}", headers={
                "Authorization": "Bearer " + config_module.get_config().security.api_token,
            }, timeout=180, trust_env=False) as client,
            httpx.Client(base_url=lab.mail_url, timeout=10, trust_env=False) as mail,
            httpx.Client(base_url=ORIGIN, timeout=20, trust_env=False,
                         verify=ssl.create_default_context(cafile=str(lab.ca_cert))) as target,
        ):
            assert _checked(client, "GET", "/v1/health")["status"] == "ready"
            initial_mail_ids = {message["ID"] for message in _mail_messages(mail)}
            subprocess.run([
                "/usr/bin/open", "-n", "-g", "--env", "SENTINEL_DATA_DIR=" + str(data_root),
                "--env", "SENTINEL_API_HOST=127.0.0.1", "--env", "SENTINEL_API_PORT=" + str(port),
                "--env", "SENTINEL_EXTERNAL_BACKEND=1", "--env", "SENTINEL_BACKGROUND_AUTOMATION=1",
                str(app_path),
            ], check=True, capture_output=True, timeout=20)
            deadline = time.monotonic() + 35
            while time.monotonic() < deadline:
                launched = _app_pids(executable)
                if launched and driver.node_manager.active_node is not None:
                    break
                time.sleep(0.1)
            assert launched and driver.node_manager.active_node is not None
            assert _frontmost() != bundle_id
            _configure(client, snapshot.required_basis_marker)
            assert not vault.list_personas()

            def requests(route, method):
                return [r for r in ledger_cls.from_path(lab.ledger_path).for_run(run_id).requests()
                        if r["request"]["route_template"] == route and r["request"]["method"] == method]

            def bindings(ids):
                async def read():
                    return {pid: (await driver.persona_session_binding(pid)).session_id for pid in ids}
                return asyncio.run_coroutine_threadsafe(read(), get_state().api_loop).result(15)

            created, confirmations = _scan(client, mail, target, vault)
            accounts = created["account_flow"]["accounts"]
            ids = {a["persona_id"] for a in accounts}
            assert len(ids) == 2 and confirmations == 2
            assert all(a["source"] == "created" and a["state"] == "verified" for a in accounts)
            first_bindings = bindings(ids)
            assert len(set(first_bindings.values())) == 2
            signup_posts = requests("/signup/{variant}", "POST")
            assert len(signup_posts) == 2
            assert all(event["request"]["status"] == 303 for event in signup_posts)
            assert len(requests("/login", "POST")) == 0
            assert admin("GET", "/__lab_admin__/state")["counts"]["users"] == baseline["counts"]["users"] + 2
            initial_identity = requests("/api/identity", "GET")
            first_server_sessions = _authenticated_sessions(initial_identity)
            assert len(first_server_sessions) == 2
            evidence["creation"] = {
                "accounts": 2, "mail_confirmations": confirmations, "signup_posts": 2,
                "signup_status": 303, "authenticated_identity_sessions": 2,
                "scan_session_id": created["session_id"],
            }

            reused, confirmations = _scan(client, mail, target, vault)
            assert confirmations == 0 and bindings(ids) == first_bindings
            assert {a["persona_id"] for a in reused["account_flow"]["accounts"]} == ids
            assert all(a["source"] == "reused" for a in reused["account_flow"]["accounts"])
            assert len(requests("/login", "POST")) == 0
            assert len(requests("/signup/{variant}", "POST")) == 2
            reused_identity = requests("/api/identity", "GET")
            assert _authenticated_sessions(reused_identity[len(initial_identity):]) == first_server_sessions
            evidence["reuse"] = {
                "same_accounts": True, "same_native_sessions": True, "login_posts": 0,
                "authenticated_identity_sessions": 2, "scan_session_id": reused["session_id"],
            }

            admin("POST", "/__lab_admin__/clock", {"advance_ms": 3_601_000})
            recovered, confirmations = _scan(client, mail, target, vault)
            assert confirmations == 0
            assert {a["persona_id"] for a in recovered["account_flow"]["accounts"]} == ids
            final_bindings = bindings(ids)
            assert all(final_bindings[pid] != first_bindings[pid] for pid in ids)
            assert len(set(final_bindings.values())) == 2
            login_posts = requests("/login", "POST")
            assert len(login_posts) == 2
            assert all(event["request"]["status"] == 303 for event in login_posts)
            assert len(requests("/signup/{variant}", "POST")) == 2
            assert len(vault.list_personas()) == 2
            assert admin("GET", "/__lab_admin__/state")["counts"]["users"] == baseline["counts"]["users"] + 2
            identity = requests("/api/identity", "GET")[len(reused_identity):]
            expired = [r for r in identity if r["request"]["status"] == 401 and r.get("actor", {}).get("auth_state") == "expired"]
            expired_sessions = {event["actor"].get("session_ref") for event in expired}
            assert expired_sessions == first_server_sessions
            recovered_sessions = _authenticated_sessions(identity)
            assert len(recovered_sessions) == 2 and not recovered_sessions & expired_sessions
            assert len(handoffs) == 3
            assert len({created["session_id"], reused["session_id"], recovered["session_id"]}) == 3
            assert _frontmost() != bundle_id
            evidence["expiry_recovery"] = {
                "expired_identity_401": len(expired), "expired_server_sessions": 2,
                "authenticated_identity_sessions": 2, "same_accounts": True,
                "replaced_native_sessions": True, "login_posts": 2, "signup_posts_total": 2,
                "distinct_native_sessions": 2,
                "login_status": 303, "scan_session_id": recovered["session_id"],
            }
            evidence["scan_handoffs"] = len(handoffs)
    finally:
        # Signal only processes belonging to this isolated executable and launch.
        for pid in launched & _app_pids(executable):
            try:
                os.kill(pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
        server.should_exit = True
        if thread.is_alive():
            thread.join(timeout=30)
        deadline = time.monotonic() + 10
        while launched & _app_pids(executable) and time.monotonic() < deadline:
            time.sleep(0.1)
        try:
            assert not launched & _app_pids(executable), "owned native process did not stop"
            assert not thread.is_alive(), "owned backend did not stop before lab cleanup"
            evidence["process_cleanup"] = {"native_stopped": True, "backend_stopped": True}
            mail_cleanup_error = None
            try:
                with httpx.Client(base_url=lab.mail_url, timeout=10, trust_env=False) as mail:
                    evidence["mail_messages_removed"] = _cleanup_run_mail(
                        mail, {person.email.casefold() for person in vault.list_personas()}, initial_mail_ids,
                    )
            except Exception as exc:
                # Still restore the owned lab if its separate mailbox is unavailable.
                mail_cleanup_error = type(exc).__name__
                evidence["mail_cleanup_error"] = mail_cleanup_error
            evidence["ledger_sha256"] = hashlib.sha256(lab.ledger_path.read_bytes()).hexdigest()
            runtime_fields = (
                "scenario_id", "scenario_version", "twin", "seed_name", "rng_seed",
                "deterministic_ids", "visual_variant", "clock_offset_ms", "faults", "run_id",
            )
            restored = admin("POST", "/__lab_admin__/reset", {
                **{field: initial[field] for field in runtime_fields}, "rotate_ledger": True,
            })
            assert all(restored["runtime"][field] == initial[field] for field in runtime_fields)
            assert restored["counts"] == initial_state["counts"], "lab table counts were not restored"
            assert restored["counts"]["sessions"] == 0
            archived = lab.ledger_path.parent / Path(restored["archived_ledger"]).name
            assert archived.is_file(), "run ledger archive is unavailable"
            assert hashlib.sha256(archived.read_bytes()).hexdigest() == evidence["ledger_sha256"]
            evidence["archived_ledger"] = str(archived)
            evidence["restored_counts"] = restored["counts"]
            evidence["runtime_restored"] = True
            evidence["cleanup"] = admin("GET", "/__lab_admin__/cleanup")["terminal_state"]
            assert evidence["cleanup"] == "clean"
            assert mail_cleanup_error is None, "owned verification mail cleanup failed"
            assert _frontmost() != bundle_id
        finally:
            (tmp_path / "account-flow-evidence.json").write_text(json.dumps(evidence, indent=2) + "\n")
