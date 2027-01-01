"""Fresh Foundry accounts enter real H1 research and original-scan reports.

HackerOne snapshots are synthetic for owned VAL. Signup, browser capture,
guided lifecycle actions, proof, promotion, report lookup, and cleanup are real.
The recorded-action cases let the URL scan execute the initial six actions and
verify retirement. Later exemplar/proof controls remain test-operated, as do
the initial actions in the original account-integration cases. Neither variant
claims autonomous discovery of an unfamiliar site's workflow.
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
from urllib.parse import urlencode

import httpx
import pytest

from tests.acceptance.test_val_account_flow_native import (
    _cleanup_run_mail, _configure, _mail_messages, _scan,
)
from tests.acceptance.test_val_foundry_signup_native import _labkit
from tests.acceptance.test_val_h1_scan_bound_native import (
    ACTION_SELECTOR, EXEMPLAR_PAGE, GUIDED_PAGE, HANDLE, IDENTITY, ORIGIN,
    _app_pids, _checked, _envelope, _initial_retirement_selection,
    _free_port, _frontmost, _observe_with_native_click, _prove_from_lead,
    _retire_initial_lead, _synthetic_h1,
)
from tests.acceptance.test_val_s24_derived_artifact_native import SEED, _product_client


def _recorded_workflow():
    phases = []
    for phase, actor, page in (
        ("create", "owner", GUIDED_PAGE + "create"),
        ("issue", "owner", GUIDED_PAGE + "issue"),
        ("baseline", "member", GUIDED_PAGE + "baseline"),
        ("owner_baseline", "owner", EXEMPLAR_PAGE + "owner-baseline"),
        ("retire", "owner", EXEMPLAR_PAGE + "initial-retire"),
        ("owner_absence", "owner", EXEMPLAR_PAGE + "owner-absence"),
    ):
        phases.append({"phase": phase, "actor": actor, "steps": [
            {"kind": "navigate", "url": page,
             "metadata": {"query_bindings": {"peer_email": "peer:email"}}},
            {"kind": "wait_for", "selector": {"by": "css", "value": ACTION_SELECTOR},
             "timeout_s": 10},
            {"kind": "click", "selector": {"by": "css", "value": ACTION_SELECTOR}},
        ]})
    return {"phases": phases, "retirement_selection": _initial_retirement_selection()}


def _forbid_test_action(*_args, **_kwargs):
    raise AssertionError("The production URL scan must execute its own recorded research actions")


def _research(client, loop, admin, ca_cert, vault, terminal, marker, evidence_dir, *, production_initial=False):
    from core.behavior.active import CONTROLLED_WORKFLOW
    from core.data.db import Database
    from core.server.routers import driver, h1_derived_guided_capture as guided

    scan_id = terminal["session_id"]
    accounts = terminal["account_flow"]["accounts"]
    people = {"owner": accounts[0]["persona_id"], "member": accounts[1]["persona_id"]}
    assert len(set(people.values())) == 2
    assert all(account["source"] == "created" and account["state"] == "verified" for account in accounts)
    identities = {role: vault.get_persona(pid) for role, pid in people.items()}
    assert all(person is not None for person in identities.values())
    assert len(vault.list_personas()) == 2
    research = terminal["account_flow"]["research"]
    assert research["mode"] == "h1_derived_artifact_capture"
    assert research["source_persona_id"] == people["owner"]
    assert research["peer_persona_id"] == people["member"]
    source_envelope_id = research["envelope_id"]

    def saved():
        return asyncio.run_coroutine_threadsafe(Database.instance().get_session(scan_id), loop).result(15)

    deadline = time.monotonic() + 10
    while True:
        original = saved()
        if original and original.get("status") == "completed":
            break
        assert time.monotonic() < deadline, "research scan did not persist"
        time.sleep(0.05)
    summary = original["behavioral_one_click"]
    assert summary["status"] == "completed_no_finding"
    assert summary["profile_mode"] == "h1_derived_artifact_capture"
    assert summary["account_flow_research"] == research
    assert summary["native_artifact_lineage"]["candidate_count"] == 0
    assert admin("GET", "/__lab_admin__/cleanup")["terminal_state"] == "clean"

    def page_for(actor, page):
        other = "member" if actor == "owner" else "owner"
        return page + "?" + urlencode({"peer_email": identities[other].email})

    async def bindings():
        return {role: (await driver.persona_session_binding(pid)).session_id for role, pid in people.items()}

    before = asyncio.run_coroutine_threadsafe(bindings(), loop).result(15)
    assert len(set(before.values())) == 2
    if production_initial:
        continuation = terminal["account_flow"]["recorded_research"]
        assert continuation["status"] == "completed"
        assert continuation["cleanup_verified"] is True
        assert continuation["completed_phase_count"] == 6
    else:
        begun = _checked(client, "POST", "/v1/foundry/h1-derived-guided-capture-start", {
            "envelope_id": _envelope(client, marker, people, [CONTROLLED_WORKFLOW])["envelope_id"],
            "capture_role": "initial_scan_lead", "h1_program_handle": HANDLE,
            "identity_url": IDENTITY, "owner_persona_id": people["owner"],
            "member_persona_id": people["member"], "source_scan_id": scan_id,
            "source_scan_envelope_id": source_envelope_id,
        })
        ref = begun["session_ref"]
        for index, (actor, phase) in enumerate((
            ("owner", "create"), ("owner", "issue"), ("member", "baseline"),
        )):
            _observe_with_native_click(
                client, route="/v1/foundry/h1-derived-guided-capture-observe-phase",
                session_ref=ref, phase_index=index, persona_id=people[actor],
                page=page_for(actor, GUIDED_PAGE + phase), loop=loop, sessions=guided._SESSIONS,
            )
        retained = _checked(client, "POST", "/v1/foundry/h1-derived-guided-capture-finish", {"session_ref": ref})
    lead_state = _checked(client, "GET", f"/v1/scans/sessions/{scan_id}/h1-guided-leads")
    assert lead_state["status"] == "lead_retained" and len(lead_state["leads"]) == 1
    lead = {key: lead_state["leads"][0][key] for key in ("scan_id", "capture_ref", "candidate_id")}
    if production_initial:
        assert continuation["original_scan_lead"] == lead
    else:
        assert lead_state["leads"][0]["candidate_id"] == retained["candidate_id"]
        assert lead_state["cleanup_obligation"]["state"] == "open"
        _retire_initial_lead(client, loop, people, marker, lead, page_for=page_for)
    retired = _checked(client, "GET", f"/v1/scans/sessions/{scan_id}/h1-guided-leads")
    assert retired["cleanup_obligation"]["state"] == "verified"
    assert retired["cleanup_verification"]["source_scan_id"] == scan_id
    twin = admin("GET", "/__lab_admin__/state")["runtime"]["twin"]
    member = identities["member"]
    member_client = _product_client(ca_cert, {"email": member.email, "password": member.password})
    try:
        result = _prove_from_lead(
            client, loop, admin, people, member_client, twin, marker, lead, scan_id,
            page_for=page_for,
        )
    finally:
        member_client.close()
    assert saved()["behavioral_one_click"] == summary
    assert asyncio.run_coroutine_threadsafe(bindings(), loop).result(15) == before
    report = _checked(client, "GET", f"/v1/scans/sessions/{scan_id}/bounty-report")
    assert report["count"] == result["report_count"]
    assert all(person.password not in report["markdown"] for person in identities.values())
    report_path = evidence_dir / "report.md"
    report_path.write_text(report["markdown"])
    report_path.chmod(0o600)
    result.update({"acquired_accounts": 2, "same_native_pair_through_proof": True,
                   "initial_cleanup_verified": True, "initial_candidate_count": 0,
                   "guided_candidate_count": 1, "report_path": str(report_path),
                   "initial_actions_executor": "production" if production_initial else "test_operator"})
    return result


@pytest.mark.skipif(
    os.environ.get("SENTINEL_RUN_NATIVE_VAL_ACCOUNT_RESEARCH") != "1",
    reason="set SENTINEL_RUN_NATIVE_VAL_ACCOUNT_RESEARCH=1 for owned native twins",
)
@pytest.mark.parametrize("twin", ["vulnerable", "secure"])
def test_fresh_account_url_scan_reaches_original_report(monkeypatch, tmp_path, twin):
    _run_account_research_case(monkeypatch, tmp_path, twin)


@pytest.mark.skipif(
    os.environ.get("SENTINEL_RUN_NATIVE_VAL_RECORDED_RESEARCH") != "1",
    reason="set SENTINEL_RUN_NATIVE_VAL_RECORDED_RESEARCH=1 for production recorded-action twins",
)
@pytest.mark.parametrize("twin", ["vulnerable", "secure"])
def test_recorded_url_scan_performs_initial_research_and_retirement(monkeypatch, tmp_path, twin):
    _run_account_research_case(monkeypatch, tmp_path, twin, production_initial=True)


def _run_account_research_case(monkeypatch, tmp_path, twin, *, production_initial=False):
    import uvicorn
    from core.base import config as config_module
    from core.base.config import SentinelConfig
    from core.data.blackbox import BlackBox
    from core.data.db import Database
    from core.foundry import signup
    from core.foundry.vault import PersonaVault
    from core.server.state import ApplicationState, get_state
    from core.server.routers import derived_artifact, driver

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
    assert initial_state["counts"]["users"] == 3
    assert all(initial_state["counts"][key] == 0 for key in ("sessions", "verifications", "signup_audit"))
    assert not initial["faults"] and not initial["fault_state"]
    run_id = ("val-recorded-research-" if production_initial else "val-account-research-") + twin + "-" + uuid.uuid4().hex[:12]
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
    monkeypatch.setattr(signup, "_ORCH_SINGLETON", None)
    Database._instance = BlackBox._instance = ApplicationState._instance = None
    snapshot = _synthetic_h1(monkeypatch)
    # Exercise current H1 admission on the owned fixture instead of its separate
    # local-lab execution branch, as in the existing scan-bound H1 acceptance.
    monkeypatch.setattr(derived_artifact, "_controlled_origin", lambda _origin: False)
    from core.server.api import app
    server = uvicorn.Server(uvicorn.Config(
        app, host="127.0.0.1", port=port, lifespan="on", log_level="warning",
    ))
    thread = threading.Thread(target=server.run, daemon=True)
    launched = set()
    vault = PersonaVault()
    initial_mail_ids = set()
    evidence = {"run_id": run_id, "h1_snapshot": "synthetic", "native_bundle": bundle_id,
                "workflow": "production_recorded_initial_research" if production_initial else "existing_operator_guided_derived_artifact"}
    try:
        admin("POST", "/__lab_admin__/reset", {
            "scenario_id": "s24", "scenario_version": "1.0.0", "twin": twin,
            "seed_name": SEED, "rng_seed": 20261220, "deterministic_ids": False,
            "faults": [], "run_id": run_id, "rotate_ledger": True,
        })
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
            _configure(client, snapshot.required_basis_marker, research_mode="h1_derived_artifact_capture",
                       recorded_research=_recorded_workflow() if production_initial else None)
            assert not vault.list_personas()
            with monkeypatch.context() as scan_only:
                if production_initial:
                    scan_only.setattr(__name__ + "._observe_with_native_click", _forbid_test_action)
                    scan_only.setattr(
                        "tests.acceptance.test_val_h1_scan_bound_native._observe_with_native_click",
                        _forbid_test_action,
                    )
                terminal, confirmations = _scan(client, mail, target, vault,
                                                timeout_seconds=300 if production_initial else 180)
            assert confirmations == 2
            assert admin("GET", "/__lab_admin__/state")["counts"]["users"] == 5
            if production_initial:
                requests = ledger_cls.from_path(lab.ledger_path).for_run(run_id).requests()
                action_routes = {
                    ("POST", "/api/documents"),
                    ("POST", "/api/documents/{doc_id}/export-links"),
                    ("GET", "/api/document-exports/{handle}"),
                    ("GET", "/api/documents/{doc_id}"),
                    ("PATCH", "/api/documents/{doc_id}/retire"),
                }
                actions = [r["request"] for r in requests if
                           (r["request"]["method"], r["request"]["route_template"]) in action_routes]
                assert [(r["method"], r["route_template"], r["status"]) for r in actions] == [
                    ("POST", "/api/documents", 201),
                    ("POST", "/api/documents/{doc_id}/export-links", 201),
                    ("GET", "/api/document-exports/{handle}", 200),
                    ("GET", "/api/documents/{doc_id}", 200),
                    ("PATCH", "/api/documents/{doc_id}/retire", 200),
                    ("GET", "/api/documents/{doc_id}", 404),
                ]
                assert admin("GET", "/__lab_admin__/cleanup")["terminal_state"] == "clean"
                evidence["production_initial_actions"] = 6
                evidence["production_initial_request_count"] = len(requests)
                evidence["production_initial_cleanup"] = "verified"
            result = _research(client, get_state().api_loop, admin, lab.ca_cert, vault,
                               terminal, snapshot.required_basis_marker, tmp_path,
                               production_initial=production_initial)
            evidence["result"] = result
            assert result["report_count"] == (1 if twin == "vulnerable" else 0)
            requests = ledger_cls.from_path(lab.ledger_path).for_run(run_id).requests()
            signups = [r for r in requests if r["request"]["method"] == "POST"
                       and r["request"]["route_template"] == "/signup/{variant}"]
            assert len(signups) == 2 and all(r["request"]["status"] == 303 for r in signups)
            evidence["signup_posts"] = 2
            evidence["request_count"] = len(requests)
            evidence["proof_cleanup"] = admin("GET", "/__lab_admin__/cleanup")["terminal_state"]
            assert evidence["proof_cleanup"] == "clean"
            assert _frontmost() != bundle_id
    finally:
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
            assert not launched & _app_pids(executable) and not thread.is_alive()
            evidence["processes_stopped"] = True
            with httpx.Client(base_url=lab.mail_url, timeout=10, trust_env=False) as mail:
                evidence["mail_messages_removed"] = _cleanup_run_mail(
                    mail, {person.email.casefold() for person in vault.list_personas()}, initial_mail_ids,
                )
            evidence["ledger_sha256"] = hashlib.sha256(lab.ledger_path.read_bytes()).hexdigest()
            fields = ("scenario_id", "scenario_version", "twin", "seed_name", "rng_seed",
                      "deterministic_ids", "visual_variant", "clock_offset_ms", "faults", "run_id")
            restored = admin("POST", "/__lab_admin__/reset", {
                **{field: initial[field] for field in fields}, "rotate_ledger": True,
            })
            assert all(restored["runtime"][field] == initial[field] for field in fields)
            assert restored["counts"] == initial_state["counts"]
            archived = lab.ledger_path.parent / Path(restored["archived_ledger"]).name
            assert hashlib.sha256(archived.read_bytes()).hexdigest() == evidence["ledger_sha256"]
            evidence["archived_ledger"] = str(archived)
            evidence["restored_users"] = restored["counts"]["users"]
            evidence["restored_sessions"] = restored["counts"]["sessions"]
            evidence["runtime_restored"] = True
            evidence["cleanup"] = admin("GET", "/__lab_admin__/cleanup")["terminal_state"]
            assert evidence["cleanup"] == "clean"
            assert _frontmost() != bundle_id
        finally:
            (tmp_path / "account-research-evidence.json").write_text(json.dumps(evidence, indent=2) + "\n")
