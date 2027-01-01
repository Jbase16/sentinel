"""Opt-in scan-bound H1 research flow on the owned S24 VAL.

The HackerOne API snapshot in this isolated backend is synthetic. The target
traffic uses the real VAL HTTPS edge and a distinct background native app.
This proves wiring and evidence handoffs, not live HackerOne acceptance.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import plistlib
import signal
import socket
import subprocess
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import httpx
import pytest


ORIGIN = "https://app.sentinel-lab.test:8443"
HANDLE = "owned_val_s24_synthetic"
IDENTITY = ORIGIN + "/api/identity"
CAPTURE_PAGE = ORIGIN + "/capture/document-export/owned1"
PEER_CAPTURE_PAGE = ORIGIN + "/capture/document-export/owned2"
GUIDED_PAGE = ORIGIN + "/capture/document-export/guided/"
EXEMPLAR_PAGE = ORIGIN + "/capture/document-export/exemplar-click/"
ACTION_SELECTOR = "[data-h1-capture-action]"
RUN_NATIVE = os.environ.get("SENTINEL_RUN_NATIVE_VAL_H1_SCAN_BOUND") == "1"


def _digest(value: dict) -> str:
    return hashlib.sha256(json.dumps(
        value, sort_keys=True, separators=(",", ":"),
    ).encode()).hexdigest()


def _synthetic_h1(monkeypatch):
    from core.bounty.h1_active_admission import fetch_h1_active_snapshot
    from core.bounty.h1_client import (
        H1ProgramSnapshot, H1ScopeDTO, H1ScopeElement,
        H1ScopeExclusionsSnapshot, HackerOneClient,
    )

    policy = "Owned local acceptance accounts on the exact VAL origin."
    program = H1ProgramSnapshot(HANDLE, policy, "open", _digest({
        "handle": HANDLE, "policy": policy, "submission_state": "open",
    }))
    scope = H1ScopeDTO(handle=HANDLE, in_scope=[
        H1ScopeElement(ORIGIN + "/", "URL", True, "Owned local acceptance"),
    ])
    exclusions = H1ScopeExclusionsSnapshot(HANDLE, (), _digest({
        "handle": HANDLE, "exclusions": [],
    }))

    def expected(handle: str):
        assert handle == HANDLE
        return handle

    monkeypatch.setattr(HackerOneClient, "credential_username", lambda _self: "val_s24_researcher")
    monkeypatch.setattr(HackerOneClient, "fetch_program_via_api", lambda _self, handle: (expected(handle), program)[1])
    monkeypatch.setattr(HackerOneClient, "fetch_via_api", lambda _self, handle: (expected(handle), scope)[1])
    monkeypatch.setattr(HackerOneClient, "fetch_scope_exclusions_via_api", lambda _self, handle: (expected(handle), exclusions)[1])
    return fetch_h1_active_snapshot(HackerOneClient(), handle=HANDLE, target_url=CAPTURE_PAGE)


def _free_port() -> int:
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


def _frontmost() -> str:
    result = subprocess.run(
        ["swift", "-e", 'import AppKit; print(NSWorkspace.shared.frontmostApplication?.bundleIdentifier ?? "none")'],
        capture_output=True, text=True, check=True, timeout=20,
    )
    return result.stdout.strip()


def _app_pids(executable: Path) -> set[int]:
    result = subprocess.run(
        ["ps", "-axo", "pid=,command="], capture_output=True,
        text=True, check=True, timeout=10,
    )
    return {
        int(line.strip().split(None, 1)[0]) for line in result.stdout.splitlines()
        if str(executable) in line and line.strip().split(None, 1)[0].isdigit()
    }


def _checked(client: httpx.Client, method: str, path: str, body: dict | None = None) -> dict:
    response = client.request(method, path, json=body)
    assert response.is_success, (path, response.status_code, response.json().get("detail"))
    result = response.json()
    assert isinstance(result, dict)
    return result


def _terminal(client: httpx.Client, scan_id: str) -> dict:
    deadline = time.monotonic() + 120
    while time.monotonic() < deadline:
        result = _checked(client, "GET", "/v1/scans/status")
        assert result.get("session_id") == scan_id
        if result.get("status") in {"completed", "error", "cancelled"}:
            return result
        time.sleep(0.25)
    raise AssertionError("scan did not finish")


def _envelope(client: httpx.Client, marker: str, people: dict, workflows: list[str]) -> dict:
    return _checked(client, "POST", "/v1/foundry/envelopes", {
        "researcher_identity": "val_s24_researcher",
        "target_handle": HANDLE,
        "authorized_origins": [ORIGIN],
        "authorization_basis": "Synthetic H1 snapshot on owned VAL " + marker,
        "allowed_workflows": workflows,
        "provisioned_persona_ids_by_origin": {
            ORIGIN: [people["owner"], people["member"]],
        },
        "max_accounts_per_service": 2,
        "disclosure_attestation": True,
        "legal_posture": "synthetic owned local acceptance lab",
        "ttl_days": 1,
    })


def _observe_with_native_click(
    client: httpx.Client, *, route: str, session_ref: str,
    phase_index: int, persona_id: str, page: str, loop: asyncio.AbstractEventLoop,
    sessions: dict,
) -> dict:
    from core.server.routers.driver import node_manager, persona_session_binding

    # Load the inert page before the capture starts. Only its one visible
    # button is activated while the HTTPS-only native observation is live.
    asyncio.run_coroutine_threadsafe(
        node_manager.send_command({
            "request_id": uuid.uuid4().hex, "command": "navigate",
            "args": {"url": page, "persona": persona_id},
        }, timeout=30), loop,
    ).result(timeout=35)
    binding = asyncio.run_coroutine_threadsafe(
        persona_session_binding(persona_id), loop,
    ).result(timeout=10)
    assert binding.current_url == page
    asyncio.run_coroutine_threadsafe(
        node_manager.send_command({
            "request_id": uuid.uuid4().hex, "command": "wait_for",
            "args": {
                "selector": {"by": "css", "value": ACTION_SELECTOR},
                "timeout_s": 10.0, "persona": persona_id,
            },
        }, timeout=15), loop,
    ).result(timeout=20)

    with ThreadPoolExecutor(max_workers=1) as worker:
        submitted = worker.submit(
            client.post, route, json={
                "session_ref": session_ref, "phase_index": phase_index,
                "dwell_seconds": 10.0,
            }, timeout=60,
        )
        deadline = time.monotonic() + 35
        while time.monotonic() < deadline:
            session = sessions.get(session_ref)
            if session is not None and session.phase_live:
                break
            if submitted.done():
                response = submitted.result()
                raise AssertionError((route, response.status_code, response.json()))
            time.sleep(0.01)
        else:
            raise AssertionError("native phase capture did not become live")
        command = {
            "request_id": str(uuid.uuid4()), "command": "click",
            "args": {
                "selector": {"by": "css", "value": ACTION_SELECTOR},
                "persona": persona_id,
            },
        }
        asyncio.run_coroutine_threadsafe(
            node_manager.send_command(command, timeout=30), loop,
        ).result(timeout=35)
        response = submitted.result(timeout=45)
    assert response.is_success, (route, phase_index, response.status_code, response.json().get("detail"))
    return response.json()


def _selection() -> dict:
    def locator(kind: str, pointer: str) -> dict:
        return {"kind": kind, "pointer": pointer}

    return {
        "creation_marker_locator": locator("request_json", "/body"),
        "creation_resource_locator": locator("response_json", "/documentId"),
        "producer_resource_locator": locator("request_path", "/segments/2"),
        "baseline_resource_locator": locator("response_json", "/documentId"),
        "producer_member_locator": locator("response_json", "/memberId"),
        "producer_recipient_locator": locator("request_json", "/member_email"),
        "revoke_resource_locator": locator("request_path", "/segments/2"),
        "revoke_member_locator": locator("request_path", "/segments/4"),
        "direct_resource_locator": locator("request_path", "/segments/2"),
        "cleanup_resource_locator": locator("request_path", "/segments/2"),
        "effect_pointer": "/body", "revoke_pointer": "/revoked",
        "cleanup_pointer": "/deleted", "denial_pointer": "/error",
    }


def _prove_from_lead(client, loop, admin_call, people, member, twin, marker, lead, scan_id, *, page_for=None):
    from core.behavior.active import CONTROLLED_WORKFLOW
    from core.behavior.derived_artifact_experiment import DERIVED_ARTIFACT_WORKFLOW
    from core.server.routers import h1_derived_exemplar as exemplar
    from core.server.routers import h1_derived_guided_capture as guided

    page_for = page_for or (lambda _actor, page: page)

    exemplar_envelope = _envelope(client, marker, people, [CONTROLLED_WORKFLOW])
    execution_envelope = _envelope(
        client, marker, people, [CONTROLLED_WORKFLOW, DERIVED_ARTIFACT_WORKFLOW],
    )

    def guided_capture(role: str, envelope: dict) -> dict:
        body = {
            "envelope_id": envelope["envelope_id"], "capture_role": role,
            "h1_program_handle": HANDLE, "identity_url": IDENTITY,
            "owner_persona_id": people["owner"],
            "member_persona_id": people["member"],
            "original_scan_lead": lead,
        }
        begun = _checked(client, "POST", "/v1/foundry/h1-derived-guided-capture-start", body)
        ref = begun["session_ref"]
        for index, (actor, phase) in enumerate((
            ("owner", "create"), ("owner", "issue"), ("member", "baseline"),
        )):
            _observe_with_native_click(
                client, route="/v1/foundry/h1-derived-guided-capture-observe-phase",
                session_ref=ref, phase_index=index, persona_id=people[actor],
                page=page_for(actor, GUIDED_PAGE + phase), loop=loop, sessions=guided._SESSIONS,
            )
        result = _checked(client, "POST", "/v1/foundry/h1-derived-guided-capture-finish", {
            "session_ref": ref,
        })
        assert result["status"] == "retained_complete_discovery"
        assert result["original_scan_lead"] == lead
        assert result["guided_completion_ref"]
        return result

    exemplar_kind = (
        "vulnerable_exemplar" if twin == "vulnerable"
        else "secure_exemplar"
    )
    exemplar_completion = guided_capture(exemplar_kind, exemplar_envelope)
    exemplar_started = _checked(client, "POST", "/v1/foundry/h1-derived-exemplar-start", {
        "envelope_id": execution_envelope["envelope_id"],
        "exemplar_capture_envelope_id": exemplar_envelope["envelope_id"],
        "exemplar_kind": exemplar_kind,
        "h1_program_handle": HANDLE, "identity_url": IDENTITY,
        "exemplar_capture_ref": exemplar_completion["capture_ref"],
        "exemplar_candidate_id": exemplar_completion["candidate_id"],
        "owner_persona_id": people["owner"],
        "member_persona_id": people["member"],
        "original_scan_lead": lead,
    })
    exemplar_ref = exemplar_started["session_ref"]
    phases = (
        ("member", "direct-before"), ("owner", "revoke"),
        ("member", "stale-read"), ("member", "direct-after"),
        ("owner", "retire"), ("member", "post-retire"),
    )
    if twin == "vulnerable":
        phases += (("owner", "owner-absence"),)
    for index, (actor, phase) in enumerate(phases):
        _observe_with_native_click(
            client, route="/v1/foundry/h1-derived-exemplar-observe-phase",
            session_ref=exemplar_ref, phase_index=index, persona_id=people[actor],
            page=page_for(actor, EXEMPLAR_PAGE + phase), loop=loop, sessions=exemplar._SESSIONS,
        )
    fresh = guided_capture("fresh_for_experiment", execution_envelope)
    suggested = _checked(client, "POST", "/v1/foundry/h1-derived-exemplar-suggest-locators", {
        "session_ref": exemplar_ref, "fresh_capture_ref": fresh["capture_ref"],
        "fresh_candidate_id": fresh["candidate_id"],
    })
    assert suggested["status"] == "review_required" and suggested["target_traffic_sent"] is False
    proposed = _checked(client, "POST", "/v1/foundry/h1-derived-exemplar-finish", {
        "session_ref": exemplar_ref, "fresh_capture_ref": fresh["capture_ref"],
        "fresh_candidate_id": fresh["candidate_id"], "selection": _selection(),
    })
    assert proposed["status"] == "proposed" and proposed["fresh_owned_state_retained"]
    profile_ref = proposed["profile_ref"]
    reviewed_envelope = _envelope(client, marker, people, [
        CONTROLLED_WORKFLOW, DERIVED_ARTIFACT_WORKFLOW,
        f"{DERIVED_ARTIFACT_WORKFLOW}:{profile_ref}",
        f"{DERIVED_ARTIFACT_WORKFLOW}:{fresh['capture_ref']}:{profile_ref}",
    ])
    released = _checked(client, "POST", "/v1/foundry/h1-derived-exemplar-reviewed-profile", {
        "proposal_ref": proposed["proposal"]["proposal_ref"],
        "reviewed_profile_envelope_id": reviewed_envelope["envelope_id"],
    })
    assert released["status"] == "reviewed_profile_available"
    assert released["profile_binding_digest"]
    effect = _checked(client, "POST", "/v1/foundry/behavioral-derived-artifact-experiment", {
        "envelope_id": execution_envelope["envelope_id"],
        "reviewed_profile_envelope_id": reviewed_envelope["envelope_id"],
        "h1_program_handle": HANDLE, "target_origin": ORIGIN,
        "capture_ref": released["capture_ref"],
        "candidate_id": released["candidate_id"],
        "owner_persona_id": people["owner"],
        "member_persona_id": people["member"],
        "identity_url": IDENTITY, "credential_mode": "native_cookie",
        "reviewed_profile_ref": released["profile_ref"],
        "profile": released["profile"],
        "promote_confirmed_effect": True,
        "original_scan_lead": lead,
    })
    assert effect["cleanup_verified"] is True
    assert effect["receipt_state"] == "completed"
    assert effect["original_scan_lead"] == lead
    assert effect["scan_outcome_binding"]["state"] == "bound"
    assert effect["verdict"] == (
        "vulnerable_stale_artifact_effect" if twin == "vulnerable"
        else "secure_revocation_honored"
    )
    report = _checked(client, "GET", f"/v1/scans/sessions/{scan_id}/bounty-report")
    outcomes = report["scan_effect_outcomes"]
    assert len(outcomes) == 1
    assert outcomes[0]["outcome_ref"] == effect["scan_outcome_binding"]["outcome_ref"]
    assert outcomes[0]["original_candidate_id"] == lead["candidate_id"]
    assert outcomes[0]["effect_receipt_id"] == effect["receipt_id"]
    assert outcomes[0]["verdict"] == effect["verdict"]
    assert outcomes[0]["cleanup_verified"] is True
    assert report["count"] == (1 if twin == "vulnerable" else 0)
    promotion = effect["canonical_promotion"]
    if twin == "vulnerable":
        assert promotion["state"] == "promoted"
        assert report["linked_assessments"] == [{
            "link_ref": promotion["scan_link_ref"],
            "assessment_session_id": promotion["assessment_session_id"],
            "finding_id": promotion["canonical_finding_id"],
            "report_state": "eligible",
        }]
        assert len(report["reports"]) == 1
        item = report["reports"][0]
        assert item["finding_id"] == promotion["canonical_finding_id"]
        assert item["candidate_digest"] in report["candidate_digests"]
        assert item["markdown"] and item["markdown"].rstrip() in report["markdown"]
    else:
        assert promotion == {
            "state": "ineligible", "reason": "not_confirmed_stale_effect",
        }
        assert report["linked_assessments"] == []
        assert report["reports"] == []
        assert "honored revocation" in report["markdown"]
    assert member.get("/api/document-exports/inbox").json() == {"exports": []}
    assert admin_call("GET", "/__lab_admin__/cleanup")["terminal_state"] == "clean"
    return {"twin": twin, "scan_id": scan_id, "effect": effect["verdict"], "report_count": report["count"]}


def _run_twin(client, loop, admin_call, ca_cert, accounts, twin, marker):
    from core.behavior.active import CONTROLLED_WORKFLOW
    from core.server.routers import driver
    from tests.acceptance.test_val_s24_derived_artifact_native import (
        SEED, _prepare_native_windows, _product_client,
    )

    run_id = f"val-h1-scan-bound-{twin}-{uuid.uuid4().hex[:12]}"
    reset = admin_call("POST", "/__lab_admin__/reset", {
        "scenario_id": "s24", "scenario_version": "1.0.0", "twin": twin,
        "seed_name": SEED, "rng_seed": 20261220,
        "deterministic_ids": False, "faults": [], "run_id": run_id,
        "rotate_ledger": True,
    })
    assert reset["runtime"]["twin"] == twin
    # The H1 capture installs HTTPS-only egress rules, so these windows must
    # not receive the manual capture helper's WebSocket-enabled rule first.
    people = _prepare_native_windows(client, run_id, accounts, position_windows=False)
    owner = _product_client(ca_cert, accounts["alice"])
    member = _product_client(ca_cert, accounts["bob"])
    # H1 paired capture requires the peer to be retained at its signed owned
    # route before the source phase starts. No export exists yet, so this
    # prepositioned member page cannot perform the recipient read.
    asyncio.run_coroutine_threadsafe(
        driver.node_manager.send_command({
            "request_id": uuid.uuid4().hex, "command": "navigate",
            "args": {"url": PEER_CAPTURE_PAGE, "persona": people["member"]},
        }, timeout=30), loop,
    ).result(timeout=35)
    peer_binding = asyncio.run_coroutine_threadsafe(
        driver.persona_session_binding(people["member"]), loop,
    ).result(timeout=10)
    assert peer_binding.current_url == PEER_CAPTURE_PAGE
    try:
        # The signed peer URL waits without an export until Alice creates one.
        assert admin_call("GET", "/__lab_admin__/cleanup")["terminal_state"] == "clean"
        # Initial scan capture is the only grant with exact page bindings.
        scan_envelope = _checked(client, "POST", "/v1/foundry/envelopes", {
            "researcher_identity": "val_s24_researcher", "target_handle": HANDLE,
            "authorized_origins": [ORIGIN],
            "authorization_basis": "Synthetic H1 snapshot on owned VAL " + marker,
            "allowed_workflows": [CONTROLLED_WORKFLOW],
            "provisioned_persona_ids_by_origin": {
                ORIGIN: [people["owner"], people["member"]],
            },
            "h1_capture_urls_by_origin_and_persona": {
                ORIGIN: {people["owner"]: CAPTURE_PAGE, people["member"]: PEER_CAPTURE_PAGE},
            },
            "max_accounts_per_service": 2, "disclosure_attestation": True,
            "legal_posture": "synthetic owned local acceptance lab", "ttl_days": 1,
        })
        started = _checked(client, "POST", "/v1/scans/start", {
            "target": CAPTURE_PAGE, "mode": "bug_bounty", "bounty_handle": HANDLE,
            "behavioral_one_click": {
                "mode": "h1_derived_artifact_capture",
                "completion": "behavioral_phase_only",
                "envelope_id": scan_envelope["envelope_id"],
                "source_persona_id": people["owner"],
                "peer_persona_id": people["member"],
                "peer_target_url": PEER_CAPTURE_PAGE,
            },
        })
        scan_id = started["session_id"]
        terminal = _terminal(client, scan_id)
        assert terminal["status"] == "completed", terminal.get("behavioral_one_click")
        lineage = terminal["behavioral_one_click"]["native_artifact_lineage"]
        assert lineage["status"] == "analyzed" and lineage["candidate_count"] == 1
        assert lineage["lead_manifest_digest"]
        lead = {
            "scan_id": scan_id, "capture_ref": lineage["capture_ref"],
            "candidate_id": lineage["candidates"][0]["candidate_id"],
        }
        # The witness created an owned document. Retire it before the secure
        # exemplar without resetting the lab or changing either native session.
        inbox = member.get("/api/document-exports/inbox")
        assert inbox.status_code == 200 and len(inbox.json()["exports"]) == 1
        document_id = inbox.json()["exports"][0]["documentId"]
        assert owner.patch(f"/api/documents/{document_id}/retire", json={"deleted": True}).status_code == 200
        assert owner.get(f"/api/documents/{document_id}").status_code == 404
        assert admin_call("GET", "/__lab_admin__/cleanup")["terminal_state"] == "clean"

        return _prove_from_lead(
            client, loop, admin_call, people, member, twin, marker, lead, scan_id,
        )
    finally:
        outstanding = admin_call("GET", "/__lab_admin__/cleanup")["outstanding"]
        for item in outstanding:
            if item["kind"] == "document":
                response = owner.patch(
                    f"/api/documents/{item['id']}/retire", json={"deleted": True},
                )
                if response.status_code == 403:
                    response = member.patch(
                        f"/api/documents/{item['id']}/retire", json={"deleted": True},
                    )
                assert response.status_code in {200, 404}
        owner.close()
        member.close()


def _initial_retirement_selection():
    return {
        "creation_resource_locator": {"kind": "response_json", "pointer": "/documentId"},
        "creation_marker_locator": {"kind": "request_json", "pointer": "/body"},
        "producer_resource_locator": {"kind": "request_path", "pointer": "/segments/2"},
        "baseline_resource_locator": {"kind": "response_json", "pointer": "/documentId"},
        "owner_read_resource_locator": {"kind": "request_path", "pointer": "/segments/2"},
        "owner_response_resource_locator": {"kind": "response_json", "pointer": "/id"},
        "retirement_resource_locator": {"kind": "request_path", "pointer": "/segments/2"},
        "marker_pointer": "/body", "retirement_pointer": "/deleted",
    }


def _retire_initial_lead(client, loop, people, marker, lead, *, page_for=None):
    from core.behavior.active import CONTROLLED_WORKFLOW
    from core.server.routers import h1_initial_retirement as retirement

    page_for = page_for or (lambda _actor, page: page)
    started = _checked(client, "POST", "/v1/foundry/h1-initial-retirement-start", {
        "envelope_id": _envelope(client, marker, people, [CONTROLLED_WORKFLOW])["envelope_id"],
        "original_scan_lead": lead, "h1_program_handle": HANDLE,
        "identity_url": IDENTITY, "owner_persona_id": people["owner"],
        "member_persona_id": people["member"], "selection": _initial_retirement_selection(),
    })
    ref = started["session_ref"]
    for index, phase in enumerate(("owner-baseline", "initial-retire", "owner-absence")):
        _observe_with_native_click(
            client, route="/v1/foundry/h1-initial-retirement-observe-phase",
            session_ref=ref, phase_index=index, persona_id=people["owner"],
            page=page_for("owner", EXEMPLAR_PAGE + phase), loop=loop, sessions=retirement._SESSIONS,
        )
    finished = _checked(client, "POST", "/v1/foundry/h1-initial-retirement-finish", {"session_ref": ref})
    assert finished["status"] == "verified" and finished["cleanup_verified"] is True
    assert finished["finding_authority"] is finished["promotion_authority"] is False
    assert finished["original_scan_lead"] == lead
    assert finished["receipt_id"] == started["receipt_id"]
    # Reconciliation is idempotent and receipt-only, including after the
    # short-lived observation session is gone.
    retirement._SESSIONS.pop(ref)
    reconciled = _checked(client, "POST", "/v1/foundry/h1-initial-retirement-reconcile", {
        "source_scan_id": lead["scan_id"], "receipt_id": finished["receipt_id"],
    })
    assert reconciled["status"] == "verified" and reconciled["target_requests"] == 0


def _run_initial_discovery(client, loop, admin_call, ca_cert, accounts, twin, marker):
    from core.behavior.active import CONTROLLED_WORKFLOW
    from core.data.db import Database
    from core.server.routers import driver, h1_derived_guided_capture as guided
    from tests.acceptance.test_val_s24_derived_artifact_native import (
        SEED, _prepare_native_windows, _product_client,
    )

    proof_twin = twin.removeprefix("retirement_") if twin.startswith("retirement_") else "secure"
    run_id = "val-h1-initial-discovery-" + uuid.uuid4().hex[:12]
    admin_call("POST", "/__lab_admin__/reset", {
        "scenario_id": "s24", "scenario_version": "1.0.0", "twin": proof_twin,
        "seed_name": SEED, "rng_seed": 20261220, "deterministic_ids": False,
        "faults": [], "run_id": run_id, "rotate_ledger": True,
    })
    people = _prepare_native_windows(client, run_id, accounts, position_windows=False)
    owner = _product_client(ca_cert, accounts["alice"])
    member = _product_client(ca_cert, accounts["bob"])
    target = GUIDED_PAGE + "create"
    try:
        asyncio.run_coroutine_threadsafe(driver.node_manager.send_command({
            "request_id": uuid.uuid4().hex, "command": "navigate",
            "args": {"url": target, "persona": people["member"]},
        }, timeout=30), loop).result(timeout=35)
        envelope = _checked(client, "POST", "/v1/foundry/envelopes", {
            "researcher_identity": "val_s24_researcher", "target_handle": HANDLE,
            "authorized_origins": [ORIGIN],
            "authorization_basis": "Synthetic H1 snapshot on owned VAL " + marker,
            "allowed_workflows": [CONTROLLED_WORKFLOW],
            "provisioned_persona_ids_by_origin": {ORIGIN: list(people.values())},
            "max_accounts_per_service": 2, "disclosure_attestation": True,
            "legal_posture": "synthetic owned local acceptance lab", "ttl_days": 1,
        })
        scan_id = _checked(client, "POST", "/v1/scans/start", {
            "target": target, "mode": "bug_bounty", "bounty_handle": HANDLE,
            "behavioral_one_click": {
                "mode": "h1_derived_artifact_capture", "completion": "behavioral_phase_only",
                "envelope_id": envelope["envelope_id"],
                "source_persona_id": people["owner"], "peer_persona_id": people["member"],
            },
        })["session_id"]
        terminal = _terminal(client, scan_id)
        assert terminal["status"] == "completed"
        deadline = time.monotonic() + 10
        while True:
            original = asyncio.run_coroutine_threadsafe(Database.instance().get_session(scan_id), loop).result(10)
            if original["status"] == "completed":
                break
            assert time.monotonic() < deadline, "completed scan did not persist"
            time.sleep(0.05)
        summary = original["behavioral_one_click"]
        assert summary["status"] == "completed_no_finding"
        assert summary["native_artifact_lineage"]["candidate_count"] == 0
        assert summary["native_artifact_lineage"]["candidates"] == []
        assert admin_call("GET", "/__lab_admin__/cleanup")["terminal_state"] == "clean"
        initial = _checked(client, "POST", "/v1/foundry/h1-derived-guided-capture-start", {
            "envelope_id": _envelope(client, marker, people, [CONTROLLED_WORKFLOW])["envelope_id"],
            "capture_role": "initial_scan_lead", "h1_program_handle": HANDLE,
            "identity_url": IDENTITY, "owner_persona_id": people["owner"],
            "member_persona_id": people["member"], "source_scan_id": scan_id,
            "source_scan_envelope_id": envelope["envelope_id"],
        })
        ref = initial["session_ref"]
        for index, (actor, phase) in enumerate((
            ("owner", "create"), ("owner", "issue"), ("member", "baseline"),
        )):
            _observe_with_native_click(
                client, route="/v1/foundry/h1-derived-guided-capture-observe-phase",
                session_ref=ref, phase_index=index, persona_id=people[actor],
                page=GUIDED_PAGE + phase, loop=loop, sessions=guided._SESSIONS,
            )
            pending = _checked(client, "GET", f"/v1/scans/sessions/{scan_id}/h1-guided-leads")
            assert pending["cleanup_obligation"]["state"] == "open"
        retained = _checked(client, "POST", "/v1/foundry/h1-derived-guided-capture-finish", {"session_ref": ref})
        result = _checked(client, "GET", f"/v1/scans/sessions/{scan_id}/h1-guided-leads")
        assert result["status"] == "lead_retained" and len(result["leads"]) == 1
        assert result["finding_authority"] is result["promotion_authority"] is False
        assert result["leads"][0]["candidate_id"] == retained["candidate_id"]
        assert result["leads"][0]["witness_receipt_id"] != summary["receipt_id"]
        assert result["cleanup_obligation"]["state"] == "open"
        after = asyncio.run_coroutine_threadsafe(Database.instance().get_session(scan_id), loop).result(10)
        assert after["behavioral_one_click"] == summary
        assert after["status"] == original["status"]
        report = _checked(client, "GET", f"/v1/scans/sessions/{scan_id}/bounty-report")
        assert report["count"] == 0 and report["reports"] == []
        if twin.startswith("retirement_"):
            lead = {key: result["leads"][0][key] for key in ("scan_id", "capture_ref", "candidate_id")}
            _retire_initial_lead(client, loop, people, marker, lead)
            verified = _checked(client, "GET", f"/v1/scans/sessions/{scan_id}/h1-guided-leads")
            assert verified["cleanup_obligation"]["state"] == "verified"
            proof = verified["cleanup_verification"]
            assert proof["cleanup_verified"] is True and len(set(proof["phase_refs"])) == 3
            assert proof["source_scan_id"] == scan_id
            assert proof["manifest_digest"] == result["leads"][0]["lead_manifest_digest"]
            assert admin_call("GET", "/__lab_admin__/cleanup")["terminal_state"] == "clean"
            final = _prove_from_lead(
                client, loop, admin_call, people, member, proof_twin, marker, lead, scan_id,
            )
            unchanged = asyncio.run_coroutine_threadsafe(Database.instance().get_session(scan_id), loop).result(10)
            assert unchanged["behavioral_one_click"] == summary
            return final
        exports = member.get("/api/document-exports/inbox").json()["exports"]
        assert len(exports) == 1
        document_id = exports[0]["documentId"]
        assert owner.patch(f"/api/documents/{document_id}/retire", json={"deleted": True}).status_code == 200
        assert owner.get(f"/api/documents/{document_id}").status_code == 404
        assert admin_call("GET", "/__lab_admin__/cleanup")["terminal_state"] == "clean"
        # Manual lab retirement is not a fabricated product cleanup receipt.
        assert _checked(client, "GET", f"/v1/scans/sessions/{scan_id}/h1-guided-leads")["cleanup_obligation"]["state"] == "open"
        return {"report_count": 0}
    finally:
        for item in admin_call("GET", "/__lab_admin__/cleanup")["outstanding"]:
            if item["kind"] == "document":
                response = owner.patch(f"/api/documents/{item['id']}/retire", json={"deleted": True})
                assert response.status_code in {200, 404}
        owner.close()
        member.close()


@pytest.mark.skipif(
    not RUN_NATIVE,
    reason="set SENTINEL_RUN_NATIVE_VAL_H1_SCAN_BOUND=1 for isolated owned VAL acceptance",
)
@pytest.mark.parametrize("twin", [
    "vulnerable", "secure", "initial_discovery", "retirement_vulnerable", "retirement_secure",
])
def test_val_h1_scan_bound_native(monkeypatch, tmp_path: Path, twin: str):
    import uvicorn

    from core.base import config as config_module
    from core.base.config import SentinelConfig
    from core.bounty.h1_active_admission import fetch_h1_active_snapshot
    from core.data.blackbox import BlackBox
    from core.data.db import Database
    from core.server.state import ApplicationState, get_state
    from core.server.routers import derived_artifact, driver
    from tests.acceptance.test_val_s24_derived_artifact_native import _labkit

    app_path = Path(os.environ["SENTINEL_VAL_H1_APP_PATH"]).resolve()
    executable = app_path / "Contents/MacOS/SentinelForge"
    assert app_path.suffix == ".app" and executable.is_file()
    with (app_path / "Contents/Info.plist").open("rb") as file:
        bundle_id = plistlib.load(file)["CFBundleIdentifier"]
    assert bundle_id.startswith("com.sentinel.SentinelForge.VALH1")
    assert bundle_id != "com.sentinel.SentinelForge.H1Doppler20261220"
    assert not _app_pids(executable), "VAL test app is already running"

    admin_call, ca_cert, _ledger_path, _ledger_cls, accounts = _labkit()
    initial = admin_call("GET", "/__lab_admin__/state")["runtime"]
    assert admin_call("GET", "/__lab_admin__/cleanup")["terminal_state"] == "clean"
    data_root = tmp_path / "sentinel"
    data_root.mkdir(mode=0o700)
    port = _free_port()
    monkeypatch.setenv("SENTINEL_DATA_DIR", str(data_root))
    monkeypatch.setenv("SENTINEL_API_HOST", "127.0.0.1")
    monkeypatch.setenv("SENTINEL_API_PORT", str(port))
    monkeypatch.setenv("SENTINEL_VAL_CA_CERT", str(ca_cert))
    monkeypatch.setenv("SENTINELFORGE_BEHAVIOR_PRIMARY", "1")
    monkeypatch.setenv("SENTINELFORGE_BEHAVIOR_RECEIPTS", str(data_root / "receipts"))
    monkeypatch.setattr(config_module, "_config", SentinelConfig.from_env())
    # The pytest process may have materialized loop-bound singletons before
    # this case's data root was chosen. Each twin gets its own backend epoch.
    Database._instance = None
    BlackBox._instance = None
    ApplicationState._instance = None
    snapshot = _synthetic_h1(monkeypatch)
    monkeypatch.setattr(derived_artifact, "_controlled_origin", lambda _origin: False)
    from core.server.api import app

    server = uvicorn.Server(uvicorn.Config(
        app, host="127.0.0.1", port=port, lifespan="on", log_level="warning",
    ))
    thread = threading.Thread(target=server.run, daemon=True)
    foreground = _frontmost()
    assert foreground != bundle_id
    launched: set[int] = set()
    try:
        thread.start()
        deadline = time.monotonic() + 40
        while not server.started and time.monotonic() < deadline:
            time.sleep(0.05)
        assert server.started, "isolated backend did not start"
        token = config_module.get_config().security.api_token
        with httpx.Client(
            base_url=f"http://127.0.0.1:{port}",
            headers={"Authorization": f"Bearer {token}"},
            trust_env=False, follow_redirects=False, timeout=180,
        ) as client:
            assert _checked(client, "GET", "/v1/health")["status"] == "ready"
            subprocess.run([
                "/usr/bin/open", "-n", "-g",
                "--env", "SENTINEL_DATA_DIR=" + str(data_root),
                "--env", "SENTINEL_API_HOST=127.0.0.1",
                "--env", "SENTINEL_API_PORT=" + str(port),
                "--env", "SENTINEL_EXTERNAL_BACKEND=1",
                "--env", "SENTINEL_BACKGROUND_AUTOMATION=1",
                str(app_path),
            ], check=True, capture_output=True, text=True, timeout=20)
            deadline = time.monotonic() + 35
            while time.monotonic() < deadline:
                launched = _app_pids(executable)
                if launched and driver.node_manager.active_node is not None:
                    break
                time.sleep(0.1)
            assert launched and driver.node_manager.active_node is not None
            # The operator may switch between their own apps during acceptance.
            assert _frontmost() != bundle_id
            loop = get_state().api_loop
            assert loop is not None and loop.is_running()
            assert fetch_h1_active_snapshot(
                __import__("core.bounty.h1_client", fromlist=["HackerOneClient"]).HackerOneClient(),
                handle=HANDLE, target_url=CAPTURE_PAGE,
            ).review_digest == snapshot.review_digest
            runner = _run_initial_discovery if twin == "initial_discovery" or twin.startswith("retirement_") else _run_twin
            result = runner(
                client, loop, admin_call, ca_cert, accounts, twin,
                snapshot.required_basis_marker,
            )
            assert _frontmost() != bundle_id
            assert result["report_count"] == (1 if twin in {"vulnerable", "retirement_vulnerable"} else 0)
    finally:
        for pid in launched:
            os.kill(pid, signal.SIGTERM)
        server.should_exit = True
        if thread.is_alive():
            thread.join(timeout=30)
        admin_call("POST", "/__lab_admin__/reset", {
            "scenario_id": initial["scenario_id"], "scenario_version": "1.0.0",
            "twin": initial["twin"], "seed_name": initial["seed_name"],
            "rng_seed": 20261220, "deterministic_ids": False,
            "faults": [], "run_id": "val-h1-scan-bound-restore-" + uuid.uuid4().hex[:12],
            "rotate_ledger": True,
        })
        assert _frontmost() != bundle_id
