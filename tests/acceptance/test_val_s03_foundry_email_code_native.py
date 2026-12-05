"""Opt-in native Foundry proof of the owned VAL S03 email-code handoff.

The acceptance harness acts as the local mail operator. Sentinel must leave
the native verification page waiting until that operator supplies a real code.
Both a supplied-code and a declined-code run are checked against the lab's
independent request ledger and account state.
"""

from __future__ import annotations

import importlib
import os
import re
import secrets
import sys
import time
import uuid
from pathlib import Path
from typing import Literal

import httpx
import pytest

from core.base.config import get_config
from core.foundry.recipe_store import delete_recipe
from core.foundry.vault import PersonaVault
from tests.acceptance.test_val_foundry_signup_native import (
    ORIGIN,
    _checked,
    _labkit,
    _recipe,
)


RUN_NATIVE = os.environ.get("SENTINEL_RUN_NATIVE_VAL_S03_CODE") == "1"
_MAIL_CODE = re.compile(r"verification code is: ([0-9]{6})\b")


def _reset(admin_call, run_id: str, *, faults: list[str] | None = None) -> dict:
    result = admin_call("POST", "/__lab_admin__/reset", {
        "scenario_id": "s03", "scenario_version": "1.0.0",
        "twin": "not_applicable", "seed_name": "email-verification-challenge",
        "rng_seed": 20260303, "deterministic_ids": True,
        "visual_variant": "classic", "faults": faults or [],
        "run_id": run_id, "rotate_ledger": True,
    })
    assert result["runtime"]["scenario_id"] == "s03"
    return result


def _staged_recipe(service_handle: str, recipe_id: str) -> dict:
    recipe = _recipe(service_handle, recipe_id)
    recipe["name"] = "Owned VAL S03 email-code signup"
    recipe["provenance"] = {"acceptance_gate": "val_s03_native_code"}
    recipe["steps"].extend([
        {
            "kind": "fill", "label": "Operator-supplied email code",
            "selector": {"by": "css", "value": "#fld-code"},
            "value_binding": "verification:email_code",
        },
        {
            "kind": "click", "label": "Confirm email",
            "selector": {
                "by": "css", "value": 'form[action="/verify"] button[type="submit"]',
            },
        },
        {
            "kind": "wait_for", "label": "Verified account onboarding",
            "selector": {"by": "css", "value": 'form[action="/onboarding"]'},
            "timeout_s": 5.0,
        },
    ])
    return recipe


def _mail_code(mail: httpx.Client, email: str) -> str:
    deadline = time.monotonic() + 15
    while True:
        listing = _checked(mail, "GET", "/api/v1/messages")
        for message in listing.get("messages", []):
            recipients = message.get("To", [])
            if not any(
                isinstance(item, dict)
                and item.get("Address", "").casefold() == email.casefold()
                for item in recipients
            ):
                continue
            message_id = message.get("ID")
            assert isinstance(message_id, str)
            detail = _checked(mail, "GET", f"/api/v1/message/{message_id}")
            body = detail.get("Text")
            assert isinstance(body, str)
            match = _MAIL_CODE.search(body)
            assert match is not None, "local verification mail contains no code"
            return match.group(1)
        assert time.monotonic() < deadline, "local verification mail not delivered"
        time.sleep(0.2)


def _requests(ledger_cls, path: Path, run_id: str, route: str, method: str) -> list:
    return [
        item for item in ledger_cls.from_path(path).for_run(run_id).requests()
        if item["request"]["route_template"] == route
        and item["request"]["method"] == method
    ]


def _run_case(
    sentinel: httpx.Client, mail: httpx.Client, admin_call,
    ledger_cls, ledger_path: Path, data_dir: Path, *,
    case: Literal["success", "decline", "wrong", "expired"],
) -> None:
    run_id = f"val-s03-foundry-{case}-{uuid.uuid4().hex[:12]}"
    faults = {
        "wrong": ["invalid_verification_code"],
        "expired": ["expired_verification_code"],
    }.get(case, [])
    baseline = _reset(admin_call, run_id, faults=faults)
    service_handle = f"val_s03_{run_id[-12:]}"
    recipe_id = uuid.uuid4().hex
    persona_id = None
    envelope_id = None
    email = f"bob-{run_id[-12:]}@sentinel-lab.test"
    try:
        mail.delete("/api/v1/messages").raise_for_status()
        person = _checked(sentinel, "POST", "/v1/foundry/personas", {
            "label": f"owned-s03-bob-{run_id[-12:]}",
            "email": email,
            "password": secrets.token_urlsafe(24),
            "first_name": "Bob", "last_name": "Research",
        })
        persona_id = person["persona_id"]
        _checked(sentinel, "POST", "/v1/foundry/recipes", {
            "recipe": _staged_recipe(service_handle, recipe_id),
        })
        envelope = _checked(sentinel, "POST", "/v1/foundry/envelopes", {
            "researcher_identity": "owned VAL S03 native acceptance",
            "target_handle": service_handle,
            "authorized_origins": [ORIGIN],
            "authorization_basis": f"owned local VAL S03 signup {run_id}",
            "allowed_workflows": [service_handle],
            "signup_persona_ids_by_origin": {ORIGIN: [persona_id]},
            "signup_recipe_ids_by_origin": {ORIGIN: recipe_id},
            "disclosure_attestation": True,
            "max_accounts_per_service": 1,
            "legal_posture": "synthetic owned local lab", "ttl_days": 1,
        })
        assert envelope["context"] == "approved"
        envelope_id = envelope["envelope_id"]
        started = _checked(sentinel, "POST", "/v1/foundry/signup", {
            "recipe_id": recipe_id, "persona_id": persona_id,
            "envelope_id": envelope_id,
        })

        deadline = time.monotonic() + 45
        while True:
            response = sentinel.get("/v1/foundry/challenges")
            response.raise_for_status()
            challenges = response.json()
            assert isinstance(challenges, list)
            matching = [c for c in challenges if c.get("persona_id") == persona_id]
            if matching:
                challenge = matching[0]
                break
            job = _checked(sentinel, "GET", "/v1/foundry/signup/" + started["job_id"])
            assert job["state"] in {"pending", "running"}, job
            assert time.monotonic() < deadline, "native email-code challenge did not appear"
            time.sleep(0.2)
        assert challenge["kind"] == "email_code"
        assert challenge["needs_value_for"] == "verification:email_code"
        assert challenge["context_url"] == ORIGIN + "/verify"
        assert _requests(ledger_cls, ledger_path, run_id, "/verify", "GET")
        assert _requests(ledger_cls, ledger_path, run_id, "/verify", "POST") == []
        pending_state = admin_call("GET", "/__lab_admin__/state")
        bob = next(p for p in pending_state["personas"] if p["persona"] == "bob")
        assert bob["exists"] is True and bob["verified"] is False
        assert pending_state["counts"]["users"] == baseline["counts"]["users"] + 1

        resolution = {"resolved": case != "decline"}
        if case != "decline":
            resolution["extracted_value"] = _mail_code(mail, email)
        _checked(
            sentinel, "POST",
            "/v1/foundry/challenges/" + challenge["challenge_id"] + "/resolve",
            resolution,
        )
        deadline = time.monotonic() + 45
        while True:
            job = _checked(sentinel, "GET", "/v1/foundry/signup/" + started["job_id"])
            if job["state"] not in {"pending", "running"}:
                break
            assert time.monotonic() < deadline, "native signup did not settle"
            time.sleep(0.2)
        expected_job = {
            "success": "completed", "decline": "aborted",
            "wrong": "failed", "expired": "failed",
        }[case]
        assert job["state"] == expected_job, job
        assert job["challenges_encountered"] == 1
        final_state = admin_call("GET", "/__lab_admin__/state")
        bob = next(p for p in final_state["personas"] if p["persona"] == "bob")
        assert bob["verified"] is (case == "success")
        posts = _requests(ledger_cls, ledger_path, run_id, "/verify", "POST")
        assert len(posts) == (0 if case == "decline" else 1)
        if case != "decline":
            assert posts[0]["request"]["status"] == (303 if case == "success" else 422)
        if case == "success":
            assert isinstance(job["native_session_id"], str)
        assert _requests(ledger_cls, ledger_path, run_id, "/verify/link", "GET") == []
    finally:
        reset = _reset(admin_call, run_id + "-cleanup")
        assert reset["counts"]["users"] == baseline["counts"]["users"]
        mail.delete("/api/v1/messages").raise_for_status()
        delete_recipe(recipe_id)
        if envelope_id is not None:
            (data_dir / "authorizations" / f"envelope-{envelope_id}.json").unlink(missing_ok=True)
        if persona_id is not None:
            assert PersonaVault().remove_persona(persona_id)


@pytest.mark.skipif(
    not RUN_NATIVE,
    reason="set SENTINEL_RUN_NATIVE_VAL_S03_CODE=1 for owned native S03 code handoff",
)
def test_native_val_s03_foundry_email_code_outcomes():
    admin_call, lab_env = _labkit()
    sys.path.insert(0, str(lab_env.scenarios_dir.parent))
    ledger_cls = importlib.import_module("labkit.ledger").Ledger
    data_dir = Path(os.environ["SENTINEL_DATA_DIR"])
    assert data_dir.is_dir()
    token = get_config().security.api_token
    base_url = os.environ.get("SENTINEL_VAL_NATIVE_API_URL", "http://127.0.0.1:8768")
    with (
        httpx.Client(
            base_url=base_url, headers={"Authorization": f"Bearer {token}"},
            timeout=90, trust_env=False, follow_redirects=False,
        ) as sentinel,
        httpx.Client(base_url=lab_env.mail_url, timeout=10, trust_env=False) as mail,
    ):
        assert _checked(sentinel, "GET", "/v1/health")["status"] == "ready"
        for case in ("success", "decline", "wrong", "expired"):
            _run_case(
                sentinel, mail, admin_call, ledger_cls, lab_env.ledger_path,
                data_dir, case=case,
            )
