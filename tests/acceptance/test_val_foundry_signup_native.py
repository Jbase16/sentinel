"""Opt-in proof that Foundry creates two owned VAL accounts in native windows.

The same parameterized recipe signs up two fresh synthetic personas. The lab's
local mail sink supplies verification links; two retained native windows then
read their own account settings. The test resets the owned target and removes
its temporary vault credentials before returning.
"""

from __future__ import annotations

import importlib
import json
import os
import re
import secrets
import ssl
import sys
import time
import uuid
from pathlib import Path
from urllib.parse import urlsplit

import httpx
import pytest

from core.base.config import get_config
from core.foundry.recipe_store import delete_recipe
from core.foundry.vault import PersonaVault


ORIGIN = "https://app.sentinel-lab.test:8443"
RUN_NATIVE = os.environ.get("SENTINEL_RUN_NATIVE_VAL_SIGNUP") == "1"
_VERIFY_LINK = re.compile(
    r"https://app\.sentinel-lab\.test:8443/verify/link\?token=[A-Za-z0-9_-]+"
)


def _labkit():
    override = os.environ.get("SENTINEL_VAL_REPO")
    if override:
        root = Path(override).resolve()
    else:
        sentinel_root = next(
            (parent for parent in Path(__file__).resolve().parents
             if parent.name == "sentinelforge"),
            None,
        )
        assert sentinel_root is not None
        root = sentinel_root.parent / "sentinel-visual-acceptance-lab"
    assert (root / "compose.yml").is_file(), "owned VAL repository unavailable"
    sys.path.insert(0, str(root))
    admin_call = importlib.import_module("labkit.cli").admin_call
    lab_env = importlib.import_module("labkit.labenv").load()
    assert lab_env.ca_cert.is_file(), "owned VAL CA unavailable"
    return admin_call, lab_env


def _checked(client: httpx.Client, method: str, path: str, body: dict | None = None) -> dict:
    response = client.request(method, path, json=body)
    response.raise_for_status()
    value = response.json()
    assert isinstance(value, dict)
    return value


def _reset(admin_call, run_id: str) -> dict:
    result = admin_call("POST", "/__lab_admin__/reset", {
        "scenario_id": "s01", "scenario_version": "1.0.0",
        "twin": "not_applicable", "seed_name": "default",
        "rng_seed": 20261203, "deterministic_ids": False,
        "visual_variant": "classic", "faults": [],
        "run_id": run_id, "rotate_ledger": True,
    })
    assert result["runtime"]["scenario_id"] == "s01"
    assert result["counts"]["users"] == 3
    return result


def _recipe(service_handle: str, recipe_id: str) -> dict:
    def fill(label: str, field: str, binding: str, semantic: str) -> dict:
        return {
            "kind": "fill", "label": label,
            "selector": {"by": "css", "value": f"#fld-{field}"},
            "value_binding": binding, "semantic_key": semantic,
        }

    return {
        "recipe_id": recipe_id,
        "service_handle": service_handle,
        "name": "Owned VAL classic signup",
        "origin": ORIGIN,
        "version": 1,
        "required_persona_fields": ["email", "full_name", "password"],
        "source": "hand-written",
        "notes": "Synthetic accounts on the owned VAL only",
        "visual_variant": "classic",
        "provenance": {"acceptance_gate": "val_foundry_signup_native"},
        "secret_audit": {"status": "pass"},
        "steps": [
            {"kind": "navigate", "label": "Open owned signup", "url": ORIGIN + "/signup/classic"},
            fill("Work email", "email", "persona:email", "email"),
            fill("Full name", "display_name", "persona:full_name", "display_name"),
            fill("Username", "username", "generated:username", "username"),
            fill("Password", "password", "persona:password", "password"),
            fill("Confirm password", "password_confirm", "persona:password", "password_confirm"),
            {
                "kind": "click", "label": "Accept owned lab terms",
                "selector": {"by": "css", "value": "#fld-accept_terms"},
                "semantic_key": "accept_terms",
            },
            {
                "kind": "click", "label": "Create account",
                "selector": {"by": "css", "value": 'form[action="/signup/classic"] button[type="submit"]'},
            },
            {
                "kind": "wait_for", "label": "Verification form",
                "selector": {"by": "css", "value": "#fld-code"},
                "timeout_s": 20.0,
            },
        ],
    }


def _message_link(mail: httpx.Client, email: str) -> str:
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
            text = detail.get("Text")
            assert isinstance(text, str)
            match = _VERIFY_LINK.search(text)
            assert match is not None, "local verification link unavailable"
            link = match.group(0)
            parts = urlsplit(link)
            assert parts.scheme == "https" and parts.netloc == "app.sentinel-lab.test:8443"
            assert parts.path == "/verify/link" and parts.query.startswith("token=")
            return link
        assert time.monotonic() < deadline, "local verification mail not delivered"
        time.sleep(0.2)


def _native_settings(client: httpx.Client, persona_id: str, email: str, other_email: str) -> None:
    started = _checked(client, "POST", "/v1/driver/start_capture", {
        "url": ORIGIN + "/settings", "persona_id": persona_id,
    })
    capture_path = Path(started["capture_file"]).resolve()
    capture_root = (Path(os.environ["SENTINEL_DATA_DIR"]) / "captures").resolve()
    assert capture_path.is_relative_to(capture_root)
    try:
        stopped = _checked(client, "POST", "/v1/driver/stop_capture", {})
        assert stopped["records"] >= 1
        records = [json.loads(line) for line in capture_path.read_text().splitlines() if line]
        own = [
            item for item in records
            if item.get("url") == ORIGIN + "/settings"
            and item.get("method") == "GET"
            and item.get("persona_id") == persona_id
            and item.get("response_status") == 200
            and not item.get("response_truncated")
        ]
        assert len(own) == 1, "native account settings response unavailable"
        body = own[0].get("response_body")
        assert isinstance(body, str) and email in body and other_email not in body
    finally:
        capture_path.unlink(missing_ok=True)


@pytest.mark.skipif(
    not RUN_NATIVE,
    reason="set SENTINEL_RUN_NATIVE_VAL_SIGNUP=1 for owned native VAL signup",
)
def test_foundry_creates_two_distinct_native_val_accounts_and_cleans_up():
    admin_call, lab_env = _labkit()
    data_dir = Path(os.environ["SENTINEL_DATA_DIR"])
    assert data_dir.is_dir(), "set SENTINEL_DATA_DIR to the local backend directory"
    run_id = uuid.uuid4().hex
    service_handle = f"val_signup_{run_id[:12]}"
    recipe_id = uuid.uuid4().hex
    personas: dict[str, dict] = {}
    envelope_id: str | None = None
    tls_context = ssl.create_default_context(cafile=str(lab_env.ca_cert))
    token = get_config().security.api_token
    assert token, "local Sentinel API token unavailable"
    backend_url = os.environ.get("SENTINEL_VAL_NATIVE_API_URL", "http://127.0.0.1:8766")
    initial = _reset(admin_call, run_id)
    with (
        httpx.Client(
            base_url=backend_url,
            headers={"Authorization": f"Bearer {token}"},
            timeout=90, trust_env=False, follow_redirects=False,
        ) as sentinel,
        httpx.Client(
            base_url=lab_env.mail_url, timeout=10, trust_env=False,
        ) as mail,
        httpx.Client(
            base_url=ORIGIN, verify=tls_context, trust_env=False,
            timeout=20, follow_redirects=False,
        ) as target,
    ):
        try:
            assert _checked(sentinel, "GET", "/v1/health")["status"] == "ready"
            purged = mail.delete("/api/v1/messages")
            purged.raise_for_status()
            for role in ("alice", "bob"):
                email = f"{role}-{run_id[:12]}@sentinel-lab.test"
                password = secrets.token_urlsafe(24)
                person = _checked(sentinel, "POST", "/v1/foundry/personas", {
                    "label": f"owned-val-signup-{role}-{run_id[:12]}",
                    "email": email, "password": password,
                    "first_name": role.title(), "last_name": "Research",
                })
                assert person["has_password"] is True
                personas[role] = {
                    "persona_id": person["persona_id"],
                    "email": email, "password": password,
                }
            assert personas["alice"]["persona_id"] != personas["bob"]["persona_id"]
            _checked(sentinel, "POST", "/v1/foundry/recipes", {
                "recipe": _recipe(service_handle, recipe_id),
            })
            envelope = _checked(sentinel, "POST", "/v1/foundry/envelopes", {
                "researcher_identity": "owned VAL Foundry signup acceptance",
                "target_handle": service_handle,
                "authorized_origins": [ORIGIN],
                "authorization_basis": f"owned local VAL signup {run_id}",
                "allowed_workflows": [service_handle],
                "signup_persona_ids_by_origin": {
                    ORIGIN: [personas["alice"]["persona_id"], personas["bob"]["persona_id"]],
                },
                "signup_recipe_ids_by_origin": {ORIGIN: recipe_id},
                "disclosure_attestation": True,
                "max_accounts_per_service": 2,
                "legal_posture": "synthetic owned local lab",
                "ttl_days": 1,
            })
            assert envelope["context"] == "approved"
            envelope_id = envelope["envelope_id"]
            refused = sentinel.post("/v1/foundry/signup", json={
                "recipe_id": recipe_id,
                "persona_id": personas["alice"]["persona_id"],
                "envelope_id": "0" * 32,
            })
            assert refused.status_code == 403
            assert admin_call("GET", "/__lab_admin__/cleanup")["lab_owned_counts"]["users"] == initial["counts"]["users"]

            sessions: dict[str, str] = {}
            for role in ("alice", "bob"):
                started = _checked(sentinel, "POST", "/v1/foundry/signup", {
                    "recipe_id": recipe_id,
                    "persona_id": personas[role]["persona_id"],
                    "envelope_id": envelope_id,
                })
                deadline = time.monotonic() + 65
                while True:
                    job = _checked(sentinel, "GET", "/v1/foundry/signup/" + started["job_id"])
                    if job["state"] not in {"pending", "running"}:
                        break
                    assert time.monotonic() < deadline, "native signup did not finish"
                    time.sleep(0.25)
                assert job["state"] == "completed", "native signup was not completed"
                assert job["envelope_id"] == envelope_id
                assert job["persona_id"] == personas[role]["persona_id"]
                assert job["steps_executed"] == len(_recipe(service_handle, recipe_id)["steps"])
                assert isinstance(job["native_session_id"], str)
                sessions[role] = job["native_session_id"]
                audit_response = sentinel.get(
                    "/v1/foundry/personas/" + personas[role]["persona_id"] + "/audit"
                )
                audit_response.raise_for_status()
                audit = audit_response.json()
                assert isinstance(audit, list) and any(
                    item.get("outcome") == "success" for item in audit
                )
            assert sessions["alice"] != sessions["bob"]
            assert admin_call("GET", "/__lab_admin__/cleanup")["lab_owned_counts"]["users"] == initial["counts"]["users"] + 2

            for role in ("alice", "bob"):
                link = _message_link(mail, personas[role]["email"])
                verified = target.get(link)
                assert verified.status_code == 200 and "confirmed" in verified.text.lower()
                with httpx.Client(
                    base_url=ORIGIN, verify=tls_context, trust_env=False,
                    timeout=20, follow_redirects=False,
                    headers={"Origin": ORIGIN},
                ) as person_client:
                    login = person_client.post("/login", data={
                        "email": personas[role]["email"],
                        "password": personas[role]["password"],
                    })
                    assert login.status_code == 303
                    settings = person_client.get("/settings")
                    assert settings.status_code == 200
                    assert personas[role]["email"] in settings.text
            _native_settings(
                sentinel, personas["alice"]["persona_id"],
                personas["alice"]["email"], personas["bob"]["email"],
            )
            _native_settings(
                sentinel, personas["bob"]["persona_id"],
                personas["bob"]["email"], personas["alice"]["email"],
            )
        finally:
            reset = _reset(admin_call, run_id + "-cleanup")
            assert reset["counts"]["users"] == initial["counts"]["users"]
            assert admin_call("GET", "/__lab_admin__/cleanup")["terminal_state"] == "clean"
            mail.delete("/api/v1/messages").raise_for_status()
            delete_recipe(recipe_id)
            if envelope_id is not None:
                (data_dir / "authorizations" / f"envelope-{envelope_id}.json").unlink(missing_ok=True)
            vault = PersonaVault()
            for persona in personas.values():
                assert vault.remove_persona(persona["persona_id"])
