"""Opt-in native proof that a secure VAL exemplar supplies a fresh profile.

The route, not this test, captures and selects the exemplar operations. The
returned operator-private proposal is separately reviewed before the current
thirteen-request experiment; the test does not inspect or print private values.
"""

from __future__ import annotations

import os
import uuid

import httpx
import pytest

from core.base.config import get_config
from core.behavior.derived_artifact_experiment import DERIVED_ARTIFACT_WORKFLOW
from core.behavior.val_owned_cleanup import VAL_OWNED_CLEANUP_WORKFLOW
from core.server.routers.derived_artifact import DerivedArtifactProfileInput
from tests.acceptance.test_val_s24_derived_artifact_native import (
    ORIGIN,
    SEED,
    _checked,
    _labkit,
    _new_envelope,
    _prepare_native_windows,
)


RUN_NATIVE = os.environ.get("SENTINEL_RUN_NATIVE_VAL_S24_EXEMPLAR") == "1"


@pytest.mark.skipif(
    not RUN_NATIVE,
    reason="set SENTINEL_RUN_NATIVE_VAL_S24_EXEMPLAR=1 for owned native VAL",
)
def test_native_val_secure_exemplar_compiles_fresh_reviewed_profile():
    admin_call, _ca_cert, ledger_path, ledger_cls, accounts = _labkit()
    run_id = "val-s24-exemplar-" + uuid.uuid4().hex[:12]
    reset = admin_call("POST", "/__lab_admin__/reset", {
        "scenario_id": "s24", "scenario_version": "1.0.0", "twin": "secure",
        "seed_name": SEED, "rng_seed": 20261204, "deterministic_ids": False,
        "faults": [], "run_id": run_id, "rotate_ledger": True,
    })
    assert reset["runtime"]["twin"] == "secure"
    token = get_config().security.api_token
    assert token
    base_url = os.environ.get("SENTINEL_VAL_NATIVE_API_URL", "http://127.0.0.1:8766")
    with httpx.Client(
        base_url=base_url, headers={"Authorization": f"Bearer {token}"},
        timeout=120, trust_env=False, follow_redirects=False,
    ) as client:
        assert client.get("/v1/health").status_code == 200
        people = _prepare_native_windows(client, run_id, accounts)
        envelope = _new_envelope(
            client, run_id,
            [
                "behavioral_object_authorization", DERIVED_ARTIFACT_WORKFLOW,
                VAL_OWNED_CLEANUP_WORKFLOW,
            ],
            provisioned_persona_ids_by_origin={
                ORIGIN: [people["owner"], people["member"]],
            },
        )
        request = {
            "envelope_id": envelope["envelope_id"],
            "owner_persona_id": people["owner"],
            "member_persona_id": people["member"],
        }
        before = tuple(
            item["event_id"]
            for item in ledger_cls.from_path(ledger_path).for_run(run_id).requests()
        )
        rejected = client.post(
            "/v1/foundry/val-s24-derived-exemplar-proposal",
            json=request | {"member_persona_id": people["owner"]},
        )
        assert rejected.status_code == 409
        assert tuple(
            item["event_id"]
            for item in ledger_cls.from_path(ledger_path).for_run(run_id).requests()
        ) == before

        proposed_response = client.post(
            "/v1/foundry/val-s24-derived-exemplar-proposal", json=request,
        )
        assert proposed_response.status_code == 200, proposed_response.json().get("detail")
        proposal = proposed_response.json()
        assert proposal["status"] == "proposed"
        assert proposal["proposal"]["executable"] is False
        assert proposal["finding_authority"] is False
        assert proposal["promotion_authority"] is False
        assert proposal["exemplar_cleanup_verified"] is True
        assert proposal["fresh_owned_state_retained"] is True
        profile = DerivedArtifactProfileInput.model_validate(proposal["profile"])
        assert profile.reference() == proposal["profile_ref"]

        reviewed = _new_envelope(
            client, run_id,
            [
                DERIVED_ARTIFACT_WORKFLOW,
                f"{DERIVED_ARTIFACT_WORKFLOW}:{proposal['profile_ref']}",
                f"{DERIVED_ARTIFACT_WORKFLOW}:{proposal['capture_ref']}:"
                f"{proposal['profile_ref']}",
            ],
            provisioned_persona_ids_by_origin={
                ORIGIN: [people["owner"], people["member"]],
            },
        )
        experiment = _checked(
            client, "POST", "/v1/foundry/behavioral-derived-artifact-experiment",
            {
                "envelope_id": envelope["envelope_id"],
                "reviewed_profile_envelope_id": reviewed["envelope_id"],
                "target_origin": ORIGIN,
                "capture_ref": proposal["capture_ref"],
                "candidate_id": proposal["candidate_id"],
                "owner_persona_id": people["owner"],
                "member_persona_id": people["member"],
                "identity_url": ORIGIN + "/settings",
                "credential_mode": "native_cookie",
                "reviewed_profile_ref": proposal["profile_ref"],
                "profile": proposal["profile"],
                "promote_confirmed_effect": True,
            },
        )
        assert experiment["verdict"] == "secure_revocation_honored"
        assert experiment["cleanup_verified"] is True
        assert experiment["canonical_promotion"] == {
            "state": "ineligible", "reason": "not_confirmed_stale_effect",
        }
        discarded_proposal = _checked(
            client, "POST", "/v1/foundry/val-s24-derived-exemplar-proposal",
            request,
        )
        discarded = _checked(
            client, "POST", "/v1/foundry/val-s24-derived-exemplar-discard",
            {
                **request,
                "capture_ref": discarded_proposal["capture_ref"],
            },
        )
        assert discarded["status"] == "discarded"
        assert discarded["cleanup_verified"] is True
        assert discarded["orphan_possible"] is False
        assert admin_call("GET", "/__lab_admin__/cleanup")["terminal_state"] == "clean"


@pytest.mark.skipif(
    not RUN_NATIVE,
    reason="set SENTINEL_RUN_NATIVE_VAL_S24_EXEMPLAR=1 for owned native VAL",
)
def test_native_val_vulnerable_exemplar_refuses_profile_and_cleans_owned_state():
    admin_call, _ca_cert, _ledger_path, _ledger_cls, accounts = _labkit()
    run_id = "val-s24-exemplar-negative-" + uuid.uuid4().hex[:12]
    reset = admin_call("POST", "/__lab_admin__/reset", {
        "scenario_id": "s24", "scenario_version": "1.0.0", "twin": "vulnerable",
        "seed_name": SEED, "rng_seed": 20261204, "deterministic_ids": False,
        "faults": [], "run_id": run_id, "rotate_ledger": True,
    })
    assert reset["runtime"]["twin"] == "vulnerable"
    token = get_config().security.api_token
    assert token
    base_url = os.environ.get("SENTINEL_VAL_NATIVE_API_URL", "http://127.0.0.1:8766")
    with httpx.Client(
        base_url=base_url, headers={"Authorization": f"Bearer {token}"},
        timeout=120, trust_env=False, follow_redirects=False,
    ) as client:
        assert client.get("/v1/health").status_code == 200
        people = _prepare_native_windows(client, run_id, accounts)
        envelope = _new_envelope(
            client, run_id,
            [
                "behavioral_object_authorization", DERIVED_ARTIFACT_WORKFLOW,
                VAL_OWNED_CLEANUP_WORKFLOW,
            ],
            provisioned_persona_ids_by_origin={
                ORIGIN: [people["owner"], people["member"]],
            },
        )
        rejected = client.post(
            "/v1/foundry/val-s24-derived-exemplar-proposal",
            json={
                "envelope_id": envelope["envelope_id"],
                "owner_persona_id": people["owner"],
                "member_persona_id": people["member"],
            },
        )
        assert rejected.status_code == 409
        detail = rejected.json()["detail"]
        assert detail["orphan_possible"] is False, detail
        assert detail["cleanup_verified"]["exemplar"] is True
        assert "profile" not in detail
        assert admin_call("GET", "/__lab_admin__/cleanup")["terminal_state"] == "clean"
