"""Opt-in owned VAL S25 native exemplar-to-reviewed-one-use acceptance.

The experiment profile is obtained only from Sentinel's server-retained native
captures. Lab administration is used solely to reset and independently check
the terminal owned state.
"""

from __future__ import annotations

import os
import uuid

import httpx
import pytest

from core.base.config import get_config
from core.behavior.derived_artifact_one_use import ONE_USE_ARTIFACT_WORKFLOW
from core.behavior.val_owned_cleanup import VAL_OWNED_CLEANUP_WORKFLOW
from core.server.routers.derived_artifact_one_use import OneUseArtifactProfileInput
from tests.acceptance.test_val_s24_derived_artifact_native import (
    _labkit, _prepare_native_windows,
)
from tests.acceptance.test_val_s25_one_time_capture_native import (
    ORIGIN, SEED, _product_client, _retire_outstanding,
)
from tests.acceptance.test_val_s25_one_time_experiment_native import _envelope


RUN_NATIVE = os.environ.get("SENTINEL_RUN_NATIVE_VAL_S25_EXEMPLAR") == "1"
PROPOSAL_ROUTE = "/v1/foundry/val-s25-one-use-exemplar-proposal"
DISCARD_ROUTE = "/v1/foundry/val-s25-one-use-exemplar-discard"
EXPERIMENT_ROUTE = "/v1/foundry/behavioral-derived-artifact-one-use"


def _reset(admin_call, twin: str) -> str:
    run_id = f"val-s25-exemplar-{twin}-{uuid.uuid4().hex[:12]}"
    reset = admin_call("POST", "/__lab_admin__/reset", {
        "scenario_id": "s25", "scenario_version": "1.0.0", "twin": twin,
        "seed_name": SEED, "rng_seed": 20261204,
        "deterministic_ids": False, "faults": [], "run_id": run_id,
        "rotate_ledger": True,
    })
    assert reset["runtime"]["scenario_id"] == "s25"
    return run_id


@pytest.mark.skipif(
    not RUN_NATIVE,
    reason="set SENTINEL_RUN_NATIVE_VAL_S25_EXEMPLAR=1 for owned native VAL",
)
def test_native_val_s25_secure_exemplar_generates_fresh_reviewed_profile() -> None:
    admin_call, ca_cert, _, _, accounts = _labkit()
    token = get_config().security.api_token
    assert token, "local Sentinel API token unavailable"
    base_url = os.environ.get("SENTINEL_VAL_NATIVE_API_URL", "http://127.0.0.1:8767")
    with httpx.Client(
        base_url=base_url, headers={"Authorization": f"Bearer {token}"},
        timeout=90, trust_env=False, follow_redirects=False,
    ) as client:
        health = client.get("/v1/health")
        assert health.status_code == 200 and health.json()["status"] == "ready"
        for twin in ("secure", "vulnerable"):
            run_id = _reset(admin_call, twin)
            people = _prepare_native_windows(client, run_id, accounts)
            envelope = _envelope(client, run_id, people, [
                "behavioral_object_authorization", ONE_USE_ARTIFACT_WORKFLOW,
                VAL_OWNED_CLEANUP_WORKFLOW,
            ])
            owner = _product_client(ca_cert, accounts["alice"])
            try:
                proposed = client.post(PROPOSAL_ROUTE, json={
                    "envelope_id": envelope["envelope_id"],
                    "owner_persona_id": people["owner"],
                    "member_persona_id": people["member"],
                })
                if twin == "vulnerable":
                    assert proposed.status_code == 409, proposed.text
                    detail = proposed.json()["detail"]
                    assert detail["reason"].startswith("one_use_exemplar_")
                    assert detail["orphan_possible"] is False
                    assert all(detail["cleanup_verified"].values())
                    assert "profile" not in proposed.json()
                else:
                    assert proposed.status_code == 200, proposed.json().get("detail", {}).get("reason")
                    assert proposed.headers["cache-control"] == "no-store"
                    result = proposed.json()
                    assert result["status"] == "proposed"
                    assert result["executable"] is False
                    assert result["finding_authority"] is False
                    assert result["promotion_authority"] is False
                    assert result["exemplar_cleanup_verified"] is True
                    profile = OneUseArtifactProfileInput.model_validate(result["profile"])
                    assert profile.reference() == result["profile_ref"]
                    summary = str(result["proposal"])
                    for private in (
                        profile.marker, profile.member_handle,
                        profile.wrong_artifact.url,
                        profile.owner_control_a.url,
                        accounts["alice"]["email"],
                        accounts["bob"]["email"],
                    ):
                        assert private not in summary
                    reviewed = _envelope(client, run_id, people, [
                        ONE_USE_ARTIFACT_WORKFLOW,
                        f"{ONE_USE_ARTIFACT_WORKFLOW}:{result['profile_ref']}",
                        f"{ONE_USE_ARTIFACT_WORKFLOW}:{result['capture_ref']}:{result['profile_ref']}",
                    ])
                    experiment = client.post(EXPERIMENT_ROUTE, json={
                        "envelope_id": envelope["envelope_id"],
                        "target_origin": ORIGIN,
                        "capture_ref": result["capture_ref"],
                        "candidate_id": result["candidate_id"],
                        "owner_persona_id": people["owner"],
                        "member_persona_id": people["member"],
                        "identity_url": ORIGIN + "/settings",
                        "credential_mode": "native_cookie",
                        "reviewed_profile_ref": result["profile_ref"],
                        "reviewed_profile_envelope_id": reviewed["envelope_id"],
                        "profile": profile.model_dump(mode="json"),
                        "promote_confirmed_effect": True,
                    })
                    assert experiment.status_code == 200
                    evidence = experiment.json()
                    assert evidence["verdict"] == "secure_one_use_honored"
                    assert evidence["receipt_state"] == "completed"
                    assert evidence["cleanup_verified"] is True
                    assert evidence["replay_denied"] is True
                    assert evidence["replay_effect_observed"] is False
                    assert evidence["canonical_promotion"] == {
                        "state": "ineligible", "reason": "one_use_replay_not_confirmed",
                    }
                    pending = client.post(PROPOSAL_ROUTE, json={
                        "envelope_id": envelope["envelope_id"],
                        "owner_persona_id": people["owner"],
                        "member_persona_id": people["member"],
                    })
                    assert pending.status_code == 200, pending.json().get("detail", {}).get("reason")
                    discarded = client.post(DISCARD_ROUTE, json={
                        "envelope_id": envelope["envelope_id"],
                        "owner_persona_id": people["owner"],
                        "member_persona_id": people["member"],
                        "capture_ref": pending.json()["capture_ref"],
                    })
                    assert discarded.status_code == 200, discarded.json().get("detail", {}).get("reason")
                    assert discarded.json()["status"] == "discarded"
                    assert discarded.json()["cleanup_verified"] is True
                    repeated = client.post(DISCARD_ROUTE, json={
                        "envelope_id": envelope["envelope_id"],
                        "owner_persona_id": people["owner"],
                        "member_persona_id": people["member"],
                        "capture_ref": pending.json()["capture_ref"],
                    })
                    assert repeated.status_code == 409
                cleanup = admin_call("GET", "/__lab_admin__/cleanup")
                assert cleanup["terminal_state"] == "clean"
                assert cleanup["outstanding"] == []
            finally:
                try:
                    _retire_outstanding(admin_call, owner)
                finally:
                    owner.close()
