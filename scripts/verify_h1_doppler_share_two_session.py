#!/usr/bin/env python3
"""Recheck one retained Doppler Share two-session result without target traffic.

This verifier recomputes the owned-canary and replay classification from the
private responses. Response files do not retain request cookies, so this does
not independently verify the two wire sessions or grant finding authority.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import sys
from typing import Any, Mapping

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core.behavior.doppler_share_private_store import (  # noqa: E402
    DopplerPrivateResponseStore,
    DopplerPrivateShareStore,
)
from core.behavior.normalize import stable_hash  # noqa: E402
from core.behavior.receipts import BehavioralReceiptStore  # noqa: E402
from core.server.routers import h1_doppler_share_discovery as discovery  # noqa: E402
from core.server.routers import h1_doppler_share_effect as effect  # noqa: E402
from core.server.routers import h1_doppler_share_trial as trial  # noqa: E402


class ShareVerificationDenied(ValueError):
    """The retained evidence does not support the claimed result."""


def _require(condition: bool) -> None:
    if not condition:
        raise ShareVerificationDenied("share_evidence_unverified")


def _json_result(body: bytes) -> dict[str, Any]:
    try:
        return effect._response_json(body)
    except effect.DopplerEffectDenied as exc:
        raise ShareVerificationDenied("share_evidence_unverified") from exc


def verify_two_session(data_dir: Path, capture_ref: str) -> dict[str, Any]:
    """Return only redacted status, references, and body hashes on full match."""

    _require(data_dir.is_absolute() and data_dir.is_dir())
    receipts = BehavioralReceiptStore(data_dir / "behavioral_receipts")
    create = receipts.load(trial._CREATE_FINGERPRINT_V3)
    _require(create is not None and create.state == "completed")
    create_outcome = create.outcome
    _require(isinstance(create_outcome, Mapping))
    _require(
        create_outcome.get("kind") == "h1_doppler_share_trial_create"
        and create_outcome.get("status") == "created_link_observed"
        and create_outcome.get("reviewed_trial_ref") == trial._PROFILE_REF_V3
        and create_outcome.get("target_ref") == trial._TARGET_REF
        and create_outcome.get("reviewed_form_ref") == discovery._FORM_REF
        and create_outcome.get("private_capture_ref") == capture_ref
        and create_outcome.get("one_view_requested") is True
        and create_outcome.get("one_day_requested") is True
        and create_outcome.get("finding_authority") is False
        and create_outcome.get("promotion_authority") is False
    )
    capture = DopplerPrivateShareStore(
        data_dir / "h1_doppler_private_shares",
    ).load(capture_ref)
    target_context = stable_hash("behavioral_receipt_target", trial.ORIGIN)
    anonymous_context = stable_hash("behavioral_receipt_persona", "anonymous")
    _require(
        capture.receipt_id == create.receipt_id
        and capture.reviewed_form_ref == discovery._FORM_REF
        and capture.h1_review_ref == create_outcome.get("h1_review_ref")
        and effect._SHARE_PATH.fullmatch(capture.link.path) is not None
        and create.context.target_ref == target_context
        and create.context.envelope_ref == stable_hash(
            "behavioral_receipt_envelope", capture.envelope_id,
        )
        and create.context.source_persona_ref == anonymous_context
        and create.context.peer_persona_ref == anonymous_context
    )

    observed = receipts.load(effect._two_session_fingerprint(capture_ref))
    _require(observed is not None and observed.state == "completed")
    outcome = observed.outcome
    _require(isinstance(outcome, Mapping))
    _require(
        outcome.get("kind") == "h1_doppler_share_two_session_effect"
        and outcome.get("reviewed_effect_ref") == effect._TWO_SESSION_REF
        and outcome.get("target_ref") == trial._TARGET_REF
        and outcome.get("source_capture_ref") == capture_ref
        and outcome.get("source_create_ref") == trial._PROFILE_REF_V3
        and outcome.get("h1_review_ref") == capture.h1_review_ref
        and outcome.get("application_request_count") == 4
        and outcome.get("cleanup_verified") is False
        and outcome.get("finding_authority") is False
        and outcome.get("promotion_authority") is False
        and observed.context.target_ref == target_context
        and observed.context.source_persona_ref == anonymous_context
        and observed.context.peer_persona_ref == anonymous_context
    )
    response_refs = {
        stage: outcome.get(f"private_{stage}_ref")
        for stage in (
            "page_a", "page_b", "first_response", "replay_response",
        )
    }
    _require(
        all(isinstance(ref, str) for ref in response_refs.values())
        and len(set(response_refs.values())) == 4
    )
    response_store = DopplerPrivateResponseStore(
        data_dir / "h1_doppler_private_responses",
    )
    responses = {
        stage: response_store.load_response(ref)
        for stage, ref in response_refs.items()
    }
    envelope_ref = observed.context.envelope_ref
    for response in responses.values():
        _require(
            response.receipt_id == observed.receipt_id
            and stable_hash("behavioral_receipt_envelope", response.envelope_id)
            == envelope_ref
            and response.reviewed_form_ref == discovery._FORM_REF
            and response.h1_review_ref == capture.h1_review_ref
        )

    page_refs: list[str] = []
    csrf_values: list[str] = []
    for stage in ("page_a", "page_b"):
        response = responses[stage]
        _require(
            response.status == 200
            and "text/html" in response.headers.get("content-type", "").lower()
        )
        try:
            csrf, page_ref = effect._parse_receive_page(response.body, capture.link)
        except effect.DopplerEffectDenied as exc:
            raise ShareVerificationDenied("share_evidence_unverified") from exc
        csrf_values.append(csrf)
        page_refs.append(page_ref)
    _require(
        csrf_values[0] != csrf_values[1]
        and page_refs[0] == page_refs[1] == outcome.get("page_contract_ref")
    )

    first = responses["first_response"]
    _require(
        first.status == 200
        and discovery._json_response_media_type(first.headers)
    )
    first_value = _json_result(first.body)
    _require(
        first_value.get("success") is True
        and effect._owned_canary(first_value, capture.payload)
        and first_value.get("views_left") == effect._FIRST_EXHAUSTED
    )

    replay = responses["replay_response"]
    replay_owned = False
    replay_denied = False
    if discovery._json_response_media_type(replay.headers):
        try:
            replay_value = effect._response_json(replay.body)
        except effect.DopplerEffectDenied:
            replay_value = {}
        replay_owned = bool(
            replay.status == 200
            and replay_value.get("success") is True
            and effect._owned_canary(replay_value, capture.payload)
        )
        replay_denied = effect._replay_denial(replay_value, replay.status)
    if not replay_owned and not replay_denied:
        replay_denied = effect._html_expired_denial(
            replay.status, replay.headers, replay.body,
        )
    status = (
        "replay_effect_observed" if replay_owned
        else "replay_denied_observed" if replay_denied
        else "replay_inconclusive"
    )
    _require(
        outcome.get("status") == status
        and outcome.get("first_owned_canary_verified") is True
        and outcome.get("replay_owned_canary_verified") is replay_owned
        and outcome.get("replay_denial_observed") is replay_denied
    )
    return {
        "schema_version": 1,
        "kind": "h1_doppler_share_two_session_offline_verification",
        "verification_scope": "retained_content_and_receipt_bindings",
        "status": status,
        "source_create_receipt_id": create.receipt_id,
        "effect_receipt_id": observed.receipt_id,
        "private_capture_ref": capture_ref,
        "response_refs": response_refs,
        "response_sha256": {
            stage: hashlib.sha256(response.body).hexdigest()
            for stage, response in responses.items()
        },
        "first_owned_canary_verified": True,
        "replay_owned_canary_verified": replay_owned,
        "replay_denial_observed": replay_denied,
        "wire_session_binding_independently_verified": False,
        "request_order_independently_verified": False,
        "cleanup_verified": False,
        "finding_authority": False,
        "promotion_authority": False,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--capture-ref", required=True)
    args = parser.parse_args()
    data_dir = os.environ.get("SENTINEL_DATA_DIR")
    if not data_dir:
        print(json.dumps({"verified": False, "reason": "evidence_unavailable"}))
        return 1
    try:
        result = verify_two_session(Path(data_dir), args.capture_ref)
    except Exception:
        print(json.dumps({"verified": False, "reason": "evidence_unverified"}))
        return 1
    print(json.dumps({"verified": True, **result}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
