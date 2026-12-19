#!/usr/bin/env python3
"""Recompute one Doppler Share paired-read result from retained private evidence.

The diagnostics retain responses, not wire Cookie headers, request order, or
server timing. Pass --scan-id for an isolated URL-scan attempt. This verifier
makes no independent session or overlap claim.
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
    DopplerPrivateStoreError,
)
from core.behavior.normalize import stable_hash  # noqa: E402
from core.behavior.receipts import BehavioralReceiptStore, ReceiptStoreError  # noqa: E402
from core.server.routers import h1_doppler_share_discovery as discovery  # noqa: E402
from core.server.routers import h1_doppler_share_effect as effect  # noqa: E402
from core.server.routers import h1_doppler_share_trial as trial  # noqa: E402


class ShareRaceVerificationDenied(ValueError):
    """The retained response and receipt bindings do not support this claim."""


def _require(condition: bool) -> None:
    if not condition:
        raise ShareRaceVerificationDenied("share_race_evidence_unverified")


def _post_effect(response: Any, payload: Any) -> tuple[bool, bool]:
    if discovery._json_response_media_type(response.headers):
        try:
            value = effect._response_json(response.body)
        except effect.DopplerEffectDenied as exc:
            raise ShareRaceVerificationDenied("share_race_evidence_unverified") from exc
        owned = bool(
            response.status == 200 and value.get("success") is True
            and effect._owned_canary(value, payload)
        )
        denied = effect._replay_denial(value, response.status)
    else:
        owned = False
        denied = effect._html_expired_denial(
            response.status, response.headers, response.body,
        )
    _require(owned != denied)
    return owned, denied


def _verify_race(
    data_dir: Path, capture_ref: str, *, aborted: bool,
    scan_id: str | None = None,
) -> dict[str, Any]:
    """Re-derive retained content under one exact receipt-state contract."""

    _require(data_dir.is_absolute() and data_dir.is_dir())
    if scan_id is None:
        create_fingerprint = trial._CREATE_FINGERPRINT_V4
        create_profile_ref = trial._PROFILE_REF_V4
        effect_fingerprint = effect._race_fingerprint(capture_ref)
        effect_profile_ref = effect._RACE_REF
        capture_root = data_dir / "h1_doppler_private_shares"
        response_root = data_dir / "h1_doppler_private_responses"
    else:
        try:
            create_fingerprint = trial._scan_create_fingerprint(scan_id)
            effect_fingerprint = effect._scan_race_fingerprint(
                scan_id, capture_ref,
            )
        except (ValueError, TypeError) as exc:
            raise ShareRaceVerificationDenied("share_race_evidence_unverified") from exc
        create_profile_ref = trial._PROFILE_REF_SCAN
        effect_profile_ref = effect._RACE_REF_SCAN
        private_root = data_dir / "h1_doppler_share_scan_attempts" / scan_id
        capture_root = private_root / "captures"
        response_root = private_root / "responses"
    receipts = BehavioralReceiptStore(data_dir / "behavioral_receipts")
    created = receipts.load(create_fingerprint)
    _require(created is not None and created.state == "completed")
    source = created.outcome
    _require(isinstance(source, Mapping))
    _require(
        source.get("kind") == "h1_doppler_share_trial_create"
        and source.get("status") == "created_link_observed"
        and source.get("reviewed_trial_ref") == create_profile_ref
        and source.get("target_ref") == trial._TARGET_REF
        and source.get("reviewed_form_ref") == discovery._FORM_REF
        and source.get("private_capture_ref") == capture_ref
        and source.get("application_request_count") == 2
        and source.get("mutation_request_count") == 1
        and source.get("one_view_requested") is True
        and source.get("one_day_requested") is True
        and source.get("cleanup_verified") is False
        and source.get("finding_authority") is False
        and source.get("promotion_authority") is False
    )
    capture = DopplerPrivateShareStore(capture_root).load(capture_ref)
    target_context = stable_hash("behavioral_receipt_target", trial.ORIGIN)
    anonymous_context = stable_hash("behavioral_receipt_persona", "anonymous")
    _require(
        capture.receipt_id == created.receipt_id
        and capture.reviewed_form_ref == discovery._FORM_REF
        and capture.h1_review_ref == source.get("h1_review_ref")
        and effect._SHARE_PATH.fullmatch(capture.link.path) is not None
        and created.context.target_ref == target_context
        and created.context.envelope_ref == stable_hash(
            "behavioral_receipt_envelope", capture.envelope_id,
        )
        and created.context.source_persona_ref == anonymous_context
        and created.context.peer_persona_ref == anonymous_context
    )

    observed = receipts.load(effect_fingerprint)
    _require(observed is not None)
    if aborted:
        _require(
            observed.state == "aborted"
            and observed.abort_reason == "h1_doppler_share_race_effect_incomplete"
            and observed.outcome is None
            and isinstance(observed.terminal_evidence, Mapping)
        )
        outcome = observed.terminal_evidence
        _require(
            outcome.get("kind") == "h1_doppler_share_race_effect_terminal"
            and all(outcome.get(f"{stage}_dispatched") is True for stage in (
                "get_a", "get_b", "post_a", "post_b",
            ))
            and outcome.get("orphaned_owned_state_possible") is True
        )
    else:
        _require(observed.state == "completed" and isinstance(observed.outcome, Mapping))
        outcome = observed.outcome
        _require(
            outcome.get("kind") == "h1_doppler_share_race_effect"
            and outcome.get("application_request_count") == 4
            and outcome.get("server_overlap_verified") is False
            and outcome.get("cleanup_verified") is False
        )
    _require(
        outcome.get("reviewed_effect_ref") == effect_profile_ref
        and outcome.get("target_ref") == trial._TARGET_REF
        and outcome.get("source_capture_ref") == capture_ref
        and outcome.get("source_create_ref") == create_profile_ref
        and outcome.get("h1_review_ref") == capture.h1_review_ref
        and outcome.get("finding_authority") is False
        and outcome.get("promotion_authority") is False
        and observed.context.target_ref == target_context
        and observed.context.source_persona_ref == anonymous_context
        and observed.context.peer_persona_ref == anonymous_context
    )
    if scan_id is not None:
        _require(observed.context.envelope_ref == created.context.envelope_ref)
    response_refs = {
        stage: outcome.get(f"private_{stage}_ref")
        for stage in ("page_a", "page_b", "post_a", "post_b")
    }
    _require(
        all(type(ref) is str for ref in response_refs.values())
        and len(set(response_refs.values())) == 4
    )
    response_store = DopplerPrivateResponseStore(response_root)
    responses = {
        stage: response_store.load_response(ref)
        for stage, ref in response_refs.items()
    }
    for response in responses.values():
        _require(
            response.receipt_id == observed.receipt_id
            and stable_hash(
                "behavioral_receipt_envelope", response.envelope_id,
            ) == observed.context.envelope_ref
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
            raise ShareRaceVerificationDenied("share_race_evidence_unverified") from exc
        csrf_values.append(csrf)
        page_refs.append(page_ref)
    _require(
        csrf_values[0] != csrf_values[1]
        and page_refs[0] == page_refs[1]
        and (aborted or page_refs[0] == outcome.get("page_contract_ref"))
    )

    owned_a, denied_a = _post_effect(responses["post_a"], capture.payload)
    owned_b, denied_b = _post_effect(responses["post_b"], capture.payload)
    if owned_a and owned_b:
        status = "concurrent_double_read_candidate_cleanup_unverified"
    elif (owned_a and denied_b) or (owned_b and denied_a):
        status = "paired_read_denied_observed"
    else:
        raise ShareRaceVerificationDenied("share_race_evidence_unverified")
    if not aborted:
        _require(
            outcome.get("status") == status
            and outcome.get("post_a_owned_canary_verified") is owned_a
            and outcome.get("post_b_owned_canary_verified") is owned_b
            and outcome.get("post_a_denial_observed") is denied_a
            and outcome.get("post_b_denial_observed") is denied_b
        )
    result = {
        "schema_version": 1,
        "kind": (
            "aborted_receipt_recovered_classification" if aborted
            else "h1_doppler_share_race_offline_verification"
        ),
        "verification_scope": (
            "retained_content_and_abort_terminal_bindings" if aborted
            else "retained_content_and_receipt_bindings"
        ),
        "receipt_state": observed.state,
        "status": status,
        "source_create_receipt_id": created.receipt_id,
        "effect_receipt_id": observed.receipt_id,
        "private_capture_ref": capture_ref,
        "response_refs": response_refs,
        "response_sha256": {
            stage: hashlib.sha256(response.body).hexdigest()
            for stage, response in responses.items()
        },
        "post_a_owned_canary_verified": owned_a,
        "post_b_owned_canary_verified": owned_b,
        "post_a_denial_observed": denied_a,
        "post_b_denial_observed": denied_b,
        "server_overlap_verified": False,
        "wire_session_binding_independently_verified": False,
        "request_order_independently_verified": False,
        "cleanup_verified": False,
        "finding_authority": False,
        "promotion_authority": False,
    }
    if scan_id is not None:
        result["scan_id"] = scan_id
    return result


def verify_race(data_dir: Path, capture_ref: str) -> dict[str, Any]:
    """Normalize corrupt or unavailable private records to a denied proof."""

    try:
        return _verify_race(data_dir, capture_ref, aborted=False)
    except (DopplerPrivateStoreError, ReceiptStoreError) as exc:
        raise ShareRaceVerificationDenied("share_race_evidence_unverified") from exc


def verify_aborted_race(data_dir: Path, capture_ref: str) -> dict[str, Any]:
    """Classify complete retained responses without completing an aborted receipt."""

    try:
        return _verify_race(data_dir, capture_ref, aborted=True)
    except (DopplerPrivateStoreError, ReceiptStoreError) as exc:
        raise ShareRaceVerificationDenied("share_race_evidence_unverified") from exc


def verify_scan_race(
    data_dir: Path, scan_id: str, capture_ref: str, *, aborted: bool = False,
) -> dict[str, Any]:
    """Recompute one scan-bound pair from its isolated private custody."""

    try:
        return _verify_race(
            data_dir, capture_ref, aborted=aborted, scan_id=scan_id,
        )
    except (DopplerPrivateStoreError, ReceiptStoreError) as exc:
        raise ShareRaceVerificationDenied("share_race_evidence_unverified") from exc


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--capture-ref", required=True)
    parser.add_argument("--aborted", action="store_true")
    parser.add_argument("--scan-id")
    args = parser.parse_args()
    data_dir = os.environ.get("SENTINEL_DATA_DIR")
    if not data_dir:
        print(json.dumps({"verified": False, "reason": "evidence_unavailable"}))
        return 1
    try:
        if args.scan_id is not None:
            result = verify_scan_race(
                Path(data_dir), args.scan_id, args.capture_ref,
                aborted=args.aborted,
            )
        else:
            verify = verify_aborted_race if args.aborted else verify_race
            result = verify(Path(data_dir), args.capture_ref)
    except Exception:
        print(json.dumps({"verified": False, "reason": "evidence_unverified"}))
        return 1
    print(json.dumps({"verified": True, **result}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
