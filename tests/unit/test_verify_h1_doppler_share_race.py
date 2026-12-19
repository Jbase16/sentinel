"""Offline proof boundaries for the paired Doppler Share result."""

from __future__ import annotations

import json
import sys
import time
import uuid

import pytest

from core.behavior.doppler_share_crypto import build_private_share_link
from core.behavior.doppler_share_private_store import (
    DopplerPrivateResponseStore,
    DopplerPrivateShareStore,
)
from core.behavior import doppler_share_private_store as private_store
from core.behavior.normalize import stable_hash
from core.behavior.receipts import BehavioralReceiptStore, redacted_receipt_context
from core.server.routers import h1_doppler_share_discovery as discovery
from core.server.routers import h1_doppler_share_effect as effect
from core.server.routers import h1_doppler_share_trial as trial
from scripts.verify_h1_doppler_share_race import (
    ShareRaceVerificationDenied,
    main,
    verify_aborted_race,
    verify_race,
    verify_scan_race,
)
from tests.unit import test_verify_h1_doppler_share_two_session as fixture


def _seed(
    tmp_path, *, mode: str, abort: bool = False,
    scan_id: str | None = None, cross_envelope: bool = False,
):
    receipts = BehavioralReceiptStore(tmp_path / "behavioral_receipts")
    if scan_id is None:
        capture_root = tmp_path / "h1_doppler_private_shares"
        response_root = tmp_path / "h1_doppler_private_responses"
        create_fingerprint = trial._CREATE_FINGERPRINT_V4
        create_profile_ref = trial._PROFILE_REF_V4
        effect_profile_ref = effect._RACE_REF
    else:
        private_root = tmp_path / "h1_doppler_share_scan_attempts" / scan_id
        capture_root = private_root / "captures"
        response_root = private_root / "responses"
        create_fingerprint = trial._scan_create_fingerprint(scan_id)
        create_profile_ref = trial._PROFILE_REF_SCAN
        effect_profile_ref = effect._RACE_REF_SCAN
    private = DopplerPrivateShareStore(capture_root)
    responses = DopplerPrivateResponseStore(response_root)
    create_envelope = "e" * 32
    effect_envelope = (
        create_envelope if scan_id is not None and not cross_envelope
        else "f" * 32
    )

    def context(envelope_id):
        return redacted_receipt_context(
            target_origin=trial.ORIGIN, envelope_id=envelope_id,
            source_persona_id="anonymous", peer_persona_id="anonymous",
        )

    create = receipts.reserve(
        create_fingerprint, context=context(create_envelope),
    )
    assert create.reservation_token is not None
    capture = private.save(
        receipt_id=create.receipt.receipt_id,
        envelope_id=create_envelope,
        reviewed_form_ref=discovery._FORM_REF,
        h1_review_ref=fixture._REVIEW,
        payload=fixture._PAYLOAD,
        link=build_private_share_link(fixture._LINK, fixture._PAYLOAD),
    )
    receipts.complete(
        create_fingerprint,
        reservation_token=create.reservation_token,
        outcome={
            "kind": "h1_doppler_share_trial_create",
            "schema_version": 1,
            "status": "created_link_observed",
            "target_ref": trial._TARGET_REF,
            "reviewed_trial_ref": create_profile_ref,
            "reviewed_form_ref": discovery._FORM_REF,
            "h1_review_ref": fixture._REVIEW,
            "page_ref": "h1_doppler_share_page:" + "b" * 64,
            "create_response_ref": "h1_doppler_share_response:" + "b" * 64,
            "private_capture_ref": capture.capture_ref,
            "pending_payload_ref": "h1_doppler_share_pending_payload:" + "b" * 64,
            "private_response_ref": "h1_doppler_share_diagnostic:" + "b" * 64,
            "application_request_count": 2,
            "mutation_request_count": 1,
            "one_view_requested": True,
            "one_day_requested": True,
            "expiry_verified": False,
            "cleanup_verified": False,
            "orphaned_owned_state_possible": True,
            "finding_authority": False,
            "promotion_authority": False,
        },
    )
    fingerprint = (
        effect._race_fingerprint(capture.capture_ref) if scan_id is None
        else effect._scan_race_fingerprint(scan_id, capture.capture_ref)
    )
    reservation = receipts.reserve(fingerprint, context=context(effect_envelope))
    assert reservation.reservation_token is not None
    denied = json.dumps({
        "success": False, "csrf": "owned-denial-csrf",
        "messages": ["This share has expired"],
    }).encode()
    html_denied = (
        '<!doctype html><html><head><title>Share Something | Doppler Share'
        '</title></head><body class="page_not_found">'
        '<main class="main-content-container"><div class="error-container">'
        '<h1 class="error">Share secret not found.</h1>'
        '</div></main></body></html>'
    ).encode()
    owned = fixture._owned_response()
    post_a = denied if mode == "denied_a" else owned
    post_b = (
        html_denied if mode == "html_denied_b"
        else denied if mode == "denied_b" else owned
    )
    saved = {}
    for stage, status, body, media in (
        ("page_a", 200, fixture._page(fixture._CSRF_A), "text/html; charset=utf-8"),
        ("page_b", 200, fixture._page(fixture._CSRF_B), "text/html; charset=utf-8"),
        ("post_a", 403 if mode == "denied_a" else 200, post_a, "application/json"),
        (
            "post_b", 400 if mode == "html_denied_b" else 403 if mode == "denied_b" else 200,
            post_b, "text/html; charset=utf-8" if mode == "html_denied_b" else "application/json",
        ),
    ):
        saved[stage] = responses.save_response(
            receipt_id=reservation.receipt.receipt_id,
            envelope_id=effect_envelope,
            reviewed_form_ref=discovery._FORM_REF,
            h1_review_ref=fixture._REVIEW,
            status=status, headers={"content-type": media}, body=body,
        )
    status = (
        "concurrent_double_read_candidate_cleanup_unverified" if mode == "double"
        else "paired_read_denied_observed"
    )
    outcome = {
            "kind": "h1_doppler_share_race_effect",
            "schema_version": 1,
            "status": status,
            "target_ref": trial._TARGET_REF,
            "reviewed_effect_ref": effect_profile_ref,
            "source_capture_ref": capture.capture_ref,
            "source_create_ref": create_profile_ref,
            "h1_review_ref": fixture._REVIEW,
            "page_contract_ref": effect._parse_receive_page(
                fixture._page(fixture._CSRF_A), capture.link,
            )[1],
            **{f"private_{stage}_ref": response.diagnostic_ref
               for stage, response in saved.items()},
            "application_request_count": 4,
            "post_a_owned_canary_verified": mode != "denied_a",
            "post_b_owned_canary_verified": mode not in {"denied_b", "html_denied_b"},
            "post_a_denial_observed": mode == "denied_a",
            "post_b_denial_observed": mode in {"denied_b", "html_denied_b"},
            "server_overlap_verified": False,
            "cleanup_verified": False,
            "orphaned_owned_state_possible": True,
            "finding_authority": False,
            "promotion_authority": False,
    }
    if abort:
        receipts.abort(
            fingerprint,
            reservation_token=reservation.reservation_token,
            reason="h1_doppler_share_race_effect_incomplete",
            terminal_evidence={
                "kind": "h1_doppler_share_race_effect_terminal",
                "schema_version": 1,
                "target_ref": trial._TARGET_REF,
                "reviewed_effect_ref": effect_profile_ref,
                "source_capture_ref": capture.capture_ref,
                "source_create_ref": create_profile_ref,
                "h1_review_ref": fixture._REVIEW,
                "get_a_dispatched": True,
                "get_b_dispatched": True,
                "post_a_dispatched": True,
                "post_b_dispatched": True,
                **{f"private_{stage}_ref": response.diagnostic_ref
                   for stage, response in saved.items()},
                "orphaned_owned_state_possible": True,
                "finding_authority": False,
                "promotion_authority": False,
            },
        )
    else:
        receipts.complete(
            fingerprint, reservation_token=reservation.reservation_token,
            outcome=outcome,
        )
    return capture.capture_ref, reservation.receipt.receipt_id, responses, saved


@pytest.mark.parametrize("mode,status", [
    ("double", "concurrent_double_read_candidate_cleanup_unverified"),
    ("denied_a", "paired_read_denied_observed"),
    ("denied_b", "paired_read_denied_observed"),
])
def test_verifier_recomputes_both_posts_without_network_or_writes(
    tmp_path, monkeypatch, mode, status,
):
    capture_ref, _, _, _ = _seed(tmp_path, mode=mode)

    def no_network(*_args, **_kwargs):
        raise AssertionError("offline verifier attempted network")

    for module in (trial, effect, discovery):
        monkeypatch.setattr(module, "HackerOneClient", no_network)
        monkeypatch.setattr(module, "create_async_client", no_network)
    before = {str(path): path.read_bytes() for path in tmp_path.rglob("*.json")}
    result = verify_race(tmp_path, capture_ref)
    after = {str(path): path.read_bytes() for path in tmp_path.rglob("*.json")}
    assert before == after
    assert result["status"] == status
    assert result["server_overlap_verified"] is False
    assert result["wire_session_binding_independently_verified"] is False
    assert result["request_order_independently_verified"] is False
    assert result["finding_authority"] is False
    assert result["promotion_authority"] is False
    public = json.dumps(result)
    for secret in (
        fixture._LINK, fixture._PAYLOAD.canary, fixture._PAYLOAD.passphrase,
        fixture._PAYLOAD.encrypted_secret, fixture._CSRF_A, fixture._CSRF_B,
        "owned-denial-csrf",
    ):
        assert secret not in public


def test_verifier_rejects_changed_receipt_verdict(tmp_path):
    capture_ref, receipt_id, _, _ = _seed(tmp_path, mode="denied_b")
    path = tmp_path / "behavioral_receipts" / f"{receipt_id}.json"
    record = json.loads(path.read_text())
    record["outcome"].update({
        "status": "concurrent_double_read_candidate_cleanup_unverified",
        "post_b_owned_canary_verified": True,
        "post_b_denial_observed": False,
    })
    path.write_text(json.dumps(record))
    with pytest.raises(ShareRaceVerificationDenied):
        verify_race(tmp_path, capture_ref)


def test_verifier_rejects_cross_receipt_response(tmp_path):
    capture_ref, receipt_id, response_store, _ = _seed(tmp_path, mode="double")
    swapped = response_store.save_response(
        receipt_id="behavioral-" + "9" * 64,
        envelope_id="f" * 32,
        reviewed_form_ref=discovery._FORM_REF,
        h1_review_ref=fixture._REVIEW,
        status=200, headers={"content-type": "application/json"},
        body=fixture._owned_response(),
    )
    path = tmp_path / "behavioral_receipts" / f"{receipt_id}.json"
    record = json.loads(path.read_text())
    record["outcome"]["private_post_b_ref"] = swapped.diagnostic_ref
    path.write_text(json.dumps(record))
    with pytest.raises(ShareRaceVerificationDenied):
        verify_race(tmp_path, capture_ref)


def test_verifier_rejects_wrong_page_pair(tmp_path):
    capture_ref, receipt_id, response_store, _ = _seed(tmp_path, mode="double")
    wrong = response_store.save_response(
        receipt_id=receipt_id,
        envelope_id="f" * 32,
        reviewed_form_ref=discovery._FORM_REF,
        h1_review_ref=fixture._REVIEW,
        status=200, headers={"content-type": "text/html"},
        body=fixture._page(fixture._CSRF_A),
    )
    path = tmp_path / "behavioral_receipts" / f"{receipt_id}.json"
    record = json.loads(path.read_text())
    record["outcome"]["private_page_b_ref"] = wrong.diagnostic_ref
    path.write_text(json.dumps(record))
    with pytest.raises(ShareRaceVerificationDenied):
        verify_race(tmp_path, capture_ref)


@pytest.mark.parametrize("failure", ["missing", "tampered", "expired"])
def test_verifier_refuses_unavailable_or_invalid_private_response(tmp_path, failure):
    capture_ref, _, _, saved = _seed(tmp_path, mode="double")
    path = (
        tmp_path / "h1_doppler_private_responses"
        / f"{saved['post_b'].diagnostic_ref}.json"
    )
    if failure == "missing":
        path.unlink()
    else:
        record = json.loads(path.read_text())
        if failure == "tampered":
            record["body_base64"] = "YWx0ZXJlZA=="
        else:
            record["created_at"] = time.time() - private_store._DIAGNOSTIC_MAX_AGE_SECONDS - 2
            material = {
                key: value for key, value in record.items()
                if key not in {"diagnostic_ref", "integrity_ref"}
            }
            record["integrity_ref"] = stable_hash(
                "h1_doppler_share_diagnostic_integrity", material,
            )
        path.write_text(json.dumps(record))
    with pytest.raises(ShareRaceVerificationDenied):
        verify_race(tmp_path, capture_ref)


def test_aborted_receipt_recovers_only_redacted_denial_without_writes(tmp_path):
    capture_ref, receipt_id, _, _ = _seed(
        tmp_path, mode="html_denied_b", abort=True,
    )
    before = {str(path): path.read_bytes() for path in tmp_path.rglob("*.json")}
    result = verify_aborted_race(tmp_path, capture_ref)
    after = {str(path): path.read_bytes() for path in tmp_path.rglob("*.json")}
    assert before == after
    assert result["kind"] == "aborted_receipt_recovered_classification"
    assert result["receipt_state"] == "aborted"
    assert result["effect_receipt_id"] == receipt_id
    assert result["status"] == "paired_read_denied_observed"
    assert result["post_a_owned_canary_verified"] is True
    assert result["post_b_denial_observed"] is True
    for name in (
        "server_overlap_verified", "wire_session_binding_independently_verified",
        "request_order_independently_verified", "cleanup_verified",
        "finding_authority", "promotion_authority",
    ):
        assert result[name] is False
    assert fixture._LINK not in json.dumps(result)
    assert fixture._PAYLOAD.canary not in json.dumps(result)
    with pytest.raises(ShareRaceVerificationDenied):
        verify_race(tmp_path, capture_ref)


def test_aborted_recovery_requires_aborted_receipt_with_full_terminal(tmp_path):
    capture_ref, _, _, _ = _seed(tmp_path, mode="denied_b")
    with pytest.raises(ShareRaceVerificationDenied):
        verify_aborted_race(tmp_path, capture_ref)

    other = tmp_path / "aborted"
    capture_ref, receipt_id, _, _ = _seed(other, mode="html_denied_b", abort=True)
    path = other / "behavioral_receipts" / f"{receipt_id}.json"
    record = json.loads(path.read_text())
    record["terminal_evidence"]["private_post_b_ref"] = None
    path.write_text(json.dumps(record))
    with pytest.raises(ShareRaceVerificationDenied):
        verify_aborted_race(other, capture_ref)


def test_aborted_recovery_derives_double_success_without_promoting_receipt(tmp_path):
    capture_ref, _, _, _ = _seed(tmp_path, mode="double", abort=True)
    result = verify_aborted_race(tmp_path, capture_ref)
    assert result["status"] == "concurrent_double_read_candidate_cleanup_unverified"
    assert result["receipt_state"] == "aborted"
    assert result["post_a_owned_canary_verified"] is True
    assert result["post_b_owned_canary_verified"] is True
    assert result["server_overlap_verified"] is False
    assert result["finding_authority"] is False
    assert result["promotion_authority"] is False


def test_cli_is_redacted_and_missing_root_refuses(tmp_path, monkeypatch, capsys):
    capture_ref, _, _, _ = _seed(tmp_path, mode="double")
    monkeypatch.setenv("SENTINEL_DATA_DIR", str(tmp_path))
    monkeypatch.setattr(sys, "argv", ["verify", "--capture-ref", capture_ref])
    assert main() == 0
    output = capsys.readouterr().out
    assert json.loads(output)["verified"] is True
    assert fixture._PAYLOAD.canary not in output and fixture._LINK not in output
    monkeypatch.setenv("SENTINEL_DATA_DIR", str(tmp_path / "missing"))
    assert main() == 1
    assert json.loads(capsys.readouterr().out) == {
        "verified": False, "reason": "evidence_unverified",
    }


def test_cli_aborted_mode_keeps_abort_state_visible(tmp_path, monkeypatch, capsys):
    capture_ref, _, _, _ = _seed(tmp_path, mode="html_denied_b", abort=True)
    monkeypatch.setenv("SENTINEL_DATA_DIR", str(tmp_path))
    monkeypatch.setattr(
        sys, "argv", ["verify", "--capture-ref", capture_ref, "--aborted"],
    )
    assert main() == 0
    result = json.loads(capsys.readouterr().out)
    assert result["verified"] is True
    assert result["kind"] == "aborted_receipt_recovered_classification"
    assert result["receipt_state"] == "aborted"
    assert fixture._LINK not in json.dumps(result)


@pytest.mark.parametrize("mode,status", [
    ("denied_b", "paired_read_denied_observed"),
    ("double", "concurrent_double_read_candidate_cleanup_unverified"),
])
def test_scan_verifier_uses_exact_attempt_partition_without_writes(
    tmp_path, mode, status,
):
    scan_id = str(uuid.uuid4())
    capture_ref, _, _, _ = _seed(tmp_path, mode=mode, scan_id=scan_id)
    before = {str(path): path.read_bytes() for path in tmp_path.rglob("*.json")}
    result = verify_scan_race(tmp_path, scan_id, capture_ref)
    after = {str(path): path.read_bytes() for path in tmp_path.rglob("*.json")}
    assert before == after
    assert result["scan_id"] == scan_id
    assert result["status"] == status
    assert result["receipt_state"] == "completed"
    assert result["finding_authority"] is False
    assert result["promotion_authority"] is False
    assert fixture._LINK not in json.dumps(result)
    assert fixture._PAYLOAD.canary not in json.dumps(result)
    with pytest.raises(ShareRaceVerificationDenied):
        verify_scan_race(tmp_path, str(uuid.uuid4()), capture_ref)


def test_scan_verifier_preserves_aborted_receipt_and_rejects_bad_scan_id(tmp_path):
    scan_id = str(uuid.uuid4())
    capture_ref, _, _, _ = _seed(
        tmp_path, mode="html_denied_b", abort=True, scan_id=scan_id,
    )
    result = verify_scan_race(tmp_path, scan_id, capture_ref, aborted=True)
    assert result["status"] == "paired_read_denied_observed"
    assert result["receipt_state"] == "aborted"
    assert result["cleanup_verified"] is False
    with pytest.raises(ShareRaceVerificationDenied):
        verify_scan_race(tmp_path, "../other", capture_ref, aborted=True)
    with pytest.raises(ShareRaceVerificationDenied):
        verify_scan_race(tmp_path, scan_id, capture_ref)


def test_scan_cli_requires_exact_attempt_identity(tmp_path, monkeypatch, capsys):
    scan_id = str(uuid.uuid4())
    capture_ref, _, _, _ = _seed(tmp_path, mode="denied_b", scan_id=scan_id)
    monkeypatch.setenv("SENTINEL_DATA_DIR", str(tmp_path))
    monkeypatch.setattr(sys, "argv", [
        "verify", "--capture-ref", capture_ref, "--scan-id", scan_id,
    ])
    assert main() == 0
    result = json.loads(capsys.readouterr().out)
    assert result["verified"] is True
    assert result["status"] == "paired_read_denied_observed"
    assert fixture._LINK not in json.dumps(result)
    monkeypatch.setattr(sys, "argv", [
        "verify", "--capture-ref", capture_ref, "--scan-id", str(uuid.uuid4()),
    ])
    assert main() == 1
    assert json.loads(capsys.readouterr().out)["verified"] is False


def test_scan_verifier_rejects_cross_envelope_pair(tmp_path):
    scan_id = str(uuid.uuid4())
    capture_ref, _, _, _ = _seed(
        tmp_path, mode="denied_b", scan_id=scan_id, cross_envelope=True,
    )
    with pytest.raises(ShareRaceVerificationDenied):
        verify_scan_race(tmp_path, scan_id, capture_ref)
