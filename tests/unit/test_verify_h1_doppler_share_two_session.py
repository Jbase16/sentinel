"""Offline, private-evidence checks for a two-session Doppler Share receipt."""

from __future__ import annotations

import json
import sys

import pytest

from core.behavior.doppler_share_crypto import (
    _encrypt_synthetic_canary,
    build_private_share_link,
)
from core.behavior.doppler_share_private_store import (
    DopplerPrivateResponseStore,
    DopplerPrivateShareStore,
)
from core.behavior.receipts import BehavioralReceiptStore, redacted_receipt_context
from core.server.routers import h1_doppler_share_discovery as discovery
from core.server.routers import h1_doppler_share_effect as effect
from core.server.routers import h1_doppler_share_trial as trial
from scripts.verify_h1_doppler_share_two_session import (
    ShareVerificationDenied,
    main,
    verify_two_session,
)


_LINK = "https://share.doppler.com/s/" + "a" * 40
_REVIEW = "h1_active_review_sha256:" + "a" * 64
_CSRF_A = "owned-page-csrf-a"
_CSRF_B = "owned-page-csrf-b"
_PAYLOAD = _encrypt_synthetic_canary(
    "sentinel-owned-share-0123456789abcdef0123456789abcdef",
    "A" * 64, bytes(range(16)), bytes(range(16, 28)),
)


def _page(csrf: str) -> bytes:
    config = json.dumps({
        "host": "share.doppler.com", "title": "Share", "name": "Share",
        "delimeter": "-", "media": "", "csrf": csrf,
        "page_analytics": False,
    })
    scripts = (
        effect._JQUERY, discovery._GLOBAL, effect._RECEIVE_JS,
        discovery._TOOLTIP, discovery._CRYPTO, discovery._ANALYTICS,
    )
    return (
        f'<html><body class="share_receive"><script>window.config = {config};</script>'
        + "".join(f'<script src="{src}"></script>' for src in scripts)
        + f'<form method="POST" action="/s/{"a" * 40}" class="ignore" '
        'data-callback-async="callback">'
        '<input type="password" class="password" placeholder="Password" '
        'autocomplete="none" required>'
        '<input type="hidden" name="hashed_password">'
        '<button class="button" type="submit" data-waiting="Decrypting">View</button>'
        '</form></body></html>'
    ).encode()


def _owned_response() -> bytes:
    return json.dumps({
        "success": True,
        "encrypted_secret": _PAYLOAD.encrypted_secret,
        "encryption_kdf": "pbkdf2",
        "encryption_salt_rounds": 1_000_000,
        "views_left": effect._FIRST_EXHAUSTED,
    }).encode()


def _seed(tmp_path, *, replay: str):
    receipt_store = BehavioralReceiptStore(tmp_path / "behavioral_receipts")
    private_store = DopplerPrivateShareStore(tmp_path / "h1_doppler_private_shares")
    response_store = DopplerPrivateResponseStore(
        tmp_path / "h1_doppler_private_responses",
    )
    create_envelope = "e" * 32
    effect_envelope = "f" * 32
    context = lambda envelope: redacted_receipt_context(
        target_origin=trial.ORIGIN, envelope_id=envelope,
        source_persona_id="anonymous", peer_persona_id="anonymous",
    )
    create_reservation = receipt_store.reserve(
        trial._CREATE_FINGERPRINT_V3, context=context(create_envelope),
    )
    assert create_reservation.reservation_token is not None
    capture = private_store.save(
        receipt_id=create_reservation.receipt.receipt_id,
        envelope_id=create_envelope,
        reviewed_form_ref=discovery._FORM_REF,
        h1_review_ref=_REVIEW,
        payload=_PAYLOAD,
        link=build_private_share_link(_LINK, _PAYLOAD),
    )
    receipt_store.complete(
        trial._CREATE_FINGERPRINT_V3,
        reservation_token=create_reservation.reservation_token,
        outcome={
            "kind": "h1_doppler_share_trial_create",
            "schema_version": 1,
            "status": "created_link_observed",
            "target_ref": trial._TARGET_REF,
            "reviewed_trial_ref": trial._PROFILE_REF_V3,
            "reviewed_form_ref": discovery._FORM_REF,
            "h1_review_ref": _REVIEW,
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
    effect_fingerprint = effect._two_session_fingerprint(capture.capture_ref)
    effect_reservation = receipt_store.reserve(
        effect_fingerprint, context=context(effect_envelope),
    )
    assert effect_reservation.reservation_token is not None
    page_a, page_b = _page(_CSRF_A), _page(_CSRF_B)
    if replay == "owned":
        replay_status, replay_body, replay_type = 200, _owned_response(), "application/json"
    elif replay == "denied":
        replay_status, replay_body, replay_type = 403, json.dumps({
            "success": False, "csrf": "owned-replay-csrf",
            "messages": ["This share has expired"],
        }).encode(), "application/json"
    else:
        replay_status, replay_body, replay_type = 403, json.dumps({
            "csrf": "owned-replay-csrf", "messages": ["Invalid CSRF token"],
        }).encode(), "application/json"
    responses = {}
    for stage, status, body, media in (
        ("page_a", 200, page_a, "text/html; charset=utf-8"),
        ("page_b", 200, page_b, "text/html; charset=utf-8"),
        ("first_response", 200, _owned_response(), "application/json"),
        ("replay_response", replay_status, replay_body, replay_type),
    ):
        responses[stage] = response_store.save_response(
            receipt_id=effect_reservation.receipt.receipt_id,
            envelope_id=effect_envelope,
            reviewed_form_ref=discovery._FORM_REF,
            h1_review_ref=_REVIEW,
            status=status, headers={"content-type": media}, body=body,
        )
    replay_owned = replay == "owned"
    replay_denied = replay == "denied"
    status = (
        "replay_effect_observed" if replay_owned
        else "replay_denied_observed" if replay_denied
        else "replay_inconclusive"
    )
    receipt_store.complete(
        effect_fingerprint,
        reservation_token=effect_reservation.reservation_token,
        outcome={
            "kind": "h1_doppler_share_two_session_effect",
            "schema_version": 2,
            "status": status,
            "target_ref": trial._TARGET_REF,
            "reviewed_effect_ref": effect._TWO_SESSION_REF,
            "source_capture_ref": capture.capture_ref,
            "source_create_ref": trial._PROFILE_REF_V3,
            "h1_review_ref": _REVIEW,
            "page_contract_ref": effect._parse_receive_page(page_a, capture.link)[1],
            **{f"private_{stage}_ref": response.diagnostic_ref
               for stage, response in responses.items()},
            "application_request_count": 4,
            "first_owned_canary_verified": True,
            "replay_owned_canary_verified": replay_owned,
            "replay_denial_observed": replay_denied,
            "cleanup_verified": False,
            "orphaned_owned_state_possible": True,
            "finding_authority": False,
            "promotion_authority": False,
        },
    )
    return capture.capture_ref, effect_reservation.receipt.receipt_id, response_store


@pytest.mark.parametrize("replay,status", [
    ("owned", "replay_effect_observed"),
    ("denied", "replay_denied_observed"),
    ("csrf", "replay_inconclusive"),
])
def test_offline_verifier_recomputes_result_without_writes(
    tmp_path, monkeypatch, replay, status,
):
    capture_ref, _, _ = _seed(tmp_path, replay=replay)
    def no_network(*_args, **_kwargs):
        raise AssertionError("offline verifier attempted a network path")

    for module in (trial, effect, discovery):
        monkeypatch.setattr(module, "HackerOneClient", no_network)
        monkeypatch.setattr(module, "create_async_client", no_network)
    before = {str(path): path.read_bytes() for path in tmp_path.rglob("*.json")}
    result = verify_two_session(tmp_path, capture_ref)
    after = {str(path): path.read_bytes() for path in tmp_path.rglob("*.json")}
    assert before == after
    assert result["status"] == status
    assert result["verification_scope"] == "retained_content_and_receipt_bindings"
    assert result["wire_session_binding_independently_verified"] is False
    assert result["request_order_independently_verified"] is False
    assert result["finding_authority"] is False
    assert result["promotion_authority"] is False
    public = json.dumps(result)
    for secret in (
        _LINK, _PAYLOAD.canary, _PAYLOAD.passphrase,
        _PAYLOAD.encrypted_secret, _CSRF_A, _CSRF_B, "owned-replay-csrf",
    ):
        assert secret not in public


def test_offline_verifier_rejects_receipt_status_not_supported_by_response(tmp_path):
    capture_ref, receipt_id, _ = _seed(tmp_path, replay="denied")
    path = tmp_path / "behavioral_receipts" / f"{receipt_id}.json"
    record = json.loads(path.read_text())
    record["outcome"]["status"] = "replay_effect_observed"
    record["outcome"]["replay_owned_canary_verified"] = True
    record["outcome"]["replay_denial_observed"] = False
    path.write_text(json.dumps(record))
    with pytest.raises(ShareVerificationDenied):
        verify_two_session(tmp_path, capture_ref)


@pytest.mark.parametrize("first_change", [
    {"views_left": 1},
    {"encrypted_secret": "invalid-ciphertext"},
])
def test_offline_verifier_rejects_unproved_first_read(tmp_path, first_change):
    capture_ref, receipt_id, responses = _seed(tmp_path, replay="denied")
    first = json.loads(_owned_response())
    first.update(first_change)
    replacement = responses.save_response(
        receipt_id=receipt_id,
        envelope_id="f" * 32,
        reviewed_form_ref=discovery._FORM_REF,
        h1_review_ref=_REVIEW,
        status=200, headers={"content-type": "application/json"},
        body=json.dumps(first).encode(),
    )
    path = tmp_path / "behavioral_receipts" / f"{receipt_id}.json"
    record = json.loads(path.read_text())
    record["outcome"]["private_first_response_ref"] = replacement.diagnostic_ref
    path.write_text(json.dumps(record))
    with pytest.raises(ShareVerificationDenied):
        verify_two_session(tmp_path, capture_ref)


def test_offline_verifier_rejects_response_from_another_receipt(tmp_path):
    capture_ref, receipt_id, responses = _seed(tmp_path, replay="owned")
    swapped = responses.save_response(
        receipt_id="behavioral-" + "9" * 64,
        envelope_id="f" * 32,
        reviewed_form_ref=discovery._FORM_REF,
        h1_review_ref=_REVIEW,
        status=200, headers={"content-type": "application/json"},
        body=_owned_response(),
    )
    path = tmp_path / "behavioral_receipts" / f"{receipt_id}.json"
    record = json.loads(path.read_text())
    record["outcome"]["private_replay_response_ref"] = swapped.diagnostic_ref
    path.write_text(json.dumps(record))
    with pytest.raises(ShareVerificationDenied):
        verify_two_session(tmp_path, capture_ref)


def test_cli_outputs_only_redacted_result_or_generic_failure(tmp_path, monkeypatch, capsys):
    capture_ref, _, _ = _seed(tmp_path, replay="owned")
    monkeypatch.setenv("SENTINEL_DATA_DIR", str(tmp_path))
    monkeypatch.setattr(sys, "argv", ["verify", "--capture-ref", capture_ref])
    assert main() == 0
    output = capsys.readouterr().out
    assert json.loads(output)["verified"] is True
    assert _PAYLOAD.canary not in output and _LINK not in output
    monkeypatch.setenv("SENTINEL_DATA_DIR", str(tmp_path / "missing"))
    assert main() == 1
    assert json.loads(capsys.readouterr().out) == {
        "verified": False, "reason": "evidence_unverified",
    }
