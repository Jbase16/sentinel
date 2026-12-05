"""One-use, redacted local accounting for the no-submit Krisp probe."""

from __future__ import annotations

import json
import os
import stat
from concurrent.futures import ThreadPoolExecutor

import pytest

from core.foundry.krisp_challenge_probe_receipt import (
    KrispChallengeProbeReceiptError, claim, finish, reserve,
)
from core.foundry.krisp_stage_recipe import SIGNUP_URL


APP_MARKER = "h1_active_review_sha256:" + "a" * 64
API_MARKER = "h1_active_review_sha256:" + "b" * 64
ENVELOPE = "c" * 32


@pytest.fixture(autouse=True)
def _isolated_data_dir(monkeypatch, tmp_path):
    monkeypatch.setenv("SENTINEL_DATA_DIR", str(tmp_path))


def _reserve(envelope_id=ENVELOPE):
    return reserve(envelope_id, APP_MARKER, API_MARKER, SIGNUP_URL)


def _record(tmp_path):
    path = tmp_path / "krisp-challenge-probes" / f"probe-{ENVELOPE}.json"
    return path, json.loads(path.read_text())


def test_reserve_claim_and_finish_exact_budget_without_sensitive_material(tmp_path):
    reservation = _reserve()
    path, persisted = _record(tmp_path)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700
    assert persisted["state"] == "reserved"
    assert persisted["budget"] == {"navigation": 1, "loader": 1, "execute": 1}
    assert persisted["claims"] == {
        "navigation": False, "loader": False, "execute": False,
    }
    with pytest.raises(KrispChallengeProbeReceiptError, match="navigation not claimed"):
        claim(reservation, "loader")
    claim(reservation, "navigation")
    claim(reservation, "loader")
    claim(reservation, "execute")
    with pytest.raises(KrispChallengeProbeReceiptError, match="budget exhausted"):
        claim(reservation, "execute")

    result = finish(reservation, result={
        "loader": "loaded", "ready": "ready", "execute": "resolved",
        "resources": [
            {"kind": "script", "origin": "https://www.google.com",
             "path": "/recaptcha/enterprise.js"},
            {"kind": "iframe", "origin": "https://www.google.com",
             "path": "/recaptcha/enterprise/anchor"},
            {"kind": "performance", "origin": "https://www.gstatic.com",
             "path": "/recaptcha/releases/release_123/recaptcha__en.js"},
        ],
    })
    assert result["state"] == "finished"
    assert result["receipt_id"] == reservation.receipt_id
    assert result["claims"] == {"navigation": True, "loader": True, "execute": True}
    assert result["result"]["resources"] == [
        {"kind": "script", "origin": "https://www.google.com",
         "path": "/recaptcha/enterprise.js"},
        {"kind": "iframe", "origin": "https://www.google.com",
         "path": "/recaptcha/enterprise/anchor"},
        {"kind": "performance", "origin": "https://www.gstatic.com",
         "path": "/recaptcha/releases/*/recaptcha__en.js"},
    ]
    assert json.loads(path.read_text()) == result
    assert "render=" not in path.read_text()
    assert "Authorization" not in path.read_text()
    assert "@" not in path.read_text()
    with pytest.raises(KrispChallengeProbeReceiptError, match="reservation changed"):
        finish(reservation, result={})
    with pytest.raises(KrispChallengeProbeReceiptError, match="already reserved"):
        _reserve()


def test_concurrent_reservation_allows_one_process_budget(tmp_path):
    with ThreadPoolExecutor(max_workers=4) as pool:
        outcomes = list(pool.map(lambda _i: _try_reserve(), range(4)))
    assert outcomes.count("reserved") == 1
    assert outcomes.count("refused") == 3
    path, record = _record(tmp_path)
    assert path.is_file()
    assert record["state"] == "reserved"


def _try_reserve():
    try:
        _reserve()
    except KrispChallengeProbeReceiptError:
        return "refused"
    return "reserved"


def test_error_is_generic_and_does_not_persist_raw_details(tmp_path):
    reservation = _reserve()
    claim(reservation, "navigation")
    secret = "site-key token user@example.test?render=sensitive"
    record = finish(reservation, error=secret)
    assert record["state"] == "failed"
    assert record["error_code"] == "probe_failed"
    assert record["result"] == {
        "loader": "unobserved", "ready": "unobserved",
        "execute": "unobserved", "resources": [],
    }
    path, _ = _record(tmp_path)
    assert secret not in path.read_text()
    assert "site-key" not in path.read_text()
    assert "token" not in path.read_text()
    assert "@" not in path.read_text()


def test_unknown_recaptcha_path_is_coarsened_without_discarding_probe(tmp_path):
    reservation = _reserve()
    record = finish(reservation, result={
        "resources": [{
            "kind": "performance", "origin": "https://www.google.com",
            "path": "/recaptcha/enterprise/unexpected_site_key_like_segment",
        }],
    })
    assert record["result"]["resources"] == [{
        "kind": "performance", "origin": "https://www.google.com",
        "path": "/recaptcha/other",
    }]
    path, _ = _record(tmp_path)
    assert "unexpected_site_key_like_segment" not in path.read_text()


@pytest.mark.parametrize("bad", [
    {"loader": "loaded", "resources": [{
        "kind": "script", "origin": "https://www.google.com",
        "path": "/recaptcha/enterprise.js?render=key",
    }]},
    {"resources": [{
        "kind": "iframe", "origin": "https://www.google.com.evil",
        "path": "/recaptcha/enterprise/anchor",
    }]},
    {"resources": [{
        "kind": "script", "origin": "https://www.google.com",
        "path": "/account",
    }]},
    {"resources": [{
        "kind": "script", "origin": "https://www.google.com",
        "path": "/recaptcha/enterprise.js", "email": "user@example.test",
    }]},
    {"execute": "key-or-token"},
    {"loader": []},
    {"resources": [{
        "kind": [], "origin": "https://www.google.com",
        "path": "/recaptcha/enterprise.js",
    }]},
    {"raw_headers": {"Authorization": "secret"}},
])
def test_sensitive_or_unreviewed_result_refused_before_terminal_write(tmp_path, bad):
    reservation = _reserve()
    with pytest.raises(KrispChallengeProbeReceiptError):
        finish(reservation, result=bad)
    path, record = _record(tmp_path)
    assert path.is_file()
    assert record["state"] == "reserved"
    assert "user@example.test" not in path.read_text()


def test_invalid_marker_target_and_missing_data_dir_refuse_before_reserve(
    monkeypatch, tmp_path,
):
    with pytest.raises(KrispChallengeProbeReceiptError):
        reserve(ENVELOPE, "bad-marker", API_MARKER, SIGNUP_URL)
    with pytest.raises(KrispChallengeProbeReceiptError):
        reserve(ENVELOPE, APP_MARKER, API_MARKER, SIGNUP_URL + "?q=secret")
    assert not (tmp_path / "krisp-challenge-probes").exists()
    monkeypatch.delenv("SENTINEL_DATA_DIR")
    with pytest.raises(KrispChallengeProbeReceiptError, match="isolated data directory"):
        _reserve()


def test_receipt_symlink_is_not_replaced(tmp_path):
    directory = tmp_path / "krisp-challenge-probes"
    directory.mkdir(mode=0o700)
    outside = tmp_path / "outside"
    outside.write_text("untouched")
    (directory / f"probe-{ENVELOPE}.json").symlink_to(outside)
    with pytest.raises(KrispChallengeProbeReceiptError, match="already reserved"):
        _reserve()
    assert outside.read_text() == "untouched"
    assert stat.S_IMODE(os.stat(directory).st_mode) == 0o700
