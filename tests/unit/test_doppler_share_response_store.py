"""Bounded private custody for Doppler target response diagnostics."""

from __future__ import annotations

import json
import os
import stat
import time
from types import SimpleNamespace

import pytest

from core.behavior import doppler_share_private_store as private_store_module
from core.behavior.doppler_share_private_store import (
    DopplerPrivateResponseStore,
    DopplerPrivateStoreError,
)


_BODY = b'{"link":"https://share.doppler.com/s/private-owned","success":true}'


def _save(store: DopplerPrivateResponseStore, number: int = 0):
    return store.save_response(
        receipt_id="behavioral-" + f"{number + 1:064x}",
        envelope_id=f"{number + 1:032x}",
        reviewed_form_ref="h1_doppler_share_form:" + "a" * 64,
        h1_review_ref="h1_active_review_sha256:" + "b" * 64,
        status=200,
        headers={
            "content-type": "application/json; charset=utf-8",
            "set-cookie": "private-session=private-cookie",
        },
        body=_BODY,
    )


def test_response_custody_is_private_bounded_and_redacted(tmp_path):
    root = tmp_path / "diagnostics"
    store = DopplerPrivateResponseStore(root)
    store.preflight()
    saved = _save(store)
    loaded = store.load_response(saved.diagnostic_ref)
    assert loaded == saved
    assert loaded.body == _BODY
    assert loaded.headers == {"content-type": "application/json; charset=utf-8"}
    assert loaded.headers_filtered is True
    assert loaded.headers_truncated is False
    assert _BODY.decode() not in repr(loaded)
    assert "private-cookie" not in repr(loaded)
    assert "REDACTED" in repr(loaded)
    assert stat.S_IMODE(root.stat().st_mode) == 0o700
    path = root / f"{saved.diagnostic_ref}.json"
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert "private-cookie" not in path.read_text()


@pytest.mark.parametrize("change", ["body", "header", "ref", "duplicate_key"])
def test_tampered_response_refused_by_load_and_preflight(tmp_path, change):
    root = tmp_path / "diagnostics"
    store = DopplerPrivateResponseStore(root)
    saved = _save(store)
    path = root / f"{saved.diagnostic_ref}.json"
    record = json.loads(path.read_text())
    if change == "body":
        record["body_base64"] = "bm90IHRoZSBvcmlnaW5hbA=="
    elif change == "header":
        record["headers"]["content-type"] = "text/html"
    elif change == "ref":
        record["diagnostic_ref"] = "h1_doppler_share_diagnostic:" + "c" * 64
    else:
        path.write_text(path.read_text().removesuffix("}") + ',"status":200}')
    if change != "duplicate_key":
        path.write_text(json.dumps(record))
    with pytest.raises(DopplerPrivateStoreError):
        store.load_response(saved.diagnostic_ref)
    with pytest.raises(DopplerPrivateStoreError):
        store.preflight()


def test_response_capacity_ttl_and_symlink_boundaries(tmp_path):
    root = tmp_path / "diagnostics"
    store = DopplerPrivateResponseStore(root)
    saves = [_save(store, number) for number in range(16)]
    with pytest.raises(DopplerPrivateStoreError, match="limit"):
        store.preflight()
    with pytest.raises(DopplerPrivateStoreError, match="limit"):
        _save(store, 16)
    path = root / f"{saves[0].diagnostic_ref}.json"
    record = json.loads(path.read_text())
    record["created_at"] = float(time.time() - 24 * 60 * 60 - 1)
    path.write_text(json.dumps(record))
    store.preflight()
    assert not path.exists()
    with pytest.raises(DopplerPrivateStoreError):
        store.load_response(saves[0].diagnostic_ref)

    remaining = root / f"{saves[1].diagnostic_ref}.json"
    backing = tmp_path / "backing.json"
    backing.write_bytes(remaining.read_bytes())
    os.chmod(backing, 0o600)
    remaining.unlink()
    remaining.symlink_to(backing)
    with pytest.raises(DopplerPrivateStoreError):
        store.preflight()

    real = tmp_path / "real"
    real.mkdir(mode=0o700)
    linked = tmp_path / "linked"
    linked.symlink_to(real, target_is_directory=True)
    with pytest.raises(DopplerPrivateStoreError, match="symlink"):
        DopplerPrivateResponseStore(linked / "responses").preflight()


def test_sequence_capacity_preflight_requires_all_response_slots(tmp_path):
    store = DopplerPrivateResponseStore(tmp_path / "diagnostics")
    for number in range(6):
        _save(store, number)

    store.preflight()
    store.preflight_capacity(5)
    store.preflight_capacity(10)
    with pytest.raises(DopplerPrivateStoreError, match="limit"):
        store.preflight_capacity(11)
    for invalid in (0, 17, True, 1.0):
        with pytest.raises(DopplerPrivateStoreError, match="capacity_invalid"):
            store.preflight_capacity(invalid)

    for path in sorted((tmp_path / "diagnostics").glob(
        "h1_doppler_share_diagnostic:*.json"
    ))[:3]:
        record = json.loads(path.read_text())
        record["created_at"] = float(time.time() - 24 * 60 * 60 - 1)
        path.write_text(json.dumps(record))
    store.preflight_capacity(13)
    with pytest.raises(DopplerPrivateStoreError, match="limit"):
        store.preflight_capacity(14)
    assert len(list((tmp_path / "diagnostics").glob(
        "h1_doppler_share_diagnostic:*.json"
    ))) == 3


def test_response_diagnostic_still_expires_after_24_hours(tmp_path, monkeypatch):
    root = tmp_path / "diagnostics"
    store = DopplerPrivateResponseStore(root)
    saved = _save(store)
    path = root / f"{saved.diagnostic_ref}.json"
    created_at = json.loads(path.read_text())["created_at"]

    monkeypatch.setattr(
        private_store_module, "time",
        SimpleNamespace(time=lambda: created_at + 24 * 60 * 60),
    )
    assert store.load_response(saved.diagnostic_ref) == saved
    store.preflight()
    assert path.exists()

    monkeypatch.setattr(
        private_store_module, "time",
        SimpleNamespace(time=lambda: created_at + 24 * 60 * 60 + 1),
    )
    with pytest.raises(DopplerPrivateStoreError, match="invalid"):
        store.load_response(saved.diagnostic_ref)
    store.preflight()
    assert not path.exists()


def test_response_size_and_header_limits_refuse_before_write(tmp_path):
    root = tmp_path / "diagnostics"
    store = DopplerPrivateResponseStore(root)
    with pytest.raises(DopplerPrivateStoreError):
        store.save_response(
            receipt_id="behavioral-" + "1" * 64,
            envelope_id="1" * 32,
            reviewed_form_ref="h1_doppler_share_form:" + "a" * 64,
            h1_review_ref="h1_active_review_sha256:" + "b" * 64,
            status=200, headers={"content-type": "application/json"},
            body=b"x" * (16 * 1024 + 1),
        )
    assert not root.exists()


def test_oversized_headers_are_clipped_or_filtered_without_losing_body(tmp_path):
    store = DopplerPrivateResponseStore(tmp_path / "diagnostics")
    response = store.save_response(
        receipt_id="behavioral-" + "1" * 64,
        envelope_id="1" * 32,
        reviewed_form_ref="h1_doppler_share_form:" + "a" * 64,
        h1_review_ref="h1_active_review_sha256:" + "b" * 64,
        status=200,
        headers={
            "content-type": "application/json" + "x" * 5000,
            "set-cookie": "private-cookie=" + "y" * 10000,
        },
        body=_BODY,
    )
    loaded = store.load_response(response.diagnostic_ref)
    assert loaded.body == _BODY
    assert loaded.headers_filtered is True
    assert loaded.headers_truncated is True
    assert len(loaded.headers["content-type"]) == 768
    assert "set-cookie" not in loaded.headers
