"""Private Doppler share custody is bounded and fails closed before target work."""

from __future__ import annotations

import json
import os
import stat
import time
from types import SimpleNamespace

import pytest

from core.behavior import doppler_share_private_store as private_store_module
from core.behavior.doppler_share_crypto import (
    _encrypt_synthetic_canary,
    build_private_share_link,
)
from core.behavior.doppler_share_private_store import (
    DopplerPrivatePendingPayloadStore,
    DopplerPrivateShareStore,
    DopplerPrivateStoreError,
)


@pytest.fixture(scope="module")
def synthetic_share():
    payload = _encrypt_synthetic_canary(
        "sentinel-owned-share-0123456789abcdef0123456789abcdef",
        "A" * 64, bytes(range(16)), bytes(range(16, 28)),
    )
    link = build_private_share_link("https://share.doppler.com/s/owned_123", payload)
    return payload, link


def _save(store, synthetic_share, number=0):
    payload, link = synthetic_share
    return store.save(
        receipt_id="behavioral-" + f"{number + 1:064x}",
        envelope_id=f"{number + 1:032x}",
        reviewed_form_ref="h1_doppler_share_form:" + "a" * 64,
        h1_review_ref="h1_active_review_sha256:" + "b" * 64,
        payload=payload, link=link,
    )


def _save_pending(store, payload, number=0):
    return store.save_pending_payload(
        receipt_id="behavioral-" + f"{number + 1:064x}",
        envelope_id=f"{number + 1:032x}",
        reviewed_form_ref="h1_doppler_share_form:" + "a" * 64,
        h1_review_ref="h1_active_review_sha256:" + "b" * 64,
        payload=payload,
    )


def test_save_load_private_permissions_and_redaction(tmp_path, synthetic_share):
    root = tmp_path / "private"
    store = DopplerPrivateShareStore(root)
    store.preflight()
    capture = _save(store, synthetic_share)
    loaded = store.load(capture.capture_ref)
    assert loaded == capture
    assert stat.S_IMODE(root.stat().st_mode) == 0o700
    path = root / f"{capture.capture_ref}.json"
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert "REDACTED" in repr(loaded)
    assert synthetic_share[0].passphrase not in repr(loaded)
    content = path.read_text()
    assert synthetic_share[0].passphrase in content
    assert "csrf" not in content.lower()


@pytest.mark.parametrize("field,value", [
    ("full_link", "https://other.example/s/owned_123"),
    ("capture_ref", "h1_doppler_share_capture:" + "c" * 64),
    ("encrypted_secret", "invalid-base64"),
])
def test_tampered_capture_refused_by_load_and_preflight(
    tmp_path, synthetic_share, field, value,
):
    store = DopplerPrivateShareStore(tmp_path / "private")
    capture = _save(store, synthetic_share)
    path = tmp_path / "private" / f"{capture.capture_ref}.json"
    record = json.loads(path.read_text())
    if field == "encrypted_secret":
        record["payload"][field] = value
    else:
        record[field] = value
    path.write_text(json.dumps(record))
    with pytest.raises(DopplerPrivateStoreError):
        store.load(capture.capture_ref)
    with pytest.raises(DopplerPrivateStoreError):
        store.preflight()


def test_symlinked_parent_and_capture_file_refused(tmp_path, synthetic_share):
    real = tmp_path / "real"
    linked = tmp_path / "linked"
    real.mkdir(mode=0o700)
    linked.symlink_to(real, target_is_directory=True)
    with pytest.raises(DopplerPrivateStoreError, match="symlink"):
        DopplerPrivateShareStore(linked / "private").preflight()

    store = DopplerPrivateShareStore(tmp_path / "private")
    capture = _save(store, synthetic_share)
    path = tmp_path / "private" / f"{capture.capture_ref}.json"
    backing = tmp_path / "backing.json"
    backing.write_bytes(path.read_bytes())
    os.chmod(backing, 0o600)
    path.unlink()
    path.symlink_to(backing)
    with pytest.raises(DopplerPrivateStoreError):
        store.load(capture.capture_ref)
    with pytest.raises(DopplerPrivateStoreError):
        store.preflight()


def test_capacity_preflight_and_expired_sweep(tmp_path, synthetic_share):
    root = tmp_path / "private"
    store = DopplerPrivateShareStore(root)
    captures = [_save(store, synthetic_share, number) for number in range(8)]
    with pytest.raises(DopplerPrivateStoreError, match="limit"):
        store.preflight()
    oldest = root / f"{captures[0].capture_ref}.json"
    record = json.loads(oldest.read_text())
    record["created_at"] = float(time.time() - 36 * 60 * 60 - 1)
    oldest.write_text(json.dumps(record))
    store.preflight()
    assert not oldest.exists()
    with pytest.raises(DopplerPrivateStoreError):
        store.load(captures[0].capture_ref)
    assert len(list(root.glob("h1_doppler_share_capture:*.json"))) == 7


def test_capture_survives_one_day_then_expires_after_36_hours(
    tmp_path, synthetic_share, monkeypatch,
):
    root = tmp_path / "private"
    store = DopplerPrivateShareStore(root)
    capture = _save(store, synthetic_share)
    path = root / f"{capture.capture_ref}.json"
    created_at = json.loads(path.read_text())["created_at"]

    for age in (24 * 60 * 60 + 1, 36 * 60 * 60):
        monkeypatch.setattr(
            private_store_module, "time",
            SimpleNamespace(time=lambda age=age: created_at + age),
        )
        assert store.load(capture.capture_ref) == capture
        store.preflight()
        assert path.exists()

    monkeypatch.setattr(
        private_store_module, "time",
        SimpleNamespace(time=lambda: created_at + 36 * 60 * 60 + 1),
    )
    with pytest.raises(DopplerPrivateStoreError, match="expired"):
        store.load(capture.capture_ref)
    store.preflight()
    assert not path.exists()


def test_pending_payload_is_private_and_duplicate_receipt_is_denied(
    tmp_path, synthetic_share,
):
    root = tmp_path / "pending"
    store = DopplerPrivatePendingPayloadStore(root)
    store.preflight()
    payload = synthetic_share[0]
    pending = _save_pending(store, payload)
    assert store.load_pending_payload(pending.pending_ref) == pending
    assert stat.S_IMODE(root.stat().st_mode) == 0o700
    path = root / f"{pending.pending_ref}.json"
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert "REDACTED" in repr(pending)
    assert payload.passphrase not in repr(pending)
    assert payload.passphrase in path.read_text()
    assert "full_link" not in path.read_text()
    original = path.read_bytes()

    other = _encrypt_synthetic_canary(
        "sentinel-owned-share-11111111111111111111111111111111",
        "B" * 64, bytes(range(16)), bytes(range(16, 28)),
    )
    with pytest.raises(DopplerPrivateStoreError, match="write_failed"):
        _save_pending(store, other)
    assert path.read_bytes() == original


def test_pending_payload_tamper_and_permissions_fail_closed(tmp_path, synthetic_share):
    root = tmp_path / "pending"
    store = DopplerPrivatePendingPayloadStore(root)
    pending = _save_pending(store, synthetic_share[0])
    path = root / f"{pending.pending_ref}.json"
    record = json.loads(path.read_text())
    record["payload"]["canary"] = "sentinel-owned-share-22222222222222222222222222222222"
    path.write_text(json.dumps(record))
    with pytest.raises(DopplerPrivateStoreError):
        store.load_pending_payload(pending.pending_ref)
    with pytest.raises(DopplerPrivateStoreError):
        store.preflight()

    record["payload"]["canary"] = synthetic_share[0].canary
    path.write_text(json.dumps(record))
    path.chmod(0o644)
    with pytest.raises(DopplerPrivateStoreError):
        store.load_pending_payload(pending.pending_ref)
    with pytest.raises(DopplerPrivateStoreError):
        store.preflight()


def test_pending_payload_survives_one_day_then_expires_after_36_hours(
    tmp_path, synthetic_share, monkeypatch,
):
    root = tmp_path / "pending"
    store = DopplerPrivatePendingPayloadStore(root)
    pending = _save_pending(store, synthetic_share[0])
    path = root / f"{pending.pending_ref}.json"
    created_at = json.loads(path.read_text())["created_at"]

    for age in (24 * 60 * 60 + 1, 36 * 60 * 60):
        monkeypatch.setattr(
            private_store_module, "time",
            SimpleNamespace(time=lambda age=age: created_at + age),
        )
        assert store.load_pending_payload(pending.pending_ref) == pending
        store.preflight()
        assert path.exists()

    monkeypatch.setattr(
        private_store_module, "time",
        SimpleNamespace(time=lambda: created_at + 36 * 60 * 60 + 1),
    )
    with pytest.raises(DopplerPrivateStoreError, match="expired"):
        store.load_pending_payload(pending.pending_ref)
    store.preflight()
    assert not path.exists()


def test_pending_payload_capacity_is_bounded(tmp_path, synthetic_share):
    store = DopplerPrivatePendingPayloadStore(tmp_path / "pending")
    for number in range(8):
        _save_pending(store, synthetic_share[0], number)
    with pytest.raises(DopplerPrivateStoreError, match="limit"):
        store.preflight()
