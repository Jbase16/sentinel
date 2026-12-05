"""Transport-free checks for the observed Doppler Share client format."""

from __future__ import annotations

import base64
import hashlib
import re
from dataclasses import replace

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from core.behavior import doppler_share_crypto as crypto


CANARY = "sentinel-owned-share-0123456789abcdef0123456789abcdef"
PASSPHRASE = "A" * 64
ENCRYPTED_VECTOR = (
    "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGz2Z60WlW2+l3AhgPat/Fh10G+7o6d"
    "K7OmhTNACkz+x3TstCGz7cgrtiDznaU9eMThYCWf77dPskGx0d2/mA6FIzuF02PQ=="
)
HASHED_PASSPHRASE = "d53eda7a637c99cc7fb566d96e9fa109bf15c478410a3f5eb4d4c4e26cd081f6"


def _vector_payload() -> crypto.DopplerSharePayload:
    return crypto._encrypt_synthetic_canary(
        CANARY, PASSPHRASE, bytes(range(16)), bytes(range(16, 28)),
    )


def test_exact_client_serialization_known_vector_and_independent_roundtrip():
    payload = _vector_payload()
    assert payload.form_fields() == {
        "encrypted_secret": ENCRYPTED_VECTOR,
        "hashed_password": HASHED_PASSPHRASE,
        "encryption_kdf": "pbkdf2",
        "encryption_salt_rounds": "1000000",
    }
    blob = base64.b64decode(payload.encrypted_secret, validate=True)
    salt, iv, tag, ciphertext = blob[:16], blob[16:28], blob[28:44], blob[44:]
    assert salt == bytes(range(16))
    assert iv == bytes(range(16, 28))
    assert hashlib.sha256(payload.passphrase.encode()).hexdigest() == payload.hashed_password
    independent_key = hashlib.pbkdf2_hmac(
        "sha256", payload.passphrase.encode(), salt, 1_000_000, dklen=32,
    )
    assert AESGCM(independent_key).decrypt(iv, ciphertext + tag, None).decode() == CANARY


def test_generated_values_are_synthetic_and_private(monkeypatch):
    draws = iter((
        bytes(range(16)), bytes(range(64)), bytes(range(16, 32)),
        bytes(range(32, 44)),
    ))

    def draw(size: int) -> bytes:
        value = next(draws)
        assert len(value) == size
        return value

    monkeypatch.setattr(crypto.secrets, "token_bytes", draw)
    payload = crypto.create_synthetic_share()
    assert payload.canary == "sentinel-owned-share-000102030405060708090a0b0c0d0e0f"
    assert len(payload.passphrase) == 64
    assert re.fullmatch(r"[A-Za-z0-9]{64}", payload.passphrase)
    assert len(base64.b64decode(payload.encrypted_secret, validate=True)) == (
        16 + 12 + 16 + len(payload.canary)
    )
    assert "sentinel-owned-share" not in repr(payload)
    assert payload.passphrase not in repr(payload)
    assert payload.encrypted_secret not in repr(payload)


def test_returned_link_is_bound_to_passphrase_and_redacted():
    payload = _vector_payload()
    link = crypto.build_private_share_link(
        "https://share.doppler.com/s/owned_123", payload,
    )
    assert link.request_url == "https://share.doppler.com/s/owned_123"
    assert link.path == "/s/owned_123"
    assert link.fragment == PASSPHRASE
    assert link.full_url == link.request_url + "#" + PASSPHRASE
    assert crypto.parse_private_share_link(
        link.full_url, expected_hashed_password=payload.hashed_password,
    ) == link
    assert "owned_123" not in repr(link)
    assert PASSPHRASE not in repr(link)


def test_payload_direct_construction_cannot_bypass_form_invariants():
    payload = _vector_payload()
    altered_ciphertext = (
        payload.encrypted_secret[:60]
        + ("B" if payload.encrypted_secret[60] == "A" else "A")
        + payload.encrypted_secret[61:]
    )
    for changes in (
        {"canary": "real-user-secret"},
        {"passphrase": "B" * 64},
        {"hashed_password": "0" * 64},
        {"encryption_kdf": "scrypt"},
        {"encryption_salt_rounds": 100_000},
        {"encrypted_secret": "not-base64"},
        {"encrypted_secret": altered_ciphertext},
    ):
        with pytest.raises(crypto.DopplerShareCryptoDenied):
            replace(payload, **changes)


def test_private_link_direct_construction_cannot_bypass_binding():
    link = crypto.build_private_share_link(
        "https://share.doppler.com/s/owned_123", _vector_payload(),
    )
    for changes in (
        {"request_url": "https://other.example/s/owned_123"},
        {"path": "/s/other"},
        {"fragment": "B" * 64},
        {"hashed_password": "0" * 64},
        {"full_url": "https://other.example/s/owned_123#" + PASSPHRASE},
    ):
        with pytest.raises(crypto.DopplerShareCryptoDenied):
            replace(link, **changes)


@pytest.mark.parametrize("returned_link", [
    "http://share.doppler.com/s/owned_123",
    "https://other.example/s/owned_123",
    "https://share.doppler.com.evil.example/s/owned_123",
    "https://user@share.doppler.com/s/owned_123",
    "https://share.doppler.com:443/s/owned_123",
    "https://share.doppler.com/",
    "https://share.doppler.com/s/../owned_123",
    "https://share.doppler.com/s//owned_123",
    "https://share.doppler.com/s/%2fowned_123",
    "https://share.doppler.com/s/owned_123?x=1",
    "https://share.doppler.com/s/owned_123#old",
    "https://share.doppler.com/s/owned_123\n",
])
def test_returned_link_rejects_malformed_or_off_origin(returned_link):
    with pytest.raises(crypto.DopplerShareCryptoDenied):
        crypto.build_private_share_link(returned_link, _vector_payload())


@pytest.mark.parametrize("fragment", ["short", "A" * 63, "A" * 63 + "%", "A" * 64 + "#x"])
def test_private_link_rejects_malformed_fragment(fragment):
    with pytest.raises(crypto.DopplerShareCryptoDenied):
        crypto.parse_private_share_link(
            "https://share.doppler.com/s/owned_123#" + fragment,
            expected_hashed_password=HASHED_PASSPHRASE,
        )


def test_private_link_rejects_wrong_password_hash():
    with pytest.raises(crypto.DopplerShareCryptoDenied, match="password_mismatch"):
        crypto.parse_private_share_link(
            "https://share.doppler.com/s/owned_123#" + PASSPHRASE,
            expected_hashed_password="0" * 64,
        )


@pytest.mark.parametrize("canary,password,salt,iv", [
    ("real-user-secret", PASSPHRASE, bytes(16), bytes(12)),
    (CANARY, "short", bytes(16), bytes(12)),
    (CANARY, PASSPHRASE, bytes(15), bytes(12)),
    (CANARY, PASSPHRASE, bytes(16), bytes(11)),
])
def test_encoder_refuses_non_synthetic_or_malformed_input(canary,password,salt,iv):
    with pytest.raises(crypto.DopplerShareCryptoDenied):
        crypto._encrypt_synthetic_canary(canary,password,salt,iv)
