"""Private, transport-free encoding for one synthetic Doppler Share canary.

The format follows the first-party Share send and crypto assets observed on
2026-12-04. This module does not create a share, fetch a link, or grant target
traffic. Its values and returned link must remain in private capture storage.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import re
import secrets
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC


_ORIGIN = "https://share.doppler.com"
_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
_CANARY = re.compile(r"sentinel-owned-share-[0-9a-f]{32}\Z")
_LINK_SEGMENT = re.compile(r"[A-Za-z0-9._~-]+\Z")
_PASSWORD = re.compile(r"[A-Za-z0-9]{64}\Z")
_SHA256_HEX = re.compile(r"[0-9a-f]{64}\Z")
_SALT_LENGTH = 16
_IV_LENGTH = 12
_TAG_LENGTH = 16
_SALT_ROUNDS = 1_000_000


class DopplerShareCryptoDenied(ValueError):
    """A synthetic value or returned private link failed exact validation."""


@dataclass(frozen=True, repr=False)
class DopplerSharePayload:
    """Private canary and its exact four client-encryption form fields."""

    canary: str = field(repr=False)
    passphrase: str = field(repr=False)
    encrypted_secret: str = field(repr=False)
    hashed_password: str = field(repr=False)
    encryption_kdf: str = "pbkdf2"
    encryption_salt_rounds: int = _SALT_ROUNDS

    def __post_init__(self) -> None:
        if (
            not isinstance(self.canary, str) or _CANARY.fullmatch(self.canary) is None
            or not isinstance(self.passphrase, str)
            or _PASSWORD.fullmatch(self.passphrase) is None
            or not isinstance(self.encrypted_secret, str)
            or not isinstance(self.hashed_password, str)
            or _SHA256_HEX.fullmatch(self.hashed_password) is None
            or not hmac.compare_digest(
                hashlib.sha256(self.passphrase.encode("ascii")).hexdigest(),
                self.hashed_password,
            )
            or self.encryption_kdf != "pbkdf2"
            or type(self.encryption_salt_rounds) is not int
            or self.encryption_salt_rounds != _SALT_ROUNDS
        ):
            raise DopplerShareCryptoDenied("doppler_share_payload_invalid")
        try:
            blob = base64.b64decode(self.encrypted_secret, validate=True)
            if (
                base64.b64encode(blob).decode("ascii") != self.encrypted_secret
                or len(blob) != 44 + len(self.canary.encode("utf-8"))
            ):
                raise DopplerShareCryptoDenied("doppler_share_payload_invalid")
            salt, iv, tag, ciphertext = blob[:16], blob[16:28], blob[28:44], blob[44:]
            key = PBKDF2HMAC(
                algorithm=hashes.SHA256(), length=32, salt=salt,
                iterations=_SALT_ROUNDS,
            ).derive(self.passphrase.encode("ascii"))
            plaintext = AESGCM(key).decrypt(iv, ciphertext + tag, None)
            if not hmac.compare_digest(plaintext, self.canary.encode("utf-8")):
                raise DopplerShareCryptoDenied("doppler_share_payload_invalid")
        except (binascii.Error, InvalidTag, TypeError, ValueError) as exc:
            raise DopplerShareCryptoDenied("doppler_share_payload_invalid") from exc

    def form_fields(self) -> dict[str, str]:
        """Return sensitive form fields for private execution only."""

        return {
            "encrypted_secret": self.encrypted_secret,
            "hashed_password": self.hashed_password,
            "encryption_kdf": self.encryption_kdf,
            "encryption_salt_rounds": str(self.encryption_salt_rounds),
        }

    def __repr__(self) -> str:
        return "DopplerSharePayload(REDACTED)"


@dataclass(frozen=True, repr=False)
class PrivateShareLink:
    """A capability URL; both the path handle and fragment are private."""

    full_url: str = field(repr=False)
    request_url: str = field(repr=False)
    path: str = field(repr=False)
    fragment: str = field(repr=False)
    hashed_password: str = field(repr=False)

    def __post_init__(self) -> None:
        path, fragment = _link_parts(self.full_url, with_fragment=True)
        if (
            self.request_url != _ORIGIN + path
            or self.path != path or self.fragment != fragment
            or not isinstance(self.hashed_password, str)
            or _SHA256_HEX.fullmatch(self.hashed_password) is None
            or not hmac.compare_digest(
                hashlib.sha256(fragment.encode("ascii")).hexdigest(),
                self.hashed_password,
            )
        ):
            raise DopplerShareCryptoDenied("doppler_share_link_invalid")

    def __repr__(self) -> str:
        return "PrivateShareLink(REDACTED)"


def _encrypt_synthetic_canary(
    canary: str, passphrase: str, salt: bytes, iv: bytes,
) -> DopplerSharePayload:
    if (
        not isinstance(canary, str) or _CANARY.fullmatch(canary) is None
        or not isinstance(passphrase, str) or _PASSWORD.fullmatch(passphrase) is None
        or type(salt) is not bytes or len(salt) != _SALT_LENGTH
        or type(iv) is not bytes or len(iv) != _IV_LENGTH
    ):
        raise DopplerShareCryptoDenied("doppler_share_synthetic_input_invalid")
    key = PBKDF2HMAC(
        algorithm=hashes.SHA256(), length=32, salt=salt,
        iterations=_SALT_ROUNDS,
    ).derive(passphrase.encode("utf-8"))
    ciphertext_and_tag = AESGCM(key).encrypt(iv, canary.encode("utf-8"), None)
    ciphertext = ciphertext_and_tag[:-_TAG_LENGTH]
    tag = ciphertext_and_tag[-_TAG_LENGTH:]
    # The observed client places the GCM tag before the ciphertext.
    encrypted_secret = base64.b64encode(salt + iv + tag + ciphertext).decode("ascii")
    return DopplerSharePayload(
        canary=canary,
        passphrase=passphrase,
        encrypted_secret=encrypted_secret,
        hashed_password=hashlib.sha256(passphrase.encode("utf-8")).hexdigest(),
    )


def create_synthetic_share() -> DopplerSharePayload:
    """Generate one owned canary and passphrase using the observed JS format."""

    canary = "sentinel-owned-share-" + secrets.token_bytes(16).hex()
    passphrase = "".join(
        _ALPHABET[value % len(_ALPHABET)] for value in secrets.token_bytes(64)
    )
    return _encrypt_synthetic_canary(
        canary, passphrase, secrets.token_bytes(_SALT_LENGTH),
        secrets.token_bytes(_IV_LENGTH),
    )


def _link_parts(raw_url: str, *, with_fragment: bool) -> tuple[str, str]:
    if (
        not isinstance(raw_url, str) or not 1 <= len(raw_url) <= 1024
        or any(ord(char) < 33 or ord(char) > 126 for char in raw_url)
        or "?" in raw_url or raw_url.count("#") != int(with_fragment)
    ):
        raise DopplerShareCryptoDenied("doppler_share_link_invalid")
    try:
        parts = urlsplit(raw_url)
        if (
            parts.scheme != "https" or parts.netloc != "share.doppler.com"
            or parts.query or not parts.path.startswith("/")
            or parts.path == "/" or parts.path.endswith("/")
            or any(
                segment in {"", ".", ".."}
                or _LINK_SEGMENT.fullmatch(segment) is None
                for segment in parts.path[1:].split("/")
            )
            or (with_fragment and _PASSWORD.fullmatch(parts.fragment) is None)
            or (not with_fragment and parts.fragment)
        ):
            raise DopplerShareCryptoDenied("doppler_share_link_invalid")
    except ValueError as exc:
        raise DopplerShareCryptoDenied("doppler_share_link_invalid") from exc
    return parts.path, parts.fragment


def parse_private_share_link(
    full_url: str, *, expected_hashed_password: str,
) -> PrivateShareLink:
    """Accept only an exact-origin capability link bound to our passphrase."""

    path, fragment = _link_parts(full_url, with_fragment=True)
    if (
        not isinstance(expected_hashed_password, str)
        or _SHA256_HEX.fullmatch(expected_hashed_password) is None
        or not hmac.compare_digest(
            hashlib.sha256(fragment.encode("ascii")).hexdigest(),
            expected_hashed_password,
        )
    ):
        raise DopplerShareCryptoDenied("doppler_share_link_password_mismatch")
    return PrivateShareLink(
        full_url=full_url,
        request_url=_ORIGIN + path,
        path=path,
        fragment=fragment,
        hashed_password=expected_hashed_password,
    )


def build_private_share_link(
    returned_link: str, payload: DopplerSharePayload,
) -> PrivateShareLink:
    """Append the client-side fragment to a validated server-returned link."""

    if not isinstance(payload, DopplerSharePayload):
        raise DopplerShareCryptoDenied("doppler_share_payload_invalid")
    _link_parts(returned_link, with_fragment=False)
    return parse_private_share_link(
        returned_link + "#" + payload.passphrase,
        expected_hashed_password=payload.hashed_password,
    )


__all__ = [
    "DopplerShareCryptoDenied", "DopplerSharePayload", "PrivateShareLink",
    "create_synthetic_share", "parse_private_share_link", "build_private_share_link",
]
