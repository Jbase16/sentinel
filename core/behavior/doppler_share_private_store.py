"""Private custody for synthetic Doppler Share payloads and responses.

The owned synthetic encrypted payload, validated capability link, and bounded
target response diagnostics are kept under private custody. CSRF request values
and request cookies are not retained. Public receipts contain opaque refs only.
"""

from __future__ import annotations

import base64
import json
import os
import re
import secrets
import stat
import time
import fcntl
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from core.behavior.doppler_share_crypto import (
    DopplerSharePayload,
    PrivateShareLink,
    parse_private_share_link,
)
from core.behavior.normalize import stable_hash
from core.behavior.receipts import BehavioralReceiptStore, ReceiptStoreError


_REF = re.compile(r"h1_doppler_share_capture:[0-9a-f]{64}\Z")
_PENDING_REF = re.compile(r"h1_doppler_share_pending_payload:[0-9a-f]{64}\Z")
_DIAGNOSTIC_REF = re.compile(r"h1_doppler_share_diagnostic:[0-9a-f]{64}\Z")
_RECEIPT = re.compile(r"behavioral-[0-9a-f]{64}\Z")
_FORM = re.compile(r"h1_doppler_share_form:[0-9a-f]{64}\Z")
_REVIEW = re.compile(r"h1_active_review_sha256:[0-9a-f]{64}\Z")
_ENVELOPE = re.compile(r"[0-9a-f]{32}\Z")
_MAX_BYTES = 8192
_MAX_DIAGNOSTIC_BYTES = 32 * 1024
_MAX_RESPONSE_BYTES = 16 * 1024
_MAX_HEADER_BYTES = 4096
_RESPONSE_HEADERS = frozenset({
    "content-type", "location", "content-length", "content-encoding",
})
_MAX_HEADER_VALUE_CHARS = 768
_MAX_ENTRIES = 8
_MAX_RESPONSE_ENTRIES = 16
_CAPTURE_MAX_AGE_SECONDS = 36 * 60 * 60
_DIAGNOSTIC_MAX_AGE_SECONDS = 24 * 60 * 60


class DopplerPrivateStoreError(ValueError):
    """Private capability custody is unavailable or invalid."""


@dataclass(frozen=True, repr=False)
class PrivateDopplerShareCapture:
    capture_ref: str
    receipt_id: str
    envelope_id: str
    reviewed_form_ref: str
    h1_review_ref: str
    payload: DopplerSharePayload = field(repr=False)
    link: PrivateShareLink = field(repr=False)

    def __repr__(self) -> str:
        return f"PrivateDopplerShareCapture(capture_ref={self.capture_ref!r}, secrets=REDACTED)"


@dataclass(frozen=True, repr=False)
class PrivateDopplerPendingPayload:
    pending_ref: str
    receipt_id: str
    envelope_id: str
    reviewed_form_ref: str
    h1_review_ref: str
    payload: DopplerSharePayload = field(repr=False)

    def __repr__(self) -> str:
        return (
            "PrivateDopplerPendingPayload("
            f"pending_ref={self.pending_ref!r}, secrets=REDACTED)"
        )


@dataclass(frozen=True, repr=False)
class PrivateDopplerResponseDiagnostic:
    diagnostic_ref: str
    receipt_id: str
    envelope_id: str
    reviewed_form_ref: str
    h1_review_ref: str
    status: int
    headers: dict[str, str] = field(repr=False)
    headers_filtered: bool
    headers_truncated: bool
    body: bytes = field(repr=False)

    def __repr__(self) -> str:
        return (
            "PrivateDopplerResponseDiagnostic("
            f"diagnostic_ref={self.diagnostic_ref!r}, response=REDACTED)"
        )


def _material(
    receipt_id: str, envelope_id: str, reviewed_form_ref: str,
    h1_review_ref: str, payload: DopplerSharePayload, link: PrivateShareLink,
    created_at: float,
) -> dict[str, Any]:
    if (
        type(receipt_id) is not str or _RECEIPT.fullmatch(receipt_id) is None
        or type(envelope_id) is not str or _ENVELOPE.fullmatch(envelope_id) is None
        or type(reviewed_form_ref) is not str or _FORM.fullmatch(reviewed_form_ref) is None
        or type(h1_review_ref) is not str or _REVIEW.fullmatch(h1_review_ref) is None
        or type(payload) is not DopplerSharePayload
        or type(link) is not PrivateShareLink
        or link.hashed_password != payload.hashed_password
        or link.fragment != payload.passphrase
        or type(created_at) is not float or not 0 < created_at < time.time() + 60
    ):
        raise DopplerPrivateStoreError("doppler_private_capture_invalid")
    return {
        "schema_version": 1,
        "receipt_id": receipt_id,
        "envelope_id": envelope_id,
        "reviewed_form_ref": reviewed_form_ref,
        "h1_review_ref": h1_review_ref,
        "created_at": created_at,
        "payload": {
            "canary": payload.canary,
            "passphrase": payload.passphrase,
            "encrypted_secret": payload.encrypted_secret,
            "hashed_password": payload.hashed_password,
            "encryption_kdf": payload.encryption_kdf,
            "encryption_salt_rounds": payload.encryption_salt_rounds,
        },
        "full_link": link.full_url,
    }


def _pending_material(
    receipt_id: str, envelope_id: str, reviewed_form_ref: str,
    h1_review_ref: str, payload: DopplerSharePayload, created_at: float,
) -> dict[str, Any]:
    if (
        type(receipt_id) is not str or _RECEIPT.fullmatch(receipt_id) is None
        or type(envelope_id) is not str or _ENVELOPE.fullmatch(envelope_id) is None
        or type(reviewed_form_ref) is not str or _FORM.fullmatch(reviewed_form_ref) is None
        or type(h1_review_ref) is not str or _REVIEW.fullmatch(h1_review_ref) is None
        or type(payload) is not DopplerSharePayload
        or type(created_at) is not float or not 0 < created_at < time.time() + 60
    ):
        raise DopplerPrivateStoreError("doppler_private_pending_invalid")
    return {
        "schema_version": 1,
        "receipt_id": receipt_id,
        "envelope_id": envelope_id,
        "reviewed_form_ref": reviewed_form_ref,
        "h1_review_ref": h1_review_ref,
        "created_at": created_at,
        "payload": {
            "canary": payload.canary,
            "passphrase": payload.passphrase,
            "encrypted_secret": payload.encrypted_secret,
            "hashed_password": payload.hashed_password,
            "encryption_kdf": payload.encryption_kdf,
            "encryption_salt_rounds": payload.encryption_salt_rounds,
        },
    }


class DopplerPrivateShareStore:
    """Exclusive 0600 capture files under a checked 0700 directory."""

    def __init__(self, root: Path | None = None) -> None:
        if root is None:
            data_dir = os.environ.get("SENTINEL_DATA_DIR")
            root = (
                Path(data_dir) / "h1_doppler_private_shares"
                if data_dir else Path.home() / ".sentinelforge" / "h1_doppler_private_shares"
            )
        if not isinstance(root, Path):
            raise DopplerPrivateStoreError("doppler_private_root_invalid")
        root = root.expanduser()
        if not root.is_absolute():
            raise DopplerPrivateStoreError("doppler_private_root_invalid")
        self._root = root
        self._receipts = BehavioralReceiptStore(root)

    def _check_parent_links(self) -> None:
        cursor = Path(self._root.anchor)
        for component in self._root.parts[1:]:
            cursor = cursor / component
            try:
                metadata = cursor.lstat()
            except FileNotFoundError:
                continue
            except OSError as exc:
                raise DopplerPrivateStoreError("doppler_private_root_invalid") from exc
            if stat.S_ISLNK(metadata.st_mode):
                raise DopplerPrivateStoreError("doppler_private_root_symlink")

    @staticmethod
    def _read_record(
        root_fd: int, name: str, *, max_bytes: int = _MAX_BYTES,
    ) -> dict[str, Any]:
        descriptor = os.open(
            name, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0), dir_fd=root_fd,
        )
        try:
            info = os.fstat(descriptor)
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_uid != os.geteuid()
                or stat.S_IMODE(info.st_mode) != 0o600
                or info.st_size > max_bytes
            ):
                raise DopplerPrivateStoreError("doppler_private_capture_unsafe")
            with os.fdopen(descriptor, "rb", closefd=False) as stream:
                raw = stream.read(max_bytes + 1)
        finally:
            os.close(descriptor)
        if len(raw) > max_bytes:
            raise DopplerPrivateStoreError("doppler_private_capture_unsafe")
        def unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
            value: dict[str, Any] = {}
            for key, item in pairs:
                if key in value:
                    raise DopplerPrivateStoreError("doppler_private_capture_invalid")
                value[key] = item
            return value
        try:
            record = json.loads(raw, object_pairs_hook=unique)
        except (UnicodeError, ValueError) as exc:
            raise DopplerPrivateStoreError("doppler_private_capture_invalid") from exc
        if type(record) is not dict:
            raise DopplerPrivateStoreError("doppler_private_capture_invalid")
        return record

    @staticmethod
    def _validated_capture(
        record: dict[str, Any], capture_ref: str, now: float,
    ) -> PrivateDopplerShareCapture:
        try:
            if type(record) is not dict or set(record) != {
                "capture_ref", "schema_version", "receipt_id", "envelope_id",
                "reviewed_form_ref", "h1_review_ref", "created_at", "payload", "full_link",
            } or record["schema_version"] != 1 or record["capture_ref"] != capture_ref:
                raise DopplerPrivateStoreError("doppler_private_capture_invalid")
            if (
                type(record["created_at"]) is not float
                or record["created_at"] + _CAPTURE_MAX_AGE_SECONDS < now
            ):
                raise DopplerPrivateStoreError("doppler_private_capture_expired")
            fields = record["payload"]
            if type(fields) is not dict or set(fields) != {
                "canary", "passphrase", "encrypted_secret", "hashed_password",
                "encryption_kdf", "encryption_salt_rounds",
            }:
                raise DopplerPrivateStoreError("doppler_private_capture_invalid")
            payload = DopplerSharePayload(**fields)
            link = parse_private_share_link(
                record["full_link"], expected_hashed_password=payload.hashed_password,
            )
            material = _material(
                record["receipt_id"], record["envelope_id"],
                record["reviewed_form_ref"], record["h1_review_ref"],
                payload, link, record["created_at"],
            )
            if stable_hash("h1_doppler_share_capture", material) != capture_ref:
                raise DopplerPrivateStoreError("doppler_private_capture_invalid")
        except DopplerPrivateStoreError:
            raise
        except (KeyError, TypeError, ValueError, UnicodeError) as exc:
            raise DopplerPrivateStoreError("doppler_private_capture_invalid") from exc
        return PrivateDopplerShareCapture(
            capture_ref, record["receipt_id"], record["envelope_id"],
            record["reviewed_form_ref"], record["h1_review_ref"], payload, link,
        )


    @staticmethod
    def _sweep_locked(root_fd: int, now: float) -> None:
        active = 0
        for name in os.listdir(root_fd):
            if not re.fullmatch(r"h1_doppler_share_capture:[0-9a-f]{64}\.json", name):
                continue
            record = DopplerPrivateShareStore._read_record(root_fd, name)
            created_at = record.get("created_at")
            if (
                type(created_at) is not float or not 0 < created_at <= now + 60
                or type(record.get("capture_ref")) is not str
                or record["capture_ref"] + ".json" != name
            ):
                raise DopplerPrivateStoreError("doppler_private_capture_invalid")
            if created_at + _CAPTURE_MAX_AGE_SECONDS < now:
                os.unlink(name, dir_fd=root_fd)
            else:
                DopplerPrivateShareStore._validated_capture(
                    record, record["capture_ref"], now,
                )
                active += 1
        os.fsync(root_fd)
        if active >= _MAX_ENTRIES:
            raise DopplerPrivateStoreError("doppler_private_capture_limit")

    @staticmethod
    def _lock(root_fd: int) -> int:
        descriptor = os.open(
            ".doppler-private.lock",
            os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0),
            0o600, dir_fd=root_fd,
        )
        info = os.fstat(descriptor)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) != 0o600
        ):
            os.close(descriptor)
            raise DopplerPrivateStoreError("doppler_private_lock_unsafe")
        fcntl.flock(descriptor, fcntl.LOCK_EX)
        return descriptor

    def preflight(self) -> None:
        self._check_parent_links()
        try:
            self._receipts.preflight()
            root_fd = self._receipts._open_root()
            try:
                lock_fd = self._lock(root_fd)
                try:
                    self._sweep_locked(root_fd, time.time())
                finally:
                    fcntl.flock(lock_fd, fcntl.LOCK_UN)
                    os.close(lock_fd)
            finally:
                os.close(root_fd)
        except (OSError, ReceiptStoreError) as exc:
            raise DopplerPrivateStoreError("doppler_private_store_unavailable") from exc

    def save(
        self, *, receipt_id: str, envelope_id: str,
        reviewed_form_ref: str, h1_review_ref: str,
        payload: DopplerSharePayload, link: PrivateShareLink,
    ) -> PrivateDopplerShareCapture:
        self._check_parent_links()
        material = _material(
            receipt_id, envelope_id, reviewed_form_ref, h1_review_ref,
            payload, link, time.time(),
        )
        capture_ref = stable_hash("h1_doppler_share_capture", material)
        record = {"capture_ref": capture_ref, **material}
        encoded = json.dumps(record, sort_keys=True, separators=(",", ":"))
        if len(encoded.encode("utf-8")) > _MAX_BYTES:
            raise DopplerPrivateStoreError("doppler_private_capture_too_large")
        name = f"{capture_ref}.json"
        try:
            root_fd = self._receipts._open_root()
            try:
                lock_fd = self._lock(root_fd)
                try:
                    self._sweep_locked(root_fd, time.time())
                    BehavioralReceiptStore._link_exclusive_at(root_fd, name, encoded)
                    os.fsync(root_fd)
                finally:
                    fcntl.flock(lock_fd, fcntl.LOCK_UN)
                    os.close(lock_fd)
            finally:
                os.close(root_fd)
        except (OSError, ReceiptStoreError) as exc:
            raise DopplerPrivateStoreError("doppler_private_capture_write_failed") from exc
        return PrivateDopplerShareCapture(
            capture_ref, receipt_id, envelope_id, reviewed_form_ref,
            h1_review_ref, payload, link,
        )

    def load(self, capture_ref: str) -> PrivateDopplerShareCapture:
        if type(capture_ref) is not str or _REF.fullmatch(capture_ref) is None:
            raise DopplerPrivateStoreError("doppler_private_capture_ref_invalid")
        self._check_parent_links()
        try:
            root_fd = self._receipts._open_root(create=False)
            try:
                record = self._read_record(root_fd, f"{capture_ref}.json")
            finally:
                os.close(root_fd)
        except (OSError, ReceiptStoreError) as exc:
            raise DopplerPrivateStoreError("doppler_private_capture_unavailable") from exc
        return self._validated_capture(record, capture_ref, time.time())


class DopplerPrivatePendingPayloadStore(DopplerPrivateShareStore):
    """Exclusive pre-POST custody for one synthetic payload per trial receipt."""

    def __init__(self, root: Path | None = None) -> None:
        if root is None:
            data_dir = os.environ.get("SENTINEL_DATA_DIR")
            root = (
                Path(data_dir) / "h1_doppler_pending_payloads"
                if data_dir else Path.home() / ".sentinelforge" / "h1_doppler_pending_payloads"
            )
        super().__init__(root)

    @staticmethod
    def _pending_ref(receipt_id: str) -> str:
        if type(receipt_id) is not str or _RECEIPT.fullmatch(receipt_id) is None:
            raise DopplerPrivateStoreError("doppler_private_pending_invalid")
        return stable_hash("h1_doppler_share_pending_payload", {
            "schema_version": 1, "receipt_id": receipt_id,
        })

    @classmethod
    def _validated_pending(
        cls, record: dict[str, Any], pending_ref: str, now: float,
    ) -> PrivateDopplerPendingPayload:
        try:
            if (
                type(record) is not dict
                or set(record) != {
                    "pending_ref", "integrity_ref", "schema_version", "receipt_id",
                    "envelope_id", "reviewed_form_ref", "h1_review_ref", "created_at",
                    "payload",
                }
                or record["schema_version"] != 1
                or record["pending_ref"] != pending_ref
                or cls._pending_ref(record["receipt_id"]) != pending_ref
                or type(record["created_at"]) is not float
            ):
                raise DopplerPrivateStoreError("doppler_private_pending_invalid")
            if record["created_at"] + _CAPTURE_MAX_AGE_SECONDS < now:
                raise DopplerPrivateStoreError("doppler_private_pending_expired")
            fields = record["payload"]
            if type(fields) is not dict or set(fields) != {
                "canary", "passphrase", "encrypted_secret", "hashed_password",
                "encryption_kdf", "encryption_salt_rounds",
            }:
                raise DopplerPrivateStoreError("doppler_private_pending_invalid")
            payload = DopplerSharePayload(**fields)
            material = _pending_material(
                record["receipt_id"], record["envelope_id"],
                record["reviewed_form_ref"], record["h1_review_ref"],
                payload, record["created_at"],
            )
            if (
                material != {key: record[key] for key in material}
                or record["integrity_ref"] != stable_hash(
                    "h1_doppler_share_pending_payload_integrity", material,
                )
            ):
                raise DopplerPrivateStoreError("doppler_private_pending_invalid")
        except DopplerPrivateStoreError:
            raise
        except (KeyError, TypeError, ValueError, UnicodeError) as exc:
            raise DopplerPrivateStoreError("doppler_private_pending_invalid") from exc
        return PrivateDopplerPendingPayload(
            pending_ref, record["receipt_id"], record["envelope_id"],
            record["reviewed_form_ref"], record["h1_review_ref"], payload,
        )

    @classmethod
    def _sweep_pending_locked(cls, root_fd: int, now: float) -> None:
        active = 0
        for name in os.listdir(root_fd):
            if re.fullmatch(r"h1_doppler_share_pending_payload:[0-9a-f]{64}\.json", name) is None:
                continue
            record = cls._read_record(root_fd, name)
            pending_ref = record.get("pending_ref")
            created_at = record.get("created_at")
            if (
                type(pending_ref) is not str
                or pending_ref + ".json" != name
                or type(created_at) is not float
                or not 0 < created_at <= now + 60
            ):
                raise DopplerPrivateStoreError("doppler_private_pending_invalid")
            if created_at + _CAPTURE_MAX_AGE_SECONDS < now:
                os.unlink(name, dir_fd=root_fd)
            else:
                cls._validated_pending(record, pending_ref, now)
                active += 1
        os.fsync(root_fd)
        if active >= _MAX_ENTRIES:
            raise DopplerPrivateStoreError("doppler_private_pending_limit")

    def preflight(self) -> None:
        self._check_parent_links()
        try:
            self._receipts.preflight()
            root_fd = self._receipts._open_root()
            try:
                lock_fd = self._lock(root_fd)
                try:
                    self._sweep_pending_locked(root_fd, time.time())
                finally:
                    fcntl.flock(lock_fd, fcntl.LOCK_UN)
                    os.close(lock_fd)
            finally:
                os.close(root_fd)
        except (OSError, ReceiptStoreError) as exc:
            raise DopplerPrivateStoreError("doppler_private_pending_unavailable") from exc

    def save_pending_payload(
        self, *, receipt_id: str, envelope_id: str,
        reviewed_form_ref: str, h1_review_ref: str, payload: DopplerSharePayload,
    ) -> PrivateDopplerPendingPayload:
        self._check_parent_links()
        material = _pending_material(
            receipt_id, envelope_id, reviewed_form_ref, h1_review_ref,
            payload, time.time(),
        )
        pending_ref = self._pending_ref(receipt_id)
        record = {
            "pending_ref": pending_ref,
            "integrity_ref": stable_hash(
                "h1_doppler_share_pending_payload_integrity", material,
            ),
            **material,
        }
        encoded = json.dumps(record, sort_keys=True, separators=(",", ":"))
        if len(encoded.encode("utf-8")) > _MAX_BYTES:
            raise DopplerPrivateStoreError("doppler_private_pending_too_large")
        try:
            root_fd = self._receipts._open_root()
            try:
                lock_fd = self._lock(root_fd)
                try:
                    self._sweep_pending_locked(root_fd, time.time())
                    BehavioralReceiptStore._link_exclusive_at(
                        root_fd, f"{pending_ref}.json", encoded,
                    )
                    os.fsync(root_fd)
                finally:
                    fcntl.flock(lock_fd, fcntl.LOCK_UN)
                    os.close(lock_fd)
            finally:
                os.close(root_fd)
        except (OSError, ReceiptStoreError) as exc:
            raise DopplerPrivateStoreError("doppler_private_pending_write_failed") from exc
        return PrivateDopplerPendingPayload(
            pending_ref, receipt_id, envelope_id, reviewed_form_ref,
            h1_review_ref, payload,
        )

    def load_pending_payload(self, pending_ref: str) -> PrivateDopplerPendingPayload:
        if type(pending_ref) is not str or _PENDING_REF.fullmatch(pending_ref) is None:
            raise DopplerPrivateStoreError("doppler_private_pending_ref_invalid")
        self._check_parent_links()
        try:
            root_fd = self._receipts._open_root(create=False)
            try:
                record = self._read_record(root_fd, f"{pending_ref}.json")
            finally:
                os.close(root_fd)
        except (OSError, ReceiptStoreError) as exc:
            raise DopplerPrivateStoreError("doppler_private_pending_unavailable") from exc
        return self._validated_pending(record, pending_ref, time.time())


class DopplerPrivateResponseStore(DopplerPrivateShareStore):
    """Bounded target response diagnostics, never public response data."""

    def __init__(self, root: Path | None = None) -> None:
        if root is None:
            data_dir = os.environ.get("SENTINEL_DATA_DIR")
            root = (
                Path(data_dir) / "h1_doppler_private_responses"
                if data_dir else Path.home() / ".sentinelforge" / "h1_doppler_private_responses"
            )
        super().__init__(root)

    @staticmethod
    def _capture_headers(
        headers: dict[str, str],
    ) -> tuple[dict[str, str], bool, bool]:
        if type(headers) is not dict:
            raise DopplerPrivateStoreError("doppler_private_response_invalid")
        selected: dict[str, str] = {}
        filtered = False
        truncated = False
        for raw_key, value in headers.items():
            if type(raw_key) is not str or type(value) is not str:
                raise DopplerPrivateStoreError("doppler_private_response_invalid")
            key = raw_key.lower()
            if key not in _RESPONSE_HEADERS:
                filtered = True
                continue
            if key in selected or any(character in value for character in "\r\n\0"):
                raise DopplerPrivateStoreError("doppler_private_response_invalid")
            if len(value) > _MAX_HEADER_VALUE_CHARS:
                value = value[:_MAX_HEADER_VALUE_CHARS]
                truncated = True
            selected[key] = value
        return selected, filtered, truncated

    @staticmethod
    def _response_material(
        *, receipt_id: str, envelope_id: str, reviewed_form_ref: str,
        h1_review_ref: str, created_at: float, status: int,
        headers: dict[str, str], headers_filtered: bool,
        headers_truncated: bool, body: bytes,
    ) -> dict[str, Any]:
        if (
            type(receipt_id) is not str or _RECEIPT.fullmatch(receipt_id) is None
            or type(envelope_id) is not str or _ENVELOPE.fullmatch(envelope_id) is None
            or type(reviewed_form_ref) is not str or _FORM.fullmatch(reviewed_form_ref) is None
            or type(h1_review_ref) is not str or _REVIEW.fullmatch(h1_review_ref) is None
            or type(created_at) is not float or not 0 < created_at < time.time() + 60
            or type(status) is not int or not 100 <= status <= 599
            or type(body) is not bytes or len(body) > _MAX_RESPONSE_BYTES
            or type(headers) is not dict
            or type(headers_filtered) is not bool
            or type(headers_truncated) is not bool
            or any(
                type(key) is not str or key not in _RESPONSE_HEADERS
                or type(value) is not str
                or len(value) > _MAX_HEADER_VALUE_CHARS
                or any(character in value for character in "\r\n\0")
                for key, value in headers.items()
            )
            or len(json.dumps(headers, sort_keys=True).encode("utf-8")) > _MAX_HEADER_BYTES
        ):
            raise DopplerPrivateStoreError("doppler_private_response_invalid")
        return {
            "schema_version": 1,
            "receipt_id": receipt_id,
            "envelope_id": envelope_id,
            "reviewed_form_ref": reviewed_form_ref,
            "h1_review_ref": h1_review_ref,
            "created_at": created_at,
            "status": status,
            "headers": headers,
            "headers_filtered": headers_filtered,
            "headers_truncated": headers_truncated,
            "body_base64": base64.b64encode(body).decode("ascii"),
        }

    @classmethod
    def _validated_response(
        cls, record: dict[str, Any], diagnostic_ref: str, now: float,
    ) -> PrivateDopplerResponseDiagnostic:
        try:
            if (
                type(record) is not dict
                or set(record) != {
                    "diagnostic_ref", "integrity_ref", "schema_version", "receipt_id",
                    "envelope_id", "reviewed_form_ref", "h1_review_ref", "created_at",
                    "status", "headers", "headers_filtered", "headers_truncated",
                    "body_base64",
                }
                or record["diagnostic_ref"] != diagnostic_ref
                or type(record["body_base64"]) is not str
                or type(record["created_at"]) is not float
                or record["created_at"] + _DIAGNOSTIC_MAX_AGE_SECONDS < now
            ):
                raise DopplerPrivateStoreError("doppler_private_response_invalid")
            body = base64.b64decode(record["body_base64"], validate=True)
            material = cls._response_material(
                receipt_id=record["receipt_id"], envelope_id=record["envelope_id"],
                reviewed_form_ref=record["reviewed_form_ref"],
                h1_review_ref=record["h1_review_ref"],
                created_at=record["created_at"], status=record["status"],
                headers=record["headers"],
                headers_filtered=record["headers_filtered"],
                headers_truncated=record["headers_truncated"], body=body,
            )
            if (
                material != {key: record[key] for key in material}
                or record["integrity_ref"] != stable_hash(
                    "h1_doppler_share_diagnostic_integrity", material,
                )
            ):
                raise DopplerPrivateStoreError("doppler_private_response_invalid")
        except DopplerPrivateStoreError:
            raise
        except (KeyError, TypeError, ValueError, UnicodeError) as exc:
            raise DopplerPrivateStoreError("doppler_private_response_invalid") from exc
        return PrivateDopplerResponseDiagnostic(
            diagnostic_ref, record["receipt_id"], record["envelope_id"],
            record["reviewed_form_ref"], record["h1_review_ref"],
            record["status"], record["headers"], record["headers_filtered"],
            record["headers_truncated"], body,
        )

    @classmethod
    def _sweep_responses_locked(cls, root_fd: int, now: float) -> int:
        active = 0
        for name in os.listdir(root_fd):
            if re.fullmatch(r"h1_doppler_share_diagnostic:[0-9a-f]{64}\.json", name) is None:
                continue
            record = cls._read_record(root_fd, name, max_bytes=_MAX_DIAGNOSTIC_BYTES)
            diagnostic_ref = record.get("diagnostic_ref")
            created_at = record.get("created_at")
            if (
                type(diagnostic_ref) is not str
                or diagnostic_ref + ".json" != name
                or type(created_at) is not float
                or not 0 < created_at <= now + 60
            ):
                raise DopplerPrivateStoreError("doppler_private_response_invalid")
            if created_at + _DIAGNOSTIC_MAX_AGE_SECONDS < now:
                os.unlink(name, dir_fd=root_fd)
            else:
                cls._validated_response(record, diagnostic_ref, now)
                active += 1
        os.fsync(root_fd)
        if active >= _MAX_RESPONSE_ENTRIES:
            raise DopplerPrivateStoreError("doppler_private_response_limit")
        return active

    def preflight(self) -> None:
        self.preflight_capacity(1)

    def preflight_capacity(self, additional: int) -> None:
        """Require room for a whole bounded response sequence before target work."""

        if type(additional) is not int or not 1 <= additional <= _MAX_RESPONSE_ENTRIES:
            raise DopplerPrivateStoreError("doppler_private_response_capacity_invalid")
        self._check_parent_links()
        try:
            self._receipts.preflight()
            root_fd = self._receipts._open_root()
            try:
                lock_fd = self._lock(root_fd)
                try:
                    active = self._sweep_responses_locked(root_fd, time.time())
                    if active + additional > _MAX_RESPONSE_ENTRIES:
                        raise DopplerPrivateStoreError("doppler_private_response_limit")
                finally:
                    fcntl.flock(lock_fd, fcntl.LOCK_UN)
                    os.close(lock_fd)
            finally:
                os.close(root_fd)
        except (OSError, ReceiptStoreError) as exc:
            raise DopplerPrivateStoreError("doppler_private_response_unavailable") from exc

    def save_response(
        self, *, receipt_id: str, envelope_id: str, reviewed_form_ref: str,
        h1_review_ref: str, status: int, headers: dict[str, str], body: bytes,
    ) -> PrivateDopplerResponseDiagnostic:
        self._check_parent_links()
        selected_headers, headers_filtered, headers_truncated = self._capture_headers(headers)
        material = self._response_material(
            receipt_id=receipt_id, envelope_id=envelope_id,
            reviewed_form_ref=reviewed_form_ref, h1_review_ref=h1_review_ref,
            created_at=time.time(), status=status, headers=selected_headers,
            headers_filtered=headers_filtered,
            headers_truncated=headers_truncated, body=body,
        )
        diagnostic_ref = "h1_doppler_share_diagnostic:" + secrets.token_hex(32)
        record = {
            "diagnostic_ref": diagnostic_ref,
            "integrity_ref": stable_hash("h1_doppler_share_diagnostic_integrity", material),
            **material,
        }
        encoded = json.dumps(record, sort_keys=True, separators=(",", ":"))
        if len(encoded.encode("utf-8")) > _MAX_DIAGNOSTIC_BYTES:
            raise DopplerPrivateStoreError("doppler_private_response_too_large")
        try:
            root_fd = self._receipts._open_root()
            try:
                lock_fd = self._lock(root_fd)
                try:
                    self._sweep_responses_locked(root_fd, time.time())
                    BehavioralReceiptStore._link_exclusive_at(
                        root_fd, f"{diagnostic_ref}.json", encoded,
                    )
                    os.fsync(root_fd)
                finally:
                    fcntl.flock(lock_fd, fcntl.LOCK_UN)
                    os.close(lock_fd)
            finally:
                os.close(root_fd)
        except (OSError, ReceiptStoreError) as exc:
            raise DopplerPrivateStoreError("doppler_private_response_write_failed") from exc
        return PrivateDopplerResponseDiagnostic(
            diagnostic_ref, receipt_id, envelope_id, reviewed_form_ref,
            h1_review_ref, status, selected_headers, headers_filtered,
            headers_truncated, body,
        )

    def load_response(self, diagnostic_ref: str) -> PrivateDopplerResponseDiagnostic:
        if type(diagnostic_ref) is not str or _DIAGNOSTIC_REF.fullmatch(diagnostic_ref) is None:
            raise DopplerPrivateStoreError("doppler_private_response_ref_invalid")
        self._check_parent_links()
        try:
            root_fd = self._receipts._open_root(create=False)
            try:
                record = self._read_record(
                    root_fd, f"{diagnostic_ref}.json", max_bytes=_MAX_DIAGNOSTIC_BYTES,
                )
            finally:
                os.close(root_fd)
        except (OSError, ReceiptStoreError) as exc:
            raise DopplerPrivateStoreError("doppler_private_response_unavailable") from exc
        return self._validated_response(record, diagnostic_ref, time.time())


__all__ = [
    "DopplerPrivateShareStore", "DopplerPrivateStoreError", "PrivateDopplerShareCapture",
    "DopplerPrivatePendingPayloadStore", "PrivateDopplerPendingPayload",
    "DopplerPrivateResponseStore", "PrivateDopplerResponseDiagnostic",
]
