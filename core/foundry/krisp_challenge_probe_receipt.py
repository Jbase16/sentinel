"""One-use local budget and redacted receipt for a Krisp challenge probe.

This store does not grant target authority. The caller must check the signed
envelope and current H1 admissions before reserving, then claim each action
before dispatch. A partial receipt or uncertain terminal write fails closed.
"""

from __future__ import annotations

import fcntl
import json
import os
import re
import secrets
import stat
import time
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator, Mapping

from core.foundry.krisp_stage_recipe import SIGNUP_URL


_MARKER = re.compile(r"h1_active_review_sha256:[0-9a-f]{64}\Z")
_IDENTIFIER = re.compile(r"[0-9a-f]{32}\Z")
_GOOGLE_ENDPOINT = re.compile(
    r"/recaptcha/(?:enterprise\.js|(?:enterprise|api2)/"
    r"(?:anchor|bframe|frame|reload|replace|verify|userverify|clr|webworker|payload))\Z"
)
_GSTATIC_ASSET = re.compile(
    r"/recaptcha/releases/[A-Za-z0-9_-]{1,80}/"
    r"(recaptcha__[A-Za-z0-9_-]{1,24}\.js|styles__[A-Za-z0-9_-]{1,24}\.css)\Z"
)
_BUDGET = {"navigation": 1, "loader": 1, "execute": 1}
_PHASE_VALUES = {
    "loader": frozenset({"loaded", "failed", "timed_out", "unobserved"}),
    "ready": frozenset({"ready", "failed", "timed_out", "unobserved"}),
    "execute": frozenset({"resolved", "failed", "timed_out", "unobserved"}),
}
_RESOURCE_KINDS = frozenset({"script", "iframe", "performance"})
_RESOURCE_ORIGINS = frozenset({
    "https://www.google.com",
    "https://recaptcha.google.com",
    "https://www.gstatic.com",
})
_ERROR_CODES = frozenset({
    "h1_admission_changed", "native_unavailable", "navigation_failed",
    "loader_failed", "execute_failed", "probe_failed",
})
_MAX_RECEIPT_BYTES = 16_384


class KrispChallengeProbeReceiptError(ValueError):
    """A one-use probe budget is invalid, exhausted, or unavailable."""


@dataclass(frozen=True)
class ProbeReservation:
    envelope_id: str
    receipt_id: str
    app_marker: str
    api_marker: str
    target_url: str


def _validate_identity(
    envelope_id: str, app_marker: str, api_marker: str, target_url: str,
) -> None:
    if (
        not isinstance(envelope_id, str)
        or _IDENTIFIER.fullmatch(envelope_id) is None
        or not isinstance(app_marker, str)
        or _MARKER.fullmatch(app_marker) is None
        or not isinstance(api_marker, str)
        or _MARKER.fullmatch(api_marker) is None
        or app_marker == api_marker
        or target_url != SIGNUP_URL
    ):
        raise KrispChallengeProbeReceiptError("invalid Krisp probe binding")


def _directory_descriptor() -> int:
    raw = os.environ.get("SENTINEL_DATA_DIR", "")
    root = Path(raw)
    if not raw or not root.is_absolute():
        raise KrispChallengeProbeReceiptError("isolated data directory is required")
    try:
        root_info = root.lstat()
        if (
            not stat.S_ISDIR(root_info.st_mode)
            or root_info.st_uid != os.geteuid()
            or stat.S_IMODE(root_info.st_mode) & 0o022
        ):
            raise KrispChallengeProbeReceiptError("unsafe probe data directory")
        child = root / "krisp-challenge-probes"
        try:
            child.mkdir(mode=0o700)
        except FileExistsError:
            pass
        child_info = child.lstat()
        if (
            not stat.S_ISDIR(child_info.st_mode)
            or child_info.st_uid != os.geteuid()
            or stat.S_IMODE(child_info.st_mode) != 0o700
        ):
            raise KrispChallengeProbeReceiptError("unsafe probe receipt directory")
        return os.open(
            child, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
            | getattr(os, "O_NOFOLLOW", 0),
        )
    except OSError as exc:
        raise KrispChallengeProbeReceiptError("probe receipt directory unavailable") from exc


def _receipt_name(envelope_id: str) -> str:
    return f"probe-{envelope_id}.json"


def _serialized(record: Mapping[str, Any]) -> bytes:
    encoded = json.dumps(record, sort_keys=True, separators=(",", ":")).encode("utf-8")
    if len(encoded) > _MAX_RECEIPT_BYTES:
        raise KrispChallengeProbeReceiptError("probe receipt exceeds size limit")
    return encoded


def _write_all(descriptor: int, payload: bytes) -> None:
    offset = 0
    while offset < len(payload):
        written = os.write(descriptor, payload[offset:])
        if written <= 0:
            raise OSError("probe receipt write failed")
        offset += written


def _read_record(root_descriptor: int, name: str) -> dict[str, Any]:
    descriptor = os.open(
        name, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0),
        dir_fd=root_descriptor,
    )
    try:
        info = os.fstat(descriptor)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) != 0o600
            or info.st_size > _MAX_RECEIPT_BYTES
        ):
            raise KrispChallengeProbeReceiptError("unsafe probe receipt")
        with os.fdopen(descriptor, "rb", closefd=False) as stream:
            payload = stream.read(_MAX_RECEIPT_BYTES + 1)
        if len(payload) > _MAX_RECEIPT_BYTES:
            raise KrispChallengeProbeReceiptError("probe receipt exceeds size limit")
        record = json.loads(payload)
        if not isinstance(record, dict):
            raise KrispChallengeProbeReceiptError("invalid probe receipt")
        return record
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise KrispChallengeProbeReceiptError("invalid probe receipt") from exc
    finally:
        os.close(descriptor)


def _verify_record(record: dict[str, Any], reservation: ProbeReservation) -> None:
    if (
        record.get("schema_version") != 1
        or record.get("envelope_id") != reservation.envelope_id
        or record.get("receipt_id") != reservation.receipt_id
        or record.get("app_marker") != reservation.app_marker
        or record.get("api_marker") != reservation.api_marker
        or record.get("target_url") != reservation.target_url
        or record.get("budget") != _BUDGET
        or record.get("state") != "reserved"
        or not isinstance(record.get("claims"), dict)
        or set(record["claims"]) != set(_BUDGET)
        or any(type(value) is not bool for value in record["claims"].values())
    ):
        raise KrispChallengeProbeReceiptError("probe reservation changed")


@contextmanager
def _locked(root_descriptor: int, envelope_id: str) -> Iterator[None]:
    descriptor = os.open(
        f"probe-{envelope_id}.lock",
        os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0),
        0o600, dir_fd=root_descriptor,
    )
    try:
        info = os.fstat(descriptor)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) != 0o600
        ):
            raise KrispChallengeProbeReceiptError("unsafe probe receipt lock")
        fcntl.flock(descriptor, fcntl.LOCK_EX)
        yield
    finally:
        fcntl.flock(descriptor, fcntl.LOCK_UN)
        os.close(descriptor)


def _replace_record(root_descriptor: int, name: str, record: dict[str, Any]) -> None:
    temporary = f".{name}.{secrets.token_hex(8)}.tmp"
    descriptor = os.open(
        temporary,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
        0o600, dir_fd=root_descriptor,
    )
    try:
        try:
            _write_all(descriptor, _serialized(record))
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
        os.replace(
            temporary, name,
            src_dir_fd=root_descriptor, dst_dir_fd=root_descriptor,
        )
        os.fsync(root_descriptor)
    finally:
        try:
            os.unlink(temporary, dir_fd=root_descriptor)
        except FileNotFoundError:
            pass


def reserve(
    envelope_id: str, app_marker: str, api_marker: str, target_url: str,
) -> ProbeReservation:
    """Durably reserve one exact, one-use probe before any stage request."""

    _validate_identity(envelope_id, app_marker, api_marker, target_url)
    reservation = ProbeReservation(
        envelope_id=envelope_id,
        receipt_id=secrets.token_hex(16),
        app_marker=app_marker,
        api_marker=api_marker,
        target_url=target_url,
    )
    record: dict[str, Any] = {
        "schema_version": 1,
        "state": "reserved",
        "envelope_id": envelope_id,
        "receipt_id": reservation.receipt_id,
        "app_marker": app_marker,
        "api_marker": api_marker,
        "target_url": target_url,
        "budget": dict(_BUDGET),
        "claims": {action: False for action in _BUDGET},
        "reserved_at": time.time(),
    }
    root_descriptor = _directory_descriptor()
    try:
        try:
            descriptor = os.open(
                _receipt_name(envelope_id),
                os.O_WRONLY | os.O_CREAT | os.O_EXCL
                | getattr(os, "O_NOFOLLOW", 0),
                0o600, dir_fd=root_descriptor,
            )
        except FileExistsError as exc:
            raise KrispChallengeProbeReceiptError(
                "probe envelope budget already reserved"
            ) from exc
        try:
            _write_all(descriptor, _serialized(record))
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
        os.fsync(root_descriptor)
    except OSError as exc:
        raise KrispChallengeProbeReceiptError("probe reservation unavailable") from exc
    finally:
        os.close(root_descriptor)
    return reservation


def claim(reservation: ProbeReservation, action: str) -> None:
    """Consume an action once, in navigation → loader → execute order."""

    if not isinstance(reservation, ProbeReservation) or action not in _BUDGET:
        raise KrispChallengeProbeReceiptError("invalid probe action")
    _validate_identity(
        reservation.envelope_id, reservation.app_marker,
        reservation.api_marker, reservation.target_url,
    )
    root_descriptor = _directory_descriptor()
    try:
        with _locked(root_descriptor, reservation.envelope_id):
            name = _receipt_name(reservation.envelope_id)
            record = _read_record(root_descriptor, name)
            _verify_record(record, reservation)
            claims = record["claims"]
            if claims[action]:
                raise KrispChallengeProbeReceiptError("probe action budget exhausted")
            if action == "loader" and not claims["navigation"]:
                raise KrispChallengeProbeReceiptError("probe navigation not claimed")
            if action == "execute" and not claims["loader"]:
                raise KrispChallengeProbeReceiptError("probe loader not claimed")
            claims[action] = True
            _replace_record(root_descriptor, name, record)
    except OSError as exc:
        raise KrispChallengeProbeReceiptError("probe action claim unavailable") from exc
    finally:
        os.close(root_descriptor)


def _sanitize_result(result: Mapping[str, object] | None) -> dict[str, object]:
    if result is None:
        result = {}
    if not isinstance(result, Mapping) or set(result) - {
        "loader", "ready", "execute", "resources"
    }:
        raise KrispChallengeProbeReceiptError("invalid probe result")
    clean: dict[str, object] = {}
    for phase, values in _PHASE_VALUES.items():
        value = result.get(phase, "unobserved")
        if not isinstance(value, str) or value not in values:
            raise KrispChallengeProbeReceiptError("invalid probe phase result")
        clean[phase] = value
    resources = result.get("resources", [])
    if not isinstance(resources, list) or len(resources) > 32:
        raise KrispChallengeProbeReceiptError("invalid probe resource count")
    clean_resources: list[dict[str, str]] = []
    for event in resources:
        if not isinstance(event, dict) or set(event) != {"kind", "origin", "path"}:
            raise KrispChallengeProbeReceiptError("invalid probe resource")
        kind, origin, path = event["kind"], event["origin"], event["path"]
        if (
            not isinstance(kind, str)
            or kind not in _RESOURCE_KINDS
            or not isinstance(origin, str)
            or origin not in _RESOURCE_ORIGINS
            or not isinstance(path, str)
            or not path.startswith("/recaptcha/")
            or len(path) > 200
            or "?" in path or "#" in path
            or (origin == "https://www.gstatic.com"
                and not path.startswith("/recaptcha/releases/"))
        ):
            raise KrispChallengeProbeReceiptError("invalid probe resource path")
        if origin == "https://www.gstatic.com":
            asset = _GSTATIC_ASSET.fullmatch(path)
            path = (
                f"/recaptcha/releases/*/{asset.group(1)}"
                if asset else "/recaptcha/releases/other"
            )
        elif _GOOGLE_ENDPOINT.fullmatch(path) is None:
            path = "/recaptcha/other"
        item = {"kind": kind, "origin": origin, "path": path}
        if item not in clean_resources:
            clean_resources.append(item)
    clean["resources"] = clean_resources
    return clean


def finish(
    reservation: ProbeReservation, *,
    result: Mapping[str, object] | None = None, error: str | None = None,
) -> dict[str, Any]:
    """Atomically persist one bounded terminal result or redacted error."""

    if not isinstance(reservation, ProbeReservation):
        raise KrispChallengeProbeReceiptError("invalid probe reservation")
    _validate_identity(
        reservation.envelope_id, reservation.app_marker,
        reservation.api_marker, reservation.target_url,
    )
    clean_result = _sanitize_result(result)
    error_code = None if error is None else (
        error if isinstance(error, str) and error in _ERROR_CODES
        else "probe_failed"
    )
    root_descriptor = _directory_descriptor()
    try:
        with _locked(root_descriptor, reservation.envelope_id):
            name = _receipt_name(reservation.envelope_id)
            record = _read_record(root_descriptor, name)
            _verify_record(record, reservation)
            record["state"] = "failed" if error_code else "finished"
            record["result"] = clean_result
            record["error_code"] = error_code
            record["finished_at"] = time.time()
            _replace_record(root_descriptor, name, record)
            return record
    except OSError as exc:
        raise KrispChallengeProbeReceiptError("probe terminal write unavailable") from exc
    finally:
        os.close(root_descriptor)
