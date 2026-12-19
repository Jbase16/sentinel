"""Internal, scan-bound Doppler Share creation and paired first-read experiment.

Only the URL scan runner calls this module. No caller-provided attempt nonce or
mounted route can mint another synthetic Share receipt.
"""

from __future__ import annotations

import os
import re
import stat
import uuid
from pathlib import Path
from typing import Any, Callable, Mapping

from fastapi import HTTPException

from core.base.session import ScanSession
from core.behavior.doppler_share_private_store import (
    DopplerPrivatePendingPayloadStore,
    DopplerPrivateResponseStore,
    DopplerPrivateShareStore,
    DopplerPrivateStoreError,
)
from core.behavior.receipts import BehavioralReceiptStore
from core.bounty.h1_active_admission import H1ActiveAdmission
from core.foundry.authorization import get_envelope
from core.net.egress import scope_context_authorizer
from core.server.routers import h1_doppler_share_effect as effect
from core.server.routers import h1_doppler_share_trial as trial
from core.server.state import get_state


_HEADER_NAME = re.compile(r"[A-Za-z0-9-]{1,64}\Z")
_CAPTURE_REF = re.compile(r"h1_doppler_share_capture:[0-9a-f]{64}\Z")
_OPTIONAL_ATTRIBUTION_HEADER = "x-hackerone-research"


def _scan_stores(
    scan_id: str,
) -> tuple[
    DopplerPrivateShareStore,
    DopplerPrivatePendingPayloadStore,
    DopplerPrivateResponseStore,
]:
    base = Path(os.environ.get("SENTINEL_DATA_DIR") or Path.home() / ".sentinelforge")
    base = base.expanduser()
    if not base.is_absolute():
        raise HTTPException(status_code=409, detail="doppler_scan_data_root_invalid")
    attempts_root = base / "h1_doppler_share_scan_attempts"
    root = attempts_root / scan_id
    stores = (
        DopplerPrivateShareStore(root / "captures"),
        DopplerPrivatePendingPayloadStore(root / "pending"),
        DopplerPrivateResponseStore(root / "responses"),
    )
    try:
        stores[0]._check_parent_links()
        base.mkdir(mode=0o700, parents=True, exist_ok=True)
        attempts_root.mkdir(mode=0o700, exist_ok=True)
        _assert_private_directory(attempts_root)
        root.mkdir(mode=0o700, exist_ok=True)
        _assert_private_directory(root)
        for store in stores:
            store.preflight()
        _sweep_prior_scan_stores(attempts_root, current_id=scan_id)
    except (OSError, DopplerPrivateStoreError, ValueError) as exc:
        raise HTTPException(status_code=409, detail="doppler_scan_private_custody_unavailable") from exc
    return stores


def _assert_private_directory(path: Path) -> None:
    info = path.lstat()
    if (
        not stat.S_ISDIR(info.st_mode)
        or info.st_uid != os.geteuid()
        or stat.S_IMODE(info.st_mode) != 0o700
    ):
        raise DopplerPrivateStoreError("doppler_scan_private_root_unsafe")


def _sweep_prior_scan_stores(attempts_root: Path, *, current_id: str) -> None:
    """Apply each private store's existing TTL when a later scan starts.

    Scan-specific subroots prevent the fixed per-store capacity from making
    repeat scans impossible. Revisiting prior roots also prevents those
    partitions from silently escaping the existing access-time expiry sweep.
    """

    _assert_private_directory(attempts_root)
    for entry in attempts_root.iterdir():
        if entry.name == current_id:
            continue
        try:
            parsed = uuid.UUID(entry.name)
            valid_name = parsed.version == 4 and str(parsed) == entry.name
        except (TypeError, ValueError):
            valid_name = False
        if not valid_name:
            raise DopplerPrivateStoreError("doppler_scan_private_partition_unsafe")
        _assert_private_directory(entry)
        for name, store_type in (
            ("captures", DopplerPrivateShareStore),
            ("pending", DopplerPrivatePendingPayloadStore),
            ("responses", DopplerPrivateResponseStore),
        ):
            path = entry / name
            if path.exists() or path.is_symlink():
                store_type(path).preflight()


def _public_result(
    *, status: str, create_receipt_id: str | None,
    effect_receipt_id: str | None = None, receipt_state: str,
    effect_state: str, orphaned_owned_state_possible: bool,
    request_count: int | None = None,
) -> dict[str, Any]:
    if status not in {
        "paired_read_denied_observed",
        "concurrent_double_read_candidate_cleanup_unverified",
        "aborted",
    } or receipt_state not in {"completed", "aborted"} or (
        effect_state not in {"not_started", "completed", "aborted", "unsettled"}
        or type(orphaned_owned_state_possible) is not bool
    ):
        raise ValueError("Doppler scan result is invalid")
    result: dict[str, Any] = {
        "kind": "h1_doppler_share_scan_attempt",
        "mode": "h1_doppler_share",
        "status": status,
        "source_create_receipt_id": create_receipt_id,
        "effect_state": effect_state,
        "orphaned_owned_state_possible": orphaned_owned_state_possible,
        "finding": None,
        "finding_confirmed": False,
        "finding_authority": False,
        "promotion_authority": False,
        "cleanup_verified": False,
        "server_overlap_verified": False,
        "orchestration_receipt": {
            "receipt_id": effect_receipt_id or create_receipt_id,
            "state": receipt_state,
        },
    }
    if request_count is not None:
        if type(request_count) is not int or not 0 <= request_count <= 6:
            raise ValueError("Doppler scan request count is invalid")
        result["application_request_count"] = request_count
    return result


async def run_h1_doppler_share_scan_attempt(
    *, session: ScanSession, envelope_id: str,
    scan_scope_filter: Callable[[str], bool],
) -> dict[str, Any]:
    """Run at most one create and one pair under the current scan admission."""

    if not isinstance(session, ScanSession) or session.target != trial.HOME:
        raise HTTPException(status_code=409, detail="doppler_scan_target_invalid")
    try:
        parsed_id = uuid.UUID(session.id)
        if parsed_id.version != 4 or str(parsed_id) != session.id:
            raise ValueError("noncanonical scan ID")
    except (AttributeError, TypeError, ValueError) as exc:
        raise HTTPException(status_code=409, detail="doppler_scan_attempt_invalid") from exc
    if await get_state().get_session(session.id) is not session:
        raise HTTPException(status_code=409, detail="doppler_scan_session_unregistered")
    scope_context = getattr(session, "scope_context", None)
    admission = getattr(scope_context, "h1_active_admission", None)
    if not callable(scan_scope_filter):
        raise HTTPException(status_code=409, detail="doppler_scan_scope_invalid")
    context_authorizer = scope_context_authorizer(scope_context)

    def scan_allows(url: str) -> bool:
        try:
            return bool(context_authorizer(url) and scan_scope_filter(url))
        except Exception:
            return False

    if (
        getattr(scope_context, "scan_id", None) != session.id
        or not isinstance(admission, H1ActiveAdmission)
        or admission.handle != "doppler"
        or admission.target_origin != trial.ORIGIN
        or admission.authorization_envelope_id != envelope_id
        or not all(scan_allows(url) for url in (trial.HOME, trial.SEND))
    ):
        raise HTTPException(status_code=409, detail="doppler_scan_admission_invalid")
    raw_headers = getattr(scope_context, "identity_headers", None)
    required_header = getattr(scope_context, "h1_required_per_request_header", None)
    if not isinstance(raw_headers, dict) or (
        required_header is not None and type(required_header) is not str
    ):
        raise HTTPException(status_code=409, detail="doppler_scan_headers_invalid")
    if required_header is not None and (
        _HEADER_NAME.fullmatch(required_header) is None
        or not required_header.casefold().startswith("x-")
    ):
        raise HTTPException(status_code=409, detail="doppler_scan_headers_invalid")
    allowed_names = {_OPTIONAL_ATTRIBUTION_HEADER}
    if required_header is not None:
        allowed_names.add(required_header.casefold())
    client_headers: dict[str, str] = {}
    normalized_names: set[str] = set()
    for name, value in raw_headers.items():
        normalized = name.casefold() if type(name) is str else ""
        if (
            type(name) is not str or _HEADER_NAME.fullmatch(name) is None
            or normalized not in allowed_names or normalized in normalized_names
            or type(value) is not str or not 1 <= len(value) <= 256
            or any(ord(char) < 32 or ord(char) > 126 for char in value)
        ):
            raise HTTPException(status_code=409, detail="doppler_scan_headers_invalid")
        client_headers[name] = value
        normalized_names.add(normalized)
    if required_header is not None and required_header.casefold() not in {
        name.casefold() for name in client_headers
    }:
        raise HTTPException(status_code=409, detail="doppler_scan_attribution_missing")
    envelope = get_envelope(envelope_id)
    h1_scope = session.knowledge.get("h1_scope")
    if (
        envelope is None or not envelope.is_approved()
        or envelope.attestation_signature != admission.authorization_signature
        or envelope.authorized_origins != [trial.ORIGIN]
        or not envelope.permits_workflow(trial._CREATE_WORKFLOW_SCAN)
        or not envelope.permits_workflow(effect._RACE_WORKFLOW_SCAN)
        or not isinstance(h1_scope, Mapping)
        or h1_scope.get("active_review_digest") != admission.review_digest
    ):
        raise HTTPException(status_code=409, detail="doppler_scan_authority_invalid")

    private_store, pending_store, response_store = _scan_stores(session.id)
    create_fingerprint = trial._scan_create_fingerprint(session.id)
    try:
        created = await trial._create_scan_trial(
            scan_id=session.id, envelope_id=envelope_id,
            expected_review_digest=admission.review_digest,
            scan_scope_filter=scan_allows, client_headers=client_headers,
            private_store=private_store, pending_store=pending_store,
            response_store=response_store,
        )
    except Exception:
        receipt = BehavioralReceiptStore().load(create_fingerprint)
        if receipt is None or receipt.state != "aborted":
            raise
        terminal = receipt.terminal_evidence
        request_count = (
            2 if isinstance(terminal, Mapping)
            and terminal.get("post_dispatched") is True else None
        )
        return _public_result(
            status="aborted", create_receipt_id=receipt.receipt_id,
            receipt_state="aborted", effect_state="not_started",
            orphaned_owned_state_possible=(
                isinstance(terminal, Mapping)
                and terminal.get("post_dispatched") is True
            ),
            request_count=request_count,
        )

    capture_ref = created.get("private_capture_ref")
    if type(capture_ref) is not str or _CAPTURE_REF.fullmatch(capture_ref) is None:
        return _public_result(
            status="aborted", create_receipt_id=created["receipt_id"],
            receipt_state="completed", effect_state="not_started",
            orphaned_owned_state_possible=True, request_count=2,
        )
    try:
        effect_fingerprint = effect._scan_race_fingerprint(session.id, capture_ref)
    except Exception:
        return _public_result(
            status="aborted", create_receipt_id=created["receipt_id"],
            receipt_state="completed", effect_state="not_started",
            orphaned_owned_state_possible=True, request_count=2,
        )
    try:
        raced = await effect._run_scan_race_effect(
            scan_id=session.id, envelope_id=envelope_id,
            private_capture_ref=capture_ref,
            expected_review_digest=admission.review_digest,
            scan_scope_filter=scan_allows, client_headers=client_headers,
            private_store=private_store, response_store=response_store,
        )
    except Exception:
        try:
            receipt = BehavioralReceiptStore().load(effect_fingerprint)
        except Exception:
            return _public_result(
                status="aborted", create_receipt_id=created["receipt_id"],
                receipt_state="completed", effect_state="unsettled",
                orphaned_owned_state_possible=True,
            )
        if receipt is None:
            return _public_result(
                status="aborted", create_receipt_id=created["receipt_id"],
                receipt_state="completed", effect_state="unsettled",
                orphaned_owned_state_possible=True,
            )
        if receipt.state != "aborted":
            return _public_result(
                status="aborted", create_receipt_id=created["receipt_id"],
                receipt_state="completed", effect_state="unsettled",
                orphaned_owned_state_possible=True,
            )
        terminal = receipt.terminal_evidence
        dispatched = (
            sum(terminal.get(key) is True for key in (
                "get_a_dispatched", "get_b_dispatched",
                "post_a_dispatched", "post_b_dispatched",
            ))
            if isinstance(terminal, Mapping) else 0
        )
        return _public_result(
            status="aborted", create_receipt_id=created["receipt_id"],
            effect_receipt_id=receipt.receipt_id, receipt_state="aborted",
            effect_state="aborted", orphaned_owned_state_possible=True,
            request_count=2 + dispatched,
        )
    return _public_result(
        status=raced["status"], create_receipt_id=created["receipt_id"],
        effect_receipt_id=raced["receipt_id"], receipt_state="completed",
        effect_state="completed", orphaned_owned_state_possible=True,
        request_count=6,
    )


__all__ = ["run_h1_doppler_share_scan_attempt"]
