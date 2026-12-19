"""One reviewed synthetic Share creation, then one private-link page observation.

The two stages spend separate durable receipts. The page GET may affect the
target's view count, so it is budgeted as a possible mutation. Neither stage
reads or decrypts the secret, verifies expiry, or grants finding authority.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import math
import os
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Mapping

import httpx
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ConfigDict, Field

from core.behavior.doppler_share_crypto import (
    DopplerShareCryptoDenied,
    create_synthetic_share,
)
from core.behavior.doppler_share_private_store import (
    DopplerPrivatePendingPayloadStore,
    DopplerPrivateResponseStore,
    DopplerPrivateShareStore,
    DopplerPrivateStoreError,
)
from core.behavior.normalize import stable_hash
from core.behavior.receipts import (
    BehavioralReceiptStore,
    ReceiptStoreError,
    redacted_receipt_context,
    request_fingerprint,
)
from core.bounty.h1_active_admission import (
    H1ActiveAdmissionError,
    fetch_h1_active_snapshot,
)
from core.bounty.h1_client import HackerOneClient
from core.bounty.h1_request_pacing import H1RequestPacer
from core.foundry.authorization import AuthorizationDenied, get_envelope
from core.net.http_factory import create_async_client
from core.safety.action_classifier import OWNED_CREATE, PRIVILEGE_MUTATION, SAFE_READ
from core.safety.proof_budget import ProofBudget
from core.server.routers import h1_doppler_share_discovery as discovery
from core.server.routers.auth import verify_sensitive_token


router = APIRouter(tags=["foundry"])
ORIGIN = discovery.ORIGIN
HOME = discovery.HOME
SEND = discovery.SEND
WORKFLOW = "h1_doppler_share_trial_v2"
# The first discovery receipt recorded a dispatched one-day share POST at
# 2026-12-04 13:19:22 UTC without a retained link. This gate only leaves the
# requested day to elapse; it does not verify target expiry or cleanup.
_CREATE_NOT_BEFORE_EPOCH = 1796476800  # 2026-12-05 13:20:00 UTC
_PRIOR_V1_CREATE_FINGERPRINT = (
    "a50a2dcf165ac594e2b55ab4c4e0963c2007824c297bb0013d732426f668136f"
)
_PRIOR_V1_PROFILE_REF = (
    "h1_doppler_share_trial:"
    "57605fea67ef7b9efcc5bc10c6f7e2f3ffb32c7edcc02d7b9a51f99ed96ab786"
)
_PROFILE_REF = stable_hash("h1_doppler_share_trial", {
    "schema_version": 2,
    "target_origin": ORIGIN,
    "reviewed_form_ref": discovery._FORM_REF,
    "create": "one synthetic encrypted share, one view, one day",
    "receive_page": "one exact private-link GET, possible view consumption",
    "first_secret_read": False,
    "create_not_before_epoch": _CREATE_NOT_BEFORE_EPOCH,
    "homepage_consent_policy": "exact outside-form static Legal href only",
    "prior_nonmutating_create_fingerprint": _PRIOR_V1_CREATE_FINGERPRINT,
})
_TARGET_REF = stable_hash("h1_doppler_share_target", ORIGIN)
# The first share attempt has no retained link. Requiring its exact spent
# receipt in this same data root prevents an empty/wrong root from treating
# the fixed time gate as a fresh mutation budget.
_PRIOR_DISCOVERY_FINGERPRINT = (
    "8664c30a4ba4d22bd179150582e776843c673267beb74a98da2c0069d8cd8f2e"
)
_PRIOR_DISCOVERY_REVIEW_REF = (
    "h1_active_review_sha256:"
    "a8d1c6b094e1c256d522bac8500c3cbeed43a40a59edb968ef96a148d7bb8cd4"
)
_CREATE_WORKFLOW = f"{WORKFLOW}:create:{_PROFILE_REF}"
_RECEIVE_WORKFLOW = f"{WORKFLOW}:receive_page:{_PROFILE_REF}"
_CREATE_FINGERPRINT = request_fingerprint({
    "schema_version": 1,
    "kind": "h1_doppler_share_trial_create",
    "reviewed_trial_ref": _PROFILE_REF,
    "target_origin": ORIGIN,
})
_PROFILE_REF_V3 = stable_hash("h1_doppler_share_trial", {
    "schema_version": 3,
    "target_origin": ORIGIN,
    "reviewed_form_ref": discovery._FORM_REF,
    "create": "one fresh synthetic encrypted share, one view, one day",
    "prior_completed_create_ref": _PROFILE_REF,
    "prior_completed_create_fingerprint": _CREATE_FINGERPRINT,
    "prior_create_wait_seconds": 0,
    "receive_page": False,
})
_CREATE_WORKFLOW_V3 = f"h1_doppler_share_trial_v3:create:{_PROFILE_REF_V3}"
_CREATE_FINGERPRINT_V3 = request_fingerprint({
    "schema_version": 1,
    "kind": "h1_doppler_share_trial_create",
    "reviewed_trial_ref": _PROFILE_REF_V3,
    "target_origin": ORIGIN,
})
_PROFILE_REF_V4 = stable_hash("h1_doppler_share_trial", {
    "schema_version": 4,
    "target_origin": ORIGIN,
    "reviewed_form_ref": discovery._FORM_REF,
    "create": "one fresh synthetic encrypted share, one view, one day",
    "prior_completed_create_ref": _PROFILE_REF_V3,
    "prior_completed_create_fingerprint": _CREATE_FINGERPRINT_V3,
    "prior_create_wait_seconds": 0,
    "receive_page": False,
})
_CREATE_WORKFLOW_V4 = f"h1_doppler_share_trial_v4:create:{_PROFILE_REF_V4}"
_CREATE_FINGERPRINT_V4 = request_fingerprint({
    "schema_version": 1,
    "kind": "h1_doppler_share_trial_create",
    "reviewed_trial_ref": _PROFILE_REF_V4,
    "target_origin": ORIGIN,
})
_PROFILE_REF_SCAN = stable_hash("h1_doppler_share_trial", {
    "schema_version": 5,
    "target_origin": ORIGIN,
    "reviewed_form_ref": discovery._FORM_REF,
    "create": "one synthetic encrypted share, one view, one day per admitted scan",
    "server_scan_attempt_required": True,
    "prior_historical_receipt_required": False,
    "receive_page": False,
})
_CREATE_WORKFLOW_SCAN = f"h1_doppler_share_scan_create_v1:{_PROFILE_REF_SCAN}"


def _scan_create_fingerprint(scan_id: str) -> str:
    try:
        if type(scan_id) is not str or str(uuid.UUID(scan_id)) != scan_id:
            raise ValueError("scan ID is not canonical")
    except ValueError as exc:
        raise DopplerTrialDenied("doppler_scan_attempt_invalid") from exc
    return request_fingerprint({
        "schema_version": 1,
        "kind": "h1_doppler_share_trial_create",
        "reviewed_trial_ref": _PROFILE_REF_SCAN,
        "target_origin": ORIGIN,
        "scan_id": scan_id,
    })
_HOME_PREFLIGHT_FINGERPRINT = request_fingerprint({
    "schema_version": 1,
    "kind": "h1_doppler_share_trial_homepage_preflight",
    "reviewed_trial_ref": _PROFILE_REF_V3,
    "target_origin": ORIGIN,
})
_HOME_PREFLIGHT_WORKFLOW = (
    f"h1_doppler_share_trial_v3:homepage_preflight:{_PROFILE_REF_V3}"
)
_MAX_PREFLIGHT_HOME_BYTES = 16 * 1024
_MAX_VIEW_PAGE_BYTES = 16 * 1024


class DopplerTrialDenied(ValueError):
    """The exact one-share trial boundary cannot be satisfied."""


def _now() -> float:
    return time.time()


async def _pace_after_create(updated_at: float) -> None:
    """Bridge two one-use stages without depending on process-local pacer state."""

    now = time.time()
    if (
        type(updated_at) is not float or not math.isfinite(updated_at)
        or not math.isfinite(now)
    ):
        raise DopplerTrialDenied("doppler_trial_create_clock_invalid")
    remaining = updated_at + 1.0 - now
    if remaining > 1.5:
        raise DopplerTrialDenied("doppler_trial_create_clock_invalid")
    if remaining > 0:
        await asyncio.sleep(remaining)
        if time.time() < updated_at + 1.0:
            raise DopplerTrialDenied("doppler_trial_create_clock_invalid")


class TrialCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    envelope_id: str = Field(pattern=r"^[0-9a-f]{32}$")
    reviewed_trial_ref: str = Field(
        pattern=r"^h1_doppler_share_trial:[0-9a-f]{64}$"
    )


class TrialReceivePageRequest(TrialCreateRequest):
    private_capture_ref: str = Field(
        pattern=r"^h1_doppler_share_capture:[0-9a-f]{64}$"
    )


@dataclass
class _CreateState:
    post_dispatched: bool = False
    pending_payload_ref: str | None = None
    private_response_ref: str | None = None
    private_capture_ref: str | None = None


@dataclass
class _HomePreflightState:
    get_dispatched: bool = False
    private_response_ref: str | None = None


@dataclass
class _ReceiveState:
    get_dispatched: bool = False
    private_page_ref: str | None = None


def _envelope(envelope_id: str, workflow: str, researcher: str) -> Any:
    envelope = get_envelope(envelope_id)
    if envelope is None:
        raise DopplerTrialDenied("doppler_trial_envelope_unavailable")
    envelope.authorize_action(target_origin=ORIGIN, workflow=workflow)
    if (
        envelope.target_handle != "doppler"
        or envelope.researcher_identity != researcher
        or envelope.authorized_origins != [ORIGIN]
        or envelope.provisioned_persona_ids_by_origin
        or envelope.signup_persona_ids_by_origin
        or envelope.signup_recipe_ids_by_origin
        or envelope.signup_recipe_ids_by_origin_and_persona
        or envelope.h1_capture_urls_by_origin_and_persona
    ):
        raise DopplerTrialDenied("doppler_trial_accountless_authority_invalid")
    return envelope


def _home_preflight_response_store() -> DopplerPrivateResponseStore:
    data_dir = os.environ.get("SENTINEL_DATA_DIR")
    root = (
        Path(data_dir) / "h1_doppler_preflight_responses"
        if data_dir else Path.home() / ".sentinelforge" / "h1_doppler_preflight_responses"
    )
    return DopplerPrivateResponseStore(root)


def _create_terminal(
    state: _CreateState, review_ref: str, profile_ref: str = _PROFILE_REF,
) -> dict[str, Any]:
    return {
        "kind": "h1_doppler_share_trial_create_terminal",
        "schema_version": 1,
        "target_ref": _TARGET_REF,
        "reviewed_trial_ref": profile_ref,
        "h1_review_ref": review_ref,
        "post_dispatched": state.post_dispatched,
        "one_day_requested": state.post_dispatched,
        "orphaned_owned_state_possible": state.post_dispatched,
        "pending_payload_ref": state.pending_payload_ref,
        "private_response_ref": state.private_response_ref,
        "private_capture_ref": state.private_capture_ref,
        "finding_authority": False,
        "promotion_authority": False,
    }


def _home_preflight_terminal(
    state: _HomePreflightState, review_ref: str,
) -> dict[str, Any]:
    return {
        "kind": "h1_doppler_share_trial_homepage_preflight_terminal",
        "schema_version": 1,
        "target_ref": _TARGET_REF,
        "reviewed_trial_ref": _PROFILE_REF_V3,
        "reviewed_form_ref": discovery._FORM_REF,
        "h1_review_ref": review_ref,
        "get_dispatched": state.get_dispatched,
        "private_response_ref": state.private_response_ref,
        "finding_authority": False,
        "promotion_authority": False,
    }


def _receive_fingerprint(capture_ref: str) -> str:
    return request_fingerprint({
        "schema_version": 1,
        "kind": "h1_doppler_share_trial_receive_page",
        "reviewed_trial_ref": _PROFILE_REF,
        "source_capture_ref": capture_ref,
    })


def _prior_discovery_elapsed(receipts: BehavioralReceiptStore) -> None:
    prior = receipts.load(_PRIOR_DISCOVERY_FINGERPRINT)
    if (
        prior is None or prior.state != "aborted"
        or prior.receipt_id != f"behavioral-{_PRIOR_DISCOVERY_FINGERPRINT}"
        or prior.abort_reason != "h1_doppler_share_discovery_incomplete"
        or not isinstance(prior.terminal_evidence, Mapping)
        or prior.terminal_evidence != {
            "kind": "h1_doppler_share_discovery_terminal",
            "schema_version": 1,
            "target_ref": _TARGET_REF,
            "reviewed_form_ref": discovery._FORM_REF,
            "h1_review_ref": _PRIOR_DISCOVERY_REVIEW_REF,
            "post_dispatched": True,
            "one_day_requested": True,
            "orphaned_owned_state_possible": True,
            "finding_authority": False,
            "promotion_authority": False,
        }
    ):
        raise DopplerTrialDenied("doppler_trial_prior_receipt_unavailable")
    if _now() < prior.updated_at + 24 * 60 * 60:
        raise DopplerTrialDenied("doppler_trial_prior_share_wait")


def _prior_v1_create_nonmutating(receipts: BehavioralReceiptStore) -> None:
    prior = receipts.load(_PRIOR_V1_CREATE_FINGERPRINT)
    if (
        prior is None or prior.state != "aborted"
        or prior.receipt_id != f"behavioral-{_PRIOR_V1_CREATE_FINGERPRINT}"
        or prior.abort_reason != "h1_doppler_share_trial_create_incomplete"
        or not isinstance(prior.terminal_evidence, Mapping)
        or prior.terminal_evidence != {
            "kind": "h1_doppler_share_trial_create_terminal",
            "schema_version": 1,
            "target_ref": _TARGET_REF,
            "reviewed_trial_ref": _PRIOR_V1_PROFILE_REF,
            "h1_review_ref": _PRIOR_DISCOVERY_REVIEW_REF,
            "post_dispatched": False,
            "one_day_requested": False,
            "orphaned_owned_state_possible": False,
            "pending_payload_ref": None,
            "private_response_ref": None,
            "private_capture_ref": None,
            "finding_authority": False,
            "promotion_authority": False,
        }
    ):
        raise DopplerTrialDenied("doppler_trial_prior_nonmutating_receipt_unavailable")


def _prior_v2_create_confirmed(receipts: BehavioralReceiptStore) -> None:
    """Bind the next owned share to its prior receipt without assuming cleanup."""

    prior = receipts.load(_CREATE_FINGERPRINT)
    if (
        prior is None or prior.state != "completed"
        or prior.receipt_id != f"behavioral-{_CREATE_FINGERPRINT}"
        or not isinstance(prior.outcome, Mapping)
        or prior.outcome.get("kind") != "h1_doppler_share_trial_create"
        or prior.outcome.get("reviewed_trial_ref") != _PROFILE_REF
        or prior.outcome.get("target_ref") != _TARGET_REF
        or prior.outcome.get("status") != "created_link_observed"
        or prior.outcome.get("one_view_requested") is not True
        or prior.outcome.get("one_day_requested") is not True
        or prior.outcome.get("mutation_request_count") != 1
        or prior.outcome.get("orphaned_owned_state_possible") is not True
    ):
        raise DopplerTrialDenied("doppler_trial_prior_v2_create_unavailable")
    now = _now()
    if (
        type(prior.updated_at) is not float or not math.isfinite(prior.updated_at)
        or type(now) is not float or not math.isfinite(now)
        or prior.updated_at > now + 60
    ):
        raise DopplerTrialDenied("doppler_trial_prior_v2_clock_invalid")


def _prior_v3_create_confirmed(receipts: BehavioralReceiptStore) -> None:
    """Require the exact completed v3 one-share receipt before a v4 mutation."""

    prior = receipts.load(_CREATE_FINGERPRINT_V3)
    if (
        prior is None or prior.state != "completed"
        or prior.receipt_id != f"behavioral-{_CREATE_FINGERPRINT_V3}"
        or not isinstance(prior.outcome, Mapping)
        or prior.outcome.get("kind") != "h1_doppler_share_trial_create"
        or prior.outcome.get("reviewed_trial_ref") != _PROFILE_REF_V3
        or prior.outcome.get("reviewed_form_ref") != discovery._FORM_REF
        or prior.outcome.get("target_ref") != _TARGET_REF
        or prior.outcome.get("status") != "created_link_observed"
        or prior.outcome.get("application_request_count") != 2
        or prior.outcome.get("mutation_request_count") != 1
        or prior.outcome.get("one_view_requested") is not True
        or prior.outcome.get("one_day_requested") is not True
        or prior.outcome.get("expiry_verified") is not False
        or prior.outcome.get("cleanup_verified") is not False
        or prior.outcome.get("orphaned_owned_state_possible") is not True
        or prior.outcome.get("finding_authority") is not False
        or prior.outcome.get("promotion_authority") is not False
    ):
        raise DopplerTrialDenied("doppler_trial_prior_v3_create_unavailable")
    now = _now()
    if (
        type(prior.updated_at) is not float or not math.isfinite(prior.updated_at)
        or type(now) is not float or not math.isfinite(now)
        or prior.updated_at > now + 60
    ):
        raise DopplerTrialDenied("doppler_trial_prior_v3_clock_invalid")


def _receive_terminal(
    state: _ReceiveState, capture_ref: str, review_ref: str,
) -> dict[str, Any]:
    return {
        "kind": "h1_doppler_share_trial_receive_page_terminal",
        "schema_version": 1,
        "target_ref": _TARGET_REF,
        "reviewed_trial_ref": _PROFILE_REF,
        "source_capture_ref": capture_ref,
        "h1_review_ref": review_ref,
        "get_dispatched": state.get_dispatched,
        "possible_view_consumption": state.get_dispatched,
        "private_page_ref": state.private_page_ref,
        "orphaned_owned_state_possible": True,
        "finding_authority": False,
        "promotion_authority": False,
    }


@router.get("/h1-doppler-share-trial/profile")
async def doppler_share_trial_profile(
    _: bool = Depends(verify_sensitive_token),
) -> dict[str, Any]:
    return {
        "schema_version": 2,
        "target_origin": ORIGIN,
        "reviewed_trial_ref": _PROFILE_REF,
        "reviewed_form_ref": discovery._FORM_REF,
        "prior_nonmutating_create_receipt_required": True,
        "create_workflow": _CREATE_WORKFLOW,
        "receive_page_workflow": _RECEIVE_WORKFLOW,
        "maximum_create_stage_requests": 2,
        "maximum_create_stage_mutations": 1,
        "create_not_before_epoch": _CREATE_NOT_BEFORE_EPOCH,
        "prior_share_cleanup_verified": False,
        "ambiguous_response_recovery_implemented": False,
        "maximum_receive_page_requests": 1,
        "receive_page_may_consume_view": True,
        "first_secret_read_verified": False,
        "expiry_verified": False,
        "cleanup_verified": False,
        "finding_authority": False,
        "promotion_authority": False,
    }


@router.get("/h1-doppler-share-trial/profile-v3")
async def doppler_share_trial_profile_v3(
    _: bool = Depends(verify_sensitive_token),
) -> dict[str, Any]:
    return {
        "schema_version": 3,
        "target_origin": ORIGIN,
        "reviewed_trial_ref": _PROFILE_REF_V3,
        "reviewed_form_ref": discovery._FORM_REF,
        "create_workflow": _CREATE_WORKFLOW_V3,
        "homepage_preflight_workflow": _HOME_PREFLIGHT_WORKFLOW,
        "maximum_homepage_preflight_requests": 1,
        "homepage_preflight_one_shot": True,
        "homepage_preflight_private_response_slots": 1,
        "prior_completed_create_ref": _PROFILE_REF,
        "prior_create_wait_seconds": 0,
        "maximum_create_stage_requests": 2,
        "maximum_create_stage_mutations": 1,
        "required_private_response_slots": 5,
        "one_view_requested": True,
        "one_day_requested": True,
        "prior_share_cleanup_verified": False,
        "ambiguous_response_recovery_implemented": False,
        "finding_authority": False,
        "promotion_authority": False,
    }


@router.get("/h1-doppler-share-trial/profile-v4")
async def doppler_share_trial_profile_v4(
    _: bool = Depends(verify_sensitive_token),
) -> dict[str, Any]:
    return {
        "schema_version": 4,
        "target_origin": ORIGIN,
        "reviewed_trial_ref": _PROFILE_REF_V4,
        "reviewed_form_ref": discovery._FORM_REF,
        "create_workflow": _CREATE_WORKFLOW_V4,
        "prior_completed_create_ref": _PROFILE_REF_V3,
        "prior_create_wait_seconds": 0,
        "maximum_create_stage_requests": 2,
        "maximum_create_stage_mutations": 1,
        "required_private_response_slots": 5,
        "one_view_requested": True,
        "one_day_requested": True,
        "prior_share_cleanup_verified": False,
        "ambiguous_response_recovery_implemented": False,
        "finding_authority": False,
        "promotion_authority": False,
    }


@router.post("/h1-doppler-share-trial/homepage-preflight")
async def preflight_doppler_share_homepage(
    req: TrialCreateRequest,
    _: bool = Depends(verify_sensitive_token),
) -> dict[str, Any]:
    """Check the signed, exact-scope send form without creating a share."""

    if req.reviewed_trial_ref != _PROFILE_REF_V3:
        raise HTTPException(status_code=409, detail="doppler_trial_profile_changed")
    try:
        h1_client = HackerOneClient()
        envelope = _envelope(
            req.envelope_id, _HOME_PREFLIGHT_WORKFLOW,
            h1_client.credential_username(),
        )
        receipts = BehavioralReceiptStore()
        receipts.preflight()
        _prior_discovery_elapsed(receipts)
        _prior_v2_create_confirmed(receipts)
        DopplerPrivateResponseStore().preflight_capacity(5)
        response_store = _home_preflight_response_store()
        response_store.preflight_capacity(1)
        snapshot = await asyncio.to_thread(
            fetch_h1_active_snapshot, h1_client,
            handle="doppler", target_url=HOME,
        )
        admission = snapshot.admit(envelope)
        if snapshot.target_origin != ORIGIN or not all(
            admission.allows(url) for url in (HOME, SEND)
        ):
            raise DopplerTrialDenied("doppler_trial_preflight_h1_scope_denied")
        review_ref = snapshot.required_basis_marker
        fingerprint = _HOME_PREFLIGHT_FINGERPRINT
        reservation = receipts.reserve(
            fingerprint,
            context=redacted_receipt_context(
                target_origin=ORIGIN, envelope_id=envelope.envelope_id,
                source_persona_id="anonymous", peer_persona_id="anonymous",
            ),
        )
        if not reservation.created or reservation.reservation_token is None:
            raise DopplerTrialDenied("doppler_trial_preflight_receipt_spent")
        state = _HomePreflightState()
        try:
            budget = ProofBudget(
                max_total_requests=1, max_requests_per_endpoint=1,
                max_cross_object_reads=0, max_privilege_mutations=0,
                max_creates=0, allow_delete=False,
                allow_real_user_data_access=False,
            )
            pacer = H1RequestPacer(minimum_interval_seconds=1.0)

            def allowed(url: str) -> bool:
                return bool(
                    url == HOME and admission.allows(url)
                    and envelope.is_approved()
                    and envelope.authorized_origins == [ORIGIN]
                    and envelope.permits_workflow(_HOME_PREFLIGHT_WORKFLOW)
                )

            async with create_async_client(
                verify=True, trust_env=False, timeout=httpx.Timeout(20.0),
            ) as client:
                status, body, headers = await discovery._bounded_request(
                    client, method="GET", url=HOME, authorize=allowed,
                    limit=_MAX_PREFLIGHT_HOME_BYTES, pacer=pacer, budget=budget,
                    action_class=SAFE_READ,
                    on_dispatch=lambda: setattr(state, "get_dispatched", True),
                )
                diagnostic = response_store.save_response(
                    receipt_id=reservation.receipt.receipt_id,
                    envelope_id=envelope.envelope_id,
                    reviewed_form_ref=discovery._FORM_REF,
                    h1_review_ref=review_ref, status=status,
                    headers=headers, body=body,
                )
                state.private_response_ref = diagnostic.diagnostic_ref
                if (
                    status != 200
                    or "text/html" not in headers.get("content-type", "").lower()
                ):
                    raise DopplerTrialDenied("doppler_trial_preflight_homepage_unconfirmed")
                _, page_ref = discovery._parse_page(body)
                outcome = {
                    "kind": "h1_doppler_share_trial_homepage_preflight",
                    "schema_version": 1,
                    "status": "homepage_profile_confirmed",
                    "target_ref": _TARGET_REF,
                    "reviewed_trial_ref": _PROFILE_REF_V3,
                    "reviewed_form_ref": discovery._FORM_REF,
                    "h1_review_ref": review_ref,
                    "page_ref": page_ref,
                    "response_sha256": hashlib.sha256(body).hexdigest(),
                    "private_response_ref": diagnostic.diagnostic_ref,
                    "application_request_count": 1,
                    "mutation_request_count": 0,
                    "finding_authority": False,
                    "promotion_authority": False,
                }
            completed = receipts.complete(
                fingerprint,
                reservation_token=reservation.reservation_token,
                outcome=outcome,
            )
        except BaseException:
            try:
                receipts.abort(
                    fingerprint,
                    reservation_token=reservation.reservation_token,
                    reason="h1_doppler_share_trial_homepage_preflight_incomplete",
                    terminal_evidence=_home_preflight_terminal(state, review_ref),
                )
            except ReceiptStoreError:
                pass
            raise
        if completed.outcome is None:
            raise DopplerTrialDenied("doppler_trial_preflight_receipt_unavailable")
        return {"receipt_id": completed.receipt_id, **completed.outcome}
    except (
        AuthorizationDenied, DopplerTrialDenied,
        discovery.DopplerDiscoveryDenied, DopplerPrivateStoreError,
        H1ActiveAdmissionError, ReceiptStoreError, ValueError,
    ) as exc:
        detail = (
            str(exc) if isinstance(exc, DopplerTrialDenied)
            else "doppler_trial_homepage_preflight_denied"
        )
        raise HTTPException(status_code=409, detail=detail) from exc


@router.post("/h1-doppler-share-trial/create")
async def create_doppler_share_trial(
    req: TrialCreateRequest,
    _: bool = Depends(verify_sensitive_token),
) -> dict[str, Any]:
    if req.reviewed_trial_ref != _PROFILE_REF:
        raise HTTPException(status_code=409, detail="doppler_trial_profile_changed")
    if _now() < _CREATE_NOT_BEFORE_EPOCH:
        raise HTTPException(status_code=409, detail="doppler_trial_prior_share_wait")
    return await _create_trial(
        req, profile_ref=_PROFILE_REF, workflow=_CREATE_WORKFLOW,
        fingerprint=_CREATE_FINGERPRINT, prior_gate=_prior_v1_create_nonmutating,
    )


@router.post("/h1-doppler-share-trial/create-v3")
async def create_doppler_share_trial_v3(
    req: TrialCreateRequest,
    _: bool = Depends(verify_sensitive_token),
) -> dict[str, Any]:
    if req.reviewed_trial_ref != _PROFILE_REF_V3:
        raise HTTPException(status_code=409, detail="doppler_trial_profile_changed")
    return await _create_trial(
        req, profile_ref=_PROFILE_REF_V3, workflow=_CREATE_WORKFLOW_V3,
        fingerprint=_CREATE_FINGERPRINT_V3, prior_gate=_prior_v2_create_confirmed,
    )


@router.post("/h1-doppler-share-trial/create-v4")
async def create_doppler_share_trial_v4(
    req: TrialCreateRequest,
    _: bool = Depends(verify_sensitive_token),
) -> dict[str, Any]:
    if req.reviewed_trial_ref != _PROFILE_REF_V4:
        raise HTTPException(status_code=409, detail="doppler_trial_profile_changed")
    return await _create_trial(
        req, profile_ref=_PROFILE_REF_V4, workflow=_CREATE_WORKFLOW_V4,
        fingerprint=_CREATE_FINGERPRINT_V4, prior_gate=_prior_v3_create_confirmed,
    )


async def _create_scan_trial(
    *, scan_id: str, envelope_id: str, expected_review_digest: str,
    scan_scope_filter: Callable[[str], bool],
    client_headers: Mapping[str, str],
    private_store: DopplerPrivateShareStore,
    pending_store: DopplerPrivatePendingPayloadStore,
    response_store: DopplerPrivateResponseStore,
) -> dict[str, Any]:
    """Create one synthetic Share for an internally admitted scan session."""

    return await _create_trial(
        TrialCreateRequest(
            envelope_id=envelope_id, reviewed_trial_ref=_PROFILE_REF_SCAN,
        ),
        profile_ref=_PROFILE_REF_SCAN, workflow=_CREATE_WORKFLOW_SCAN,
        fingerprint=_scan_create_fingerprint(scan_id), prior_gate=None,
        scan_id=scan_id, expected_review_digest=expected_review_digest,
        scan_scope_filter=scan_scope_filter,
        client_headers=client_headers,
        private_store_override=private_store,
        pending_store_override=pending_store,
        response_store_override=response_store,
    )


async def _create_trial(
    req: TrialCreateRequest, *, profile_ref: str, workflow: str,
    fingerprint: str, prior_gate: Callable[[BehavioralReceiptStore], None] | None,
    scan_id: str | None = None, expected_review_digest: str | None = None,
    scan_scope_filter: Callable[[str], bool] | None = None,
    client_headers: Mapping[str, str] | None = None,
    private_store_override: DopplerPrivateShareStore | None = None,
    pending_store_override: DopplerPrivatePendingPayloadStore | None = None,
    response_store_override: DopplerPrivateResponseStore | None = None,
) -> dict[str, Any]:
    try:
        if profile_ref == _PROFILE_REF_SCAN:
            if (
                scan_id is None or prior_gate is not None
                or fingerprint != _scan_create_fingerprint(scan_id)
                or workflow != _CREATE_WORKFLOW_SCAN
                or type(expected_review_digest) is not str
                or scan_scope_filter is None or client_headers is None
            ):
                raise DopplerTrialDenied("doppler_scan_create_contract_invalid")
        elif (
            scan_id is not None or prior_gate is None
            or expected_review_digest is not None or scan_scope_filter is not None
            or client_headers is not None
        ):
            raise DopplerTrialDenied("doppler_trial_create_contract_invalid")
        h1_client = HackerOneClient()
        envelope = _envelope(
            req.envelope_id, workflow,
            h1_client.credential_username(),
        )
        receipts = BehavioralReceiptStore()
        receipts.preflight()
        if prior_gate is not None:
            _prior_discovery_elapsed(receipts)
            prior_gate(receipts)
        private_store = private_store_override or DopplerPrivateShareStore()
        private_store.preflight()
        pending_store = pending_store_override or DopplerPrivatePendingPayloadStore()
        pending_store.preflight()
        response_store = response_store_override or DopplerPrivateResponseStore()
        if profile_ref == _PROFILE_REF_V3:
            response_store.preflight_capacity(5)
            preflight = receipts.load(_HOME_PREFLIGHT_FINGERPRINT)
            if preflight is not None:
                preflight_get_dispatched = False
                if preflight.state == "completed":
                    if (
                        not isinstance(preflight.outcome, Mapping)
                        or preflight.outcome.get("kind")
                        != "h1_doppler_share_trial_homepage_preflight"
                        or preflight.outcome.get("reviewed_trial_ref") != _PROFILE_REF_V3
                    ):
                        raise DopplerTrialDenied("doppler_trial_homepage_preflight_changed")
                    preflight_get_dispatched = True
                elif preflight.state == "aborted":
                    terminal = preflight.terminal_evidence
                    if (
                        preflight.abort_reason
                        != "h1_doppler_share_trial_homepage_preflight_incomplete"
                        or not isinstance(terminal, Mapping)
                        or terminal.get("kind")
                        != "h1_doppler_share_trial_homepage_preflight_terminal"
                        or terminal.get("reviewed_trial_ref") != _PROFILE_REF_V3
                        or terminal.get("reviewed_form_ref") != discovery._FORM_REF
                        or terminal.get("target_ref") != _TARGET_REF
                    ):
                        raise DopplerTrialDenied("doppler_trial_homepage_preflight_changed")
                    preflight_get_dispatched = terminal["get_dispatched"]
                else:
                    # A reserved preflight may have sent a GET before a crash.
                    raise DopplerTrialDenied("doppler_trial_homepage_preflight_unsettled")
                if preflight_get_dispatched:
                    # Separate routes have separate in-process pacers.
                    await _pace_after_create(preflight.updated_at)
        elif profile_ref in {_PROFILE_REF_V4, _PROFILE_REF_SCAN}:
            response_store.preflight_capacity(5)
        else:
            response_store.preflight()
        snapshot = await asyncio.to_thread(
            fetch_h1_active_snapshot, h1_client,
            handle="doppler", target_url=HOME,
        )
        admission = snapshot.admit(
            envelope, expected_review_digest=expected_review_digest,
        )
        if snapshot.target_origin != ORIGIN or not all(
            admission.allows(url) for url in (HOME, SEND)
        ):
            raise DopplerTrialDenied("doppler_trial_h1_scope_denied")
        if scan_scope_filter is not None and not all(
            scan_scope_filter(url) for url in (HOME, SEND)
        ):
            raise DopplerTrialDenied("doppler_scan_scope_denied")
        review_ref = snapshot.required_basis_marker
        reservation = receipts.reserve(
            fingerprint,
            context=redacted_receipt_context(
                target_origin=ORIGIN, envelope_id=envelope.envelope_id,
                source_persona_id="anonymous", peer_persona_id="anonymous",
            ),
        )
        if not reservation.created or reservation.reservation_token is None:
            raise DopplerTrialDenied("doppler_trial_create_receipt_spent")
        state = _CreateState()
        try:
            budget = ProofBudget(
                max_total_requests=2, max_requests_per_endpoint=1,
                max_cross_object_reads=0, max_privilege_mutations=0,
                max_creates=1, allow_delete=False,
                allow_real_user_data_access=False,
            )
            pacer = H1RequestPacer(minimum_interval_seconds=1.0)

            def allowed(url: str) -> bool:
                return bool(
                    url in {HOME, SEND} and admission.allows(url)
                    and (scan_scope_filter is None or scan_scope_filter(url))
                    and envelope.is_approved()
                    and envelope.authorized_origins == [ORIGIN]
                    and envelope.permits_workflow(workflow)
                )

            async with create_async_client(
                verify=True, trust_env=False, timeout=httpx.Timeout(20.0),
                **({"headers": dict(client_headers)} if client_headers is not None else {}),
            ) as client:
                status, home_body, home_headers = await discovery._bounded_request(
                    client, method="GET", url=HOME, authorize=allowed,
                    limit=discovery._MAX_HOME_BYTES, pacer=pacer,
                    budget=budget, action_class=SAFE_READ,
                )
                if (
                    status != 200
                    or "text/html" not in home_headers.get("content-type", "").lower()
                ):
                    raise DopplerTrialDenied("doppler_trial_homepage_unconfirmed")
                csrf, page_ref = discovery._parse_page(home_body)
                payload = create_synthetic_share()
                form_body = {
                    **payload.form_fields(),
                    "expire_views": "1", "expire_days": "1", "_csrf": csrf,
                }
                if not discovery._synthetic_share_create_allowed(
                    body=form_body, payload=payload, csrf=csrf,
                ):
                    raise DopplerTrialDenied("doppler_trial_synthetic_create_denied")
                wire = json.dumps(form_body, separators=(",", ":")).encode("utf-8")
                if len(wire) > 4096:
                    raise DopplerTrialDenied("doppler_trial_create_body_too_large")
                pending = pending_store.save_pending_payload(
                    receipt_id=reservation.receipt.receipt_id,
                    envelope_id=envelope.envelope_id,
                    reviewed_form_ref=discovery._FORM_REF,
                    h1_review_ref=review_ref, payload=payload,
                )
                state.pending_payload_ref = pending.pending_ref
                await pacer.before_request()
                current = await asyncio.to_thread(
                    fetch_h1_active_snapshot, h1_client,
                    handle="doppler", target_url=SEND,
                )
                refreshed = current.admit(
                    envelope, expected_review_digest=snapshot.review_digest,
                )
                if (
                    current.target_origin != ORIGIN
                    or current.required_basis_marker != review_ref
                    or not all(refreshed.allows(url) for url in (HOME, SEND))
                ):
                    raise DopplerTrialDenied("doppler_trial_h1_review_changed")

                def post_allowed(url: str) -> bool:
                    return bool(
                        url == SEND and allowed(url) and refreshed.allows(url)
                        and (scan_scope_filter is None or scan_scope_filter(url))
                    )

                post_status, post_body, post_headers = await discovery._bounded_request(
                    client, method="POST", url=SEND, authorize=post_allowed,
                    limit=discovery._MAX_POST_BYTES, pacer=pacer,
                    budget=budget, action_class=OWNED_CREATE, body=wire,
                    on_dispatch=lambda: setattr(state, "post_dispatched", True),
                    pacer_slot_reserved=True,
                )
                diagnostic = response_store.save_response(
                    receipt_id=reservation.receipt.receipt_id,
                    envelope_id=envelope.envelope_id,
                    reviewed_form_ref=discovery._FORM_REF,
                    h1_review_ref=review_ref, status=post_status,
                    headers=post_headers, body=post_body,
                )
                state.private_response_ref = diagnostic.diagnostic_ref
                if not discovery._json_response_media_type(post_headers):
                    raise DopplerTrialDenied("doppler_trial_create_media_type_unconfirmed")
                link = discovery._creation_link(post_body, post_status, payload)
                if (
                    not refreshed.allows(link.request_url)
                    or (scan_scope_filter is not None
                        and not scan_scope_filter(link.request_url))
                ):
                    raise DopplerTrialDenied("doppler_trial_link_scope_unreviewed")
                captured = private_store.save(
                    receipt_id=reservation.receipt.receipt_id,
                    envelope_id=envelope.envelope_id,
                    reviewed_form_ref=discovery._FORM_REF,
                    h1_review_ref=review_ref, payload=payload, link=link,
                )
                state.private_capture_ref = captured.capture_ref
                outcome = {
                    "kind": "h1_doppler_share_trial_create",
                    "schema_version": 1,
                    "status": "created_link_observed",
                    "target_ref": _TARGET_REF,
                    "reviewed_trial_ref": profile_ref,
                    "reviewed_form_ref": discovery._FORM_REF,
                    "h1_review_ref": review_ref,
                    "page_ref": page_ref,
                    "create_response_ref": stable_hash(
                        "h1_doppler_share_response", {
                            "receipt_id": reservation.receipt.receipt_id,
                            "status": post_status,
                            "response_sha256": hashlib.sha256(post_body).hexdigest(),
                        },
                    ),
                    "private_capture_ref": captured.capture_ref,
                    "pending_payload_ref": pending.pending_ref,
                    "private_response_ref": diagnostic.diagnostic_ref,
                    "application_request_count": 2,
                    "mutation_request_count": 1,
                    "one_view_requested": True,
                    "one_day_requested": True,
                    "expiry_verified": False,
                    "cleanup_verified": False,
                    "orphaned_owned_state_possible": True,
                    "finding_authority": False,
                    "promotion_authority": False,
                }
            completed = receipts.complete(
                fingerprint,
                reservation_token=reservation.reservation_token,
                outcome=outcome,
            )
        except BaseException:
            try:
                receipts.abort(
                    fingerprint,
                    reservation_token=reservation.reservation_token,
                    reason="h1_doppler_share_trial_create_incomplete",
                    terminal_evidence=_create_terminal(state, review_ref, profile_ref),
                )
            except ReceiptStoreError:
                pass
            raise
        if completed.outcome is None:
            raise DopplerTrialDenied("doppler_trial_create_receipt_unavailable")
        return {"receipt_id": completed.receipt_id, **completed.outcome}
    except (
        AuthorizationDenied, DopplerTrialDenied,
        discovery.DopplerDiscoveryDenied, DopplerShareCryptoDenied,
        DopplerPrivateStoreError, H1ActiveAdmissionError,
        ReceiptStoreError, ValueError,
    ) as exc:
        detail = str(exc) if isinstance(exc, DopplerTrialDenied) else "doppler_trial_create_denied"
        raise HTTPException(status_code=409, detail=detail) from exc


@router.post("/h1-doppler-share-trial/receive-page")
async def observe_doppler_share_receive_page(
    req: TrialReceivePageRequest,
    _: bool = Depends(verify_sensitive_token),
) -> dict[str, Any]:
    if req.reviewed_trial_ref != _PROFILE_REF:
        raise HTTPException(status_code=409, detail="doppler_trial_profile_changed")
    try:
        h1_client = HackerOneClient()
        envelope = _envelope(
            req.envelope_id, _RECEIVE_WORKFLOW,
            h1_client.credential_username(),
        )
        receipts = BehavioralReceiptStore()
        receipts.preflight()
        created = receipts.load(_CREATE_FINGERPRINT)
        if (
            created is None or created.state != "completed"
            or not isinstance(created.outcome, Mapping)
            or created.outcome.get("kind") != "h1_doppler_share_trial_create"
            or created.outcome.get("reviewed_trial_ref") != _PROFILE_REF
            or created.outcome.get("private_capture_ref") != req.private_capture_ref
        ):
            raise DopplerTrialDenied("doppler_trial_create_proof_unavailable")
        private_store = DopplerPrivateShareStore()
        capture = private_store.load(req.private_capture_ref)
        if (
            capture.receipt_id != created.receipt_id
            or capture.reviewed_form_ref != discovery._FORM_REF
            or capture.capture_ref != req.private_capture_ref
            or capture.h1_review_ref != created.outcome.get("h1_review_ref")
        ):
            raise DopplerTrialDenied("doppler_trial_capture_binding_changed")
        source_envelope = get_envelope(capture.envelope_id)
        if (
            source_envelope is None
            or source_envelope.envelope_id != capture.envelope_id
            or not source_envelope.signature_is_valid()
            or source_envelope.target_handle != "doppler"
            or source_envelope.authorized_origins != [ORIGIN]
            or not source_envelope.permits_workflow(_CREATE_WORKFLOW)
            or source_envelope.researcher_identity != envelope.researcher_identity
        ):
            raise DopplerTrialDenied("doppler_trial_researcher_binding_changed")
        response_store = DopplerPrivateResponseStore()
        response_store.preflight()
        url = capture.link.request_url
        snapshot = await asyncio.to_thread(
            fetch_h1_active_snapshot, h1_client,
            handle="doppler", target_url=url,
        )
        admission = snapshot.admit(envelope)
        if snapshot.target_origin != ORIGIN or not admission.allows(url):
            raise DopplerTrialDenied("doppler_trial_receive_scope_denied")
        review_ref = snapshot.required_basis_marker
        fingerprint = _receive_fingerprint(req.private_capture_ref)
        reservation = receipts.reserve(
            fingerprint,
            context=redacted_receipt_context(
                target_origin=ORIGIN, envelope_id=envelope.envelope_id,
                source_persona_id="anonymous", peer_persona_id="anonymous",
            ),
        )
        if not reservation.created or reservation.reservation_token is None:
            raise DopplerTrialDenied("doppler_trial_receive_receipt_spent")
        state = _ReceiveState()
        try:
            budget = ProofBudget(
                max_total_requests=1, max_requests_per_endpoint=1,
                max_cross_object_reads=0, max_privilege_mutations=1,
                max_creates=0, allow_delete=False,
                allow_real_user_data_access=False,
            )
            pacer = H1RequestPacer(minimum_interval_seconds=1.0)
            await _pace_after_create(created.updated_at)
            await pacer.before_request()
            current = await asyncio.to_thread(
                fetch_h1_active_snapshot, h1_client,
                handle="doppler", target_url=url,
            )
            refreshed = current.admit(
                envelope, expected_review_digest=snapshot.review_digest,
            )
            if (
                current.target_origin != ORIGIN
                or current.required_basis_marker != review_ref
                or not refreshed.allows(url)
            ):
                raise DopplerTrialDenied("doppler_trial_receive_review_changed")

            def allowed(target: str) -> bool:
                return bool(
                    target == url and admission.allows(target)
                    and refreshed.allows(target)
                    and envelope.is_approved()
                    and envelope.authorized_origins == [ORIGIN]
                    and envelope.permits_workflow(_RECEIVE_WORKFLOW)
                )

            async with create_async_client(
                verify=True, trust_env=False, timeout=httpx.Timeout(20.0),
            ) as client:
                status, page_body, page_headers = await discovery._bounded_request(
                    client, method="GET", url=url, authorize=allowed,
                    limit=_MAX_VIEW_PAGE_BYTES, pacer=pacer,
                    budget=budget, action_class=PRIVILEGE_MUTATION,
                    on_dispatch=lambda: setattr(state, "get_dispatched", True),
                    pacer_slot_reserved=True,
                )
            diagnostic = response_store.save_response(
                receipt_id=reservation.receipt.receipt_id,
                envelope_id=envelope.envelope_id,
                reviewed_form_ref=discovery._FORM_REF,
                h1_review_ref=review_ref, status=status,
                headers=page_headers, body=page_body,
            )
            state.private_page_ref = diagnostic.diagnostic_ref
            if (
                status != 200
                or "text/html" not in page_headers.get("content-type", "").lower()
            ):
                raise DopplerTrialDenied("doppler_trial_receive_page_unconfirmed")
            outcome = {
                "kind": "h1_doppler_share_trial_receive_page",
                "schema_version": 1,
                "status": "receive_page_observed",
                "target_ref": _TARGET_REF,
                "reviewed_trial_ref": _PROFILE_REF,
                "source_capture_ref": req.private_capture_ref,
                "h1_review_ref": review_ref,
                "private_page_ref": diagnostic.diagnostic_ref,
                "page_body_sha256": hashlib.sha256(page_body).hexdigest(),
                "application_request_count": 1,
                "possible_view_consumption": True,
                "first_secret_read_verified": False,
                "expiry_verified": False,
                "cleanup_verified": False,
                "finding_authority": False,
                "promotion_authority": False,
            }
            completed = receipts.complete(
                fingerprint,
                reservation_token=reservation.reservation_token,
                outcome=outcome,
            )
        except BaseException:
            try:
                receipts.abort(
                    fingerprint,
                    reservation_token=reservation.reservation_token,
                    reason="h1_doppler_share_trial_receive_page_incomplete",
                    terminal_evidence=_receive_terminal(
                        state, req.private_capture_ref, review_ref,
                    ),
                )
            except ReceiptStoreError:
                pass
            raise
        if completed.outcome is None:
            raise DopplerTrialDenied("doppler_trial_receive_receipt_unavailable")
        return {"receipt_id": completed.receipt_id, **completed.outcome}
    except (
        AuthorizationDenied, DopplerTrialDenied,
        discovery.DopplerDiscoveryDenied, DopplerPrivateStoreError,
        H1ActiveAdmissionError, ReceiptStoreError, ValueError,
    ) as exc:
        detail = str(exc) if isinstance(exc, DopplerTrialDenied) else "doppler_trial_receive_denied"
        raise HTTPException(status_code=409, detail=detail) from exc


__all__ = [
    "router", "TrialCreateRequest", "TrialReceivePageRequest",
]
