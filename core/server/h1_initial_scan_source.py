"""Read-only admission of an original zero-lead H1 scan for guided discovery."""

from __future__ import annotations

import hashlib
import uuid
from typing import Any

from core.base.scope import canonical_origin
from core.behavior.native_capture_store import load_native_ordered_capture
from core.behavior.native_scan_lead_store import (
    H1NativeScanLeadDenied, h1_zero_lineage_digest,
    load_h1_scan_lead_manifest_optional,
)
from core.behavior.receipts import (
    COMPLETED, BehavioralReceiptStore, redacted_receipt_context, request_fingerprint,
)
from core.data.db import Database
from core.foundry.authorization import get_envelope


async def validate_h1_initial_scan_source(
    *, scan_id: str, scan_envelope_id: str, peer_target_url: str | None,
    snapshot: Any, owner_persona_id: str, member_persona_id: str,
    sessions: dict[str, str],
) -> dict[str, Any]:
    """Bind continuation to the saved scan and original private native pair.

    This never changes the saved scan or navigates either account window.
    The original envelope is checked historically; fresh action authority is
    checked separately by the guided route before every observation.
    """
    def deny(reason: str) -> None:
        raise H1NativeScanLeadDenied("h1_initial_scan_" + reason)

    try:
        parsed = uuid.UUID(scan_id)
    except (ValueError, TypeError, AttributeError):
        deny("id_invalid")
    if parsed.version != 4 or str(parsed) != scan_id:
        deny("id_invalid")
    saved = await Database.instance().get_session(scan_id)
    if not isinstance(saved, dict) or saved.get("id") != scan_id or saved.get("status") != "completed":
        deny("incomplete")
    target = saved.get("target")
    origin = canonical_origin(target) if isinstance(target, str) else None
    review = saved.get("h1_report_review")
    summary = saved.get("behavioral_one_click")
    if (
        origin is None or origin.as_url() != snapshot.target_origin
        or not isinstance(review, dict) or review.get("source") != "h1_active_scope"
        or review.get("review_digest") != snapshot.review_digest
        or not isinstance(summary, dict)
        or summary.get("status") != "completed_no_finding"
        or summary.get("receipt_state") != COMPLETED
        or summary.get("receipt_reused") is not False
        or any(summary.get(key) is not None for key in (
            "finding_id", "canonical_finding_id", "canonical_observation_id",
        ))
    ):
        deny("saved_binding_invalid")
    if load_h1_scan_lead_manifest_optional(scan_id) is not None:
        deny("lead_already_retained")
    lineage = summary.get("native_artifact_lineage")
    digest = h1_zero_lineage_digest(lineage)
    if "lead_manifest_digest" in lineage:
        deny("lead_already_retained")
    envelope = get_envelope(scan_envelope_id)
    if (
        envelope is None or envelope.envelope_id != scan_envelope_id
        or not envelope.signature_is_valid()
        or envelope.target_handle != snapshot.handle
        or envelope.authorized_origins != [snapshot.target_origin]
    ):
        deny("original_envelope_invalid")
    fingerprint_input = {
        "mode": "h1_native_derived_artifact_capture_v1",
        "target_url": target,
        "envelope_id": scan_envelope_id,
        "source_persona_id": owner_persona_id,
        "peer_persona_id": member_persona_id,
        "h1_program_handle": snapshot.handle,
        "h1_review_digest": snapshot.review_digest,
        "scan_attempt_id": hashlib.sha256(
            f"h1_native_capture_scan:{scan_id}".encode("utf-8")
        ).hexdigest()[:32],
    }
    if peer_target_url is not None:
        peer_origin = canonical_origin(peer_target_url)
        if peer_origin is None or peer_origin.as_url() != snapshot.target_origin:
            deny("peer_target_invalid")
        fingerprint_input["h1_peer_target_url"] = peer_target_url
    fingerprint = request_fingerprint(fingerprint_input)
    receipt_id = "behavioral-" + fingerprint
    if summary.get("receipt_id") != receipt_id:
        deny("receipt_scan_mismatch")
    receipt = BehavioralReceiptStore().load(fingerprint)
    context = redacted_receipt_context(
        target_origin=snapshot.target_origin, envelope_id=scan_envelope_id,
        source_persona_id=owner_persona_id, peer_persona_id=member_persona_id,
    )
    if (
        receipt is None or receipt.state != COMPLETED
        or receipt.receipt_id != receipt_id or receipt.context != context
        or not isinstance(receipt.outcome, dict)
        or receipt.outcome.get("kind") != "cross_principal_witness_only"
        or receipt.outcome.get("finding") is not None
        or receipt.outcome.get("finding_confirmed") is not False
        or receipt.outcome.get("finding_authority") is not False
        or receipt.outcome.get("promotion_authority") is not False
        or h1_zero_lineage_digest(receipt.outcome.get("native_artifact_lineage")) != digest
    ):
        deny("receipt_invalid")
    capture = load_native_ordered_capture(
        lineage["capture_ref"], expected_target_origin=snapshot.target_origin,
        expected_source_persona_id=owner_persona_id,
        expected_peer_persona_id=member_persona_id,
        expected_envelope_id=envelope.envelope_id,
        expected_envelope_signature=envelope.attestation_signature,
        expected_source_session_id=sessions[owner_persona_id],
        expected_peer_session_id=sessions[member_persona_id],
    )
    if capture.candidate_ids or capture.ledger().artifact_candidates:
        deny("original_capture_has_candidates")
    return {
        "scan_id": scan_id, "scan_target_url": target,
        "scan_peer_target_url": peer_target_url,
        "original_envelope_id": envelope.envelope_id,
        "original_envelope_signature": envelope.attestation_signature,
        "original_witness_receipt_id": receipt_id,
        "original_capture_ref": capture.capture_ref,
        "original_lineage_digest": digest,
    }
