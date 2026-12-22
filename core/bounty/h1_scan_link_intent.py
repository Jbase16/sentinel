"""Durable intent to link an already promoted H1 child assessment to its scan.

An intent is written before canonical promotion. Reconciliation only discovers
and links an existing verified child; it never creates one or contacts a target.
"""

from __future__ import annotations

import json
import os
import re
import secrets
import uuid
import fcntl
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from core.base.private_storage import private_directory, private_file
from core.behavior.h1_scan_effect_outcome_store import (
    H1ScanEffectOutcome, H1ScanEffectOutcomeDenied,
    load_h1_scan_effect_outcome,
)
from core.behavior.native_scan_lead_store import (
    H1NativeScanLead, H1NativeScanLeadDenied,
    load_h1_scan_lead_manifest,
)
from core.behavior.normalize import stable_hash
from core.behavior.receipts import BehavioralReceiptStore, ReceiptStoreError
from core.epistemic.ledger import load_canonical_session_read_model

from .h1_scan_assessment_link import (
    H1ScanAssessmentLink, H1ScanAssessmentLinkDenied,
    H1ScanAssessmentLinkStore,
)


_HEX64 = re.compile(r"[0-9a-f]{64}\Z")
_RECEIPT = re.compile(r"behavioral-[0-9a-f]{64}\Z")
_CANDIDATE = re.compile(r"artifact_lineage_candidate:[0-9a-f]{64}\Z")
_CAPTURE = re.compile(r"native_ordered_capture:[0-9a-f]{64}\Z")
_OUTCOME = re.compile(r"h1_scan_effect_outcome:[0-9a-f]{64}\Z")
_RECEIPT_DIGEST = re.compile(r"h1_scan_effect_receipt:[0-9a-f]{64}\Z")
_INTENT = re.compile(r"h1_scan_link_intent:[0-9a-f]{64}\Z")
_MAX_BYTES = 8192


class H1ScanLinkIntentDenied(ValueError):
    """The original scan, spent effect, or intent record did not match."""


@dataclass(frozen=True)
class H1ScanLinkIntent:
    intent_ref: str
    parent_scan_id: str
    parent_capture_ref: str
    original_candidate_id: str
    lead_manifest_digest: str
    effect_outcome_ref: str
    effect_receipt_id: str
    effect_receipt_digest: str
    planned_child_assessment_session_id: str
    h1_review_digest: str
    target_origin: str


@dataclass(frozen=True)
class H1ScanLinkIntentBlocked:
    reason: str


def _uuid4(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    try:
        parsed = uuid.UUID(value)
    except (TypeError, ValueError):
        return False
    return parsed.version == 4 and str(parsed) == value


def _matches(value: Any, pattern: re.Pattern[str]) -> bool:
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def _root() -> Path:
    data_dir = os.environ.get("SENTINEL_DATA_DIR")
    base = Path(data_dir) if data_dir else Path.home() / ".sentinelforge"
    return base / "h1_scan_link_intents"


def _path(receipt_id: str) -> Path:
    if not _matches(receipt_id, _RECEIPT):
        raise H1ScanLinkIntentDenied("h1_scan_link_intent_receipt_id_invalid")
    return _root() / f"{receipt_id.removeprefix('behavioral-')}.json"


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    value: dict[str, Any] = {}
    for key, item in pairs:
        if key in value:
            raise H1ScanLinkIntentDenied("h1_scan_link_intent_duplicate_key")
        value[key] = item
    return value


def _read(path: Path) -> dict[str, Any] | None:
    try:
        path.parent.lstat()
    except FileNotFoundError:
        return None
    try:
        private_directory(path.parent)
        descriptor = private_file(path, flags=os.O_RDONLY)
        with os.fdopen(descriptor, "rb") as source:
            raw = source.read(_MAX_BYTES + 1)
        if len(raw) > _MAX_BYTES:
            raise H1ScanLinkIntentDenied("h1_scan_link_intent_too_large")
        value = json.loads(raw, object_pairs_hook=_no_duplicate_keys)
    except FileNotFoundError:
        return None
    except (OSError, UnicodeError, ValueError) as exc:
        raise H1ScanLinkIntentDenied("h1_scan_link_intent_storage_unavailable") from exc
    if not isinstance(value, dict):
        raise H1ScanLinkIntentDenied("h1_scan_link_intent_invalid")
    return value


def _write_once(path: Path, value: dict[str, Any]) -> None:
    raw = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    if len(raw) > _MAX_BYTES:
        raise H1ScanLinkIntentDenied("h1_scan_link_intent_too_large")
    temporary: Path | None = None
    try:
        private_directory(path.parent, parents=True)
        lock_descriptor = private_file(path.parent / ".intent.lock")
        try:
            fcntl.flock(lock_descriptor, fcntl.LOCK_EX)
            temporary = path.parent / f".intent-{secrets.token_hex(16)}.tmp"
            descriptor = private_file(
                temporary, flags=os.O_WRONLY | os.O_CREAT | os.O_EXCL,
            )
            with os.fdopen(descriptor, "wb") as output:
                output.write(raw)
                output.flush()
                os.fsync(output.fileno())
            try:
                path.lstat()
            except FileNotFoundError:
                pass
            else:
                raise H1ScanLinkIntentDenied("h1_scan_link_intent_already_bound")
            os.replace(temporary, path)
            temporary = None
            directory = os.open(
                path.parent,
                os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
                | getattr(os, "O_NOFOLLOW", 0),
            )
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        finally:
            try:
                if temporary is not None:
                    try:
                        temporary.unlink()
                    except FileNotFoundError:
                        pass
            finally:
                try:
                    fcntl.flock(lock_descriptor, fcntl.LOCK_UN)
                finally:
                    os.close(lock_descriptor)
    except H1ScanLinkIntentDenied:
        raise
    except OSError as exc:
        raise H1ScanLinkIntentDenied("h1_scan_link_intent_storage_unsafe") from exc


def _lead_and_outcome(
    *, scan_id: str, capture_ref: str, candidate_id: str,
    lead_manifest_digest: str, outcome_ref: str, receipt_id: str,
    receipt_digest: str,
) -> tuple[H1NativeScanLead, H1ScanEffectOutcome]:
    try:
        manifest = load_h1_scan_lead_manifest(scan_id)
        lead = next((item for item in manifest.leads if item.candidate_id == candidate_id), None)
        if (
            lead is None or lead.capture_ref != capture_ref
            or manifest.lead_manifest_digest != lead_manifest_digest
        ):
            raise H1ScanLinkIntentDenied("h1_scan_link_intent_parent_changed")
        outcome = load_h1_scan_effect_outcome(lead=lead)
    except (H1NativeScanLeadDenied, H1ScanEffectOutcomeDenied) as exc:
        raise H1ScanLinkIntentDenied("h1_scan_link_intent_evidence_unavailable") from exc
    if (
        outcome is None or outcome.outcome_ref != outcome_ref
        or outcome.effect_receipt_id != receipt_id
        or outcome.effect_receipt_digest != receipt_digest
        or outcome.lead_manifest_digest != lead_manifest_digest
        or outcome.parent_candidate_id != candidate_id
        or outcome.verdict != "vulnerable_stale_artifact_effect"
        or outcome.cleanup_verified is not True
    ):
        raise H1ScanLinkIntentDenied("h1_scan_link_intent_effect_changed")
    return lead, outcome


def _material(
    *, lead: H1NativeScanLead, outcome: H1ScanEffectOutcome,
    planned_child_assessment_session_id: str,
    h1_review_digest: str, target_origin: str,
) -> dict[str, Any]:
    if (
        not _uuid4(planned_child_assessment_session_id)
        or planned_child_assessment_session_id == lead.scan_id
        or h1_review_digest != lead.review_digest
        or target_origin != lead.target_origin
    ):
        raise H1ScanLinkIntentDenied("h1_scan_link_intent_context_mismatch")
    return {
        "schema_version": 1,
        "parent_scan_id": lead.scan_id,
        "parent_capture_ref": lead.capture_ref,
        "original_candidate_id": lead.candidate_id,
        "lead_manifest_digest": lead.lead_manifest_digest,
        "effect_outcome_ref": outcome.outcome_ref,
        "effect_receipt_id": outcome.effect_receipt_id,
        "effect_receipt_digest": outcome.effect_receipt_digest,
        "planned_child_assessment_session_id": planned_child_assessment_session_id,
        "h1_review_digest": h1_review_digest,
        "target_origin": target_origin,
    }


def _intent(value: dict[str, Any], *, receipt_id: str) -> H1ScanLinkIntent:
    fields = {
        "schema_version", "parent_scan_id", "parent_capture_ref",
        "original_candidate_id", "lead_manifest_digest", "effect_outcome_ref",
        "effect_receipt_id", "effect_receipt_digest",
        "planned_child_assessment_session_id", "h1_review_digest",
        "target_origin", "intent_ref",
    }
    if (
        set(value) != fields or value["schema_version"] != 1
        or value["effect_receipt_id"] != receipt_id
        or not _uuid4(value["parent_scan_id"])
        or not _uuid4(value["planned_child_assessment_session_id"])
        or value["parent_scan_id"] == value["planned_child_assessment_session_id"]
        or not _matches(value["parent_capture_ref"], _CAPTURE)
        or not _matches(value["original_candidate_id"], _CANDIDATE)
        or not _matches(value["lead_manifest_digest"], _HEX64)
        or not _matches(value["effect_outcome_ref"], _OUTCOME)
        or not _matches(value["effect_receipt_digest"], _RECEIPT_DIGEST)
        or not _matches(value["h1_review_digest"], _HEX64)
        or not _matches(value["intent_ref"], _INTENT)
        or value["intent_ref"] != stable_hash(
            "h1_scan_link_intent",
            {key: item for key, item in value.items() if key != "intent_ref"},
        )
    ):
        raise H1ScanLinkIntentDenied("h1_scan_link_intent_invalid")
    lead, outcome = _lead_and_outcome(
        scan_id=value["parent_scan_id"], capture_ref=value["parent_capture_ref"],
        candidate_id=value["original_candidate_id"],
        lead_manifest_digest=value["lead_manifest_digest"],
        outcome_ref=value["effect_outcome_ref"], receipt_id=receipt_id,
        receipt_digest=value["effect_receipt_digest"],
    )
    if (
        value["h1_review_digest"] != lead.review_digest
        or value["target_origin"] != lead.target_origin
        or outcome.outcome_ref != value["effect_outcome_ref"]
    ):
        raise H1ScanLinkIntentDenied("h1_scan_link_intent_context_changed")
    return H1ScanLinkIntent(**{key: value[key] for key in H1ScanLinkIntent.__dataclass_fields__})


def bind_intent(
    *, lead: H1NativeScanLead, outcome: H1ScanEffectOutcome,
    planned_child_assessment_session_id: str,
    h1_review_digest: str, target_origin: str,
) -> H1ScanLinkIntent:
    """Commit the intended child ID before any canonical promotion write."""

    if not isinstance(lead, H1NativeScanLead) or not isinstance(outcome, H1ScanEffectOutcome):
        raise H1ScanLinkIntentDenied("h1_scan_link_intent_input_invalid")
    actual_lead, actual_outcome = _lead_and_outcome(
        scan_id=lead.scan_id, capture_ref=lead.capture_ref,
        candidate_id=lead.candidate_id,
        lead_manifest_digest=lead.lead_manifest_digest,
        outcome_ref=outcome.outcome_ref,
        receipt_id=outcome.effect_receipt_id,
        receipt_digest=outcome.effect_receipt_digest,
    )
    if actual_lead != lead or actual_outcome != outcome:
        raise H1ScanLinkIntentDenied("h1_scan_link_intent_evidence_changed")
    material = _material(
        lead=lead, outcome=outcome,
        planned_child_assessment_session_id=planned_child_assessment_session_id,
        h1_review_digest=h1_review_digest, target_origin=target_origin,
    )
    value = {**material, "intent_ref": stable_hash("h1_scan_link_intent", material)}
    path = _path(outcome.effect_receipt_id)
    try:
        _write_once(path, value)
    except H1ScanLinkIntentDenied as exc:
        if str(exc) != "h1_scan_link_intent_already_bound":
            raise
        existing = _read(path)
        if existing != value:
            raise H1ScanLinkIntentDenied("h1_scan_link_intent_conflict") from exc
    return _intent(value, receipt_id=outcome.effect_receipt_id)


def load_intent(effect_receipt_id: str) -> H1ScanLinkIntent | None:
    """Read verified historical intent with no native or promotion authority."""

    value = _read(_path(effect_receipt_id))
    return _intent(value, receipt_id=effect_receipt_id) if value is not None else None


def _canonical_finding_id(intent: H1ScanLinkIntent) -> str:
    try:
        read_model = load_canonical_session_read_model(
            intent.planned_child_assessment_session_id,
            receipt_store=BehavioralReceiptStore(),
        )
        by_receipt = [
            finding for finding in read_model.findings
            if any(
                getattr(proof, "receipt_id", None) == intent.effect_receipt_id
                for proof in getattr(finding, "active_proof", ())
            )
        ]
    except (OSError, ReceiptStoreError, ValueError, TypeError, KeyError) as exc:
        raise H1ScanLinkIntentDenied("h1_scan_link_intent_child_proof_unavailable") from exc
    if len(by_receipt) != 1:
        raise H1ScanLinkIntentDenied("h1_scan_link_intent_child_finding_unavailable")
    finding = by_receipt[0]
    if (
        not isinstance(getattr(finding, "id", None), str)
        or getattr(finding, "session_id", None)
        != intent.planned_child_assessment_session_id
        or getattr(getattr(finding, "metadata", None), "get", lambda _key: None)(
            "finding_class"
        ) != "derived_artifact_stale_effect_v1"
        or len(getattr(finding, "active_proof", ())) != 1
    ):
        raise H1ScanLinkIntentDenied("h1_scan_link_intent_child_finding_unavailable")
    return finding.id


async def reconcile_intent(
    effect_receipt_id: str,
) -> H1ScanAssessmentLink | H1ScanLinkIntentBlocked:
    """Link only an already committed child finding; never promote or replay."""

    try:
        intent = load_intent(effect_receipt_id)
        if intent is None:
            return H1ScanLinkIntentBlocked("h1_scan_link_intent_unavailable")
        finding_id = _canonical_finding_id(intent)
        links = H1ScanAssessmentLinkStore()
        existing = await links.list_verified(
            intent.parent_scan_id,
            admitted_manifest_digests={intent.lead_manifest_digest},
        )
        matching = [
            link for link in existing
            if link.original_candidate_id == intent.original_candidate_id
        ]
        if matching:
            if (
                len(matching) != 1
                or matching[0].child_assessment_session_id
                != intent.planned_child_assessment_session_id
                or matching[0].effect_receipt_id != intent.effect_receipt_id
                or matching[0].canonical_finding_id != finding_id
            ):
                return H1ScanLinkIntentBlocked("h1_scan_link_intent_existing_link_changed")
            return matching[0]
        try:
            return await links.bind(
                parent_scan_id=intent.parent_scan_id,
                child_assessment_session_id=intent.planned_child_assessment_session_id,
                lead_manifest_digest=intent.lead_manifest_digest,
                original_candidate_id=intent.original_candidate_id,
                effect_receipt_id=intent.effect_receipt_id,
                canonical_finding_id=finding_id,
                h1_review_digest=intent.h1_review_digest,
                target_origin=intent.target_origin,
            )
        except H1ScanAssessmentLinkDenied as exc:
            if str(exc) != "h1_scan_assessment_link_replayed":
                raise
            # A concurrent local reconcile may have inserted the same link.
            retried = await links.list_verified(
                intent.parent_scan_id,
                admitted_manifest_digests={intent.lead_manifest_digest},
            )
            same = [
                link for link in retried
                if link.original_candidate_id == intent.original_candidate_id
                and link.child_assessment_session_id
                == intent.planned_child_assessment_session_id
                and link.effect_receipt_id == intent.effect_receipt_id
                and link.canonical_finding_id == finding_id
            ]
            if len(same) == 1:
                return same[0]
            raise
    except (
        H1ScanLinkIntentDenied, H1ScanAssessmentLinkDenied,
    ) as exc:
        return H1ScanLinkIntentBlocked(str(exc))
    except Exception:
        return H1ScanLinkIntentBlocked("h1_scan_link_intent_reconcile_unavailable")
