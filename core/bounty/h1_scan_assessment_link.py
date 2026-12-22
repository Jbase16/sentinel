"""Immutable URL-scan to H1 derived-assessment relation.

The child assessment owns the canonical finding and its report review. A link
only makes that independently verified assessment discoverable from the
originating scan; it never copies a finding or grants report authority.
"""

from __future__ import annotations

import json
import re
import sqlite3
import uuid
from contextlib import asynccontextmanager
from dataclasses import dataclass
from typing import AsyncIterator, Collection

import aiosqlite

from core.base.scope import canonical_origin
from core.behavior.normalize import stable_hash
from core.behavior.receipts import (
    BehavioralExecutionReceipt,
    BehavioralReceiptStore,
    COMPLETED,
    ReceiptStoreError,
)
from core.data.db import Database
from core.epistemic.ledger import load_canonical_session_read_model


_HEX64 = re.compile(r"[0-9a-f]{64}\Z")
_RECEIPT = re.compile(r"behavioral-[0-9a-f]{64}\Z")
_CANDIDATE = re.compile(r"artifact_lineage_candidate:[0-9a-f]{64}\Z")
_FINDING = re.compile(r"find-[0-9a-f]{64}\Z")
_LINK_REF = re.compile(r"h1_scan_assessment_link:[0-9a-f]{64}\Z")
_RECEIPT_DIGEST = re.compile(r"h1_scan_assessment_receipt:[0-9a-f]{64}\Z")


class H1ScanAssessmentLinkDenied(ValueError):
    """The scan, child assessment, receipt, or immutable link did not match."""


@dataclass(frozen=True)
class H1ScanAssessmentLink:
    link_ref: str
    parent_scan_id: str
    child_assessment_session_id: str
    lead_manifest_digest: str
    original_candidate_id: str
    effect_receipt_id: str
    effect_receipt_digest: str
    canonical_finding_id: str
    h1_review_digest: str
    target_origin: str

    def _material(self) -> dict[str, str]:
        return {
            "parent_scan_id": self.parent_scan_id,
            "child_assessment_session_id": self.child_assessment_session_id,
            "lead_manifest_digest": self.lead_manifest_digest,
            "original_candidate_id": self.original_candidate_id,
            "effect_receipt_id": self.effect_receipt_id,
            "effect_receipt_digest": self.effect_receipt_digest,
            "canonical_finding_id": self.canonical_finding_id,
            "h1_review_digest": self.h1_review_digest,
            "target_origin": self.target_origin,
        }

    def validate(self) -> None:
        if (
            not _uuid4(self.parent_scan_id)
            or not _uuid4(self.child_assessment_session_id)
            or self.parent_scan_id == self.child_assessment_session_id
            or not _matches(self.lead_manifest_digest, _HEX64)
            or not _matches(self.original_candidate_id, _CANDIDATE)
            or not _matches(self.effect_receipt_id, _RECEIPT)
            or not _matches(self.effect_receipt_digest, _RECEIPT_DIGEST)
            or not _matches(self.canonical_finding_id, _FINDING)
            or not _matches(self.h1_review_digest, _HEX64)
            or not _matches(self.link_ref, _LINK_REF)
            or _origin(self.target_origin) != self.target_origin
            or self.link_ref != stable_hash(
                "h1_scan_assessment_link", self._material()
            )
        ):
            raise H1ScanAssessmentLinkDenied("h1_scan_assessment_link_invalid")


def _uuid4(value: object) -> bool:
    if not isinstance(value, str):
        return False
    try:
        parsed = uuid.UUID(value)
    except (ValueError, AttributeError):
        return False
    return parsed.version == 4 and str(parsed) == value


def _matches(value: object, pattern: re.Pattern[str]) -> bool:
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def _origin(value: object) -> str | None:
    parsed = canonical_origin(value) if isinstance(value, str) else None
    return parsed.as_url() if parsed is not None else None


def _review(value: object, expected_digest: str) -> bool:
    try:
        parsed = json.loads(value) if isinstance(value, str) else None
    except (TypeError, ValueError):
        return False
    return (
        type(parsed) is dict
        and type(parsed.get("schema_version")) is int
        and parsed["schema_version"] == 1
        and parsed.get("source") == "h1_active_scope"
        and parsed.get("review_digest") == expected_digest
        and type(parsed.get("report_prohibitions_count")) is int
        and 0 <= parsed["report_prohibitions_count"] <= 10_000
        and type(parsed.get("report_hold")) is bool
        and parsed["report_hold"] == (parsed["report_prohibitions_count"] > 0)
        and parsed.get("automatic_report_eligible") is False
        and parsed.get("automatic_submission_eligible") is False
    )


def _validate_sessions(
    parent: aiosqlite.Row | None,
    child: aiosqlite.Row | None,
    link: H1ScanAssessmentLink,
) -> None:
    if (
        parent is None
        or child is None
        or parent["status"] == "assessment_reviewed"
        or child["status"] != "assessment_reviewed"
        or _origin(parent["target"]) != link.target_origin
        or child["target"] != link.target_origin
        or not _review(parent["h1_report_review"], link.h1_review_digest)
        or not _review(child["h1_report_review"], link.h1_review_digest)
    ):
        raise H1ScanAssessmentLinkDenied("h1_scan_assessment_sessions_changed")


def _verified_effect(
    *, child_assessment_session_id: str, effect_receipt_id: str,
    canonical_finding_id: str, receipt_store: BehavioralReceiptStore,
) -> str:
    """Read the spent receipt and child ledger without sending target traffic."""

    try:
        receipt = receipt_store.load(
            effect_receipt_id.removeprefix("behavioral-")
        )
        if (
            not isinstance(receipt, BehavioralExecutionReceipt)
            or receipt.receipt_id != effect_receipt_id
            or receipt.state != COMPLETED
            or not isinstance(receipt.outcome, dict)
            or receipt.outcome.get("kind") != "derived_artifact_experiment"
            or receipt.outcome.get("verdict") != "vulnerable_stale_artifact_effect"
            or receipt.outcome.get("cleanup_verified") is not True
            or receipt.outcome.get("orphaned_owned_state_possible") is not False
            or not isinstance(receipt.outcome.get("independent_evidence"), dict)
        ):
            raise H1ScanAssessmentLinkDenied(
                "h1_scan_assessment_receipt_unavailable"
            )
        digest = stable_hash("h1_scan_assessment_receipt", receipt.to_dict())
        read_model = load_canonical_session_read_model(
            child_assessment_session_id, receipt_store=receipt_store,
        )
        findings = [
            finding for finding in read_model.findings
            if finding.id == canonical_finding_id
        ]
        if (
            len(findings) != 1
            or findings[0].session_id != child_assessment_session_id
            or findings[0].metadata.get("finding_class")
            != "derived_artifact_stale_effect_v1"
            or len(findings[0].active_proof) != 1
            or findings[0].active_proof[0].receipt_id != effect_receipt_id
        ):
            raise H1ScanAssessmentLinkDenied(
                "h1_scan_assessment_finding_unavailable"
            )
        return digest
    except H1ScanAssessmentLinkDenied:
        raise
    except (OSError, ReceiptStoreError, ValueError, TypeError, KeyError) as exc:
        raise H1ScanAssessmentLinkDenied(
            "h1_scan_assessment_proof_unavailable"
        ) from exc


class H1ScanAssessmentLinkStore:
    """Synchronous-commit relation to a promoted H1 assessment session."""

    def __init__(
        self, *, database: Database | None = None,
        receipt_store: BehavioralReceiptStore | None = None,
    ) -> None:
        self.database = database
        self.receipt_store = receipt_store

    @asynccontextmanager
    async def _connection(self) -> AsyncIterator[aiosqlite.Connection]:
        database = self.database or Database.instance()
        await database.init()
        connection = await aiosqlite.connect(
            database.db_path, timeout=30.0, isolation_level=None,
        )
        try:
            connection.row_factory = aiosqlite.Row
            await connection.execute("PRAGMA busy_timeout=30000")
            await connection.execute("PRAGMA foreign_keys=ON")
            await connection.execute("PRAGMA synchronous=FULL")
            yield connection
        finally:
            await connection.close()

    async def bind(
        self, *, parent_scan_id: str, child_assessment_session_id: str,
        lead_manifest_digest: str, original_candidate_id: str,
        effect_receipt_id: str,
        canonical_finding_id: str, h1_review_digest: str,
        target_origin: str,
    ) -> H1ScanAssessmentLink:
        """Bind one already promoted child after the caller verifies its lead.

        The caller must have reloaded the exact immutable scan lead and its
        guided/exemplar chain. This store additionally checks both session
        rows, the spent receipt, and the child's active canonical finding.
        """

        material = {
            "parent_scan_id": parent_scan_id,
            "child_assessment_session_id": child_assessment_session_id,
            "lead_manifest_digest": lead_manifest_digest,
            "original_candidate_id": original_candidate_id,
            "effect_receipt_id": effect_receipt_id,
            "canonical_finding_id": canonical_finding_id,
            "h1_review_digest": h1_review_digest,
            "target_origin": target_origin,
        }
        # Check syntax before opening a receipt path or database connection.
        if (
            not _uuid4(parent_scan_id)
            or not _uuid4(child_assessment_session_id)
            or parent_scan_id == child_assessment_session_id
            or not _matches(lead_manifest_digest, _HEX64)
            or not _matches(original_candidate_id, _CANDIDATE)
            or not _matches(effect_receipt_id, _RECEIPT)
            or not _matches(canonical_finding_id, _FINDING)
            or not _matches(h1_review_digest, _HEX64)
            or _origin(target_origin) != target_origin
        ):
            raise H1ScanAssessmentLinkDenied("h1_scan_assessment_link_invalid")
        receipts = self.receipt_store or BehavioralReceiptStore()
        receipt_digest = _verified_effect(
            child_assessment_session_id=child_assessment_session_id,
            effect_receipt_id=effect_receipt_id,
            canonical_finding_id=canonical_finding_id,
            receipt_store=receipts,
        )
        link_material = {**material, "effect_receipt_digest": receipt_digest}
        link = H1ScanAssessmentLink(
            link_ref=stable_hash("h1_scan_assessment_link", link_material),
            **link_material,
        )
        link.validate()
        try:
            async with self._connection() as connection:
                await connection.execute("BEGIN IMMEDIATE")
                try:
                    parent = await self._session_row(connection, parent_scan_id)
                    child = await self._session_row(
                        connection, child_assessment_session_id,
                    )
                    _validate_sessions(parent, child, link)
                    await connection.execute(
                        "INSERT INTO h1_scan_assessment_links "
                        "(link_ref, parent_scan_id, child_assessment_session_id, "
                        "lead_manifest_digest, original_candidate_id, effect_receipt_id, "
                        "effect_receipt_digest, canonical_finding_id, "
                        "h1_review_digest, target_origin) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                        (
                            link.link_ref, link.parent_scan_id,
                            link.child_assessment_session_id,
                            link.lead_manifest_digest, link.original_candidate_id,
                            link.effect_receipt_id,
                            link.effect_receipt_digest, link.canonical_finding_id,
                            link.h1_review_digest, link.target_origin,
                        ),
                    )
                    await connection.commit()
                except BaseException:
                    await connection.rollback()
                    raise
        except H1ScanAssessmentLinkDenied:
            raise
        except sqlite3.IntegrityError as exc:
            raise H1ScanAssessmentLinkDenied(
                "h1_scan_assessment_link_replayed"
            ) from exc
        except Exception as exc:
            raise H1ScanAssessmentLinkDenied(
                "h1_scan_assessment_link_persist_failed"
            ) from exc
        return link

    async def list_verified(
        self, parent_scan_id: str, *,
        admitted_manifest_digests: Collection[str],
    ) -> tuple[H1ScanAssessmentLink, ...]:
        """Return only links still bound to admitted leads and active proof."""

        if (
            not _uuid4(parent_scan_id)
            or not isinstance(admitted_manifest_digests, (set, frozenset, tuple, list))
            or any(not _matches(item, _HEX64) for item in admitted_manifest_digests)
        ):
            raise H1ScanAssessmentLinkDenied("h1_scan_assessment_query_invalid")
        admitted = set(admitted_manifest_digests)
        try:
            async with self._connection() as connection:
                rows = await (
                    await connection.execute(
                        "SELECT link_ref, parent_scan_id, "
                        "child_assessment_session_id, lead_manifest_digest, "
                        "original_candidate_id, "
                        "effect_receipt_id, effect_receipt_digest, "
                        "canonical_finding_id, h1_review_digest, target_origin "
                        "FROM h1_scan_assessment_links WHERE parent_scan_id = ? "
                        "ORDER BY created_at, link_ref",
                        (parent_scan_id,),
                    )
                ).fetchall()
                links = tuple(
                    H1ScanAssessmentLink(**dict(row)) for row in rows
                )
                for link in links:
                    link.validate()
                    if link.lead_manifest_digest not in admitted:
                        raise H1ScanAssessmentLinkDenied(
                            "h1_scan_assessment_lead_changed"
                        )
                    _validate_sessions(
                        await self._session_row(connection, parent_scan_id),
                        await self._session_row(
                            connection, link.child_assessment_session_id,
                        ),
                        link,
                    )
        except H1ScanAssessmentLinkDenied:
            raise
        except Exception as exc:
            raise H1ScanAssessmentLinkDenied(
                "h1_scan_assessment_link_read_failed"
            ) from exc
        receipts = self.receipt_store or BehavioralReceiptStore()
        for link in links:
            if _verified_effect(
                child_assessment_session_id=link.child_assessment_session_id,
                effect_receipt_id=link.effect_receipt_id,
                canonical_finding_id=link.canonical_finding_id,
                receipt_store=receipts,
            ) != link.effect_receipt_digest:
                raise H1ScanAssessmentLinkDenied(
                    "h1_scan_assessment_receipt_changed"
                )
        return links

    @staticmethod
    async def _session_row(
        connection: aiosqlite.Connection, session_id: str,
    ) -> aiosqlite.Row | None:
        return await (
            await connection.execute(
                "SELECT target, status, h1_report_review "
                "FROM sessions WHERE id = ?", (session_id,),
            )
        ).fetchone()


__all__ = [
    "H1ScanAssessmentLink", "H1ScanAssessmentLinkDenied",
    "H1ScanAssessmentLinkStore",
]
