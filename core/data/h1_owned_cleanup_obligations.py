"""Durable, non-replayable cleanup obligations for guided H1 owned objects.

The row is committed before the operator's first native create observation.
It records who must revisit the owned state after a process restart, without
retaining a target object locator, request body, cookie, or artifact handle.
"""

from __future__ import annotations

import asyncio
import re
import sqlite3
import uuid
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, AsyncIterator

import aiosqlite

from core.base.scope import canonical_origin
from core.behavior.normalize import stable_hash
from core.behavior.receipts import (
    BehavioralExecutionReceipt,
    BehavioralReceiptStore,
    COMPLETED,
    RESERVED,
    h1_initial_retirement_receipt_input,
    request_fingerprint,
)
from core.data.db import Database


_GUIDED_SESSION = re.compile(r"h1_guided_artifact_session:[0-9a-f]{64}\Z")
_CAPTURE = re.compile(r"native_ordered_capture:[0-9a-f]{64}\Z")
_CANDIDATE = re.compile(r"artifact_lineage_candidate:[0-9a-f]{64}\Z")
_PROPOSAL = re.compile(r"derived_exemplar_profile_proposal:[0-9a-f]{64}\Z")
_PROFILE = re.compile(r"derived_experiment_profile:[0-9a-f]{64}\Z")
_RECEIPT = re.compile(r"behavioral-[0-9a-f]{64}\Z")
_SOURCE = re.compile(r"source_ref:[0-9a-f]{64}\Z")
_EXEMPLAR_PROOF = re.compile(r"h1_exemplar_cleanup_proof:[0-9a-f]{64}\Z")
_EXEMPLAR_DIGEST = re.compile(r"capture_set:[0-9a-f]{64}\Z")
_HEX_64 = re.compile(r"[0-9a-f]{64}\Z")
_HEX_32 = re.compile(r"[0-9a-f]{32}\Z")
_HANDLE = re.compile(r"[a-z0-9][a-z0-9_-]*\Z")
_ROLES = {"secure_exemplar", "vulnerable_exemplar", "fresh_for_experiment", "initial_scan_lead"}
_OPEN_FIELDS = (
    "capture_role", "h1_program_handle", "target_origin", "owner_persona_id",
    "member_persona_id", "h1_review_digest", "envelope_id", "source_scan_id",
)


class H1OwnedCleanupObligationDenied(RuntimeError):
    """The obligation cannot be recorded, changed, or independently closed."""


def _exact_ref(value: str, pattern: re.Pattern[str], reason: str) -> str:
    if not isinstance(value, str) or pattern.fullmatch(value) is None:
        raise H1OwnedCleanupObligationDenied(reason)
    return value


def _persona(value: str) -> str:
    if (
        not isinstance(value, str)
        or not 1 <= len(value) <= 512
        or value != value.strip()
        or any(ord(char) < 32 or ord(char) == 127 for char in value)
    ):
        raise H1OwnedCleanupObligationDenied("h1_owned_cleanup_persona_invalid")
    return value


def _origin(value: str) -> str:
    origin = canonical_origin(value) if isinstance(value, str) else None
    if origin is None or origin.as_url() != value:
        raise H1OwnedCleanupObligationDenied("h1_owned_cleanup_origin_invalid")
    return value


def _scan_id(value: str) -> str:
    try:
        parsed = uuid.UUID(value)
    except (ValueError, TypeError, AttributeError) as exc:
        raise H1OwnedCleanupObligationDenied("h1_owned_cleanup_source_scan_invalid") from exc
    if parsed.version != 4 or str(parsed) != value:
        raise H1OwnedCleanupObligationDenied("h1_owned_cleanup_source_scan_invalid")
    return value


class H1OwnedCleanupObligationStore:
    """Synchronous-commit SQLite journal; it never dispatches target traffic."""

    def __init__(
        self,
        *,
        database: Database | None = None,
        receipt_store: BehavioralReceiptStore | None = None,
    ) -> None:
        self.database = database
        self.receipt_store = receipt_store

    @asynccontextmanager
    async def _connection(self) -> AsyncIterator[aiosqlite.Connection]:
        database = self.database or Database.instance()
        await database.init()  # Apply cleanup journal migrations before any guided action.
        connection = await aiosqlite.connect(
            database.db_path, timeout=30.0, isolation_level=None,
        )
        try:
            connection.row_factory = aiosqlite.Row
            await connection.execute("PRAGMA busy_timeout=30000")
            await connection.execute("PRAGMA synchronous=FULL")
            yield connection
        finally:
            await connection.close()

    async def open_obligation(
        self, *, guided_session_ref: str, capture_role: str,
        h1_program_handle: str, target_origin: str, owner_persona_id: str,
        member_persona_id: str, h1_review_digest: str, envelope_id: str,
        source_scan_id: str | None = None,
    ) -> str:
        """Commit a reminder before phase zero can observe an owner create."""

        _exact_ref(guided_session_ref, _GUIDED_SESSION, "h1_owned_cleanup_session_invalid")
        if source_scan_id is not None:
            _scan_id(source_scan_id)
        if (capture_role == "initial_scan_lead") != (source_scan_id is not None):
            raise H1OwnedCleanupObligationDenied("h1_owned_cleanup_source_scan_invalid")
        if capture_role not in _ROLES:
            raise H1OwnedCleanupObligationDenied("h1_owned_cleanup_role_invalid")
        if (
            not isinstance(h1_program_handle, str)
            or len(h1_program_handle) > 128
            or _HANDLE.fullmatch(h1_program_handle) is None
        ):
            raise H1OwnedCleanupObligationDenied("h1_owned_cleanup_program_invalid")
        _origin(target_origin)
        _persona(owner_persona_id)
        _persona(member_persona_id)
        if owner_persona_id == member_persona_id:
            raise H1OwnedCleanupObligationDenied("h1_owned_cleanup_distinct_personas_required")
        _exact_ref(h1_review_digest, _HEX_64, "h1_owned_cleanup_review_invalid")
        _exact_ref(envelope_id, _HEX_32, "h1_owned_cleanup_envelope_invalid")
        obligation_ref = stable_hash("h1_owned_cleanup_obligation", guided_session_ref)
        supplied = (
            capture_role, h1_program_handle, target_origin, owner_persona_id,
            member_persona_id, h1_review_digest, envelope_id, source_scan_id,
        )
        try:
            async with self._connection() as connection:
                await connection.execute("BEGIN IMMEDIATE")
                try:
                    row = await (
                        await connection.execute(
                            "SELECT * FROM h1_owned_cleanup_obligations "
                            "WHERE guided_session_ref = ?", (guided_session_ref,),
                        )
                    ).fetchone()
                    if row is None:
                        await connection.execute(
                            "INSERT INTO h1_owned_cleanup_obligations "
                            "(obligation_ref, guided_session_ref, capture_role, "
                            "h1_program_handle, target_origin, owner_persona_id, "
                            "member_persona_id, h1_review_digest, envelope_id, source_scan_id) "
                            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                            (obligation_ref, guided_session_ref, *supplied),
                        )
                    elif (
                        row["obligation_ref"] != obligation_ref
                        or row["state"] != "open"
                        or tuple(row[key] for key in _OPEN_FIELDS) != supplied
                    ):
                        raise H1OwnedCleanupObligationDenied(
                            "h1_owned_cleanup_open_binding_changed"
                        )
                    await connection.commit()
                except BaseException:
                    await connection.rollback()
                    raise
        except H1OwnedCleanupObligationDenied:
            raise
        except Exception as exc:
            raise H1OwnedCleanupObligationDenied(
                "h1_owned_cleanup_persist_failed"
            ) from exc
        return obligation_ref

    async def get_for_source_scan(self, scan_id: str) -> dict[str, Any] | None:
        """Read the durable one-attempt guard and its cleanup state."""

        _scan_id(scan_id)
        try:
            async with self._connection() as connection:
                row = await (await connection.execute(
                    "SELECT * FROM h1_owned_cleanup_obligations WHERE source_scan_id = ?",
                    (scan_id,),
                )).fetchone()
                return dict(row) if row is not None else None
        except Exception as exc:
            raise H1OwnedCleanupObligationDenied("h1_owned_cleanup_read_failed") from exc

    async def claim_initial_retirement(
        self, *, source_scan_id: str, capture_ref: str, candidate_id: str,
        receipt_id: str, manifest_digest: str,
    ) -> bool:
        """Commit the only retirement attempt before any native observation.

        A repeated identical claim returns False and cannot authorize replay.
        A completed receipt can subsequently reconcile local closure, without
        requiring its transient native capture or dispatching another mutation.
        """

        _scan_id(source_scan_id)
        _exact_ref(capture_ref, _CAPTURE, "h1_owned_cleanup_capture_invalid")
        _exact_ref(candidate_id, _CANDIDATE, "h1_owned_cleanup_candidate_invalid")
        _exact_ref(receipt_id, _RECEIPT, "h1_owned_cleanup_receipt_invalid")
        _exact_ref(manifest_digest, _HEX_64, "h1_owned_cleanup_manifest_invalid")
        try:
            receipt = await asyncio.to_thread(
                (self.receipt_store or BehavioralReceiptStore()).load,
                receipt_id.removeprefix("behavioral-"),
            )
            if not isinstance(receipt, BehavioralExecutionReceipt) or receipt.receipt_id != receipt_id:
                raise H1OwnedCleanupObligationDenied("h1_owned_cleanup_receipt_unavailable")
            async with self._connection() as connection:
                await connection.execute("BEGIN IMMEDIATE")
                try:
                    row = await (await connection.execute(
                        "SELECT * FROM h1_owned_cleanup_obligations WHERE source_scan_id = ?",
                        (source_scan_id,),
                    )).fetchone()
                    if (row is None or row["capture_role"] != "initial_scan_lead"
                            or row["capture_ref"] != capture_ref or row["candidate_id"] != candidate_id
                            or receipt.context.target_ref != stable_hash("behavioral_receipt_target", row["target_origin"])
                            or receipt.context.source_persona_ref != stable_hash("behavioral_receipt_persona", row["owner_persona_id"])
                            or receipt.context.peer_persona_ref != stable_hash("behavioral_receipt_persona", row["member_persona_id"])
                            or receipt.context.envelope_ref == stable_hash("behavioral_receipt_envelope", row["envelope_id"])):
                        raise H1OwnedCleanupObligationDenied("h1_owned_cleanup_retirement_binding_changed")
                    if row["retirement_receipt_id"] is not None:
                        if (row["retirement_receipt_id"] != receipt_id
                                or row["retirement_manifest_digest"] != manifest_digest):
                            raise H1OwnedCleanupObligationDenied("h1_owned_cleanup_retirement_claim_changed")
                        await connection.commit()
                        return False
                    if receipt.state != RESERVED or row["state"] == "verified":
                        raise H1OwnedCleanupObligationDenied("h1_owned_cleanup_retirement_not_reserved")
                    await connection.execute(
                        "UPDATE h1_owned_cleanup_obligations SET retirement_receipt_id = ?, "
                        "retirement_manifest_digest = ?, "
                        "updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now') WHERE id = ?",
                        (receipt_id, manifest_digest, row["id"]),
                    )
                    await connection.commit()
                    return True
                except BaseException:
                    await connection.rollback()
                    raise
        except H1OwnedCleanupObligationDenied:
            raise
        except Exception as exc:
            raise H1OwnedCleanupObligationDenied("h1_owned_cleanup_persist_failed") from exc

    async def _initial_retirement_receipt(
        self, row: dict[str, Any], receipt_id: str,
    ) -> BehavioralExecutionReceipt:
        try:
            loaded = await asyncio.to_thread(
                (self.receipt_store or BehavioralReceiptStore()).load,
                receipt_id.removeprefix("behavioral-"),
            )
            if not isinstance(loaded, BehavioralExecutionReceipt):
                raise H1OwnedCleanupObligationDenied("h1_owned_cleanup_receipt_unavailable")
            receipt = BehavioralExecutionReceipt.from_dict(loaded.to_dict())
            outcome = receipt.outcome
            bindings = {
                "scan_id": row["source_scan_id"],
                "manifest_digest": row["retirement_manifest_digest"],
                "capture_ref": row["capture_ref"], "candidate_id": row["candidate_id"],
                "cleanup_obligation_ref": row["obligation_ref"],
                "program_handle": row["h1_program_handle"], "review_digest": row["h1_review_digest"],
                "target_origin": row["target_origin"],
                "source_persona_id": row["owner_persona_id"], "peer_persona_id": row["member_persona_id"],
                "original_envelope_id": row["envelope_id"],
            }
            if (
                row["capture_role"] != "initial_scan_lead"
                or row["retirement_receipt_id"] != receipt_id
                or receipt.receipt_id != receipt_id or receipt.state != COMPLETED
                or not isinstance(outcome, dict) or outcome.get("kind") != "h1_initial_retirement"
                or any(outcome.get(key) != value for key, value in bindings.items())
                or request_fingerprint(h1_initial_retirement_receipt_input(outcome)) != receipt.fingerprint
                or receipt.context.target_ref != stable_hash("behavioral_receipt_target", row["target_origin"])
                or receipt.context.source_persona_ref != stable_hash("behavioral_receipt_persona", row["owner_persona_id"])
                or receipt.context.peer_persona_ref != stable_hash("behavioral_receipt_persona", row["member_persona_id"])
                or receipt.context.envelope_ref != stable_hash("behavioral_receipt_envelope", outcome["envelope_id"])
                or row["state"] == "verified" and (
                    row["verified_receipt_id"] != receipt_id
                    or row["retirement_outcome_digest"] != request_fingerprint(outcome)
                )
            ):
                raise H1OwnedCleanupObligationDenied("h1_owned_cleanup_retirement_receipt_binding_changed")
            return receipt
        except H1OwnedCleanupObligationDenied:
            raise
        except Exception as exc:
            raise H1OwnedCleanupObligationDenied("h1_owned_cleanup_receipt_unavailable") from exc

    @staticmethod
    def _initial_retirement_proof(
        row: dict[str, Any], receipt: BehavioralExecutionReceipt,
    ) -> dict[str, Any]:
        outcome = receipt.outcome
        assert outcome is not None
        proof = {
            "obligation_ref": row["obligation_ref"], "source_scan_id": row["source_scan_id"],
            "state": "verified", "capture_ref": row["capture_ref"],
            "candidate_id": row["candidate_id"], "verified_receipt_id": receipt.receipt_id,
            "manifest_digest": outcome["manifest_digest"],
            "capture_digest": outcome["capture_digest"],
            "phase_refs": [step["source_ref"] for step in outcome["phase_evidence"]],
            "cleanup_verified": True,
        }
        return {**proof, "cleanup_proof_ref": stable_hash("h1_initial_retirement_proof", proof)}

    async def close_initial_verified(
        self, *, source_scan_id: str, receipt_id: str,
    ) -> dict[str, Any]:
        """Reconcile one completed retirement receipt; never repeat target work."""

        _exact_ref(receipt_id, _RECEIPT, "h1_owned_cleanup_receipt_invalid")
        row = await self.get_for_source_scan(source_scan_id)
        if row is None:
            raise H1OwnedCleanupObligationDenied("h1_owned_cleanup_retirement_binding_changed")
        receipt = await self._initial_retirement_receipt(row, receipt_id)
        bound_fields = ("id", "obligation_ref", *_OPEN_FIELDS, "capture_ref", "candidate_id",
                        "retirement_receipt_id", "retirement_manifest_digest")
        try:
            async with self._connection() as connection:
                await connection.execute("BEGIN IMMEDIATE")
                try:
                    current = await (await connection.execute(
                        "SELECT * FROM h1_owned_cleanup_obligations WHERE source_scan_id = ?",
                        (source_scan_id,),
                    )).fetchone()
                    if (current is None
                            or any(current[key] != row[key] for key in bound_fields)
                            or current["state"] == "verified" and (
                                current["verified_receipt_id"] != receipt_id
                                or current["retirement_outcome_digest"] != request_fingerprint(receipt.outcome)
                            )):
                        raise H1OwnedCleanupObligationDenied("h1_owned_cleanup_retirement_binding_changed")
                    if current["state"] != "verified":
                        await connection.execute(
                            "UPDATE h1_owned_cleanup_obligations SET state = 'verified', "
                            "verified_receipt_id = ?, retirement_outcome_digest = ?, "
                            "updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now') WHERE id = ?",
                            (receipt_id, request_fingerprint(receipt.outcome), current["id"]),
                        )
                    await connection.commit()
                except BaseException:
                    await connection.rollback()
                    raise
        except H1OwnedCleanupObligationDenied:
            raise
        except Exception as exc:
            raise H1OwnedCleanupObligationDenied("h1_owned_cleanup_persist_failed") from exc
        return self._initial_retirement_proof(row, receipt)

    async def verified_initial_cleanup_proof(
        self, source_scan_id: str, *, manifest_digest: str | None = None,
    ) -> dict[str, Any] | None:
        """Revalidate the persisted receipt every time a report cites cleanup."""

        if manifest_digest is not None:
            _exact_ref(manifest_digest, _HEX_64, "h1_owned_cleanup_manifest_invalid")
        row = await self.get_for_source_scan(source_scan_id)
        if row is None or row["state"] != "verified":
            return None
        if (manifest_digest is not None and row["retirement_manifest_digest"] != manifest_digest
                or not isinstance(row["verified_receipt_id"], str)):
            raise H1OwnedCleanupObligationDenied("h1_owned_cleanup_retirement_binding_changed")
        receipt = await self._initial_retirement_receipt(row, row["verified_receipt_id"])
        return self._initial_retirement_proof(row, receipt)

    async def bind_capture(
        self, *, guided_session_ref: str, capture_ref: str, candidate_id: str,
    ) -> None:
        _exact_ref(guided_session_ref, _GUIDED_SESSION, "h1_owned_cleanup_session_invalid")
        _exact_ref(capture_ref, _CAPTURE, "h1_owned_cleanup_capture_invalid")
        _exact_ref(candidate_id, _CANDIDATE, "h1_owned_cleanup_candidate_invalid")
        try:
            async with self._connection() as connection:
                await connection.execute("BEGIN IMMEDIATE")
                try:
                    row = await (
                        await connection.execute(
                            "SELECT capture_ref, candidate_id, state "
                            "FROM h1_owned_cleanup_obligations WHERE guided_session_ref = ?",
                            (guided_session_ref,),
                        )
                    ).fetchone()
                    if row is None or row["state"] != "open" or (
                        row["capture_ref"] is not None
                        and (row["capture_ref"], row["candidate_id"])
                        != (capture_ref, candidate_id)
                    ):
                        raise H1OwnedCleanupObligationDenied(
                            "h1_owned_cleanup_capture_binding_changed"
                        )
                    await connection.execute(
                        "UPDATE h1_owned_cleanup_obligations "
                        "SET capture_ref = ?, candidate_id = ?, "
                        "updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now') "
                        "WHERE guided_session_ref = ?",
                        (capture_ref, candidate_id, guided_session_ref),
                    )
                    await connection.commit()
                except BaseException:
                    await connection.rollback()
                    raise
        except H1OwnedCleanupObligationDenied:
            raise
        except Exception as exc:
            raise H1OwnedCleanupObligationDenied(
                "h1_owned_cleanup_persist_failed"
            ) from exc

    async def bind_proposal(
        self, *, capture_ref: str, candidate_id: str,
        proposal_ref: str, profile_ref: str,
    ) -> bool:
        _exact_ref(capture_ref, _CAPTURE, "h1_owned_cleanup_capture_invalid")
        _exact_ref(candidate_id, _CANDIDATE, "h1_owned_cleanup_candidate_invalid")
        _exact_ref(proposal_ref, _PROPOSAL, "h1_owned_cleanup_proposal_invalid")
        _exact_ref(profile_ref, _PROFILE, "h1_owned_cleanup_profile_invalid")
        try:
            async with self._connection() as connection:
                await connection.execute("BEGIN IMMEDIATE")
                try:
                    row = await (
                        await connection.execute(
                            "SELECT capture_role, candidate_id, proposal_ref, "
                            "profile_ref, state FROM h1_owned_cleanup_obligations "
                            "WHERE capture_ref = ?", (capture_ref,),
                        )
                    ).fetchone()
                    if row is None:
                        await connection.commit()
                        return False
                    if (
                        row["capture_role"] != "fresh_for_experiment"
                        or row["candidate_id"] != candidate_id
                        or row["state"] != "open"
                        or (row["proposal_ref"] is not None and (
                            row["proposal_ref"], row["profile_ref"]
                        ) != (proposal_ref, profile_ref))
                    ):
                        raise H1OwnedCleanupObligationDenied(
                            "h1_owned_cleanup_proposal_binding_changed"
                        )
                    await connection.execute(
                        "UPDATE h1_owned_cleanup_obligations "
                        "SET proposal_ref = ?, profile_ref = ?, "
                        "updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now') "
                        "WHERE capture_ref = ?",
                        (proposal_ref, profile_ref, capture_ref),
                    )
                    await connection.commit()
                    return True
                except BaseException:
                    await connection.rollback()
                    raise
        except H1OwnedCleanupObligationDenied:
            raise
        except Exception as exc:
            raise H1OwnedCleanupObligationDenied(
                "h1_owned_cleanup_persist_failed"
            ) from exc

    async def mark_abandoned_guided(
        self, *, guided_session_ref: str,
    ) -> dict[str, str | None]:
        _exact_ref(guided_session_ref, _GUIDED_SESSION, "h1_owned_cleanup_session_invalid")
        return await self._mark_abandoned(
            guided_session_ref, by_capture=False, allow_missing=True,
        )

    async def mark_abandoned_proposal(
        self, *, capture_ref: str, candidate_id: str,
        proposal_ref: str, profile_ref: str,
    ) -> dict[str, str | None]:
        _exact_ref(capture_ref, _CAPTURE, "h1_owned_cleanup_capture_invalid")
        _exact_ref(candidate_id, _CANDIDATE, "h1_owned_cleanup_candidate_invalid")
        _exact_ref(proposal_ref, _PROPOSAL, "h1_owned_cleanup_proposal_invalid")
        _exact_ref(profile_ref, _PROFILE, "h1_owned_cleanup_profile_invalid")
        return await self._mark_abandoned(
            capture_ref, by_capture=True, allow_missing=True,
            expected={
                "candidate_id": candidate_id, "proposal_ref": proposal_ref,
                "profile_ref": profile_ref,
            },
        )

    async def _mark_abandoned(
        self, reference: str, *, by_capture: bool,
        allow_missing: bool = False, expected: dict[str, str] | None = None,
    ) -> dict[str, str | None]:
        try:
            async with self._connection() as connection:
                await connection.execute("BEGIN IMMEDIATE")
                try:
                    if by_capture:
                        cursor = await connection.execute(
                            "SELECT id, state, verified_receipt_id, candidate_id, "
                            "proposal_ref, profile_ref FROM h1_owned_cleanup_obligations "
                            "WHERE capture_ref = ?", (reference,),
                        )
                    else:
                        cursor = await connection.execute(
                            "SELECT id, state, verified_receipt_id, candidate_id, "
                            "proposal_ref, profile_ref FROM h1_owned_cleanup_obligations "
                            "WHERE guided_session_ref = ?", (reference,),
                        )
                    row = await cursor.fetchone()
                    if row is None:
                        if allow_missing:
                            await connection.commit()
                            return {"state": "not_opened", "verified_receipt_id": None}
                        raise H1OwnedCleanupObligationDenied(
                            "h1_owned_cleanup_obligation_unavailable"
                        )
                    if expected is not None and any(
                        row[key] != value for key, value in expected.items()
                    ):
                        raise H1OwnedCleanupObligationDenied(
                            "h1_owned_cleanup_abandon_binding_changed"
                        )
                    if row["state"] == "open":
                        await connection.execute(
                            "UPDATE h1_owned_cleanup_obligations SET state = 'abandoned', "
                            "updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now') "
                            "WHERE id = ?", (row["id"],),
                        )
                    await connection.commit()
                    return {
                        "state": "verified" if row["state"] == "verified" else "abandoned",
                        "verified_receipt_id": row["verified_receipt_id"],
                    }
                except BaseException:
                    await connection.rollback()
                    raise
        except H1OwnedCleanupObligationDenied:
            raise
        except Exception as exc:
            raise H1OwnedCleanupObligationDenied(
                "h1_owned_cleanup_persist_failed"
            ) from exc

    async def list_pending(
        self, *, limit: int = 50, before_id: int | None = None,
    ) -> list[dict[str, Any]]:
        if type(limit) is not int or not 1 <= limit <= 100 or (
            before_id is not None and (type(before_id) is not int or before_id < 1)
        ):
            raise H1OwnedCleanupObligationDenied("h1_owned_cleanup_page_invalid")
        try:
            async with self._connection() as connection:
                cursor = await connection.execute(
                    "SELECT id, obligation_ref, guided_session_ref, capture_role, "
                    "h1_program_handle, target_origin, owner_persona_id, "
                    "member_persona_id, capture_ref, candidate_id, proposal_ref, "
                    "profile_ref, state, source_scan_id, created_at, updated_at "
                    "FROM h1_owned_cleanup_obligations "
                    "WHERE state IN ('open', 'abandoned') AND (? IS NULL OR id < ?) "
                    "ORDER BY id DESC LIMIT ?",
                    (before_id, before_id, limit),
                )
                return [dict(row) for row in await cursor.fetchall()]
        except Exception as exc:
            raise H1OwnedCleanupObligationDenied(
                "h1_owned_cleanup_read_failed"
            ) from exc

    @staticmethod
    def _exemplar_proof(row: Any) -> str:
        return stable_hash("h1_exemplar_cleanup_proof", {
            "obligation_ref": row["obligation_ref"],
            "capture_ref": row["capture_ref"],
            "candidate_id": row["candidate_id"],
            "h1_program_handle": row["h1_program_handle"],
            "target_origin": row["target_origin"],
            "owner_persona_id": row["owner_persona_id"],
            "member_persona_id": row["member_persona_id"],
            "h1_review_digest": row["h1_review_digest"],
            "envelope_id": row["envelope_id"],
            "owner_absence_source_ref": row["owner_absence_source_ref"],
            "exemplar_capture_digest": row["exemplar_capture_digest"],
        })

    async def close_exemplar_verified(
        self, *, capture_ref: str, candidate_id: str,
        owner_absence_source_ref: str, exemplar_digest: str,
    ) -> str:
        """Close a validated vulnerable exemplar without sending target traffic.

        The caller must have checked the complete native lifecycle, including
        the owner's post-retirement 404, before supplying its source binding.
        """

        _exact_ref(capture_ref, _CAPTURE, "h1_owned_cleanup_capture_invalid")
        _exact_ref(candidate_id, _CANDIDATE, "h1_owned_cleanup_candidate_invalid")
        _exact_ref(owner_absence_source_ref, _SOURCE, "h1_owned_cleanup_source_invalid")
        _exact_ref(exemplar_digest, _EXEMPLAR_DIGEST, "h1_owned_cleanup_digest_invalid")
        try:
            async with self._connection() as connection:
                await connection.execute("BEGIN IMMEDIATE")
                try:
                    row = await (
                        await connection.execute(
                            "SELECT * FROM h1_owned_cleanup_obligations "
                            "WHERE capture_ref = ?", (capture_ref,),
                        )
                    ).fetchone()
                    if (
                        row is None
                        or row["capture_role"] != "vulnerable_exemplar"
                        or row["candidate_id"] != candidate_id
                        or row["state"] not in {"open", "verified"}
                        or row["verified_receipt_id"] is not None
                    ):
                        raise H1OwnedCleanupObligationDenied(
                            "h1_owned_cleanup_exemplar_binding_changed"
                        )
                    values = dict(row)
                    values["owner_absence_source_ref"] = owner_absence_source_ref
                    values["exemplar_capture_digest"] = exemplar_digest
                    proof_ref = self._exemplar_proof(values)
                    if row["state"] == "verified":
                        if (
                            row["verified_exemplar_ref"] != proof_ref
                            or row["owner_absence_source_ref"]
                            != owner_absence_source_ref
                            or row["exemplar_capture_digest"] != exemplar_digest
                        ):
                            raise H1OwnedCleanupObligationDenied(
                                "h1_owned_cleanup_exemplar_binding_changed"
                            )
                    else:
                        await connection.execute(
                            "UPDATE h1_owned_cleanup_obligations "
                            "SET state = 'verified', verified_exemplar_ref = ?, "
                            "owner_absence_source_ref = ?, exemplar_capture_digest = ?, "
                            "updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now') "
                            "WHERE id = ?",
                            (proof_ref, owner_absence_source_ref,
                             exemplar_digest, row["id"]),
                        )
                    await connection.commit()
                    return proof_ref
                except BaseException:
                    await connection.rollback()
                    raise
        except H1OwnedCleanupObligationDenied:
            raise
        except Exception as exc:
            raise H1OwnedCleanupObligationDenied(
                "h1_owned_cleanup_persist_failed"
            ) from exc

    def verified_exemplar_proof(
        self, *, capture_ref: str, candidate_id: str,
    ) -> str | None:
        """Revalidate a durable, content-free closure for a spent exemplar."""

        _exact_ref(capture_ref, _CAPTURE, "h1_owned_cleanup_capture_invalid")
        _exact_ref(candidate_id, _CANDIDATE, "h1_owned_cleanup_candidate_invalid")
        database = self.database or Database.instance()
        uri = Path(database.db_path).resolve().as_uri() + "?mode=ro"
        try:
            with sqlite3.connect(uri, uri=True, timeout=30.0) as connection:
                connection.row_factory = sqlite3.Row
                row = connection.execute(
                    "SELECT * FROM h1_owned_cleanup_obligations "
                    "WHERE capture_ref = ?", (capture_ref,),
                ).fetchone()
        except Exception as exc:
            raise H1OwnedCleanupObligationDenied(
                "h1_owned_cleanup_read_failed"
            ) from exc
        if row is None or row["state"] != "verified":
            return None
        if (
            row["capture_role"] != "vulnerable_exemplar"
            or row["candidate_id"] != candidate_id
            or row["verified_receipt_id"] is not None
            or not isinstance(row["verified_exemplar_ref"], str)
            or _EXEMPLAR_PROOF.fullmatch(row["verified_exemplar_ref"]) is None
            or _SOURCE.fullmatch(row["owner_absence_source_ref"] or "") is None
            or _EXEMPLAR_DIGEST.fullmatch(row["exemplar_capture_digest"] or "") is None
            or row["verified_exemplar_ref"] != self._exemplar_proof(row)
        ):
            raise H1OwnedCleanupObligationDenied(
                "h1_owned_cleanup_exemplar_binding_changed"
            )
        return row["verified_exemplar_ref"]

    async def close_verified(
        self, *, capture_ref: str, candidate_id: str, receipt_id: str,
    ) -> bool:
        """Close only a matching fresh row with a persisted owner-verified receipt.

        False means no guided obligation exists for this capture, so legacy
        manually supplied profiles retain their existing result path.
        """

        _exact_ref(capture_ref, _CAPTURE, "h1_owned_cleanup_capture_invalid")
        _exact_ref(candidate_id, _CANDIDATE, "h1_owned_cleanup_candidate_invalid")
        _exact_ref(receipt_id, _RECEIPT, "h1_owned_cleanup_receipt_invalid")
        try:
            async with self._connection() as connection:
                row = await (
                    await connection.execute(
                        "SELECT * FROM h1_owned_cleanup_obligations WHERE capture_ref = ?",
                        (capture_ref,),
                    )
                ).fetchone()
        except Exception as exc:
            raise H1OwnedCleanupObligationDenied(
                "h1_owned_cleanup_read_failed"
            ) from exc
        if row is None:
            return False
        if (
            row["capture_role"] != "fresh_for_experiment"
            or row["candidate_id"] != candidate_id
            or row["proposal_ref"] is None
            or row["profile_ref"] is None
            or row["state"] == "verified"
            and row["verified_receipt_id"] != receipt_id
        ):
            raise H1OwnedCleanupObligationDenied(
                "h1_owned_cleanup_close_binding_changed"
            )
        try:
            receipt_store = self.receipt_store or BehavioralReceiptStore()
            loaded = await asyncio.to_thread(
                receipt_store.load, receipt_id.removeprefix("behavioral-"),
            )
            if not isinstance(loaded, BehavioralExecutionReceipt):
                raise H1OwnedCleanupObligationDenied(
                    "h1_owned_cleanup_receipt_unavailable"
                )
            receipt = BehavioralExecutionReceipt.from_dict(loaded.to_dict())
            outcome = receipt.outcome
            independent = outcome.get("independent_evidence") if outcome else None
            native = outcome.get("native_binding") if outcome else None
            phase = outcome.get("phase_evidence") if outcome else None
            steps = phase.get("steps") if isinstance(phase, dict) else None
            by_index = (
                {step["index"]: step for step in steps}
                if isinstance(steps, list)
                and all(isinstance(step, dict) and type(step.get("index")) is int
                        for step in steps)
                else {}
            )
            owner_ref = stable_hash("world", row["owner_persona_id"])
            member_ref = stable_hash("world", row["member_persona_id"])
            if (
                receipt.receipt_id != receipt_id
                or receipt.state != COMPLETED
                or not isinstance(outcome, dict)
                or outcome.get("kind") != "derived_artifact_experiment"
                or outcome.get("cleanup_verified") is not True
                or outcome.get("orphaned_owned_state_possible") is not False
                or not isinstance(independent, dict)
                or independent.get("receipt_id") != receipt_id
                or independent.get("capture_ref") != capture_ref
                or independent.get("candidate_id") != candidate_id
                or independent.get("cleanup_verified") is not True
                or not isinstance(native, dict)
                or native.get("capture_ref") != capture_ref
                or native.get("source_persona_ref")
                != stable_hash("world", row["owner_persona_id"])
                or native.get("peer_persona_ref")
                != stable_hash("world", row["member_persona_id"])
                or not isinstance(phase, dict)
                or phase.get("schema_version") != 2
                or len(by_index) != 9
                or any(
                    by_index.get(index, {}).get("actor_ref") != owner_ref
                    for index in (2, 5, 6, 8)
                )
                or any(
                    by_index.get(index, {}).get("actor_ref") != member_ref
                    for index in (0, 1, 3, 4, 7)
                )
                or not 200 <= by_index.get(5, {}).get("status", -1) < 300
                or not 200 <= by_index.get(6, {}).get("status", -1) < 300
                or by_index.get(7, {}).get("status") != 404
                or by_index.get(8, {}).get("status") != 404
                or receipt.context.target_ref != stable_hash(
                    "behavioral_receipt_target", row["target_origin"]
                )
                or receipt.context.source_persona_ref != stable_hash(
                    "behavioral_receipt_persona", row["owner_persona_id"]
                )
                or receipt.context.peer_persona_ref != stable_hash(
                    "behavioral_receipt_persona", row["member_persona_id"]
                )
            ):
                raise H1OwnedCleanupObligationDenied(
                    "h1_owned_cleanup_receipt_binding_changed"
                )
        except H1OwnedCleanupObligationDenied:
            raise
        except Exception as exc:
            raise H1OwnedCleanupObligationDenied(
                "h1_owned_cleanup_receipt_unavailable"
            ) from exc
        try:
            async with self._connection() as connection:
                await connection.execute("BEGIN IMMEDIATE")
                try:
                    current = await (
                        await connection.execute(
                            "SELECT * FROM h1_owned_cleanup_obligations WHERE capture_ref = ?",
                            (capture_ref,),
                        )
                    ).fetchone()
                    if (
                        current is None
                        or current["id"] != row["id"]
                        or current["candidate_id"] != candidate_id
                        or current["capture_role"] != "fresh_for_experiment"
                        or current["proposal_ref"] != row["proposal_ref"]
                        or current["profile_ref"] != row["profile_ref"]
                        or current["state"] == "verified"
                        and current["verified_receipt_id"] != receipt_id
                    ):
                        raise H1OwnedCleanupObligationDenied(
                            "h1_owned_cleanup_close_binding_changed"
                        )
                    if current["state"] != "verified":
                        await connection.execute(
                            "UPDATE h1_owned_cleanup_obligations "
                            "SET state = 'verified', verified_receipt_id = ?, "
                            "updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now') "
                            "WHERE id = ?", (receipt_id, current["id"]),
                        )
                    await connection.commit()
                except BaseException:
                    await connection.rollback()
                    raise
        except H1OwnedCleanupObligationDenied:
            raise
        except Exception as exc:
            raise H1OwnedCleanupObligationDenied(
                "h1_owned_cleanup_persist_failed"
            ) from exc
        return True


H1_OWNED_CLEANUP_OBLIGATIONS = H1OwnedCleanupObligationStore()


__all__ = [
    "H1OwnedCleanupObligationDenied",
    "H1OwnedCleanupObligationStore",
    "H1_OWNED_CLEANUP_OBLIGATIONS",
]
