"""Module db: inline documentation for /Users/jason/Developer/sentinelforge/core/data/db.py.

PURPOSE
- Database layer for storing scan data persistently in SQLite using async operations.

WHAT GETS STORED
- Sessions: Scan session metadata (target, status, logs)
- Findings: Discoveries (ports, services, exposures)
- Issues: Rule-derived vulnerabilities
- Evidence: Raw tool outputs + metadata
- Scans: Audit trail for transactional scans (status, counts, timing, errors)
- System state: Global counters (event_sequence, scan_sequence)

KEY CONCEPTS
- WAL mode for concurrent reads during writes
- Async connection via aiosqlite
- Singleton Database instance
- BlackBox worker for fire-and-forget writes (legacy non-transactional path)

CRITICAL INVARIANTS FIXED
- All tables requiring scan_sequence now receive it in both txn and non-txn paths.
- scan_sequence allocation for transactional scans happens inside the commit transaction
  via next_scan_sequence_txn(conn), preserving committed-order semantics.
- Scan record creation for transactional scans happens inside the commit transaction
  via create_scan_record_txn(..., conn).
"""

import aiosqlite
import json
import logging
import os
import asyncio
import sqlite3
from pathlib import Path
from typing import List, Dict, Optional, Any, Tuple

from core.base.config import get_config
from core.base.private_storage import private_directory, private_file

logger = logging.getLogger(__name__)


def _require_explicit_session_id(session_id: Any) -> str:
    if not isinstance(session_id, str) or not session_id.strip():
        raise ValueError("database writes require an explicit session_id")
    normalized = session_id.strip()
    if normalized == "global_scan":
        raise ValueError("database writes forbid the global_scan session")
    return normalized


class Database:
    _instance = None

    @staticmethod
    def instance():
        if Database._instance is None:
            Database._instance = Database()
        return Database._instance

    def __init__(self):
        config = get_config()
        self.db_path = str(config.storage.db_path)
        private_directory(Path(self.db_path).parent, parents=True)

        self._initialized = False
        self._init_lock: Optional[asyncio.Lock] = None
        self._db_connection: Optional[aiosqlite.Connection] = None
        self._db_lock: Optional[asyncio.Lock] = None
        self._loop: Optional[asyncio.AbstractEventLoop] = None

        # Persistence Actor (legacy non-transactional)
        from core.data.blackbox import BlackBox

        self.blackbox = BlackBox.instance()

    async def init(self):
        if self._initialized:
            return

        if self._init_lock is None:
            self._init_lock = asyncio.Lock()
        if self._db_lock is None:
            self._db_lock = asyncio.Lock()

        self._loop = asyncio.get_running_loop()

        async with self._init_lock:
            if self._initialized:
                return

            try:
                os.close(private_file(Path(self.db_path)))
                self._db_connection = await aiosqlite.connect(self.db_path, timeout=30.0, isolation_level=None)
                await self._db_connection.execute("PRAGMA journal_mode=WAL;")
                await self._db_connection.execute("PRAGMA synchronous=NORMAL;")
                await self._db_connection.execute("PRAGMA busy_timeout=30000;")  # 30 seconds
                await self._db_connection.execute("PRAGMA foreign_keys=ON;")

                await self._create_tables()
                await self._db_connection.commit()

                # Run schema migrations (automatic upgrades)
                await self._run_migrations()

                self._initialized = True

                # Start BlackBox worker
                self.blackbox.start()

                logger.info(f"Database initialized at {self.db_path} (WAL mode)")
            except Exception as e:
                logger.error(f"Database init failed: {e}")
                raise

    async def _run_migrations(self):
        """Run schema migrations automatically on startup."""
        try:
            from core.data.migrations import MigrationRunner

            runner = MigrationRunner(self.db_path)
            await runner.run_migrations()

        except Exception as e:
            allow_unsafe = os.getenv("SENTINEL_ALLOW_MIGRATION_FAILURE", "false").lower() == "true"
            if allow_unsafe:
                logger.warning(
                    f"[Database] Migration runner failed (unsafe override enabled): {e}"
                )
                # Non-fatal only when explicitly allowed for local/dev recovery.
                return
            logger.error(f"[Database] Migration runner failed: {e}")
            raise

    async def close(self):
        if self._db_connection:
            try:
                await self._db_connection.close()
                self._initialized = False
                logger.info("[Database] Connection closed.")
            except Exception as e:
                logger.error(f"[Database] Error closing connection: {e}")

    async def _create_tables(self):
        await self._db_connection.execute(
            """
            CREATE TABLE IF NOT EXISTS sessions (
                id TEXT PRIMARY KEY,
                target TEXT NOT NULL,
                status TEXT,
                start_time TEXT NOT NULL DEFAULT (datetime('now')),
                end_time TEXT,
                logs TEXT
            )
        """
        )

        await self._db_connection.execute(
            """
            CREATE TABLE IF NOT EXISTS findings (
                id TEXT PRIMARY KEY,
                session_id TEXT NOT NULL,
                scan_sequence INTEGER NOT NULL,
                tool TEXT NOT NULL,
                tool_version TEXT,
                type TEXT,
                severity TEXT,
                target TEXT,
                data JSON NOT NULL CHECK(json_valid(data)),
                timestamp TEXT NOT NULL DEFAULT (datetime('now')),
                FOREIGN KEY(session_id) REFERENCES sessions(id) ON DELETE CASCADE
            )
        """
        )

        await self._db_connection.execute(
            """
            CREATE TABLE IF NOT EXISTS issues (
                id TEXT PRIMARY KEY,
                session_id TEXT NOT NULL,
                scan_sequence INTEGER NOT NULL,
                title TEXT NOT NULL,
                severity TEXT,
                target TEXT,
                data JSON NOT NULL CHECK(json_valid(data)),
                timestamp TEXT NOT NULL DEFAULT (datetime('now')),
                FOREIGN KEY(session_id) REFERENCES sessions(id) ON DELETE CASCADE
            )
        """
        )

        await self._db_connection.execute(
            """
            CREATE TABLE IF NOT EXISTS evidence (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id TEXT NOT NULL,
                scan_sequence INTEGER NOT NULL,
                tool TEXT NOT NULL,
                tool_version TEXT,
                raw_output TEXT,
                metadata JSON CHECK(json_valid(metadata)),
                timestamp TEXT NOT NULL DEFAULT (datetime('now')),
                FOREIGN KEY(session_id) REFERENCES sessions(id) ON DELETE CASCADE
            )
        """
        )

        await self._db_connection.execute(
            """
            CREATE TABLE IF NOT EXISTS scans (
                id TEXT PRIMARY KEY,
                scan_sequence INTEGER NOT NULL,
                session_id TEXT NOT NULL,
                target TEXT NOT NULL,
                status TEXT NOT NULL,
                findings_count INTEGER DEFAULT 0,
                issues_count INTEGER DEFAULT 0,
                evidence_count INTEGER DEFAULT 0,
                start_time TEXT NOT NULL DEFAULT (datetime('now')),
                end_time TEXT,
                last_completed_tool TEXT,
                error_message TEXT,
                failure_phase TEXT,
                exception_type TEXT,
                FOREIGN KEY(session_id) REFERENCES sessions(id) ON DELETE CASCADE
            )
        """
        )

        await self._db_connection.execute(
            """
            CREATE TABLE IF NOT EXISTS system_state (
                key TEXT PRIMARY KEY,
                value INTEGER NOT NULL,
                updated_at TEXT DEFAULT (datetime('now'))
            )
        """
        )

        await self._db_connection.execute("CREATE INDEX IF NOT EXISTS idx_findings_session ON findings(session_id)")
        await self._db_connection.execute("CREATE INDEX IF NOT EXISTS idx_issues_session ON issues(session_id)")
        await self._db_connection.execute("CREATE INDEX IF NOT EXISTS idx_evidence_session ON evidence(session_id)")
        await self._db_connection.execute("CREATE INDEX IF NOT EXISTS idx_scans_session ON scans(session_id)")

        await self._db_connection.execute("CREATE INDEX IF NOT EXISTS idx_findings_timestamp ON findings(timestamp DESC)")
        await self._db_connection.execute("CREATE INDEX IF NOT EXISTS idx_issues_timestamp ON issues(timestamp DESC)")

        await self._db_connection.execute(
            """
            CREATE TABLE IF NOT EXISTS decisions (
                id TEXT PRIMARY KEY,
                event_sequence INTEGER NOT NULL,
                type TEXT NOT NULL,
                chosen TEXT,
                reason TEXT,
                alternatives JSON,
                context JSON,
                evidence JSON,
                parent_id TEXT,
                trigger_event_sequence INTEGER,
                timestamp TEXT NOT NULL DEFAULT (datetime('now'))
            )
        """
        )
        await self._db_connection.execute("CREATE INDEX IF NOT EXISTS idx_decisions_sequence ON decisions(event_sequence)")
        await self._db_connection.execute("CREATE INDEX IF NOT EXISTS idx_decisions_parent ON decisions(parent_id)")

        # Graph Persistence (Session Persistence)
        await self._db_connection.execute(
            """
            CREATE TABLE IF NOT EXISTS graph_nodes (
                id TEXT PRIMARY KEY,
                session_id TEXT NOT NULL,
                type TEXT NOT NULL,
                label TEXT,
                data JSON,
                timestamp TEXT DEFAULT (datetime('now')),
                FOREIGN KEY(session_id) REFERENCES sessions(id) ON DELETE CASCADE
            )
            """
        )
        await self._db_connection.execute("CREATE INDEX IF NOT EXISTS idx_graph_nodes_session ON graph_nodes(session_id)")

        await self._db_connection.execute(
            """
            CREATE TABLE IF NOT EXISTS graph_edges (
                id TEXT PRIMARY KEY,
                session_id TEXT NOT NULL,
                source_id TEXT NOT NULL,
                target_id TEXT NOT NULL,
                type TEXT NOT NULL,
                weight REAL DEFAULT 1.0,
                data JSON,
                timestamp TEXT DEFAULT (datetime('now')),
                FOREIGN KEY(session_id) REFERENCES sessions(id) ON DELETE CASCADE
            )
            """
        )
        await self._db_connection.execute("CREATE INDEX IF NOT EXISTS idx_graph_edges_session ON graph_edges(session_id)")


        # Migration: Add scan_sequence column to evidence if it doesn't exist
        # This handles databases created before scan_sequence was added
        await self._migrate_evidence_table()

    async def _migrate_evidence_table(self) -> None:
        """Add missing columns to evidence table if needed."""
        try:
            # Check if columns exist by querying table info
            cursor = await self._db_connection.execute("PRAGMA table_info(evidence)")
            columns = await cursor.fetchall()
            column_names = {col[1] for col in columns}

            migrations_needed = []
            if "scan_sequence" not in column_names:
                migrations_needed.append(
                    ("scan_sequence", "ALTER TABLE evidence ADD COLUMN scan_sequence INTEGER NOT NULL DEFAULT 0")
                )
            if "tool_version" not in column_names:
                migrations_needed.append(
                    ("tool_version", "ALTER TABLE evidence ADD COLUMN tool_version TEXT")
                )

            if migrations_needed:
                for col_name, sql in migrations_needed:
                    logger.info(f"[Database] Migrating evidence table: adding {col_name} column")
                    await self._db_connection.execute(sql)
                await self._db_connection.commit()
                logger.info(f"[Database] Migration complete: added {len(migrations_needed)} column(s)")
        except Exception as e:
            logger.warning(f"[Database] Evidence migration check failed: {e}")

    # ----------------------------
    # Low-level internal execution
    # ----------------------------
    async def _execute_internal(self, query: str, params: tuple = ()):
        # Event loop ownership safety (important with aiosqlite)
        current_loop = asyncio.get_running_loop()
        if self._loop is not None and current_loop is not self._loop:
            raise RuntimeError(
                f"Database access from wrong event loop. Initialized on {self._loop}, called from {current_loop}."
            )

        if not self._initialized:
            try:
                await self.init()
            except Exception:
                return

        max_retries = 5
        for attempt in range(max_retries):
            try:
                async with self._db_lock:
                    if self._db_connection is None:
                        return
                    await self._db_connection.execute(query, params)
                    await self._db_connection.commit()
                return
            except (sqlite3.ProgrammingError, aiosqlite.Error, ValueError) as e:
                if "closed" in str(e).lower():
                    return
                if "database is locked" in str(e).lower() and attempt < max_retries - 1:
                    await asyncio.sleep(0.1 * (attempt + 1))
                    continue
                raise
            except Exception as e:
                logger.debug(f"[Database] Execution error: {e}")
                raise

    async def execute(self, query: str, params: tuple = ()):
        if not self._initialized:
            try:
                await self.init()
            except Exception:
                return None

        try:
            async with self._db_lock:
                if self._db_connection is None:
                    return None
                cursor = await self._db_connection.execute(query, params)
                await self._db_connection.commit()
                return cursor
        except (sqlite3.ProgrammingError, aiosqlite.Error, ValueError) as e:
            if "closed" in str(e).lower():
                return None
            raise

    async def fetch_all(self, query: str, params: tuple = ()) -> List[Any]:
        if not self._initialized:
            try:
                await self.init()
            except Exception:
                return []

        try:
            async with self._db_lock:
                if self._db_connection is None:
                    return []
                async with self._db_connection.execute(query, params) as cursor:
                    return await cursor.fetchall()
        except (sqlite3.ProgrammingError, aiosqlite.Error, ValueError) as e:
            if "closed" in str(e).lower():
                return []
            raise

    # ----------------------------
    # Sessions
    # ----------------------------
    def save_session(self, session_data: Dict[str, Any]) -> None:
        _require_explicit_session_id(session_data.get("id"))
        self.blackbox.fire_and_forget(self._save_session_impl, session_data)

    async def insert_h1_assessment_session(
        self, *, session_id: str, target_origin: str,
        report_review: Dict[str, Any],
    ) -> None:
        """Commit a new H1 review row before its canonical finding can exist.

        This path deliberately has no upsert: a colliding session must never
        overwrite an existing report hold or other session metadata.
        """

        session_id = _require_explicit_session_id(session_id)
        if (
            len(session_id) > 128
            or not isinstance(target_origin, str)
            or not target_origin
            or len(target_origin) > 2048
            or not isinstance(report_review, dict)
            or set(report_review) != {
                "schema_version", "source", "review_digest",
                "report_prohibitions_count", "report_hold",
                "automatic_report_eligible", "automatic_submission_eligible",
            }
            or type(report_review.get("schema_version")) is not int
            or report_review["schema_version"] != 1
            or report_review.get("source") != "h1_active_scope"
            or not isinstance(report_review.get("review_digest"), str)
            or len(report_review["review_digest"]) != 64
            or any(char not in "0123456789abcdef" for char in report_review["review_digest"])
            or type(report_review.get("report_prohibitions_count")) is not int
            or not 0 <= report_review["report_prohibitions_count"] <= 10_000
            or type(report_review.get("report_hold")) is not bool
            or report_review["report_hold"] != (report_review["report_prohibitions_count"] > 0)
            or report_review.get("automatic_report_eligible") is not False
            or report_review.get("automatic_submission_eligible") is not False
        ):
            raise ValueError("HackerOne assessment review row is invalid")
        await self.init()
        async with self._db_lock:
            if self._db_connection is None:
                raise RuntimeError("HackerOne assessment database is unavailable")
            await self._db_connection.execute(
                "INSERT INTO sessions "
                "(id, target, status, logs, h1_report_review) "
                "VALUES (?, ?, ?, ?, ?)",
                (
                    session_id, target_origin, "assessment_reviewed", "[]",
                    json.dumps(report_review, sort_keys=True, separators=(",", ":")),
                ),
            )
            await self._db_connection.commit()

    async def insert_h1_category_review(self, record: Dict[str, Any]) -> None:
        """Append one signed finding-specific decision without rewriting the hold."""

        from core.bounty.h1_category_review import (
            validate_h1_category_review_record,
        )

        material = record.get("material") if isinstance(record, dict) else None
        if not isinstance(material, dict):
            raise ValueError("HackerOne category review is invalid")
        session_id = material.get("session_id")
        finding_id = material.get("finding_id")
        review_ref = record.get("review_ref")
        if (
            not isinstance(session_id, str)
            or not isinstance(finding_id, str)
            or not isinstance(review_ref, str)
        ):
            raise ValueError("HackerOne category review is invalid")
        serialized = json.dumps(record, sort_keys=True, separators=(",", ":"))
        if len(serialized.encode("utf-8")) > 256_000:
            raise ValueError("HackerOne category review exceeds the stored bound")
        await self.init()
        async with self._db_lock:
            if self._db_connection is None:
                raise RuntimeError("HackerOne category review database is unavailable")
            row = await (
                await self._db_connection.execute(
                    "SELECT target, h1_report_review FROM sessions WHERE id = ?",
                    (session_id,),
                )
            ).fetchone()
            if row is None or row[0] != material.get("target_origin"):
                raise ValueError("HackerOne category session is unavailable")
            try:
                session_review = json.loads(row[1])
                if (
                    type(session_review) is not dict
                    or session_review.get("schema_version") != 1
                    or session_review.get("source") != "h1_active_scope"
                    or session_review.get("report_hold") is not True
                ):
                    raise ValueError("HackerOne category session review is invalid")
                validate_h1_category_review_record(
                    record,
                    session_review_digest=session_review["review_digest"],
                    session_prohibitions_count=session_review["report_prohibitions_count"],
                    expected_session_id=session_id,
                    expected_finding_id=finding_id,
                    expected_finding_commitment=material["finding_commitment"],
                    expected_original_envelope_id=material["original_envelope_id"],
                )
            except (KeyError, TypeError, ValueError) as exc:
                raise ValueError("HackerOne category session review is invalid") from exc
            await self._db_connection.execute(
                "INSERT INTO h1_report_category_reviews "
                "(session_id, finding_id, review_ref, review_json) VALUES (?, ?, ?, ?)",
                (session_id, finding_id, review_ref, serialized),
            )
            await self._db_connection.commit()

    async def _save_session_impl(self, session_data: Dict[str, Any]):
        session_id = _require_explicit_session_id(session_data.get("id"))
        # end_time is intentionally part of the column set so that scan completion
        # handlers in core/server/routers/scans.py can persist the terminal state.
        # When the scan is still running, end_time is None / NULL. See Bug #4 in
        # docs/CALIBRATION_RUN_004.md for the full history.
        await self._execute_internal(
            """
            INSERT INTO sessions (id, target, status, start_time, end_time, logs, behavioral_one_click, h1_report_review)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET
                target=excluded.target,
                status=excluded.status,
                start_time=excluded.start_time,
                end_time=excluded.end_time,
                logs=excluded.logs,
                behavioral_one_click=excluded.behavioral_one_click,
                h1_report_review=excluded.h1_report_review
        """,
            (
                session_id,
                session_data["target"],
                session_data.get("status"),
                session_data.get("start_time"),
                session_data.get("end_time"),
                json.dumps(session_data.get("logs", [])),
                json.dumps(session_data.get("behavioral_one_click")),
                json.dumps(session_data.get("h1_report_review")),
            ),
        )

    # ----------------------------
    # Findings (legacy non-txn)
    # ----------------------------
    def save_finding(
        self,
        finding: Dict[str, Any],
        session_id: str,
        scan_sequence: int = 0,
    ) -> None:
        session_id = _require_explicit_session_id(session_id)
        self.blackbox.fire_and_forget(self._save_finding_impl, finding, session_id, scan_sequence)

    async def _save_finding_impl(
        self,
        finding: Dict[str, Any],
        session_id: str,
        scan_sequence: int = 0,
    ):
        import hashlib

        session_id = _require_explicit_session_id(session_id)

        blob = json.dumps(finding, sort_keys=True)
        fid = hashlib.sha256(blob.encode()).hexdigest()

        await self._execute_internal(
            """
            INSERT OR REPLACE INTO findings
              (id, session_id, scan_sequence, tool, tool_version, type, severity, target, data, timestamp)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, datetime('now'))
        """,
            (
                fid,
                session_id,
                int(scan_sequence),
                finding.get("tool", "unknown"),
                finding.get("tool_version"),
                finding.get("type", "unknown"),
                finding.get("severity", "INFO"),
                finding.get("target", "unknown"),
                blob,
            ),
        )

    # ----------------------------
    # Issues (legacy non-txn)
    # ----------------------------
    def save_issue(
        self,
        issue: Dict[str, Any],
        session_id: str,
        scan_sequence: int = 0,
    ) -> None:
        session_id = _require_explicit_session_id(session_id)
        self.blackbox.fire_and_forget(self._save_issue_impl, issue, session_id, scan_sequence)

    async def _save_issue_impl(
        self,
        issue: Dict[str, Any],
        session_id: str,
        scan_sequence: int = 0,
    ):
        import hashlib

        session_id = _require_explicit_session_id(session_id)

        blob = json.dumps(issue, sort_keys=True)
        iid = hashlib.sha256(blob.encode()).hexdigest()

        await self._execute_internal(
            """
            INSERT OR REPLACE INTO issues
              (id, session_id, scan_sequence, title, severity, target, data, timestamp)
            VALUES (?, ?, ?, ?, ?, ?, ?, datetime('now'))
        """,
            (
                iid,
                session_id,
                int(scan_sequence),
                issue.get("title", "unknown"),
                issue.get("severity", "INFO"),
                issue.get("target", "unknown"),
                blob,
            ),
        )

    async def suppress_issues(
        self, session_id: str, ids: List[str], reason: Optional[str] = None
    ) -> int:
        """Non-destructively hide issue rows from operator-facing results.

        Used by the finding-verification gate to drop refuted false-positives
        (and dedup duplicates) WITHOUT deleting them: only the `suppressed` flag
        is set, by primary-key id, so the row and its evidence are preserved and
        recoverable (UPDATE issues SET suppressed = 0 ... brings it back).

        Returns the number of ids submitted (chunked to respect SQLite's bound
        variable limit). Never raises on a stale/pre-migration schema — a missing
        `suppressed` column is logged and treated as a no-op.
        """
        ids = [i for i in (ids or []) if i]
        if not ids:
            return 0
        CHUNK = 400  # stay well under SQLite's default 999 variable limit
        submitted = 0
        for start in range(0, len(ids), CHUNK):
            batch = ids[start:start + CHUNK]
            placeholders = ",".join("?" * len(batch))
            try:
                await self._execute_internal(
                    f"UPDATE issues SET suppressed = 1 "
                    f"WHERE session_id = ? AND id IN ({placeholders})",
                    (session_id, *batch),
                )
            except Exception as e:
                # e.g. column absent on a schema predating migration 005.
                logger.warning("[Database] suppress_issues skipped (%s)", e)
                return submitted
            submitted += len(batch)
        logger.info(
            "[Database] suppressed %d issue row(s) for session %s%s",
            submitted, session_id, f" ({reason})" if reason else "",
        )
        return submitted

    # ----------------------------
    # Evidence (legacy non-txn)
    # ----------------------------
    def save_evidence(
        self,
        evidence_data: Dict[str, Any],
        session_id: str,
        scan_sequence: int = 0,
    ) -> None:
        session_id = _require_explicit_session_id(session_id)
        self.blackbox.fire_and_forget(self._save_evidence_impl, evidence_data, session_id, scan_sequence)

    async def _save_evidence_impl(
        self,
        evidence_data: Dict[str, Any],
        session_id: str,
        scan_sequence: int = 0,
    ):
        session_id = _require_explicit_session_id(session_id)

        await self._execute_internal(
            """
            INSERT INTO evidence
              (session_id, scan_sequence, tool, tool_version, raw_output, metadata, timestamp)
            VALUES (?, ?, ?, ?, ?, ?, datetime('now'))
        """,
            (
                session_id,
                int(scan_sequence),
                evidence_data.get("tool", "unknown"),
                evidence_data.get("tool_version"),
                evidence_data.get("raw_output", ""),
                json.dumps(evidence_data.get("metadata", {})),
            ),
        )

    def update_evidence(
        self,
        evidence_id: int,
        summary: Optional[str] = None,
        findings: Optional[List] = None,
        session_id: Optional[str] = None,
    ) -> None:
        self.blackbox.fire_and_forget(self._update_evidence_impl, evidence_id, summary, findings, session_id)

    async def _update_evidence_impl(
        self,
        evidence_id: int,
        summary: Optional[str] = None,
        findings: Optional[List] = None,
        session_id: Optional[str] = None,
    ):
        updates = []
        params: List[Any] = []

        if summary is not None:
            updates.append("metadata = json_set(COALESCE(metadata, '{}'), '$.summary', ?)")
            params.append(summary)
        if findings is not None:
            updates.append("metadata = json_set(COALESCE(metadata, '{}'), '$.findings', ?)")
            params.append(json.dumps(findings))

        if not updates:
            return

        params.append(evidence_id)
        query = f"UPDATE evidence SET {', '.join(updates)} WHERE id = ?"

        try:
            await self._execute_internal(query, tuple(params))
        except Exception:
            pass

    # ----------------------------
    # Transactional save methods
    # ----------------------------
    async def save_finding_txn(
        self,
        finding: Dict[str, Any],
        session_id: str,
        scan_sequence: int = 0,
        conn=None,
    ) -> None:
        import hashlib

        session_id = _require_explicit_session_id(session_id)

        blob = json.dumps(finding, sort_keys=True)
        fid = hashlib.sha256(blob.encode()).hexdigest()

        await conn.execute(
            """
            INSERT OR REPLACE INTO findings
              (id, session_id, scan_sequence, tool, tool_version, type, severity, target, data, timestamp)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, datetime('now'))
        """,
            (
                fid,
                session_id,
                int(scan_sequence),
                finding.get("tool", "unknown"),
                finding.get("tool_version"),
                finding.get("type", "unknown"),
                finding.get("severity", "INFO"),
                finding.get("target", "unknown"),
                blob,
            ),
        )

    async def save_issue_txn(
        self,
        issue: Dict[str, Any],
        session_id: str,
        scan_sequence: int = 0,
        conn=None,
    ) -> None:
        import hashlib

        session_id = _require_explicit_session_id(session_id)

        blob = json.dumps(issue, sort_keys=True)
        iid = hashlib.sha256(blob.encode()).hexdigest()

        await conn.execute(
            """
            INSERT OR REPLACE INTO issues
              (id, session_id, scan_sequence, title, severity, target, data, timestamp)
            VALUES (?, ?, ?, ?, ?, ?, ?, datetime('now'))
        """,
            (
                iid,
                session_id,
                int(scan_sequence),
                issue.get("title", "unknown"),
                issue.get("severity", "INFO"),
                issue.get("target", "unknown"),
                blob,
            ),
        )

    async def save_evidence_txn(
        self,
        evidence_data: Dict[str, Any],
        session_id: str,
        scan_sequence: int = 0,
        conn=None,
    ) -> None:
        session_id = _require_explicit_session_id(session_id)

        await conn.execute(
            """
            INSERT INTO evidence
              (session_id, scan_sequence, tool, tool_version, raw_output, metadata, timestamp)
            VALUES (?, ?, ?, ?, ?, ?, datetime('now'))
        """,
            (
                session_id,
                int(scan_sequence),
                evidence_data.get("tool", "unknown"),
                evidence_data.get("tool_version"),
                evidence_data.get("raw_output", ""),
                json.dumps(evidence_data.get("metadata", {})),
            ),
        )

    # ----------------------------
    # Read methods
    # ----------------------------
    async def get_findings(self, session_id: Optional[str] = None) -> List[Dict]:
        query = "SELECT id, data, strftime('%s', timestamp) FROM findings WHERE session_id = ? ORDER BY timestamp DESC"
        params: Tuple[Any, ...] = (session_id,)
        if session_id is None:
            query = "SELECT id, data, strftime('%s', timestamp) FROM findings ORDER BY timestamp DESC"
            params = ()
        rows = await self.fetch_all(query, params)
        
        results = []
        for row in rows:
            try:
                data = json.loads(row[1])
                # Ensure id is present (from DB primary key)
                data["id"] = row[0]
                # Ensure created_at is present as a float timestamp for Swift compatibility
                data["created_at"] = float(row[2]) if row[2] else 0.0
                results.append(data)
            except Exception as e:
                logger.error(f"[Database] Failed to parse finding: {e}")
        return results

    async def get_all_findings(self) -> List[Dict]:
        return await self.get_findings(None)

    async def get_issues(
        self, session_id: Optional[str] = None, include_suppressed: bool = False
    ) -> List[Dict]:
        """Return issues for a session. Suppressed rows (refuted by the
        verification gate) are hidden by default so they never reach the
        operator; pass include_suppressed=True for audit/recovery."""
        conds: List[str] = []
        params: List[Any] = []
        if session_id is not None:
            conds.append("session_id = ?")
            params.append(session_id)
        if not include_suppressed:
            # COALESCE so rows predating migration 005 (NULL) read as visible.
            conds.append("COALESCE(suppressed, 0) = 0")
        where = (" WHERE " + " AND ".join(conds)) if conds else ""
        query = f"SELECT data FROM issues{where} ORDER BY timestamp DESC"
        try:
            rows = await self.fetch_all(query, tuple(params))
        except Exception as e:
            # `suppressed` column may not exist on a pre-migration schema.
            logger.warning("[Database] get_issues suppression filter skipped (%s)", e)
            fb_where = " WHERE session_id = ?" if session_id is not None else ""
            fb_params: Tuple[Any, ...] = (session_id,) if session_id is not None else ()
            rows = await self.fetch_all(
                f"SELECT data FROM issues{fb_where} ORDER BY timestamp DESC", fb_params
            )
        return [json.loads(row[0]) for row in rows]

    async def get_all_issues(self) -> List[Dict]:
        return await self.get_issues(None)

    async def get_evidence(self, session_id: Optional[str] = None) -> List[Dict]:
        query = "SELECT id, tool, raw_output, metadata, timestamp FROM evidence"
        params: Tuple[Any, ...] = ()
        if session_id is not None:
            query += " WHERE session_id = ?"
            params = (session_id,)
        query += " ORDER BY timestamp DESC"
        rows = await self.fetch_all(query, params)

        results = []
        for row in rows:
            metadata = json.loads(row[3]) if row[3] else {}
            results.append(
                {
                    "id": row[0],
                    "tool": row[1],
                    "raw_output": row[2],
                    "metadata": metadata,
                    "summary": metadata.get("summary"),
                    "findings": metadata.get("findings", []),
                    "timestamp": row[4],
                }
            )
        return results

    async def get_all_evidence(self) -> List[Dict]:
        return await self.get_evidence(None)

    async def get_session(self, session_id: str) -> Optional[Dict]:
        """
        Retrieve session metadata from database.

        Args:
            session_id: Session UUID

        Returns:
            Dict with session data or None if not found
        """
        query = """
            SELECT s.id, s.target, s.status, s.start_time, s.end_time, s.logs,
                   s.behavioral_one_click, s.h1_report_review,
                   (SELECT parent_scan_id FROM h1_scan_assessment_links
                    WHERE child_assessment_session_id = s.id) AS h1_parent_scan_id
            FROM sessions AS s WHERE s.id = ?
        """
        rows = await self.fetch_all(query, (session_id,))

        if not rows:
            return None

        row = rows[0]
        try:
            behavioral_summary = json.loads(row[6]) if row[6] else None
        except (TypeError, ValueError):
            behavioral_summary = None
        try:
            h1_report_review = json.loads(row[7]) if row[7] else None
        except (TypeError, ValueError):
            h1_report_review = {"report_hold": True, "reason": "invalid_stored_review"}
        if h1_report_review is not None and not isinstance(h1_report_review, dict):
            h1_report_review = {"report_hold": True, "reason": "invalid_stored_review"}
        return {
            'id': row[0],
            'target': row[1],
            'status': row[2],
            'start_time': row[3],
            'end_time': row[4],
            'logs': row[5],
            'behavioral_one_click': (
                behavioral_summary if isinstance(behavioral_summary, dict) else None
            ),
            'h1_report_review': h1_report_review,
            'h1_parent_scan_id': row[8],
        }

    # ----------------------------
    # System state counters
    # ----------------------------
    async def get_event_sequence(self) -> int:
        if not self._initialized:
            await self.init()

        try:
            async with self._db_lock:
                if self._db_connection is None:
                    return 0
                cursor = await self._db_connection.execute(
                    "SELECT value FROM system_state WHERE key = ?", ("event_sequence",)
                )
                row = await cursor.fetchone()
                return row[0] if row else 0
        except Exception as e:
            logger.error(f"[Database] Failed to get event_sequence: {e}")
            return 0

    def save_event_sequence(self, sequence: int) -> None:
        self.blackbox.fire_and_forget(self._save_event_sequence_impl, sequence)

    async def _save_event_sequence_impl(self, sequence: int) -> None:
        await self._execute_internal(
            """
            INSERT OR REPLACE INTO system_state (key, value, updated_at)
            VALUES (?, ?, datetime('now'))
        """,
            ("event_sequence", int(sequence)),
        )

    # ----------------------------
    # Scan sequence (txn + non-txn)
    # ----------------------------
    async def next_scan_sequence(self) -> int:
        """
        Non-transactional scan sequence allocator (legacy).
        Prefer next_scan_sequence_txn(conn) for ScanTransaction commits.
        """
        if not self._initialized:
            await self.init()

        async with self._db_lock:
            if self._db_connection is None:
                raise RuntimeError("Database not available")

            cursor = await self._db_connection.execute("SELECT value FROM system_state WHERE key = ?", ("scan_sequence",))
            row = await cursor.fetchone()
            current = row[0] if row else 0
            next_val = current + 1

            await self._db_connection.execute(
                """
                INSERT OR REPLACE INTO system_state (key, value, updated_at)
                VALUES (?, ?, datetime('now'))
            """,
                ("scan_sequence", int(next_val)),
            )
            await self._db_connection.commit()
            return int(next_val)

    async def next_scan_sequence_txn(self, conn) -> int:
        """
        Transactional scan sequence allocator. MUST be called inside an open transaction.
        This preserves scan_sequence as "committed order" semantics.
        """
        cursor = await conn.execute("SELECT value FROM system_state WHERE key = ?", ("scan_sequence",))
        row = await cursor.fetchone()
        current = row[0] if row else 0
        next_val = int(current) + 1

        await conn.execute(
            """
            INSERT OR REPLACE INTO system_state (key, value, updated_at)
            VALUES (?, ?, datetime('now'))
        """,
            ("scan_sequence", next_val),
        )
        return next_val

    # ----------------------------
    # Scan record methods (txn + non-txn)
    # ----------------------------
    async def create_scan_record(self, scan_id: str, scan_sequence: int, session_id: str, target: str) -> None:
        await self.execute(
            """
            INSERT INTO scans
              (id, scan_sequence, session_id, target, status, findings_count, issues_count, evidence_count, start_time)
            VALUES (?, ?, ?, ?, 'running', 0, 0, 0, datetime('now'))
        """,
            (scan_id, int(scan_sequence), session_id, target),
        )

    async def create_scan_record_txn(
        self,
        scan_id: str,
        scan_sequence: int,
        session_id: str,
        target: str,
        status: str,
        conn,
    ) -> None:
        await conn.execute(
            """
            INSERT INTO scans
              (id, scan_sequence, session_id, target, status, findings_count, issues_count, evidence_count, start_time)
            VALUES (?, ?, ?, ?, ?, 0, 0, 0, datetime('now'))
        """,
            (scan_id, int(scan_sequence), session_id, target, status),
        )

    async def update_scan_last_completed_tool_txn(self, scan_id: str, tool: str, conn) -> None:
        await conn.execute("UPDATE scans SET last_completed_tool = ? WHERE id = ?", (tool, scan_id))

    async def update_scan_status(
        self,
        scan_id: str,
        status: str,
        findings_count: int = 0,
        issues_count: int = 0,
        evidence_count: int = 0,
        error_message: Optional[str] = None,
        failure_phase: Optional[str] = None,
        exception_type: Optional[str] = None,
        last_completed_tool: Optional[str] = None,
    ) -> None:
        if status in ("committed", "rolled_back", "failed"):
            await self.execute(
                """
                UPDATE scans
                SET status = ?, findings_count = ?, issues_count = ?, evidence_count = ?,
                    end_time = datetime('now'),
                    error_message = ?, failure_phase = ?, exception_type = ?,
                    last_completed_tool = COALESCE(?, last_completed_tool)
                WHERE id = ?
            """,
                (
                    status,
                    int(findings_count),
                    int(issues_count),
                    int(evidence_count),
                    error_message,
                    failure_phase,
                    exception_type,
                    last_completed_tool,
                    scan_id,
                ),
            )
        else:
            await self.execute(
                """
                UPDATE scans
                SET status = ?, findings_count = ?, issues_count = ?, evidence_count = ?,
                    last_completed_tool = COALESCE(?, last_completed_tool)
                WHERE id = ?
            """,
                (status, int(findings_count), int(issues_count), int(evidence_count), last_completed_tool, scan_id),
            )

    async def get_scan_record(self, scan_id: str) -> Optional[Dict]:
        rows = await self.fetch_all(
            """
            SELECT id, session_id, target, status, findings_count, issues_count, evidence_count,
                   start_time, end_time, last_completed_tool, error_message
            FROM scans WHERE id = ?
        """,
            (scan_id,),
        )
        if not rows:
            return None
        row = rows[0]
        return {
            "id": row[0],
            "session_id": row[1],
            "target": row[2],
            "status": row[3],
            "findings_count": row[4],
            "issues_count": row[5],
            "evidence_count": row[6],
            "start_time": row[7],
            "end_time": row[8],
            "last_completed_tool": row[9],
            "error_message": row[10],
        }

    async def get_scans_by_session(self, session_id: str) -> List[Dict]:
        rows = await self.fetch_all(
            """
            SELECT id, session_id, target, status, findings_count, issues_count, evidence_count,
                   start_time, end_time, last_completed_tool, error_message
            FROM scans
            WHERE session_id = ?
            ORDER BY start_time DESC
        """,
            (session_id,),
        )
        return [
            {
                "id": row[0],
                "session_id": row[1],
                "target": row[2],
                "status": row[3],
                "findings_count": row[4],
                "issues_count": row[5],
                "evidence_count": row[6],
                "start_time": row[7],
                "end_time": row[8],
                "last_completed_tool": row[9],
                "error_message": row[10],
            }
            for row in rows
        ]

    # ----------------------------
    # Decisions (Strategic Brain)
    # ----------------------------
    def save_decision(self, decision: Dict[str, Any]) -> None:
        self.blackbox.fire_and_forget(self._save_decision_impl, decision)

    async def _save_decision_impl(self, decision: Dict[str, Any]):
        await self._execute_internal(
            """
            INSERT OR REPLACE INTO decisions
              (id, event_sequence, type, chosen, reason, alternatives, context, evidence, parent_id, trigger_event_sequence)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
            (
                decision["id"],
                int(decision.get("sequence", 0)),
                decision["type"],
                str(decision["chosen"]),
                decision["reason"],
                json.dumps(decision.get("alternatives", [])),
                json.dumps(decision.get("context", {})),
                json.dumps(decision.get("evidence", {})),
                decision.get("parent_id"),
                decision.get("trigger_event_sequence"),
            ),
        )

    async def save_decision_txn(self, decision: Dict[str, Any], conn) -> None:
        """
        Save a decision record within a transaction.
        """
        await conn.execute(
            """
            INSERT OR REPLACE INTO decisions
              (id, event_sequence, type, chosen, reason, alternatives, context, evidence, parent_id, trigger_event_sequence)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
            (
                decision["id"],
                int(decision.get("sequence", 0)),
                decision["type"],
                str(decision["chosen"]),
                decision["reason"],
                json.dumps(decision.get("alternatives", [])),
                json.dumps(decision.get("context", {})),
                json.dumps(decision.get("evidence", {})),
                decision.get("parent_id"),
                decision.get("trigger_event_sequence"),
            ),
        )

    async def get_decisions(self, limit: int = 100) -> List[Dict]:
        """
        Retrieve recent strategic decisions.
        """
        rows = await self.fetch_all(
            """
            SELECT id, event_sequence, type, chosen, reason, alternatives, context, evidence, parent_id, trigger_event_sequence, timestamp
            FROM decisions
            ORDER BY event_sequence DESC
            LIMIT ?
        """,
            (limit,),
        )
        return [
            {
                "id": row[0],
                "sequence": row[1],
                "type": row[2],
                "chosen": row[3],
                "reason": row[4],
                "alternatives": json.loads(row[5]) if row[5] else [],
                "context": json.loads(row[6]) if row[6] else {},
                "evidence": json.loads(row[7]) if row[7] else {},
                "parent_id": row[8],
                "trigger_event_sequence": row[9],
                "timestamp": row[10],
            }
            for row in rows
        ]

    async def get_decision_children(self, parent_id: str) -> List[Dict]:
        """
        Retrieve all decisions caused by a specific parent decision.
        """
        rows = await self.fetch_all(
            """
            SELECT id, event_sequence, type, chosen, reason, alternatives, context, evidence, parent_id, trigger_event_sequence, timestamp
            FROM decisions
            WHERE parent_id = ?
            ORDER BY event_sequence ASC
        """,
            (parent_id,),
        )
        return [
            {
                "id": row[0],
                "sequence": row[1],
                "type": row[2],
                "chosen": row[3],
                "reason": row[4],
                "alternatives": json.loads(row[5]) if row[5] else [],
                "context": json.loads(row[6]) if row[6] else {},
                "evidence": json.loads(row[7]) if row[7] else {},
                "parent_id": row[8],
                "trigger_event_sequence": row[9],
                "timestamp": row[10],
            }
            for row in rows
        ]

    async def save_graph_snapshot(
        self, session_id: str, nodes: List[Dict], edges: List[Dict]
    ) -> None:
        """
        Transactional wipe-and-replace of the graph for a session.
        Ensures the DB always reflects the latest in-memory state.
        """
        await self.blackbox.enqueue(self._save_graph_snapshot_impl, session_id, nodes, edges)

    async def _save_graph_snapshot_impl(
        self, session_id: str, nodes: List[Dict], edges: List[Dict]
    ) -> None:
        """
        Transactional wipe-and-replace of the graph for a session.
        Ensures the DB always reflects the latest in-memory state.
        """
        if not session_id:
            return

        async with self._db_lock:
            try:
                await self._db_connection.execute("BEGIN TRANSACTION")

                # Wipe existing graph for this session
                await self._db_connection.execute(
                    "DELETE FROM graph_nodes WHERE session_id = ?", (session_id,)
                )
                await self._db_connection.execute(
                    "DELETE FROM graph_edges WHERE session_id = ?", (session_id,)
                )

                # Bulk insert nodes
                if nodes:
                    await self._db_connection.executemany(
                        """
                        INSERT OR REPLACE INTO graph_nodes (id, session_id, type, label, data)
                        VALUES (?, ?, ?, ?, ?)
                        """,
                        [
                            (
                                n["id"],
                                session_id,
                                n["type"],
                                n.get("label"),
                                json.dumps(n.get("data", {})),
                            )
                            for n in nodes
                        ],
                    )

                # Bulk insert edges
                if edges:
                    await self._db_connection.executemany(
                        """
                        INSERT OR REPLACE INTO graph_edges (id, session_id, source_id, target_id, type, weight, data)
                        VALUES (?, ?, ?, ?, ?, ?, ?)
                        """,
                        [
                            (
                                e["id"],
                                session_id,
                                e["source"],
                                e["target"],
                                e["type"],
                                e.get("weight", 1.0),
                                json.dumps(e.get("data", {})),
                            )
                            for e in edges
                        ],
                    )

                await self._db_connection.execute("COMMIT")
                logger.debug(
                    f"[Database] Saved graph snapshot for {session_id} "
                    f"({len(nodes)} nodes, {len(edges)} edges)"
                )

            except Exception as e:
                await self._db_connection.execute("ROLLBACK")
                logger.error(f"[Database] Failed to save graph snapshot: {e}")
                raise

    async def load_graph_snapshot(
        self, session_id: str
    ) -> Tuple[List[Dict], List[Dict]]:
        """
        Load the full graph for a session.
        Returns (nodes, edges) lists of dicts.
        """
        if not session_id:
            return [], []

        async with self._db_lock:
            try:
                # Load Nodes
                nodes = []
                async with self._db_connection.execute(
                    "SELECT id, type, label, data FROM graph_nodes WHERE session_id = ?",
                    (session_id,),
                ) as cursor:
                    async for row in cursor:
                        nodes.append(
                            {
                                "id": row[0],
                                "type": row[1],
                                "label": row[2],
                                "data": json.loads(row[3]) if row[3] else {},
                            }
                        )

                # Load Edges
                edges = []
                async with self._db_connection.execute(
                    "SELECT id, source_id, target_id, type, weight, data FROM graph_edges WHERE session_id = ?",
                    (session_id,),
                ) as cursor:
                    async for row in cursor:
                        edges.append(
                            {
                                "id": row[0],
                                "source": row[1],
                                "target": row[2],
                                "type": row[3],
                                "weight": row[4],
                                "data": json.loads(row[5]) if row[5] else {},
                            }
                        )

                return nodes, edges

            except Exception as e:
                logger.error(f"[Database] Failed to load graph snapshot: {e}")
                return [], []
