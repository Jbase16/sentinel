"""
core/foundry/vault.py — Phase 7-PF2: the Persona Vault.

The ethical backbone of the Foundry. Stores "research personas" — real
legal identities the researcher uses ONLY for security testing — and
makes every account creation auditable + rate-limited.

Three non-negotiable properties:

  1. AUDITABILITY. Every account the Foundry creates is logged with
     (persona_id, service_handle, recipe_id, timestamp, outcome). The
     researcher can answer "what did Sentinel create, where, and when"
     at any moment. This is what keeps the system defensible: it's not
     an account farm, it's a logged tool operated by an accountable
     human.

  2. RATE LIMITING. Per (persona, service) caps so the Foundry never
     resembles abusive automation. Default: at most N accounts on the
     same service per persona per rolling window. A signup that would
     exceed the cap is REFUSED before any network action.

  3. SECRET HYGIENE. Persona records contain real PII + passwords.
     Stored under ~/.sentinelforge/personas/ with 0600 perms. Secret
     fields (password) are flagged; a future hardening moves them to
     Keychain (the token_store pattern). For V1 they're inline with a
     clear security note + restrictive file mode.

A persona is NOT a throwaway. It's a durable identity the researcher
owns and is accountable for — a real name, a real (dedicated) email,
optionally a real (dedicated) phone + payment method. The Foundry's
whole legitimacy rests on this being a real, owned, accountable
identity rather than a fabricated one.
"""
from __future__ import annotations

import json
import fcntl
import hashlib
import logging
import os
import re
import stat
import threading
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)


# Where personas + audit live. Override via env for tests.
_VAULT_ENV = "SENTINELFORGE_PERSONA_VAULT"


def _default_vault_dir() -> Path:
    data_dir = os.environ.get("SENTINEL_DATA_DIR")
    if data_dir:
        return Path(data_dir) / "personas"
    return Path.home() / ".sentinelforge" / "personas"


def _vault_dir() -> Path:
    override = os.environ.get(_VAULT_ENV)
    if override:
        return Path(override)
    return _default_vault_dir()


# Default rate-limit policy: at most this many accounts per
# (persona, service) within the rolling window.
DEFAULT_MAX_ACCOUNTS_PER_SERVICE = 3
DEFAULT_WINDOW_SECONDS = 30 * 24 * 3600  # 30 days
_AUDIT_RECORD_ID = re.compile(r"[0-9a-f]{32}\Z")
_AUDIT_EVIDENCE_REF = re.compile(r"sha256:[0-9a-f]{64}\Z")
_H1_ATTEMPT_LEASE_SECONDS = 24 * 3600


# ─────────────────────────── persona ───────────────────────────


# Field names treated as secret — redacted in repr, flagged for future
# Keychain migration.
_SECRET_FIELDS = {"password"}


@dataclass
class ResearchPersona:
    """A real, owned, accountable identity used for security testing.

    `verification` declares where email/SMS verification artifacts can
    be fetched from — e.g. {"email_imap": "imap_handle",
    "sms_webhook": "twilio_handle"}. The actual fetch is a bridge
    concern (PF5); the persona just declares the source so the replay
    engine knows where to look (or whether to hand off to the human).
    """
    persona_id: str
    label: str                         # human name: "research-alice"
    email: str
    first_name: str = ""
    last_name: str = ""
    password: str = field(default="", repr=False)  # secret — redacted
    phone: str = ""
    date_of_birth: str = ""            # "YYYY-MM-DD" if a signup needs it
    # Verification source handles (resolved by PF5 bridges).
    verification: Dict[str, str] = field(default_factory=dict)
    # Free-form: payment-card vault handle, org name, etc.
    extra: Dict[str, Any] = field(default_factory=dict)
    created_at: float = field(default_factory=time.time)
    notes: str = ""

    def __repr__(self) -> str:
        return (
            f"ResearchPersona(persona_id={self.persona_id!r}, "
            f"label={self.label!r}, email={self.email!r}, "
            f"password=<redacted>)"
        )

    def as_binding_dict(self) -> Dict[str, Any]:
        """The flat dict a recipe's persona: bindings resolve against.

        Includes secret fields (the replay engine needs the password to
        fill the form) — callers MUST NOT log this dict."""
        return {
            "email": self.email,
            "first_name": self.first_name,
            "last_name": self.last_name,
            "full_name": f"{self.first_name} {self.last_name}".strip(),
            "password": self.password,
            "phone": self.phone,
            "date_of_birth": self.date_of_birth,
            **{f"extra_{k}": v for k, v in self.extra.items()},
        }

    def missing_fields_for(self, required: List[str]) -> List[str]:
        """Return the persona: fields a recipe needs that this persona
        lacks (empty string counts as missing)."""
        binding = self.as_binding_dict()
        return [f for f in required if not str(binding.get(f, "")).strip()]

    def to_dict(self, *, include_secrets: bool = True) -> Dict[str, Any]:
        d = {
            "persona_id": self.persona_id,
            "label": self.label,
            "email": self.email,
            "first_name": self.first_name,
            "last_name": self.last_name,
            "phone": self.phone,
            "date_of_birth": self.date_of_birth,
            "verification": dict(self.verification),
            "extra": dict(self.extra),
            "created_at": self.created_at,
            "notes": self.notes,
        }
        if include_secrets:
            d["password"] = self.password
        return d

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "ResearchPersona":
        return cls(
            persona_id=d["persona_id"],
            label=d["label"],
            email=d["email"],
            first_name=d.get("first_name", ""),
            last_name=d.get("last_name", ""),
            password=d.get("password", ""),
            phone=d.get("phone", ""),
            date_of_birth=d.get("date_of_birth", ""),
            verification=dict(d.get("verification", {})),
            extra=dict(d.get("extra", {})),
            created_at=float(d.get("created_at", time.time())),
            notes=d.get("notes", ""),
        )


# ─────────────────────────── audit ───────────────────────────


@dataclass
class AccountCreationRecord:
    """One audit-log entry: the Foundry created (or attempted) an
    account using `persona_id` on `service_handle`."""
    record_id: str
    persona_id: str
    service_handle: str
    recipe_id: Optional[str]
    outcome: str           # account result or H1 reservation/transition
    created_at: float = field(default_factory=time.time)
    detail: str = ""
    correction_of: Optional[str] = None
    evidence_ref: Optional[str] = None
    attempt_of: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        value = {
            "record_id": self.record_id,
            "persona_id": self.persona_id,
            "service_handle": self.service_handle,
            "recipe_id": self.recipe_id,
            "outcome": self.outcome,
            "created_at": self.created_at,
            "detail": self.detail,
        }
        if self.correction_of is not None:
            value["correction_of"] = self.correction_of
        if self.evidence_ref is not None:
            value["evidence_ref"] = self.evidence_ref
        if self.attempt_of is not None:
            value["attempt_of"] = self.attempt_of
        return value

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "AccountCreationRecord":
        outcome = d.get("outcome", "success")
        correction_of = d.get("correction_of")
        evidence_ref = d.get("evidence_ref")
        attempt_of = d.get("attempt_of")
        if outcome not in {
            "success", "failed", "abandoned", "correction", "reserved",
            "released", "submitted_unverified",
            "corrected_no_account", "recovery_session_verified",
        }:
            raise ValueError("account audit outcome is invalid")
        if outcome == "correction":
            if (
                not isinstance(correction_of, str)
                or _AUDIT_RECORD_ID.fullmatch(correction_of) is None
                or not isinstance(evidence_ref, str)
                or _AUDIT_EVIDENCE_REF.fullmatch(evidence_ref) is None
                or attempt_of is not None
            ):
                raise ValueError("account audit correction evidence is invalid")
        elif outcome in {
            "released", "submitted_unverified", "corrected_no_account",
            "recovery_session_verified",
        }:
            if (
                correction_of is not None
                or not isinstance(attempt_of, str)
                or _AUDIT_RECORD_ID.fullmatch(attempt_of) is None
                or not isinstance(evidence_ref, str)
                or _AUDIT_EVIDENCE_REF.fullmatch(evidence_ref) is None
            ):
                raise ValueError("H1 attempt transition evidence is invalid")
        elif outcome == "success" and attempt_of is not None:
            if (
                correction_of is not None
                or _AUDIT_RECORD_ID.fullmatch(attempt_of) is None
                or not isinstance(evidence_ref, str)
                or _AUDIT_EVIDENCE_REF.fullmatch(evidence_ref) is None
            ):
                raise ValueError("H1 account verification evidence is invalid")
        elif correction_of is not None or evidence_ref is not None or attempt_of is not None:
            raise ValueError("account audit correction fields require a correction")
        return cls(
            record_id=d["record_id"],
            persona_id=d["persona_id"],
            service_handle=d["service_handle"],
            recipe_id=d.get("recipe_id"),
            outcome=outcome,
            created_at=float(d.get("created_at", time.time())),
            detail=d.get("detail", ""),
            correction_of=correction_of,
            evidence_ref=evidence_ref,
            attempt_of=attempt_of,
        )


class RateLimitExceeded(Exception):
    """Raised when a signup would exceed the per-(persona, service)
    account cap. The caller must NOT proceed with the signup."""


# ─────────────────────────── vault ───────────────────────────


class PersonaVault:
    """File-backed store of personas + the account-creation audit log.

    Thread-safe (RLock). Persona records live in
    {vault}/persona-{id}.json (0600). The audit log is an append-only
    JSONL file {vault}/audit.jsonl.

    The vault is instantiated per-use rather than a global singleton so
    tests can point it at a tmp dir cleanly.
    """

    def __init__(
        self,
        *,
        max_accounts_per_service: int = DEFAULT_MAX_ACCOUNTS_PER_SERVICE,
        window_seconds: float = DEFAULT_WINDOW_SECONDS,
    ):
        self._lock = threading.RLock()
        self._max = max_accounts_per_service
        self._window = window_seconds
        self._dir = _vault_dir()

    # ── persona CRUD ──

    def _persona_path(self, persona_id: str) -> Path:
        return self._dir / f"persona-{persona_id}.json"

    def _ensure_private_dir(self) -> None:
        self._dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        descriptor = os.open(
            self._dir,
            os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0),
        )
        try:
            info = os.fstat(descriptor)
            if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid():
                raise PermissionError("persona vault directory ownership changed")
            if stat.S_IMODE(info.st_mode) != 0o700:
                os.fchmod(descriptor, 0o700)
        finally:
            os.close(descriptor)

    def add_persona(
        self,
        *,
        label: str,
        email: str,
        password: str = "",
        first_name: str = "",
        last_name: str = "",
        phone: str = "",
        date_of_birth: str = "",
        verification: Optional[Dict[str, str]] = None,
        extra: Optional[Dict[str, Any]] = None,
        notes: str = "",
    ) -> ResearchPersona:
        """Create + persist a new persona. Returns it."""
        persona = ResearchPersona(
            persona_id=uuid.uuid4().hex,
            label=label,
            email=email,
            password=password,
            first_name=first_name,
            last_name=last_name,
            phone=phone,
            date_of_birth=date_of_birth,
            verification=verification or {},
            extra=extra or {},
            notes=notes,
        )
        self._save_persona(persona)
        logger.info(
            "[vault] added persona %s (label=%r, email=%r)",
            persona.persona_id, label, email,
        )
        return persona

    def _save_persona(self, persona: ResearchPersona) -> Path:
        with self._lock:
            self._ensure_private_dir()
            path = self._persona_path(persona.persona_id)
            tmp = path.with_suffix(".json.tmp")
            tmp.write_text(json.dumps(persona.to_dict(include_secrets=True), indent=2))
            # Restrictive perms BEFORE the rename so the final file never
            # exists world-readable even momentarily.
            os.chmod(tmp, 0o600)
            tmp.replace(path)
            return path

    def get_persona(self, persona_id: str) -> Optional[ResearchPersona]:
        with self._lock:
            path = self._persona_path(persona_id)
            if not path.exists():
                return None
            try:
                return ResearchPersona.from_dict(json.loads(path.read_text()))
            except Exception as e:
                logger.error("[vault] failed to load persona %s: %s", persona_id, e)
                return None

    def list_personas(self) -> List[ResearchPersona]:
        with self._lock:
            if not self._dir.exists():
                return []
            out: List[ResearchPersona] = []
            for p in sorted(self._dir.glob("persona-*.json")):
                try:
                    out.append(ResearchPersona.from_dict(json.loads(p.read_text())))
                except Exception as e:
                    logger.warning("[vault] skipping unreadable %s: %s", p, e)
            return out

    def remove_persona(self, persona_id: str) -> bool:
        with self._lock:
            path = self._persona_path(persona_id)
            if path.exists():
                path.unlink()
                return True
            return False

    # ── audit ──

    def _audit_path(self) -> Path:
        return self._dir / "audit.jsonl"

    def _append_audit(self, record: AccountCreationRecord) -> None:
        with self._lock:
            self._ensure_private_dir()
            path = self._audit_path()
            with path.open("a") as f:
                fcntl.flock(f, fcntl.LOCK_EX)
                f.write(json.dumps(record.to_dict()) + "\n")
                f.flush()
            try:
                os.chmod(path, 0o600)
            except OSError:
                pass

    @staticmethod
    def _h1_attempt_evidence(record_id: str, event: str, at: float) -> str:
        material = f"h1_signup_attempt_v1:{record_id}:{event}:{at:.6f}"
        return "sha256:" + hashlib.sha256(material.encode("utf-8")).hexdigest()

    @staticmethod
    def _locked_audit_records(stream) -> List[AccountCreationRecord]:
        stream.seek(0)
        records = []
        for line in stream:
            if not line.strip():
                continue
            records.append(AccountCreationRecord.from_dict(json.loads(line)))
        return records

    @staticmethod
    def _write_locked_audit(stream, record: AccountCreationRecord) -> None:
        stream.seek(0, os.SEEK_END)
        stream.write(json.dumps(record.to_dict()) + "\n")
        stream.flush()

    @staticmethod
    def _h1_attempt_states(
        records: List[AccountCreationRecord], service_handle: str,
    ) -> Dict[str, tuple[AccountCreationRecord, str]]:
        states: Dict[str, tuple[AccountCreationRecord, str]] = {}
        for record in records:
            if record.service_handle != service_handle:
                continue
            if record.outcome == "reserved":
                if record.record_id in states:
                    raise ValueError("H1 attempt audit contains duplicate reservation")
                states[record.record_id] = (record, "reserved")
            elif record.outcome == "recovery_session_verified":
                original, state = states.get(record.attempt_of or "", (None, None))
                if (
                    original is None or state != "submitted_unverified"
                    or original.persona_id != record.persona_id
                    or original.recipe_id != record.recipe_id
                ):
                    raise ValueError("H1 recovery session audit transition is invalid")
            elif record.outcome in {
                "released", "submitted_unverified", "corrected_no_account"
            } or (record.outcome == "success" and record.attempt_of is not None):
                original = states.get(record.attempt_of or "")
                required_state = (
                    "submitted_unverified"
                    if record.outcome in {"corrected_no_account", "success"}
                    else "reserved"
                )
                if (
                    original is None
                    or original[1] != required_state
                    or original[0].persona_id != record.persona_id
                    or original[0].recipe_id != record.recipe_id
                ):
                    raise ValueError("H1 attempt audit transition is invalid")
                states[record.attempt_of or ""] = (
                    original[0],
                    "verified_success" if record.outcome == "success" else record.outcome,
                )
        return states

    def submitted_h1_attempt(
        self, *, attempt_id: str, service_handle: str,
    ) -> tuple[AccountCreationRecord, AccountCreationRecord]:
        """Strictly read one still-counted submit and its reservation."""

        with self._lock:
            try:
                stream = self._audit_path().open("r")
            except FileNotFoundError as exc:
                raise ValueError("H1 submitted attempt is unavailable") from exc
            with stream:
                fcntl.flock(stream, fcntl.LOCK_SH)
                records = self._locked_audit_records(stream)
                original, state = self._h1_attempt_states(
                    records, service_handle,
                ).get(attempt_id, (None, None))
                submits = [
                    record for record in records
                    if record.service_handle == service_handle
                    and record.attempt_of == attempt_id
                    and record.outcome == "submitted_unverified"
                ]
                if (
                    original is None or state != "submitted_unverified"
                    or len(submits) != 1
                    or submits[0].created_at < original.created_at
                    or submits[0].created_at > time.time()
                ):
                    raise ValueError("H1 submitted attempt is unavailable")
                return original, submits[0]

    def reserve_h1_signup_attempt(
        self, *, persona_id: str, service_handle: str, recipe_id: str,
        max_attempts: int, window_seconds: float,
        now: Optional[float] = None,
    ) -> AccountCreationRecord:
        """Atomically reserve one service-wide H1 slot before native traffic."""
        if (
            type(max_attempts) is not int or max_attempts < 1
            or not isinstance(window_seconds, (int, float)) or window_seconds <= 0
        ):
            raise ValueError("H1 signup attempt budget is invalid")
        now = time.time() if now is None else now
        with self._lock:
            self._ensure_private_dir()
            path = self._audit_path()
            with path.open("a+") as stream:
                fcntl.flock(stream, fcntl.LOCK_EX)
                records = self._locked_audit_records(stream)
                states = self._h1_attempt_states(records, service_handle)
                for original, state in list(states.values()):
                    if state == "reserved" and now - original.created_at >= _H1_ATTEMPT_LEASE_SECONDS:
                        released = AccountCreationRecord(
                            record_id=uuid.uuid4().hex,
                            persona_id=original.persona_id,
                            service_handle=service_handle,
                            recipe_id=original.recipe_id,
                            outcome="released", created_at=now,
                            detail="unsubmitted_lease_expired",
                            attempt_of=original.record_id,
                            evidence_ref=self._h1_attempt_evidence(
                                original.record_id, "unsubmitted_lease_expired", now,
                            ),
                        )
                        self._write_locked_audit(stream, released)
                        records.append(released)
                states = self._h1_attempt_states(records, service_handle)
                cutoff = now - window_seconds
                active_attempts = sum(
                    original.created_at >= cutoff
                    and state not in {"released", "corrected_no_account"}
                    for original, state in states.values()
                )
                legacy_successes = sum(
                    record.attempt_of is None
                    for record in self.active_account_successes(
                        service_handle=service_handle, since=cutoff, now=now,
                    )
                )
                if active_attempts + legacy_successes >= max_attempts:
                    raise RateLimitExceeded("H1 signup attempt budget exhausted")
                attempt = AccountCreationRecord(
                    record_id=uuid.uuid4().hex, persona_id=persona_id,
                    service_handle=service_handle, recipe_id=recipe_id,
                    outcome="reserved", created_at=now,
                    detail="reviewed_h1_signup_before_native_traffic",
                )
                self._write_locked_audit(stream, attempt)
            try:
                os.chmod(path, 0o600)
            except OSError:
                pass
            return attempt

    def transition_h1_signup_attempt(
        self, *, attempt_id: str, service_handle: str,
        persona_id: str, recipe_id: str,
        outcome: str, evidence_ref: str, now: Optional[float] = None,
    ) -> AccountCreationRecord:
        """Record submit intent or release an unsubmitted H1 reservation."""
        if outcome not in {"released", "submitted_unverified"} or (
            not isinstance(evidence_ref, str)
            or _AUDIT_EVIDENCE_REF.fullmatch(evidence_ref) is None
        ):
            raise ValueError("H1 attempt transition is invalid")
        now = time.time() if now is None else now
        with self._lock:
            path = self._audit_path()
            with path.open("a+") as stream:
                fcntl.flock(stream, fcntl.LOCK_EX)
                records = self._locked_audit_records(stream)
                original, state = self._h1_attempt_states(
                    records, service_handle,
                ).get(attempt_id, (None, None))
                if (
                    original is None or state != "reserved"
                    or original.persona_id != persona_id
                    or original.recipe_id != recipe_id
                    or (
                        outcome == "submitted_unverified"
                        and now - original.created_at >= _H1_ATTEMPT_LEASE_SECONDS
                    )
                ):
                    raise ValueError("H1 attempt reservation is unavailable")
                event = AccountCreationRecord(
                    record_id=uuid.uuid4().hex, persona_id=persona_id,
                    service_handle=service_handle, recipe_id=recipe_id,
                    outcome=outcome, created_at=now,
                    detail=("submit_dispatch_intent" if outcome == "submitted_unverified"
                            else "no_signup_submit_dispatched"),
                    attempt_of=attempt_id, evidence_ref=evidence_ref,
                )
                self._write_locked_audit(stream, event)
                return event

    def correct_h1_signup_attempt(
        self, *, attempt_id: str, service_handle: str,
        persona_id: str, recipe_id: str, evidence_ref: str,
    ) -> AccountCreationRecord:
        """Release a submitted slot only after independent no-account evidence."""
        if (
            not isinstance(evidence_ref, str)
            or _AUDIT_EVIDENCE_REF.fullmatch(evidence_ref) is None
        ):
            raise ValueError("H1 signup correction evidence is invalid")
        with self._lock:
            with self._audit_path().open("a+") as stream:
                fcntl.flock(stream, fcntl.LOCK_EX)
                records = self._locked_audit_records(stream)
                original, state = self._h1_attempt_states(
                    records, service_handle,
                ).get(attempt_id, (None, None))
                if (
                    original is None or state != "submitted_unverified"
                    or original.persona_id != persona_id
                    or original.recipe_id != recipe_id
                ):
                    raise ValueError("H1 submitted attempt is unavailable")
                correction = AccountCreationRecord(
                    record_id=uuid.uuid4().hex,
                    persona_id=persona_id, service_handle=service_handle,
                    recipe_id=recipe_id, outcome="corrected_no_account",
                    detail="independent_no_account_evidence",
                    attempt_of=attempt_id, evidence_ref=evidence_ref,
                )
                self._write_locked_audit(stream, correction)
                return correction

    def record_verified_h1_account(
        self, *, attempt_id: str, service_handle: str,
        persona_id: str, recipe_id: str, evidence_ref: str,
    ) -> AccountCreationRecord:
        """Append one independently verified success for a submitted H1 attempt."""
        if (
            not isinstance(evidence_ref, str)
            or _AUDIT_EVIDENCE_REF.fullmatch(evidence_ref) is None
        ):
            raise ValueError("H1 account verification evidence is invalid")
        with self._lock:
            with self._audit_path().open("a+") as stream:
                fcntl.flock(stream, fcntl.LOCK_EX)
                records = self._locked_audit_records(stream)
                original, state = self._h1_attempt_states(
                    records, service_handle,
                ).get(attempt_id, (None, None))
                if (
                    original is None or state != "submitted_unverified"
                    or original.persona_id != persona_id
                    or original.recipe_id != recipe_id
                ):
                    raise ValueError("H1 submitted attempt is unavailable")
                success = AccountCreationRecord(
                    record_id=uuid.uuid4().hex,
                    persona_id=persona_id,
                    service_handle=service_handle,
                    recipe_id=recipe_id,
                    outcome="success",
                    detail="independent_native_identity_verified",
                    attempt_of=attempt_id,
                    evidence_ref=evidence_ref,
                )
                self._write_locked_audit(stream, success)
                os.fsync(stream.fileno())
                return success

    def record_h1_recovery_session(
        self, *, attempt_id: str, service_handle: str,
        persona_id: str, recipe_id: str, evidence_ref: str,
    ) -> AccountCreationRecord:
        """Persist independent account ownership without crediting old signup."""

        if (
            not isinstance(evidence_ref, str)
            or _AUDIT_EVIDENCE_REF.fullmatch(evidence_ref) is None
        ):
            raise ValueError("H1 recovery session evidence is invalid")
        with self._lock:
            with self._audit_path().open("a+") as stream:
                fcntl.flock(stream, fcntl.LOCK_EX)
                records = self._locked_audit_records(stream)
                original, state = self._h1_attempt_states(
                    records, service_handle,
                ).get(attempt_id, (None, None))
                if (
                    original is None or state != "submitted_unverified"
                    or original.persona_id != persona_id
                    or original.recipe_id != recipe_id
                ):
                    raise ValueError("H1 submitted attempt is unavailable")
                proof = AccountCreationRecord(
                    record_id=uuid.uuid4().hex,
                    persona_id=persona_id,
                    service_handle=service_handle,
                    recipe_id=recipe_id,
                    outcome="recovery_session_verified",
                    detail="independent_identity_no_signup_attribution",
                    attempt_of=attempt_id,
                    evidence_ref=evidence_ref,
                )
                self._write_locked_audit(stream, proof)
                os.fsync(stream.fileno())
                return proof

    def persist_h1_identity_capsule(
        self, *, provenance: Any, policy_digest: str,
        auth_mode: str, profile_ref: str,
    ) -> tuple[str, str]:
        """Persist redacted conduct proof in a private local capsule before success."""
        if (
            not provenance.verify()
            or not provenance.root()
            or not provenance.action_blocks
            or not isinstance(policy_digest, str)
            or len(policy_digest) != 64
            or any(character not in "0123456789abcdef" for character in policy_digest)
            or auth_mode not in {
                "cookie_only", "mender_stage_own_user_jwt",
                "krisp_stage_user_profile_bearer",
                "cookie_only_xhr_login_redirect",
                "doppler_hydration_cookie",
                "airtable_hydration_cookie",
            }
            or not isinstance(profile_ref, str)
            or re.fullmatch(
                r"h1_account_verification_profile:[0-9a-f]{64}", profile_ref,
            ) is None
        ):
            raise ValueError("H1 identity provenance is invalid")
        capsule_dir = self._dir / "h1_identity_capsules"
        capsule_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        if capsule_dir.is_symlink():
            raise ValueError("H1 identity capsule directory is invalid")
        os.chmod(capsule_dir, 0o700)
        capsule_id = f"h1_identity_{uuid.uuid4().hex}"
        path = capsule_dir / f"{capsule_id}.capsule"
        descriptor = os.open(
            path,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
            0o600,
        )
        os.close(descriptor)
        try:
            provenance.export_capsule(
                path, capsule_id=capsule_id,
                config={
                    "proof_mode": "bounty_safe",
                    "kind": "h1_account_identity",
                    "auth_mode": auth_mode,
                    "profile_ref": profile_ref,
                },
                policy_digest=policy_digest,
            )
            if not self.verify_h1_identity_capsule(
                capsule_id=capsule_id,
                expected_sha256="sha256:" + hashlib.sha256(path.read_bytes()).hexdigest(),
                expected_root=provenance.root(),
            ):
                raise ValueError("H1 identity capsule failed verification")
            return capsule_id, "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()
        except Exception:
            path.unlink(missing_ok=True)
            raise

    def verify_h1_identity_capsule(
        self, *, capsule_id: str, expected_sha256: str, expected_root: str,
    ) -> bool:
        """Check the stored bytes and Merkle root before citing a capsule."""
        from core.replay.merkle import MerkleEngine
        from core.replay.persistence import CapsuleLoader

        if (
            not isinstance(capsule_id, str)
            or re.fullmatch(r"h1_identity_[0-9a-f]{32}", capsule_id) is None
            or not isinstance(expected_sha256, str)
            or _AUDIT_EVIDENCE_REF.fullmatch(expected_sha256) is None
            or not isinstance(expected_root, str)
            or not expected_root
        ):
            return False
        path = self._dir / "h1_identity_capsules" / f"{capsule_id}.capsule"
        try:
            if path.is_symlink() or path.stat().st_mode & 0o077:
                return False
            if "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest() != expected_sha256:
                return False
            manifest = CapsuleLoader.load(path)
            return bool(
                manifest.blocks
                and manifest.blocks[-1].id == expected_root
                and all(MerkleEngine.verify_block(block) for block in manifest.blocks)
            )
        except (OSError, ValueError, KeyError, TypeError):
            return False

    def audit_records(
        self,
        *,
        persona_id: Optional[str] = None,
        service_handle: Optional[str] = None,
    ) -> List[AccountCreationRecord]:
        """Read the audit log, optionally filtered by persona/service."""
        with self._lock:
            path = self._audit_path()
            if not path.exists():
                return []
            out: List[AccountCreationRecord] = []
            for line in path.read_text().splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    rec = AccountCreationRecord.from_dict(json.loads(line))
                except Exception:
                    continue
                if persona_id and rec.persona_id != persona_id:
                    continue
                if service_handle and rec.service_handle != service_handle:
                    continue
                out.append(rec)
            return out

    # ── rate limiting ──

    def active_account_successes(
        self, *, persona_id: Optional[str] = None,
        service_handle: Optional[str] = None,
        since: Optional[float] = None, now: Optional[float] = None,
    ) -> List[AccountCreationRecord]:
        """Return successes that have not been corrected in the audit log."""
        now = now if now is not None else time.time()
        records = self.audit_records(
            persona_id=persona_id, service_handle=service_handle,
        )
        successes: Dict[str, List[tuple[int, AccountCreationRecord]]] = {}
        for index, record in enumerate(records):
            if record.outcome == "success":
                successes.setdefault(record.record_id, []).append((index, record))
        corrected = set()
        for index, record in enumerate(records):
            if record.outcome != "correction":
                continue
            originals = successes.get(record.correction_of or "", [])
            if len(originals) != 1:
                continue
            original_index, original = originals[0]
            if (
                original_index < index
                and original.persona_id == record.persona_id
                and original.service_handle == record.service_handle
                and original.recipe_id == record.recipe_id
                and original.created_at <= record.created_at <= now
            ):
                corrected.add(original.record_id)
        return [
            record for record in records
            if record.outcome == "success"
            and record.created_at <= now
            and (since is None or record.created_at >= since)
            and record.record_id not in corrected
        ]

    def verified_h1_account_successes(
        self, *, persona_id: str, service_handle: str, recipe_id: str,
        now: Optional[float] = None,
    ) -> List[AccountCreationRecord]:
        """Strictly read independently verified H1 signup successes.

        A legacy recipe replay `success` is not account ownership evidence.
        Malformed audit rows or invalid H1 transitions fail this read closed.
        """

        now = time.time() if now is None else now
        with self._lock:
            try:
                stream = self._audit_path().open("r")
            except FileNotFoundError:
                return []
            with stream:
                fcntl.flock(stream, fcntl.LOCK_SH)
                records = self._locked_audit_records(stream)
                states = self._h1_attempt_states(records, service_handle)
        submits = {
            record.attempt_of: record
            for record in records
            if record.service_handle == service_handle
            and record.outcome == "submitted_unverified"
        }
        successes = {
            record.record_id: record
            for record in records
            if record.service_handle == service_handle
            and record.outcome == "success"
            and record.attempt_of is not None
        }
        corrected = set()
        for record in records:
            if record.outcome != "correction" or record.correction_of not in successes:
                continue
            original = successes[record.correction_of]
            if (
                record.persona_id != original.persona_id
                or record.service_handle != original.service_handle
                or record.recipe_id != original.recipe_id
                or not original.created_at <= record.created_at <= now
            ):
                raise ValueError("H1 account audit correction is invalid")
            corrected.add(original.record_id)
        verified = []
        for record in successes.values():
            if (
                record.persona_id != persona_id
                or record.recipe_id != recipe_id
                or record.record_id in corrected
                or record.detail != "independent_native_identity_verified"
                or record.created_at > now
            ):
                continue
            original, state = states.get(record.attempt_of or "", (None, None))
            submit = submits.get(record.attempt_of)
            if (
                original is None or state != "verified_success"
                or submit is None
                or original.persona_id != persona_id
                or original.recipe_id != recipe_id
                or not original.created_at <= submit.created_at <= record.created_at
            ):
                raise ValueError("H1 verified account audit is invalid")
            verified.append(record)
        return verified

    def verified_h1_recovery_sessions(
        self, *, persona_id: str, service_handle: str, recipe_id: str,
        now: Optional[float] = None,
    ) -> List[AccountCreationRecord]:
        """Read exact H1 identity proof without crediting the earlier signup."""

        now = time.time() if now is None else now
        with self._lock:
            try:
                stream = self._audit_path().open("r")
            except FileNotFoundError:
                return []
            with stream:
                fcntl.flock(stream, fcntl.LOCK_SH)
                records = self._locked_audit_records(stream)
                states = self._h1_attempt_states(records, service_handle)
        recovered = []
        for record in records:
            if record.service_handle != service_handle or record.outcome != (
                "recovery_session_verified"
            ):
                continue
            original, state = states.get(record.attempt_of or "", (None, None))
            if (
                original is None
                or state not in {"submitted_unverified", "verified_success"}
                or record.persona_id != original.persona_id
                or record.recipe_id != original.recipe_id
                or not original.created_at <= record.created_at <= now
            ):
                raise ValueError("H1 recovery session audit is invalid")
            if record.persona_id == persona_id and record.recipe_id == recipe_id:
                recovered.append(record)
        return recovered

    def open_h1_signup_attempts(
        self, *, persona_id: str, service_handle: str, recipe_id: str,
        now: Optional[float] = None,
    ) -> List[AccountCreationRecord]:
        """Find unreleased H1 attempts before dispatching another signup."""

        now = time.time() if now is None else now
        with self._lock:
            try:
                stream = self._audit_path().open("r")
            except FileNotFoundError:
                return []
            with stream:
                fcntl.flock(stream, fcntl.LOCK_SH)
                states = self._h1_attempt_states(
                    self._locked_audit_records(stream), service_handle,
                )
        return [
            original for original, state in states.values()
            if original.persona_id == persona_id
            and original.recipe_id == recipe_id
            and (
                state == "submitted_unverified"
                or (
                    state == "reserved"
                    and now - original.created_at < _H1_ATTEMPT_LEASE_SECONDS
                )
            )
        ]

    def account_count_in_window(
        self, persona_id: str, service_handle: str, *, now: Optional[float] = None
    ) -> int:
        """How many SUCCESSFUL accounts this persona created on this
        service within the rolling window."""
        now = now if now is not None else time.time()
        return len(self.active_account_successes(
            persona_id=persona_id, service_handle=service_handle,
            since=now - self._window, now=now,
        ))

    def check_rate_limit(
        self, persona_id: str, service_handle: str, *, now: Optional[float] = None
    ) -> None:
        """Raise RateLimitExceeded if creating another account would
        breach the per-(persona, service) cap. Call this BEFORE any
        signup network action."""
        count = self.account_count_in_window(persona_id, service_handle, now=now)
        if count >= self._max:
            raise RateLimitExceeded(
                f"persona {persona_id} already has {count} account(s) on "
                f"{service_handle!r} within the {self._window / 86400:.0f}-day "
                f"window (cap: {self._max}). Refusing to create another — "
                f"this is the account-farm guardrail."
            )

    def record_account_creation(
        self,
        *,
        persona_id: str,
        service_handle: str,
        recipe_id: Optional[str] = None,
        outcome: str = "success",
        detail: str = "",
    ) -> AccountCreationRecord:
        """Append an audit record. Called by the replay engine after a
        signup completes (or fails / is abandoned)."""
        if outcome not in {"success", "failed", "abandoned"}:
            raise ValueError("account audit outcome is invalid")
        record = AccountCreationRecord(
            record_id=uuid.uuid4().hex,
            persona_id=persona_id,
            service_handle=service_handle,
            recipe_id=recipe_id,
            outcome=outcome,
            detail=detail,
        )
        self._append_audit(record)
        logger.info(
            "[vault] audit: persona=%s service=%s outcome=%s",
            persona_id, service_handle, outcome,
        )
        return record

    def correct_account_creation(
        self, *, record_id: str, persona_id: str, service_handle: str,
        evidence_ref: str,
    ) -> AccountCreationRecord:
        """Append one evidence-linked correction of an unverified success.

        This is a local vault operation, not an endpoint. The caller must
        independently establish that the signup success was recorded in error.
        The original entry remains visible in the audit history.
        """
        if (
            not isinstance(record_id, str)
            or _AUDIT_RECORD_ID.fullmatch(record_id) is None
            or not isinstance(persona_id, str) or not persona_id
            or not isinstance(service_handle, str) or not service_handle
            or not isinstance(evidence_ref, str)
            or _AUDIT_EVIDENCE_REF.fullmatch(evidence_ref) is None
        ):
            raise ValueError("account audit correction binding is invalid")
        with self._lock:
            records = self.audit_records()
            originals = [record for record in records if record.record_id == record_id]
            if len(originals) != 1 or originals[0].outcome != "success":
                raise ValueError("account audit success record unavailable")
            original = originals[0]
            if (
                original.persona_id != persona_id
                or original.service_handle != service_handle
            ):
                raise ValueError("account audit correction binding changed")
            if any(
                record.outcome == "correction" and record.correction_of == record_id
                for record in records
            ):
                raise ValueError("account audit success already corrected")
            correction = AccountCreationRecord(
                record_id=uuid.uuid4().hex,
                persona_id=persona_id,
                service_handle=service_handle,
                recipe_id=original.recipe_id,
                outcome="correction",
                detail="signup_postcondition_not_verified",
                correction_of=record_id,
                evidence_ref=evidence_ref,
            )
            self._append_audit(correction)
            return correction

    # ── readiness check ──

    def persona_ready_for(
        self, persona_id: str, required_persona_fields: List[str]
    ) -> List[str]:
        """Return the list of persona fields a recipe needs that this
        persona is MISSING. Empty list = ready. Used to fail-fast
        before starting a replay with an incomplete persona."""
        persona = self.get_persona(persona_id)
        if persona is None:
            return list(required_persona_fields)  # everything missing
        return persona.missing_fields_for(required_persona_fields)
