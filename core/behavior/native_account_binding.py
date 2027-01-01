"""Verify retained native windows against the two vault accounts they claim.

The caller supplies policy executors whose raw sends are bound to the exact
native sessions.  Both identity reads are ordinary policy and budget traffic.
"""

from __future__ import annotations

import hmac
import json
from dataclasses import dataclass, field
from html.parser import HTMLParser
from typing import Literal
from urllib.parse import urlsplit

from core.base.scope import canonical_origin
from core.cortex.execution_policy import CandidateAction, DENIED_STATUS, PolicyExecutor
from core.foundry.h1_airtable_identity import MAX_AIRTABLE_IDENTITY_BYTES
from core.foundry.h1_airtable_research_identity import (
    AIRTABLE_RESEARCH_EMAIL_POINTER, AIRTABLE_RESEARCH_IDENTITY_FORMAT,
    AIRTABLE_RESEARCH_ORIGIN, expected_airtable_control, verified_airtable_email,
)
from core.foundry.vault import ResearchPersona
from core.safety.provenance import body_hash


class NativeAccountBindingDenied(RuntimeError):
    """A retained window has no demonstrable matching vault account."""


class _SettingsEmailParser(HTMLParser):
    """Read the profile's Account > Email value instead of form input."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._tag = ""
        self._text: list[str] = []
        self._expect_email_value = False
        self._in_email_value = False
        self.emails: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag in {"dt", "dd"}:
            self._tag = tag
            self._text = []
            if tag == "dd" and self._expect_email_value:
                self._in_email_value = True
            elif tag == "dd":
                self._expect_email_value = False

    def handle_data(self, data: str) -> None:
        if self._tag in {"dt", "dd"}:
            self._text.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag == "dt" and self._tag == "dt":
            self._expect_email_value = " ".join(self._text).strip().lower() == "email"
            self._tag = ""
            self._text = []
        elif tag == "dd" and self._tag == "dd":
            if self._in_email_value:
                self.emails.append(" ".join(self._text).strip())
            self._in_email_value = False
            self._expect_email_value = False
            self._tag = ""
            self._text = []


def _json_email(body: str, pointer: str) -> str | None:
    """Select one unambiguous email field from a bounded JSON identity read."""

    def unique_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
        result: dict[str, object] = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate JSON identity key")
            result[key] = value
        return result

    try:
        current = json.loads(body, object_pairs_hook=unique_pairs)
    except (TypeError, ValueError):
        return None
    for raw_part in pointer[1:].split("/"):
        part = raw_part.replace("~1", "/").replace("~0", "~")
        if not isinstance(current, dict) or part not in current:
            return None
        current = current[part]
    return current if isinstance(current, str) and current.strip() else None


@dataclass(frozen=True, repr=False)
class NativePersonaAccountBinding:
    source_persona_id: str
    peer_persona_id: str
    identity_url: str = field(repr=False)
    source_identity_body_hash: str = field(repr=False)
    peer_identity_body_hash: str = field(repr=False)

    def __repr__(self) -> str:
        return (
            "NativePersonaAccountBinding("
            f"source_persona_id={self.source_persona_id!r}, "
            f"peer_persona_id={self.peer_persona_id!r}, "
            "identity_url=<redacted>)"
        )


async def verify_native_persona_accounts(
    *,
    target_origin: str,
    identity_url: str,
    source_persona: ResearchPersona,
    peer_persona: ResearchPersona,
    source_executor: PolicyExecutor,
    peer_executor: PolicyExecutor,
    response_format: Literal["val_settings_html", "json_email", "airtable_hydration_cookie"] = "val_settings_html",
    email_pointer: str | None = None,
    require_anonymous_denial: bool = False,
) -> NativePersonaAccountBinding:
    """Compare two exact-session profile reads to distinct vault emails.

    The default profile recognizes VAL's HTML Account > Email row. A reviewed
    JSON profile can instead name one exact email field on a same-origin URL.
    """

    if not isinstance(target_origin, str) or not isinstance(identity_url, str):
        raise NativeAccountBindingDenied("native_account_binding_context_invalid")
    origin = canonical_origin(target_origin)
    try:
        identity_parts = urlsplit(identity_url)
    except ValueError as exc:
        raise NativeAccountBindingDenied("native_account_binding_context_invalid") from exc
    if (
        origin is None
        or origin.as_url() != target_origin
        or canonical_origin(identity_url) != origin
        or identity_parts.username is not None
        or identity_parts.password is not None
        or not identity_parts.path.startswith("/")
        or "//" in identity_parts.path
        or any(character in identity_parts.path for character in ("%", ";", "\\"))
        or any(segment in {".", ".."} for segment in identity_parts.path.split("/"))
        or any(character.isspace() or ord(character) < 32 for character in identity_url)
        or identity_parts.query
        or identity_parts.fragment
        or (
            response_format == "val_settings_html"
            and (identity_parts.path != "/settings" or email_pointer is not None)
        )
        or (
            response_format == "json_email"
            and (
                not isinstance(email_pointer, str)
                or not 1 < len(email_pointer) <= 256
                or not email_pointer.startswith("/")
                or any(ord(character) < 32 for character in email_pointer)
            )
        )
        or (response_format == AIRTABLE_RESEARCH_IDENTITY_FORMAT and (
            target_origin != AIRTABLE_RESEARCH_ORIGIN
            or identity_url != AIRTABLE_RESEARCH_ORIGIN + "/"
            or email_pointer != AIRTABLE_RESEARCH_EMAIL_POINTER
            or require_anonymous_denial is not True
        ))
        or response_format not in {"val_settings_html", "json_email", AIRTABLE_RESEARCH_IDENTITY_FORMAT}
        or not isinstance(source_persona, ResearchPersona)
        or not isinstance(peer_persona, ResearchPersona)
        or not isinstance(source_executor, PolicyExecutor)
        or not isinstance(peer_executor, PolicyExecutor)
        or source_executor.policy is not peer_executor.policy
        or type(require_anonymous_denial) is not bool
        or source_persona.persona_id == peer_persona.persona_id
        or not source_persona.email.strip()
        or not peer_persona.email.strip()
        or source_persona.email.strip().casefold() == peer_persona.email.strip().casefold()
    ):
        raise NativeAccountBindingDenied("native_account_binding_context_invalid")

    identity_hashes: list[str] = []
    for persona, executor in (
        (source_persona, source_executor),
        (peer_persona, peer_executor),
    ):
        action = CandidateAction(
            "GET", identity_url,
            actor_persona_id=persona.persona_id,
            target_owner_persona_id=persona.persona_id,
            target_is_researcher_owned=True,
            expected_side_effect="none",
            proof_goal="native_account_identity",
        )
        if require_anonymous_denial:
            try:
                anonymous_status, anonymous_body = await executor.send_action(
                    action, headers={}, omit_credentials=True,
                    provisioned_identity_verification=True,
                )
            except Exception as exc:
                raise NativeAccountBindingDenied("native_account_identity_unavailable") from exc
            if (not expected_airtable_control(anonymous_status, anonymous_body)
                if response_format == AIRTABLE_RESEARCH_IDENTITY_FORMAT
                else anonymous_status not in {401, 403}):
                raise NativeAccountBindingDenied(
                    "native_account_identity_public_or_unproven"
                )
        try:
            skipped_before = len(executor.skipped)
            status, body = await executor.send_action(
                action, headers={},
                **({"provisioned_identity_verification": True}
                   if require_anonymous_denial else {}),
            )
        except Exception as exc:
            raise NativeAccountBindingDenied("native_account_identity_unavailable") from exc
        if status == DENIED_STATUS:
            # A native manual redirect can be opaque to fetch and surface as
            # status 0. Only PolicyExecutor's own skip record proves that this
            # status came from a policy refusal rather than the transport.
            reason = (
                "native_account_identity_policy_denied"
                if len(executor.skipped) > skipped_before
                else "native_account_identity_unavailable"
            )
            raise NativeAccountBindingDenied(reason)
        limit = MAX_AIRTABLE_IDENTITY_BYTES if response_format == AIRTABLE_RESEARCH_IDENTITY_FORMAT else 32768
        if (status != 200 or not isinstance(body, str) or len(body) > limit
                or response_format == AIRTABLE_RESEARCH_IDENTITY_FORMAT
                and len(body.encode("utf-8")) > limit):
            raise NativeAccountBindingDenied("native_account_identity_unavailable")
        if response_format == "val_settings_html":
            parser = _SettingsEmailParser()
            parser.feed(body)
            parser.close()
            emails = parser.emails
        elif response_format == AIRTABLE_RESEARCH_IDENTITY_FORMAT:
            selected = verified_airtable_email(body)
            emails = [selected] if selected is not None else []
        else:
            selected = _json_email(body, email_pointer or "")
            emails = [selected] if selected is not None else []
        if (
            len(emails) != 1
            or not hmac.compare_digest(
                emails[0].strip().casefold().encode("utf-8"),
                persona.email.strip().casefold().encode("utf-8"),
            )
        ):
            raise NativeAccountBindingDenied("native_account_identity_mismatch")
        identity_hash = body_hash(body)
        if identity_hash is None:
            raise NativeAccountBindingDenied("native_account_identity_unavailable")
        identity_hashes.append(identity_hash)

    return NativePersonaAccountBinding(
        source_persona_id=source_persona.persona_id,
        peer_persona_id=peer_persona.persona_id,
        identity_url=identity_url,
        source_identity_body_hash=identity_hashes[0],
        peer_identity_body_hash=identity_hashes[1],
    )


__all__ = [
    "NativeAccountBindingDenied",
    "NativePersonaAccountBinding",
    "verify_native_persona_accounts",
]
