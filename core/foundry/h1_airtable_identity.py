"""Read Airtable's session-owned identity from literal HTML hydration data.

This parser does not execute JavaScript or establish authentication by itself.
The caller supplies the separately admitted, complete authenticated response and
proves its anonymous differential before comparing the returned email.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from html.parser import HTMLParser
import json
import math
import re
import time
from typing import Any

from tree_sitter import Language, Node, Parser
import tree_sitter_javascript


MAX_AIRTABLE_IDENTITY_BYTES = 512 * 1024
_MAX_SCRIPTS = 64
_MAX_SCRIPT_BYTES = 256 * 1024
_MAX_AST_NODES = 128_000
_MAX_JSON_NODES = 32_768
_MAX_DEPTH = 128
_MAX_PARSE_SECONDS = 5.0
_SCRIPT_TYPES = frozenset({
    "", "module", "text/javascript", "application/javascript",
    "text/ecmascript", "application/ecmascript",
})
_INERT_CONTAINERS = frozenset({
    "template", "noscript", "svg", "math", "textarea", "title", "xmp", "iframe", "noembed",
})
_IDENTITY_ID = re.compile(r"[A-Za-z0-9_-]{1,128}\Z")
_CONFIRMATION_URL = re.compile(
    r"https://staging\.airtable\.com/auth/verifyEmail/(usr[A-Za-z0-9]{14})/([0-9a-f]{64})\Z"
)


@dataclass(frozen=True)
class AirtableHydrationIdentity:
    email: str = field(repr=False)
    is_email_verified: bool
    user_id: str = field(repr=False)


@dataclass(frozen=True)
class AirtableConfirmationBootstrap:
    user_id: str = field(repr=False)
    verification_token: str = field(repr=False)
    csrf_token: str = field(repr=False)
    endpoint: str


class _ExecutableScripts(HTMLParser):
    # HTMLParser otherwise tokenizes tags inside these browser text containers.
    # A fake </template> there must not release an outer inert context.
    CDATA_CONTENT_ELEMENTS = HTMLParser.CDATA_CONTENT_ELEMENTS + (
        "textarea", "title", "xmp", "iframe", "noembed", "noscript",
    )

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.scripts: list[str] = []
        self._inert: list[str] = []
        self._active = False
        self._executable = False
        self._parts: list[str] = []
        self._script_count = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag == "plaintext":
            raise ValueError("unsupported plaintext document")
        if tag in _INERT_CONTAINERS:
            self._inert.append(tag)
            if len(self._inert) > _MAX_DEPTH:
                raise ValueError("inert markup nesting too deep")
        if tag != "script":
            return
        self._script_count += 1
        if self._script_count > _MAX_SCRIPTS:
            raise ValueError("too many scripts")
        self._active = True
        self._parts = []
        names = [name for name, _ in attrs]
        if len(names) != len(set(names)):
            raise ValueError("ambiguous script attributes")
        attributes = dict(attrs)
        kind = (attributes.get("type") or "").strip().lower()
        language = (attributes.get("language") or "").strip().lower()
        self._executable = (
            not self._inert and "src" not in attributes and "nomodule" not in attributes
            and kind in _SCRIPT_TYPES
            and ("type" in attributes or language in {"", "javascript", "ecmascript"})
        )

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag == "script" or tag in _INERT_CONTAINERS:
            raise ValueError("ambiguous self-closing script context")
        super().handle_startendtag(tag, attrs)

    def handle_data(self, data: str) -> None:
        if self._active and self._executable:
            self._parts.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag == "script":
            if self._active and self._executable:
                script = "".join(self._parts)
                if len(script.encode("utf-8")) > _MAX_SCRIPT_BYTES:
                    raise ValueError("script too large")
                self.scripts.append(script)
            self._active = False
            self._parts = []
        if tag in self._inert:
            last = len(self._inert) - 1 - self._inert[::-1].index(tag)
            del self._inert[last:]


def _unique_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate hydration key")
        result[key] = value
    return result


def _reject_constant(_value: str) -> None:
    raise ValueError("non-JSON hydration constant")


def _literal_object(node: Node, source: bytes) -> dict[str, Any]:
    if node.type != "object":
        raise ValueError("hydration must be a literal object")
    value = json.loads(
        source[node.start_byte:node.end_byte], object_pairs_hook=_unique_pairs,
        parse_constant=_reject_constant,
    )
    if type(value) is not dict:
        raise ValueError("hydration must be an object")
    pending = [(value, 0)]
    visited = 0
    while pending:
        item, depth = pending.pop()
        visited += 1
        if visited > _MAX_JSON_NODES or depth > _MAX_DEPTH:
            raise ValueError("hydration object too large")
        if isinstance(item, float) and not math.isfinite(item):
            raise ValueError("non-finite hydration number")
        if isinstance(item, dict):
            pending.extend((child, depth + 1) for child in item.values())
        elif isinstance(item, list):
            pending.extend((child, depth + 1) for child in item)
    return value


def _window_property(node: Node | None, source: bytes) -> tuple[str, bool] | None:
    if node is None or node.type not in {"member_expression", "subscript_expression"}:
        return None
    owner = node.child_by_field_name("object")
    if owner is None or source[owner.start_byte:owner.end_byte] != b"window":
        return None
    key = node.child_by_field_name("property") or node.child_by_field_name("index")
    if key is None:
        return None
    raw = source[key.start_byte:key.end_byte]
    for name in ("initData", "resolveLiveappDataPromise"):
        encoded = name.encode()
        if raw in {encoded, b'"' + encoded + b'"', b"'" + encoded + b"'"}:
            return name, node.type == "member_expression" and raw == encoded
    return None


def _top_level(node: Node) -> bool:
    return bool(
        node.parent is not None and node.parent.type == "expression_statement"
        and node.parent.parent is not None and node.parent.parent.type == "program"
    )


def _literal_bootstraps(
    body: Any, *, require_payload: bool,
) -> tuple[dict[str, Any], dict[str, Any] | None] | None:
    """Read one initData assignment and at most one literal live-app payload."""

    if not isinstance(body, str) or not body or len(body) > MAX_AIRTABLE_IDENTITY_BYTES:
        return None
    deadline = time.monotonic() + _MAX_PARSE_SECONDS
    try:
        if len(body.encode("utf-8")) > MAX_AIRTABLE_IDENTITY_BYTES:
            return None
        html = _ExecutableScripts()
        html.feed(body)
        html.close()
        if html._active:
            return None
        initial: list[dict[str, Any]] = []
        payloads: list[dict[str, Any]] = []
        visited = 0
        for script in html.scripts:
            if time.monotonic() >= deadline:
                return None
            source = script.encode("utf-8")
            parser = Parser(Language(tree_sitter_javascript.language()))
            tree = parser.parse(
                lambda offset, _position: source[offset:offset + 65536],
                progress_callback=lambda _offset, _has_error: time.monotonic() >= deadline,
            )
            if tree is None or tree.root_node.has_error or time.monotonic() >= deadline:
                return None
            pending = [(tree.root_node, 0)]
            while pending:
                node, depth = pending.pop()
                visited += 1
                if visited > _MAX_AST_NODES or depth > _MAX_DEPTH or time.monotonic() >= deadline:
                    return None
                if node.type in {"assignment_expression", "augmented_assignment_expression"}:
                    target = _window_property(node.child_by_field_name("left"), source)
                    if target is not None and target[0] == "initData":
                        if not target[1] or not _top_level(node) or node.type != "assignment_expression":
                            return None
                        initial.append(_literal_object(node.child_by_field_name("right"), source))
                elif node.type == "call_expression":
                    target = _window_property(node.child_by_field_name("function"), source)
                    if target is not None and target[0] == "resolveLiveappDataPromise":
                        arguments = node.child_by_field_name("arguments")
                        values = [child for child in arguments.named_children if child.type != "comment"]
                        if not target[1] or not _top_level(node) or len(values) != 1:
                            return None
                        payloads.append(_literal_object(values[0], source))
                if len(initial) > 1 or len(payloads) > 1:
                    return None
                pending.extend((child, depth + 1) for child in reversed(node.named_children))
        if (len(initial) != 1 or require_payload and len(payloads) != 1
                or time.monotonic() >= deadline):
            return None
        return initial[0], payloads[0] if payloads else None
    except (ValueError, TypeError, RecursionError, UnicodeError):
        return None


def airtable_hydration_identity(body: Any) -> AirtableHydrationIdentity | None:
    """Select only the logged-in session's user from one literal bootstrap pair.

    Input, inline scripts, AST traversal, JSON shape and elapsed parse time are
    bounded. Script strings, comments, external scripts and inert markup never
    provide a bootstrap candidate. Ambiguity or unsupported syntax returns None.
    """

    found = _literal_bootstraps(body, require_payload=True)
    if found is None:
        return None
    init, payload = found
    try:
        session_id = init.get("sessionUserId")
        if (
            not isinstance(session_id, str) or _IDENTITY_ID.fullmatch(session_id) is None
            or payload.get("sessionUserId") != session_id
            or payload.get("isLoggedIn") is not True
            or payload.get("isPubliclyShared") is not False
            or type(payload.get("rawUsers")) is not dict
        ):
            return None
        user = payload["rawUsers"].get(session_id)
        if type(user) is not dict or user.get("id") != session_id:
            return None
        email, verified = user.get("email"), user.get("isEmailVerified")
        if (
            not isinstance(email, str) or not 3 <= len(email) <= 320
            or not email.isascii() or email.count("@") != 1
            or any(character.isspace() or ord(character) < 32 or ord(character) == 127 for character in email)
            or not all(email.split("@")) or type(verified) is not bool
        ):
            return None
        return AirtableHydrationIdentity(email=email, is_email_verified=verified, user_id=session_id)
    except (ValueError, TypeError, RecursionError, UnicodeError):
        return None


def airtable_confirmation_bootstrap(
    body: Any, *, expected_url: str,
) -> AirtableConfirmationBootstrap | None:
    """Bind a literal confirmation bootstrap to one exact owned mail URL.

    This reads data only. A caller must independently bind the returned user to
    the authenticated owned account and authorize any subsequent request.
    """

    match = _CONFIRMATION_URL.fullmatch(expected_url) if isinstance(expected_url, str) else None
    if match is None:
        return None
    found = _literal_bootstraps(body, require_payload=False)
    if found is None:
        return None
    init, _ = found
    user_id, token = match.groups()
    csrf = init.get("csrfToken")
    if (
        init.get("userId") != user_id or init.get("sessionUserId") != user_id
        or init.get("verificationToken") != token
        or init.get("baseUrl") != "https://staging.airtable.com"
        or init.get("verifyEmailAjaxEndpointUrl") != "/auth/verifyEmail"
        or not isinstance(csrf, str) or not 1 <= len(csrf) <= 512
        or not csrf.isascii() or any(not 33 <= ord(character) <= 126 for character in csrf)
    ):
        return None
    return AirtableConfirmationBootstrap(
        user_id=user_id, verification_token=token, csrf_token=csrf, endpoint="/auth/verifyEmail",
    )


__all__ = [
    "AirtableHydrationIdentity", "MAX_AIRTABLE_IDENTITY_BYTES",
    "airtable_hydration_identity", "AirtableConfirmationBootstrap",
    "airtable_confirmation_bootstrap",
]
