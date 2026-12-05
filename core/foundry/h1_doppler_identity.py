"""Extract Doppler's own-user email from a bounded signed-in page response."""

from __future__ import annotations

import json
import re
from html.parser import HTMLParser
from typing import Any


_ASSIGNMENT = re.compile(r"\b(?:window\.)?DOPPLER_CONFIG\s*=\s*")


class _InlineScripts(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._in_script = False
        self._inline = False
        self._parts: list[str] = []
        self.scripts: list[str] = []

    def handle_starttag(
        self, tag: str, attrs: list[tuple[str, str | None]],
    ) -> None:
        if tag == "script":
            self._in_script = True
            self._inline = not any(name == "src" for name, _ in attrs)
            self._parts = []

    def handle_data(self, data: str) -> None:
        if self._in_script and self._inline:
            self._parts.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag == "script":
            if self._in_script and self._inline:
                self.scripts.append("".join(self._parts))
            self._in_script = False
            self._inline = False
            self._parts = []


def doppler_hydration_email(body: Any) -> str | None:
    """Return one literal config email; reject ambiguous or malformed HTML."""

    if not isinstance(body, str) or not body or len(body) > 32768:
        return None
    parser = _InlineScripts()
    try:
        parser.feed(body)
        parser.close()
    except ValueError:
        return None
    if len(parser.scripts) > 32:
        return None

    def unique_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate Doppler config key")
            result[key] = value
        return result

    decoder = json.JSONDecoder(object_pairs_hook=unique_pairs)
    assignments: list[dict[str, Any]] = []
    for script in parser.scripts[:32]:
        for match in _ASSIGNMENT.finditer(script):
            try:
                value, _ = decoder.raw_decode(script[match.end():].lstrip())
            except (TypeError, ValueError):
                return None
            if not isinstance(value, dict):
                return None
            assignments.append(value)
            if len(assignments) > 1:
                return None
    if len(assignments) != 1:
        return None
    context = assignments[0].get("hydrationContext")
    user = context.get("user") if isinstance(context, dict) else None
    email = user.get("email") if isinstance(user, dict) else None
    return (
        email if isinstance(email, str)
        and 3 <= len(email) <= 320
        and email == email.strip()
        and "@" in email
        and not any(ord(character) < 32 or ord(character) == 127
                    for character in email)
        else None
    )
