"""Classify HackerOne program rules that need a header on each request."""

from __future__ import annotations

import re
from urllib.parse import urlsplit


_HEADER = re.compile(r"\bX-[A-Za-z][A-Za-z0-9-]{1,63}\b", re.I)
_REQUEST = re.compile(r"\b(?:requests?|traffic)\b", re.I)
_REQUIRED = re.compile(r"\b(?:must|require[ds]?|mandatory|use|include|add|send|attach)\b", re.I)
_ALL = re.compile(r"\b(?:all|every|each)\b", re.I)
_ADVISORY = re.compile(r"\b(?:should|recommend(?:ed)?|may|suggest(?:ed)?)\b", re.I)
_PRODUCTION_ONLY = re.compile(r"(?<!non-)\b(?:production|prod)\b", re.I)
_NONPROD_HOST_LABELS = frozenset({
    "uat", "nonprod", "staging", "stage", "sandbox", "dev", "development",
})


def required_per_request_header(
    policy: str, *, target_url: str | None = None,
) -> str | None:
    """Return a policy-mandated request header, leaving advice as advice.

    A native WKWebView can set a header on its initial load, but cannot
    guarantee it on subsequent form submissions and page-initiated traffic.
    Callers use this result to refuse that transport before target traffic.
    """

    if not isinstance(policy, str):
        raise ValueError("HackerOne program policy is unavailable")
    host_labels: set[str] = set()
    if target_url is not None:
        if not isinstance(target_url, str):
            raise ValueError("HackerOne target URL is invalid")
        try:
            parts = urlsplit(target_url)
            if parts.scheme != "https" or not parts.hostname:
                raise ValueError("HackerOne target URL is invalid")
            host_labels = set(re.split(r"[^a-z0-9]+", parts.hostname.casefold()))
        except ValueError as exc:
            raise ValueError("HackerOne target URL is invalid") from exc
    for clause in re.split(r"[.\n;]+", policy):
        header = _HEADER.search(clause)
        if header is None or _REQUEST.search(clause) is None:
            continue
        if _REQUIRED.search(clause) is None and _ALL.search(clause) is None:
            continue
        if _ADVISORY.search(clause) is not None and _ALL.search(clause) is None:
            if re.search(r"\b(?:must|require[ds]?|mandatory)\b", clause, re.I) is None:
                continue
        if (
            _PRODUCTION_ONLY.search(clause) is not None
            and host_labels.intersection(_NONPROD_HOST_LABELS)
        ):
            continue
        return header.group(0)
    return None


__all__ = ["required_per_request_header"]
