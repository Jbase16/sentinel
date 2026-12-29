"""One credential-free, bounded Airtable identity control; never follow it."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
import hashlib
import re
from typing import Callable

import httpx


AIRTABLE_IDENTITY_URL = "https://staging.airtable.com/"
AIRTABLE_ANONYMOUS_REDIRECT = "https://www.staging.airtable.com/"
AIRTABLE_ANONYMOUS_TRANSPORT = "credential_free_httpx"
AIRTABLE_ANONYMOUS_BODY = b"Moved Permanently. Redirecting to https://www.staging.airtable.com/"
AIRTABLE_ANONYMOUS_BODY_SHA256 = hashlib.sha256(AIRTABLE_ANONYMOUS_BODY).hexdigest()
_BODY_LIMIT = 1024


@dataclass(frozen=True)
class AirtableAnonymousControl:
    status: int
    location: str | None
    content_type: str | None
    body_bytes: int
    body_sha256: str
    body_truncated: bool

    def normalized(self) -> dict[str, object]:
        return {
            "transport": AIRTABLE_ANONYMOUS_TRANSPORT,
            "status": self.status, "location": self.location,
            "content_type": self.content_type,
            "body_bytes": self.body_bytes, "body_sha256": self.body_sha256,
            "body_truncated": self.body_truncated,
        }

    def is_expected(self) -> bool:
        return (
            self.status == 301 and self.location == AIRTABLE_ANONYMOUS_REDIRECT
            and self.content_type == "text/plain"
            and self.body_bytes == len(AIRTABLE_ANONYMOUS_BODY) and not self.body_truncated
            and self.body_sha256 == AIRTABLE_ANONYMOUS_BODY_SHA256
        )


def airtable_anonymous_headers(researcher_username: str) -> dict[str, str]:
    if (not isinstance(researcher_username, str)
            or re.fullmatch(r"[A-Za-z0-9_-]{1,64}", researcher_username) is None):
        raise ValueError("h1_airtable_anonymous_researcher_invalid")
    return {"X-HackerOne-Research": researcher_username}


async def fetch_airtable_anonymous_control(
    *, researcher_username: str, authorize_request: Callable[[], None],
) -> AirtableAnonymousControl:
    """Issue exactly one fresh request, with no cookie jar or inherited auth."""

    if not callable(authorize_request):
        raise ValueError("h1_airtable_anonymous_authorizer_invalid")
    request = httpx.Request("GET", AIRTABLE_IDENTITY_URL,
                            headers=airtable_anonymous_headers(researcher_username))
    async with asyncio.timeout(20.0):
        async with httpx.AsyncClient(
            trust_env=False, timeout=20.0, follow_redirects=False,
        ) as client:
            authorize_request()
            response = await client.send(request, auth=None, follow_redirects=False, stream=True)
            try:
                encodings = response.headers.get_list("content-encoding")
                if encodings and (len(encodings) != 1 or encodings[0].strip().lower() != "identity"):
                    raise ValueError("h1_airtable_anonymous_encoding_unsupported")
                body = bytearray()
                truncated = False
                async for chunk in response.aiter_raw(chunk_size=_BODY_LIMIT + 1):
                    remaining = _BODY_LIMIT - len(body)
                    body.extend(chunk[:remaining])
                    if len(chunk) > remaining:
                        truncated = True
                        break
                locations = response.headers.get_list("location")
                content_types = response.headers.get_list("content-type")
                return AirtableAnonymousControl(
                    status=response.status_code,
                    location=locations[0] if len(locations) == 1 else None,
                    content_type=(content_types[0].split(";", 1)[0].strip().lower()
                                  if len(content_types) == 1 else None),
                    body_bytes=len(body), body_sha256=hashlib.sha256(body).hexdigest(),
                    body_truncated=truncated,
                )
            finally:
                await response.aclose()


__all__ = [
    "AIRTABLE_IDENTITY_URL", "AIRTABLE_ANONYMOUS_REDIRECT", "AIRTABLE_ANONYMOUS_TRANSPORT",
    "AIRTABLE_ANONYMOUS_BODY", "AIRTABLE_ANONYMOUS_BODY_SHA256",
    "AirtableAnonymousControl", "airtable_anonymous_headers", "fetch_airtable_anonymous_control",
]
