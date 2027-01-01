"""Exact Airtable identity reads for already owned native research sessions.

The anonymous control remains a credential-free HTTPX response with its actual
301 status. The authenticated response remains bounded native-cookie HTML.
Neither transport follows redirects or exports browser credentials.
"""
from __future__ import annotations

from typing import Any, Callable

from core.foundry.h1_airtable_anonymous import (
    AIRTABLE_ANONYMOUS_BODY, AIRTABLE_ANONYMOUS_BODY_SHA256,
    AIRTABLE_ANONYMOUS_REDIRECT, AIRTABLE_IDENTITY_URL,
    AirtableAnonymousControl, airtable_anonymous_headers,
    fetch_airtable_anonymous_control,
)
from core.foundry.h1_airtable_identity import MAX_AIRTABLE_IDENTITY_BYTES, airtable_hydration_identity
from core.wraith.bola_replay import ReplayRequest


AIRTABLE_RESEARCH_IDENTITY_FORMAT = "airtable_hydration_cookie"
AIRTABLE_RESEARCH_EMAIL_POINTER = "/resolveLiveappDataPromise/rawUsers/{sessionUserId}/email"
AIRTABLE_RESEARCH_ORIGIN = "https://staging.airtable.com"


def airtable_research_identity_context(*, origin: str, identity_url: str, handle: str | None) -> bool:
    return (origin == AIRTABLE_RESEARCH_ORIGIN and identity_url == AIRTABLE_IDENTITY_URL
            and handle == "airtable")


def expected_airtable_control(status: Any, body: Any) -> bool:
    expected = AirtableAnonymousControl(
        status=301, location=AIRTABLE_ANONYMOUS_REDIRECT, content_type="text/plain",
        body_bytes=len(AIRTABLE_ANONYMOUS_BODY), body_sha256=AIRTABLE_ANONYMOUS_BODY_SHA256,
        body_truncated=False,
    ).normalized()
    return (type(status) is int and status == 301 and type(body) is dict
            and body == expected
            and all(type(body[key]) is type(value) for key, value in expected.items()))


def verified_airtable_email(body: str) -> str | None:
    identity = airtable_hydration_identity(body)
    return identity.email if identity is not None and identity.is_email_verified else None


async def read_airtable_research_identity(
    *, transport: Any, persona_id: str, session_id: str,
    identity_url: str, researcher_username: str, omit_credentials: bool,
    authorize_request: Callable[[], None],
) -> tuple[int, Any]:
    if (identity_url != AIRTABLE_IDENTITY_URL or type(omit_credentials) is not bool
            or not callable(authorize_request)):
        raise ValueError("airtable_research_identity_context_invalid")
    headers = airtable_anonymous_headers(researcher_username)
    authorize_request()
    if omit_credentials:
        control = await fetch_airtable_anonymous_control(
            researcher_username=researcher_username, authorize_request=authorize_request,
        )
        authorize_request()
        if not control.is_expected():
            raise ValueError("airtable_research_anonymous_control_changed")
        return control.status, control.normalized()
    observed = await transport.send_bound(
        persona_id, session_id,
        ReplayRequest(method="GET", url=identity_url, headers=headers, body=None,
            max_response_chars=MAX_AIRTABLE_IDENTITY_BYTES, redirect_mode="manual"),
        provisioned_identity_verification=True,
    )
    authorize_request()
    response = observed.response
    mime = next((value for key, value in response.headers.items()
        if key.casefold() == "content-type"), "").split(";", 1)[0].strip().lower()
    if (observed.persona != persona_id or observed.session_id != session_id
            or observed.auth_mode != "provisioned_cookie_only" or response.status != 200
            or response.body_truncated or type(response.body) is not str
            or len(response.body.encode("utf-8")) > MAX_AIRTABLE_IDENTITY_BYTES
            or mime != "text/html"):
        raise ValueError("airtable_research_native_identity_invalid")
    return response.status, response.body
