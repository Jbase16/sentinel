"""The Airtable anonymous control is a single credential-free bounded GET."""

from dataclasses import replace

import httpx
import pytest

from core.foundry import h1_airtable_anonymous as control


def expected_control():
    return control.AirtableAnonymousControl(
        status=301, location=control.AIRTABLE_ANONYMOUS_REDIRECT,
        content_type="text/plain", body_bytes=len(control.AIRTABLE_ANONYMOUS_BODY),
        body_sha256=control.AIRTABLE_ANONYMOUS_BODY_SHA256, body_truncated=False,
    )


@pytest.mark.asyncio
async def test_control_uses_exact_clean_request_and_does_not_follow(monkeypatch):
    requests = []
    authorized = []

    def respond(request):
        requests.append(request)
        assert authorized == [True]
        return httpx.Response(301, headers={
            "location": control.AIRTABLE_ANONYMOUS_REDIRECT,
            "content-type": "text/plain; charset=utf-8",
        }, stream=httpx.ByteStream(control.AIRTABLE_ANONYMOUS_BODY))

    original = httpx.AsyncClient
    def client(**kwargs):
        assert kwargs == {"trust_env": False, "timeout": 20.0, "follow_redirects": False}
        return original(**kwargs, transport=httpx.MockTransport(respond),
            cookies={"session": "must-not-send"}, auth=("must-not", "send"),
            headers={"Authorization": "must-not-send", "X-Inherited": "must-not-send"})
    monkeypatch.setattr(control.httpx, "AsyncClient", client)
    result = await control.fetch_airtable_anonymous_control(
        researcher_username="owned_researcher", authorize_request=lambda: authorized.append(True),
    )
    assert result == expected_control()
    assert result.is_expected()
    assert len(requests) == 1
    assert str(requests[0].url) == control.AIRTABLE_IDENTITY_URL
    assert requests[0].method == "GET"
    assert dict(requests[0].headers) == {
        "host": "staging.airtable.com", "x-hackerone-research": "owned_researcher",
    }
    assert result.normalized()["transport"] == "credential_free_httpx"


@pytest.mark.parametrize("change", [
    {"status": 0}, {"status": 401}, {"status": 302}, {"status": 200},
    {"location": "https://staging.airtable.com/login"}, {"location": None},
    {"content_type": "application/json"}, {"body_truncated": True},
    {"body_bytes": 0}, {"body_sha256": "a" * 64},
])
def test_expected_control_rejects_other_responses(change):
    assert not replace(expected_control(), **change).is_expected()


@pytest.mark.asyncio
@pytest.mark.parametrize("body,headers,truncated", [
    (b"x" * 1024, {}, False), (b"x" * 1025, {}, True),
    (b"", [("location", control.AIRTABLE_ANONYMOUS_REDIRECT), ("location", control.AIRTABLE_ANONYMOUS_REDIRECT)], False),
])
async def test_control_bounds_stream_and_refuses_ambiguous_location(monkeypatch, body, headers, truncated):
    original = httpx.AsyncClient
    requests = []
    def respond(request):
        requests.append(request)
        return httpx.Response(301, headers=headers, stream=httpx.ByteStream(body))
    monkeypatch.setattr(control.httpx, "AsyncClient", lambda **kwargs:
        original(**kwargs, transport=httpx.MockTransport(respond)))
    result = await control.fetch_airtable_anonymous_control(
        researcher_username="owned_researcher", authorize_request=lambda: None,
    )
    assert len(requests) == 1 and result.body_bytes <= 1024
    assert result.body_truncated is truncated
    assert result.location is None
    assert not result.is_expected()


@pytest.mark.asyncio
async def test_control_refuses_expired_authority_before_send(monkeypatch):
    original = httpx.AsyncClient
    calls = []
    monkeypatch.setattr(control.httpx, "AsyncClient", lambda **kwargs:
        original(**kwargs, transport=httpx.MockTransport(lambda req: calls.append(req))))
    def deny():
        raise ValueError("expired")
    with pytest.raises(ValueError, match="expired"):
        await control.fetch_airtable_anonymous_control(
            researcher_username="owned_researcher", authorize_request=deny,
        )
    assert calls == []


@pytest.mark.asyncio
@pytest.mark.parametrize("encoding", ["gzip", "br", "deflate", "identity, gzip"])
async def test_control_rejects_encoded_body_before_reading(monkeypatch, encoding):
    original = httpx.AsyncClient
    class Unreadable(httpx.AsyncByteStream):
        async def __aiter__(self):
            raise AssertionError("encoded body must not be read or decompressed")
            yield b""
    monkeypatch.setattr(control.httpx, "AsyncClient", lambda **kwargs:
        original(**kwargs, transport=httpx.MockTransport(lambda request:
            httpx.Response(301, headers={"content-encoding": encoding}, stream=Unreadable()))))
    with pytest.raises(ValueError, match="encoding_unsupported"):
        await control.fetch_airtable_anonymous_control(
            researcher_username="owned_researcher", authorize_request=lambda: None,
        )
