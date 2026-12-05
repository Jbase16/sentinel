"""Exact-session account evidence must match the two selected vault personas."""

from __future__ import annotations

import asyncio

import pytest

from core.behavior.native_account_binding import (
    NativeAccountBindingDenied,
    verify_native_persona_accounts,
)
from core.cortex.execution_policy import ExecutionPolicy, PolicyExecutor
from core.foundry.vault import ResearchPersona
from core.safety.proof_budget import ProofBudget


ORIGIN = "https://app.sentinel-lab.test:8443"
IDENTITY_URL = f"{ORIGIN}/settings"


def _persona(persona_id: str, email: str) -> ResearchPersona:
    return ResearchPersona(persona_id=persona_id, label=persona_id, email=email)


def _profile(email: str) -> str:
    return (
        '<form action="/settings/profile"></form>'
        f'<dl class="kv"><div><dt>Email</dt><dd>{email}</dd></div></dl>'
    )


def _executors(
    source_body: str, peer_body: str, *, statuses=(200, 200),
    identity_url=IDENTITY_URL,
):
    calls = []
    policy = ExecutionPolicy(
        "lab",
        scope_filter=lambda url: url == identity_url,
        budget=ProofBudget(max_total_requests=2, max_requests_per_endpoint=2),
    )

    def make_send(session_id: str, status: int, body: str):
        async def raw_send(method, url, request_body, **kwargs):
            calls.append((session_id, method, url, request_body, kwargs))
            return status, body
        return raw_send

    source = PolicyExecutor(make_send("source-session", statuses[0], source_body), policy)
    peer = PolicyExecutor(make_send("peer-session", statuses[1], peer_body), policy)
    return source, peer, calls, policy.budget


def _verify(
    source_body, peer_body, *, statuses=(200, 200), identity_url=IDENTITY_URL,
    response_format="val_settings_html", email_pointer=None,
):
    source, peer, calls, budget = _executors(
        source_body, peer_body, statuses=statuses, identity_url=identity_url,
    )
    async def run():
        return await verify_native_persona_accounts(
            target_origin=ORIGIN,
            identity_url=identity_url,
            source_persona=_persona("source", "alice@sentinel-lab.test"),
            peer_persona=_persona("peer", "bob@sentinel-lab.test"),
            source_executor=source,
            peer_executor=peer,
            response_format=response_format,
            email_pointer=email_pointer,
        )
    return run, calls, budget


def test_matching_val_account_profiles_use_shared_policy_budget():
    run, calls, budget = _verify(
        _profile("alice@sentinel-lab.test"),
        _profile("bob@sentinel-lab.test"),
    )
    binding = asyncio.run(run())
    assert (binding.source_persona_id, binding.peer_persona_id) == ("source", "peer")
    assert binding.source_identity_body_hash.startswith("sha256:")
    assert binding.peer_identity_body_hash.startswith("sha256:")
    assert [item[0] for item in calls] == ["source-session", "peer-session"]
    assert all(item[1:4] == ("GET", IDENTITY_URL, None) for item in calls)
    assert budget.snapshot()["total_requests"] == 2
    assert "sentinel-lab" not in repr(binding)


@pytest.mark.parametrize(
    ("source_body", "peer_body", "statuses", "expected_calls"),
    [
        (_profile("bob@sentinel-lab.test"), _profile("bob@sentinel-lab.test"), (200, 200), 1),
        (_profile("alice@sentinel-lab.test"), _profile("alice@sentinel-lab.test"), (200, 200), 2),
        ("<html>login</html>", _profile("bob@sentinel-lab.test"), (200, 200), 1),
        (_profile("alice@sentinel-lab.test"), _profile("bob@sentinel-lab.test"), (303, 200), 1),
        (_profile("alice@sentinel-lab.test") * 2, _profile("bob@sentinel-lab.test"), (200, 200), 1),
    ],
)
def test_wrong_missing_redirected_or_ambiguous_account_refused(
    source_body, peer_body, statuses, expected_calls,
):
    run, calls, budget = _verify(source_body, peer_body, statuses=statuses)
    with pytest.raises(NativeAccountBindingDenied):
        asyncio.run(run())
    assert len(calls) == expected_calls
    assert budget.snapshot()["total_requests"] == expected_calls


def test_identity_url_must_be_same_origin_and_in_policy_scope():
    run, calls, _budget = _verify(
        _profile("alice@sentinel-lab.test"),
        _profile("bob@sentinel-lab.test"),
        identity_url="https://other.example.test/settings",
    )
    with pytest.raises(NativeAccountBindingDenied, match="context_invalid"):
        asyncio.run(run())
    assert calls == []

    source, peer, calls, _budget = _executors(
        _profile("alice@sentinel-lab.test"),
        _profile("bob@sentinel-lab.test"),
    )
    source.policy.scope_filter = lambda _url: False
    with pytest.raises(NativeAccountBindingDenied, match="policy_denied"):
        asyncio.run(verify_native_persona_accounts(
            target_origin=ORIGIN,
            identity_url=IDENTITY_URL,
            source_persona=_persona("source", "alice@sentinel-lab.test"),
            peer_persona=_persona("peer", "bob@sentinel-lab.test"),
            source_executor=source,
            peer_executor=peer,
        ))
    assert calls == []

    run, calls, _budget = _verify(
        _profile("alice@sentinel-lab.test"),
        _profile("bob@sentinel-lab.test"),
        identity_url=f"{ORIGIN}/other",
    )
    with pytest.raises(NativeAccountBindingDenied, match="context_invalid"):
        asyncio.run(run())
    assert calls == []


def test_native_status_zero_without_new_policy_skip_is_unavailable():
    source, peer, calls, budget = _executors(
        "", _profile("bob@sentinel-lab.test"), statuses=(0, 200),
    )
    source.skipped.append({"reason": "earlier_unrelated_refusal"})
    with pytest.raises(NativeAccountBindingDenied, match="identity_unavailable"):
        asyncio.run(verify_native_persona_accounts(
            target_origin=ORIGIN,
            identity_url=IDENTITY_URL,
            source_persona=_persona("source", "alice@sentinel-lab.test"),
            peer_persona=_persona("peer", "bob@sentinel-lab.test"),
            source_executor=source,
            peer_executor=peer,
        ))
    assert len(calls) == 1
    assert budget.snapshot()["total_requests"] == 1


def test_reviewed_json_identity_endpoint_binds_two_distinct_accounts():
    url = f"{ORIGIN}/api/account/me"
    run, calls, budget = _verify(
        '{"account":{"email":"alice@sentinel-lab.test"}}',
        '{"account":{"email":"bob@sentinel-lab.test"}}',
        identity_url=url, response_format="json_email",
        email_pointer="/account/email",
    )
    binding = asyncio.run(run())
    assert binding.identity_url == url
    assert [item[0] for item in calls] == ["source-session", "peer-session"]
    assert budget.snapshot()["total_requests"] == 2


@pytest.mark.parametrize("anonymous_status", [401, 403, 200])
def test_provisioned_h1_identity_requires_anonymous_denial_for_both_accounts(
    anonymous_status,
):
    url = ORIGIN + "/api/account/me"
    calls = []
    policy = ExecutionPolicy(
        "bounty_safe", scope_filter=lambda value: value == url,
        budget=ProofBudget(max_total_requests=4, max_requests_per_endpoint=4),
    )

    def sender(persona_id: str, email: str):
        async def send(method, request_url, body, **kwargs):
            assert (method, request_url, body) == ("GET", url, None)
            assert kwargs["provisioned_identity_verification"] is True
            anonymous = kwargs.get("omit_credentials") is True
            calls.append((persona_id, anonymous))
            return (
                anonymous_status if anonymous else 200,
                "denied" if anonymous else '{"account":{"email":"' + email + '"}}',
            )
        return send

    source = PolicyExecutor(sender("owner", "alice@sentinel-lab.test"), policy)
    peer = PolicyExecutor(sender("member", "bob@sentinel-lab.test"), policy)

    async def exercise():
        return await verify_native_persona_accounts(
            target_origin=ORIGIN, identity_url=url,
            source_persona=_persona("owner", "alice@sentinel-lab.test"),
            peer_persona=_persona("member", "bob@sentinel-lab.test"),
            source_executor=source, peer_executor=peer,
            response_format="json_email", email_pointer="/account/email",
            require_anonymous_denial=True,
        )

    if anonymous_status == 200:
        with pytest.raises(NativeAccountBindingDenied, match="public_or_unproven"):
            asyncio.run(exercise())
        assert calls == [("owner", True)]
    else:
        assert asyncio.run(exercise()).peer_persona_id == "member"
        assert calls == [
            ("owner", True), ("owner", False),
            ("member", True), ("member", False),
        ]


@pytest.mark.parametrize("source_body", [
    '{"account":{"email":"bob@sentinel-lab.test"}}',
    '{"account":{"email":"alice@sentinel-lab.test","email":"alice@sentinel-lab.test"}}',
    '{"account":{"mail":"alice@sentinel-lab.test"}}',
    '{"account":{"email":["alice@sentinel-lab.test"]}}',
    '<html>login</html>',
])
def test_json_identity_wrong_ambiguous_or_missing_email_refuses(source_body):
    run, calls, _budget = _verify(
        source_body,
        '{"account":{"email":"bob@sentinel-lab.test"}}',
        identity_url=f"{ORIGIN}/api/account/me",
        response_format="json_email", email_pointer="/account/email",
    )
    with pytest.raises(NativeAccountBindingDenied, match="identity_mismatch"):
        asyncio.run(run())
    assert len(calls) == 1


def test_json_identity_requires_reviewed_pointer_and_query_free_same_origin_url():
    for identity_url, pointer in (
        (f"{ORIGIN}/api/account/me", None),
        (f"{ORIGIN}/api/account/me?as=other", "/account/email"),
        (f"{ORIGIN}/api/%61ccount/me", "/account/email"),
        ("https://other.example.test/api/account/me", "/account/email"),
    ):
        run, calls, _budget = _verify(
            '{"account":{"email":"alice@sentinel-lab.test"}}',
            '{"account":{"email":"bob@sentinel-lab.test"}}',
            identity_url=identity_url, response_format="json_email",
            email_pointer=pointer,
        )
        with pytest.raises(NativeAccountBindingDenied, match="context_invalid"):
            asyncio.run(run())
        assert calls == []
