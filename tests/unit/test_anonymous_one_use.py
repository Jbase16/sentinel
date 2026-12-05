"""Transport-free S26 bearer-artifact evaluation and redaction."""

from __future__ import annotations

import dataclasses
import json

import pytest

from core.behavior.anonymous_one_use import (
    AnonymousOneUseProfile,
    AnonymousPhaseExchange,
    AnonymousProducedArtifact,
    DecodedEffect,
    evaluate_anonymous_one_use,
)
from core.behavior.normalize import stable_hash


ORIGIN = "https://share.lab.test"
ARTIFACT_A = "owned-artifact-a-opaque"
ARTIFACT_B = "owned-artifact-b-opaque"
TOKEN_A = "a" * 64
TOKEN_B = "b" * 64
WRONG_TOKEN = "x" * 64
CLEANUP_A = "c" * 64
CLEANUP_B = "d" * 64
CANARY_A = b"synthetic-owned-canary-A"
CANARY_B = b"synthetic-owned-canary-B"


def _json(value: dict[str, object]) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def _exchange(
    phase: str, at: float, artifact_id: str, token: str,
    status: int, response: dict[str, object],
    *, method: str = "POST", url: str | None = None,
) -> AnonymousPhaseExchange:
    path = (
        "/api/public-one-use"
        if phase.startswith("create_") else
        f"/api/public-one-use/{artifact_id}/"
        + ("retire" if phase.startswith("terminal_") else "reveal")
    )
    if phase == "create_a":
        request = {"content": CANARY_A.decode(), "maxUses": 1}
    elif phase == "create_b":
        request = {"content": CANARY_B.decode(), "maxUses": 1}
    else:
        request = {"token": token}
    return AnonymousPhaseExchange(
        phase=phase, method=method, url=url or ORIGIN + path,
        request_artifact_id=artifact_id,
        request_token=token, request_body=_json(request),
        response_status=status, response_body=_json(response),
        transport_state="target_response", observed_at_epoch=at,
    )


def _fixture(
    vulnerable: bool, *, terminal_mode: str = "explicit_delete",
) -> tuple[
    AnonymousOneUseProfile, AnonymousProducedArtifact,
    AnonymousProducedArtifact, list[AnonymousPhaseExchange],
]:
    profile = AnonymousOneUseProfile(
        target_origin=ORIGIN,
        run_ref=stable_hash("anonymous_one_use_run", "s26-fixture"),
        reviewed_profile_ref=stable_hash(
            "anonymous_one_use_profile", "s26-fixture",
        ),
        create_method="POST", create_url=ORIGIN + "/api/public-one-use",
        read_method="POST", terminal_mode=terminal_mode,
        terminal_method="POST" if terminal_mode == "explicit_delete" else None,
        create_success_statuses=(201,),
    )
    created_a = AnonymousProducedArtifact(
        creation=_exchange(
            "create_a", 1, "", "", 201,
            {"artifactId": ARTIFACT_A, "readToken": TOKEN_A,
             "cleanupToken": CLEANUP_A, "maxUses": 1},
        ),
        artifact_id=ARTIFACT_A, bearer_token=TOKEN_A,
        owned_canary=CANARY_A, declared_max_views=1,
        expires_at_epoch=20,
    )
    created_b = AnonymousProducedArtifact(
        creation=_exchange(
            "create_b", 2, "", "", 201,
            {"artifactId": ARTIFACT_B, "readToken": TOKEN_B,
             "cleanupToken": CLEANUP_B, "maxUses": 1},
        ),
        artifact_id=ARTIFACT_B, bearer_token=TOKEN_B,
        owned_canary=CANARY_B, declared_max_views=1,
        expires_at_epoch=20,
    )
    phases = [
        _exchange("wrong_token_b", 3, ARTIFACT_B, WRONG_TOKEN, 403,
                  {"error": "wrong_token"}),
        _exchange("wrong_artifact_b", 4, ARTIFACT_B, TOKEN_A, 403,
                  {"error": "wrong_artifact"}),
        _exchange("control_b", 5, ARTIFACT_B, TOKEN_B, 200,
                  {"content": CANARY_B.decode()}),
        _exchange("first_use_a", 6, ARTIFACT_A, TOKEN_A, 200,
                  {"content": CANARY_A.decode()}),
        _exchange(
            "replay_a", 7, ARTIFACT_A, TOKEN_A, 200 if vulnerable else 403,
            {"content": CANARY_A.decode()} if vulnerable else
            {"error": "already_used"},
        ),
    ]
    if terminal_mode == "explicit_delete":
        phases.extend([
            _exchange("terminal_a", 8, ARTIFACT_A, CLEANUP_A, 200,
                      {"retired": True}),
            _exchange("terminal_b", 9, ARTIFACT_B, CLEANUP_B, 200,
                      {"retired": True}),
        ])
    if terminal_mode != "none":
        start = 21 if terminal_mode == "observed_expiry" else 10
        phases.extend([
            _exchange("post_terminal_a", start, ARTIFACT_A, TOKEN_A, 404,
                      {"error": "not_found"}),
            _exchange("post_terminal_b", start + 1, ARTIFACT_B, TOKEN_B, 404,
                      {"error": "not_found"}),
        ])
    return profile, created_a, created_b, phases


def _parse_strict(raw: bytes) -> dict[str, object] | None:
    def unique(pairs: list[tuple[str, object]]) -> dict[str, object]:
        result: dict[str, object] = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate JSON key")
            result[key] = value
        return result

    try:
        parsed = json.loads(raw, object_pairs_hook=unique)
    except (UnicodeDecodeError, ValueError):
        return None
    return parsed if type(parsed) is dict else None


def _verify_producer(artifact: AnonymousProducedArtifact) -> bool:
    body = _parse_strict(artifact.creation.response_body)
    request = _parse_strict(artifact.creation.request_body)
    return bool(
        body is not None and request is not None
        and body.get("artifactId") == artifact.artifact_id
        and body.get("readToken") == artifact.bearer_token
        and type(body.get("maxUses")) is int
        and body["maxUses"] == artifact.declared_max_views
        and request.get("content") == artifact.owned_canary.decode()
        and type(request.get("maxUses")) is int
        and request["maxUses"] == artifact.declared_max_views
    )


def _verify_request(exchange: AnonymousPhaseExchange) -> bool:
    request = _parse_strict(exchange.request_body)
    if request is None:
        return False
    if exchange.phase.startswith("create_"):
        return bool(
            exchange.url == ORIGIN + "/api/public-one-use"
            and exchange.request_artifact_id == ""
            and exchange.request_token == ""
        )
    action = "retire" if exchange.phase.startswith("terminal_") else "reveal"
    return bool(
        exchange.url == (
            ORIGIN + f"/api/public-one-use/{exchange.request_artifact_id}/{action}"
        )
        and request == {"token": exchange.request_token}
    )


def _decode(exchange: AnonymousPhaseExchange) -> DecodedEffect:
    body = _parse_strict(exchange.response_body)
    if body is None:
        return DecodedEffect.unknown()
    if exchange.response_status == 200 and type(body.get("content")) is str:
        return DecodedEffect.from_content(body["content"].encode())
    if exchange.response_status in {403, 404, 410} and body.get("error") in {
        "wrong_token", "wrong_artifact", "already_used", "not_found",
    }:
        return DecodedEffect.no_effect()
    return DecodedEffect.unknown()


def _terminal_verifier(
    artifact: AnonymousProducedArtifact,
    terminal: AnonymousPhaseExchange | None,
    post: AnonymousPhaseExchange,
    *,
    independently_absent: frozenset[str] = frozenset({ARTIFACT_A, ARTIFACT_B}),
) -> bool:
    """Fixture's independent state observation plus exact retire binding."""

    if artifact.artifact_id not in independently_absent:
        return False
    if terminal is None:
        return (
            artifact.expires_at_epoch is not None
            and post.observed_at_epoch >= artifact.expires_at_epoch
        )
    creation = _parse_strict(artifact.creation.response_body)
    return bool(
        creation is not None
        and terminal.url == (
            ORIGIN + f"/api/public-one-use/{artifact.artifact_id}/retire"
        )
        and terminal.request_token == creation.get("cleanupToken")
        and _parse_strict(terminal.response_body) == {"retired": True}
    )


def _evaluate(
    vulnerable: bool, *, terminal_mode: str = "explicit_delete",
    mutate=None, verify_producer=_verify_producer,
    verify_terminal_state=_terminal_verifier,
):
    profile, created_a, created_b, phases = _fixture(
        vulnerable, terminal_mode=terminal_mode,
    )
    if mutate is not None:
        profile, created_a, created_b, phases = mutate(
            profile, created_a, created_b, phases,
        )
    return evaluate_anonymous_one_use(
        profile, created_a, created_b, phases,
        decode_effect=_decode, verify_producer=verify_producer,
        verify_request=_verify_request,
        verify_terminal_state=verify_terminal_state,
    )


@pytest.mark.parametrize("vulnerable,verdict", [
    (False, "secure_one_use_honored"),
    (True, "vulnerable_one_use_replay_effect"),
])
def test_secure_and_vulnerable_val_shaped_twins(vulnerable, verdict):
    result = _evaluate(vulnerable)
    assert result.verdict == verdict
    assert result.producers_bound
    assert result.requests_bound
    assert result.wrong_token_no_effect and result.wrong_artifact_no_effect
    assert result.control_b_valid and result.first_use_valid
    assert result.replay_effect_observed is vulnerable
    assert result.replay_no_effect is not vulnerable
    assert result.cleanup_verified
    assert not result.finding_authority and not result.promotion_authority


@pytest.mark.parametrize("phase,body", [
    ("wrong_token_b", {"content": CANARY_A.decode()}),
    ("wrong_artifact_b", {"content": CANARY_B.decode()}),
    ("control_b", {"content": CANARY_A.decode()}),
    ("first_use_a", {"content": CANARY_B.decode()}),
    ("replay_a", {"content": CANARY_B.decode()}),
])
def test_wrong_token_artifact_or_unowned_effect_is_inconclusive(phase, body):
    def mutate(profile, a, b, phases):
        index = next(i for i, item in enumerate(phases) if item.phase == phase)
        phases[index] = dataclasses.replace(
            phases[index], response_status=200, response_body=_json(body),
        )
        return profile, a, b, phases

    result = _evaluate(True, mutate=mutate)
    assert result.verdict == "inconclusive"
    assert result.reason_codes


def test_exact_replay_request_and_order_are_required():
    def changed_token(profile, a, b, phases):
        phases[4] = dataclasses.replace(phases[4], request_token=TOKEN_B)
        return profile, a, b, phases

    assert _evaluate(True, mutate=changed_token).verdict == "inconclusive"

    def changed_raw_body(profile, a, b, phases):
        phases[4] = dataclasses.replace(
            phases[4], request_body=_json({"token": TOKEN_B}),
        )
        return profile, a, b, phases

    assert _evaluate(True, mutate=changed_raw_body).verdict == "inconclusive"

    def reordered(profile, a, b, phases):
        phases[0], phases[1] = phases[1], phases[0]
        return profile, a, b, phases

    assert _evaluate(True, mutate=reordered).verdict == "inconclusive"


def test_producer_adapter_and_integer_one_view_are_required():
    def wrong_issue(profile, a, b, phases):
        return profile, dataclasses.replace(a, declared_max_views=2), b, phases

    assert _evaluate(True, mutate=wrong_issue).verdict == "inconclusive"
    assert _evaluate(
        True, verify_producer=lambda _artifact: False,
    ).verdict == "inconclusive"

    def ambiguous_json(profile, a, b, phases):
        raw = a.creation.response_body[:-1] + b',"maxUses":2}'
        return profile, dataclasses.replace(
            a, creation=dataclasses.replace(a.creation, response_body=raw),
        ), b, phases

    assert _evaluate(True, mutate=ambiguous_json).verdict == "inconclusive"


def test_transport_refusal_origin_drift_and_decoder_unknown_are_inconclusive():
    def refused(profile, a, b, phases):
        phases[4] = dataclasses.replace(
            phases[4], transport_state="policy_denied",
            response_status=None, response_body=b"",
        )
        return profile, a, b, phases

    assert _evaluate(True, mutate=refused).verdict == "inconclusive"

    def off_origin(profile, a, b, phases):
        phases[4] = dataclasses.replace(
            phases[4], url=phases[4].url.replace(ORIGIN, "https://other.test"),
        )
        return profile, a, b, phases

    assert _evaluate(True, mutate=off_origin).verdict == "inconclusive"

    def no_effect_unproven(profile, a, b, phases):
        phases[0] = dataclasses.replace(
            phases[0], response_status=200, response_body=b"{}",
        )
        return profile, a, b, phases

    assert _evaluate(True, mutate=no_effect_unproven).verdict == "inconclusive"


def test_expiry_requires_observed_later_no_effect_and_unverified_cleanup_holds():
    assert _evaluate(
        True, terminal_mode="observed_expiry",
    ).verdict == "vulnerable_one_use_replay_effect"

    def too_early(profile, a, b, phases):
        phases[-2] = dataclasses.replace(phases[-2], observed_at_epoch=18)
        phases[-1] = dataclasses.replace(phases[-1], observed_at_epoch=19)
        return profile, a, b, phases

    result = _evaluate(True, terminal_mode="observed_expiry", mutate=too_early)
    assert result.verdict == "replay_effect_observed_cleanup_unverified"
    assert not result.cleanup_verified

    def expired_during_replay(profile, a, b, phases):
        return profile, dataclasses.replace(a, expires_at_epoch=6.5), b, phases

    result = _evaluate(
        True, terminal_mode="observed_expiry", mutate=expired_during_replay,
    )
    assert result.verdict == "replay_effect_observed_cleanup_unverified"
    assert not result.cleanup_verified

    result = _evaluate(True, terminal_mode="none")
    assert result.verdict == "replay_effect_observed_cleanup_unverified"
    assert result.replay_effect_observed and not result.cleanup_verified
    assert not result.finding_authority and not result.promotion_authority


def test_terminal_ack_and_consumed_read_denials_do_not_prove_cleanup():
    result = _evaluate(True, verify_terminal_state=None)
    assert result.verdict == "replay_effect_observed_cleanup_unverified"
    assert result.replay_effect_observed and not result.cleanup_verified

    def unrelated_terminal(profile, a, b, phases):
        phases[5] = dataclasses.replace(
            phases[5], url=ORIGIN + "/api/unrelated-success",
            request_token="unrelated-token",
        )
        return profile, a, b, phases

    result = _evaluate(True, mutate=unrelated_terminal)
    assert result.verdict == "inconclusive"
    assert "request_binding_unconfirmed" in result.reason_codes
    assert not result.cleanup_verified

    result = _evaluate(
        True,
        verify_terminal_state=lambda artifact, terminal, post: _terminal_verifier(
            artifact, terminal, post, independently_absent=frozenset(),
        ),
    )
    assert result.verdict == "replay_effect_observed_cleanup_unverified"
    assert not result.cleanup_verified


def test_public_result_and_private_repr_omit_tokens_canaries_and_urls():
    profile, a, b, phases = _fixture(True)
    result = _evaluate(True)
    public = json.dumps(result.to_dict(), sort_keys=True) + repr(result)
    private_repr = repr(profile) + repr(a) + repr(b) + repr(phases)
    for secret in (
        ARTIFACT_A, ARTIFACT_B, TOKEN_A, TOKEN_B, WRONG_TOKEN,
        CLEANUP_A, CLEANUP_B, CANARY_A.decode(), CANARY_B.decode(),
        ORIGIN,
    ):
        assert secret not in public
        assert secret not in private_repr
    with pytest.raises(TypeError):
        json.dumps(a)
    with pytest.raises(TypeError):
        json.dumps(phases[0])
    assert result.to_dict()["evaluation_ref"].startswith(
        "anonymous_one_use_evaluation:"
    )
