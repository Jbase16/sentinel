"""Transport-free evaluation of an owned anonymous one-use bearer artifact.

The caller supplies private producer and request/response observations and a
deterministic decoder for the target's read response. This module sends no
traffic and grants no finding or execution authority. A later independent
recorder must bind these private observations to a governed receipt before
canonical promotion.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass, field
from typing import Callable, Literal, Sequence
from urllib.parse import urlsplit

from core.base.scope import canonical_origin

from .normalize import stable_hash


_REF = re.compile(r"(?:anonymous_one_use_run|anonymous_one_use_profile):[0-9a-f]{64}\Z")
_BASE_PHASES = (
    "wrong_token_b", "wrong_artifact_b", "control_b", "first_use_a", "replay_a",
)
_MAX_RESPONSE_BYTES = 65_536


def _valid_time(value: object) -> bool:
    return type(value) in (int, float) and math.isfinite(value) and value > 0


def _same_origin(url: str, origin: str) -> bool:
    try:
        parts = urlsplit(url)
        parsed = canonical_origin(url)
    except (TypeError, ValueError):
        return False
    return bool(
        parsed is not None and parsed.as_url() == origin
        and parts.scheme in {"http", "https"} and parts.hostname
        and parts.username is None and parts.password is None
        and not parts.fragment and parts.path.startswith("/")
    )


@dataclass(frozen=True, slots=True, repr=False)
class AnonymousPhaseExchange:
    """Private exact request and target response; never serialize this object."""

    phase: str
    method: str
    url: str
    request_artifact_id: str
    request_token: str
    request_body: bytes
    response_status: int | None
    response_body: bytes
    transport_state: str
    observed_at_epoch: float

    def __post_init__(self) -> None:
        if (
            type(self.phase) is not str or not self.phase
            or type(self.method) is not str or self.method != self.method.upper()
            or type(self.url) is not str or not self.url
            or type(self.request_artifact_id) is not str
            or type(self.request_token) is not str
            or type(self.request_body) is not bytes
            or len(self.request_body) > _MAX_RESPONSE_BYTES
            or type(self.response_body) is not bytes
            or len(self.response_body) > _MAX_RESPONSE_BYTES
            or type(self.transport_state) is not str
            or not _valid_time(self.observed_at_epoch)
        ):
            raise ValueError("anonymous one-use exchange is invalid")
        if self.transport_state == "target_response":
            if type(self.response_status) is not int or not 100 <= self.response_status <= 599:
                raise ValueError("anonymous one-use target status is invalid")
        elif self.response_status is not None or self.response_body:
            raise ValueError("anonymous one-use nonresponse cannot carry a response")

    def __repr__(self) -> str:
        return "AnonymousPhaseExchange(private_request_and_response=REDACTED)"


@dataclass(frozen=True, slots=True, repr=False)
class AnonymousProducedArtifact:
    """Private issued artifact, token and owned content from a producer phase."""

    creation: AnonymousPhaseExchange
    artifact_id: str
    bearer_token: str
    owned_canary: bytes
    declared_max_views: int
    expires_at_epoch: float | None = None

    def __post_init__(self) -> None:
        if (
            type(self.creation) is not AnonymousPhaseExchange
            or type(self.artifact_id) is not str or not 1 <= len(self.artifact_id) <= 256
            or type(self.bearer_token) is not str or not 1 <= len(self.bearer_token) <= 512
            or type(self.owned_canary) is not bytes
            or not 8 <= len(self.owned_canary) <= 4096
            or any(ord(char) < 33 for char in self.artifact_id + self.bearer_token)
            or (self.expires_at_epoch is not None and not _valid_time(self.expires_at_epoch))
        ):
            raise ValueError("anonymous one-use producer evidence is invalid")

    def __repr__(self) -> str:
        return "AnonymousProducedArtifact(private_artifact_and_canary=REDACTED)"


@dataclass(frozen=True, slots=True, repr=False)
class DecodedEffect:
    """Private read result: content, proven no effect, or indeterminate.

    An empty/malformed response is not automatically a proven no-effect result.
    The target-specific decoder must make that distinction from raw evidence.
    """

    kind: Literal["content", "no_effect", "unknown"]
    content: bytes | None = None

    def __post_init__(self) -> None:
        if self.kind not in {"content", "no_effect", "unknown"}:
            raise ValueError("anonymous one-use effect kind is invalid")
        if self.kind == "content":
            if type(self.content) is not bytes or not self.content:
                raise ValueError("anonymous one-use content is invalid")
        elif self.content is not None:
            raise ValueError("anonymous one-use no-effect content is invalid")

    @classmethod
    def from_content(cls, content: bytes) -> "DecodedEffect":
        return cls("content", content)

    @classmethod
    def no_effect(cls) -> "DecodedEffect":
        return cls("no_effect")

    @classmethod
    def unknown(cls) -> "DecodedEffect":
        return cls("unknown")

    def __repr__(self) -> str:
        return f"DecodedEffect(kind={self.kind!r}, private_content=REDACTED)"


@dataclass(frozen=True, slots=True, repr=False)
class AnonymousOneUseProfile:
    """Reviewed, target-independent phase expectations for one bounded run."""

    target_origin: str
    run_ref: str
    reviewed_profile_ref: str
    create_method: str
    create_url: str
    read_method: str
    terminal_mode: Literal["none", "explicit_delete", "observed_expiry"] = "none"
    terminal_method: str | None = None
    create_success_statuses: tuple[int, ...] = (200, 201, 302, 303)
    read_success_statuses: tuple[int, ...] = (200,)
    terminal_success_statuses: tuple[int, ...] = (200, 202, 204)

    def __post_init__(self) -> None:
        origin = canonical_origin(self.target_origin)
        if (
            origin is None or origin.as_url() != self.target_origin
            or type(self.run_ref) is not str or _REF.fullmatch(self.run_ref) is None
            or not self.run_ref.startswith("anonymous_one_use_run:")
            or type(self.reviewed_profile_ref) is not str
            or _REF.fullmatch(self.reviewed_profile_ref) is None
            or not self.reviewed_profile_ref.startswith("anonymous_one_use_profile:")
            or type(self.create_method) is not str
            or self.create_method not in {"POST", "PUT"}
            or type(self.read_method) is not str
            or self.read_method not in {"GET", "POST"}
            or not _same_origin(self.create_url, self.target_origin)
            or self.terminal_mode not in {"none", "explicit_delete", "observed_expiry"}
            or (self.terminal_mode == "explicit_delete") != (self.terminal_method is not None)
            or (self.terminal_method is not None
                and self.terminal_method not in {"POST", "PATCH", "DELETE"})
        ):
            raise ValueError("anonymous one-use profile is invalid")
        for statuses in (
            self.create_success_statuses, self.read_success_statuses,
            self.terminal_success_statuses,
        ):
            if (
                type(statuses) is not tuple or not statuses
                or any(type(status) is not int or not 200 <= status <= 399 for status in statuses)
                or len(statuses) != len(set(statuses))
            ):
                raise ValueError("anonymous one-use success statuses are invalid")

    def __repr__(self) -> str:
        return "AnonymousOneUseProfile(reviewed_scope=REDACTED)"


@dataclass(frozen=True, slots=True)
class AnonymousOneUseEvaluation:
    """Content-free classification; never confers finding or promotion authority."""

    run_ref: str
    reviewed_profile_ref: str
    verdict: str
    producers_bound: bool
    requests_bound: bool
    wrong_token_no_effect: bool
    wrong_artifact_no_effect: bool
    control_b_valid: bool
    first_use_valid: bool
    replay_effect_observed: bool
    replay_no_effect: bool
    cleanup_verified: bool
    reason_codes: tuple[str, ...] = ()
    finding_authority: bool = field(default=False, init=False)
    promotion_authority: bool = field(default=False, init=False)

    def to_dict(self) -> dict[str, object]:
        material: dict[str, object] = {
            "schema_version": 1,
            "kind": "anonymous_one_use_evaluation",
            "run_ref": self.run_ref,
            "reviewed_profile_ref": self.reviewed_profile_ref,
            "verdict": self.verdict,
            "producers_bound": self.producers_bound,
            "requests_bound": self.requests_bound,
            "wrong_token_no_effect": self.wrong_token_no_effect,
            "wrong_artifact_no_effect": self.wrong_artifact_no_effect,
            "control_b_valid": self.control_b_valid,
            "first_use_valid": self.first_use_valid,
            "replay_effect_observed": self.replay_effect_observed,
            "replay_no_effect": self.replay_no_effect,
            "cleanup_verified": self.cleanup_verified,
            "reason_codes": list(self.reason_codes),
            "finding_authority": False,
            "promotion_authority": False,
        }
        material["evaluation_ref"] = stable_hash("anonymous_one_use_evaluation", material)
        return material


def _exact_read(
    exchange: AnonymousPhaseExchange | None,
    *, artifact: AnonymousProducedArtifact,
    method: str,
    origin: str,
) -> bool:
    return bool(
        exchange is not None and exchange.method == method
        and _same_origin(exchange.url, origin)
        and exchange.request_artifact_id == artifact.artifact_id
        and exchange.request_token == artifact.bearer_token
        and exchange.transport_state == "target_response"
    )


def _same_request(a: AnonymousPhaseExchange | None, b: AnonymousPhaseExchange | None) -> bool:
    return bool(
        a is not None and b is not None
        and (a.method, a.url, a.request_artifact_id, a.request_token, a.request_body)
        == (b.method, b.url, b.request_artifact_id, b.request_token, b.request_body)
    )


def evaluate_anonymous_one_use(
    profile: AnonymousOneUseProfile,
    produced_a: AnonymousProducedArtifact,
    produced_b: AnonymousProducedArtifact,
    phases: Sequence[AnonymousPhaseExchange],
    *,
    decode_effect: Callable[[AnonymousPhaseExchange], DecodedEffect],
    verify_producer: Callable[[AnonymousProducedArtifact], bool],
    verify_request: Callable[[AnonymousPhaseExchange], bool],
    verify_terminal_state: Callable[
        [AnonymousProducedArtifact, AnonymousPhaseExchange | None, AnonymousPhaseExchange],
        bool,
    ] | None = None,
) -> AnonymousOneUseEvaluation:
    """Evaluate two owned artifacts without assuming an HTTP endpoint shape.

    ``decode_effect`` derives owned content, explicit no-effect, or unknown
    from the private target response. ``verify_producer`` binds each issued
    ID, token, one-view limit and canary to its exact private producer exchange.
    ``verify_request`` binds parsed artifact IDs and tokens to raw request
    URLs, headers or bodies for every creation, read and terminal phase.
    ``verify_terminal_state`` must independently establish absent owned state
    for both artifacts and bind any delete request to its target and credential.
    A delete acknowledgment or post-consumption denial alone is insufficient.
    An independent receipt witness must re-run all adapters before promotion.
    """

    if (
        type(profile) is not AnonymousOneUseProfile
        or type(produced_a) is not AnonymousProducedArtifact
        or type(produced_b) is not AnonymousProducedArtifact
        or not isinstance(phases, Sequence) or isinstance(phases, (str, bytes))
        or any(type(item) is not AnonymousPhaseExchange for item in phases)
        or not callable(decode_effect) or not callable(verify_producer)
        or not callable(verify_request)
        or (verify_terminal_state is not None and not callable(verify_terminal_state))
    ):
        raise TypeError("anonymous one-use evaluation input is invalid")

    reasons: set[str] = set()
    expected = _BASE_PHASES
    if profile.terminal_mode == "explicit_delete":
        expected += ("terminal_a", "terminal_b")
    if profile.terminal_mode != "none":
        expected += ("post_terminal_a", "post_terminal_b")
    if tuple(item.phase for item in phases) != expected:
        reasons.add("phase_order_or_set_invalid")
    by_phase = {item.phase: item for item in phases}
    if len(by_phase) != len(phases):
        reasons.add("phase_identity_ambiguous")

    producer_times = (produced_a.creation.observed_at_epoch, produced_b.creation.observed_at_epoch)
    all_times = (*producer_times, *(item.observed_at_epoch for item in phases))
    if any(left >= right for left, right in zip(all_times, all_times[1:])):
        reasons.add("phase_time_order_invalid")
    if any(
        not _same_origin(item.url, profile.target_origin)
        for item in (produced_a.creation, produced_b.creation, *phases)
    ):
        reasons.add("phase_origin_invalid")
    if any(item.transport_state != "target_response" for item in phases):
        reasons.add("target_response_missing")
    try:
        requests_bound = all(
            verify_request(item) is True
            for item in (produced_a.creation, produced_b.creation, *phases)
        )
    except Exception:
        requests_bound = False
    if not requests_bound:
        reasons.add("request_binding_unconfirmed")

    try:
        producer_adapters_bound = all(
            verify_producer(item) is True for item in (produced_a, produced_b)
        )
    except Exception:
        producer_adapters_bound = False
    producers_bound = bool(
        producer_adapters_bound
        and produced_a.creation.phase == "create_a"
        and produced_b.creation.phase == "create_b"
        and all(
            item.creation.method == profile.create_method
            and item.creation.url == profile.create_url
            and item.creation.transport_state == "target_response"
            and item.creation.response_status in profile.create_success_statuses
            and type(item.declared_max_views) is int
            and item.declared_max_views == 1
            for item in (produced_a, produced_b)
        )
        and produced_a.artifact_id != produced_b.artifact_id
        and produced_a.bearer_token != produced_b.bearer_token
        and produced_a.owned_canary != produced_b.owned_canary
        and _same_origin(profile.create_url, profile.target_origin)
    )
    if not producers_bound:
        reasons.add("producer_binding_unconfirmed")

    effects: dict[str, DecodedEffect] = {}
    read_phases = _BASE_PHASES + (
        ("post_terminal_a", "post_terminal_b")
        if profile.terminal_mode != "none" else ()
    )
    for name in read_phases:
        phase = by_phase.get(name)
        if phase is None or phase.transport_state != "target_response":
            effects[name] = DecodedEffect.unknown()
            continue
        try:
            effect = decode_effect(phase)
        except Exception:
            effect = DecodedEffect.unknown()
        effects[name] = effect if type(effect) is DecodedEffect else DecodedEffect.unknown()

    wrong_token = by_phase.get("wrong_token_b")
    wrong_artifact = by_phase.get("wrong_artifact_b")
    control_b = by_phase.get("control_b")
    first = by_phase.get("first_use_a")
    replay = by_phase.get("replay_a")
    wrong_token_no_effect = bool(
        producers_bound and requests_bound
        and wrong_token is not None and control_b is not None
        and wrong_token.method == profile.read_method
        and wrong_token.url == control_b.url
        and wrong_token.request_artifact_id == produced_b.artifact_id
        and wrong_token.request_token
        and wrong_token.request_token not in {
            produced_a.bearer_token, produced_b.bearer_token,
        }
        and effects["wrong_token_b"].kind == "no_effect"
    )
    wrong_artifact_no_effect = bool(
        producers_bound and requests_bound
        and wrong_artifact is not None and control_b is not None
        and wrong_artifact.method == profile.read_method
        and wrong_artifact.url == control_b.url
        and wrong_artifact.request_artifact_id == produced_b.artifact_id
        and wrong_artifact.request_token == produced_a.bearer_token
        and effects["wrong_artifact_b"].kind == "no_effect"
    )
    control_b_valid = bool(
        producers_bound and requests_bound and _exact_read(
            control_b, artifact=produced_b, method=profile.read_method,
            origin=profile.target_origin,
        )
        and control_b is not None
        and control_b.response_status in profile.read_success_statuses
        and effects["control_b"].kind == "content"
        and effects["control_b"].content == produced_b.owned_canary
    )
    first_use_valid = bool(
        producers_bound and requests_bound and _exact_read(
            first, artifact=produced_a, method=profile.read_method,
            origin=profile.target_origin,
        )
        and first is not None
        and first.response_status in profile.read_success_statuses
        and effects["first_use_a"].kind == "content"
        and effects["first_use_a"].content == produced_a.owned_canary
    )
    same_replay = bool(first_use_valid and _same_request(first, replay))
    replay_effect = bool(
        same_replay and replay is not None
        and replay.response_status in profile.read_success_statuses
        and replay.transport_state == "target_response"
        and effects["replay_a"].kind == "content"
        and effects["replay_a"].content == produced_a.owned_canary
    )
    replay_no_effect = bool(
        same_replay and replay is not None
        and replay.transport_state == "target_response"
        and effects["replay_a"].kind == "no_effect"
    )
    for flag, reason in (
        (wrong_token_no_effect, "wrong_token_control_unconfirmed"),
        (wrong_artifact_no_effect, "wrong_artifact_control_unconfirmed"),
        (control_b_valid, "control_artifact_read_unconfirmed"),
        (first_use_valid, "first_use_unconfirmed"),
    ):
        if not flag:
            reasons.add(reason)
    if not replay_effect and not replay_no_effect:
        reasons.add("replay_effect_inconclusive")

    cleanup_verified = False
    if profile.terminal_mode != "none":
        post_a = by_phase.get("post_terminal_a")
        post_b = by_phase.get("post_terminal_b")
        post_reads = bool(
            _same_request(first, post_a) and _same_request(control_b, post_b)
            and post_a is not None and post_b is not None
            and post_a.transport_state == post_b.transport_state == "target_response"
            and effects["post_terminal_a"].kind == "no_effect"
            and effects["post_terminal_b"].kind == "no_effect"
        )
        terminal_a = by_phase.get("terminal_a")
        terminal_b = by_phase.get("terminal_b")
        if profile.terminal_mode == "observed_expiry":
            terminal_observed = bool(
                post_reads and post_a is not None and post_b is not None
                and produced_a.expires_at_epoch is not None
                and produced_b.expires_at_epoch is not None
                and replay is not None and control_b is not None
                and replay.observed_at_epoch < produced_a.expires_at_epoch
                and control_b.observed_at_epoch < produced_b.expires_at_epoch
                and post_a.observed_at_epoch >= produced_a.expires_at_epoch
                and post_b.observed_at_epoch >= produced_b.expires_at_epoch
            )
        else:
            terminal_observed = bool(
                post_reads and terminal_a is not None and terminal_b is not None
                and all(
                    item.method == profile.terminal_method
                    and item.request_artifact_id == artifact.artifact_id
                    and item.transport_state == "target_response"
                    and item.response_status in profile.terminal_success_statuses
                    for item, artifact in (
                        (terminal_a, produced_a), (terminal_b, produced_b),
                    )
                )
            )
        if (
            terminal_observed and requests_bound
            and verify_terminal_state is not None
            and post_a is not None and post_b is not None
        ):
            try:
                cleanup_verified = bool(
                    verify_terminal_state(produced_a, terminal_a, post_a) is True
                    and verify_terminal_state(produced_b, terminal_b, post_b) is True
                )
            except Exception:
                cleanup_verified = False
        if not cleanup_verified:
            reasons.add("owned_terminal_state_unconfirmed")

    base_valid = bool(
        producers_bound and requests_bound
        and wrong_token_no_effect and wrong_artifact_no_effect
        and control_b_valid and first_use_valid
        and not any(reason in reasons for reason in (
            "phase_order_or_set_invalid", "phase_identity_ambiguous",
            "phase_time_order_invalid", "phase_origin_invalid",
            "target_response_missing",
        ))
    )
    if not base_valid:
        verdict = "inconclusive"
    elif replay_no_effect:
        verdict = "secure_one_use_honored"
    elif replay_effect and cleanup_verified:
        verdict = "vulnerable_one_use_replay_effect"
    elif replay_effect:
        verdict = "replay_effect_observed_cleanup_unverified"
        reasons.add("owned_terminal_state_unconfirmed")
    else:
        verdict = "inconclusive"
    return AnonymousOneUseEvaluation(
        run_ref=profile.run_ref,
        reviewed_profile_ref=profile.reviewed_profile_ref,
        verdict=verdict,
        producers_bound=producers_bound,
        requests_bound=requests_bound,
        wrong_token_no_effect=wrong_token_no_effect,
        wrong_artifact_no_effect=wrong_artifact_no_effect,
        control_b_valid=control_b_valid,
        first_use_valid=first_use_valid,
        replay_effect_observed=replay_effect,
        replay_no_effect=replay_no_effect,
        cleanup_verified=cleanup_verified,
        reason_codes=tuple(sorted(reasons)),
    )


__all__ = [
    "AnonymousOneUseEvaluation", "AnonymousOneUseProfile",
    "AnonymousPhaseExchange", "AnonymousProducedArtifact", "DecodedEffect",
    "evaluate_anonymous_one_use",
]
