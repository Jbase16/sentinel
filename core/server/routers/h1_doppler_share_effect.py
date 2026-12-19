"""One owned Doppler Share first read and replay under a separate live receipt.

The only target content eligible for an effect is the privately captured
synthetic canary. The link, passphrase, CSRF values, and response bodies remain
in private custody. This route never grants finding or promotion authority.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import re
from dataclasses import dataclass
from html.parser import HTMLParser
from typing import Any, Callable, Mapping

import httpx
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ConfigDict, Field

from core.behavior.doppler_share_crypto import (
    DopplerShareCryptoDenied,
    DopplerSharePayload,
    PrivateShareLink,
)
from core.behavior.doppler_share_private_store import (
    DopplerPrivateResponseStore,
    DopplerPrivateShareStore,
    DopplerPrivateStoreError,
)
from core.behavior.normalize import stable_hash
from core.behavior.receipts import (
    BehavioralReceiptStore,
    ReceiptStoreError,
    redacted_receipt_context,
    request_fingerprint,
)
from core.bounty.h1_active_admission import (
    H1ActiveAdmissionError,
    fetch_h1_active_snapshot,
)
from core.bounty.h1_client import HackerOneClient
from core.bounty.h1_request_pacing import H1RequestPacer
from core.foundry.authorization import AuthorizationDenied, get_envelope
from core.net.http_factory import create_async_client
from core.safety.action_classifier import PRIVILEGE_MUTATION, SAFE_READ
from core.safety.proof_budget import ProofBudget
from core.server.routers import h1_doppler_share_discovery as discovery
from core.server.routers import h1_doppler_share_trial as trial
from core.server.routers.auth import verify_sensitive_token


router = APIRouter(tags=["foundry"])
ORIGIN = trial.ORIGIN
_RECEIVE_JS = (
    "/js/min/c3f18ecbe615c7e44f98e77bf2906204f60725384a1cf026e050cda53d554578/receive.js"
)
_JQUERY = "/ext/jquery/dist/jquery.min.js?v=2c872dbe60f4ba70fb85356113d8b35e"
_REQUIRED_SCRIPTS = {
    _JQUERY, discovery._GLOBAL, _RECEIVE_JS,
    discovery._TOOLTIP, discovery._CRYPTO, discovery._ANALYTICS,
}
_EFFECT_REF = stable_hash("h1_doppler_share_effect", {
    "schema_version": 1,
    "source_trial_ref": trial._PROFILE_REF,
    "receive_js_sha256": "c3f18ecbe615c7e44f98e77bf2906204f60725384a1cf026e050cda53d554578",
    "global_js_sha256": "90754869c1e498e371aa83b9e21dce5aa177f4f38dde8b8a6d529fc25510c31c",
    "receive": "same-client exact-link GET, first POST, replay POST",
    "request_fields": ["hashed_password", "_csrf"],
    "max_requests": 3,
    "first_and_replay_decrypt_to_owned_canary": True,
})
_WORKFLOW = f"h1_doppler_share_effect_v1:{_EFFECT_REF}"
_TARGET_REF = trial._TARGET_REF
_MAX_RESPONSE_BYTES = 16 * 1024
_SHARE_PATH = re.compile(r"/s/[a-z0-9]{40}\Z")
_REPLAY_REF = stable_hash("h1_doppler_share_replay", {
    "schema_version": 1,
    "source_effect_ref": _EFFECT_REF,
    "source_state": "aborted after first owned canary read, before replay",
    "source_views_left": "This link has now expired.",
    "source_success_csrf": "absent",
    "request": "fresh same-origin HOME GET, one exact owned-link POST",
    "max_requests": 2,
})
_REPLAY_WORKFLOW = f"h1_doppler_share_replay_v1:{_REPLAY_REF}"
_FIRST_EXHAUSTED = "This link has now expired."
_ONE_VIEW_DENIAL = re.compile(
    r"(?:secret|share|link).{0,80}(?:expired|already viewed|view limit|views exhausted)"
    r"|(?:expired|already viewed|view limit|views exhausted).{0,80}(?:secret|share|link)",
    re.IGNORECASE,
)


class DopplerEffectDenied(ValueError):
    """The exact owned replay contract cannot be satisfied."""


class EffectRunRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    envelope_id: str = Field(pattern=r"^[0-9a-f]{32}$")
    reviewed_effect_ref: str = Field(pattern=r"^h1_doppler_share_effect:[0-9a-f]{64}$")
    private_capture_ref: str = Field(pattern=r"^h1_doppler_share_capture:[0-9a-f]{64}$")
    private_page_ref: str = Field(pattern=r"^h1_doppler_share_diagnostic:[0-9a-f]{64}$")


class ReplayContinuationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    envelope_id: str = Field(pattern=r"^[0-9a-f]{32}$")
    reviewed_replay_ref: str = Field(pattern=r"^h1_doppler_share_replay:[0-9a-f]{64}$")
    private_capture_ref: str = Field(pattern=r"^h1_doppler_share_capture:[0-9a-f]{64}$")
    private_first_response_ref: str = Field(pattern=r"^h1_doppler_share_diagnostic:[0-9a-f]{64}$")


_TWO_SESSION_REF = stable_hash("h1_doppler_share_two_session_effect", {
    "schema_version": 2,
    "source_trial_ref": trial._PROFILE_REF_V3,
    "receive_js_sha256": "c3f18ecbe615c7e44f98e77bf2906204f60725384a1cf026e050cda53d554578",
    "request_order": ["GET A", "GET B", "POST A", "POST B"],
    "independent_clients_and_csrf": True,
    "first_views_left": _FIRST_EXHAUSTED,
    "first_and_replay_decrypt_to_owned_canary": True,
    "max_requests": 4,
})
_TWO_SESSION_WORKFLOW = f"h1_doppler_share_two_session_effect_v2:{_TWO_SESSION_REF}"
_RACE_REF = stable_hash("h1_doppler_share_race_effect", {
    "schema_version": 1,
    "source_trial_ref": trial._PROFILE_REF_V4,
    "receive_js_sha256": "c3f18ecbe615c7e44f98e77bf2906204f60725384a1cf026e050cda53d554578",
    "request_order": ["GET A", "GET B", "paired POST A and POST B"],
    "independent_clients_csrf_and_cookies": True,
    "one_pre_reserved_pair_pacing_slot": True,
    "local_two_party_dispatch_barrier": True,
    "server_overlap_verified": False,
    "max_requests": 4,
})
_RACE_WORKFLOW = f"h1_doppler_share_race_effect_v1:{_RACE_REF}"
_RACE_REF_SCAN = stable_hash("h1_doppler_share_race_effect", {
    "schema_version": 2,
    "source_trial_ref": trial._PROFILE_REF_SCAN,
    "receive_js_sha256": "c3f18ecbe615c7e44f98e77bf2906204f60725384a1cf026e050cda53d554578",
    "request_order": ["GET A", "GET B", "paired POST A and POST B"],
    "independent_clients_csrf_and_cookies": True,
    "one_pre_reserved_pair_pacing_slot": True,
    "local_two_party_dispatch_barrier": True,
    "server_scan_attempt_required": True,
    "server_overlap_verified": False,
    "max_requests": 4,
})
_RACE_WORKFLOW_SCAN = f"h1_doppler_share_scan_effect_v1:{_RACE_REF_SCAN}"


class TwoSessionEffectRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    envelope_id: str = Field(pattern=r"^[0-9a-f]{32}$")
    reviewed_effect_ref: str = Field(pattern=r"^h1_doppler_share_two_session_effect:[0-9a-f]{64}$")
    private_capture_ref: str = Field(pattern=r"^h1_doppler_share_capture:[0-9a-f]{64}$")


class RaceEffectRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    envelope_id: str = Field(pattern=r"^[0-9a-f]{32}$")
    reviewed_effect_ref: str = Field(pattern=r"^h1_doppler_share_race_effect:[0-9a-f]{64}$")
    private_capture_ref: str = Field(pattern=r"^h1_doppler_share_capture:[0-9a-f]{64}$")


@dataclass
class _TwoSessionState:
    get_a_dispatched: bool = False
    get_b_dispatched: bool = False
    first_post_dispatched: bool = False
    replay_post_dispatched: bool = False
    private_page_a_ref: str | None = None
    private_page_b_ref: str | None = None
    private_first_response_ref: str | None = None
    private_replay_response_ref: str | None = None


@dataclass
class _RaceState:
    get_a_dispatched: bool = False
    get_b_dispatched: bool = False
    post_a_dispatched: bool = False
    post_b_dispatched: bool = False
    private_page_a_ref: str | None = None
    private_page_b_ref: str | None = None
    private_post_a_ref: str | None = None
    private_post_b_ref: str | None = None


@dataclass
class _DispatchState:
    get_dispatched: bool = False
    first_post_dispatched: bool = False
    replay_post_dispatched: bool = False
    private_live_page_ref: str | None = None
    private_first_response_ref: str | None = None
    private_replay_response_ref: str | None = None


@dataclass
class _ReplayState:
    home_get_dispatched: bool = False
    replay_post_dispatched: bool = False
    private_home_ref: str | None = None
    private_replay_response_ref: str | None = None


class _ReceivePage(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.body_attrs: list[dict[str, str | None]] = []
        self.form_attrs: list[dict[str, str | None]] = []
        self.in_form = False
        self.controls: list[tuple[str, dict[str, str | None]]] = []
        self.script_srcs: list[str] = []
        self.inline_scripts: list[str] = []
        self.in_inline_script = False
        self.script_parts: list[str] = []
        self.duplicate_attribute = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = dict(attrs)
        if len(values) != len(attrs):
            self.duplicate_attribute = True
        if tag == "body":
            self.body_attrs.append(values)
        elif tag == "form":
            self.form_attrs.append(values)
            self.in_form = True
        elif tag in {"input", "button", "textarea", "select"} and self.in_form:
            self.controls.append((tag, values))
        elif tag == "script":
            src = values.get("src")
            if src is not None:
                self.script_srcs.append(src)
            else:
                self.in_inline_script = True
                self.script_parts = []

    def handle_endtag(self, tag: str) -> None:
        if tag == "form":
            self.in_form = False
        elif tag == "script" and self.in_inline_script:
            self.inline_scripts.append("".join(self.script_parts))
            self.in_inline_script = False
            self.script_parts = []

    def handle_data(self, data: str) -> None:
        if self.in_inline_script:
            self.script_parts.append(data)


def _parse_receive_page(body: bytes, link: PrivateShareLink) -> tuple[str, str]:
    if _SHARE_PATH.fullmatch(link.path) is None:
        raise DopplerEffectDenied("doppler_effect_link_path_unreviewed")
    try:
        markup = body.decode("utf-8", errors="strict")
        consent = discovery._SharePage()
        consent.feed(markup)
        consent.close()
        page = _ReceivePage()
        page.feed(markup)
        page.close()
    except (UnicodeError, ValueError) as exc:
        raise DopplerEffectDenied("doppler_effect_receive_page_ambiguous") from exc
    if consent.consent_or_challenge:
        raise DopplerEffectDenied("doppler_effect_consent_or_challenge_changed")
    if (
        page.duplicate_attribute or page.in_form or page.in_inline_script
        or page.body_attrs != [{"class": "share_receive"}]
        or page.form_attrs != [{
            "method": "POST", "action": link.path,
            "class": "ignore", "data-callback-async": "callback",
        }]
        or page.controls != [
            ("input", {
                "type": "password", "class": "password", "placeholder": "Password",
                "autocomplete": "none", "required": None,
            }),
            ("input", {"type": "hidden", "name": "hashed_password"}),
            ("button", {
                "class": "button", "type": "submit", "data-waiting": "Decrypting",
            }),
        ]
        or len(page.script_srcs) != len(_REQUIRED_SCRIPTS)
        or set(page.script_srcs) != _REQUIRED_SCRIPTS
        or len(page.inline_scripts) != 1
    ):
        raise DopplerEffectDenied("doppler_effect_receive_page_profile_changed")
    try:
        csrf = discovery._csrf_from_inline(page.inline_scripts[0])
    except discovery.DopplerDiscoveryDenied as exc:
        raise DopplerEffectDenied("doppler_effect_receive_page_profile_changed") from exc
    page_ref = stable_hash("h1_doppler_receive_page", {
        "schema_version": 1,
        "body_class": "share_receive",
        "form": "POST exact private link; hashed_password + _csrf",
        "scripts": sorted(page.script_srcs),
        "csrf_shape": "one_inline_json_string",
    })
    return csrf, page_ref


def _unique_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise DopplerEffectDenied("doppler_effect_duplicate_json_key")
        result[key] = value
    return result


def _response_json(body: bytes) -> dict[str, Any]:
    try:
        value = json.loads(body.decode("utf-8", errors="strict"), object_pairs_hook=_unique_pairs)
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise DopplerEffectDenied("doppler_effect_response_ambiguous") from exc
    if (
        type(value) is not dict or not 1 <= len(value) <= 32
        or any(type(key) is not str or not 1 <= len(key) <= 64 for key in value)
    ):
        raise DopplerEffectDenied("doppler_effect_response_ambiguous")
    return value


def _csrf(value: Any) -> str:
    if (
        type(value) is not str or not 1 <= len(value) <= 512
        or any(ord(character) < 33 or ord(character) > 126 for character in value)
    ):
        raise DopplerEffectDenied("doppler_effect_csrf_invalid")
    return value


def _owned_canary(value: Mapping[str, Any], payload: DopplerSharePayload) -> bool:
    if "next" in value or type(value.get("encrypted_secret")) is not str:
        return False
    rounds = value.get("encryption_salt_rounds")
    if rounds == "1000000":
        rounds = 1_000_000
    try:
        DopplerSharePayload(
            canary=payload.canary,
            passphrase=payload.passphrase,
            encrypted_secret=value["encrypted_secret"],
            hashed_password=payload.hashed_password,
            encryption_kdf=value.get("encryption_kdf"),
            encryption_salt_rounds=rounds,
        )
    except (DopplerShareCryptoDenied, TypeError, ValueError):
        return False
    return True


def _replay_denial(value: Mapping[str, Any], status: int) -> bool:
    messages = value.get("messages")
    try:
        _csrf(value.get("csrf"))
    except DopplerEffectDenied:
        return False
    return bool(
        status in {403, 404, 410}
        and ("success" not in value or value["success"] is False)
        and "encrypted_secret" not in value
        and "next" not in value
        and type(messages) is list and 1 <= len(messages) <= 8
        and all(type(item) is str and 1 <= len(item) <= 512 for item in messages)
        and all(
            re.search(r"csrf|session|captcha|rate limit", item, re.IGNORECASE) is None
            for item in messages
        )
        and any(
            _ONE_VIEW_DENIAL.search(item) is not None
            for item in messages
        )
    )


class _ExpiredPage(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.stack: list[tuple[str, dict[str, str | None]]] = []
        self.body_attrs: list[dict[str, str | None]] = []
        self.titles: list[str] = []
        self.messages: list[str] = []
        self.visible: list[str] = []
        self.form_count = 0
        self.duplicate_attribute = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = dict(attrs)
        if len(values) != len(attrs):
            self.duplicate_attribute = True
        if tag == "body":
            self.body_attrs.append(values)
        elif tag == "form":
            self.form_count += 1
        self.stack.append((tag, values))

    def handle_endtag(self, tag: str) -> None:
        for index in range(len(self.stack) - 1, -1, -1):
            if self.stack[index][0] == tag:
                self.stack = self.stack[:index]
                break

    def handle_data(self, data: str) -> None:
        value = data.strip()
        if not value or any(tag in {"script", "style"} for tag, _ in self.stack):
            return
        self.visible.append(value)
        if self.stack and self.stack[-1][0] == "title":
            self.titles.append(value)
        if [tag for tag, _ in self.stack[-3:]] == ["main", "div", "h1"]:
            main, container, heading = (attrs for _, attrs in self.stack[-3:])
            if (
                main == {"class": "main-content-container"}
                and container == {"class": "error-container"}
                and heading == {"class": "error"}
            ):
                self.messages.append(value)


def _html_expired_denial(
    status: int, headers: Mapping[str, str], body: bytes,
) -> bool:
    """Recognize observed target denial pages, not their internal cause."""

    if (
        status != 400
        or re.fullmatch(
            r"text/html(?:\s*;\s*charset\s*=\s*utf-8)?",
            headers.get("content-type", "").strip(), re.IGNORECASE,
        ) is None
        or type(body) is not bytes or len(body) > _MAX_RESPONSE_BYTES
    ):
        return False
    try:
        markup = body.decode("utf-8", errors="strict")
        page = _ExpiredPage()
        page.feed(markup)
        page.close()
    except (UnicodeError, ValueError):
        return False
    return bool(
        not page.duplicate_attribute
        and page.body_attrs == [{"class": "page_not_found"}]
        and page.form_count == 0
        and page.titles == ["Share Something | Doppler Share"]
        and page.messages in (
            ["This link does not exist or has expired."],
            ["Share secret not found."],
        )
        and not any(
            re.search(r"csrf|session|captcha|challenge|rate limit", item, re.IGNORECASE)
            for item in page.visible
        )
        and "encrypted_secret" not in markup
        and "sentinel-owned-share-" not in markup
    )


def _fingerprint(capture_ref: str) -> str:
    return request_fingerprint({
        "schema_version": 1,
        "kind": "h1_doppler_share_effect",
        "reviewed_effect_ref": _EFFECT_REF,
        "source_capture_ref": capture_ref,
    })


def _replay_fingerprint(capture_ref: str) -> str:
    return request_fingerprint({
        "schema_version": 1,
        "kind": "h1_doppler_share_replay_continuation",
        "reviewed_replay_ref": _REPLAY_REF,
        "source_capture_ref": capture_ref,
    })


def _terminal(state: _DispatchState, req: EffectRunRequest, review_ref: str) -> dict[str, Any]:
    return {
        "kind": "h1_doppler_share_effect_terminal",
        "schema_version": 1,
        "target_ref": _TARGET_REF,
        "reviewed_effect_ref": _EFFECT_REF,
        "source_capture_ref": req.private_capture_ref,
        "source_page_ref": req.private_page_ref,
        "h1_review_ref": review_ref,
        "get_dispatched": state.get_dispatched,
        "first_post_dispatched": state.first_post_dispatched,
        "replay_post_dispatched": state.replay_post_dispatched,
        "private_live_page_ref": state.private_live_page_ref,
        "private_first_response_ref": state.private_first_response_ref,
        "private_replay_response_ref": state.private_replay_response_ref,
        "orphaned_owned_state_possible": True,
        "finding_authority": False,
        "promotion_authority": False,
    }


def _replay_terminal(
    state: _ReplayState, req: ReplayContinuationRequest, review_ref: str,
) -> dict[str, Any]:
    return {
        "kind": "h1_doppler_share_replay_continuation_terminal",
        "schema_version": 1,
        "target_ref": _TARGET_REF,
        "reviewed_replay_ref": _REPLAY_REF,
        "source_capture_ref": req.private_capture_ref,
        "source_effect_ref": _EFFECT_REF,
        "source_first_response_ref": req.private_first_response_ref,
        "h1_review_ref": review_ref,
        "home_get_dispatched": state.home_get_dispatched,
        "replay_post_dispatched": state.replay_post_dispatched,
        "private_home_ref": state.private_home_ref,
        "private_replay_response_ref": state.private_replay_response_ref,
        "orphaned_owned_state_possible": True,
        "finding_authority": False,
        "promotion_authority": False,
    }


def _two_session_fingerprint(capture_ref: str) -> str:
    return request_fingerprint({
        "schema_version": 2,
        "kind": "h1_doppler_share_two_session_effect",
        "reviewed_effect_ref": _TWO_SESSION_REF,
        "source_capture_ref": capture_ref,
    })


def _two_session_terminal(
    state: _TwoSessionState, req: TwoSessionEffectRequest, review_ref: str,
) -> dict[str, Any]:
    return {
        "kind": "h1_doppler_share_two_session_effect_terminal",
        "schema_version": 2,
        "target_ref": _TARGET_REF,
        "reviewed_effect_ref": _TWO_SESSION_REF,
        "source_capture_ref": req.private_capture_ref,
        "source_create_ref": trial._PROFILE_REF_V3,
        "h1_review_ref": review_ref,
        "get_a_dispatched": state.get_a_dispatched,
        "get_b_dispatched": state.get_b_dispatched,
        "first_post_dispatched": state.first_post_dispatched,
        "replay_post_dispatched": state.replay_post_dispatched,
        "private_page_a_ref": state.private_page_a_ref,
        "private_page_b_ref": state.private_page_b_ref,
        "private_first_response_ref": state.private_first_response_ref,
        "private_replay_response_ref": state.private_replay_response_ref,
        "orphaned_owned_state_possible": True,
        "finding_authority": False,
        "promotion_authority": False,
    }


def _race_fingerprint(capture_ref: str) -> str:
    return request_fingerprint({
        "schema_version": 1,
        "kind": "h1_doppler_share_race_effect",
        "reviewed_effect_ref": _RACE_REF,
        "source_capture_ref": capture_ref,
    })


def _scan_race_fingerprint(scan_id: str, capture_ref: str) -> str:
    trial._scan_create_fingerprint(scan_id)
    return request_fingerprint({
        "schema_version": 1,
        "kind": "h1_doppler_share_race_effect",
        "reviewed_effect_ref": _RACE_REF_SCAN,
        "scan_id": scan_id,
        "source_capture_ref": capture_ref,
    })


def _race_terminal(
    state: _RaceState, req: RaceEffectRequest, review_ref: str,
    *, effect_ref: str = _RACE_REF,
    create_ref: str = trial._PROFILE_REF_V4,
) -> dict[str, Any]:
    return {
        "kind": "h1_doppler_share_race_effect_terminal",
        "schema_version": 1,
        "target_ref": _TARGET_REF,
        "reviewed_effect_ref": effect_ref,
        "source_capture_ref": req.private_capture_ref,
        "source_create_ref": create_ref,
        "h1_review_ref": review_ref,
        "get_a_dispatched": state.get_a_dispatched,
        "get_b_dispatched": state.get_b_dispatched,
        "post_a_dispatched": state.post_a_dispatched,
        "post_b_dispatched": state.post_b_dispatched,
        "private_page_a_ref": state.private_page_a_ref,
        "private_page_b_ref": state.private_page_b_ref,
        "private_post_a_ref": state.private_post_a_ref,
        "private_post_b_ref": state.private_post_b_ref,
        "orphaned_owned_state_possible": True,
        "finding_authority": False,
        "promotion_authority": False,
    }


@router.get("/h1-doppler-share-effect/profile")
async def doppler_share_effect_profile(
    _: bool = Depends(verify_sensitive_token),
) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "target_origin": ORIGIN,
        "reviewed_effect_ref": _EFFECT_REF,
        "source_trial_ref": trial._PROFILE_REF,
        "workflow": _WORKFLOW,
        "maximum_application_requests": 3,
        "same_client_get_and_posts": True,
        "first_and_replay_owned_canary_required": True,
        "cleanup_verified": False,
        "finding_authority": False,
        "promotion_authority": False,
    }


@router.post("/h1-doppler-share-effect/run")
async def run_doppler_share_effect(
    req: EffectRunRequest,
    _: bool = Depends(verify_sensitive_token),
) -> dict[str, Any]:
    if req.reviewed_effect_ref != _EFFECT_REF:
        raise HTTPException(status_code=409, detail="doppler_effect_profile_changed")
    try:
        h1_client = HackerOneClient()
        envelope = trial._envelope(
            req.envelope_id, _WORKFLOW, h1_client.credential_username(),
        )
        receipts = BehavioralReceiptStore()
        receipts.preflight()
        created = receipts.load(trial._CREATE_FINGERPRINT)
        received = receipts.load(trial._receive_fingerprint(req.private_capture_ref))
        if (
            created is None or created.state != "completed"
            or not isinstance(created.outcome, Mapping)
            or created.outcome.get("kind") != "h1_doppler_share_trial_create"
            or created.outcome.get("reviewed_trial_ref") != trial._PROFILE_REF
            or created.outcome.get("private_capture_ref") != req.private_capture_ref
            or received is None or received.state != "completed"
            or not isinstance(received.outcome, Mapping)
            or received.outcome.get("kind") != "h1_doppler_share_trial_receive_page"
            or received.outcome.get("reviewed_trial_ref") != trial._PROFILE_REF
            or received.outcome.get("source_capture_ref") != req.private_capture_ref
            or received.outcome.get("private_page_ref") != req.private_page_ref
            or received.outcome.get("h1_review_ref") != created.outcome.get("h1_review_ref")
        ):
            raise DopplerEffectDenied("doppler_effect_source_proof_unavailable")
        private_store = DopplerPrivateShareStore()
        capture = private_store.load(req.private_capture_ref)
        response_store = DopplerPrivateResponseStore()
        response_store.preflight()
        source_page = response_store.load_response(req.private_page_ref)
        if (
            capture.receipt_id != created.receipt_id
            or created.context.envelope_ref != stable_hash(
                "behavioral_receipt_envelope", capture.envelope_id,
            )
            or capture.reviewed_form_ref != discovery._FORM_REF
            or capture.h1_review_ref != created.outcome.get("h1_review_ref")
            or source_page.receipt_id != received.receipt_id
            or received.context.envelope_ref != stable_hash(
                "behavioral_receipt_envelope", source_page.envelope_id,
            )
            or source_page.reviewed_form_ref != discovery._FORM_REF
            or source_page.h1_review_ref != received.outcome.get("h1_review_ref")
            or source_page.status != 200
            or "text/html" not in source_page.headers.get("content-type", "").lower()
            or hashlib.sha256(source_page.body).hexdigest() != received.outcome.get("page_body_sha256")
        ):
            raise DopplerEffectDenied("doppler_effect_private_source_changed")
        source_envelope = get_envelope(capture.envelope_id)
        page_envelope = get_envelope(source_page.envelope_id)
        if (
            source_envelope is None or not source_envelope.signature_is_valid()
            or source_envelope.target_handle != "doppler"
            or source_envelope.authorized_origins != [ORIGIN]
            or source_envelope.researcher_identity != envelope.researcher_identity
            or not source_envelope.permits_workflow(trial._CREATE_WORKFLOW)
            or page_envelope is None or not page_envelope.signature_is_valid()
            or page_envelope.target_handle != "doppler"
            or page_envelope.authorized_origins != [ORIGIN]
            or page_envelope.researcher_identity != envelope.researcher_identity
            or not page_envelope.permits_workflow(trial._RECEIVE_WORKFLOW)
        ):
            raise DopplerEffectDenied("doppler_effect_researcher_binding_changed")
        _, source_page_ref = _parse_receive_page(source_page.body, capture.link)
        url = capture.link.request_url
        snapshot = await asyncio.to_thread(
            fetch_h1_active_snapshot, h1_client,
            handle="doppler", target_url=url,
        )
        admission = snapshot.admit(envelope)
        review_ref = snapshot.required_basis_marker
        if (
            snapshot.target_origin != ORIGIN or not admission.allows(url)
            or review_ref != created.outcome.get("h1_review_ref")
        ):
            raise DopplerEffectDenied("doppler_effect_h1_scope_denied")
        fingerprint = _fingerprint(req.private_capture_ref)
        reservation = receipts.reserve(
            fingerprint,
            context=redacted_receipt_context(
                target_origin=ORIGIN, envelope_id=envelope.envelope_id,
                source_persona_id="anonymous", peer_persona_id="anonymous",
            ),
        )
        if not reservation.created or reservation.reservation_token is None:
            raise DopplerEffectDenied("doppler_effect_receipt_spent")
        state = _DispatchState()
        try:
            budget = ProofBudget(
                max_total_requests=3, max_requests_per_endpoint=3,
                max_cross_object_reads=0, max_privilege_mutations=3,
                max_creates=0, allow_delete=False,
                allow_real_user_data_access=False,
            )
            pacer = H1RequestPacer(minimum_interval_seconds=1.0)

            async def checked_request(
                client: httpx.AsyncClient, *, method: str,
                body: bytes | None = None, on_dispatch: Any = None,
            ) -> tuple[int, bytes, dict[str, str]]:
                await pacer.before_request()
                current = await asyncio.to_thread(
                    fetch_h1_active_snapshot, h1_client,
                    handle="doppler", target_url=url,
                )
                refreshed = current.admit(
                    envelope, expected_review_digest=snapshot.review_digest,
                )
                if (
                    current.target_origin != ORIGIN
                    or current.required_basis_marker != review_ref
                    or not refreshed.allows(url)
                ):
                    raise DopplerEffectDenied("doppler_effect_h1_review_changed")

                def allowed(target: str) -> bool:
                    return bool(
                        target == url and admission.allows(target)
                        and refreshed.allows(target)
                        and envelope.is_approved()
                        and envelope.authorized_origins == [ORIGIN]
                        and envelope.permits_workflow(_WORKFLOW)
                    )

                return await discovery._bounded_request(
                    client, method=method, url=url, authorize=allowed,
                    limit=_MAX_RESPONSE_BYTES, pacer=pacer, budget=budget,
                    action_class=PRIVILEGE_MUTATION, body=body,
                    on_dispatch=on_dispatch, pacer_slot_reserved=True,
                    post_referer=url,
                )

            async with create_async_client(
                verify=True, trust_env=False, timeout=httpx.Timeout(20.0),
            ) as client:
                page_status, page_body, page_headers = await checked_request(
                    client, method="GET",
                    on_dispatch=lambda: setattr(state, "get_dispatched", True),
                )
                live_page = response_store.save_response(
                    receipt_id=reservation.receipt.receipt_id,
                    envelope_id=envelope.envelope_id,
                    reviewed_form_ref=discovery._FORM_REF,
                    h1_review_ref=review_ref, status=page_status,
                    headers=page_headers, body=page_body,
                )
                state.private_live_page_ref = live_page.diagnostic_ref
                if (
                    page_status != 200
                    or "text/html" not in page_headers.get("content-type", "").lower()
                ):
                    raise DopplerEffectDenied("doppler_effect_live_page_unconfirmed")
                csrf, live_page_ref = _parse_receive_page(page_body, capture.link)
                if live_page_ref != source_page_ref:
                    raise DopplerEffectDenied("doppler_effect_page_contract_changed")
                first_body = json.dumps({
                    "hashed_password": capture.payload.hashed_password,
                    "_csrf": csrf,
                }, separators=(",", ":")).encode("utf-8")
                first_status, first_bytes, first_headers = await checked_request(
                    client, method="POST", body=first_body,
                    on_dispatch=lambda: setattr(state, "first_post_dispatched", True),
                )
                first_response = response_store.save_response(
                    receipt_id=reservation.receipt.receipt_id,
                    envelope_id=envelope.envelope_id,
                    reviewed_form_ref=discovery._FORM_REF,
                    h1_review_ref=review_ref, status=first_status,
                    headers=first_headers, body=first_bytes,
                )
                state.private_first_response_ref = first_response.diagnostic_ref
                if (
                    first_status != 200
                    or not discovery._json_response_media_type(first_headers)
                ):
                    raise DopplerEffectDenied("doppler_effect_first_read_unconfirmed")
                first_value = _response_json(first_bytes)
                if not _owned_canary(first_value, capture.payload):
                    raise DopplerEffectDenied("doppler_effect_first_canary_unconfirmed")
                rotated_csrf = _csrf(first_value.get("csrf"))
                replay_body = json.dumps({
                    "hashed_password": capture.payload.hashed_password,
                    "_csrf": rotated_csrf,
                }, separators=(",", ":")).encode("utf-8")
                replay_status, replay_bytes, replay_headers = await checked_request(
                    client, method="POST", body=replay_body,
                    on_dispatch=lambda: setattr(state, "replay_post_dispatched", True),
                )
                replay_response = response_store.save_response(
                    receipt_id=reservation.receipt.receipt_id,
                    envelope_id=envelope.envelope_id,
                    reviewed_form_ref=discovery._FORM_REF,
                    h1_review_ref=review_ref, status=replay_status,
                    headers=replay_headers, body=replay_bytes,
                )
                state.private_replay_response_ref = replay_response.diagnostic_ref
                replay_owned = False
                replay_denied = False
                if discovery._json_response_media_type(replay_headers):
                    try:
                        replay_value = _response_json(replay_bytes)
                    except DopplerEffectDenied:
                        replay_value = {}
                    replay_owned = bool(
                        replay_status == 200
                        and _owned_canary(replay_value, capture.payload)
                    )
                    replay_denied = _replay_denial(replay_value, replay_status)
                if not replay_owned and not replay_denied:
                    replay_denied = _html_expired_denial(
                        replay_status, replay_headers, replay_bytes,
                    )
                status = (
                    "replay_effect_observed" if replay_owned
                    else "replay_denied_observed" if replay_denied
                    else "replay_inconclusive"
                )
                outcome = {
                    "kind": "h1_doppler_share_effect",
                    "schema_version": 1,
                    "status": status,
                    "target_ref": _TARGET_REF,
                    "reviewed_effect_ref": _EFFECT_REF,
                    "source_capture_ref": req.private_capture_ref,
                    "source_page_ref": req.private_page_ref,
                    "h1_review_ref": review_ref,
                    "page_contract_ref": live_page_ref,
                    "private_live_page_ref": live_page.diagnostic_ref,
                    "private_first_response_ref": first_response.diagnostic_ref,
                    "private_replay_response_ref": replay_response.diagnostic_ref,
                    "application_request_count": 3,
                    "first_owned_canary_verified": True,
                    "replay_owned_canary_verified": replay_owned,
                    "replay_denial_observed": replay_denied,
                    "cleanup_verified": False,
                    "orphaned_owned_state_possible": True,
                    "finding_authority": False,
                    "promotion_authority": False,
                }
            completed = receipts.complete(
                fingerprint, reservation_token=reservation.reservation_token,
                outcome=outcome,
            )
        except BaseException:
            try:
                receipts.abort(
                    fingerprint,
                    reservation_token=reservation.reservation_token,
                    reason="h1_doppler_share_effect_incomplete",
                    terminal_evidence=_terminal(state, req, review_ref),
                )
            except ReceiptStoreError:
                pass
            raise
        if completed.outcome is None:
            raise DopplerEffectDenied("doppler_effect_receipt_unavailable")
        return {"receipt_id": completed.receipt_id, **completed.outcome}
    except (
        AuthorizationDenied, DopplerEffectDenied,
        discovery.DopplerDiscoveryDenied, DopplerShareCryptoDenied,
        DopplerPrivateStoreError, H1ActiveAdmissionError,
        ReceiptStoreError, ValueError,
    ) as exc:
        detail = str(exc) if isinstance(exc, DopplerEffectDenied) else "doppler_effect_denied"
        raise HTTPException(status_code=409, detail=detail) from exc


@router.get("/h1-doppler-share-effect/replay-continuation-profile")
async def doppler_share_replay_continuation_profile(
    _: bool = Depends(verify_sensitive_token),
) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "target_origin": ORIGIN,
        "reviewed_replay_ref": _REPLAY_REF,
        "source_effect_ref": _EFFECT_REF,
        "workflow": _REPLAY_WORKFLOW,
        "maximum_application_requests": 2,
        "maximum_replay_posts": 1,
        "source_first_owned_canary_required": True,
        "cleanup_verified": False,
        "finding_authority": False,
        "promotion_authority": False,
    }


@router.post("/h1-doppler-share-effect/replay-continuation")
async def run_doppler_share_replay_continuation(
    req: ReplayContinuationRequest,
    _: bool = Depends(verify_sensitive_token),
) -> dict[str, Any]:
    if req.reviewed_replay_ref != _REPLAY_REF:
        raise HTTPException(status_code=409, detail="doppler_replay_profile_changed")
    try:
        h1_client = HackerOneClient()
        envelope = trial._envelope(
            req.envelope_id, _REPLAY_WORKFLOW, h1_client.credential_username(),
        )
        receipts = BehavioralReceiptStore()
        receipts.preflight()
        created = receipts.load(trial._CREATE_FINGERPRINT)
        received = receipts.load(trial._receive_fingerprint(req.private_capture_ref))
        source = receipts.load(_fingerprint(req.private_capture_ref))
        terminal = source.terminal_evidence if source is not None else None
        if (
            created is None or created.state != "completed"
            or not isinstance(created.outcome, Mapping)
            or created.outcome.get("kind") != "h1_doppler_share_trial_create"
            or created.outcome.get("reviewed_trial_ref") != trial._PROFILE_REF
            or created.outcome.get("private_capture_ref") != req.private_capture_ref
            or received is None or received.state != "completed"
            or not isinstance(received.outcome, Mapping)
            or received.outcome.get("kind") != "h1_doppler_share_trial_receive_page"
            or received.outcome.get("reviewed_trial_ref") != trial._PROFILE_REF
            or received.outcome.get("source_capture_ref") != req.private_capture_ref
            or source is None or source.state != "aborted"
            or source.abort_reason != "h1_doppler_share_effect_incomplete"
            or not isinstance(terminal, Mapping)
            or terminal.get("kind") != "h1_doppler_share_effect_terminal"
            or terminal.get("schema_version") != 1
            or terminal.get("target_ref") != _TARGET_REF
            or terminal.get("reviewed_effect_ref") != _EFFECT_REF
            or terminal.get("source_capture_ref") != req.private_capture_ref
            or terminal.get("source_page_ref") != received.outcome.get("private_page_ref")
            or terminal.get("h1_review_ref") != created.outcome.get("h1_review_ref")
            or terminal.get("h1_review_ref") != received.outcome.get("h1_review_ref")
            or terminal.get("get_dispatched") is not True
            or terminal.get("first_post_dispatched") is not True
            or terminal.get("replay_post_dispatched") is not False
            or terminal.get("private_live_page_ref") is None
            or terminal.get("private_first_response_ref") != req.private_first_response_ref
            or terminal.get("private_replay_response_ref") is not None
        ):
            raise DopplerEffectDenied("doppler_replay_source_proof_unavailable")
        capture = DopplerPrivateShareStore().load(req.private_capture_ref)
        response_store = DopplerPrivateResponseStore()
        response_store.preflight()
        source_page = response_store.load_response(terminal["source_page_ref"])
        first = response_store.load_response(req.private_first_response_ref)
        if (
            capture.receipt_id != created.receipt_id
            or created.context.envelope_ref != stable_hash(
                "behavioral_receipt_envelope", capture.envelope_id,
            )
            or capture.reviewed_form_ref != discovery._FORM_REF
            or capture.h1_review_ref != terminal.get("h1_review_ref")
            or source_page.receipt_id != received.receipt_id
            or received.context.envelope_ref != stable_hash(
                "behavioral_receipt_envelope", source_page.envelope_id,
            )
            or source_page.reviewed_form_ref != discovery._FORM_REF
            or source_page.h1_review_ref != terminal.get("h1_review_ref")
            or source_page.status != 200
            or "text/html" not in source_page.headers.get("content-type", "").lower()
            or hashlib.sha256(source_page.body).hexdigest()
            != received.outcome.get("page_body_sha256")
            or first.receipt_id != source.receipt_id
            or source.context.envelope_ref != stable_hash(
                "behavioral_receipt_envelope", first.envelope_id,
            )
            or first.reviewed_form_ref != discovery._FORM_REF
            or first.h1_review_ref != terminal.get("h1_review_ref")
            or first.status != 200
            or not discovery._json_response_media_type(first.headers)
        ):
            raise DopplerEffectDenied("doppler_replay_private_source_changed")
        create_envelope = get_envelope(capture.envelope_id)
        page_envelope = get_envelope(source_page.envelope_id)
        first_envelope = get_envelope(first.envelope_id)
        if (
            create_envelope is None or not create_envelope.signature_is_valid()
            or create_envelope.target_handle != "doppler"
            or create_envelope.authorized_origins != [ORIGIN]
            or create_envelope.researcher_identity != envelope.researcher_identity
            or not create_envelope.permits_workflow(trial._CREATE_WORKFLOW)
            or page_envelope is None or not page_envelope.signature_is_valid()
            or page_envelope.target_handle != "doppler"
            or page_envelope.authorized_origins != [ORIGIN]
            or page_envelope.researcher_identity != envelope.researcher_identity
            or not page_envelope.permits_workflow(trial._RECEIVE_WORKFLOW)
            or first_envelope is None or not first_envelope.signature_is_valid()
            or first_envelope.target_handle != "doppler"
            or first_envelope.authorized_origins != [ORIGIN]
            or first_envelope.researcher_identity != envelope.researcher_identity
            or not first_envelope.permits_workflow(_WORKFLOW)
        ):
            raise DopplerEffectDenied("doppler_replay_researcher_binding_changed")
        first_value = _response_json(first.body)
        if (
            not _owned_canary(first_value, capture.payload)
            or first_value.get("success") is not True
            or first_value.get("views_left") != "This link has now expired."
            or "csrf" in first_value
        ):
            raise DopplerEffectDenied("doppler_replay_first_effect_unconfirmed")
        url = capture.link.request_url
        if _SHARE_PATH.fullmatch(capture.link.path) is None:
            raise DopplerEffectDenied("doppler_replay_link_path_unreviewed")
        snapshot = await asyncio.to_thread(
            fetch_h1_active_snapshot, h1_client,
            handle="doppler", target_url=trial.HOME,
        )
        admission = snapshot.admit(envelope)
        review_ref = snapshot.required_basis_marker
        if (
            snapshot.target_origin != ORIGIN
            or review_ref != terminal.get("h1_review_ref")
            or not all(admission.allows(target) for target in (trial.HOME, url))
        ):
            raise DopplerEffectDenied("doppler_replay_h1_scope_denied")
        fingerprint = _replay_fingerprint(req.private_capture_ref)
        reservation = receipts.reserve(
            fingerprint,
            context=redacted_receipt_context(
                target_origin=ORIGIN, envelope_id=envelope.envelope_id,
                source_persona_id="anonymous", peer_persona_id="anonymous",
            ),
        )
        if not reservation.created or reservation.reservation_token is None:
            raise DopplerEffectDenied("doppler_replay_receipt_spent")
        state = _ReplayState()
        try:
            budget = ProofBudget(
                max_total_requests=2, max_requests_per_endpoint=1,
                max_cross_object_reads=0, max_privilege_mutations=1,
                max_creates=0, allow_delete=False,
                allow_real_user_data_access=False,
            )
            pacer = H1RequestPacer(minimum_interval_seconds=1.0)

            async def checked_request(
                client: httpx.AsyncClient, *, method: str, target: str,
                body: bytes | None = None, on_dispatch: Any = None,
            ) -> tuple[int, bytes, dict[str, str]]:
                await pacer.before_request()
                current = await asyncio.to_thread(
                    fetch_h1_active_snapshot, h1_client,
                    handle="doppler", target_url=target,
                )
                refreshed = current.admit(
                    envelope, expected_review_digest=snapshot.review_digest,
                )
                if (
                    current.target_origin != ORIGIN
                    or current.required_basis_marker != review_ref
                    or not all(refreshed.allows(item) for item in (trial.HOME, url))
                ):
                    raise DopplerEffectDenied("doppler_replay_h1_review_changed")

                def allowed(request_url: str) -> bool:
                    return bool(
                        request_url == target and admission.allows(request_url)
                        and refreshed.allows(request_url)
                        and envelope.is_approved()
                        and envelope.authorized_origins == [ORIGIN]
                        and envelope.permits_workflow(_REPLAY_WORKFLOW)
                    )

                return await discovery._bounded_request(
                    client, method=method, url=target, authorize=allowed,
                    limit=_MAX_RESPONSE_BYTES, pacer=pacer, budget=budget,
                    action_class=SAFE_READ if method == "GET" else PRIVILEGE_MUTATION,
                    body=body, on_dispatch=on_dispatch,
                    pacer_slot_reserved=True, post_referer=url if method == "POST" else trial.HOME,
                )

            async with create_async_client(
                verify=True, trust_env=False, timeout=httpx.Timeout(20.0),
            ) as client:
                home_status, home_body, home_headers = await checked_request(
                    client, method="GET", target=trial.HOME,
                    on_dispatch=lambda: setattr(state, "home_get_dispatched", True),
                )
                private_home = response_store.save_response(
                    receipt_id=reservation.receipt.receipt_id,
                    envelope_id=envelope.envelope_id,
                    reviewed_form_ref=discovery._FORM_REF,
                    h1_review_ref=review_ref, status=home_status,
                    headers=home_headers, body=home_body,
                )
                state.private_home_ref = private_home.diagnostic_ref
                if (
                    home_status != 200
                    or "text/html" not in home_headers.get("content-type", "").lower()
                ):
                    raise DopplerEffectDenied("doppler_replay_home_unconfirmed")
                csrf, home_page_ref = discovery._parse_page(home_body)
                wire = json.dumps({
                    "hashed_password": capture.payload.hashed_password,
                    "_csrf": csrf,
                }, separators=(",", ":")).encode("utf-8")
                replay_status, replay_bytes, replay_headers = await checked_request(
                    client, method="POST", target=url, body=wire,
                    on_dispatch=lambda: setattr(state, "replay_post_dispatched", True),
                )
                private_replay = response_store.save_response(
                    receipt_id=reservation.receipt.receipt_id,
                    envelope_id=envelope.envelope_id,
                    reviewed_form_ref=discovery._FORM_REF,
                    h1_review_ref=review_ref, status=replay_status,
                    headers=replay_headers, body=replay_bytes,
                )
                state.private_replay_response_ref = private_replay.diagnostic_ref
                replay_owned = False
                replay_denied = False
                if discovery._json_response_media_type(replay_headers):
                    try:
                        replay_value = _response_json(replay_bytes)
                    except DopplerEffectDenied:
                        replay_value = {}
                    replay_owned = bool(
                        replay_status == 200
                        and _owned_canary(replay_value, capture.payload)
                    )
                    replay_denied = _replay_denial(replay_value, replay_status)
                if not replay_owned and not replay_denied:
                    replay_denied = _html_expired_denial(
                        replay_status, replay_headers, replay_bytes,
                    )
                status = (
                    "replay_effect_observed" if replay_owned
                    else "replay_denied_observed" if replay_denied
                    else "replay_inconclusive"
                )
                outcome = {
                    "kind": "h1_doppler_share_replay_continuation",
                    "schema_version": 1,
                    "status": status,
                    "target_ref": _TARGET_REF,
                    "reviewed_replay_ref": _REPLAY_REF,
                    "source_capture_ref": req.private_capture_ref,
                    "source_effect_ref": _EFFECT_REF,
                    "source_first_response_ref": req.private_first_response_ref,
                    "h1_review_ref": review_ref,
                    "home_page_ref": home_page_ref,
                    "private_home_ref": private_home.diagnostic_ref,
                    "private_replay_response_ref": private_replay.diagnostic_ref,
                    "application_request_count": 2,
                    "first_owned_canary_verified": True,
                    "replay_owned_canary_verified": replay_owned,
                    "replay_denial_observed": replay_denied,
                    "cleanup_verified": False,
                    "orphaned_owned_state_possible": True,
                    "finding_authority": False,
                    "promotion_authority": False,
                }
            completed = receipts.complete(
                fingerprint, reservation_token=reservation.reservation_token,
                outcome=outcome,
            )
        except BaseException:
            try:
                receipts.abort(
                    fingerprint, reservation_token=reservation.reservation_token,
                    reason="h1_doppler_share_replay_continuation_incomplete",
                    terminal_evidence=_replay_terminal(state, req, review_ref),
                )
            except ReceiptStoreError:
                pass
            raise
        if completed.outcome is None:
            raise DopplerEffectDenied("doppler_replay_receipt_unavailable")
        return {"receipt_id": completed.receipt_id, **completed.outcome}
    except (
        AuthorizationDenied, DopplerEffectDenied,
        discovery.DopplerDiscoveryDenied, DopplerShareCryptoDenied,
        DopplerPrivateStoreError, H1ActiveAdmissionError,
        ReceiptStoreError, ValueError,
    ) as exc:
        detail = str(exc) if isinstance(exc, DopplerEffectDenied) else "doppler_replay_denied"
        raise HTTPException(status_code=409, detail=detail) from exc


@router.get("/h1-doppler-share-effect/two-session-profile")
async def doppler_share_two_session_profile(
    _: bool = Depends(verify_sensitive_token),
) -> dict[str, Any]:
    return {
        "schema_version": 2,
        "target_origin": ORIGIN,
        "reviewed_effect_ref": _TWO_SESSION_REF,
        "source_trial_ref": trial._PROFILE_REF_V3,
        "workflow": _TWO_SESSION_WORKFLOW,
        "request_order": ["GET A", "GET B", "POST A", "POST B"],
        "maximum_application_requests": 4,
        "maximum_creates": 0,
        "independent_receive_sessions_required": True,
        "first_read_exhaustion_signal_required": True,
        "cleanup_verified": False,
        "finding_authority": False,
        "promotion_authority": False,
    }


@router.post("/h1-doppler-share-effect/two-session-run")
async def run_doppler_share_two_session_effect(
    req: TwoSessionEffectRequest,
    _: bool = Depends(verify_sensitive_token),
) -> dict[str, Any]:
    if req.reviewed_effect_ref != _TWO_SESSION_REF:
        raise HTTPException(status_code=409, detail="doppler_two_session_profile_changed")
    try:
        h1_client = HackerOneClient()
        envelope = trial._envelope(
            req.envelope_id, _TWO_SESSION_WORKFLOW,
            h1_client.credential_username(),
        )
        receipts = BehavioralReceiptStore()
        receipts.preflight()
        created = receipts.load(trial._CREATE_FINGERPRINT_V3)
        if (
            created is None or created.state != "completed"
            or not isinstance(created.outcome, Mapping)
            or created.outcome.get("kind") != "h1_doppler_share_trial_create"
            or created.outcome.get("reviewed_trial_ref") != trial._PROFILE_REF_V3
            or created.outcome.get("private_capture_ref") != req.private_capture_ref
        ):
            raise DopplerEffectDenied("doppler_two_session_source_proof_unavailable")
        capture = DopplerPrivateShareStore().load(req.private_capture_ref)
        response_store = DopplerPrivateResponseStore()
        response_store.preflight_capacity(4)
        if (
            capture.receipt_id != created.receipt_id
            or created.context.envelope_ref != stable_hash(
                "behavioral_receipt_envelope", capture.envelope_id,
            )
            or capture.reviewed_form_ref != discovery._FORM_REF
            or capture.h1_review_ref != created.outcome.get("h1_review_ref")
            or _SHARE_PATH.fullmatch(capture.link.path) is None
        ):
            raise DopplerEffectDenied("doppler_two_session_private_source_changed")
        create_envelope = get_envelope(capture.envelope_id)
        if (
            create_envelope is None or not create_envelope.signature_is_valid()
            or create_envelope.target_handle != "doppler"
            or create_envelope.authorized_origins != [ORIGIN]
            or create_envelope.researcher_identity != envelope.researcher_identity
            or not create_envelope.permits_workflow(trial._CREATE_WORKFLOW_V3)
        ):
            raise DopplerEffectDenied("doppler_two_session_researcher_binding_changed")
        url = capture.link.request_url
        snapshot = await asyncio.to_thread(
            fetch_h1_active_snapshot, h1_client,
            handle="doppler", target_url=url,
        )
        admission = snapshot.admit(envelope)
        review_ref = snapshot.required_basis_marker
        if (
            snapshot.target_origin != ORIGIN
            or review_ref != created.outcome.get("h1_review_ref")
            or not admission.allows(url)
        ):
            raise DopplerEffectDenied("doppler_two_session_h1_scope_denied")
        fingerprint = _two_session_fingerprint(req.private_capture_ref)
        reservation = receipts.reserve(
            fingerprint,
            context=redacted_receipt_context(
                target_origin=ORIGIN, envelope_id=envelope.envelope_id,
                source_persona_id="anonymous", peer_persona_id="anonymous",
            ),
        )
        if not reservation.created or reservation.reservation_token is None:
            raise DopplerEffectDenied("doppler_two_session_receipt_spent")
        state = _TwoSessionState()
        try:
            budget = ProofBudget(
                max_total_requests=4, max_requests_per_endpoint=4,
                max_cross_object_reads=0, max_privilege_mutations=4,
                max_creates=0, allow_delete=False,
                allow_real_user_data_access=False,
            )
            pacer = H1RequestPacer(minimum_interval_seconds=1.0)

            async def checked_request(
                client: httpx.AsyncClient, *, method: str,
                body: bytes | None = None, on_dispatch: Any = None,
                expected_cookie_header: str | None = None,
            ) -> tuple[int, bytes, dict[str, str]]:
                await pacer.before_request()
                current = await asyncio.to_thread(
                    fetch_h1_active_snapshot, h1_client,
                    handle="doppler", target_url=url,
                )
                refreshed = current.admit(
                    envelope, expected_review_digest=snapshot.review_digest,
                )
                if (
                    current.target_origin != ORIGIN
                    or current.required_basis_marker != review_ref
                    or not refreshed.allows(url)
                ):
                    raise DopplerEffectDenied("doppler_two_session_h1_review_changed")

                def allowed(target: str) -> bool:
                    return bool(
                        target == url and admission.allows(target)
                        and refreshed.allows(target)
                        and envelope.is_approved()
                        and envelope.authorized_origins == [ORIGIN]
                        and envelope.permits_workflow(_TWO_SESSION_WORKFLOW)
                    )

                return await discovery._bounded_request(
                    client, method=method, url=url, authorize=allowed,
                    limit=_MAX_RESPONSE_BYTES, pacer=pacer, budget=budget,
                    action_class=PRIVILEGE_MUTATION, body=body,
                    on_dispatch=on_dispatch, pacer_slot_reserved=True,
                    post_referer=url,
                    expected_cookie_header=expected_cookie_header,
                )

            def save_response(
                status: int, body: bytes, headers: dict[str, str],
            ) -> str:
                return response_store.save_response(
                    receipt_id=reservation.receipt.receipt_id,
                    envelope_id=envelope.envelope_id,
                    reviewed_form_ref=discovery._FORM_REF,
                    h1_review_ref=review_ref, status=status,
                    headers=headers, body=body,
                ).diagnostic_ref

            await trial._pace_after_create(created.updated_at)
            async with create_async_client(
                verify=True, trust_env=False, timeout=httpx.Timeout(20.0),
            ) as client_a:
                async with create_async_client(
                    verify=True, trust_env=False, timeout=httpx.Timeout(20.0),
                ) as client_b:
                    page_a_status, page_a_body, page_a_headers = await checked_request(
                        client_a, method="GET",
                        on_dispatch=lambda: setattr(state, "get_a_dispatched", True),
                    )
                    state.private_page_a_ref = save_response(
                        page_a_status, page_a_body, page_a_headers,
                    )
                    if (
                        page_a_status != 200
                        or "text/html" not in page_a_headers.get("content-type", "").lower()
                    ):
                        raise DopplerEffectDenied("doppler_two_session_page_a_unconfirmed")
                    csrf_a, page_ref_a = _parse_receive_page(page_a_body, capture.link)
                    page_b_status, page_b_body, page_b_headers = await checked_request(
                        client_b, method="GET",
                        on_dispatch=lambda: setattr(state, "get_b_dispatched", True),
                    )
                    state.private_page_b_ref = save_response(
                        page_b_status, page_b_body, page_b_headers,
                    )
                    if (
                        page_b_status != 200
                        or "text/html" not in page_b_headers.get("content-type", "").lower()
                    ):
                        raise DopplerEffectDenied("doppler_two_session_page_b_unconfirmed")
                    csrf_b, page_ref_b = _parse_receive_page(page_b_body, capture.link)
                    cookies_a = tuple(sorted(
                        (cookie.name, cookie.value, cookie.domain, cookie.path)
                        for cookie in client_a.cookies.jar
                    ))
                    cookies_b = tuple(sorted(
                        (cookie.name, cookie.value, cookie.domain, cookie.path)
                        for cookie in client_b.cookies.jar
                    ))
                    first_body = json.dumps({
                        "hashed_password": capture.payload.hashed_password,
                        "_csrf": csrf_a,
                    }, separators=(",", ":")).encode("utf-8")
                    replay_body = json.dumps({
                        "hashed_password": capture.payload.hashed_password,
                        "_csrf": csrf_b,
                    }, separators=(",", ":")).encode("utf-8")
                    post_cookie_a = discovery._build_request(
                        client_a, method="POST", url=url, body=first_body,
                        post_referer=url,
                    ).headers.get("cookie")
                    post_cookie_b = discovery._build_request(
                        client_b, method="POST", url=url, body=replay_body,
                        post_referer=url,
                    ).headers.get("cookie")
                    if (
                        page_ref_a != page_ref_b or csrf_a == csrf_b
                        or not cookies_a or not cookies_b or cookies_a == cookies_b
                        or not post_cookie_a or not post_cookie_b
                        or post_cookie_a == post_cookie_b
                    ):
                        raise DopplerEffectDenied("doppler_two_session_sessions_unconfirmed")
                    first_status, first_bytes, first_headers = await checked_request(
                        client_a, method="POST", body=first_body,
                        expected_cookie_header=post_cookie_a,
                        on_dispatch=lambda: setattr(state, "first_post_dispatched", True),
                    )
                    state.private_first_response_ref = save_response(
                        first_status, first_bytes, first_headers,
                    )
                    if (
                        first_status != 200
                        or not discovery._json_response_media_type(first_headers)
                    ):
                        raise DopplerEffectDenied("doppler_two_session_first_read_unconfirmed")
                    first_value = _response_json(first_bytes)
                    if (
                        first_value.get("success") is not True
                        or not _owned_canary(first_value, capture.payload)
                    ):
                        raise DopplerEffectDenied("doppler_two_session_first_canary_unconfirmed")
                    if first_value.get("views_left") != _FIRST_EXHAUSTED:
                        raise DopplerEffectDenied("doppler_two_session_first_exhaustion_unconfirmed")
                    replay_status, replay_bytes, replay_headers = await checked_request(
                        client_b, method="POST", body=replay_body,
                        expected_cookie_header=post_cookie_b,
                        on_dispatch=lambda: setattr(state, "replay_post_dispatched", True),
                    )
                    state.private_replay_response_ref = save_response(
                        replay_status, replay_bytes, replay_headers,
                    )
                    replay_owned = False
                    replay_denied = False
                    if discovery._json_response_media_type(replay_headers):
                        try:
                            replay_value = _response_json(replay_bytes)
                        except DopplerEffectDenied:
                            replay_value = {}
                        replay_owned = bool(
                            replay_status == 200
                            and replay_value.get("success") is True
                            and _owned_canary(replay_value, capture.payload)
                        )
                        replay_denied = _replay_denial(replay_value, replay_status)
                    if not replay_owned and not replay_denied:
                        replay_denied = _html_expired_denial(
                            replay_status, replay_headers, replay_bytes,
                        )
                    status = (
                        "replay_effect_observed" if replay_owned
                        else "replay_denied_observed" if replay_denied
                        else "replay_inconclusive"
                    )
                    outcome = {
                        "kind": "h1_doppler_share_two_session_effect",
                        "schema_version": 2,
                        "status": status,
                        "target_ref": _TARGET_REF,
                        "reviewed_effect_ref": _TWO_SESSION_REF,
                        "source_capture_ref": req.private_capture_ref,
                        "source_create_ref": trial._PROFILE_REF_V3,
                        "h1_review_ref": review_ref,
                        "page_contract_ref": page_ref_a,
                        "private_page_a_ref": state.private_page_a_ref,
                        "private_page_b_ref": state.private_page_b_ref,
                        "private_first_response_ref": state.private_first_response_ref,
                        "private_replay_response_ref": state.private_replay_response_ref,
                        "application_request_count": 4,
                        "first_owned_canary_verified": True,
                        "replay_owned_canary_verified": replay_owned,
                        "replay_denial_observed": replay_denied,
                        "cleanup_verified": False,
                        "orphaned_owned_state_possible": True,
                        "finding_authority": False,
                        "promotion_authority": False,
                    }
            completed = receipts.complete(
                fingerprint, reservation_token=reservation.reservation_token,
                outcome=outcome,
            )
        except BaseException:
            try:
                receipts.abort(
                    fingerprint, reservation_token=reservation.reservation_token,
                    reason="h1_doppler_share_two_session_effect_incomplete",
                    terminal_evidence=_two_session_terminal(state, req, review_ref),
                )
            except ReceiptStoreError:
                pass
            raise
        if completed.outcome is None:
            raise DopplerEffectDenied("doppler_two_session_receipt_unavailable")
        return {"receipt_id": completed.receipt_id, **completed.outcome}
    except (
        AuthorizationDenied, DopplerEffectDenied,
        discovery.DopplerDiscoveryDenied, DopplerShareCryptoDenied,
        DopplerPrivateStoreError, H1ActiveAdmissionError,
        ReceiptStoreError, ValueError,
    ) as exc:
        detail = str(exc) if isinstance(exc, DopplerEffectDenied) else "doppler_two_session_denied"
        raise HTTPException(status_code=409, detail=detail) from exc


@router.get("/h1-doppler-share-effect/race-profile")
async def doppler_share_race_profile(
    _: bool = Depends(verify_sensitive_token),
) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "target_origin": ORIGIN,
        "reviewed_effect_ref": _RACE_REF,
        "source_trial_ref": trial._PROFILE_REF_V4,
        "workflow": _RACE_WORKFLOW,
        "request_order": ["GET A", "GET B", "paired POST A and POST B"],
        "maximum_application_requests": 4,
        "maximum_creates": 0,
        "independent_receive_sessions_required": True,
        "one_pacing_slot_for_pair": True,
        "server_overlap_verified": False,
        "cleanup_verified": False,
        "finding_authority": False,
        "promotion_authority": False,
    }


@router.post("/h1-doppler-share-effect/race-run")
async def run_doppler_share_race_effect(
    req: RaceEffectRequest,
    _: bool = Depends(verify_sensitive_token),
) -> dict[str, Any]:
    if req.reviewed_effect_ref != _RACE_REF:
        raise HTTPException(status_code=409, detail="doppler_race_profile_changed")
    return await _run_race_effect(
        req, effect_ref=_RACE_REF, workflow=_RACE_WORKFLOW,
        create_ref=trial._PROFILE_REF_V4,
        create_workflow=trial._CREATE_WORKFLOW_V4,
        create_fingerprint=trial._CREATE_FINGERPRINT_V4,
    )


async def _run_scan_race_effect(
    *, scan_id: str, envelope_id: str, private_capture_ref: str,
    expected_review_digest: str,
    scan_scope_filter: Callable[[str], bool],
    client_headers: Mapping[str, str],
    private_store: DopplerPrivateShareStore,
    response_store: DopplerPrivateResponseStore,
) -> dict[str, Any]:
    """Spend one paired effect for the exact internally admitted scan."""

    req = RaceEffectRequest(
        envelope_id=envelope_id, reviewed_effect_ref=_RACE_REF_SCAN,
        private_capture_ref=private_capture_ref,
    )
    return await _run_race_effect(
        req, effect_ref=_RACE_REF_SCAN, workflow=_RACE_WORKFLOW_SCAN,
        create_ref=trial._PROFILE_REF_SCAN,
        create_workflow=trial._CREATE_WORKFLOW_SCAN,
        create_fingerprint=trial._scan_create_fingerprint(scan_id),
        scan_id=scan_id, expected_review_digest=expected_review_digest,
        scan_scope_filter=scan_scope_filter, client_headers=client_headers,
        private_store_override=private_store,
        response_store_override=response_store,
    )


async def _run_race_effect(
    req: RaceEffectRequest, *, effect_ref: str, workflow: str,
    create_ref: str, create_workflow: str, create_fingerprint: str,
    scan_id: str | None = None, expected_review_digest: str | None = None,
    scan_scope_filter: Callable[[str], bool] | None = None,
    client_headers: Mapping[str, str] | None = None,
    private_store_override: DopplerPrivateShareStore | None = None,
    response_store_override: DopplerPrivateResponseStore | None = None,
) -> dict[str, Any]:
    try:
        if req.reviewed_effect_ref != effect_ref:
            raise DopplerEffectDenied("doppler_race_profile_changed")
        if effect_ref == _RACE_REF_SCAN:
            if (
                scan_id is None or workflow != _RACE_WORKFLOW_SCAN
                or create_ref != trial._PROFILE_REF_SCAN
                or create_workflow != trial._CREATE_WORKFLOW_SCAN
                or create_fingerprint != trial._scan_create_fingerprint(scan_id)
                or type(expected_review_digest) is not str
                or scan_scope_filter is None or client_headers is None
                or private_store_override is None or response_store_override is None
            ):
                raise DopplerEffectDenied("doppler_scan_race_contract_invalid")
        elif (
            effect_ref != _RACE_REF or scan_id is not None
            or expected_review_digest is not None
            or scan_scope_filter is not None or client_headers is not None
        ):
            raise DopplerEffectDenied("doppler_race_contract_invalid")
        h1_client = HackerOneClient()
        envelope = trial._envelope(
            req.envelope_id, workflow,
            h1_client.credential_username(),
        )
        receipts = BehavioralReceiptStore()
        receipts.preflight()
        created = receipts.load(create_fingerprint)
        if (
            created is None or created.state != "completed"
            or not isinstance(created.outcome, Mapping)
            or created.outcome.get("kind") != "h1_doppler_share_trial_create"
            or created.outcome.get("reviewed_trial_ref") != create_ref
            or created.outcome.get("private_capture_ref") != req.private_capture_ref
        ):
            raise DopplerEffectDenied("doppler_race_source_proof_unavailable")
        capture = (
            private_store_override or DopplerPrivateShareStore()
        ).load(req.private_capture_ref)
        response_store = response_store_override or DopplerPrivateResponseStore()
        response_store.preflight_capacity(4)
        if (
            capture.receipt_id != created.receipt_id
            or created.context.envelope_ref != stable_hash(
                "behavioral_receipt_envelope", capture.envelope_id,
            )
            or capture.reviewed_form_ref != discovery._FORM_REF
            or capture.h1_review_ref != created.outcome.get("h1_review_ref")
            or _SHARE_PATH.fullmatch(capture.link.path) is None
        ):
            raise DopplerEffectDenied("doppler_race_private_source_changed")
        create_envelope = get_envelope(capture.envelope_id)
        if (
            create_envelope is None or not create_envelope.signature_is_valid()
            or create_envelope.target_handle != "doppler"
            or create_envelope.authorized_origins != [ORIGIN]
            or create_envelope.researcher_identity != envelope.researcher_identity
            or not create_envelope.permits_workflow(create_workflow)
        ):
            raise DopplerEffectDenied("doppler_race_researcher_binding_changed")
        url = capture.link.request_url
        if scan_scope_filter is not None and not scan_scope_filter(url):
            raise DopplerEffectDenied("doppler_scan_scope_denied")
        snapshot = await asyncio.to_thread(
            fetch_h1_active_snapshot, h1_client,
            handle="doppler", target_url=url,
        )
        admission = snapshot.admit(
            envelope, expected_review_digest=expected_review_digest,
        )
        review_ref = snapshot.required_basis_marker
        if (
            snapshot.target_origin != ORIGIN
            or review_ref != created.outcome.get("h1_review_ref")
            or not admission.allows(url)
        ):
            raise DopplerEffectDenied("doppler_race_h1_scope_denied")
        fingerprint = (
            _scan_race_fingerprint(scan_id, req.private_capture_ref)
            if scan_id is not None else _race_fingerprint(req.private_capture_ref)
        )
        reservation = receipts.reserve(
            fingerprint,
            context=redacted_receipt_context(
                target_origin=ORIGIN, envelope_id=envelope.envelope_id,
                source_persona_id="anonymous", peer_persona_id="anonymous",
            ),
        )
        if not reservation.created or reservation.reservation_token is None:
            raise DopplerEffectDenied("doppler_race_receipt_spent")
        state = _RaceState()
        try:
            budget = ProofBudget(
                max_total_requests=4, max_requests_per_endpoint=4,
                max_cross_object_reads=0, max_privilege_mutations=4,
                max_creates=0, allow_delete=False,
                allow_real_user_data_access=False,
            )
            pacer = H1RequestPacer(minimum_interval_seconds=1.0)

            async def checked_request(
                client: httpx.AsyncClient, *, method: str,
                body: bytes | None = None, on_dispatch: Any = None,
                expected_cookie_header: str | None = None,
                pair_barrier: asyncio.Barrier | None = None,
                pacer_slot_reserved: bool = False,
            ) -> tuple[int, bytes, dict[str, str]]:
                if not pacer_slot_reserved:
                    await pacer.before_request()
                current = await asyncio.to_thread(
                    fetch_h1_active_snapshot, h1_client,
                    handle="doppler", target_url=url,
                )
                refreshed = current.admit(
                    envelope, expected_review_digest=snapshot.review_digest,
                )
                if (
                    current.target_origin != ORIGIN
                    or current.required_basis_marker != review_ref
                    or not refreshed.allows(url)
                ):
                    raise DopplerEffectDenied("doppler_race_h1_review_changed")

                def allowed(target: str) -> bool:
                    return bool(
                        target == url and admission.allows(target)
                        and refreshed.allows(target)
                        and (scan_scope_filter is None or scan_scope_filter(target))
                        and envelope.is_approved()
                        and envelope.authorized_origins == [ORIGIN]
                        and envelope.permits_workflow(workflow)
                    )

                async def before_dispatch() -> None:
                    if pair_barrier is None:
                        return
                    try:
                        await asyncio.wait_for(pair_barrier.wait(), timeout=3.0)
                    except (asyncio.BrokenBarrierError, TimeoutError) as exc:
                        raise discovery.DopplerDiscoveryDenied(
                            "doppler_race_pair_not_ready"
                        ) from exc

                return await discovery._bounded_request(
                    client, method=method, url=url, authorize=allowed,
                    limit=_MAX_RESPONSE_BYTES, pacer=pacer, budget=budget,
                    action_class=PRIVILEGE_MUTATION, body=body,
                    on_dispatch=on_dispatch, before_dispatch=before_dispatch,
                    pacer_slot_reserved=True, post_referer=url,
                    expected_cookie_header=expected_cookie_header,
                )

            def save_response(
                status: int, body: bytes, headers: dict[str, str],
            ) -> str:
                return response_store.save_response(
                    receipt_id=reservation.receipt.receipt_id,
                    envelope_id=envelope.envelope_id,
                    reviewed_form_ref=discovery._FORM_REF,
                    h1_review_ref=review_ref, status=status,
                    headers=headers, body=body,
                ).diagnostic_ref

            await trial._pace_after_create(created.updated_at)
            async with create_async_client(
                verify=True, trust_env=False, timeout=httpx.Timeout(20.0),
                **({"headers": dict(client_headers)} if client_headers is not None else {}),
            ) as client_a:
                async with create_async_client(
                    verify=True, trust_env=False, timeout=httpx.Timeout(20.0),
                    **({"headers": dict(client_headers)} if client_headers is not None else {}),
                ) as client_b:
                    page_a_status, page_a_body, page_a_headers = await checked_request(
                        client_a, method="GET",
                        on_dispatch=lambda: setattr(state, "get_a_dispatched", True),
                    )
                    state.private_page_a_ref = save_response(
                        page_a_status, page_a_body, page_a_headers,
                    )
                    if (
                        page_a_status != 200
                        or "text/html" not in page_a_headers.get("content-type", "").lower()
                    ):
                        raise DopplerEffectDenied("doppler_race_page_a_unconfirmed")
                    csrf_a, page_ref_a = _parse_receive_page(page_a_body, capture.link)
                    page_b_status, page_b_body, page_b_headers = await checked_request(
                        client_b, method="GET",
                        on_dispatch=lambda: setattr(state, "get_b_dispatched", True),
                    )
                    state.private_page_b_ref = save_response(
                        page_b_status, page_b_body, page_b_headers,
                    )
                    if (
                        page_b_status != 200
                        or "text/html" not in page_b_headers.get("content-type", "").lower()
                    ):
                        raise DopplerEffectDenied("doppler_race_page_b_unconfirmed")
                    csrf_b, page_ref_b = _parse_receive_page(page_b_body, capture.link)
                    cookies_a = tuple(sorted(
                        (cookie.name, cookie.value, cookie.domain, cookie.path)
                        for cookie in client_a.cookies.jar
                    ))
                    cookies_b = tuple(sorted(
                        (cookie.name, cookie.value, cookie.domain, cookie.path)
                        for cookie in client_b.cookies.jar
                    ))
                    post_body_a = json.dumps({
                        "hashed_password": capture.payload.hashed_password,
                        "_csrf": csrf_a,
                    }, separators=(",", ":")).encode("utf-8")
                    post_body_b = json.dumps({
                        "hashed_password": capture.payload.hashed_password,
                        "_csrf": csrf_b,
                    }, separators=(",", ":")).encode("utf-8")
                    post_cookie_a = discovery._build_request(
                        client_a, method="POST", url=url, body=post_body_a,
                        post_referer=url,
                    ).headers.get("cookie")
                    post_cookie_b = discovery._build_request(
                        client_b, method="POST", url=url, body=post_body_b,
                        post_referer=url,
                    ).headers.get("cookie")
                    if (
                        page_ref_a != page_ref_b or csrf_a == csrf_b
                        or not cookies_a or not cookies_b or cookies_a == cookies_b
                        or not post_cookie_a or not post_cookie_b
                        or post_cookie_a == post_cookie_b
                    ):
                        raise DopplerEffectDenied("doppler_race_sessions_unconfirmed")

                    await pacer.before_request()
                    barrier = asyncio.Barrier(2)

                    async def post(
                        client: httpx.AsyncClient, body: bytes,
                        cookie: str, label: str,
                    ) -> tuple[int, bytes, dict[str, str]]:
                        result = await checked_request(
                            client, method="POST", body=body,
                            expected_cookie_header=cookie,
                            on_dispatch=lambda: setattr(state, f"post_{label}_dispatched", True),
                            pair_barrier=barrier, pacer_slot_reserved=True,
                        )
                        setattr(state, f"private_post_{label}_ref", save_response(*result))
                        return result

                    results = await asyncio.gather(
                        post(client_a, post_body_a, post_cookie_a, "a"),
                        post(client_b, post_body_b, post_cookie_b, "b"),
                        return_exceptions=True,
                    )
                    for result in results:
                        if isinstance(result, BaseException):
                            raise result

                    def classify(result: tuple[int, bytes, dict[str, str]]) -> tuple[bool, bool]:
                        status, body, headers = result
                        if discovery._json_response_media_type(headers):
                            value = _response_json(body)
                            owned = bool(
                                status == 200 and value.get("success") is True
                                and _owned_canary(value, capture.payload)
                            )
                            denied = _replay_denial(value, status)
                        else:
                            owned = False
                            denied = _html_expired_denial(status, headers, body)
                        if owned == denied:
                            raise DopplerEffectDenied("doppler_race_effect_ambiguous")
                        return owned, denied

                    owned_a, denied_a = classify(results[0])
                    owned_b, denied_b = classify(results[1])
                    if owned_a and owned_b:
                        status = "concurrent_double_read_candidate_cleanup_unverified"
                    elif (owned_a and denied_b) or (owned_b and denied_a):
                        status = "paired_read_denied_observed"
                    else:
                        raise DopplerEffectDenied("doppler_race_effect_ambiguous")
                    outcome = {
                        "kind": "h1_doppler_share_race_effect",
                        "schema_version": 1,
                        "status": status,
                        "target_ref": _TARGET_REF,
                        "reviewed_effect_ref": effect_ref,
                        "source_capture_ref": req.private_capture_ref,
                        "source_create_ref": create_ref,
                        "h1_review_ref": review_ref,
                        "page_contract_ref": page_ref_a,
                        "private_page_a_ref": state.private_page_a_ref,
                        "private_page_b_ref": state.private_page_b_ref,
                        "private_post_a_ref": state.private_post_a_ref,
                        "private_post_b_ref": state.private_post_b_ref,
                        "application_request_count": 4,
                        "post_a_owned_canary_verified": owned_a,
                        "post_b_owned_canary_verified": owned_b,
                        "post_a_denial_observed": denied_a,
                        "post_b_denial_observed": denied_b,
                        "server_overlap_verified": False,
                        "cleanup_verified": False,
                        "orphaned_owned_state_possible": True,
                        "finding_authority": False,
                        "promotion_authority": False,
                    }
            completed = receipts.complete(
                fingerprint, reservation_token=reservation.reservation_token,
                outcome=outcome,
            )
        except BaseException:
            try:
                receipts.abort(
                    fingerprint, reservation_token=reservation.reservation_token,
                    reason="h1_doppler_share_race_effect_incomplete",
                    terminal_evidence=_race_terminal(
                        state, req, review_ref,
                        effect_ref=effect_ref, create_ref=create_ref,
                    ),
                )
            except ReceiptStoreError:
                pass
            raise
        if completed.outcome is None:
            raise DopplerEffectDenied("doppler_race_receipt_unavailable")
        return {"receipt_id": completed.receipt_id, **completed.outcome}
    except (
        AuthorizationDenied, DopplerEffectDenied,
        discovery.DopplerDiscoveryDenied, DopplerShareCryptoDenied,
        DopplerPrivateStoreError, H1ActiveAdmissionError,
        ReceiptStoreError, ValueError,
    ) as exc:
        detail = str(exc) if isinstance(exc, DopplerEffectDenied) else "doppler_race_denied"
        raise HTTPException(status_code=409, detail=detail) from exc


__all__ = [
    "router", "EffectRunRequest", "run_doppler_share_effect",
    "ReplayContinuationRequest", "run_doppler_share_replay_continuation",
    "TwoSessionEffectRequest", "run_doppler_share_two_session_effect",
    "RaceEffectRequest", "run_doppler_share_race_effect",
]
