"""One bounded, accountless Doppler Share creation for protocol discovery.

This exact-target adapter spends one durable mutation receipt before POST.
Its synthetic `/send` exception is narrower than the generic MESSAGING class:
the global classifier and bounty-safe policy remain unchanged. A created link
is private custody only; this route never reads it or promotes a finding.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import re
from dataclasses import dataclass
from html.parser import HTMLParser
from typing import Any

import httpx
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ConfigDict, Field

from core.behavior.doppler_share_crypto import (
    DopplerShareCryptoDenied,
    DopplerSharePayload,
    build_private_share_link,
    create_synthetic_share,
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
from core.net.egress import admit_egress
from core.net.http_factory import create_async_client
from core.safety.action_classifier import MESSAGING, OWNED_CREATE, SAFE_READ, classify
from core.safety.proof_budget import ProofBudget, endpoint_key
from core.safety.proof_mode import rules_for
from core.server.routers.auth import verify_sensitive_token


router = APIRouter(tags=["foundry"])
ORIGIN = "https://share.doppler.com"
HOME = ORIGIN + "/"
SEND = ORIGIN + "/send"
WORKFLOW = "h1_doppler_share_discovery"
_GLOBAL = "/js/min/90754869c1e498e371aa83b9e21dce5aa177f4f38dde8b8a6d529fc25510c31c/global.js"
_SEND_JS = "/js/min/3961f9184a940e718d7f163f8cb04b29e9a5f327acdf69552fe7682356bcc9f1/send.js"
_CRYPTO = "/js/min/717a580883ed2234bfbb4a1b7dfda9bcd75f94517ef08b1605b209989a8af3b3/shared-crypto.js"
_REQUIRED_SCRIPTS = (_GLOBAL, _SEND_JS, _CRYPTO)
_TOOLTIP = "/js/min/34884d952c55d470f65d6e5df8ee2d369e8752d364d974f53bbd1c459cb1c59c/tooltip.js"
_ANALYTICS = "https://static.cloudflareinsights.com/beacon.min.js/vce701823e78c4301a35b7e07294d87301792088814092"
_JQUERY = re.compile(r"/ext/jquery/dist/jquery\.min\.js\?v=[0-9a-f]{32}\Z")
_CONSENT_DRIFT = re.compile(
    r"\b(?:terms|privacy|consent|agree|agreement|accept|captcha|recaptcha|hcaptcha|turnstile)\b",
    re.IGNORECASE,
)
_STATIC_LEGAL_HREF = "https://www.doppler.com/legal/website-terms"
_HIDDEN = frozenset({
    "encrypted_secret", "hashed_password", "encryption_kdf",
    "encryption_salt_rounds",
})
_VIEW_OPTIONS = ("1", "2", "3", "5", "10", "20", "50", "-1")
_DAY_OPTIONS = ("1", "2", "3", "7", "14", "30", "90")
_MAX_HOME_BYTES = 256 * 1024
_MAX_POST_BYTES = 16 * 1024
_FORM_REF = stable_hash("h1_doppler_share_form", {
    "schema_version": 1,
    "origin": ORIGIN,
    "method": "POST", "action": "/send",
    "form_class": "ignore share-send", "data_callback": "callback",
    "hidden": sorted(_HIDDEN), "selects": {
        "expire_views": list(_VIEW_OPTIONS), "expire_days": list(_DAY_OPTIONS),
    },
    "plaintext_textarea_named": False,
    "crypto_and_form_scripts": list(_REQUIRED_SCRIPTS),
    "serialize_json_default_strings": True,
    "csrf_source": "window.config.csrf",
    "create_response_media_type": "application/json; optional charset=utf-8",
})


class DopplerDiscoveryDenied(ValueError):
    """The reviewed one-share protocol boundary cannot be satisfied."""


class DiscoverDopplerShareRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    envelope_id: str = Field(pattern=r"^[0-9a-f]{32}$")
    reviewed_form_ref: str = Field(pattern=r"^h1_doppler_share_form:[0-9a-f]{64}$")


class _SharePage(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.form_count = 0
        self.in_form = False
        self.form_attrs: dict[str, str | None] | None = None
        self.named_controls: list[tuple[str, str, str]] = []
        self.select_options: dict[str, list[str]] = {}
        self.current_select: str | None = None
        self.unnamed_textareas = 0
        self.unnamed_checkboxes = 0
        self.script_srcs: list[str] = []
        self.inline_scripts: list[str] = []
        self.in_inline_script = False
        self.script_parts: list[str] = []
        self.consent_or_challenge = False

    @staticmethod
    def _attrs(attrs: list[tuple[str, str | None]]) -> dict[str, str | None]:
        if len(attrs) != len({name for name, _ in attrs}):
            raise DopplerDiscoveryDenied("doppler_form_duplicate_attribute")
        return dict(attrs)

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if _CONSENT_DRIFT.search(tag):
            self.consent_or_challenge = True
        for name, value in attrs:
            if _CONSENT_DRIFT.search(name) or (
                value is not None
                and not (
                    tag == "a" and not self.in_form
                    and name == "href" and value == _STATIC_LEGAL_HREF
                )
                and _CONSENT_DRIFT.search(value)
            ):
                self.consent_or_challenge = True
        if tag not in {"form", "input", "select", "option", "textarea", "script"}:
            return
        values = self._attrs(attrs)
        if tag == "script":
            src = values.get("src")
            if src is None:
                if self.in_inline_script:
                    raise DopplerDiscoveryDenied("doppler_inline_script_ambiguous")
                self.in_inline_script = True
                self.script_parts = []
            else:
                self.script_srcs.append(src)
            return
        if tag == "form":
            self.form_count += 1
            if self.form_count != 1 or self.in_form:
                raise DopplerDiscoveryDenied("doppler_form_ambiguous")
            self.in_form = True
            self.form_attrs = values
            return
        if not self.in_form:
            return
        if tag == "input":
            name = values.get("name")
            control_type = (values.get("type") or "text").lower()
            if name:
                if "disabled" in values:
                    raise DopplerDiscoveryDenied("doppler_named_control_disabled")
                self.named_controls.append((name, "input", control_type))
            elif control_type == "checkbox":
                self.unnamed_checkboxes += 1
        elif tag == "textarea":
            if values.get("name"):
                self.named_controls.append((values["name"], "textarea", ""))
            else:
                if (
                    "raw-secret" not in (values.get("class") or "").split()
                    or "required" not in values or "disabled" in values
                ):
                    raise DopplerDiscoveryDenied("doppler_plaintext_control_changed")
                self.unnamed_textareas += 1
        elif tag == "select":
            name = values.get("name")
            if not name or self.current_select is not None or "disabled" in values:
                raise DopplerDiscoveryDenied("doppler_select_ambiguous")
            self.named_controls.append((name, "select", ""))
            self.current_select = name
            self.select_options[name] = []
        elif tag == "option" and self.current_select is not None:
            value = values.get("value")
            if value is None or "disabled" in values:
                raise DopplerDiscoveryDenied("doppler_option_value_missing")
            self.select_options[self.current_select].append(value)

    def handle_endtag(self, tag: str) -> None:
        if tag == "script" and self.in_inline_script:
            self.inline_scripts.append("".join(self.script_parts))
            self.in_inline_script = False
            self.script_parts = []
        elif tag == "select":
            self.current_select = None
        elif tag == "form":
            self.in_form = False

    def handle_data(self, data: str) -> None:
        if _CONSENT_DRIFT.search(data):
            self.consent_or_challenge = True
        if self.in_inline_script:
            self.script_parts.append(data)


def _unique_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    output: dict[str, Any] = {}
    for name, value in pairs:
        if name in output:
            raise DopplerDiscoveryDenied("doppler_json_duplicate_key")
        output[name] = value
    return output


def _csrf_from_inline(script: str) -> str:
    prefix = "window.config = "
    stripped = script.lstrip()
    if not stripped.startswith(prefix) or script[:len(script) - len(stripped)].strip():
        raise DopplerDiscoveryDenied("doppler_inline_config_changed")
    remainder = stripped[len(prefix):]
    try:
        config, end = json.JSONDecoder(object_pairs_hook=_unique_pairs).raw_decode(remainder)
    except (TypeError, ValueError) as exc:
        raise DopplerDiscoveryDenied("doppler_inline_config_changed") from exc
    if remainder[end:].strip() != ";" or type(config) is not dict or set(config) != {
        "host", "title", "name", "delimeter", "media", "csrf", "page_analytics",
    }:
        raise DopplerDiscoveryDenied("doppler_inline_config_changed")
    csrf = config["csrf"]
    if (
        type(csrf) is not str or not 1 <= len(csrf) <= 512
        or any(ord(character) < 33 or ord(character) > 126 for character in csrf)
    ):
        raise DopplerDiscoveryDenied("doppler_csrf_invalid")
    return csrf


def _parse_page(body: bytes) -> tuple[str, str]:
    try:
        markup = body.decode("utf-8", errors="strict")
        parser = _SharePage()
        parser.feed(markup)
        parser.close()
    except (UnicodeError, ValueError) as exc:
        raise DopplerDiscoveryDenied("doppler_homepage_ambiguous") from exc
    if parser.consent_or_challenge:
        raise DopplerDiscoveryDenied("doppler_consent_or_challenge_changed")
    if (
        parser.form_count != 1 or parser.in_form
        or parser.form_attrs != {
            "method": "POST", "action": "/send",
            "class": "ignore share-send", "data-callback": "callback",
        }
        or len(parser.named_controls) != 6
        or len(set(name for name, _, _ in parser.named_controls)) != 6
        or set(parser.named_controls) != {
            *((name, "input", "hidden") for name in _HIDDEN),
            ("expire_views", "select", ""),
            ("expire_days", "select", ""),
        }
        or parser.select_options != {
            "expire_views": list(_VIEW_OPTIONS),
            "expire_days": list(_DAY_OPTIONS),
        }
        or parser.unnamed_textareas != 1
        or parser.unnamed_checkboxes != 0
        or len(parser.inline_scripts) != 1
        or len(parser.script_srcs) != 6
        or any(parser.script_srcs.count(path) != 1 for path in _REQUIRED_SCRIPTS)
        or parser.script_srcs.count(_TOOLTIP) != 1
        or parser.script_srcs.count(_ANALYTICS) != 1
        or sum(_JQUERY.fullmatch(src) is not None for src in parser.script_srcs) != 1
        or any(
            src not in {*_REQUIRED_SCRIPTS, _TOOLTIP, _ANALYTICS}
            and _JQUERY.fullmatch(src) is None
            for src in parser.script_srcs
        )
    ):
        raise DopplerDiscoveryDenied("doppler_homepage_profile_changed")
    csrf = _csrf_from_inline(parser.inline_scripts[0])
    page_ref = stable_hash("h1_doppler_share_page", {
        "form_ref": _FORM_REF,
        "script_srcs": parser.script_srcs,
        "named_controls": sorted(parser.named_controls),
        "csrf_shape": "one_inline_json_string",
    })
    return csrf, page_ref


def _synthetic_share_create_allowed(
    *, body: dict[str, str], payload: DopplerSharePayload, csrf: str,
) -> bool:
    """Exact reviewed exception for `/send`; generic MESSAGING remains denied."""

    generic_class = classify("POST", SEND, body, hint=OWNED_CREATE)
    allowed_classes, _ = rules_for("bounty_safe")
    if generic_class != MESSAGING or allowed_classes is None or MESSAGING in allowed_classes:
        return False
    expected = {
        **payload.form_fields(),
        "expire_views": "1", "expire_days": "1", "_csrf": csrf,
    }
    if (
        type(body) is not dict or set(body) != set(expected)
        or any(type(value) is not str for value in body.values())
        or body != expected
        or payload.canary in json.dumps(body)
        or payload.passphrase in json.dumps(body)
        or any("http://" in value or "https://" in value for value in body.values())
    ):
        return False
    return True


def _build_request(
    client: httpx.AsyncClient, *, method: str, url: str,
    body: bytes | None = None, post_referer: str = HOME,
) -> httpx.Request:
    headers = {
        "User-Agent": "sentinel-doppler-owned-share-discovery/1",
        "Accept": "application/json" if method == "POST" else "text/html",
    }
    if method == "POST":
        headers.update({
            "Content-Type": "application/json; charset=utf-8",
            "Origin": ORIGIN,
            "Referer": post_referer,
        })
    return client.build_request(method, url, content=body, headers=headers)


async def _bounded_request(
    client: httpx.AsyncClient, *, method: str, url: str,
    authorize: Any, limit: int, pacer: H1RequestPacer,
    budget: ProofBudget, action_class: str,
    body: bytes | None = None,
    on_dispatch: Any = None,
    before_dispatch: Any = None,
    pacer_slot_reserved: bool = False,
    post_referer: str = HOME,
    expected_cookie_header: str | None = None,
) -> tuple[int, bytes, dict[str, str]]:
    if post_referer not in {HOME, url}:
        raise DopplerDiscoveryDenied("doppler_post_referer_unreviewed")
    key = endpoint_key(url)
    reservation_id, _ = budget.try_reserve([(action_class, key)])
    if reservation_id is None:
        raise DopplerDiscoveryDenied("doppler_request_budget_exhausted")
    dispatched = False
    try:
        if not pacer_slot_reserved:
            await pacer.before_request()
        admit_egress(url, authorize)
        request = _build_request(
            client, method=method, url=url, body=body,
            post_referer=post_referer,
        )
        if (
            expected_cookie_header is not None
            and request.headers.get("cookie") != expected_cookie_header
        ):
            raise DopplerDiscoveryDenied("doppler_request_cookie_changed")
        if before_dispatch is not None:
            await before_dispatch()
            admit_egress(url, authorize)
        dispatched = True
        if on_dispatch is not None:
            on_dispatch()
        response = await client.send(request, stream=True, follow_redirects=False)
        try:
            if response.status_code in {301, 302, 303, 307, 308} and method != "POST":
                raise DopplerDiscoveryDenied("doppler_redirect_refused")
            chunks: list[bytes] = []
            size = 0
            async for chunk in response.aiter_bytes(chunk_size=8192):
                size += len(chunk)
                if size > limit:
                    raise DopplerDiscoveryDenied("doppler_response_too_large")
                chunks.append(chunk)
            return response.status_code, b"".join(chunks), dict(response.headers)
        finally:
            await response.aclose()
    except DopplerDiscoveryDenied:
        raise
    except Exception as exc:
        raise DopplerDiscoveryDenied("doppler_target_transport_uncertain") from exc
    finally:
        if dispatched:
            budget.record(action_class, key, None, reservation_id=reservation_id)
        else:
            budget.release_reservation(reservation_id)


def _creation_link(response: bytes, status: int, payload: DopplerSharePayload):
    if status not in {200, 201}:
        raise DopplerDiscoveryDenied("doppler_create_response_unconfirmed")
    try:
        value = json.loads(response.decode("utf-8", errors="strict"), object_pairs_hook=_unique_pairs)
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise DopplerDiscoveryDenied("doppler_create_response_ambiguous") from exc
    if (
        type(value) is not dict or "next" in value
        or len(value) > 32
        or any(
            type(key) is not str or not 1 <= len(key) <= 64
            or any(ord(character) < 33 or ord(character) > 126 for character in key)
            for key in value
        )
        or type(value.get("link")) is not str
    ):
        raise DopplerDiscoveryDenied("doppler_create_response_ambiguous")
    try:
        return build_private_share_link(value["link"], payload)
    except DopplerShareCryptoDenied as exc:
        raise DopplerDiscoveryDenied("doppler_create_link_invalid") from exc


def _json_response_media_type(headers: dict[str, str]) -> bool:
    value = headers.get("content-type", "")
    return re.fullmatch(
        r"application/json(?:\s*;\s*charset\s*=\s*utf-8)?",
        value.strip(), flags=re.IGNORECASE,
    ) is not None


@dataclass
class _DispatchState:
    post_dispatched: bool = False
    private_response_ref: str | None = None


def _terminal_evidence(
    *, post_dispatched: bool, h1_review_ref: str,
    private_response_ref: str | None,
) -> dict[str, Any]:
    return {
        "kind": "h1_doppler_share_discovery_terminal",
        "schema_version": 2,
        "target_ref": stable_hash("h1_doppler_share_target", ORIGIN),
        "reviewed_form_ref": _FORM_REF,
        "h1_review_ref": h1_review_ref,
        "post_dispatched": post_dispatched,
        "one_day_requested": post_dispatched,
        "orphaned_owned_state_possible": post_dispatched,
        "private_response_ref": private_response_ref,
        "finding_authority": False,
        "promotion_authority": False,
    }


@router.get("/h1-doppler-share-discovery/profile")
async def doppler_share_discovery_profile(
    _: bool = Depends(verify_sensitive_token),
) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "target_origin": ORIGIN,
        "reviewed_form_ref": _FORM_REF,
        "workflow": WORKFLOW,
        "maximum_application_requests": 2,
        "maximum_mutations": 1,
        "expiry_verified": False,
        "cleanup_verified": False,
        "finding_authority": False,
        "promotion_authority": False,
    }


@router.post("/h1-doppler-share-discovery/run")
async def discover_doppler_share(
    req: DiscoverDopplerShareRequest,
    _: bool = Depends(verify_sensitive_token),
) -> dict[str, Any]:
    if req.reviewed_form_ref != _FORM_REF:
        raise HTTPException(status_code=409, detail="doppler_form_review_changed")
    envelope = get_envelope(req.envelope_id)
    if envelope is None:
        raise HTTPException(status_code=404, detail="doppler_envelope_unavailable")
    try:
        envelope.authorize_action(
            target_origin=ORIGIN, workflow=f"{WORKFLOW}:{_FORM_REF}",
        )
        if (
            envelope.target_handle != "doppler"
            or envelope.authorized_origins != [ORIGIN]
            or envelope.provisioned_persona_ids_by_origin
            or envelope.signup_persona_ids_by_origin
            or envelope.signup_recipe_ids_by_origin
            or envelope.signup_recipe_ids_by_origin_and_persona
            or envelope.h1_capture_urls_by_origin_and_persona
        ):
            raise DopplerDiscoveryDenied("doppler_accountless_authority_invalid")
        h1_client = HackerOneClient()
        if envelope.researcher_identity != h1_client.credential_username():
            raise DopplerDiscoveryDenied("doppler_researcher_identity_mismatch")
        receipts = BehavioralReceiptStore()
        receipts.preflight()
        private_store = DopplerPrivateShareStore()
        private_store.preflight()
        response_store = DopplerPrivateResponseStore()
        response_store.preflight()
        snapshot = await asyncio.to_thread(
            fetch_h1_active_snapshot, h1_client, handle="doppler", target_url=HOME,
        )
        admission = snapshot.admit(envelope)
        if snapshot.target_origin != ORIGIN or not all(
            admission.allows(url) for url in (HOME, SEND)
        ):
            raise DopplerDiscoveryDenied("doppler_h1_scope_denied")
        h1_review_ref = snapshot.required_basis_marker
        fingerprint = request_fingerprint({
            "schema_version": 1,
            "kind": "h1_doppler_share_discovery",
            "target_origin": ORIGIN,
            "reviewed_form_ref": _FORM_REF,
            "h1_review_ref": h1_review_ref,
        })
        reservation = receipts.reserve(
            fingerprint,
            context=redacted_receipt_context(
                target_origin=ORIGIN, envelope_id=envelope.envelope_id,
                source_persona_id="anonymous", peer_persona_id="anonymous",
            ),
        )
        if not reservation.created or reservation.reservation_token is None:
            raise DopplerDiscoveryDenied("doppler_one_use_receipt_spent")
        dispatch = _DispatchState()
        try:
            budget = ProofBudget(
                max_total_requests=2, max_requests_per_endpoint=1,
                max_cross_object_reads=0, max_privilege_mutations=0, max_creates=1,
                allow_delete=False, allow_real_user_data_access=False,
            )
            pacer = H1RequestPacer(minimum_interval_seconds=1.0)

            def allowed(url: str) -> bool:
                return bool(
                    url in {HOME, SEND} and admission.allows(url)
                    and envelope.is_approved()
                    and envelope.authorized_origins == [ORIGIN]
                    and envelope.permits_workflow(f"{WORKFLOW}:{_FORM_REF}")
                )

            async with create_async_client(
                verify=True, trust_env=False, timeout=httpx.Timeout(20.0),
            ) as client:
                status, home_body, home_headers = await _bounded_request(
                    client, method="GET", url=HOME, authorize=allowed,
                    limit=_MAX_HOME_BYTES, pacer=pacer, budget=budget,
                    action_class=SAFE_READ,
                )
                if (
                    status != 200
                    or "text/html" not in home_headers.get("content-type", "").lower()
                ):
                    raise DopplerDiscoveryDenied("doppler_homepage_unconfirmed")
                csrf, page_ref = _parse_page(home_body)
                payload = create_synthetic_share()
                form_body = {
                    **payload.form_fields(),
                    "expire_views": "1", "expire_days": "1", "_csrf": csrf,
                }
                if not _synthetic_share_create_allowed(
                    body=form_body, payload=payload, csrf=csrf,
                ):
                    raise DopplerDiscoveryDenied("doppler_synthetic_share_policy_denied")
                wire = json.dumps(form_body, separators=(",", ":")).encode("utf-8")
                if len(wire) > 4096:
                    raise DopplerDiscoveryDenied("doppler_synthetic_share_body_too_large")
                await pacer.before_request()
                current = await asyncio.to_thread(
                    fetch_h1_active_snapshot, h1_client, handle="doppler", target_url=SEND,
                )
                refreshed = current.admit(
                    envelope, expected_review_digest=snapshot.review_digest,
                )
                if (
                    current.target_origin != ORIGIN
                    or current.required_basis_marker != h1_review_ref
                    or not all(refreshed.allows(url) for url in (HOME, SEND))
                ):
                    raise DopplerDiscoveryDenied("doppler_h1_review_changed")

                def post_allowed(url: str) -> bool:
                    return bool(url == SEND and allowed(url) and refreshed.allows(url))

                post_status, post_body, post_headers = await _bounded_request(
                    client, method="POST", url=SEND, authorize=post_allowed,
                    limit=_MAX_POST_BYTES, pacer=pacer, budget=budget,
                    action_class=OWNED_CREATE, body=wire,
                    on_dispatch=lambda: setattr(dispatch, "post_dispatched", True),
                    pacer_slot_reserved=True,
                )
                diagnostic = response_store.save_response(
                    receipt_id=reservation.receipt.receipt_id,
                    envelope_id=envelope.envelope_id,
                    reviewed_form_ref=_FORM_REF, h1_review_ref=h1_review_ref,
                    status=post_status, headers=post_headers, body=post_body,
                )
                dispatch.private_response_ref = diagnostic.diagnostic_ref
                if not _json_response_media_type(post_headers):
                    raise DopplerDiscoveryDenied("doppler_create_media_type_unconfirmed")
                link = _creation_link(post_body, post_status, payload)
                if not refreshed.allows(link.request_url):
                    raise DopplerDiscoveryDenied("doppler_link_scope_unreviewed")
                captured = private_store.save(
                    receipt_id=reservation.receipt.receipt_id,
                    envelope_id=envelope.envelope_id,
                    reviewed_form_ref=_FORM_REF, h1_review_ref=h1_review_ref,
                    payload=payload, link=link,
                )
                outcome = {
                    "kind": "h1_doppler_share_discovery",
                    "schema_version": 1,
                    "status": "created_link_observed",
                    "target_ref": stable_hash("h1_doppler_share_target", ORIGIN),
                    "reviewed_form_ref": _FORM_REF,
                    "h1_review_ref": h1_review_ref,
                    "page_ref": page_ref,
                    "create_response_ref": stable_hash("h1_doppler_share_response", {
                        "receipt_id": reservation.receipt.receipt_id,
                        "status": post_status,
                        "response_sha256": hashlib.sha256(post_body).hexdigest(),
                    }),
                    "private_capture_ref": captured.capture_ref,
                    "application_request_count": 2,
                    "mutation_request_count": 1,
                    "one_view_requested": True,
                    "one_day_requested": True,
                    "expiry_verified": False,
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
            # Cancellation after a dispatched POST can leave owned one-day state.
            # The durable terminal evidence preserves that uncertainty.
            try:
                receipts.abort(
                    fingerprint,
                    reservation_token=reservation.reservation_token,
                    reason="h1_doppler_share_discovery_incomplete",
                    terminal_evidence=_terminal_evidence(
                        post_dispatched=dispatch.post_dispatched,
                        h1_review_ref=h1_review_ref,
                        private_response_ref=dispatch.private_response_ref,
                    ),
                )
            except ReceiptStoreError:
                pass
            raise
        if completed.outcome is None:
            raise DopplerDiscoveryDenied("doppler_receipt_completion_unavailable")
        return {"receipt_id": completed.receipt_id, **completed.outcome}
    except (
        AuthorizationDenied, DopplerDiscoveryDenied, DopplerShareCryptoDenied,
        DopplerPrivateStoreError, H1ActiveAdmissionError, ReceiptStoreError, ValueError,
    ) as exc:
        detail = str(exc) if isinstance(exc, DopplerDiscoveryDenied) else "doppler_share_discovery_denied"
        raise HTTPException(status_code=409, detail=detail) from exc


__all__ = ["router", "DiscoverDopplerShareRequest", "_FORM_REF"]
