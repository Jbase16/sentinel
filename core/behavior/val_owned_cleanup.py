"""Bounded cleanup of documents created by the owned VAL capture scaffold.

The cleanup route is an exact VAL contract, not a guessed operation for other
targets.  Captured create-to-own-read lineage binds each document ID to the
retained native session before any cleanup request is admitted.
"""

from __future__ import annotations

import ipaddress
import json
import re
import socket
from dataclasses import dataclass
from typing import Any, Callable, Mapping
from urllib.parse import urlsplit

from core.behavior.native_account_binding import verify_native_persona_accounts
from core.behavior.normalize import stable_hash
from core.cortex.execution_policy import (
    DENIED_STATUS,
    CandidateAction,
    ExecutionPolicy,
    PolicyExecutor,
)
from core.foundry.authorization import AuthorizationEnvelope
from core.foundry.vault import ResearchPersona
from core.safety.action_classifier import OWNED_UPDATE_LOW_RISK, SAFE_READ
from core.safety.proof_budget import ProofBudget
from core.safety.provenance import ProvenanceSink
from core.server.routers.driver import PersonaCaptureArtifact
from core.wraith.bola_replay import ReplayRequest, SNDReplayTransport


VAL_OWNED_CLEANUP_WORKFLOW = "val_owned_capture_cleanup"
_VAL_HOST = "app.sentinel-lab.test"
_DOCUMENT_ID = re.compile(r"^(?:doc_[0-9a-f]{16}|doc-(?:alice|bob)-[0-9]{4})$")


class ValOwnedCleanupDenied(RuntimeError):
    """The exact VAL cleanup contract could not be admitted or completed."""


@dataclass(frozen=True)
class ValOwnedCleanupResult:
    verified: bool
    account_binding_verified: bool
    orphaned_owned_state_possible: bool
    evidence_ref: str
    provenance_root: str
    requests_attempted: int
    delete_statuses: tuple[int | None, int | None]
    delete_dispatched: tuple[bool, bool]
    verification_statuses: tuple[int | None, int | None]
    policy_skips: int
    opaque_redirects_verified: bool

    def to_dict(self) -> dict[str, Any]:
        """Expose bounded status and commitments, never raw IDs or sessions."""
        return {
            "verified": self.verified,
            "account_binding_verified": self.account_binding_verified,
            "orphaned_owned_state_possible": self.orphaned_owned_state_possible,
            "evidence_ref": self.evidence_ref,
            "provenance_root": self.provenance_root,
            "requests_attempted": self.requests_attempted,
            "delete_statuses": list(self.delete_statuses),
            "delete_dispatched": list(self.delete_dispatched),
            "verification_statuses": list(self.verification_statuses),
            "policy_skips": self.policy_skips,
            "opaque_redirects_verified": self.opaque_redirects_verified,
        }


@dataclass(frozen=True)
class ValOwnedPartialCleanupResult:
    """Best-effort removal of one known document after a failed paired capture.

    A failed capture can have created another document without a complete
    capture record, so this result never asserts that no orphan is possible.
    """

    known_document_absent: bool
    delete_dispatched: bool
    delete_status: int | None
    verification_status: int | None

    @property
    def orphaned_owned_state_possible(self) -> bool:
        return True


@dataclass(frozen=True, repr=False)
class _OwnedDocument:
    persona_id: str
    session_id: str
    document_id: str
    create_url: str
    read_url: str
    delete_url: str


def _origin(value: str) -> str:
    if not isinstance(value, str):
        raise ValOwnedCleanupDenied("val_cleanup_origin_invalid")
    try:
        parsed = urlsplit(value)
        port = parsed.port
    except ValueError as exc:
        raise ValOwnedCleanupDenied("val_cleanup_origin_invalid") from exc
    if (
        parsed.scheme != "https"
        or parsed.hostname != _VAL_HOST
        or port not in {None, 443, 8443}
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path
        or parsed.query
        or parsed.fragment
        or not parsed.netloc
    ):
        raise ValOwnedCleanupDenied("val_cleanup_origin_invalid")
    try:
        addresses = socket.getaddrinfo(_VAL_HOST, port or 443, type=socket.SOCK_STREAM)
        if not addresses or any(
            not ipaddress.ip_address(item[4][0]).is_loopback
            for item in addresses
        ):
            raise ValOwnedCleanupDenied("val_cleanup_host_not_loopback")
    except ValOwnedCleanupDenied:
        raise
    except (OSError, ValueError) as exc:
        raise ValOwnedCleanupDenied("val_cleanup_host_not_loopback") from exc
    return f"https://{parsed.netloc}"


def validate_val_owned_cleanup_origin(target_origin: str) -> str:
    """Admit the exact loopback VAL origin before native capture or proof."""
    return _origin(target_origin)


def _record_url(record: Mapping[str, Any], origin: str) -> str | None:
    url = record.get("url")
    if not isinstance(url, str):
        return None
    try:
        parsed = urlsplit(url)
    except ValueError:
        return None
    if (
        parsed.scheme != "https"
        or f"{parsed.scheme}://{parsed.netloc}" != origin
        or parsed.query
        or parsed.fragment
        or parsed.username is not None
        or parsed.password is not None
    ):
        return None
    return parsed.path


def _captured_document(
    capture: PersonaCaptureArtifact,
    persona: ResearchPersona,
    origin: str,
) -> _OwnedDocument:
    if (
        not isinstance(capture, PersonaCaptureArtifact)
        or capture.persona_id != persona.persona_id
        or capture.limit_reached
        or capture.page_url != f"{origin}/capture/document-create-use"
        or not isinstance(capture.session_id, str)
        or not capture.session_id.strip()
        or len(capture.session_id) > 512
        or any(ord(char) < 32 or ord(char) == 127 for char in capture.session_id)
    ):
        raise ValOwnedCleanupDenied("val_cleanup_capture_or_session_invalid")
    creates = [
        (index, item) for index, item in enumerate(capture.records)
        if isinstance(item, Mapping)
        and item.get("method") == "POST"
        and _record_url(item, origin) == "/api/documents"
    ]
    if len(creates) != 1:
        raise ValOwnedCleanupDenied("val_cleanup_create_lineage_ambiguous")
    create_index, create = creates[0]
    if (
        create.get("action") != "network_capture"
        or create.get("type") != "fetch"
        or create.get("persona_id") != persona.persona_id
        or type(create.get("response_status")) is not int
        or create["response_status"] != 201
        or create.get("request_truncated") is not False
        or create.get("response_truncated") is not False
    ):
        raise ValOwnedCleanupDenied("val_cleanup_create_lineage_invalid")
    try:
        body = json.loads(create.get("response_body"))
    except (TypeError, ValueError) as exc:
        raise ValOwnedCleanupDenied("val_cleanup_create_response_invalid") from exc
    document_id = body.get("documentId") if isinstance(body, dict) else None
    if not isinstance(document_id, str) or _DOCUMENT_ID.fullmatch(document_id) is None:
        raise ValOwnedCleanupDenied("val_cleanup_created_id_invalid")
    read_path = f"/api/documents/{document_id}"
    reads = [
        (index, item) for index, item in enumerate(capture.records)
        if isinstance(item, Mapping)
        and item.get("method") == "GET"
        and _record_url(item, origin) == read_path
    ]
    if len(reads) != 1:
        raise ValOwnedCleanupDenied("val_cleanup_owner_read_ambiguous")
    read_index, read = reads[0]
    if (
        read_index <= create_index
        or read.get("action") != "network_capture"
        or read.get("type") != "fetch"
        or read.get("persona_id") != persona.persona_id
        or type(read.get("response_status")) is not int
        or read["response_status"] != 200
        or read.get("request_truncated") is not False
        or read.get("response_truncated") is not False
    ):
        raise ValOwnedCleanupDenied("val_cleanup_owner_read_invalid")
    try:
        observed = json.loads(read.get("response_body"))
    except (TypeError, ValueError) as exc:
        raise ValOwnedCleanupDenied("val_cleanup_owner_read_invalid") from exc
    if (
        not isinstance(observed, dict)
        or observed.get("id") != document_id
        or observed.get("visibility") != "private"
        or not isinstance(observed.get("owner"), dict)
        or not isinstance(observed["owner"].get("id"), str)
        or not observed["owner"]["id"]
    ):
        raise ValOwnedCleanupDenied("val_cleanup_owner_read_invalid")
    return _OwnedDocument(
        persona_id=persona.persona_id,
        session_id=capture.session_id,
        document_id=document_id,
        create_url=f"{origin}/api/documents",
        read_url=f"{origin}{read_path}",
        delete_url=f"{origin}/documents/{document_id}/delete",
    )


async def cleanup_val_owned_capture_pair(
    *,
    target_origin: str,
    authorization: AuthorizationEnvelope,
    scope_filter: Callable[[str], bool],
    source_capture: PersonaCaptureArtifact,
    peer_capture: PersonaCaptureArtifact,
    source_persona: ResearchPersona,
    peer_persona: ResearchPersona,
) -> ValOwnedCleanupResult:
    """Delete two exact capture-created private VAL docs and verify owner 404s.

    Both account reads and all four cleanup actions cross one shared policy and
    budget.  If identity checking fails after traffic, cleanup still runs for the
    two documents created in those exact retained sessions; the result cannot
    attest a verified account binding.
    """
    origin = _origin(target_origin)
    if (
        not isinstance(authorization, AuthorizationEnvelope)
        or not isinstance(source_persona, ResearchPersona)
        or not isinstance(peer_persona, ResearchPersona)
        or source_persona.persona_id == peer_persona.persona_id
        or source_persona.email.strip().casefold()
        == peer_persona.email.strip().casefold()
        or not callable(scope_filter)
    ):
        raise ValOwnedCleanupDenied("val_cleanup_context_invalid")
    try:
        authorization.authorize_action(
            target_origin=origin,
            workflow=VAL_OWNED_CLEANUP_WORKFLOW,
        )
    except Exception as exc:
        raise ValOwnedCleanupDenied("val_cleanup_authorization_denied") from exc
    source = _captured_document(source_capture, source_persona, origin)
    peer = _captured_document(peer_capture, peer_persona, origin)
    if source.document_id == peer.document_id or source.session_id == peer.session_id:
        raise ValOwnedCleanupDenied("val_cleanup_worlds_not_distinct")

    identity_url = f"{origin}/settings"
    urls = (
        identity_url, source.create_url, peer.create_url,
        source.read_url, peer.read_url, source.delete_url, peer.delete_url,
    )
    try:
        if not all(scope_filter(url) for url in urls):
            raise ValOwnedCleanupDenied("val_cleanup_scope_denied")
    except ValOwnedCleanupDenied:
        raise
    except Exception as exc:
        raise ValOwnedCleanupDenied("val_cleanup_scope_denied") from exc

    budget = ProofBudget(
        max_total_requests=6,
        max_requests_per_endpoint=2,
        max_cross_object_reads=0,
        max_privilege_mutations=0,
        max_creates=0,
        allow_delete=False,
        allow_real_user_data_access=False,
    )
    policy = ExecutionPolicy("bounty_safe", scope_filter=scope_filter, budget=budget)
    provenance = ProvenanceSink()
    provenance.record_context(
        target=origin,
        proof_mode="bounty_safe_val_owned_cleanup",
        policy_digest=policy.digest(),
    )
    transport = SNDReplayTransport(scope_filter=scope_filter)
    requests_attempted = 0
    transport_responses = 0

    def executor_for(owned: _OwnedDocument) -> PolicyExecutor:
        async def raw_send(method: str, url: str, body: Any = None, **kwargs: Any):
            nonlocal requests_attempted, transport_responses
            requests_attempted += 1
            replay = await transport.send_bound(
                owned.persona_id,
                owned.session_id,
                ReplayRequest(
                    method=method,
                    url=url,
                    body=body,
                    headers=dict(kwargs.get("headers") or {}),
                    max_response_chars=32768,
                    redirect_mode="manual",
                ),
            )
            transport_responses += 1
            if replay.response.body_truncated:
                raise ValOwnedCleanupDenied("val_cleanup_response_truncated")
            return replay.response.status, replay.response.body

        return PolicyExecutor(raw_send, policy, provenance=provenance)

    source_executor = executor_for(source)
    peer_executor = executor_for(peer)
    expected_actions = (
        (source_executor, CandidateAction("GET", identity_url)),
        (peer_executor, CandidateAction("GET", identity_url)),
        *(
            (executor, CandidateAction(
                "POST", owned.delete_url,
                hint=OWNED_UPDATE_LOW_RISK,
                actor_persona_id=owned.persona_id,
                target_owner_persona_id=owned.persona_id,
                target_is_researcher_owned=True,
                expected_side_effect="cleanup_owned_val_capture_document",
                proof_goal="verify_no_orphaned_owned_state",
            ))
            for owned, executor in ((source, source_executor), (peer, peer_executor))
        ),
        *(
            (executor, CandidateAction(
                "GET", owned.read_url,
                hint=SAFE_READ,
                actor_persona_id=owned.persona_id,
                target_owner_persona_id=owned.persona_id,
                target_is_researcher_owned=True,
                expected_side_effect="none",
                proof_goal="verify_val_capture_document_absent",
            ))
            for owned, executor in ((source, source_executor), (peer, peer_executor))
        ),
    )
    if not all(executor.policy.evaluate_action(action).allowed for executor, action in expected_actions):
        raise ValOwnedCleanupDenied("val_cleanup_policy_preflight_denied")

    account_binding_verified = False
    try:
        await verify_native_persona_accounts(
            target_origin=origin,
            identity_url=identity_url,
            source_persona=source_persona,
            peer_persona=peer_persona,
            source_executor=source_executor,
            peer_executor=peer_executor,
        )
        account_binding_verified = True
    except Exception:
        pass

    delete_statuses: list[int | None] = []
    delete_dispatched: list[bool] = []
    verification_statuses: list[int | None] = []
    for owned, executor in ((source, source_executor), (peer, peer_executor)):
        responses_before = transport_responses
        skips_before = len(executor.skipped)
        delete_status: int | None = None
        try:
            status, _ = await executor.send_action(CandidateAction(
                "POST", owned.delete_url,
                hint=OWNED_UPDATE_LOW_RISK,
                actor_persona_id=owned.persona_id,
                target_owner_persona_id=owned.persona_id,
                target_is_researcher_owned=True,
                expected_side_effect="cleanup_owned_val_capture_document",
                proof_goal="verify_no_orphaned_owned_state",
            ), headers={})
            if (
                transport_responses == responses_before + 1
                and len(executor.skipped) == skips_before
            ):
                delete_status = status
        except Exception:
            pass
        delete_statuses.append(delete_status)
        delete_dispatched.append(delete_status is not None)
        try:
            status, _ = await executor.send_action(CandidateAction(
                "GET", owned.read_url,
                hint=SAFE_READ,
                actor_persona_id=owned.persona_id,
                target_owner_persona_id=owned.persona_id,
                target_is_researcher_owned=True,
                expected_side_effect="none",
                proof_goal="verify_val_capture_document_absent",
            ), headers={})
            verification_statuses.append(status if status != DENIED_STATUS else None)
        except Exception:
            verification_statuses.append(None)

    policy_skips = len(source_executor.skipped) + len(peer_executor.skipped)
    opaque_redirects_verified = bool(
        delete_statuses == [0, 0]
        and delete_dispatched == [True, True]
        and policy_skips == 0
        and verification_statuses == [404, 404]
    )
    verified = bool(
        delete_dispatched == [True, True]
        and policy_skips == 0
        and verification_statuses == [404, 404]
        and (delete_statuses == [303, 303] or opaque_redirects_verified)
    )
    provenance_root = provenance.root() or ""
    evidence_ref = stable_hash("bola_cleanup_evidence", {
        "schema_version": 1,
        "origin": origin,
        "workflow": VAL_OWNED_CLEANUP_WORKFLOW,
        "documents": [
            {
                "persona_id": owned.persona_id,
                "session_ref": stable_hash("native_session", owned.session_id),
                "document_id": owned.document_id,
                "create_url": owned.create_url,
                "read_url": owned.read_url,
                "delete_url": owned.delete_url,
                "delete_status": delete_status,
                "delete_dispatched": delete_sent,
                "verification_status": verification_status,
            }
            for owned, delete_status, delete_sent, verification_status in zip(
                (source, peer), delete_statuses, delete_dispatched,
                verification_statuses,
            )
        ],
        "account_binding_verified": account_binding_verified,
        "policy_skips": policy_skips,
        "opaque_redirects_verified": opaque_redirects_verified,
        "provenance_root": provenance_root,
        "requests_attempted": requests_attempted,
    })
    return ValOwnedCleanupResult(
        verified=verified,
        account_binding_verified=account_binding_verified,
        orphaned_owned_state_possible=not verified,
        evidence_ref=evidence_ref,
        provenance_root=provenance_root,
        requests_attempted=requests_attempted,
        delete_statuses=(delete_statuses[0], delete_statuses[1]),
        delete_dispatched=(delete_dispatched[0], delete_dispatched[1]),
        verification_statuses=(verification_statuses[0], verification_statuses[1]),
        policy_skips=policy_skips,
        opaque_redirects_verified=opaque_redirects_verified,
    )


async def cleanup_val_owned_partial_capture(
    *,
    target_origin: str,
    authorization: AuthorizationEnvelope,
    scope_filter: Callable[[str], bool],
    capture: PersonaCaptureArtifact,
    persona: ResearchPersona,
) -> ValOwnedPartialCleanupResult:
    """Remove one exact capture-created VAL document after pair capture fails.

    This recovery path has no finding or report authority. Its result remains
    uncertain even when the known document is absent, because a failed native
    capture may have created an unrecorded document in the other window.
    """

    origin = _origin(target_origin)
    if (
        not isinstance(authorization, AuthorizationEnvelope)
        or not isinstance(persona, ResearchPersona)
        or not callable(scope_filter)
    ):
        raise ValOwnedCleanupDenied("val_partial_cleanup_context_invalid")
    try:
        authorization.authorize_action(
            target_origin=origin, workflow=VAL_OWNED_CLEANUP_WORKFLOW,
        )
    except Exception as exc:
        raise ValOwnedCleanupDenied("val_partial_cleanup_authorization_denied") from exc
    owned = _captured_document(capture, persona, origin)
    try:
        if not all(scope_filter(url) for url in (
            owned.create_url, owned.read_url, owned.delete_url,
        )):
            raise ValOwnedCleanupDenied("val_partial_cleanup_scope_denied")
    except ValOwnedCleanupDenied:
        raise
    except Exception as exc:
        raise ValOwnedCleanupDenied("val_partial_cleanup_scope_denied") from exc

    policy = ExecutionPolicy(
        "bounty_safe",
        scope_filter=scope_filter,
        budget=ProofBudget(
            max_total_requests=2,
            max_requests_per_endpoint=1,
            max_cross_object_reads=0,
            max_privilege_mutations=0,
            max_creates=0,
            allow_delete=False,
            allow_real_user_data_access=False,
        ),
    )
    provenance = ProvenanceSink()
    provenance.record_context(
        target=origin,
        proof_mode="bounty_safe_val_owned_partial_cleanup",
        policy_digest=policy.digest(),
    )
    transport = SNDReplayTransport(scope_filter=scope_filter)
    transport_responses = 0

    async def raw_send(method: str, url: str, body: Any = None, **kwargs: Any):
        nonlocal transport_responses
        replay = await transport.send_bound(
            owned.persona_id,
            owned.session_id,
            ReplayRequest(
                method=method,
                url=url,
                body=body,
                headers=dict(kwargs.get("headers") or {}),
                max_response_chars=32768,
                redirect_mode="manual",
            ),
        )
        transport_responses += 1
        if replay.response.body_truncated:
            raise ValOwnedCleanupDenied("val_partial_cleanup_response_truncated")
        return replay.response.status, replay.response.body

    executor = PolicyExecutor(raw_send, policy, provenance=provenance)
    delete_action = CandidateAction(
        "POST", owned.delete_url,
        hint=OWNED_UPDATE_LOW_RISK,
        actor_persona_id=owned.persona_id,
        target_owner_persona_id=owned.persona_id,
        target_is_researcher_owned=True,
        expected_side_effect="cleanup_owned_val_capture_document",
        proof_goal="verify_no_orphaned_owned_state",
    )
    read_action = CandidateAction(
        "GET", owned.read_url,
        hint=SAFE_READ,
        actor_persona_id=owned.persona_id,
        target_owner_persona_id=owned.persona_id,
        target_is_researcher_owned=True,
        expected_side_effect="none",
        proof_goal="verify_val_capture_document_absent",
    )
    if not all(policy.evaluate_action(action).allowed for action in (
        delete_action, read_action,
    )):
        raise ValOwnedCleanupDenied("val_partial_cleanup_policy_preflight_denied")

    delete_status: int | None = None
    try:
        status, _ = await executor.send_action(delete_action, headers={})
        if transport_responses == 1 and not executor.skipped:
            delete_status = status
    except Exception:
        pass
    verification_status: int | None = None
    try:
        status, _ = await executor.send_action(read_action, headers={})
        if status != DENIED_STATUS:
            verification_status = status
    except Exception:
        pass
    delete_dispatched = delete_status is not None
    return ValOwnedPartialCleanupResult(
        known_document_absent=(
            delete_dispatched
            and not executor.skipped
            and delete_status in {0, 303}
            and verification_status == 404
        ),
        delete_dispatched=delete_dispatched,
        delete_status=delete_status,
        verification_status=verification_status,
    )


__all__ = [
    "VAL_OWNED_CLEANUP_WORKFLOW",
    "ValOwnedCleanupDenied",
    "ValOwnedCleanupResult",
    "ValOwnedPartialCleanupResult",
    "cleanup_val_owned_capture_pair",
    "cleanup_val_owned_partial_capture",
    "validate_val_owned_cleanup_origin",
]
