"""H1 native lineage and derived replay stay under current reviewed scope."""

from __future__ import annotations

import asyncio
import copy
import json
from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from core.behavior.active import CONTROLLED_WORKFLOW
from core.behavior.receipts import ReceiptStoreError, redacted_outcome
from core.bounty.h1_active_admission import (
    H1ActiveAdmissionError,
    fetch_h1_active_snapshot,
)
from core.foundry.vault import PersonaVault
from core.server.routers import derived_artifact, driver, foundry
from tests.unit.test_derived_artifact_router import _harness
from tests.unit.test_h1_active_admission import (
    HANDLE, ORIGIN, TARGET, _client, _envelope, _program,
)


def _h1_capture_context(
    monkeypatch, tmp_path, *, target_url=TARGET, peer_target_url=None,
    sign_peer_url=False,
):
    client = _client(monkeypatch)
    snapshot = fetch_h1_active_snapshot(client, handle=HANDLE, target_url=target_url)
    envelope = _envelope(snapshot.required_basis_marker)
    monkeypatch.setenv("SENTINELFORGE_PERSONA_VAULT", str(tmp_path / "personas"))
    vault = PersonaVault()
    source_id = vault.add_persona(
        label="owner", email="owner@research.test",
    ).persona_id
    peer_id = vault.add_persona(
        label="member", email="member@research.test",
    ).persona_id
    envelope.allowed_workflows.append(CONTROLLED_WORKFLOW)
    envelope.provisioned_persona_ids_by_origin = {ORIGIN: [source_id, peer_id]}
    if sign_peer_url and peer_target_url is not None:
        envelope.h1_capture_urls_by_origin_and_persona = {ORIGIN: {
            source_id: target_url,
            peer_id: peer_target_url,
        }}
    envelope.sign()
    monkeypatch.setenv("SENTINELFORGE_BEHAVIOR_RECEIPTS", str(tmp_path / "receipts"))
    monkeypatch.setattr(
        "core.bounty.h1_client.HackerOneClient", lambda: client
    )
    monkeypatch.setattr(
        "core.foundry.authorization.get_envelope",
        lambda envelope_id: envelope if envelope_id == envelope.envelope_id else None,
    )

    monkeypatch.setattr(driver, "ensure_capture_available", lambda: None)

    async def windows(_persona_ids):
        return None

    monkeypatch.setattr(driver, "validate_persona_windows", windows)
    async def binding(persona_id):
        sessions = {
            source_id: "source-native-session",
            peer_id: "peer-native-session",
        }
        return driver.PersonaSessionBinding(
            persona_id, sessions[persona_id],
            peer_target_url if persona_id == peer_id and peer_target_url else target_url,
        )

    monkeypatch.setattr(driver, "persona_session_binding", binding)
    calls = []
    token = "invite_76c17b8f270e4a9bb92c"
    source_record = {
        "persona_id": source_id, "method": "POST",
        "url": ORIGIN + "/api/invites", "response_status": 200,
        "response_body": json.dumps({"invite_token": token}),
    }
    peer_record = {
        "persona_id": peer_id, "method": "POST",
        "url": ORIGIN + f"/api/invites/{token}/accept",
        "response_status": 200, "response_body": '{"joined":true}',
    }

    async def capture_pair(**kwargs):
        calls.append(kwargs)
        assert kwargs["target_url"] == target_url
        assert kwargs["prefer_target_url"] is True
        assert kwargs["bind_native_sessions"] is True
        assert kwargs["allow_websockets"] is False
        assert kwargs["expected_native_session_ids"] == {
            source_id: "source-native-session",
            peer_id: "peer-native-session",
        }
        return (
            driver.PersonaCaptureArtifact(
                persona_id=source_id, path="/private/source.jsonl",
                records=(source_record,), captured_bytes=128,
                limit_reached=False, page_url=target_url,
                session_id="source-native-session",
            ),
            driver.PersonaCaptureArtifact(
                persona_id=peer_id, path="/private/peer.jsonl",
                records=(peer_record,), captured_bytes=128,
                limit_reached=False, page_url=peer_target_url or target_url,
                session_id="peer-native-session",
            ),
            (),
        )

    monkeypatch.setattr(driver, "capture_persona_pair", capture_pair)
    request = foundry.RunBehavioralAuthorizationFromURLRequest(
        target_url=target_url, envelope_id=envelope.envelope_id,
        source_persona_id=source_id, peer_persona_id=peer_id,
        witness_only=True, h1_program_handle=HANDLE,
        peer_target_url=peer_target_url,
    )
    return client, envelope, request, calls, token


def test_h1_capture_retains_redacted_lineage_and_reuses_durable_receipt(
    monkeypatch, tmp_path
):
    client, envelope, request, calls, token = _h1_capture_context(
        monkeypatch, tmp_path
    )
    first = asyncio.run(foundry.run_behavioral_authorization_from_url_endpoint(
        request, _=True
    ))
    second = asyncio.run(foundry.run_behavioral_authorization_from_url_endpoint(
        request, _=True
    ))

    lineage = first["native_artifact_lineage"]
    assert lineage["status"] == "analyzed"
    assert lineage["candidate_count"] == 1
    assert lineage["finding_authority"] is False
    assert lineage["promotion_authority"] is False
    assert token not in json.dumps(first)
    assert second["native_artifact_lineage"] == lineage
    assert second["orchestration_receipt"]["reused"] is True
    assert len(calls) == 1
    stored = json.loads(next((tmp_path / "receipts").glob("behavioral-*.json")).read_text())
    assert stored["outcome"]["native_artifact_lineage"] == lineage
    assert token not in json.dumps(stored)
    assert envelope.attestation_signature
    witness = {key: value for key, value in first.items() if key != "orchestration_receipt"}
    with pytest.raises(ReceiptStoreError, match="native artifact lineage"):
        redacted_outcome({
            **witness,
            "native_artifact_lineage": {
                **lineage, "raw_records": [token]
            },
        })
    with pytest.raises(ReceiptStoreError, match="cross-principal witness"):
        redacted_outcome({**witness, "promotion_authority": True})


def test_h1_capture_uses_exact_signed_owned_urls_without_promoting(
    monkeypatch, tmp_path,
):
    owner_url = ORIGIN + "/workplace/11111111111111111111/getting-started"
    peer_url = ORIGIN + "/workplace/22222222222222222222/getting-started"
    _, envelope, request, calls, _ = _h1_capture_context(
        monkeypatch, tmp_path, target_url=owner_url,
        peer_target_url=peer_url, sign_peer_url=True,
    )
    result = asyncio.run(foundry.run_behavioral_authorization_from_url_endpoint(
        request, _=True,
    ))
    assert result["kind"] == "cross_principal_witness_only"
    assert result["finding_authority"] is False
    assert result["promotion_authority"] is False
    assert len(calls) == 1
    assert calls[0]["target_url"] == owner_url
    assert calls[0]["retained_peer_url"] == peer_url
    assert calls[0]["h1_owned_peer_url"] is True
    assert envelope.signature_is_valid()


@pytest.mark.parametrize("scan_allows_peer", [True, False])
def test_h1_capture_composes_h1_and_scan_scope_filters(
    monkeypatch, tmp_path, scan_allows_peer,
):
    owner_url = ORIGIN + "/workplace/11111111111111111111/getting-started"
    peer_url = ORIGIN + "/workplace/22222222222222222222/getting-started"
    _, _, request, calls, _ = _h1_capture_context(
        monkeypatch, tmp_path, target_url=owner_url,
        peer_target_url=peer_url, sign_peer_url=True,
    )
    request._scan_scope_filter = lambda url: (
        url.startswith(ORIGIN + "/")
        and (scan_allows_peer or url != peer_url)
    )
    if scan_allows_peer:
        result = asyncio.run(foundry.run_behavioral_authorization_from_url_endpoint(
            request, _=True,
        ))
        assert result["kind"] == "cross_principal_witness_only"
        assert len(calls) == 1
    else:
        with pytest.raises(HTTPException, match="witness URL outside admitted scope"):
            asyncio.run(foundry.run_behavioral_authorization_from_url_endpoint(
                request, _=True,
            ))
        assert calls == []


@pytest.mark.parametrize("change,reason", [
    ("unsigned", "h1_owned_peer_url_not_signed"),
    ("swapped", "h1_owned_peer_url_not_signed"),
    ("query", "h1_owned_peer_url_invalid"),
    ("origin", "h1_owned_peer_url_invalid"),
    ("route", "h1_owned_peer_url_invalid"),
])
def test_h1_capture_refuses_unbound_peer_before_native_navigation(
    monkeypatch, tmp_path, change, reason,
):
    owner_url = ORIGIN + "/workplace/11111111111111111111/getting-started"
    peer_url = ORIGIN + "/workplace/22222222222222222222/getting-started"
    _, envelope, request, calls, _ = _h1_capture_context(
        monkeypatch, tmp_path, target_url=owner_url,
        peer_target_url=peer_url, sign_peer_url=change != "unsigned",
    )
    if change == "swapped":
        envelope.h1_capture_urls_by_origin_and_persona[ORIGIN] = {
            request.source_persona_id: peer_url,
            request.peer_persona_id: owner_url,
        }
        envelope.sign()
    elif change == "query":
        request.peer_target_url = peer_url + "?trace=1"
    elif change == "origin":
        request.peer_target_url = peer_url.replace(ORIGIN, "https://other.test")
    elif change == "route":
        request.peer_target_url = peer_url.replace("getting-started", "settings")
    with pytest.raises(HTTPException, match=reason):
        asyncio.run(foundry.run_behavioral_authorization_from_url_endpoint(
            request, _=True,
        ))
    assert calls == []


def test_h1_capture_expired_private_handoff_needs_fresh_signed_envelope(
    monkeypatch, tmp_path
):
    from core.behavior import native_capture_store

    now = [0.0]
    monkeypatch.setattr(
        native_capture_store, "_NATIVE_CAPTURE_STORE",
        native_capture_store.NativeOrderedCaptureStore(
            ttl_seconds=1, clock=lambda: now[0]
        ),
    )
    _client_value, envelope, request, calls, _token = _h1_capture_context(
        monkeypatch, tmp_path
    )
    first = asyncio.run(foundry.run_behavioral_authorization_from_url_endpoint(
        request, _=True
    ))
    assert first["native_artifact_lineage"]["capture_ref"]
    assert len(calls) == 1

    now[0] = 2.0
    with pytest.raises(HTTPException) as stale:
        asyncio.run(foundry.run_behavioral_authorization_from_url_endpoint(
            request, _=True
        ))
    assert stale.value.status_code == 409
    assert stale.value.detail == "h1_native_capture_handoff_expired"
    assert len(calls) == 1

    renewed = copy.deepcopy(envelope)
    renewed.envelope_id = "d" * 32
    renewed.sign()
    monkeypatch.setattr(
        "core.foundry.authorization.get_envelope",
        lambda envelope_id: {
            envelope.envelope_id: envelope,
            renewed.envelope_id: renewed,
        }.get(envelope_id),
    )
    renewed_request = request.model_copy(update={"envelope_id": renewed.envelope_id})
    refreshed = asyncio.run(foundry.run_behavioral_authorization_from_url_endpoint(
        renewed_request, _=True
    ))
    assert refreshed["native_artifact_lineage"]["capture_ref"]
    assert refreshed["orchestration_receipt"]["reused"] is False
    assert len(calls) == 2


def test_h1_capture_refuses_changed_review_before_native_navigation(
    monkeypatch, tmp_path
):
    client, _envelope_value, request, calls, _token = _h1_capture_context(
        monkeypatch, tmp_path
    )
    monkeypatch.setattr(
        client, "fetch_program_via_api", lambda _handle: _program(policy="Changed")
    )
    with pytest.raises(HTTPException, match="h1_active_review_not_authorized"):
        asyncio.run(foundry.run_behavioral_authorization_from_url_endpoint(
            request, _=True
        ))
    assert calls == []


def test_h1_capture_refuses_mandatory_native_header_before_navigation(
    monkeypatch, tmp_path,
):
    client, _envelope, request, calls, _token = _h1_capture_context(
        monkeypatch, tmp_path,
    )
    monkeypatch.setattr(
        client, "fetch_program_via_api",
        lambda _handle: _program(
            policy="Every request must include X-Bug-Bounty.",
        ),
    )
    with pytest.raises(HTTPException,
                       match="h1_native_per_request_attribution_unavailable"):
        asyncio.run(foundry.run_behavioral_authorization_from_url_endpoint(
            request, _=True,
        ))
    assert calls == []


def test_h1_capture_requires_nonpromoting_witness_mode():
    with pytest.raises(ValueError, match="H1 native capture requires witness-only"):
        foundry.RunBehavioralAuthorizationFromURLRequest(
            target_url=TARGET, envelope_id="a" * 32,
            source_persona_id="b" * 32, peer_persona_id="c" * 32,
            h1_program_handle=HANDLE,
        )


class _ExperimentSnapshot:
    handle = "pilot"
    review_digest = "a" * 64
    scope = SimpleNamespace(digest="b" * 64)
    report_prohibitions = ()
    report_category_exclusions = ()

    def __init__(self, origin: str, *, denied_url: str | None = None):
        self.origin = origin
        self.denied_url = denied_url
        self.program = SimpleNamespace(policy="")

    @property
    def required_basis_marker(self):
        return f"h1_active_review_sha256:{self.review_digest}"

    @property
    def report_hold(self):
        return bool(self.report_prohibitions or self.report_category_exclusions)

    def admit(self, envelope):
        if (
            not envelope.is_approved()
            or envelope.target_handle != self.handle
            or self.required_basis_marker not in envelope.authorization_basis.split()
            or not envelope.authorizes_origin(self.origin)
        ):
            raise H1ActiveAdmissionError("h1_active_review_not_authorized")
        return SimpleNamespace(allows=lambda url: (
            url.startswith(self.origin + "/") and url != self.denied_url
            and envelope.is_approved()
        ))


async def _h1_experiment_context(tmp_path, monkeypatch, *, denied_url=None):
    harness = await _harness(
        tmp_path, monkeypatch, json_identity=True, independent=True
    )
    request = harness.request
    snapshot = _ExperimentSnapshot(request.target_origin, denied_url=denied_url)
    capture_envelope = harness.envelope
    capture_envelope.target_handle = snapshot.handle
    capture_envelope.authorization_basis += " " + snapshot.required_basis_marker
    capture_envelope.sign()
    reviewed_envelope = copy.deepcopy(capture_envelope)
    reviewed_envelope.envelope_id = "f" * 32
    reviewed_envelope.allowed_workflows.append(
        f"{derived_artifact.DERIVED_ARTIFACT_WORKFLOW}:{request.capture_ref}:"
        f"{request.reviewed_profile_ref}"
    )
    reviewed_envelope.sign()
    monkeypatch.setattr(derived_artifact, "_controlled_origin", lambda _origin: False)
    monkeypatch.setattr(
        derived_artifact, "HackerOneClient",
        lambda: SimpleNamespace(
            credential_username=lambda: capture_envelope.researcher_identity,
        ),
    )
    monkeypatch.setattr(
        derived_artifact, "fetch_h1_active_snapshot",
        lambda _client, *, handle, target_url: snapshot,
    )
    # The ASGI experiment twin uses HTTP; the production H1 caller supplies
    # an HTTPS identity URL to the attribution classifier.
    monkeypatch.setattr(
        derived_artifact, "required_per_request_header",
        lambda _policy, *, target_url: None,
    )
    monkeypatch.setattr(
        derived_artifact, "get_envelope",
        lambda envelope_id: {
            capture_envelope.envelope_id: capture_envelope,
            reviewed_envelope.envelope_id: reviewed_envelope,
        }.get(envelope_id),
    )
    pacing: list[float] = []

    class Pacer:
        def __init__(self, *, minimum_interval_seconds):
            self.interval = minimum_interval_seconds

        async def before_request(self):
            pacing.append(self.interval)

    monkeypatch.setattr(derived_artifact, "H1RequestPacer", Pacer)
    harness.h1_pacing = pacing
    reviewed_request = request.model_copy(update={
        "h1_program_handle": snapshot.handle,
        "reviewed_profile_envelope_id": reviewed_envelope.envelope_id,
    })
    return harness, reviewed_request, snapshot


def test_h1_derived_experiment_checks_each_exact_hop_and_keeps_receipt_nonpromoting(
    tmp_path, monkeypatch
):
    async def exercise():
        harness, request, snapshot = await _h1_experiment_context(
            tmp_path, monkeypatch
        )
        snapshot.report_prohibitions = ("reviewed report exclusion",)
        try:
            response = await derived_artifact.run_derived_artifact_experiment_endpoint(
                request, _=True
            )
            assert response["receipt_state"] == "completed"
            assert response["canonical_promotion"] == {"state": "not_requested"}
            assert response["finding_authority"] is False
            assert response["promotion_authority"] is False
            assert len(harness.calls) == 13
            assert harness.h1_pacing == [1.0] * 13
        finally:
            await harness.client.aclose()

    asyncio.run(exercise())


@pytest.mark.parametrize("replaced_session", [False, True])
def test_h1_derived_experiment_uses_verified_signup_session_binding(
    tmp_path, monkeypatch, replaced_session,
):
    async def exercise():
        harness, request, _snapshot = await _h1_experiment_context(
            tmp_path, monkeypatch,
        )
        capture_envelope = harness.envelope
        reviewed_envelope = derived_artifact.get_envelope(
            request.reviewed_profile_envelope_id,
        )
        for envelope in (capture_envelope, reviewed_envelope):
            envelope.provisioned_persona_ids_by_origin = {}
            envelope.signup_persona_ids_by_origin = {
                request.target_origin: ["owner", "member"],
            }
            envelope.signup_recipe_ids_by_origin = {
                request.target_origin: "a" * 32,
            }
            envelope.sign()
        checked = []

        async def account_sessions(envelope, **kwargs):
            checked.append((envelope.envelope_id, kwargs["target_handle"]))
            assert kwargs["target_origin"] == request.target_origin
            assert tuple(item.persona_id for item in kwargs["personas"]) == (
                "owner", "member",
            )
            return {
                "owner": "replaced-session" if replaced_session else "session-owner",
                "member": "session-member",
            }

        monkeypatch.setattr(
            derived_artifact, "checked_h1_account_sessions", account_sessions,
        )
        try:
            if replaced_session:
                with pytest.raises(HTTPException, match="native_persona_sessions_invalid"):
                    await derived_artifact.run_derived_artifact_experiment_endpoint(
                        request, _=True,
                    )
                assert harness.calls == []
            else:
                result = await derived_artifact.run_derived_artifact_experiment_endpoint(
                    request, _=True,
                )
                assert result["receipt_state"] == "completed"
                assert len(harness.calls) == 13
            assert checked == [(capture_envelope.envelope_id, "pilot")]
        finally:
            await harness.client.aclose()

    asyncio.run(exercise())


def test_h1_derived_experiment_denies_one_out_of_scope_phase_before_identity(
    tmp_path, monkeypatch
):
    async def exercise():
        harness, request, _snapshot = await _h1_experiment_context(
            tmp_path, monkeypatch,
            denied_url=None,
        )
        _snapshot.denied_url = request.profile.revoke.url
        try:
            with pytest.raises(HTTPException, match="experiment_preflight_policy_denied"):
                await derived_artifact.run_derived_artifact_experiment_endpoint(
                    request, _=True
                )
            assert harness.calls == []
        finally:
            await harness.client.aclose()

    asyncio.run(exercise())


def test_h1_derived_experiment_refuses_mandatory_native_header_before_target(
    tmp_path, monkeypatch,
):
    async def exercise():
        harness, request, snapshot = await _h1_experiment_context(
            tmp_path, monkeypatch,
        )
        snapshot.program.policy = "Every request must include X-Bug-Bounty."

        def required(policy, *, target_url):
            assert policy == snapshot.program.policy
            assert target_url == request.identity_url
            return "X-Bug-Bounty"

        monkeypatch.setattr(
            derived_artifact, "required_per_request_header", required,
        )
        try:
            with pytest.raises(HTTPException,
                               match="h1_native_per_request_attribution_unavailable"):
                await derived_artifact.run_derived_artifact_experiment_endpoint(
                    request, _=True,
                )
            assert harness.calls == []
        finally:
            await harness.client.aclose()

    asyncio.run(exercise())


def test_h1_pacing_change_requires_new_reviewed_profile(tmp_path, monkeypatch):
    async def exercise():
        harness, request, _snapshot = await _h1_experiment_context(
            tmp_path, monkeypatch
        )
        changed_profile = request.profile.model_copy(update={
            "h1_min_request_interval_seconds": 0.25,
        })
        assert changed_profile.reference() != request.reviewed_profile_ref
        try:
            with pytest.raises(HTTPException, match="derived_experiment_request_invalid"):
                await derived_artifact.run_derived_artifact_experiment_endpoint(
                    request.model_copy(update={"profile": changed_profile}), _=True
                )
            assert harness.calls == []
        finally:
            await harness.client.aclose()

    asyncio.run(exercise())


@pytest.mark.parametrize("hold_kind", ["scope", "category"])
def test_h1_derived_experiment_preserves_held_review_after_effect(
    tmp_path, monkeypatch, caplog, hold_kind,
):
    async def exercise():
        harness, request, snapshot = await _h1_experiment_context(
            tmp_path, monkeypatch
        )
        if hold_kind == "scope":
            snapshot.report_prohibitions = ("reviewed report exclusion",)
        else:
            snapshot.report_category_exclusions = ("reviewed category exclusion",)
        promoted = request.model_copy(update={"promote_confirmed_effect": True})

        async def assessment(**kwargs):
            assert kwargs["snapshot"] is snapshot
            raise ValueError("assessment_called_after_effect")

        monkeypatch.setattr(
            derived_artifact, "create_h1_derived_assessment_session", assessment,
        )
        try:
            response = await derived_artifact.run_derived_artifact_experiment_endpoint(
                promoted, _=True
            )
            assert response["receipt_state"] == "completed"
            assert response["receipt_id"].startswith("behavioral-")
            assert response["verdict"] == "vulnerable_stale_artifact_effect"
            assert response["canonical_promotion"]["state"] == "blocked"
            assert response["canonical_promotion"]["reason"] == "canonical_promotion_unavailable"
            assert any(
                "failure_class=" in record.getMessage()
                and "reason=canonical_promotion_unavailable" in record.getMessage()
                for record in caplog.records
            )
            assert "assessment_called_after_effect" not in caplog.text
            assert len(harness.calls) == 13
            assert harness.loaded_with
        finally:
            await harness.client.aclose()

    asyncio.run(exercise())
