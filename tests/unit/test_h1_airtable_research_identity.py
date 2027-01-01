"""Airtable identity evidence composes with the existing native proof callers."""
from __future__ import annotations

import asyncio
from dataclasses import replace
import json
from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from core.behavior.native_account_binding import NativeAccountBindingDenied, verify_native_persona_accounts
from core.cortex.execution_policy import ExecutionPolicy, PolicyExecutor
from core.foundry.h1_airtable_anonymous import (
    AIRTABLE_ANONYMOUS_BODY, AIRTABLE_ANONYMOUS_BODY_SHA256, AIRTABLE_ANONYMOUS_REDIRECT,
    AirtableAnonymousControl,
)
from core.foundry import h1_airtable_research_identity as identity
from core.foundry.vault import ResearchPersona
from core.safety.proof_budget import ProofBudget
from core.server.routers import derived_artifact as derived
from core.server.routers import derived_artifact_one_use as one_use
from core.server.routers import h1_one_use_exemplar as exemplar
from core.wraith.bola_replay import ReplayResponse, SessionBoundReplayResponse

ORIGIN = identity.AIRTABLE_RESEARCH_ORIGIN
URL = ORIGIN + '/'
POINTER = identity.AIRTABLE_RESEARCH_EMAIL_POINTER
FORMAT = identity.AIRTABLE_RESEARCH_IDENTITY_FORMAT
OWNER = ResearchPersona('owner', 'owner', 'owned-alice@example.test')
PEER = ResearchPersona('peer', 'peer', 'owned-bob@example.test')


def page(email, *, verified=True, user='usr' + 'A' * 14):
    return ('<!--' + 'x' * 40000 + '--><script>window.initData='
        + json.dumps({'sessionUserId': user}) + ';window.resolveLiveappDataPromise('
        + json.dumps({'sessionUserId': user, 'isLoggedIn': True, 'isPubliclyShared': False,
            'rawUsers': {user: {'id': user, 'email': email, 'isEmailVerified': verified}}})
        + ');</script>')


def control(**changes):
    return replace(AirtableAnonymousControl(status=301, location=AIRTABLE_ANONYMOUS_REDIRECT,
        content_type='text/plain', body_bytes=len(AIRTABLE_ANONYMOUS_BODY),
        body_sha256=AIRTABLE_ANONYMOUS_BODY_SHA256, body_truncated=False), **changes)


def harness(monkeypatch, *, anonymous_changes=None, native_changes=None, wrong_email=False,
            verified=True, scope_after_anonymous=False):
    calls = []
    scope = {'allowed': True}

    async def anonymous(*, researcher_username, authorize_request):
        assert researcher_username == 'owned_researcher'
        authorize_request()
        calls.append(('httpx', None))
        if scope_after_anonymous:
            scope['allowed'] = False
        return control(**(anonymous_changes or {}))

    class Transport:
        def __init__(self, *, scope_filter=None):
            self.scope_filter = scope_filter

        async def send_bound(self, persona, session, request, **options):
            assert request.url == URL and request.method == 'GET' and request.body is None
            assert request.headers == {'X-HackerOne-Research': 'owned_researcher'}
            assert request.max_response_chars == 512 * 1024
            assert request.redirect_mode == 'manual'
            assert options == {'provisioned_identity_verification': True}
            calls.append(('native', persona))
            email = OWNER.email if persona == OWNER.persona_id else PEER.email
            response = ReplayResponse(status=200, body=page(PEER.email if wrong_email else email,
                verified=verified), headers={'Content-Type': 'text/html; charset=utf-8'})
            data = {'response': response, 'persona': persona, 'session_id': session,
                    'auth_mode': 'provisioned_cookie_only'}
            changes = dict(native_changes or {})
            response_changes = changes.pop('response', {})
            data['response'] = replace(response, **response_changes)
            data.update(changes)
            return SessionBoundReplayResponse(**data)

    monkeypatch.setattr(identity, 'fetch_airtable_anonymous_control', anonymous)
    return SimpleNamespace(calls=calls, scope=scope, transport=Transport)


def execute_binding(state, *, response_format=FORMAT, pointer=POINTER, require_control=True):
    policy = ExecutionPolicy('bounty_safe', scope_filter=lambda u: u == URL and state.scope['allowed'],
        budget=ProofBudget(max_total_requests=4, max_requests_per_endpoint=4))
    executors = []
    for persona in (OWNER, PEER):
        sender = derived._bound_sender(state.transport(), persona.persona_id, 'session-' + persona.persona_id,
            identity_url=URL, h1_researcher_username='owned_researcher',
            h1_provisioned_identity=True, h1_airtable_identity=True,
            identity_scope_filter=policy.scope_filter)
        executors.append(PolicyExecutor(sender, policy))
    result = asyncio.run(verify_native_persona_accounts(target_origin=ORIGIN, identity_url=URL,
        source_persona=OWNER, peer_persona=PEER, source_executor=executors[0], peer_executor=executors[1],
        response_format=response_format, email_pointer=pointer, require_anonymous_denial=require_control))
    return result, policy


def test_active_sender_and_binding_keep_actual_anonymous_control_and_html_identity(monkeypatch):
    state = harness(monkeypatch)
    result, policy = execute_binding(state)
    assert result.source_persona_id == OWNER.persona_id and result.peer_persona_id == PEER.persona_id
    assert result.source_identity_body_hash != result.peer_identity_body_hash
    assert state.calls == [('httpx', None), ('native', 'owner'), ('httpx', None), ('native', 'peer')]
    assert policy.budget.snapshot()['total_requests'] == 4
    assert identity.expected_airtable_control(301, control().normalized())
    assert not identity.expected_airtable_control(401, control().normalized())


@pytest.mark.parametrize('changes', [
    {'status': 200}, {'status': 0}, {'location': 'https://www.airtable.com/'},
    {'content_type': 'text/html'}, {'body_sha256': '0' * 64}, {'body_bytes': 68},
    {'body_truncated': True},
])
def test_changed_anonymous_response_stops_before_authenticated_identity(monkeypatch, changes):
    state = harness(monkeypatch, anonymous_changes=changes)
    with pytest.raises(NativeAccountBindingDenied, match='unavailable'):
        execute_binding(state)
    assert state.calls == [('httpx', None)]


@pytest.mark.parametrize('changes', [
    {'persona': 'another'}, {'session_id': 'another'}, {'auth_mode': 'cookie_only'},
    {'response': {'status': 301}}, {'response': {'body_truncated': True}},
    {'response': {'headers': {'Content-Type': 'application/json'}}},
    {'response': {'body': 'x' * (512 * 1024 + 1)}},
    {'response': {'body': '\u20ac' * 200000}},
])
def test_changed_native_attestation_or_unbounded_body_refuses(monkeypatch, changes):
    state = harness(monkeypatch, native_changes=changes)
    with pytest.raises(NativeAccountBindingDenied, match='unavailable'):
        execute_binding(state)
    assert state.calls == [('httpx', None), ('native', 'owner')]


@pytest.mark.parametrize('kwargs', [{'wrong_email': True}, {'verified': False}])
def test_unowned_or_unconfirmed_identity_never_binds(monkeypatch, kwargs):
    state = harness(monkeypatch, **kwargs)
    with pytest.raises(NativeAccountBindingDenied, match='mismatch'):
        execute_binding(state)
    assert len(state.calls) == 2


def test_authority_expiry_after_anonymous_control_prevents_native_read(monkeypatch):
    state = harness(monkeypatch, scope_after_anonymous=True)
    with pytest.raises(NativeAccountBindingDenied, match='unavailable'):
        execute_binding(state)
    assert state.calls == [('httpx', None)]


@pytest.mark.parametrize('kwargs', [{'pointer': '/email'}, {'require_control': False}])
def test_exact_reviewed_profile_is_required_before_requests(monkeypatch, kwargs):
    state = harness(monkeypatch)
    with pytest.raises(NativeAccountBindingDenied, match='context_invalid'):
        execute_binding(state, **kwargs)
    assert state.calls == []


def test_guided_exemplar_and_retirement_shared_identity_pointer_uses_existing_contract(monkeypatch):
    state = harness(monkeypatch)
    envelope = SimpleNamespace(attestation_signature='signature', researcher_identity='owned_researcher',
        target_handle='airtable')
    admission = SimpleNamespace(handle='airtable', authorization_envelope_id='envelope',
        authorization_signature='signature', allows=lambda u: u == URL and state.scope['allowed'])
    monkeypatch.setattr(exemplar, 'get_envelope', lambda _id: envelope)
    monkeypatch.setattr(exemplar, 'HackerOneClient', lambda: SimpleNamespace(credential_username=lambda: 'owned_researcher'))
    monkeypatch.setattr(exemplar, 'SNDReplayTransport', state.transport)

    class Pacer:
        def __init__(self, **kwargs):
            pass
        async def before_request(self):
            return None
    monkeypatch.setattr(exemplar, 'H1RequestPacer', Pacer)
    result = asyncio.run(exemplar._identity_pointer(identity_url=URL, origin=ORIGIN, admission=admission,
        owner=OWNER, member=PEER, sessions={'owner': 'session-owner', 'peer': 'session-peer'}))
    assert result == POINTER
    assert state.calls == [('httpx', None), ('native', 'owner'), ('httpx', None), ('native', 'peer')]


@pytest.mark.parametrize('invalid', [
    {'h1_airtable_identity': 'true'}, {'h1_provisioned_identity': False},
    {'identity_url': 'https://airtable.com/'}, {'identity_scope_filter': None},
    {'h1_researcher_username': None},
])
def test_sender_rejects_incomplete_airtable_authority_before_traffic(monkeypatch, invalid):
    state = harness(monkeypatch)
    kwargs = dict(identity_url=URL, h1_researcher_username='owned_researcher',
        h1_provisioned_identity=True, h1_airtable_identity=True, identity_scope_filter=lambda u: u == URL)
    kwargs.update(invalid)
    with pytest.raises(derived.DerivedArtifactExperimentDenied):
        derived._bound_sender(state.transport(), 'owner', 'session-owner', **kwargs)
    assert state.calls == []


@pytest.mark.parametrize('route', ['derived', 'one_use'])
@pytest.mark.parametrize('changes', [{'h1_program_handle': 'other'}, {'target_origin': 'https://airtable.com'},
    {'identity_url': ORIGIN + '/other'}, {'identity_email_pointer': '/email'}])
def test_airtable_profile_cannot_transfer_to_other_program_origin_or_pointer(monkeypatch, route, changes):
    module = derived if route == 'derived' else one_use
    monkeypatch.setattr(module, 'get_envelope', lambda _id: pytest.fail('invalid profile accessed authority'))
    profile = SimpleNamespace(identity_response_format=FORMAT,
        identity_email_pointer=changes.get('identity_email_pointer', POINTER), reference=lambda: 'profile',
        independent_assertions=None)
    request = SimpleNamespace(profile=profile, reviewed_profile_ref='profile',
        target_origin=changes.get('target_origin', ORIGIN), identity_url=changes.get('identity_url', URL),
        h1_program_handle=changes.get('h1_program_handle', 'airtable'),
        reviewed_profile_envelope_id='e' * 32, original_scan_lead=None,
        capture_ref='native_ordered_capture:' + 'a' * 64, candidate_id='artifact_lineage_candidate:' + 'b' * 64,
        owner_persona_id='owner', member_persona_id='peer', promote_confirmed_effect=False)
    with pytest.raises(HTTPException):
        asyncio.run(module.run_derived_artifact_experiment_endpoint(request, _=True)
            if route == 'derived' else module.run_one_use_artifact_endpoint(request, _token='test'))


@pytest.mark.parametrize('vulnerable,verdict,collide_effects', [
    (False, 'secure_revocation_honored', False),
    (True, 'vulnerable_stale_artifact_effect', False),
    (False, None, True),
])
def test_actual_derived_route_uses_four_identity_controls_and_nine_effect_phases(
    tmp_path, monkeypatch, vulnerable, verdict, collide_effects,
):
    """A routed owned local twin supplies effects; no Airtable traffic is sent."""
    import copy
    from core.behavior.lineage import ValueLineageLedger
    from core.behavior.normalize import stable_hash
    from core.foundry import authorization
    from core.server.routers.driver import PersonaSessionBinding
    from tests.unit.test_derived_artifact_router import _harness

    async def exercise():
        base = await _harness(tmp_path, monkeypatch, vulnerable=vulnerable, independent=True)
        try:
            old_origin = base.request.target_origin
            old_capture = derived.load_native_ordered_capture(base.request.capture_ref)
            old_ledger = old_capture.ledger()

            def retarget(value):
                if isinstance(value, str):
                    return value.replace(old_origin, ORIGIN)
                if isinstance(value, dict):
                    return {k: retarget(v) for k, v in value.items()}
                if isinstance(value, (list, tuple)):
                    return [retarget(v) for v in value]
                return value

            records = tuple(retarget(record) for record in old_capture.ordered_records)
            ledger = ValueLineageLedger(records)
            mapping = {before.source_ref: after.source_ref
                for before, after in zip(old_ledger.observations, ledger.observations)}
            original_candidate = old_capture.select_candidate(base.request.candidate_id)
            candidate = next(item for item in ledger.artifact_candidates
                if item.consumer_source_ref == mapping[original_candidate.consumer_source_ref]
                and item.producer_source_ref == mapping[original_candidate.producer_source_ref]
                and item.producer_locator == original_candidate.producer_locator)
            profile_dict = retarget(base.request.profile.model_dump(mode='json'))
            profile_dict.update(identity_response_format=FORMAT, identity_email_pointer=POINTER,
                creation_source_ref=mapping[base.request.profile.creation_source_ref])
            profile = derived.DerivedArtifactProfileInput.model_validate(profile_dict)
            capture_ref = stable_hash('native_ordered_capture', ledger.capture_digest)
            capture = SimpleNamespace(ordered_records=records, ledger=lambda: ledger,
                select_candidate=lambda candidate_id: candidate if candidate_id == candidate.candidate_id else None)
            monkeypatch.setattr(derived, 'load_native_ordered_capture', lambda *_a, **_kw: capture)
            envelope = base.envelope
            envelope.researcher_identity = 'owned_researcher'
            envelope.target_handle = 'airtable'
            envelope.authorized_origins = [ORIGIN]
            envelope.provisioned_persona_ids_by_origin = {ORIGIN: ['owner', 'member']}
            envelope.allowed_workflows.append(f'{derived.DERIVED_ARTIFACT_WORKFLOW}:{profile.reference()}')
            envelope.sign()
            reviewed = copy.deepcopy(envelope)
            reviewed.envelope_id = 'f' * 32
            reviewed.allowed_workflows.append(
                f'{derived.DERIVED_ARTIFACT_WORKFLOW}:{capture_ref}:{profile.reference()}')
            reviewed.sign()
            def lookup(eid):
                return {envelope.envelope_id: envelope, reviewed.envelope_id: reviewed}.get(eid)
            monkeypatch.setattr(derived, 'get_envelope', lookup)
            monkeypatch.setattr(authorization, 'get_envelope', lookup)
            monkeypatch.setattr(derived, 'HackerOneClient', lambda: SimpleNamespace(
                credential_username=lambda: 'owned_researcher'))
            snapshot = SimpleNamespace(handle='airtable', target_origin=ORIGIN,
                review_digest='d' * 64, scope=SimpleNamespace(digest='c' * 64),
                program=SimpleNamespace(policy='Owned local fixture only'))
            snapshot.admit = lambda signed: SimpleNamespace(allows=lambda u: (
                u.startswith(ORIGIN + '/') and signed.is_approved()))
            monkeypatch.setattr(derived, 'fetch_h1_active_snapshot', lambda *_a, **_kw: snapshot)

            async def binding(persona):
                return PersonaSessionBinding(persona, 'session-' + persona, URL)
            monkeypatch.setattr(derived, 'persona_session_binding', binding)
            class Pacer:
                def __init__(self, **kwargs):
                    pass
                async def before_request(self):
                    return None
            monkeypatch.setattr(derived, 'H1RequestPacer', Pacer)
            calls = []
            async def anonymous(*, researcher_username, authorize_request):
                authorize_request()
                calls.append(('httpx', None))
                return control()
            monkeypatch.setattr(identity, 'fetch_airtable_anonymous_control', anonymous)
            OldTransport = derived.SNDReplayTransport
            class Transport:
                def __init__(self, *, scope_filter):
                    self.scope_filter = scope_filter
                    self.local = OldTransport(scope_filter=lambda u: u.startswith(old_origin + '/'))
                async def send_bound(self, persona_id, session_id, request, **options):
                    assert self.scope_filter(request.url)
                    if request.url == URL:
                        assert options == {'provisioned_identity_verification': True}
                        calls.append(('identity', persona_id))
                        return SessionBoundReplayResponse(ReplayResponse(200,
                            page(persona_id + '@fixture.test'), {'Content-Type': 'text/html'}),
                            persona_id, session_id, 'provisioned_cookie_only')
                    calls.append(('effect', persona_id))
                    assert not options
                    return await self.local.send_bound(persona_id, session_id,
                        replace(request, url=request.url.replace(ORIGIN, old_origin)))
            monkeypatch.setattr(derived, 'SNDReplayTransport', Transport)
            request = base.request.model_copy(update={
                'target_origin': ORIGIN, 'identity_url': URL, 'h1_program_handle': 'airtable',
                'capture_ref': capture_ref, 'candidate_id': candidate.candidate_id,
                'profile': profile, 'reviewed_profile_ref': profile.reference(),
                'reviewed_profile_envelope_id': reviewed.envelope_id,
            })
            if collide_effects:
                original_endpoint_key = derived.endpoint_key
                consumer_url = ledger.rehydrate_artifact_consumer(candidate).url
                read_urls = {consumer_url, profile.direct_control.url}
                monkeypatch.setattr(derived, 'endpoint_key', lambda url: (
                    'merged-read-endpoint' if url in read_urls else original_endpoint_key(url)))
                with pytest.raises(HTTPException, match='experiment_budget_unavailable'):
                    await derived.run_derived_artifact_experiment_endpoint(request, _=True)
                assert calls == []
                return
            result = await derived.run_derived_artifact_experiment_endpoint(request, _=True)
            assert result['verdict'] == verdict
            assert len(calls) == 17
            assert [kind for kind, _ in calls[:4]] == ['httpx', 'identity', 'httpx', 'identity']
            assert [kind for kind, _ in calls[-4:]] == ['httpx', 'identity', 'httpx', 'identity']
            assert sum(kind == 'effect' for kind, _ in calls) == 9
            assert result['canonical_promotion']['state'] == 'not_requested'
        finally:
            await base.client.aclose()
    asyncio.run(exercise())


def test_normalized_anonymous_control_rejects_numeric_boolean_alias():
    body = control().normalized()
    body['body_truncated'] = 0
    assert not identity.expected_airtable_control(301, body)


def test_guided_airtable_context_refuses_wrong_program_before_reads(monkeypatch):
    state = harness(monkeypatch)
    monkeypatch.setattr(exemplar, 'SNDReplayTransport', state.transport)
    with pytest.raises(exemplar.H1OneUseExemplarDenied, match='airtable_context_invalid'):
        asyncio.run(exemplar._identity_pointer(identity_url=URL, origin=ORIGIN,
            admission=SimpleNamespace(handle='other', allows=lambda u: u == URL),
            owner=OWNER, member=PEER, sessions={'owner': 'session-owner', 'peer': 'session-peer'}))
    assert state.calls == []
