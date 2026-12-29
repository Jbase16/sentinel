"""Owned Airtable email confirmation stays separate from verified account promotion."""

from __future__ import annotations

import asyncio
from dataclasses import replace
import json
from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from core.foundry.authorization import AuthorizationEnvelope, create_envelope, get_envelope, save_envelope
from core.foundry.recipe_store import load_recipe
from core.foundry.signup import SignupJobState
from core.server.routers import h1_airtable_email_confirmation as router
from core.server.routers import h1_signup_verification as verification
from core.wraith.bola_replay import ReplayResponse, SessionBoundReplayResponse
from tests.unit import test_h1_airtable_verification as airtable
from tests.unit import test_h1_staged_signup as staged


ORIGIN = 'https://staging.airtable.com'
ROOT = ORIGIN + '/'
USER_ID = 'usr' + 'A1' * 7
OTHER_ID = 'usr' + 'B2' * 7
TOKEN = 'ab12' * 16
CSRF = 'synthetic-owned-csrf-token'
LINK = ORIGIN + '/auth/verifyEmail/' + USER_ID + '/' + TOKEN
ENDPOINT = ORIGIN + '/auth/verifyEmail'


@pytest.fixture(autouse=True)
def isolated(monkeypatch, tmp_path):
    monkeypatch.setenv('SENTINEL_DATA_DIR', str(tmp_path / 'data'))
    monkeypatch.setenv('SENTINELFORGE_PERSONA_VAULT', str(tmp_path / 'personas'))
    monkeypatch.setenv('SENTINELFORGE_RECIPE_STORE', str(tmp_path / 'recipes'))
    monkeypatch.setenv('SENTINELFORGE_AUTHZ_STORE', str(tmp_path / 'authz'))
    monkeypatch.setenv('SENTINELFORGE_H1_PENDING_STORE', str(tmp_path / 'pending'))
    verification._PACERS.clear()
    if hasattr(router, '_PACERS'):
        router._PACERS.clear()


def identity_page(email, *, user_id=USER_ID, verified=False):
    return '<script>window.initData=' + json.dumps({'sessionUserId': user_id}) + ';window.resolveLiveappDataPromise(' + json.dumps({
        'sessionUserId': user_id, 'isLoggedIn': True, 'isPubliclyShared': False,
        'rawUsers': {user_id: {'id': user_id, 'email': email, 'isEmailVerified': verified}},
    }) + ');</script>'


def confirmation_page(**changes):
    init = {
        'sessionUserId': USER_ID, 'userId': USER_ID,
        'verificationToken': TOKEN, 'csrfToken': CSRF,
        'baseUrl': ORIGIN, 'verifyEmailAjaxEndpointUrl': '/auth/verifyEmail',
        **changes,
    }
    return '<script>window.initData=' + json.dumps(init) + ';</script>'


def pending(monkeypatch, *, identity_changes=None, bootstrap_changes=None,
            blocked_url=None, response_changes=None, post_error=None):
    job, persona, vault, audit_calls = airtable.pending(monkeypatch, persist=True, verified=False)
    sends = []
    snapshots = []
    binding = SimpleNamespace(
        session_id=job.native_session_id, current_url=ROOT,
        native_resource_manifest_digest=load_recipe(job.recipe_id).provenance.get('native_resource_manifest_digest'),
    )

    class Admission:
        def allows(self, url):
            return url in {ROOT, LINK, ENDPOINT} and url != blocked_url

    class Snapshot:
        program = SimpleNamespace(policy='')
        required_basis_marker = staged.MARKER
        review_digest = staged.MARKER.split(':')[-1]
        target_origin = ORIGIN
        handle = 'airtable'

        def __init__(self, target_url):
            self.target_url = target_url

        def allows_native_resource(self, url):
            return Admission().allows(url)

        def admit(self, envelope):
            if self.required_basis_marker not in envelope.authorization_basis.split():
                raise ValueError('marker absent')
            return Admission()

    def fetch(_client, *, handle, target_url):
        assert handle == 'airtable'
        if target_url == blocked_url == ROOT:
            raise verification.H1ActiveAdmissionError('h1_active_target_not_bounty_eligible')
        snapshot = Snapshot(target_url)
        snapshots.append(snapshot)
        return snapshot

    async def bound(_persona_id):
        return binding

    class Pacer:
        async def before_request(self):
            return None

    class Transport:
        def __init__(self, *, scope_filter):
            self.scope_filter = scope_filter

        async def send_bound(self, pending_id, session_id, request, **kwargs):
            assert pending_id == job.pending_window_id
            assert session_id == job.native_session_id
            assert self.scope_filter(request.url)
            sends.append((request, kwargs))
            if request.method == 'POST':
                if post_error is not None:
                    raise post_error
                body, content_type = '{"redirectUrl":"/"}', 'application/json'
            elif request.url == ROOT:
                changes = dict(identity_changes or {})
                body = identity_page(changes.pop('email', persona.email), **changes)
                content_type = 'text/html; charset=utf-8'
            elif request.url == LINK:
                body = confirmation_page(**(bootstrap_changes or {}))
                content_type = 'text/html; charset=utf-8'
            else:
                raise AssertionError('unexpected target request')
            response = ReplayResponse(status=200, body=body, headers={'content-type': content_type})
            if response_changes and request.url in response_changes:
                response = replace(response, **response_changes[request.url])
            return SessionBoundReplayResponse(response=response, persona=pending_id,
                session_id=session_id, auth_mode='cookie_only')

    monkeypatch.setattr(verification, 'fetch_h1_active_snapshot', fetch)
    monkeypatch.setattr(router, 'fetch_h1_active_snapshot', fetch)
    monkeypatch.setattr(router, 'HackerOneClient', lambda: SimpleNamespace(credential_username=lambda: staged.USERNAME))
    monkeypatch.setattr(router, 'persona_session_binding', bound)
    monkeypatch.setattr(router, 'SNDReplayTransport', Transport)
    if hasattr(router, 'get_orchestrator'):
        monkeypatch.setattr(router, 'get_orchestrator', verification.get_orchestrator)
    if hasattr(router, 'H1RequestPacer'):
        monkeypatch.setattr(router, 'H1RequestPacer', lambda **_kwargs: Pacer())
    return SimpleNamespace(job=job, persona=persona, vault=vault, sends=sends,
        audit_calls=audit_calls, binding=binding, snapshots=snapshots)


async def request_for(state, *, confirmation_url=LINK):
    review = await router.review_airtable_email_confirmation_endpoint(state.job.job_id,
        router.EmailConfirmationReviewRequest(confirmation_url=confirmation_url), _=True)
    envelope = create_envelope(researcher_identity=staged.USERNAME, target_handle='airtable',
        authorized_origins=[ORIGIN], authorization_basis=review['review_marker'] + ' ' + review['profile_ref'],
        allowed_workflows=[review['workflow']], disclosure_attestation=True, max_accounts_per_service=0)
    return router.EmailConfirmationRequest(confirmation_url=confirmation_url,
        profile_ref=review['profile_ref'], envelope_id=envelope.envelope_id)


def execute(state):
    async def run():
        return await router.confirm_airtable_email_endpoint(state.job.job_id, await request_for(state), _=True)
    return asyncio.run(run())


def assert_not_promoted(state):
    assert state.job.state is SignupJobState.UNVERIFIED
    assert state.job.pending_window_id == 'b' * 32
    assert state.vault.active_account_successes(service_handle=state.job.service_handle) == []
    assert not [call for call in state.audit_calls if call[0] == 'rekey']


def test_review_binds_current_scope_without_target_reads(monkeypatch):
    state = pending(monkeypatch)
    request = asyncio.run(request_for(state))
    assert request.profile_ref
    assert state.sends == []
    assert {snapshot.target_url for snapshot in state.snapshots} == {ROOT, LINK, ENDPOINT}
    assert_not_promoted(state)


def test_confirmation_uses_two_owned_gets_and_one_exact_ordinary_post(monkeypatch):
    state = pending(monkeypatch)
    result = execute(state)
    assert result['outcome'] == 'submitted'
    assert result['account_verified'] is False
    assert result['receipt_id'].startswith('h1_email_confirmation_receipt:')
    assert len(state.sends) == 3
    assert [(req.method, req.url) for req, _ in state.sends] == [('GET', ROOT), ('GET', LINK), ('POST', ENDPOINT)]
    assert [options.get('identity_verification', False) for _, options in state.sends] == [True, True, False]
    post = state.sends[-1][0]
    assert json.loads(post.body) == {'userId': USER_ID, 'verificationToken': TOKEN, '_csrf': CSRF}
    assert post.headers == {'Content-Type': 'application/json', 'X-Requested-With': 'XMLHttpRequest',
        'X-HackerOne-Research': staged.USERNAME}
    assert post.max_response_chars == 16384
    assert all(req.redirect_mode == 'manual' for req, _ in state.sends)
    assert all(secret not in json.dumps(result) for secret in [state.persona.email, USER_ID, TOKEN, CSRF])
    assert_not_promoted(state)


def test_already_confirmed_root_stops_after_one_get_without_promotion(monkeypatch):
    state = pending(monkeypatch, identity_changes={'verified': True})
    result = execute(state)
    assert result['outcome'] == 'already_confirmed'
    assert result['account_verified'] is False
    assert len(state.sends) == 1 and state.sends[0][0].url == ROOT
    assert_not_promoted(state)


@pytest.mark.parametrize('blocked_url', [ROOT, LINK, ENDPOINT])
def test_any_missing_scope_admission_rejects_review_without_target_reads(monkeypatch, blocked_url):
    state = pending(monkeypatch, blocked_url=blocked_url)
    with pytest.raises(HTTPException) as raised:
        asyncio.run(request_for(state))
    assert raised.value.status_code == 409
    assert state.sends == []


@pytest.mark.parametrize('changes,expected_reads', [
    ({'identity_changes': {'email': 'other@example.test'}}, 1),
    ({'identity_changes': {'user_id': OTHER_ID}}, 1),
    ({'bootstrap_changes': {'userId': OTHER_ID}}, 2),
    ({'bootstrap_changes': {'sessionUserId': OTHER_ID}}, 2),
    ({'bootstrap_changes': {'verificationToken': '0' * 64}}, 2),
    ({'bootstrap_changes': {'csrfToken': 'invalid token'}}, 2),
    ({'bootstrap_changes': {'verifyEmailAjaxEndpointUrl': '/another'}}, 2),
])
def test_ownership_and_bootstrap_mismatches_never_post(monkeypatch, changes, expected_reads):
    state = pending(monkeypatch, **changes)
    with pytest.raises(HTTPException) as raised:
        execute(state)
    assert raised.value.status_code == 409
    assert len(state.sends) == expected_reads
    assert all(req.method == 'GET' for req, _ in state.sends)
    assert_not_promoted(state)


@pytest.mark.parametrize('url', [ROOT, ENDPOINT, LINK + '?x=1', LINK + '#x', LINK.replace('https:', 'http:'), LINK.replace('staging.', '')])
def test_other_confirmation_urls_cannot_be_reviewed(monkeypatch, url):
    state = pending(monkeypatch)
    with pytest.raises((HTTPException, ValueError)):
        asyncio.run(request_for(state, confirmation_url=url))
    assert state.sends == []


@pytest.mark.parametrize('url,change', [
    (ROOT, {'status': 302}), (ROOT, {'status': 0}),
    (ROOT, {'body_truncated': True}), (ROOT, {'body': '<p>signed in</p>'}),
    (ROOT, {'headers': {'content-type': 'application/json'}}),
    (LINK, {'status': 302}), (LINK, {'status': 500}),
    (LINK, {'body_truncated': True}), (LINK, {'body': 'window.initData={};'}),
    (LINK, {'headers': {'content-type': 'text/plain'}}),
])
def test_malformed_or_redirect_identity_reads_never_post(monkeypatch, url, change):
    state = pending(monkeypatch, response_changes={url: change})
    with pytest.raises(HTTPException) as raised:
        execute(state)
    assert raised.value.status_code == 409
    assert all(req.method == 'GET' for req, _ in state.sends)
    assert_not_promoted(state)


@pytest.mark.parametrize('change', [
    {'status': 302}, {'status': 400}, {'body_truncated': True},
    {'headers': {'content-type': 'text/html'}}, {'body': '{}'},
    {'body': '{"redirectUrl":""}'}, {'body': '{"redirectUrl":123}'},
    {'body': '{"redirectUrl":"/","redirectUrl":"/other"}'},
    {'body': '{"redirectUrl":"/","value":NaN}'}, {'body': 'x' * 16385},
])
def test_unproven_post_response_keeps_durable_uncertain_claim_and_no_promotion(monkeypatch, change):
    state = pending(monkeypatch, response_changes={ENDPOINT: change})
    async def run():
        request = await request_for(state)
        with pytest.raises(HTTPException) as raised:
            await router.confirm_airtable_email_endpoint(state.job.job_id, request, _=True)
        assert raised.value.status_code == 409
        with pytest.raises(HTTPException):
            await router.confirm_airtable_email_endpoint(state.job.job_id, request, _=True)
    asyncio.run(run())
    assert len([req for req, _ in state.sends if req.method == 'POST']) == 1
    assert_not_promoted(state)


@pytest.mark.parametrize('change', ['workflow', 'origin', 'program', 'researcher', 'profile', 'accounts', 'marker', 'persona_binding'])
def test_separate_confirmation_envelope_is_exact_and_zero_account(monkeypatch, change):
    state = pending(monkeypatch)
    async def run():
        request = await request_for(state)
        envelope = get_envelope(request.envelope_id)
        if change == 'workflow':
            envelope.allowed_workflows = [state.job.service_handle]
        elif change == 'origin':
            envelope.authorized_origins = ['https://other.example.test']
        elif change == 'program':
            envelope.target_handle = 'other'
        elif change == 'researcher':
            envelope.researcher_identity = 'other'
        elif change == 'profile':
            envelope.authorization_basis = staged.MARKER
        elif change == 'accounts':
            envelope.max_accounts_per_service = 1
        elif change == 'marker':
            envelope.authorization_basis = request.profile_ref
        else:
            envelope.provisioned_persona_ids_by_origin = {ORIGIN: [state.persona.persona_id]}
        envelope.sign()
        save_envelope(envelope)
        with pytest.raises(HTTPException) as raised:
            await router.confirm_airtable_email_endpoint(state.job.job_id, request, _=True)
        assert raised.value.status_code == 409
    asyncio.run(run())
    assert state.sends == []
    assert_not_promoted(state)


def test_original_signup_envelope_cannot_authorize_confirmation(monkeypatch):
    state = pending(monkeypatch)
    async def run():
        request = await request_for(state)
        request.envelope_id = state.job.envelope_id
        with pytest.raises(HTTPException):
            await router.confirm_airtable_email_endpoint(state.job.job_id, request, _=True)
    asyncio.run(run())
    assert state.sends == []


@pytest.mark.parametrize('after_reads', [0, 1, 2])
def test_expiry_prevents_next_dispatch(monkeypatch, after_reads):
    state = pending(monkeypatch)
    original = AuthorizationEnvelope.is_expired
    async def run():
        request = await request_for(state)
        def expired(envelope, *, now=None):
            if envelope.envelope_id == request.envelope_id and len(state.sends) >= after_reads:
                return True
            return original(envelope, now=now)
        monkeypatch.setattr(AuthorizationEnvelope, 'is_expired', expired)
        with pytest.raises(HTTPException):
            await router.confirm_airtable_email_endpoint(state.job.job_id, request, _=True)
    asyncio.run(run())
    assert len(state.sends) == after_reads
    assert all(req.method == 'GET' for req, _ in state.sends)
    assert_not_promoted(state)


@pytest.mark.parametrize('after_reads,field,value', [
    (0, 'session_id', 'another-session'), (1, 'session_id', 'another-session'),
    (2, 'session_id', 'another-session'), (1, 'current_url', ORIGIN + '/changed'),
    (2, 'native_resource_manifest_digest', 'different-manifest'),
])
def test_native_binding_drift_prevents_next_dispatch(monkeypatch, after_reads, field, value):
    state = pending(monkeypatch)
    async def run():
        request = await request_for(state)
        async def binding(_persona_id):
            attrs = vars(state.binding).copy()
            if len(state.sends) >= after_reads:
                attrs[field] = value
            return SimpleNamespace(**attrs)
        monkeypatch.setattr(router, 'persona_session_binding', binding)
        with pytest.raises(HTTPException):
            await router.confirm_airtable_email_endpoint(state.job.job_id, request, _=True)
    asyncio.run(run())
    assert len(state.sends) <= after_reads
    assert all(req.method == 'GET' for req, _ in state.sends)
    assert_not_promoted(state)


def test_successful_envelope_cannot_dispatch_post_twice(monkeypatch):
    state = pending(monkeypatch)
    async def run():
        request = await request_for(state)
        await router.confirm_airtable_email_endpoint(state.job.job_id, request, _=True)
        with pytest.raises(HTTPException):
            await router.confirm_airtable_email_endpoint(state.job.job_id, request, _=True)
    asyncio.run(run())
    assert len([req for req, _ in state.sends if req.method == 'POST']) == 1
    assert_not_promoted(state)


def test_transport_uncertainty_is_receipted_and_never_automatically_retried(monkeypatch):
    state = pending(monkeypatch, post_error=TimeoutError('synthetic uncertainty'))
    async def run():
        request = await request_for(state)
        with pytest.raises(HTTPException) as raised:
            await router.confirm_airtable_email_endpoint(state.job.job_id, request, _=True)
        assert raised.value.detail == 'h1_email_confirmation_dispatch_unconfirmed'
        with pytest.raises(HTTPException):
            await router.confirm_airtable_email_endpoint(state.job.job_id, request, _=True)
    asyncio.run(run())
    assert len([req for req, _ in state.sends if req.method == 'POST']) == 1
    records = [path.read_text() for path in router._confirmation_store().rglob('*.json')]
    assert records
    assert any('dispatch_unconfirmed' in record for record in records)
    for record in records:
        assert all(secret not in record for secret in (state.persona.email, USER_ID, TOKEN, CSRF, LINK))
    assert_not_promoted(state)


def test_changed_current_review_marker_cannot_reuse_profile(monkeypatch):
    state = pending(monkeypatch)
    original = router.fetch_h1_active_snapshot
    async def run():
        request = await request_for(state)
        def changed(*args, **kwargs):
            snapshot = original(*args, **kwargs)
            snapshot.required_basis_marker = 'h1_active_review_sha256:' + 'f' * 64
            snapshot.review_digest = 'f' * 64
            return snapshot
        monkeypatch.setattr(router, 'fetch_h1_active_snapshot', changed)
        monkeypatch.setattr(verification, 'fetch_h1_active_snapshot', changed)
        with pytest.raises(HTTPException):
            await router.confirm_airtable_email_endpoint(state.job.job_id, request, _=True)
    asyncio.run(run())
    assert state.sends == []
    assert_not_promoted(state)


def test_expiry_during_pacing_prevents_first_target_request(monkeypatch):
    state = pending(monkeypatch)
    original = AuthorizationEnvelope.is_expired
    paced = False
    class Pacer:
        async def before_request(self):
            nonlocal paced
            paced = True
    async def run():
        request = await request_for(state)
        def expired(envelope, *, now=None):
            if envelope.envelope_id == request.envelope_id and paced:
                return True
            return original(envelope, now=now)
        monkeypatch.setattr(AuthorizationEnvelope, 'is_expired', expired)
        monkeypatch.setattr(router, 'H1RequestPacer', lambda **_kwargs: Pacer())
        if hasattr(router, '_PACERS'):
            router._PACERS.clear()
        with pytest.raises(HTTPException):
            await router.confirm_airtable_email_endpoint(state.job.job_id, request, _=True)
    asyncio.run(run())
    assert state.sends == []
    assert_not_promoted(state)


@pytest.mark.parametrize('suffix,body', [
    ('email-confirmation-review', {'confirmation_url': 'SYNTHETIC_SECRET_' + 'x' * 2048}),
    ('email-confirmation-review', {'confirmation_url': ['SYNTHETIC_SECRET_TOKEN']}),
    ('email-confirmation-review', {'confirmation_url': LINK, 'extra': 'SYNTHETIC_SECRET_TOKEN'}),
    ('confirm-email', {'confirmation_url': LINK, 'profile_ref': 'SYNTHETIC_SECRET_TOKEN', 'envelope_id': 'a' * 32}),
    ('confirm-email', {'confirmation_url': LINK, 'profile_ref': 'h1_email_confirmation_profile:' + 'a' * 64,
                      'envelope_id': 'SYNTHETIC_SECRET_TOKEN'}),
])
def test_http_validation_returns_fixed_error_without_secret_input(suffix, body):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    app = FastAPI()
    app.include_router(router.router, prefix='/v1/foundry')
    app.dependency_overrides[router.verify_sensitive_token] = lambda: True
    response = TestClient(app).post('/v1/foundry/signup/' + 'a' * 32 + '/' + suffix, json=body)
    assert response.status_code == 422
    assert response.json() == {'detail': 'h1_email_confirmation_request_invalid'}
    assert 'SYNTHETIC_SECRET' not in response.text
    assert TOKEN not in response.text


def test_production_api_registers_both_confirmation_routes():
    from core.server.api import app
    paths = app.openapi()['paths']
    assert '/v1/foundry/signup/{job_id}/email-confirmation-review' in paths
    assert '/v1/foundry/signup/{job_id}/confirm-email' in paths
