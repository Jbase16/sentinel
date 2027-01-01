"""Derived account authority remains dependent on its exact current parent."""

from __future__ import annotations

import time
import json

import pytest

from core.foundry import authorization as auth


ORIGIN = "https://accounts.example.test"


@pytest.fixture(autouse=True)
def _store(monkeypatch, tmp_path):
    monkeypatch.setenv("SENTINELFORGE_AUTHZ_STORE", str(tmp_path / "authorizations"))


def _root(**kwargs):
    values = dict(
        researcher_identity="researcher", target_handle="example",
        authorized_origins=[ORIGIN], authorization_basis="owned test account authority",
        allowed_workflows=["h1_account_acquisition"], disclosure_attestation=True,
        max_accounts_per_service=2,
    )
    values.update(kwargs)
    return auth.create_envelope(**values)


def _child(parent, **kwargs):
    envelope = auth.AuthorizationEnvelope(
        envelope_id=auth.uuid.uuid4().hex,
        researcher_identity=parent.researcher_identity, target_handle=parent.target_handle,
        authorized_origins=[ORIGIN],
        authorization_basis=f"owned login parent_envelope:{parent.envelope_id}:{parent.attestation_signature}",
        disclosure_attestation=True, allowed_workflows=["reviewed_login"],
        max_accounts_per_service=0, rate_limit_window_days=parent.rate_limit_window_days,
        expires_at=parent.expires_at,
    )
    for key, value in kwargs.items():
        setattr(envelope, key, value)
    auth.save_envelope(envelope)
    return envelope


def test_exact_parent_allows_attenuated_login_with_separate_reviewed_workflow():
    parent = _root()
    child = _child(parent)
    assert child.is_approved()
    assert auth.get_envelope(child.envelope_id).is_approved()
    child.authorize_action(target_origin=ORIGIN, workflow="reviewed_login")


@pytest.mark.parametrize("change", ["delete", "revoke", "replace", "tamper", "expire"])
def test_parent_changes_invalidate_already_loaded_child_immediately(change):
    parent = _root()
    child = _child(parent)
    path = auth._store_dir() / f"envelope-{parent.envelope_id}.json"
    assert child.is_approved()
    if change == "delete":
        path.unlink()
    elif change == "tamper":
        path.write_text(path.read_text().replace("owned test account authority", "changed authority"))
    else:
        if change == "revoke":
            parent.disclosure_attestation = False
        elif change == "expire":
            parent.expires_at = time.time() - 1
        else:
            parent.authorization_basis += " separately signed replacement"
        auth.save_envelope(parent)
    assert not child.is_approved()
    with pytest.raises(auth.AuthorizationDenied):
        child.authorize_action(target_origin=ORIGIN, workflow="reviewed_login")
    assert child.authorization_proof() is None


@pytest.mark.parametrize("overrides", [
    {"researcher_identity": "different-researcher"},
    {"target_handle": "different-target"},
    {"authorized_origins": ["https://other.example.test"]},
    {"authorized_origins": ["https://*.example.test"]},
    {"max_accounts_per_service": 3},
    {"max_accounts_per_service": -1},
    {"rate_limit_window_days": 1},
    {"expires_at": time.time() + 60 * 24 * 3600},
    {"expires_at": float("inf")},
])
def test_child_cannot_expand_parent_constraints(overrides):
    assert not _child(_root(), **overrides).is_approved()


def test_concrete_child_narrows_wildcard_parent():
    parent = _root(authorized_origins=["https://*.example.test"])
    child = _child(parent)
    assert child.is_approved()
    assert not _child(parent, authorized_origins=["https://example.test"]).is_approved()


@pytest.mark.parametrize("marker", [
    "parent_envelope:", "parent_envelope:../../arbitrary", "parent_envelope:" + "a" * 32,
    "parent_envelope:" + "a" * 32 + ":" + "b" * 63,
    "parent_envelope:" + "A" * 32 + ":" + "b" * 64,
])
def test_malformed_parent_binding_refuses_before_store_lookup(monkeypatch, marker):
    child = _root()
    child.authorization_basis = marker
    child.sign()
    monkeypatch.setattr(auth, "get_envelope", lambda _: pytest.fail("Malformed binding must not load a path"))
    assert not child.is_approved()


def test_duplicate_parent_bindings_are_ambiguous():
    parent = _root()
    child = _child(parent)
    child.authorization_basis += " " + child.authorization_basis.split()[-1]
    child.sign()
    assert not child.is_approved()


@pytest.mark.parametrize("signature", [None, 17, "not-ascii-\u2603", "g" * 64])
def test_malformed_stored_parent_signature_is_refused(signature):
    parent = _root()
    child = _child(parent)
    path = auth._store_dir() / f"envelope-{parent.envelope_id}.json"
    payload = json.loads(path.read_text())
    payload["attestation_signature"] = signature
    path.write_text(json.dumps(payload))
    assert not child.is_approved()


def test_expiration_uses_callers_clock_for_entire_chain():
    parent = _root()
    child = _child(parent)
    assert child.is_approved(now=parent.expires_at - 1)
    assert not child.is_approved(now=parent.expires_at)


def test_bounded_parent_chain_supports_current_ancestors_and_refuses_depth_overflow():
    parent = _root()
    for _ in range(auth._MAX_PARENT_DEPTH - 1):
        parent = _child(parent)
    assert parent.is_approved()
    assert not _child(parent).is_approved()


def test_parent_cycle_refuses_without_unbounded_recursion(monkeypatch):
    # Isolate graph traversal from signatures: a cyclic graph must stop even
    # when its independent signature validator reports success.
    first = _root()
    second = _root()
    first.authorization_basis = f"parent_envelope:{second.envelope_id}:{second.attestation_signature}"
    second.authorization_basis = f"parent_envelope:{first.envelope_id}:{first.attestation_signature}"
    first.expires_at = second.expires_at = min(first.expires_at, second.expires_at)
    monkeypatch.setattr(auth.AuthorizationEnvelope, "signature_is_valid", lambda self: True)
    records = {first.envelope_id: first, second.envelope_id: second}
    monkeypatch.setattr(auth, "get_envelope", records.get)
    assert not first.is_approved()
    assert not second.is_approved()


def test_unrelated_legacy_root_keeps_original_signature_and_approval():
    envelope = _root()
    signature = envelope.attestation_signature
    assert "parent_envelope:" not in envelope.authorization_basis
    assert auth.get_envelope(envelope.envelope_id).is_approved()
    assert envelope.expected_signature() == signature
