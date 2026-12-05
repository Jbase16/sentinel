"""The explicit experiment runs against ordinary secure/vulnerable ASGI apps."""

from __future__ import annotations

import asyncio
import json
import secrets
from dataclasses import replace

import httpx
import pytest

from core.behavior.capability_contract import (
    ObservedCapabilityConstraints, ObservedConstraintAxis,
)
from core.behavior.derived_artifact_experiment import (
    DERIVED_ARTIFACT_WORKFLOW,
    DerivedArtifactExperimentDenied,
    DerivedArtifactExperimentRunner,
    PersonaExecutorRoute,
    ProfileRequest,
    compile_derived_artifact_experiment,
)
from core.behavior.lineage import LocatorKind, ValueLineageLedger, ValueLocator
from core.behavior.normalize import stable_hash
from core.behavior.receipts import BehavioralExecutionReceipt, BehavioralReceiptStore
from core.cortex.execution_policy import ExecutionPolicy, PolicyExecutor
from core.foundry.authorization import AuthorizationEnvelope
from core.safety.proof_budget import ProofBudget
from tests.benchmarks.authority_conservation_fixture import build_authority_twin


async def _prepared_experiment(
    tmp_path, *, vulnerable: bool, scope=None, response_transform=None,
    budget_limit: int = 13,
):
    twin = build_authority_twin(seed=129, vulnerable=vulnerable)
    marker = f"owned-canary-{secrets.token_hex(12)}"
    owner = twin.accounts["owner"]
    member = twin.accounts["member"]
    prefix = twin.route_prefix
    client = httpx.AsyncClient(
        transport=httpx.ASGITransport(app=twin.app), base_url=twin.base_url
    )
    records = []

    async def capture(method, path, *, persona, headers, body=None):
        response = await client.request(method, path, headers=headers, json=body)
        records.append({
            "id": f"capture-{len(records)}",
            "persona_id": persona,
            "method": method,
            "url": str(response.request.url),
            "request_body": (
                response.request.content.decode("utf-8")
                if response.request.content else None
            ),
            "response_status": response.status_code,
            "response_body": response.text,
        })
        return response

    created = await capture(
        "POST", f"{prefix}/workspaces", persona="owner",
        headers={"Authorization": owner.authorization}, body={"marker": marker},
    )
    assert created.status_code == 200
    workspace_id = created.json()["workspace_id"]
    issued = await capture(
        "POST", f"{prefix}/workspaces/{workspace_id}/invites",
        persona="owner", headers={"Authorization": owner.authorization},
        body={"recipient": member.handle},
    )
    assert issued.status_code == 200
    invite_token = issued.json()["invite_token"]
    joined = await capture(
        "POST", f"{prefix}/invites/{invite_token}/accept",
        persona="member", headers={"Authorization": member.authorization},
    )
    assert joined.status_code == 200
    exported = await capture(
        "POST", f"{prefix}/workspaces/{workspace_id}/export-links",
        persona="member", headers={"Authorization": member.authorization},
    )
    assert exported.status_code == 200
    handle = exported.json()["export_handle"]
    baseline = await capture(
        "GET", f"{prefix}/exports/{handle}",
        persona="member", headers={"Authorization": member.authorization},
    )
    assert baseline.status_code == 200 and baseline.json()["marker"] == marker
    ledger = ValueLineageLedger(records)
    candidate = next(
        item for item in ledger.artifact_candidates
        if item.producer_capability.name == "export_handle"
    )

    envelope = AuthorizationEnvelope(
        envelope_id="derived-local-benchmark",
        researcher_identity="local-researcher",
        target_handle="owned-fixture",
        authorized_origins=[twin.base_url],
        authorization_basis="owned local ASGI benchmark",
        disclosure_attestation=True,
        allowed_workflows=[DERIVED_ARTIFACT_WORKFLOW],
    )
    envelope.sign()
    policy = ExecutionPolicy(
        "lab",
        scope_filter=scope or (lambda url: url.startswith(twin.base_url + prefix)),
        budget=ProofBudget(
            max_total_requests=budget_limit,
            max_requests_per_endpoint=5,
            allow_delete=True,
            allow_real_user_data_access=False,
        ),
    )
    raw_calls = []
    bound_calls = []

    def bound_sender(persona, authorization):
        async def send(method, url, body=None, **kwargs):
            raw_calls.append((method, url))
            bound_calls.append(persona)
            # The sender models a native persona window: request material cannot
            # choose which signed-in account the transport uses.
            headers = dict(kwargs.get("headers") or {})
            headers["Authorization"] = authorization
            response = await client.request(
                method, url, headers=headers,
                content=body if isinstance(body, (str, bytes)) else None,
                json=body if isinstance(body, (dict, list)) else None,
            )
            try:
                payload = response.json()
            except ValueError:
                payload = None
            if response_transform is not None:
                return response_transform(method, url, response.status_code, payload)
            return response.status_code, payload

        return send

    owner_executor = PolicyExecutor(bound_sender("owner", owner.authorization), policy)
    member_executor = PolicyExecutor(bound_sender("member", member.authorization), policy)
    source_ref = stable_hash("derived_profile", "owned benchmark workflow")

    def profile_request(method, path, actor, auth, goal):
        return ProfileRequest.build(
            method=method,
            url=twin.base_url + path,
            headers={"Authorization": auth},
            actor_persona_id=actor,
            target_owner_persona_id="owner",
            expected_side_effect=goal,
            proof_goal=goal,
            source_ref=source_ref,
        )

    plan = compile_derived_artifact_experiment(
        ledger, candidate,
        target_origin=twin.base_url,
        owner_persona_id="owner",
        member_persona_id="member",
        creation_source_ref=ledger.observations[0].source_ref,
        creation_marker_locator=ValueLocator(LocatorKind.REQUEST_JSON, "/marker"),
        creation_resource_locator=ValueLocator(LocatorKind.RESPONSE_JSON, "/workspace_id"),
        producer_resource_locator=ValueLocator(LocatorKind.REQUEST_PATH, "/segments/3"),
        producer_member_locator=ValueLocator(LocatorKind.RESPONSE_JSON, "/member"),
        producer_recipient_locator=ValueLocator(LocatorKind.RESPONSE_JSON, "/member_email"),
        baseline_resource_locator=ValueLocator(LocatorKind.RESPONSE_JSON, "/workspace_id"),
        revoke_resource_locator=ValueLocator(LocatorKind.REQUEST_PATH, "/segments/3"),
        revoke_member_locator=ValueLocator(LocatorKind.REQUEST_PATH, "/segments/5"),
        direct_resource_locator=ValueLocator(LocatorKind.REQUEST_PATH, "/segments/3"),
        cleanup_resource_locator=ValueLocator(LocatorKind.REQUEST_PATH, "/segments/3"),
        member_handle=member.handle,
        member_email=member.email,
        marker=marker,
        effect_pointer="/marker",
        revoke_pointer="/revoked",
        cleanup_pointer="/deleted",
        member_headers={"Authorization": member.authorization},
        revoke=profile_request(
            "DELETE", f"{prefix}/workspaces/{workspace_id}/members/{member.handle}",
            "owner", owner.authorization, "revoke_member",
        ),
        direct_control=profile_request(
            "GET", f"{prefix}/workspaces/{workspace_id}/private-note",
            "member", member.authorization, "direct_read_control",
        ),
        cleanup=profile_request(
            "DELETE", f"{prefix}/workspaces/{workspace_id}",
            "owner", owner.authorization, "cleanup_workspace",
        ),
        envelope=envelope,
        executor=member_executor,
        scope_ref=stable_hash("local_scope", prefix),
    )
    receipts = BehavioralReceiptStore(root=tmp_path / "receipts")
    runner = DerivedArtifactExperimentRunner(
        {
            "owner": PersonaExecutorRoute("owner", owner_executor),
            "member": PersonaExecutorRoute("member", member_executor),
        }, receipts
    )
    runner.bound_calls = bound_calls
    return twin, client, runner, plan, envelope, ledger, raw_calls, marker, handle


def _recompile_profile(
    plan, *, ledger, envelope, executor, revoke=None, direct_control=None,
    cleanup=None, cleanup_pointer=None, member_handle=None, member_email=None,
    candidate=None,
):
    return compile_derived_artifact_experiment(
        ledger, candidate or plan.candidate,
        target_origin=plan.target_origin,
        owner_persona_id=plan.owner_persona_id,
        member_persona_id=plan.member_persona_id,
        creation_source_ref=plan.creation_source_ref,
        creation_marker_locator=plan.creation_marker_locator,
        creation_resource_locator=plan.creation_resource_locator,
        producer_resource_locator=plan.producer_resource_locator,
        producer_member_locator=plan.producer_member_locator,
        producer_recipient_locator=plan.producer_recipient_locator,
        baseline_resource_locator=plan.baseline_resource_locator,
        revoke_resource_locator=plan.revoke_resource_locator,
        revoke_member_locator=plan.revoke_member_locator,
        direct_resource_locator=plan.direct_resource_locator,
        cleanup_resource_locator=plan.cleanup_resource_locator,
        member_handle=member_handle or plan.member_handle,
        member_email=member_email or plan.member_email,
        marker=plan.marker,
        effect_pointer=plan.effect_pointer,
        revoke_pointer=plan.revoke_pointer,
        cleanup_pointer=cleanup_pointer or plan.cleanup_pointer,
        member_headers=dict(plan.baseline.headers),
        revoke=revoke or plan.revoke,
        direct_control=direct_control or plan.direct_control,
        cleanup=cleanup or plan.cleanup,
        envelope=envelope,
        executor=executor,
        scope_ref=plan.scope_ref,
    )


def _bounty_safe_reversible_profile(plan, *, runner, envelope, ledger):
    """Bind the same observed handle to non-DELETE owned state changes."""

    policy = ExecutionPolicy(
        "bounty_safe",
        scope_filter=runner.policy.scope_filter,
        budget=ProofBudget(
            max_total_requests=9,
            max_requests_per_endpoint=5,
            max_cross_object_reads=0,
            max_privilege_mutations=0,
            max_creates=0,
            allow_delete=False,
            allow_real_user_data_access=False,
        ),
    )
    owner_executor = PolicyExecutor(
        runner.executors["owner"].executor.raw_send, policy
    )
    member_executor = PolicyExecutor(
        runner.executors["member"].executor.raw_send, policy
    )

    def change_request(original, body):
        return ProfileRequest.build(
            method="PATCH",
            url=original.url,
            body=body,
            headers=dict(original.headers),
            actor_persona_id=original.actor_persona_id,
            target_owner_persona_id=original.target_owner_persona_id,
            expected_side_effect=original.expected_side_effect,
            proof_goal=original.proof_goal,
            source_ref=original.source_ref,
        )

    revised = _recompile_profile(
        plan,
        ledger=ledger,
        envelope=envelope,
        executor=member_executor,
        revoke=change_request(plan.revoke, {"active": False}),
        cleanup=change_request(plan.cleanup, {"archived": True}),
        cleanup_pointer="/archived",
    )
    bounded_runner = DerivedArtifactExperimentRunner(
        {
            "owner": PersonaExecutorRoute("owner", owner_executor),
            "member": PersonaExecutorRoute("member", member_executor),
        },
        runner.receipts,
    )
    bounded_runner.bound_calls = runner.bound_calls
    return bounded_runner, revised


@pytest.mark.parametrize(
    ("vulnerable", "verdict"),
    [
        (False, "secure_revocation_honored"),
        (True, "vulnerable_stale_artifact_effect"),
    ],
)
def test_policy_admitted_experiment_distinguishes_real_twins(
    tmp_path, vulnerable, verdict
):
    async def exercise():
        twin, client, runner, plan, envelope, ledger, calls, marker, handle = (
            await _prepared_experiment(tmp_path, vulnerable=vulnerable)
        )
        try:
            public = json.dumps(plan.to_dict())
            assert marker not in public and handle not in public
            assert plan.owned_resource not in public
            for account in twin.accounts.values():
                assert account.bearer not in public
            result = await runner.run(plan, envelope=envelope, ledger=ledger)
            assert result.verdict == verdict
            planned_axes = plan.observed_constraints.to_dict()["axes"]
            completed = result.receipt.outcome["observed_constraints"]
            completed_axes = completed["axes"]
            assert plan.to_dict()["observed_constraints"]["evidence_ref"] == (
                plan.observed_constraints.evidence_ref
            )
            assert {name for name, axis in planned_axes.items()
                    if axis["state"] == "unknown"} == {
                "issuer", "tenant", "lifetime", "use_count",
                "revocation",
            }
            assert planned_axes["audience"] == {
                "state": "issue_context",
                "source_ref": plan.candidate.producer_source_ref,
                "value_ref": plan.member_email_ref,
            }
            assert planned_axes["operation"]["value_ref"] == stable_hash(
                "derived_artifact_operation", {
                    "method": plan.baseline.method, "url": plan.baseline.url,
                },
            )
            assert planned_axes["operation"]["value_ref"] != stable_hash(
                "derived_artifact_operation", {
                    "method": plan.baseline.method,
                    "url": plan.target_origin + "/api/other-operation",
                },
            )
            assert completed_axes["revocation"]["state"] == "effect_tested"
            assert completed_axes["revocation"]["source_ref"] == (
                result.receipt.outcome["phase_evidence"]["evidence_ref"]
            )
            assert all(completed_axes[name] == planned_axes[name] for name in (
                "issuer", "subject", "audience", "resource", "tenant",
                "operation", "origin", "lifetime", "use_count",
            ))
            assert result.baseline_valid
            assert result.direct_control_precondition_valid
            assert result.revocation_observed
            assert result.direct_control_denied
            assert result.cleanup_verified
            assert result.stale_effect_observed is vulnerable
            assert result.receipt.outcome["finding_authority"] is False
            assert result.receipt.outcome["promotion_authority"] is False
            assert result.receipt.outcome["orphaned_owned_state_possible"] is False
            assert result.receipt.outcome["cleanup_attention_required"] is False
            assert result.receipt.outcome["resource_binding_ref"] == plan.resource_binding_ref
            assert plan.member_handle_ref == stable_hash("member_handle", {
                "marker": plan.marker, "member_handle": twin.accounts["member"].handle,
            })
            assert plan.member_handle_ref != stable_hash(
                "member_handle", twin.accounts["member"].handle,
            )
            assert plan.member_email_ref == stable_hash("derived_member_email", {
                "marker": marker,
                "email": twin.accounts["member"].email,
            })
            evidence = result.receipt.outcome["phase_evidence"]
            assert [step["index"] for step in evidence["steps"]] == list(range(9))
            assert plan.owner_control.url == plan.owner_cleanup_verify.url == plan.direct_control.url
            assert evidence["steps"][5]["status"] == 200
            assert evidence["steps"][8]["status"] == 404
            assert evidence["steps"][5]["actor_ref"] == stable_hash("world", "owner")
            assert evidence["steps"][8]["actor_ref"] == stable_hash("world", "owner")
            assert evidence["evidence_ref"] == stable_hash(
                "derived_artifact_phase_evidence",
                {"schema_version": 2, "steps": evidence["steps"]},
            )
            retained = json.dumps(result.receipt.to_dict())
            assert marker not in retained and handle not in retained
            assert twin.accounts["member"].email not in retained
            assert all(account.bearer not in retained for account in twin.accounts.values())
            assert len(calls) == 9
            assert runner.bound_calls == [
                "member", "member", "owner", "member", "member", "owner", "owner", "member", "owner"
            ]
            assert twin.requests_sent == 14
            again = await runner.run(plan, envelope=envelope, ledger=ledger)
            assert again.receipt.receipt_id == result.receipt.receipt_id
            assert len(calls) == 9
        finally:
            await client.aclose()

    asyncio.run(exercise())


@pytest.mark.parametrize("owner_view", ["retained_after_cleanup", "always_hidden"])
def test_owner_absence_requires_readable_before_and_missing_after(tmp_path, owner_view):
    direct_reads = 0
    owned_marker = None

    def misleading_owner_view(method, url, status, payload):
        nonlocal direct_reads, owned_marker
        if method == "GET" and "/private-note" in url:
            direct_reads += 1
            if direct_reads == 1:
                owned_marker = payload["marker"]
            if owner_view == "always_hidden" and direct_reads == 3:
                return 404, {"detail": "hidden from owner"}
            if owner_view == "retained_after_cleanup" and direct_reads == 4:
                return 200, {"marker": owned_marker}
        return status, payload

    async def exercise():
        twin, client, runner, plan, envelope, ledger, calls, _marker, _handle = (
            await _prepared_experiment(
                tmp_path, vulnerable=True, response_transform=misleading_owner_view
            )
        )
        try:
            result = await runner.run(plan, envelope=envelope, ledger=ledger)
            assert result.verdict == "inconclusive"
            assert result.cleanup_verified is False
            assert result.receipt.outcome["orphaned_owned_state_possible"] is True
            assert result.receipt.outcome["finding_authority"] is False
            steps = result.receipt.outcome["phase_evidence"]["steps"]
            assert steps[7]["status"] == 404  # the member's handle is gone
            assert steps[5]["status"] == (404 if owner_view == "always_hidden" else 200)
            assert steps[8]["status"] == (200 if owner_view == "retained_after_cleanup" else 404)
            assert len(calls) == 9
            assert twin.requests_sent == 14
        finally:
            await client.aclose()

    asyncio.run(exercise())


@pytest.mark.parametrize(
    ("vulnerable", "verdict"),
    [
        (False, "secure_revocation_honored"),
        (True, "vulnerable_stale_artifact_effect"),
    ],
)
def test_bounty_safe_reversible_experiment_distinguishes_twins(
    tmp_path, vulnerable, verdict
):
    async def exercise():
        twin, client, setup_runner, plan, envelope, ledger, calls, _marker, _handle = (
            await _prepared_experiment(tmp_path, vulnerable=vulnerable)
        )
        try:
            runner, revised = _bounty_safe_reversible_profile(
                plan, runner=setup_runner, envelope=envelope, ledger=ledger
            )
            assert runner.policy.mode == "bounty_safe"
            assert runner.policy.budget.max_creates == 0
            assert runner.policy.budget.allow_delete is False
            assert runner.policy.budget.max_total_requests == 9
            result = await runner.run(revised, envelope=envelope, ledger=ledger)
            assert result.verdict == verdict
            assert result.direct_control_precondition_valid
            assert result.direct_control_denied
            assert result.cleanup_verified
            assert result.stale_effect_observed is vulnerable
            assert result.receipt.outcome["finding_authority"] is False
            assert result.receipt.outcome["promotion_authority"] is False
            assert len(calls) == 9
            assert [method for method, _url in calls] == [
                "GET", "GET", "PATCH", "GET", "GET", "GET", "PATCH", "GET", "GET"
            ]
            assert setup_runner.bound_calls == [
                "member", "member", "owner", "member", "member", "owner", "owner", "member", "owner"
            ]
            assert runner.policy.budget.snapshot()["total_requests"] == 9
            assert twin.requests_sent == 14
        finally:
            await client.aclose()

    asyncio.run(exercise())


def test_bounty_safe_policy_refuses_delete_profile_before_traffic(tmp_path):
    async def exercise():
        twin, client, setup_runner, plan, envelope, ledger, calls, _marker, _handle = (
            await _prepared_experiment(tmp_path, vulnerable=True)
        )
        try:
            runner, _revised = _bounty_safe_reversible_profile(
                plan, runner=setup_runner, envelope=envelope, ledger=ledger
            )
            delete_plan = _recompile_profile(
                plan, ledger=ledger, envelope=envelope,
                executor=runner.executors["member"].executor,
            )
            with pytest.raises(
                DerivedArtifactExperimentDenied, match="preflight_policy_denied"
            ):
                await runner.run(delete_plan, envelope=envelope, ledger=ledger)
            assert calls == []
            assert twin.requests_sent == 5
            assert runner.policy.budget.snapshot()["total_requests"] == 0
        finally:
            await client.aclose()

    asyncio.run(exercise())


def test_secure_denials_can_have_empty_bodies_without_losing_phase_evidence(tmp_path):
    def empty_denial_bodies(method, url, status, payload):
        if status in {401, 403, 404}:
            return status, None
        return status, payload

    async def exercise():
        _twin, client, runner, plan, envelope, ledger, calls, _marker, _handle = (
            await _prepared_experiment(
                tmp_path, vulnerable=False, response_transform=empty_denial_bodies
            )
        )
        try:
            result = await runner.run(plan, envelope=envelope, ledger=ledger)
            assert result.verdict == "secure_revocation_honored"
            steps = result.receipt.outcome["phase_evidence"]["steps"]
            assert [step["index"] for step in steps] == list(range(9))
            assert steps[3]["response_body_hash"] is None
            assert steps[4]["response_body_hash"] is None
            assert steps[7]["response_body_hash"] is None
            assert steps[8]["response_body_hash"] is None
            assert len(calls) == 9
        finally:
            await client.aclose()

    asyncio.run(exercise())


def test_missing_or_mislabeled_persona_route_refuses_before_traffic(tmp_path):
    async def exercise():
        twin, client, runner, _plan, _envelope, _ledger, calls, _marker, _handle = (
            await _prepared_experiment(tmp_path, vulnerable=True)
        )
        try:
            member_route = runner.executors["member"]
            with pytest.raises(DerivedArtifactExperimentDenied, match="persona_routes_invalid"):
                DerivedArtifactExperimentRunner(
                    {
                        "owner": runner.executors["owner"],
                        "member": PersonaExecutorRoute("owner", member_route.executor),
                    },
                    runner.receipts,
                )
            with pytest.raises(DerivedArtifactExperimentDenied, match="persona_routes_invalid"):
                DerivedArtifactExperimentRunner(
                    {"owner": runner.executors["owner"]}, runner.receipts
                )
            assert calls == []
            assert twin.requests_sent == 5
        finally:
            await client.aclose()

    asyncio.run(exercise())


def test_same_transport_cannot_be_assigned_to_both_personas(tmp_path):
    async def exercise():
        twin, client, runner, _plan, _envelope, _ledger, calls, _marker, _handle = (
            await _prepared_experiment(tmp_path, vulnerable=True)
        )
        try:
            owner_executor = runner.executors["owner"].executor
            with pytest.raises(DerivedArtifactExperimentDenied, match="routes_not_independent"):
                DerivedArtifactExperimentRunner(
                    {
                        "owner": PersonaExecutorRoute("owner", owner_executor),
                        "member": PersonaExecutorRoute("member", owner_executor),
                    },
                    runner.receipts,
                )
            assert calls == []
            assert twin.requests_sent == 5
        finally:
            await client.aclose()

    asyncio.run(exercise())


def test_separate_persona_budgets_are_not_accepted(tmp_path):
    async def exercise():
        twin, client, runner, _plan, _envelope, _ledger, calls, _marker, _handle = (
            await _prepared_experiment(tmp_path, vulnerable=True)
        )
        try:
            member = runner.executors["member"].executor
            separate_policy = ExecutionPolicy(
                "lab",
                scope_filter=runner.policy.scope_filter,
                budget=ProofBudget(allow_delete=True),
            )
            with pytest.raises(DerivedArtifactExperimentDenied, match="routes_not_independent"):
                DerivedArtifactExperimentRunner(
                    {
                        "owner": runner.executors["owner"],
                        "member": PersonaExecutorRoute(
                            "member", PolicyExecutor(member.raw_send, separate_policy)
                        ),
                    },
                    runner.receipts,
                )
            assert calls == []
            assert twin.requests_sent == 5
        finally:
            await client.aclose()

    asyncio.run(exercise())


def test_preflight_scope_denial_causes_zero_experiment_traffic(tmp_path):
    async def exercise():
        twin, client, runner, plan, envelope, ledger, calls, _marker, _handle = (
            await _prepared_experiment(
                tmp_path, vulnerable=True, scope=lambda url: False
            )
        )
        try:
            with pytest.raises(DerivedArtifactExperimentDenied, match="preflight_policy_denied"):
                await runner.run(plan, envelope=envelope, ledger=ledger)
            assert calls == []
            assert twin.requests_sent == 5
        finally:
            await client.aclose()

    asyncio.run(exercise())


def test_sequence_budget_is_reserved_before_any_experiment_traffic(tmp_path):
    async def exercise():
        twin, client, runner, plan, envelope, ledger, calls, _marker, _handle = (
            await _prepared_experiment(
                tmp_path, vulnerable=True, budget_limit=6
            )
        )
        try:
            with pytest.raises(DerivedArtifactExperimentDenied, match="budget_unavailable"):
                await runner.run(plan, envelope=envelope, ledger=ledger)
            assert calls == []
            assert twin.requests_sent == 5
        finally:
            await client.aclose()

    asyncio.run(exercise())


def test_completed_receipt_replays_after_budget_is_exhausted(tmp_path):
    async def exercise():
        twin, client, runner, plan, envelope, ledger, calls, _marker, _handle = (
            await _prepared_experiment(
                tmp_path, vulnerable=True, budget_limit=9
            )
        )
        try:
            first = await runner.run(plan, envelope=envelope, ledger=ledger)
            assert len(calls) == 9
            assert runner.policy.budget.snapshot()["total_requests"] == 9
            second = await runner.run(plan, envelope=envelope, ledger=ledger)
            assert second.receipt.receipt_id == first.receipt.receipt_id
            assert len(calls) == 9
            assert twin.requests_sent == 14
        finally:
            await client.aclose()

    asyncio.run(exercise())


def test_cross_capture_candidate_cannot_start_experiment(tmp_path):
    async def exercise():
        first = await _prepared_experiment(tmp_path / "first", vulnerable=True)
        second = await _prepared_experiment(tmp_path / "second", vulnerable=True)
        try:
            _twin, _client, runner, plan, envelope, _ledger, calls, _marker, _handle = first
            other_ledger = second[5]
            with pytest.raises(DerivedArtifactExperimentDenied, match="capture_changed"):
                await runner.run(plan, envelope=envelope, ledger=other_ledger)
            assert calls == []
        finally:
            await first[1].aclose()
            await second[1].aclose()

    asyncio.run(exercise())


def test_truncated_owned_creation_capture_cannot_start_experiment(tmp_path):
    async def exercise():
        twin, client, runner, plan, envelope, ledger, calls, _marker, _handle = (
            await _prepared_experiment(tmp_path, vulnerable=True)
        )
        try:
            ledger._records[plan.creation_source_ref]["response_truncated"] = True
            with pytest.raises(DerivedArtifactExperimentDenied, match="owned_creation_unconfirmed"):
                await runner.run(plan, envelope=envelope, ledger=ledger)
            assert calls == []
            assert twin.requests_sent == 5
        finally:
            await client.aclose()

    asyncio.run(exercise())


def test_http_200_without_owned_marker_is_inconclusive(tmp_path):
    first_export_read = True

    def hide_baseline_marker(method, url, status, payload):
        nonlocal first_export_read
        if method == "GET" and "/exports/" in url and first_export_read:
            first_export_read = False
            return status, {"workspace_id": payload.get("workspace_id")}
        return status, payload

    async def exercise():
        twin, client, runner, plan, envelope, ledger, calls, _marker, _handle = (
            await _prepared_experiment(
                tmp_path, vulnerable=True, response_transform=hide_baseline_marker
            )
        )
        try:
            result = await runner.run(plan, envelope=envelope, ledger=ledger)
            assert result.verdict == "inconclusive"
            assert not result.baseline_valid
            assert result.cleanup_verified
            assert len(calls) == 5
            assert twin.requests_sent == 10
        finally:
            await client.aclose()

    asyncio.run(exercise())


def test_runtime_policy_denial_is_not_secure_target_denial(tmp_path):
    calls_to_scope = 0

    def scope(url):
        nonlocal calls_to_scope
        calls_to_scope += 1
        return calls_to_scope != 11

    async def exercise():
        twin, client, runner, plan, envelope, ledger, calls, _marker, _handle = (
            await _prepared_experiment(tmp_path, vulnerable=False, scope=scope)
        )
        try:
            result = await runner.run(plan, envelope=envelope, ledger=ledger)
            assert result.verdict == "inconclusive"
            assert not result.stale_effect_observed
            assert result.cleanup_verified
            assert len(calls) == 5
            assert twin.requests_sent == 10
        finally:
            await client.aclose()

    asyncio.run(exercise())


def test_cleanup_acknowledgement_uncertainty_is_inconclusive(tmp_path):
    def lose_cleanup_response(method, url, status, payload):
        if method == "DELETE" and "/members/" not in url:
            return 500, {"detail": "response unavailable"}
        return status, payload

    async def exercise():
        twin, client, runner, plan, envelope, ledger, calls, _marker, _handle = (
            await _prepared_experiment(
                tmp_path, vulnerable=True, response_transform=lose_cleanup_response
            )
        )
        try:
            result = await runner.run(plan, envelope=envelope, ledger=ledger)
            assert result.verdict == "inconclusive"
            assert not result.cleanup_verified
            assert result.receipt.outcome["orphaned_owned_state_possible"] is True
            assert result.receipt.outcome["cleanup_attention_required"] is True
            assert result.receipt.outcome["finding_authority"] is False
            assert result.receipt.outcome["promotion_authority"] is False
            assert [step["index"] for step in result.receipt.outcome["phase_evidence"]["steps"]] == list(range(7))
            assert len(calls) == 7
            assert twin.requests_sent == 12
        finally:
            await client.aclose()

    asyncio.run(exercise())


def test_transport_failure_aborts_receipt_and_still_attempts_cleanup(tmp_path):
    def fail_stale_read(method, url, status, payload):
        if method == "GET" and "/exports/" in url:
            fail_stale_read.reads += 1
            if fail_stale_read.reads == 2:
                raise OSError("local target transport failure")
        return status, payload

    fail_stale_read.reads = 0

    async def exercise():
        twin, client, runner, plan, envelope, ledger, calls, _marker, _handle = (
            await _prepared_experiment(
                tmp_path, vulnerable=True, response_transform=fail_stale_read
            )
        )
        try:
            with pytest.raises(DerivedArtifactExperimentDenied, match="runtime_failed"):
                await runner.run(plan, envelope=envelope, ledger=ledger)
            stored = BehavioralExecutionReceipt.from_dict(json.loads(
                next((tmp_path / "receipts").glob("behavioral-*.json")).read_text()
            ))
            assert stored.state == "aborted"
            assert stored.terminal_evidence["cleanup_attempted"] is True
            assert stored.terminal_evidence["cleanup_acknowledged"] is True
            assert stored.terminal_evidence["cleanup_verified"] is True
            assert stored.terminal_evidence["orphaned_owned_state_possible"] is False
            assert stored.terminal_evidence["cleanup_attention_required"] is False
            assert len(calls) == 8
            assert twin.requests_sent == 13
            assert runner.policy.budget.snapshot()["total_requests"] == 8
            before = len(calls)
            with pytest.raises(DerivedArtifactExperimentDenied, match="receipt_not_replayable"):
                await runner.run(plan, envelope=envelope, ledger=ledger)
            assert len(calls) == before
        finally:
            await client.aclose()

    asyncio.run(exercise())


def test_cleanup_transport_exception_persists_attention_and_prevents_replay(tmp_path):
    def lose_cleanup_transport(method, url, status, payload):
        if method == "DELETE" and "/members/" not in url:
            raise OSError("cleanup response lost after target mutation")
        return status, payload

    async def exercise():
        twin, client, runner, plan, envelope, ledger, calls, marker, handle = (
            await _prepared_experiment(
                tmp_path, vulnerable=True, response_transform=lose_cleanup_transport
            )
        )
        try:
            with pytest.raises(DerivedArtifactExperimentDenied, match="runtime_failed"):
                await runner.run(plan, envelope=envelope, ledger=ledger)
            stored = BehavioralExecutionReceipt.from_dict(json.loads(
                next((tmp_path / "receipts").glob("behavioral-*.json")).read_text()
            ))
            assert stored.state == "aborted"
            assert stored.terminal_evidence["cleanup_attempted"] is True
            assert stored.terminal_evidence["cleanup_acknowledged"] is False
            assert stored.terminal_evidence["cleanup_verified"] is False
            assert stored.terminal_evidence["orphaned_owned_state_possible"] is True
            assert stored.terminal_evidence["cleanup_attention_required"] is True
            assert stored.terminal_evidence["finding_authority"] is False
            assert stored.terminal_evidence["promotion_authority"] is False
            retained = json.dumps(stored.to_dict())
            assert marker not in retained and handle not in retained
            assert all(account.bearer not in retained for account in twin.accounts.values())
            assert len(calls) == 7
            assert twin.requests_sent == 12
            with pytest.raises(DerivedArtifactExperimentDenied, match="receipt_not_replayable"):
                await runner.run(plan, envelope=envelope, ledger=ledger)
            assert len(calls) == 7
        finally:
            await client.aclose()

    asyncio.run(exercise())


def test_revoke_of_other_owned_workspace_is_rejected_before_traffic(tmp_path):
    async def exercise():
        twin, client, runner, plan, envelope, ledger, calls, _marker, _handle = (
            await _prepared_experiment(tmp_path, vulnerable=True)
        )
        try:
            owner = twin.accounts["owner"]
            other = await client.post(
                twin.route_prefix + "/workspaces",
                headers={"Authorization": owner.authorization},
                json={"marker": "owned-canary-other-resource"},
            )
            assert other.status_code == 200
            other_id = other.json()["workspace_id"]
            wrong_revoke = ProfileRequest.build(
                method="DELETE",
                url=(f"{twin.base_url}{twin.route_prefix}/workspaces/"
                     f"{other_id}/members/{twin.accounts['member'].handle}"),
                headers=dict(plan.revoke.headers),
                actor_persona_id="owner",
                target_owner_persona_id="owner",
                expected_side_effect=plan.revoke.expected_side_effect,
                proof_goal=plan.revoke.proof_goal,
                source_ref=plan.revoke.source_ref,
            )
            with pytest.raises(DerivedArtifactExperimentDenied, match="profile_actor_or_phase_mismatch"):
                _recompile_profile(
                    plan, ledger=ledger, envelope=envelope,
                    executor=runner.executors["member"].executor, revoke=wrong_revoke,
                )
            # A recomputed in-memory plan hash still cannot bypass runtime binding.
            altered = replace(plan, revoke=wrong_revoke)
            altered = replace(
                altered,
                plan_ref=stable_hash("derived_artifact_experiment_plan", altered._identity()),
            )
            with pytest.raises(DerivedArtifactExperimentDenied, match="owned_resource_changed"):
                await runner.run(altered, envelope=envelope, ledger=ledger)
            assert calls == []
        finally:
            await client.aclose()

    asyncio.run(exercise())


def test_changed_known_constraint_ref_is_rejected_before_traffic(tmp_path):
    async def exercise():
        twin, client, runner, plan, envelope, ledger, calls, _marker, _handle = (
            await _prepared_experiment(tmp_path, vulnerable=True)
        )
        try:
            axes = dict(plan.observed_constraints.axes)
            resource = axes["resource"]
            axes["resource"] = ObservedConstraintAxis(
                resource.state, resource.source_ref,
                stable_hash("owned_resource", "wrong-owned-resource"),
            )
            altered = replace(
                plan,
                observed_constraints=ObservedCapabilityConstraints.build(axes),
            )
            altered = replace(
                altered,
                plan_ref=stable_hash(
                    "derived_artifact_experiment_plan", altered._identity()
                ),
            )
            with pytest.raises(DerivedArtifactExperimentDenied, match="plan_changed"):
                await runner.run(altered, envelope=envelope, ledger=ledger)
            assert calls == []
        finally:
            await client.aclose()

    asyncio.run(exercise())


def test_revoking_a_different_member_is_rejected_before_traffic(tmp_path):
    async def exercise():
        twin, client, runner, plan, envelope, ledger, calls, _marker, _handle = (
            await _prepared_experiment(tmp_path, vulnerable=True)
        )
        try:
            outsider = twin.accounts["outsider"].handle
            wrong_revoke = ProfileRequest.build(
                method=plan.revoke.method,
                url=plan.revoke.url.rsplit("/", 1)[0] + "/" + outsider,
                headers=dict(plan.revoke.headers),
                actor_persona_id="owner",
                target_owner_persona_id="owner",
                expected_side_effect=plan.revoke.expected_side_effect,
                proof_goal=plan.revoke.proof_goal,
                source_ref=plan.revoke.source_ref,
            )
            with pytest.raises(
                DerivedArtifactExperimentDenied,
                match="artifact_member_binding_mismatch",
            ):
                _recompile_profile(
                    plan, ledger=ledger, envelope=envelope,
                    executor=runner.executors["member"].executor,
                    revoke=wrong_revoke, member_handle=outsider,
                )
            assert calls == []
        finally:
            await client.aclose()

    asyncio.run(exercise())


def test_ambiguous_issued_member_is_rejected_before_traffic(tmp_path):
    async def exercise():
        _twin, client, _runner, plan, _envelope, ledger, calls, _marker, handle = (
            await _prepared_experiment(tmp_path, vulnerable=True)
        )
        try:
            records = [
                ledger._record(item.source_ref) for item in ledger.observations
            ]
            producer_index = next(
                item.record_index for item in ledger.observations
                if item.source_ref == plan.candidate.producer_source_ref
            )
            records[producer_index]["response_body"] = (
                json.dumps({"export_handle": handle})[:-1]
                + ', "member": "outsider", "member": "member"}'
            )
            ambiguous = ValueLineageLedger(records)
            # Duplicate JSON keys now refuse the lead at lineage extraction,
            # before a compiler profile or any target request can be formed.
            assert not any(
                item.producer_capability.name == "export_handle"
                for item in ambiguous.artifact_candidates
            )
            assert calls == []
        finally:
            await client.aclose()

    asyncio.run(exercise())


def test_duplicate_captured_resource_is_rejected_before_traffic(tmp_path):
    async def exercise():
        twin, client, runner, plan, envelope, ledger, calls, _marker, _handle = (
            await _prepared_experiment(tmp_path, vulnerable=True)
        )
        try:
            records = [
                ledger._record(item.source_ref) for item in ledger.observations
            ]
            creation = records[0]
            body = creation["response_body"]
            assert isinstance(body, str)
            creation["response_body"] = (
                body[:-1] + ', "workspace_id": "conflicting-resource"}'
            )
            ambiguous = ValueLineageLedger(records)
            candidate = next(
                item for item in ambiguous.artifact_candidates
                if item.producer_capability.name == "export_handle"
            )
            with pytest.raises(
                DerivedArtifactExperimentDenied,
                match="owned_resource_binding_ambiguous",
            ):
                _recompile_profile(
                    plan, ledger=ambiguous, candidate=candidate,
                    envelope=envelope,
                    executor=runner.executors["member"].executor,
                )
            assert calls == []
        finally:
            await client.aclose()

    asyncio.run(exercise())


def test_issued_recipient_must_match_verified_member_email_before_traffic(tmp_path):
    async def exercise():
        twin, client, runner, plan, envelope, ledger, calls, _marker, _handle = (
            await _prepared_experiment(tmp_path, vulnerable=True)
        )
        try:
            with pytest.raises(
                DerivedArtifactExperimentDenied,
                match="artifact_member_binding_mismatch",
            ):
                _recompile_profile(
                    plan, ledger=ledger, envelope=envelope,
                    executor=runner.executors["member"].executor,
                    member_email=twin.accounts["outsider"].email,
                )
            assert calls == []
        finally:
            await client.aclose()

    asyncio.run(exercise())


def test_missing_positive_direct_control_stays_inconclusive(tmp_path):
    async def exercise():
        twin, client, runner, plan, envelope, ledger, calls, _marker, _handle = (
            await _prepared_experiment(tmp_path, vulnerable=True)
        )
        try:
            workspace_id = plan.owned_resource
            unavailable_control = ProfileRequest.build(
                method="GET",
                url=(f"{twin.base_url}{twin.route_prefix}/workspaces/"
                     f"{workspace_id}/no-such-control"),
                headers=dict(plan.direct_control.headers),
                actor_persona_id="member",
                target_owner_persona_id="owner",
                expected_side_effect=plan.direct_control.expected_side_effect,
                proof_goal=plan.direct_control.proof_goal,
                source_ref=plan.direct_control.source_ref,
            )
            changed = _recompile_profile(
                plan, ledger=ledger, envelope=envelope,
                executor=runner.executors["member"].executor, direct_control=unavailable_control,
            )
            result = await runner.run(changed, envelope=envelope, ledger=ledger)
            assert result.verdict == "inconclusive"
            assert not result.direct_control_precondition_valid
            assert not result.cleanup_verified
            assert result.receipt.outcome["cleanup_attention_required"] is True
            assert len(calls) == 6
            assert all("/members/" not in url for _method, url in calls)
        finally:
            await client.aclose()

    asyncio.run(exercise())
