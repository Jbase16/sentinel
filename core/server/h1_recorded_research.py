"""Execute a reviewed initial research lifecycle in the verified native pair.

The recorded contract selects bounded browser actions, not findings. Existing
observers retain the lead and independently verify retirement. No action is
retried after an uncertain dispatch, and an open cleanup obligation is retained.
"""

from __future__ import annotations

import asyncio
from typing import Any, Callable
from urllib.parse import urlencode

from fastapi import Response

from core.behavior.active import CONTROLLED_WORKFLOW
from core.bounty.h1_active_admission import fetch_h1_active_snapshot
from core.bounty.h1_client import HackerOneClient
from core.foundry.driver_native import GhostNativeDriver
from core.foundry.recipe import RecipeStep, StepKind, resolve_binding
from core.foundry.recorded_research import (
    RECORDED_RESEARCH_WORKFLOW, recorded_research_digest, validate_recorded_research,
)
from core.foundry.vault import PersonaVault
from core.data.h1_owned_cleanup_obligations import H1_OWNED_CLEANUP_OBLIGATIONS
from core.server.h1_account_flow import (
    AccountFlowPlan, _child, _parent, _retained_parent_current,
)
from core.server.routers import driver, h1_derived_guided_capture as guided
from core.server.routers import h1_initial_retirement as retirement
from core.server.routers.derived_artifact import _exact_url


class RecordedResearchDenied(ValueError):
    """A credential-free failure before further recorded actions can dispatch."""


def _deny(reason: str) -> None:
    raise RecordedResearchDenied("h1_recorded_research_" + reason)


def _fields(persona: Any) -> dict[str, Any]:
    values = persona.as_binding_dict()
    return {key: values[key] for key in ("email", "extra_username") if key in values}


def _value(binding: str, actor: Any, peer: Any) -> str:
    source = peer if binding.startswith("peer:") else actor
    if binding.startswith("peer:"):
        binding = "persona:" + binding.partition(":")[2]
    return resolve_binding(binding, persona=_fields(source))


def _page(phase: dict[str, Any], actor: Any, peer: Any) -> str:
    step = RecipeStep.from_dict(phase["steps"][0])
    query = step.metadata.get("query_bindings", {})
    return step.url + ("?" + urlencode({
        key: _value(value, actor, peer) for key, value in sorted(query.items())
    }) if query else "")


async def run_recorded_research(
    *, plan: AccountFlowPlan, session: Any, scope_filter: Callable[[str], bool],
    cancel_requested: asyncio.Event,
) -> dict[str, Any]:
    """Continue a durably completed zero-lead witness; never rewrite its summary."""
    profile = plan.profile
    contract = validate_recorded_research(
        profile.recorded_research, program_handle=profile.program_handle, origin=profile.origin,
    )
    marker = recorded_research_digest(
        contract, program_handle=profile.program_handle, origin=profile.origin,
    )
    parent = _parent(profile, plan.review_marker)
    if (not parent.permits_workflow(RECORDED_RESEARCH_WORKFLOW)
            or marker not in parent.authorization_basis.split()):
        _deny("authority_unavailable")
    people = dict(zip(("owner", "member"), plan.persona_ids))
    expected = session.knowledge.get("account_research_native_sessions")
    if (len(plan.persona_ids) != 2 or len(set(plan.persona_ids)) != 2
            or not isinstance(expected, dict) or set(expected) != set(plan.persona_ids)
            or not all(isinstance(value, str) and value for value in expected.values())
            or len(set(expected.values())) != 2):
        _deny("account_bindings_unavailable")
    expected = dict(expected)
    vault = PersonaVault()
    personas = {role: vault.get_persona(pid) for role, pid in people.items()}
    if any(person is None for person in personas.values()):
        _deny("account_unavailable")
    initial_identities = {role: _fields(person) for role, person in personas.items()}

    async def recheck(url: str):
        if cancel_requested.is_set():
            raise asyncio.CancelledError
        _retained_parent_current(plan, parent)
        current = fetch_h1_active_snapshot(
            HackerOneClient(), handle=profile.program_handle, target_url=profile.identity_url,
        )
        if current.required_basis_marker != plan.review_marker:
            _deny("review_changed")
        admission = current.admit(parent)
        if not _exact_url(url, profile.origin) or not admission.allows(url) or not scope_filter(url):
            _deny("page_outside_scope")
        for role, persona_id in people.items():
            person = vault.get_persona(persona_id)
            binding = await driver.persona_session_binding(persona_id)
            if (person is None or _fields(person) != initial_identities[role]
                    or binding.session_id != expected[persona_id]
                    or not _exact_url(binding.current_url, profile.origin)
                    or not admission.allows(binding.current_url)
                    or not scope_filter(binding.current_url)):
                _deny("account_or_session_changed")
        return admission

    pages = []
    for phase in contract["phases"]:
        actor = phase["actor"]
        peer = "member" if actor == "owner" else "owner"
        page = _page(phase, personas[actor], personas[peer])
        await recheck(page)
        pages.append(page)
    markers = [plan.review_marker, marker]
    if profile.native_resource_manifest_digest:
        markers.append(profile.native_resource_manifest_digest)
    capture_envelope = _child(
        parent, workflow=CONTROLLED_WORKFLOW, markers=markers,
        accounts=profile.max_accounts, provisioned=list(plan.persona_ids),
    )
    cleanup_envelope = _child(
        parent, workflow=CONTROLLED_WORKFLOW, markers=markers,
        accounts=profile.max_accounts, provisioned=list(plan.persona_ids),
    )
    drivers = {role: await GhostNativeDriver.from_pending_window(expected[pid], pid)
               for role, pid in people.items()}
    for native in drivers.values():
        native.set_h1_research_username(parent.researcher_identity)

    async def phase_action(index: int, observe: Callable, request: Any):
        phase, page = contract["phases"][index], pages[index]
        actor = phase["actor"]
        peer = "member" if actor == "owner" else "owner"
        native = drivers[actor]
        steps = [RecipeStep.from_dict(value) for value in phase["steps"]]
        preparation = 1
        while preparation < len(steps) - 1 and steps[preparation].kind is StepKind.WAIT_FOR:
            preparation += 1
        for step in steps[:preparation]:
            await recheck(page)
            if step.kind is StepKind.NAVIGATE:
                await native.navigate(page)
                if await native.current_url() != page:
                    _deny("navigation_changed")
            elif step.kind is StepKind.WAIT_FOR:
                await native.wait_for(step.selector, step.timeout_s)
            else:
                _deny("preparation_step_invalid")

        async def action():
            await recheck(page)
            if await native.current_url() != page:
                _deny("action_page_changed")
            for step in steps[preparation:]:
                await recheck(page)
                if await native.current_url() != page:
                    _deny("action_page_changed")
                if step.kind is StepKind.FILL:
                    await native.fill(step.selector, _value(step.value_binding, personas[actor], personas[peer]))
                elif step.kind is StepKind.WAIT_FOR:
                    await native.wait_for(step.selector, step.timeout_s)
                elif step.kind is StepKind.CLICK:
                    await native.click(step.selector)
                else:
                    _deny("action_step_invalid")

        request._recorded_action = action
        return await observe(request, Response(), _=None)

    await recheck(pages[0])
    begun = await guided.start_h1_derived_guided_capture(
        guided.StartH1GuidedCaptureRequest(
            envelope_id=capture_envelope.envelope_id, capture_role="initial_scan_lead",
            h1_program_handle=profile.program_handle, identity_url=profile.identity_url,
            owner_persona_id=people["owner"], member_persona_id=people["member"],
            source_scan_id=session.id, source_scan_envelope_id=plan.election_envelope_id,
        ), Response(), _=None,
    )
    # Navigation can itself have effects. Journal responsibility before the
    # first recorded navigation; phase zero opens the same idempotent binding.
    snapshot = fetch_h1_active_snapshot(
        HackerOneClient(), handle=profile.program_handle, target_url=profile.identity_url,
    )
    await H1_OWNED_CLEANUP_OBLIGATIONS.open_obligation(
        guided_session_ref=begun["session_ref"], capture_role="initial_scan_lead",
        h1_program_handle=profile.program_handle, target_origin=profile.origin,
        owner_persona_id=people["owner"], member_persona_id=people["member"],
        h1_review_digest=snapshot.review_digest, envelope_id=capture_envelope.envelope_id,
        source_scan_id=session.id,
    )
    for index in range(3):
        await phase_action(index, guided.observe_h1_derived_guided_phase,
                           guided.ObserveH1GuidedCaptureRequest(session_ref=begun["session_ref"], phase_index=index))
    await recheck(pages[2])
    retained = await guided.finish_h1_derived_guided_capture(
        guided.FinishH1GuidedCaptureRequest(session_ref=begun["session_ref"]), Response(), _=None,
    )
    lead = {"scan_id": session.id, "capture_ref": retained["capture_ref"],
            "candidate_id": retained["candidate_id"]}
    started = await retirement.start_h1_initial_retirement(
        retirement.StartH1InitialRetirementRequest(
            envelope_id=cleanup_envelope.envelope_id, original_scan_lead=lead,
            h1_program_handle=profile.program_handle, identity_url=profile.identity_url,
            owner_persona_id=people["owner"], member_persona_id=people["member"],
            selection=contract["retirement_selection"],
        ), Response(), _=None,
    )
    for index in range(3):
        await phase_action(index + 3, retirement.observe_h1_initial_retirement,
                           retirement.ObserveH1InitialRetirementRequest(session_ref=started["session_ref"], phase_index=index))
    await recheck(pages[-1])
    finished = await retirement.finish_h1_initial_retirement(
        retirement.FinishH1InitialRetirementRequest(session_ref=started["session_ref"]), Response(), _=None,
    )
    if finished.get("status") != "verified" or finished.get("cleanup_verified") is not True:
        _deny("retirement_incomplete")
    return {
        "status": "completed", "workflow": RECORDED_RESEARCH_WORKFLOW,
        "source_scan_id": session.id, "source_scan_envelope_id": plan.election_envelope_id,
        "original_scan_lead": lead, "cleanup_verified": True,
        "retirement_receipt_id": finished["receipt_id"], "completed_phase_count": 6,
        "finding_authority": False, "promotion_authority": False,
    }
