"""Content-bound recorded actions for the existing initial research lifecycle.

This artifact describes mechanical work. Its digest must be included in a
current signed parent which explicitly permits recorded research execution.
"""
from __future__ import annotations

import math
import re
from typing import Any
from urllib.parse import urlsplit

from core.base.scope import canonical_origin
from core.behavior.normalize import stable_hash
from core.bounty.h1_native_resources import exact_native_page_url, exact_native_resource_url
from core.foundry.recipe import RecipeStep, StepKind


RECORDED_RESEARCH_WORKFLOW = "h1_recorded_research"
PHASE_ACTORS = (
    ("create", "owner"), ("issue", "owner"), ("baseline", "member"),
    ("owner_baseline", "owner"), ("retire", "owner"), ("owner_absence", "owner"),
)
_STEP_FIELDS = {
    "kind", "label", "url", "selector", "value_binding", "semantic_key",
    "extract_as", "extract_mode", "challenge_kind", "challenge_prompt",
    "timeout_s", "metadata",
}
_SELECTOR_KINDS = {"css", "label", "name", "placeholder", "role"}


def _text(value: Any, *, maximum: int, empty: bool = False) -> bool:
    return (
        type(value) is str and (empty or bool(value)) and len(value) <= maximum
        and not any(ord(char) < 32 or ord(char) == 127 for char in value)
    )


def _step(value: Any, *, origin: str) -> dict[str, Any]:
    if type(value) is not dict or set(value) - _STEP_FIELDS:
        raise ValueError("recorded_research_step_invalid")
    timeout = value.get("timeout_s", 15.0)
    if type(timeout) not in {int, float} or not math.isfinite(timeout) or not 0 < timeout <= 30:
        raise ValueError("recorded_research_timeout_invalid")
    if not _text(value.get("label", ""), maximum=256, empty=True):
        raise ValueError("recorded_research_step_label_invalid")
    if any(value.get(field) is not None for field in (
        "extract_as", "challenge_kind", "challenge_prompt", "semantic_key",
    )) or value.get("extract_mode", "text") != "text":
        raise ValueError("recorded_research_step_fields_invalid")
    metadata = value.get("metadata", {})
    if type(metadata) is not dict:
        raise ValueError("recorded_research_metadata_invalid")
    try:
        step = RecipeStep.from_dict(value)
        step.validate()
    except (TypeError, KeyError, ValueError) as exc:
        raise ValueError("recorded_research_step_invalid") from exc
    if step.kind not in {StepKind.NAVIGATE, StepKind.WAIT_FOR, StepKind.FILL, StepKind.CLICK}:
        raise ValueError("recorded_research_step_kind_invalid")
    if step.kind is StepKind.NAVIGATE:
        exact_native_page_url(step.url)
        parts = urlsplit(step.url)
        if canonical_origin(step.url).as_url() != origin or parts.query or parts.fragment:
            raise ValueError("recorded_research_navigation_invalid")
        if step.selector is not None or step.value_binding is not None or set(metadata) - {"query_bindings"}:
            raise ValueError("recorded_research_navigation_fields_invalid")
        bindings = metadata.get("query_bindings", {})
        if type(bindings) is not dict or len(bindings) > 8 or any(
            type(key) is not str or re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]{0,63}", key) is None
            or type(binding) is not str or binding not in {"persona:email", "peer:email"}
            for key, binding in bindings.items()
        ):
            raise ValueError("recorded_research_query_binding_invalid")
    else:
        if step.url is not None or metadata:
            raise ValueError("recorded_research_action_fields_invalid")
        selector = step.selector
        if (
            type(selector) is not dict or set(selector) != {"by", "value"}
            or type(selector["by"]) is not str or selector["by"] not in _SELECTOR_KINDS
            or not _text(selector["value"], maximum=2048)
        ):
            raise ValueError("recorded_research_selector_invalid")
        if step.kind is StepKind.FILL:
            binding = step.value_binding
            if not _text(binding, maximum=4096) or not (
                binding in {"persona:email", "persona:extra_username", "peer:email"}
                or binding.startswith("literal:")
            ):
                raise ValueError("recorded_research_value_binding_invalid")
        elif step.value_binding is not None:
            raise ValueError("recorded_research_action_binding_invalid")
    return step.to_dict()


def validate_recorded_research(
    value: Any, *, program_handle: str, origin: str,
) -> dict[str, Any]:
    """Normalize one complete six-phase recipe without granting execution."""
    if type(program_handle) is not str or re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,127}", program_handle) is None:
        raise ValueError("recorded_research_program_invalid")
    exact_native_resource_url(origin, origin_only=True)
    if type(value) is not dict or set(value) != {"phases", "retirement_selection"}:
        raise ValueError("recorded_research_shape_invalid")
    phases = value["phases"]
    if type(phases) is not list or len(phases) != len(PHASE_ACTORS):
        raise ValueError("recorded_research_phases_invalid")
    normalized = []
    for phase, (name, actor) in zip(phases, PHASE_ACTORS, strict=True):
        if (
            type(phase) is not dict or set(phase) != {"phase", "actor", "steps"}
            or phase["phase"] != name or phase["actor"] != actor
            or type(phase["steps"]) is not list or not 2 <= len(phase["steps"]) <= 12
        ):
            raise ValueError("recorded_research_phase_invalid")
        steps = [_step(step, origin=origin) for step in phase["steps"]]
        if (
            steps[0]["kind"] != StepKind.NAVIGATE.value
            or steps[-1]["kind"] != StepKind.CLICK.value
            or any(step["kind"] not in {StepKind.WAIT_FOR.value, StepKind.FILL.value} for step in steps[1:-1])
        ):
            raise ValueError("recorded_research_step_order_invalid")
        normalized.append({"phase": name, "actor": actor, "steps": steps})
    # Reuse the existing exact-retirement locator contract. Imported lazily to
    # avoid loading the router graph when the saved profile model is imported.
    from core.server.routers.h1_initial_retirement import RetirementSelectionInput

    if type(value["retirement_selection"]) is not dict:
        raise ValueError("recorded_research_retirement_selection_invalid")
    selection = RetirementSelectionInput.model_validate(value["retirement_selection"])
    return {"phases": normalized, "retirement_selection": selection.model_dump(mode="json")}


def recorded_research_digest(
    value: Any, *, program_handle: str, origin: str,
) -> str:
    recipe = validate_recorded_research(value, program_handle=program_handle, origin=origin)
    return stable_hash(RECORDED_RESEARCH_WORKFLOW, {
        "program_handle": program_handle, "origin": origin, "recorded_research": recipe,
    })
