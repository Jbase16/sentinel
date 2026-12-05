"""Reviewed post-submit email-code suffix for a HackerOne signup recipe.

The first account-impacting click is counted before dispatch. The suffix may
confirm that same attempted account, but it never proves account identity.
"""

from __future__ import annotations

from .recipe import RecipeStep, SignupRecipe, StepKind


def _marked(step: RecipeStep, key: str) -> bool:
    return step.metadata.get(key) is True


def reviewed_h1_email_code_suffix(
    recipe: SignupRecipe, submit_index: int,
) -> bool:
    """Admit only a bounded, explicitly marked email-code continuation."""

    steps = recipe.steps
    if (
        not 0 <= submit_index < len(steps)
        or any(not isinstance(step.metadata, dict) for step in steps)
    ):
        return False
    suffix = steps[submit_index + 1:]
    post_mutations = [
        (index, step) for index, step in enumerate(suffix)
        if step.kind in {StepKind.FILL, StepKind.CLICK}
    ]
    marked_fields = {
        "assert_persona_email", "email_code_confirmation_fill",
        "email_code_confirmation_submit",
    }
    if any(
        key in step.metadata and step.metadata[key] is not True
        for step in steps for key in marked_fields
    ):
        return False
    if not post_mutations:
        return not any(
            key in step.metadata for step in steps for key in marked_fields
        )
    if (
        len(post_mutations) != 2
        or post_mutations[0][1].kind is not StepKind.FILL
        or post_mutations[1][1].kind is not StepKind.CLICK
    ):
        return False
    fill_index, fill = post_mutations[0]
    click_index, click = post_mutations[1]
    assertions = [
        (index, step) for index, step in enumerate(suffix)
        if _marked(step, "assert_persona_email")
    ]
    if (
        len(assertions) != 1
        or any(
            key in step.metadata
            for step in steps[:submit_index + 1]
            for key in marked_fields
        )
        or any(
            key in step.metadata and (index, key)
            not in {
                (assertions[0][0], "assert_persona_email"),
                (fill_index, "email_code_confirmation_fill"),
                (click_index, "email_code_confirmation_submit"),
            }
            for index, step in enumerate(suffix) for key in marked_fields
        )
    ):
        return False
    assert_index, assertion = assertions[0]
    if (
        assertion.kind is not StepKind.EXTRACT
        or assertion.extract_mode != "text"
        or assertion.selector is None
        or assertion.selector.get("by") != "css"
        or assertion.selector.get("value", "").strip().lower()
        in {"", "*", "body", "html"}
        or not assert_index < fill_index < click_index
        or fill.value_binding != "verification:email_code"
        or fill.selector is None
        or fill.selector.get("by") != "css"
        or not _marked(fill, "email_code_confirmation_fill")
        or not _marked(click, "email_code_confirmation_submit")
        or click.selector is None
        or click.selector.get("by") != "css"
    ):
        return False
    for index, step in enumerate(suffix):
        if step.kind in {StepKind.FILL, StepKind.CLICK, StepKind.EXTRACT}:
            if index not in {assert_index, fill_index, click_index}:
                return False
        elif step.kind is StepKind.NAVIGATE:
            if (
                step.metadata.get("navigation_role") != "observe"
                or index not in {0, click_index + 1}
            ):
                return False
        elif step.kind is not StepKind.WAIT_FOR:
            return False
    return True


__all__ = ["reviewed_h1_email_code_suffix"]
