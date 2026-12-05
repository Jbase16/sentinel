"""Exact-page reCAPTCHA v3 resources for reviewed H1 signup recipes."""

from __future__ import annotations

from urllib.parse import urlsplit

from core.base.scope import canonical_origin

from .recipe import SignupRecipe, StepKind


RECAPTCHA_V3_SIGNUP_PROFILE = "recaptcha_v3_signup"


def valid_recaptcha_v3_page_url(
    url: str | None, authorized_origin: str | None,
) -> bool:
    """A resource exception may apply to one plain HTTPS page only."""

    if not isinstance(url, str) or not isinstance(authorized_origin, str):
        return False
    try:
        parts = urlsplit(url)
    except ValueError:
        return False
    origin = canonical_origin(url)
    if (
        not 1 <= len(url) <= 2048
        or origin is None
        or origin.as_url() != authorized_origin
        or "*" in origin.host
        or parts.scheme != "https"
        or parts.username is not None
        or parts.password is not None
        or not parts.path.startswith("/")
        or "//" in parts.path
        or parts.query
        or parts.fragment
        or any(character in url for character in ("%", ";", "\\"))
        or any(character.isspace() or ord(character) < 32 for character in url)
        or any(segment in {".", ".."} for segment in parts.path.split("/"))
    ):
        return False
    return True


def recaptcha_v3_signup_page_url(recipe: SignupRecipe) -> str | None:
    """Return the reviewed top page for a signed, opt-in resource exception."""

    if (
        not isinstance(recipe, SignupRecipe)
        or recipe.provenance.get("challenge_resource_profile")
        != RECAPTCHA_V3_SIGNUP_PROFILE
        or not recipe.steps
        or recipe.steps[0].kind is not StepKind.NAVIGATE
        or not isinstance(recipe.steps[0].url, str)
    ):
        return None
    url = recipe.steps[0].url
    return url if valid_recaptcha_v3_page_url(url, recipe.origin) else None


__all__ = [
    "RECAPTCHA_V3_SIGNUP_PROFILE", "recaptcha_v3_signup_page_url",
    "valid_recaptcha_v3_page_url",
]
