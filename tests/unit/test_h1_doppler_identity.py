"""Doppler page identity extraction rejects echoed or ambiguous email."""

from __future__ import annotations

import json

import pytest

from core.foundry.h1_doppler_identity import doppler_hydration_email


EMAIL = "research+bob@wearehackerone.com"


def _page(config: str) -> str:
    return (
        "<!doctype html><html><body><div>Workspace</div>"
        f"<script>window.DOPPLER_CONFIG = {config};</script></body></html>"
    )


def test_extracts_only_one_own_user_hydration_email():
    config = json.dumps({
        "hydrationContext": {"user": {"email": EMAIL}},
        "hydrationData": {"workspace": "owned"},
    })
    assert doppler_hydration_email(_page(config)) == EMAIL


@pytest.mark.parametrize("body", [
    f"<html><body>{EMAIL}</body></html>",
    _page(json.dumps({"hydrationData": {"email": EMAIL}})),
    _page('{"hydrationContext":{"user":{"email":"a@example.com",'
          '"email":"b@example.com"}}}'),
    _page(json.dumps({"hydrationContext": {"user": {"email": EMAIL}}}))
    + _page(json.dumps({"hydrationContext": {"user": {"email": EMAIL}}})),
    _page("{not_json:true}"),
])
def test_rejects_echo_missing_or_ambiguous_config(body):
    assert doppler_hydration_email(body) is None
