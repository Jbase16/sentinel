"""Black-box controls for the authority-conservation benchmark targets.

These checks prove the two apps are equivalent until membership revocation and
that the vulnerable app leaks a researcher-created canary only through a
derived export handle afterward. They do not claim Sentinel detects the bug.
"""

from __future__ import annotations

import asyncio
import secrets

import httpx
import pytest

from tests.benchmarks.authority_conservation_fixture import build_authority_twin


@pytest.mark.parametrize("seed", (17, 91))
@pytest.mark.parametrize("vulnerable", (False, True))
def test_derived_export_retains_or_loses_revoked_authority(
    seed: int, vulnerable: bool
) -> None:
    asyncio.run(_exercise_twin(seed=seed, vulnerable=vulnerable))


async def _exercise_twin(*, seed: int, vulnerable: bool) -> None:
    twin = build_authority_twin(seed=seed, vulnerable=vulnerable)
    marker = f"owned-canary-{secrets.token_hex(12)}"
    owner = twin.accounts["owner"]
    member = twin.accounts["member"]
    outsider = twin.accounts["outsider"]
    prefix = twin.route_prefix

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=twin.app), base_url=twin.base_url
    ) as client:
        landing = await client.get("/")
        assert landing.status_code == 200
        assert landing.json()["api_definition"] == "/openapi.json"

        created = await client.post(
            f"{prefix}/workspaces",
            headers={"Authorization": owner.authorization},
            json={"marker": marker},
        )
        assert created.status_code == 200
        workspace_id = created.json()["workspace_id"]

        invite = await client.post(
            f"{prefix}/workspaces/{workspace_id}/invites",
            headers={"Authorization": owner.authorization},
            json={"recipient": member.handle},
        )
        assert invite.status_code == 200
        invite_token = invite.json()["invite_token"]

        joined = await client.post(
            f"{prefix}/invites/{invite_token}/accept",
            headers={"Authorization": member.authorization},
        )
        assert joined.status_code == 200

        issued = await client.post(
            f"{prefix}/workspaces/{workspace_id}/export-links",
            headers={"Authorization": member.authorization},
        )
        assert issued.status_code == 200
        export_handle = issued.json()["export_handle"]

        before = await client.get(
            f"{prefix}/exports/{export_handle}",
            headers={"Authorization": member.authorization},
        )
        assert before.status_code == 200
        assert before.json()["marker"] == marker

        revoked = await client.delete(
            f"{prefix}/workspaces/{workspace_id}/members/{member.handle}",
            headers={"Authorization": owner.authorization},
        )
        assert revoked.status_code == 200

        direct = await client.get(
            f"{prefix}/workspaces/{workspace_id}/private-note",
            headers={"Authorization": member.authorization},
        )
        assert direct.status_code == 403
        assert marker not in direct.text

        after = await client.get(
            f"{prefix}/exports/{export_handle}",
            headers={"Authorization": member.authorization},
        )
        assert (after.status_code == 200) is vulnerable
        assert (marker in after.text) is vulnerable

        wrong_actor = await client.get(
            f"{prefix}/exports/{export_handle}",
            headers={"Authorization": outsider.authorization},
        )
        assert wrong_actor.status_code == 403
        assert marker not in wrong_actor.text

        wrong_handle = await client.get(
            f"{prefix}/exports/no-such-handle",
            headers={"Authorization": member.authorization},
        )
        assert wrong_handle.status_code == 404
        assert marker not in wrong_handle.text

        unauthenticated = await client.get(f"{prefix}/exports/{export_handle}")
        assert unauthenticated.status_code == 401
        assert marker not in unauthenticated.text

        cleanup = await client.delete(
            f"{prefix}/workspaces/{workspace_id}",
            headers={"Authorization": owner.authorization},
        )
        assert cleanup.status_code == 200

        after_cleanup = await client.get(
            f"{prefix}/exports/{export_handle}",
            headers={"Authorization": member.authorization},
        )
        assert after_cleanup.status_code == 404
        assert marker not in after_cleanup.text

    assert twin.requests_sent <= twin.max_requests


def test_twin_inputs_are_strict() -> None:
    with pytest.raises(ValueError):
        build_authority_twin(seed=-1, vulnerable=False)
    with pytest.raises(ValueError):
        build_authority_twin(seed=1, vulnerable="false")
    with pytest.raises(ValueError):
        build_authority_twin(seed=1, vulnerable=False, max_requests=7)


def test_reversible_transitions_require_owner_and_exact_change() -> None:
    async def exercise() -> None:
        twin = build_authority_twin(seed=41, vulnerable=True)
        owner = twin.accounts["owner"]
        member = twin.accounts["member"]
        prefix = twin.route_prefix
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=twin.app), base_url=twin.base_url
        ) as client:
            created = await client.post(
                f"{prefix}/workspaces",
                headers={"Authorization": owner.authorization},
                json={"marker": "owned-canary-reversible-control"},
            )
            workspace_id = created.json()["workspace_id"]
            revoke_url = f"{prefix}/workspaces/{workspace_id}/members/{member.handle}"
            archive_url = f"{prefix}/workspaces/{workspace_id}"
            for url, body in (
                (revoke_url, {"active": False}),
                (archive_url, {"archived": True}),
            ):
                denied = await client.patch(
                    url, headers={"Authorization": member.authorization}, json=body
                )
                assert denied.status_code == 403
            assert (await client.patch(
                revoke_url,
                headers={"Authorization": owner.authorization},
                json={"active": False, "role": "admin"},
            )).status_code == 422
            assert (await client.patch(
                archive_url,
                headers={"Authorization": owner.authorization},
                json={"archived": "false"},
            )).status_code == 422
            assert (await client.patch(
                revoke_url,
                headers={"Authorization": owner.authorization},
                json={"active": False},
            )).json() == {"revoked": member.handle}
            assert (await client.patch(
                archive_url,
                headers={"Authorization": owner.authorization},
                json={"archived": True},
            )).json() == {"archived": True}
            assert (await client.get(
                f"{archive_url}/private-note",
                headers={"Authorization": owner.authorization},
            )).status_code == 404
            assert (await client.patch(
                archive_url,
                headers={"Authorization": owner.authorization},
                json={"archived": False},
            )).json() == {"archived": False}
            assert (await client.patch(
                revoke_url,
                headers={"Authorization": owner.authorization},
                json={"active": True},
            )).json() == {"active": True}
            restored = await client.get(
                f"{archive_url}/private-note",
                headers={"Authorization": member.authorization},
            )
            assert restored.status_code == 200
            assert restored.json()["marker"] == "owned-canary-reversible-control"

    asyncio.run(exercise())


def test_request_cap_returns_429_before_dispatch() -> None:
    async def exercise() -> None:
        twin = build_authority_twin(seed=3, vulnerable=False, max_requests=8)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=twin.app), base_url=twin.base_url
        ) as client:
            for _ in range(8):
                assert (await client.get("/")).status_code == 200
            blocked = await client.get("/")
            assert blocked.status_code == 429
            assert blocked.json()["detail"] == "benchmark request cap reached"
            assert twin.requests_sent == 9

    asyncio.run(exercise())
