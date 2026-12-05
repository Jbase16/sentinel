"""Passive artifact discovery from ordinary black-box benchmark traffic.

The recorder sees HTTP exchanges only. It does not read the fixture's internal
workspace, invitation, or export stores, and it never supplies a target-specific
lineage hint to the product ledger.
"""

from __future__ import annotations

import asyncio
import json
import secrets
from typing import Any

import httpx

from core.behavior.lineage import ValueLineageLedger
from tests.benchmarks.authority_conservation_fixture import (
    AuthorityTwin,
    build_authority_twin,
)


class _HttpRecorder:
    def __init__(self, client: httpx.AsyncClient) -> None:
        self.client = client
        self.records: list[dict[str, Any]] = []

    async def send(
        self,
        method: str,
        path: str,
        *,
        persona: str,
        authorization: str,
        body: dict[str, Any] | None = None,
    ) -> httpx.Response:
        response = await self.client.request(
            method,
            path,
            headers={"Authorization": authorization},
            json=body,
        )
        request = response.request
        self.records.append(
            {
                "id": f"exchange-{len(self.records):02d}",
                "persona_id": persona,
                "method": request.method,
                "url": str(request.url),
                "request_body": (
                    request.content.decode("utf-8") if request.content else None
                ),
                "response_status": response.status_code,
                "response_body": response.text,
            }
        )
        return response


async def _capture_pre_revocation(
    twin: AuthorityTwin, *, marker: str
) -> tuple[ValueLineageLedger, str, str]:
    owner = twin.accounts["owner"]
    member = twin.accounts["member"]
    prefix = twin.route_prefix
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=twin.app), base_url=twin.base_url
    ) as client:
        recorder = _HttpRecorder(client)
        created = await recorder.send(
            "POST",
            f"{prefix}/workspaces",
            persona="owner",
            authorization=owner.authorization,
            body={"marker": marker},
        )
        assert created.status_code == 200
        workspace_id = created.json()["workspace_id"]

        issued = await recorder.send(
            "POST",
            f"{prefix}/workspaces/{workspace_id}/invites",
            persona="owner",
            authorization=owner.authorization,
            body={"recipient": member.handle},
        )
        assert issued.status_code == 200
        invite_token = issued.json()["invite_token"]

        accepted = await recorder.send(
            "POST",
            f"{prefix}/invites/{invite_token}/accept",
            persona="member",
            authorization=member.authorization,
        )
        assert accepted.status_code == 200

        derived = await recorder.send(
            "POST",
            f"{prefix}/workspaces/{workspace_id}/export-links",
            persona="member",
            authorization=member.authorization,
        )
        assert derived.status_code == 200
        export_handle = derived.json()["export_handle"]

        downloaded = await recorder.send(
            "GET",
            f"{prefix}/exports/{export_handle}",
            persona="member",
            authorization=member.authorization,
        )
        assert downloaded.status_code == 200
        assert downloaded.json()["marker"] == marker

        ledger = ValueLineageLedger(recorder.records)
        assert len(recorder.records) == 5
        assert twin.requests_sent == 5
        return ledger, invite_token, export_handle


def _candidate_topology(ledger: ValueLineageLedger) -> tuple[tuple[str, str, bool], ...]:
    return tuple(
        sorted(
            (
                item.producer_capability.name,
                item.consumer_capability.name,
                item.producer_world_ref == item.consumer_world_ref,
            )
            for item in ledger.artifact_candidates
        )
    )


def test_real_http_captures_identify_exact_cross_and_same_world_artifacts() -> None:
    async def exercise() -> None:
        marker = f"owned-canary-{secrets.token_hex(12)}"
        twin = build_authority_twin(seed=41, vulnerable=True)
        ledger, invite_token, export_handle = await _capture_pre_revocation(
            twin, marker=marker
        )

        assert _candidate_topology(ledger) == (
            ("export_handle", "export_id", True),
            ("invite_token", "invite_id", False),
        )
        assert len(ledger.artifact_candidates) == 2
        export = next(
            item for item in ledger.artifact_candidates
            if item.producer_capability.name == "export_handle"
        )
        # The recorded dependency closure walks the same-world export handle,
        # cross-world invitation, and workspace identifier back to creation.
        assert ledger.artifact_required_sources(export) == tuple(
            item.source_ref for item in ledger.observations
        )
        assert all(
            not candidate.executable and not candidate.finding_authority
            for candidate in ledger.artifact_candidates
        )
        public = json.dumps(ledger.snapshot())
        assert invite_token not in public
        assert export_handle not in public
        assert marker not in public
        for account in twin.accounts.values():
            assert account.bearer not in public

    asyncio.run(exercise())


def test_secure_and_vulnerable_twins_have_same_passive_candidates() -> None:
    async def exercise() -> None:
        marker = f"owned-canary-{secrets.token_hex(12)}"
        secure = build_authority_twin(seed=73, vulnerable=False)
        vulnerable = build_authority_twin(seed=73, vulnerable=True)
        secure_ledger, _, _ = await _capture_pre_revocation(secure, marker=marker)
        vulnerable_ledger, _, _ = await _capture_pre_revocation(
            vulnerable, marker=marker
        )

        expected = (
            ("export_handle", "export_id", True),
            ("invite_token", "invite_id", False),
        )
        assert _candidate_topology(secure_ledger) == expected
        assert _candidate_topology(vulnerable_ledger) == expected
        # Opaque values differ between runs, so only topology should match.
        assert {
            item.artifact_ref for item in secure_ledger.artifact_candidates
        }.isdisjoint(
            item.artifact_ref for item in vulnerable_ledger.artifact_candidates
        )

    asyncio.run(exercise())
