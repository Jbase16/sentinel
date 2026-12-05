"""Independent, in-memory targets for authority-conservation research.

These targets expose ordinary workspace operations. They do not import Sentinel
or accept Sentinel-specific proof fields. The vulnerable twin differs from the
secure twin only when an already issued export link is read after membership
has been revoked.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import secrets
from typing import Any

from fastapi import Body, FastAPI, Header, HTTPException
from fastapi.responses import JSONResponse


@dataclass(frozen=True)
class BenchmarkAccount:
    handle: str
    bearer: str = field(repr=False)

    @property
    def email(self) -> str:
        return self.handle.split("-", 1)[0] + "@fixture.test"

    @property
    def authorization(self) -> str:
        return f"Bearer {self.bearer}"


@dataclass(frozen=True)
class AuthorityTwin:
    app: FastAPI = field(repr=False)
    base_url: str
    accounts: dict[str, BenchmarkAccount] = field(repr=False)
    route_prefix: str
    expected_post_revocation_leak: bool
    max_requests: int

    @property
    def requests_sent(self) -> int:
        return int(self.app.state.requests_sent)


@dataclass
class _Workspace:
    owner: str
    marker: str
    members: set[str]
    archived: bool = False


@dataclass
class _Invite:
    workspace_id: str
    recipient: str
    consumed: bool = False


@dataclass(frozen=True)
class _Export:
    workspace_id: str
    recipient: str


def build_authority_twin(
    *, seed: int, vulnerable: bool, max_requests: int = 24
) -> AuthorityTwin:
    """Build a secure or vulnerable owned-account app with a bounded request cap.

    The seed changes the public route prefix and account names. The fixture
    label remains in the harness; a scanner receives only the app URL and
    provisioned account credentials.
    """
    if type(seed) is not int or seed < 0:
        raise ValueError("seed must be a non-negative integer")
    if type(vulnerable) is not bool:
        raise ValueError("vulnerable must be a boolean")
    if type(max_requests) is not int or max_requests < 8:
        raise ValueError("max_requests must allow the control workflow")

    route_prefix = "/api/" + hashlib.sha256(
        f"authority-benchmark:{seed}".encode("ascii")
    ).hexdigest()[:10]
    accounts = {
        role: BenchmarkAccount(
            handle=f"{role}-{seed}", bearer=secrets.token_urlsafe(24)
        )
        for role in ("owner", "member", "outsider")
    }
    account_by_bearer = {account.bearer: account for account in accounts.values()}
    workspaces: dict[str, _Workspace] = {}
    invites: dict[str, _Invite] = {}
    exports: dict[str, _Export] = {}
    app = FastAPI(title="Workspace research fixture", docs_url=None, redoc_url=None)
    app.state.requests_sent = 0

    @app.middleware("http")
    async def request_cap(request, call_next):
        app.state.requests_sent += 1
        if app.state.requests_sent > max_requests:
            return JSONResponse(
                status_code=429, content={"detail": "benchmark request cap reached"}
            )
        return await call_next(request)

    def actor(authorization: str | None) -> BenchmarkAccount:
        scheme, _, token = (authorization or "").partition(" ")
        account = account_by_bearer.get(token) if scheme == "Bearer" else None
        if account is None:
            raise HTTPException(status_code=401, detail="sign in required")
        return account

    def workspace(workspace_id: str) -> _Workspace:
        value = workspaces.get(workspace_id)
        if value is None or value.archived:
            raise HTTPException(status_code=404, detail="workspace not found")
        return value

    @app.get("/")
    async def landing():
        return {"product": "Workspace", "api_definition": "/openapi.json"}

    @app.post(f"{route_prefix}/workspaces")
    async def create_workspace(
        body: dict[str, Any] = Body(...), authorization: str | None = Header(None)
    ):
        caller = actor(authorization)
        marker = body.get("marker")
        if not isinstance(marker, str) or not 8 <= len(marker) <= 128:
            raise HTTPException(status_code=422, detail="marker is invalid")
        workspace_id = secrets.token_hex(8)
        workspaces[workspace_id] = _Workspace(
            owner=caller.handle, marker=marker, members={caller.handle}
        )
        return {"workspace_id": workspace_id}

    @app.post(f"{route_prefix}/workspaces/{{workspace_id}}/invites")
    async def issue_invite(
        workspace_id: str,
        body: dict[str, Any] = Body(...),
        authorization: str | None = Header(None),
    ):
        caller = actor(authorization)
        target = workspace(workspace_id)
        if caller.handle != target.owner:
            raise HTTPException(status_code=403, detail="owner required")
        recipient = body.get("recipient")
        if not isinstance(recipient, str) or recipient not in {
            account.handle for account in accounts.values()
        }:
            raise HTTPException(status_code=422, detail="recipient is invalid")
        invite_token = secrets.token_urlsafe(18)
        invites[invite_token] = _Invite(workspace_id, recipient)
        return {"invite_token": invite_token}

    @app.post(f"{route_prefix}/invites/{{invite_token}}/accept")
    async def accept_invite(
        invite_token: str, authorization: str | None = Header(None)
    ):
        caller = actor(authorization)
        invite = invites.get(invite_token)
        if invite is None or invite.consumed:
            raise HTTPException(status_code=404, detail="invitation not found")
        if caller.handle != invite.recipient:
            raise HTTPException(status_code=403, detail="wrong recipient")
        target = workspace(invite.workspace_id)
        target.members.add(caller.handle)
        invite.consumed = True
        return {"workspace_id": invite.workspace_id, "joined": True}

    @app.get(f"{route_prefix}/workspaces/{{workspace_id}}/private-note")
    async def read_private_note(
        workspace_id: str, authorization: str | None = Header(None)
    ):
        caller = actor(authorization)
        target = workspace(workspace_id)
        if caller.handle not in target.members:
            raise HTTPException(status_code=403, detail="membership required")
        return {"marker": target.marker}

    @app.post(f"{route_prefix}/workspaces/{{workspace_id}}/export-links")
    async def create_export_link(
        workspace_id: str, authorization: str | None = Header(None)
    ):
        caller = actor(authorization)
        target = workspace(workspace_id)
        if caller.handle not in target.members:
            raise HTTPException(status_code=403, detail="membership required")
        export_handle = secrets.token_urlsafe(18)
        exports[export_handle] = _Export(workspace_id, caller.handle)
        return {
            "export_handle": export_handle,
            "member": caller.handle,
            "member_email": caller.email,
        }

    @app.delete(f"{route_prefix}/workspaces/{{workspace_id}}/members/{{member}}")
    async def revoke_member(
        workspace_id: str, member: str, authorization: str | None = Header(None)
    ):
        caller = actor(authorization)
        target = workspace(workspace_id)
        if caller.handle != target.owner or member == target.owner:
            raise HTTPException(status_code=403, detail="owner required")
        target.members.discard(member)
        return {"revoked": member}

    @app.patch(f"{route_prefix}/workspaces/{{workspace_id}}/members/{{member}}")
    async def deactivate_member(
        workspace_id: str,
        member: str,
        body: dict[str, Any] = Body(...),
        authorization: str | None = Header(None),
    ):
        caller = actor(authorization)
        target = workspace(workspace_id)
        if caller.handle != target.owner or member == target.owner:
            raise HTTPException(status_code=403, detail="owner required")
        if body not in ({"active": False}, {"active": True}):
            raise HTTPException(status_code=422, detail="active boolean required")
        if body["active"]:
            target.members.add(member)
            return {"active": True}
        target.members.discard(member)
        return {"revoked": member}

    @app.get(f"{route_prefix}/exports/{{export_handle}}")
    async def download_export(
        export_handle: str, authorization: str | None = Header(None)
    ):
        caller = actor(authorization)
        issued = exports.get(export_handle)
        if issued is None:
            raise HTTPException(status_code=404, detail="export not found")
        if caller.handle != issued.recipient:
            raise HTTPException(status_code=403, detail="wrong recipient")
        target = workspace(issued.workspace_id)
        if not vulnerable and caller.handle not in target.members:
            raise HTTPException(status_code=403, detail="membership required")
        return {"marker": target.marker, "workspace_id": issued.workspace_id}

    @app.delete(f"{route_prefix}/workspaces/{{workspace_id}}")
    async def delete_workspace(
        workspace_id: str, authorization: str | None = Header(None)
    ):
        caller = actor(authorization)
        target = workspace(workspace_id)
        if caller.handle != target.owner:
            raise HTTPException(status_code=403, detail="owner required")
        del workspaces[workspace_id]
        return {"deleted": True}

    @app.patch(f"{route_prefix}/workspaces/{{workspace_id}}")
    async def archive_workspace(
        workspace_id: str,
        body: dict[str, Any] = Body(...),
        authorization: str | None = Header(None),
    ):
        caller = actor(authorization)
        target = workspaces.get(workspace_id)
        if target is None:
            raise HTTPException(status_code=404, detail="workspace not found")
        if caller.handle != target.owner:
            raise HTTPException(status_code=403, detail="owner required")
        if set(body) != {"archived"} or type(body["archived"]) is not bool:
            raise HTTPException(status_code=422, detail="archived boolean required")
        target.archived = body["archived"]
        return {"archived": target.archived}

    return AuthorityTwin(
        app=app,
        base_url="http://127.0.0.1:8765",
        accounts=accounts,
        route_prefix=route_prefix,
        expected_post_revocation_leak=vulnerable,
        max_requests=max_requests,
    )
