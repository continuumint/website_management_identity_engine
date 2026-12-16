# -*- coding: utf-8 -*-
"""The bridge through a Starlette application and ``TestClient``."""
from __future__ import annotations

import json
import uuid

import pytest
from silvaengine_connections import ConnectionPoolManager
from sqlalchemy import text
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route
from starlette.testclient import TestClient

from website_management_identity_engine.authorizer import verified_claims
from website_management_identity_engine.gateway_bridge import (
    AUTH_CHECKED_ATTR,
    IdentityAuthorizerBridge,
)
from website_management_identity_engine.handlers.config import Config
from website_management_identity_engine.tests.conftest import (
    assign_platform_role,
    insert_membership,
    insert_session,
    insert_tenant,
    insert_user,
    signed_token,
)

ROUTE_TEMPLATES = [["{endpoint_id}", "identity_graphql"]]
GRAPHQL = "/wmi-local/identity_graphql"


def _downstream(request: Request) -> JSONResponse:
    """What a module sees: the claims on the state, and the hand-off marker."""
    return JSONResponse(
        {
            "user": getattr(request.state, "user", None),
            "marked": bool(getattr(request.state, AUTH_CHECKED_ATTR, False)),
        }
    )


@pytest.fixture
def client(clean_tables) -> TestClient:
    app = Starlette(
        routes=[
            Route(GRAPHQL, _downstream, methods=["POST"]),
            Route("/other/path", _downstream, methods=["POST"]),
        ]
    )
    app.add_middleware(
        IdentityAuthorizerBridge,
        route_templates=ROUTE_TEMPLATES,
        setting=Config.get_setting(),
    )
    return TestClient(app)


def _platform_admin():
    user_id, session_id = uuid.uuid4(), uuid.uuid4()
    insert_user(user_id, "platform.admin")
    assign_platform_role(user_id)
    insert_session(user_id, session_id)
    return user_id, session_id


def _post(client: TestClient, token: str | None = None, part_id: str | None = None, path: str = GRAPHQL):
    headers = {}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if part_id:
        headers["Part-Id"] = part_id
    return client.post(
        path, content=json.dumps({"query": "query { me { id } }"}), headers=headers
    )


def test_bridge_answers_200_with_the_claims_and_sets_the_marker(client):
    user_id, session_id = _platform_admin()

    response = _post(client, token=signed_token(user_id, session_id))

    assert response.status_code == 200
    body = response.json()
    assert body["marked"] is True
    assert verified_claims(body["user"], Config.settings["jwt_secret"]) == {
        "user_id": str(user_id),
        "sub": str(user_id),
        "is_admin": True,
        "roles": [],
        "session_id": str(session_id),
        "username": "platform.admin",
    }


def test_bridge_answers_401_for_an_ended_session(client):
    user_id, session_id = _platform_admin()
    token = signed_token(user_id, session_id)

    with ConnectionPoolManager().connection("postgres_main") as conn:
        conn.execute(
            text("UPDATE tenant_user_session SET revoked_at = NOW() WHERE id = CAST(:id AS UUID)"),
            {"id": str(session_id)},
        )

    response = _post(client, token=token)
    assert response.status_code == 401
    assert response.json() == {"detail": "Session revoked"}


def test_bridge_answers_403_when_the_caller_may_not_enter_the_tenant(client):
    own_tenant_id, other_tenant_id = uuid.uuid4(), uuid.uuid4()
    insert_tenant(own_tenant_id)
    insert_tenant(other_tenant_id)
    user_id, session_id = uuid.uuid4(), uuid.uuid4()
    insert_user(user_id, "tenant.admin")
    insert_session(user_id, session_id)
    insert_membership(user_id, own_tenant_id, is_primary=True)

    response = _post(client, token=signed_token(user_id, session_id), part_id=str(other_tenant_id))

    assert response.status_code == 403
    assert response.json() == {"detail": "Caller may not enter this tenant"}


def test_bridge_marks_an_allowed_anonymous_request(client):
    response = _post(client)

    assert response.status_code == 200
    assert response.json() == {"user": None, "marked": True}


def test_bridge_passes_a_path_outside_the_templates_without_a_check(client):
    response = _post(client, token="not-a-token", path="/other/path")

    assert response.status_code == 200
    assert response.json() == {"user": None, "marked": False}
