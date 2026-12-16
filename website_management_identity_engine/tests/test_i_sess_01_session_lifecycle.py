# -*- coding: utf-8 -*-
"""I-SESS-01: the refresh, logout and logoutAll lifecycle, and the 401 after it.

``login`` creates one ``tenant_user_session`` row per sign-in;
``refreshToken`` consumes the old token and issues a new pair; ``logout``
and ``logoutAll`` revoke sessions; a revoked session fails 401 at the
gateway bridge on the next request.
"""
from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

import pytest
from silvaengine_connections import ConnectionPoolManager
from sqlalchemy import text

from website_management_identity_engine.exceptions import AuthenticationError
from website_management_identity_engine.tests.conftest import (
    insert_user_with_password,
    login_response,
    proxy_event,
    result_data,
    run_as,
    signed_token,
)

TEST_PASSWORD = "Test-Passw0rd!"

REFRESH_QUERY = """
mutation Refresh($input: AuthRefreshInput!) {
  refreshToken(input: $input) { authToken refreshToken user { id } }
}
"""
LOGOUT_QUERY = """
mutation Logout($id: ID, $key: ID!) { logout(sessionId: $id, idempotencyKey: $key) }
"""
LOGOUT_ALL_QUERY = "mutation LogoutAll($key: ID!) { logoutAll(idempotencyKey: $key) }"


def _email(username: str) -> str:
    """The account email ``insert_user`` derives: ``<username>@example.test``."""
    return f"{username}@example.test"


def _count_sessions(user_id: uuid.UUID, revoked: bool | None = None) -> int:
    sql = "SELECT COUNT(*) AS total FROM tenant_user_session WHERE user_id = CAST(:id AS UUID)"
    if revoked is True:
        sql += " AND revoked_at IS NOT NULL"
    if revoked is False:
        sql += " AND revoked_at IS NULL"
    with ConnectionPoolManager().connection("postgres_main") as conn:
        row = conn.execute(text(sql), {"id": str(user_id)}).mappings().first()
    return int(row["total"]) if row else 0


def _active_session_ids(user_id: uuid.UUID) -> list[uuid.UUID]:
    with ConnectionPoolManager().connection("postgres_main") as conn:
        rows = (
            conn.execute(
                text(
                    "SELECT id FROM tenant_user_session "
                    "WHERE user_id = CAST(:id AS UUID) AND revoked_at IS NULL"
                ),
                {"id": str(user_id)},
            )
            .mappings()
            .all()
        )
    return [uuid.UUID(str(row["id"])) for row in rows]


def _sign_in(username: str) -> tuple[uuid.UUID, dict]:
    user_id = uuid.uuid4()
    insert_user_with_password(user_id, username, TEST_PASSWORD)
    email = _email(username)
    result = login_response(email, TEST_PASSWORD)
    assert result.get("errors") is None, result
    data = result["data"]["login"]
    assert data["authToken"] and data["refreshToken"]
    return user_id, data


def test_i_sess_01_login_creates_a_session_row(clean_tables):
    user_id, signed_in = _sign_in("sess.user")

    with ConnectionPoolManager().connection("postgres_main") as conn:
        row = conn.execute(
            text(
                "SELECT id, expires_at, revoked_at, deleted_at "
                "FROM tenant_user_session WHERE user_id = CAST(:id AS UUID)"
            ),
            {"id": str(user_id)},
        ).mappings().first()
    assert row is not None
    assert row["revoked_at"] is None and row["deleted_at"] is None
    assert row["expires_at"] > datetime.now(timezone.utc) + timedelta(days=6)
    assert signed_in["refreshToken"]


def test_i_sess_01_refresh_rotates_the_session(clean_tables):
    user_id, signed_in = _sign_in("rot.user")

    rotated = run_as(
        user_id,
        uuid.uuid4(),
        "rot.user",
        REFRESH_QUERY,
        {"input": {"refreshToken": signed_in["refreshToken"]}},
    )

    pair = rotated["data"]["refreshToken"]
    assert pair["authToken"] and pair["refreshToken"]
    assert pair["refreshToken"] != signed_in["refreshToken"]
    assert pair["user"]["id"] == str(user_id)

    # login wrote the first row; the rotation wrote a second one.
    assert _count_sessions(user_id) == 2
    assert _count_sessions(user_id, revoked=False) == 1


def test_i_sess_01_refresh_refuses_the_old_refresh_token(clean_tables):
    user_id, signed_in = _sign_in("turn.user")

    run_as(
        user_id,
        uuid.uuid4(),
        "turn.user",
        REFRESH_QUERY,
        {"input": {"refreshToken": signed_in["refreshToken"]}},
    )
    replay = run_as(
        user_id,
        uuid.uuid4(),
        "turn.user",
        REFRESH_QUERY,
        {"input": {"refreshToken": signed_in["refreshToken"]}},
    )

    assert result_data(replay, "refreshToken") is None


def test_i_sess_01_logout_revokes_the_row_and_the_token(clean_tables, authorizer):
    user_id, signed_in = _sign_in("out.user")
    session_id = _active_session_ids(user_id)[0]

    ok = run_as(
        user_id,
        session_id,
        "out.user",
        LOGOUT_QUERY,
        {"id": str(session_id), "key": str(uuid.uuid4())},
    )
    assert ok["data"]["logout"] is True

    assert _count_sessions(user_id, revoked=True) == 1
    assert _count_sessions(user_id, revoked=False) == 0

    with pytest.raises(AuthenticationError, match="Session revoked"):
        authorizer.verify_permission(
            proxy_event(token=signed_token(user_id, session_id)), None
        )


def test_i_sess_01_logout_all_revokes_every_session(clean_tables, authorizer):
    user_id, _ = _sign_in("all.user")
    for _ in range(2):
        login_response(_email("all.user"), TEST_PASSWORD)
    assert _active_session_ids(user_id), "the three sign-ins must have created rows"

    ok = run_as(
        user_id, uuid.uuid4(), "all.user", LOGOUT_ALL_QUERY, {"key": str(uuid.uuid4())}
    )
    assert result_data(ok, "logoutAll") is True

    with ConnectionPoolManager().connection("postgres_main") as conn:
        rows = (
            conn.execute(
                text(
                    "SELECT id FROM tenant_user_session "
                    "WHERE user_id = CAST(:id AS UUID) AND revoked_at IS NOT NULL"
                ),
                {"id": str(user_id)},
            )
            .mappings()
            .all()
        )
    assert len(rows) == 3

    for row in rows:
        session_id = uuid.UUID(str(row["id"]))
        with pytest.raises(AuthenticationError, match="Session revoked"):
            authorizer.verify_permission(
                proxy_event(token=signed_token(user_id, session_id)), None
            )
