# -*- coding: utf-8 -*-
"""I-SESS-02 and the session checks: what ended a session or an account fails at the next request."""
from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

import pytest
from silvaengine_connections import ConnectionPoolManager
from sqlalchemy import text

from website_management_identity_engine.exceptions import AuthenticationError
from website_management_identity_engine.tests.conftest import (
    assign_platform_role,
    insert_session,
    insert_user,
    proxy_event,
    signed_token,
)


def _signed_in_admin():
    """An account that passes every check, with its session: the baseline of each refusal."""
    user_id, session_id = uuid.uuid4(), uuid.uuid4()
    insert_user(user_id, "admin")
    assign_platform_role(user_id)
    insert_session(user_id, session_id)
    return user_id, session_id


def test_i_sess_02_disabled_account_fails_at_the_next_request(clean_tables, authorizer):
    user_id, session_id = _signed_in_admin()
    authorizer.verify_permission(proxy_event(token=signed_token(user_id, session_id)), None)

    with ConnectionPoolManager().connection("postgres_main") as conn:
        conn.execute(
            text("UPDATE tenant_user SET status = 'DISABLED' WHERE id = CAST(:id AS UUID)"),
            {"id": str(user_id)},
        )

    with pytest.raises(AuthenticationError, match="Account status does not permit access"):
        authorizer.verify_permission(proxy_event(token=signed_token(user_id, session_id)), None)


def test_i_sess_02_revoked_session_fails_at_the_next_request(clean_tables, authorizer):
    user_id, session_id = _signed_in_admin()
    token = signed_token(user_id, session_id)
    authorizer.verify_permission(proxy_event(token=token), None)

    with ConnectionPoolManager().connection("postgres_main") as conn:
        conn.execute(
            text("UPDATE tenant_user_session SET revoked_at = NOW() WHERE id = CAST(:id AS UUID)"),
            {"id": str(session_id)},
        )

    with pytest.raises(AuthenticationError, match="Session revoked"):
        authorizer.verify_permission(proxy_event(token=token), None)


def test_i_sess_02_expired_session_is_refused(clean_tables, authorizer):
    user_id, session_id = uuid.uuid4(), uuid.uuid4()
    insert_user(user_id, "admin")
    insert_session(
        user_id,
        session_id,
        expires_at=datetime.now(timezone.utc) - timedelta(minutes=1),
    )

    with pytest.raises(AuthenticationError, match="Session expired"):
        authorizer.verify_permission(proxy_event(token=signed_token(user_id, session_id)), None)


def test_i_sess_02_deleted_session_is_refused(clean_tables, authorizer):
    user_id, session_id = uuid.uuid4(), uuid.uuid4()
    insert_user(user_id, "admin")
    insert_session(user_id, session_id, deleted=True)

    with pytest.raises(AuthenticationError, match="Session deleted"):
        authorizer.verify_permission(proxy_event(token=signed_token(user_id, session_id)), None)


def test_i_sess_02_session_that_does_not_exist_is_refused(clean_tables, authorizer):
    user_id = uuid.uuid4()
    insert_user(user_id, "admin")

    with pytest.raises(AuthenticationError, match="Session not found"):
        authorizer.verify_permission(
            proxy_event(token=signed_token(user_id, uuid.uuid4())), None
        )


def test_i_sess_02_deleted_account_is_refused(clean_tables, authorizer):
    user_id, session_id = uuid.uuid4(), uuid.uuid4()
    insert_user(user_id, "admin")
    insert_session(user_id, session_id)
    token = signed_token(user_id, session_id)

    with ConnectionPoolManager().connection("postgres_main") as conn:
        conn.execute(
            text("UPDATE tenant_user SET deleted_at = NOW() WHERE id = CAST(:id AS UUID)"),
            {"id": str(user_id)},
        )

    with pytest.raises(AuthenticationError, match="Account not found"):
        authorizer.verify_permission(proxy_event(token=token), None)
