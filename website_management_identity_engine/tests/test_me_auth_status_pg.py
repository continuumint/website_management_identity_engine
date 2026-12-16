# -*- coding: utf-8 -*-
"""``me`` and ``authStatus`` through the real dispatch, on real PostgreSQL."""
from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

from website_management_identity_engine.queries.user_queries import resolve_me
from website_management_identity_engine.tests.conftest import (
    assign_platform_role,
    insert_membership,
    insert_session,
    insert_tenant,
    insert_user,
    proxy_event,
    signed_token,
)
from website_management_identity_engine.tests.conftest import run_graphql as graphql

ME_QUERY = "query { me { id username roles status } }"
AUTH_STATUS_QUERY = "query { authStatus { isValid expiresAt user { id username } } }"


def _checked_user(authorizer, user_id, session_id):
    """The checker's claims for one signed-in account, as the gateway hands them over."""
    result = authorizer.verify_permission(
        proxy_event(token=signed_token(user_id, session_id)), None
    )
    return result["requestContext"]["authorizer"]


def test_me_returns_the_account_and_its_role_codes(clean_tables, authorizer):
    user_id, session_id = uuid.uuid4(), uuid.uuid4()
    insert_user(user_id, "platform.admin")
    assign_platform_role(user_id)
    insert_session(user_id, session_id)
    user = _checked_user(authorizer, user_id, session_id)

    data = graphql(ME_QUERY, {"user": user})["data"]["me"]

    assert data == {
        "id": str(user_id),
        "username": "platform.admin",
        "roles": ["platform:super_admin"],
        "status": "ACTIVE",
    }


def test_me_roles_do_not_list_an_assignment_that_has_not_started(clean_tables, authorizer):
    user_id, session_id = uuid.uuid4(), uuid.uuid4()
    insert_user(user_id, "platform.admin")
    insert_session(user_id, session_id)
    assign_platform_role(user_id, valid_from=datetime.now(timezone.utc) + timedelta(days=1))
    user = _checked_user(authorizer, user_id, session_id)

    me = graphql("query { me { id roles } }", {"user": user})["data"]["me"]

    assert me == {"id": str(user_id), "roles": []}


def test_me_is_null_without_a_signed_in_user(clean_tables):
    data = graphql(ME_QUERY)["data"]

    assert data == {"me": None}


def test_me_ignores_an_operator_id_in_the_context(clean_tables):
    user_id = uuid.uuid4()
    insert_user(user_id, "named.by.operator")

    class ContextOnly:
        context = {"operator_id": str(user_id)}

    assert resolve_me(ContextOnly()) is None


def test_me_is_null_for_an_unknown_user_id(clean_tables):
    data = graphql(ME_QUERY, {"user_id": str(uuid.uuid4())})["data"]

    assert data == {"me": None}


def test_auth_status_for_a_signed_in_user(clean_tables, authorizer):
    user_id, session_id, tenant_id = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
    insert_tenant(tenant_id)
    insert_user(user_id, "tenant.admin")
    insert_session(user_id, session_id)
    insert_membership(user_id, tenant_id, is_primary=True)
    user = _checked_user(authorizer, user_id, session_id)

    data = graphql(AUTH_STATUS_QUERY, {"user": user})["data"]["authStatus"]

    assert data == {
        "isValid": True,
        "expiresAt": None,
        "user": {"id": str(user_id), "username": "tenant.admin"},
    }


def test_auth_status_for_an_anonymous_context(clean_tables):
    data = graphql(AUTH_STATUS_QUERY)["data"]["authStatus"]

    assert data == {"isValid": False, "expiresAt": None, "user": None}
