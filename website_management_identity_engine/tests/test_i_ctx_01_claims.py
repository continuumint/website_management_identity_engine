# -*- coding: utf-8 -*-
"""I-CTX-01: after the checks the claims equal the table of plan §7 step 7."""
from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

import pytest
from silvaengine_connections import ConnectionPoolManager
from sqlalchemy import text

from website_management_identity_engine.authorizer import PROOF_KEY, load_platform_roles
from website_management_identity_engine.tests.conftest import (
    assign_platform_role,
    checked_claims,
    insert_membership,
    insert_session,
    insert_tenant,
    insert_user,
    proxy_event,
    signed_token,
)


def test_i_ctx_01_platform_admin_without_a_membership_has_no_tenant(clean_tables, authorizer):
    user_id, session_id = uuid.uuid4(), uuid.uuid4()
    insert_user(user_id, "platform.admin")
    assign_platform_role(user_id)
    insert_session(user_id, session_id)

    result = authorizer.verify_permission(
        proxy_event(token=signed_token(user_id, session_id)), None
    )

    assert PROOF_KEY in result["requestContext"]["authorizer"]
    assert checked_claims(result) == {
        "user_id": str(user_id),
        "sub": str(user_id),
        "is_admin": True,
        "roles": [],
        "session_id": str(session_id),
        "username": "platform.admin",
    }


def test_i_ctx_01_platform_admin_with_a_selected_tenant_takes_the_tenant_admin_role(
    clean_tables, authorizer
):
    user_id, session_id, tenant_id = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
    insert_user(user_id, "platform.admin")
    assign_platform_role(user_id)
    insert_session(user_id, session_id)

    result = authorizer.verify_permission(
        proxy_event(token=signed_token(user_id, session_id), part_id=str(tenant_id)), None
    )

    claims = checked_claims(result)
    assert claims["is_admin"] is True
    assert claims["tenant_id"] == str(tenant_id)
    assert claims["roles"] == ["tenant_admin"]


def test_i_ctx_01_tenant_admin_with_a_primary_membership_gets_that_tenant(
    clean_tables, authorizer
):
    user_id, session_id, tenant_id = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
    other_tenant_id = uuid.uuid4()
    insert_tenant(tenant_id, "Primary")
    insert_tenant(other_tenant_id, "Other")
    insert_user(user_id, "tenant.admin")
    insert_session(user_id, session_id)
    insert_membership(user_id, tenant_id, is_primary=True)
    insert_membership(user_id, other_tenant_id)

    token = signed_token(user_id, session_id, "tenant.admin")
    without_header = authorizer.verify_permission(proxy_event(token=token), None)
    with_header = authorizer.verify_permission(
        proxy_event(token=token, part_id=str(other_tenant_id)), None
    )

    expected = {
        "user_id": str(user_id),
        "sub": str(user_id),
        "is_admin": False,
        "tenant_id": str(tenant_id),
        "roles": ["tenant_admin"],
        "session_id": str(session_id),
        "username": "tenant.admin",
    }
    assert checked_claims(without_header) == expected
    selected = checked_claims(with_header)
    assert selected["tenant_id"] == str(other_tenant_id)
    assert {k: v for k, v in selected.items() if k != "tenant_id"} == {
        k: v for k, v in expected.items() if k != "tenant_id"
    }


def test_i_ctx_01_tenant_admin_with_one_membership_and_no_primary_gets_it(
    clean_tables, authorizer
):
    user_id, session_id, tenant_id = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
    insert_tenant(tenant_id)
    insert_user(user_id, "tenant.admin")
    insert_session(user_id, session_id)
    insert_membership(user_id, tenant_id)

    claims = checked_claims(
        authorizer.verify_permission(proxy_event(token=signed_token(user_id, session_id)), None)
    )

    assert claims["tenant_id"] == str(tenant_id)
    assert claims["roles"] == ["tenant_admin"]


def test_i_ctx_01_only_a_valid_platform_role_assignment_makes_an_admin(clean_tables, authorizer):
    user_id, session_id = uuid.uuid4(), uuid.uuid4()
    insert_user(user_id, "platform.admin")
    insert_session(user_id, session_id)
    token = signed_token(user_id, session_id)
    with ConnectionPoolManager().connection("postgres_main") as conn:
        role_id = dict(
            conn.execute(
                text("SELECT id FROM tenant_perm_role WHERE code = 'platform:super_admin'")
            )
            .mappings()
            .first()
        )["id"]
        conn.execute(
            text(
                "INSERT INTO tenant_perm_user_role (user_id, role_id, valid_to) "
                "VALUES (CAST(:user_id AS UUID), CAST(:role_id AS UUID), :valid_to)"
            ),
            {
                "user_id": str(user_id),
                "role_id": str(role_id),
                "valid_to": datetime.now(timezone.utc) - timedelta(minutes=1),
            },
        )

    assert load_platform_roles(str(user_id)) == []
    claims = checked_claims(authorizer.verify_permission(proxy_event(token=token), None))
    assert claims["is_admin"] is False
    assert claims["roles"] == []
    assert "tenant_id" not in claims

    with ConnectionPoolManager().connection("postgres_main") as conn:
        conn.execute(
            text(
                "UPDATE tenant_perm_user_role SET valid_to = NULL "
                "WHERE user_id = CAST(:user_id AS UUID)"
            ),
            {"user_id": str(user_id)},
        )

    claims = checked_claims(authorizer.verify_permission(proxy_event(token=token), None))
    assert claims["is_admin"] is True


def test_i_ctx_01_assignment_that_has_not_started_makes_no_admin(clean_tables, authorizer):
    user_id, session_id = uuid.uuid4(), uuid.uuid4()
    insert_user(user_id, "platform.admin")
    insert_session(user_id, session_id)
    assign_platform_role(user_id, valid_from=datetime.now(timezone.utc) + timedelta(days=1))

    assert load_platform_roles(str(user_id)) == []
    claims = checked_claims(
        authorizer.verify_permission(proxy_event(token=signed_token(user_id, session_id)), None)
    )
    assert claims["is_admin"] is False
    assert claims["roles"] == []
