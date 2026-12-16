# -*- coding: utf-8 -*-
"""I-TEN-01: a tenant admin cannot enter another tenant; an account without a
membership or a platform role sees no tenant and may not name one."""
from __future__ import annotations

import uuid

import pytest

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

ME = "query { me { id } }"


def test_i_ten_01_tenant_admin_sending_the_part_id_of_another_tenant_is_refused(
    clean_tables, authorizer
):
    own_tenant_id, other_tenant_id = uuid.uuid4(), uuid.uuid4()
    insert_tenant(own_tenant_id, "Own")
    insert_tenant(other_tenant_id, "Other")
    user_id, session_id = uuid.uuid4(), uuid.uuid4()
    insert_user(user_id, "tenant.admin")
    insert_session(user_id, session_id)
    insert_membership(user_id, own_tenant_id, is_primary=True)

    with pytest.raises(PermissionError, match="may not enter this tenant") as refused:
        authorizer.verify_permission(
            proxy_event(
                token=signed_token(user_id, session_id), part_id=str(other_tenant_id), query=ME
            ),
            None,
        )

    assert type(refused.value) is PermissionError


def test_i_ten_01_account_without_membership_or_platform_role_sees_no_tenant(
    clean_tables, authorizer
):
    user_id, session_id, tenant_id = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
    insert_tenant(tenant_id)
    insert_user(user_id, "memberless")
    insert_session(user_id, session_id)
    token = signed_token(user_id, session_id)

    claims = checked_claims(
        authorizer.verify_permission(proxy_event(token=token, query=ME), None)
    )

    assert claims == {
        "user_id": str(user_id),
        "sub": str(user_id),
        "is_admin": False,
        "roles": [],
        "session_id": str(session_id),
        "username": "memberless",
    }
    with pytest.raises(PermissionError, match="may not enter this tenant"):
        authorizer.verify_permission(
            proxy_event(token=token, part_id=str(tenant_id), query=ME), None
        )


def test_i_ten_01_part_id_that_is_not_a_uuid_is_refused(clean_tables, authorizer):
    tenant_id = uuid.uuid4()
    insert_tenant(tenant_id)
    tenant_admin, tenant_session = uuid.uuid4(), uuid.uuid4()
    insert_user(tenant_admin, "tenant.admin")
    insert_session(tenant_admin, tenant_session)
    insert_membership(tenant_admin, tenant_id, is_primary=True)
    platform_admin, platform_session = uuid.uuid4(), uuid.uuid4()
    insert_user(platform_admin, "platform.admin")
    assign_platform_role(platform_admin)
    insert_session(platform_admin, platform_session)

    for user_id, session_id in ((tenant_admin, tenant_session), (platform_admin, platform_session)):
        with pytest.raises(PermissionError, match="tenant UUID"):
            authorizer.verify_permission(
                proxy_event(
                    token=signed_token(user_id, session_id), part_id="not-a-uuid", query=ME
                ),
                None,
            )


def test_i_ten_01_platform_admin_may_send_an_unregistered_part_id(clean_tables, authorizer):
    user_id, session_id, unregistered_tenant_id = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
    insert_user(user_id, "platform.admin")
    assign_platform_role(user_id)
    insert_session(user_id, session_id)

    result = authorizer.verify_permission(
        proxy_event(token=signed_token(user_id, session_id), part_id=str(unregistered_tenant_id)),
        None,
    )

    assert result["requestContext"]["authorizer"]["tenant_id"] == str(unregistered_tenant_id)


def test_i_ten_01_suspended_membership_or_inactive_tenant_is_not_usable(clean_tables, authorizer):
    suspended_tenant_id, inactive_tenant_id = uuid.uuid4(), uuid.uuid4()
    insert_tenant(suspended_tenant_id, "Suspended membership")
    insert_tenant(inactive_tenant_id, "Inactive tenant", status="INACTIVE")
    user_id, session_id = uuid.uuid4(), uuid.uuid4()
    insert_user(user_id, "tenant.admin")
    insert_session(user_id, session_id)
    insert_membership(user_id, suspended_tenant_id, status="SUSPENDED", is_primary=True)
    insert_membership(user_id, inactive_tenant_id)
    token = signed_token(user_id, session_id)

    claims = checked_claims(authorizer.verify_permission(proxy_event(token=token, query=ME), None))
    assert "tenant_id" not in claims
    assert claims["roles"] == []

    for tenant_id in (suspended_tenant_id, inactive_tenant_id):
        with pytest.raises(PermissionError, match="may not enter this tenant"):
            authorizer.verify_permission(
                proxy_event(token=token, part_id=str(tenant_id), query=ME), None
            )
