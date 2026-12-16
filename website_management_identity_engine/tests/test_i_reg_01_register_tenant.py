# -*- coding: utf-8 -*-
"""I-REG-01: ``registerTenant`` on real PostgreSQL.

A replay with the same ``partId`` returns the same answer, a used ``partId``
with another name is refused, only the platform admin may register, and the
row becomes visible through ``activeTenants``.
"""
from __future__ import annotations

import uuid

from website_management_identity_engine.models.exceptions import (
    UserAccessDeniedError,
    UserValidationFailedError,
)
from website_management_identity_engine.tests.conftest import (
    assign_platform_role,
    insert_membership,
    insert_user,
    result_data,
    run_as,
)

REGISTER_TENANT = """
mutation Register($partId: ID!, $name: String!, $key: ID!) {
  registerTenant(partId: $partId, tenantName: $name, idempotencyKey: $key) {
    id tenantName status createdBy
  }
}
"""
ACTIVE_TENANTS = """
query { activeTenants(limit: 100, offset: 0) { items { id tenantName isPrimary } total } }
"""


def _key() -> str:
    return str(uuid.uuid4())


def _platform_admin() -> uuid.UUID:
    user_id = uuid.uuid4()
    insert_user(user_id, "root")
    assign_platform_role(user_id)
    return user_id


def test_i_reg_01_same_part_id_replays_the_same_row(clean_tables):
    platform_admin = _platform_admin()
    part_id = str(uuid.uuid4())
    variables = {"partId": part_id, "name": "Northwind", "key": _key()}
    first = run_as(platform_admin, uuid.uuid4(), "root", REGISTER_TENANT, variables)
    second = run_as(platform_admin, uuid.uuid4(), "root", REGISTER_TENANT, {**variables, "key": _key()})

    first_row = result_data(first, "registerTenant")
    assert first_row["id"] == part_id
    assert first_row["tenantName"] == "Northwind"
    assert first_row["status"] == "ACTIVE"
    assert first_row["createdBy"] == str(platform_admin)
    assert result_data(second, "registerTenant") == first_row


def test_i_reg_01_used_part_id_with_another_name_is_refused(clean_tables):
    platform_admin = _platform_admin()
    part_id = str(uuid.uuid4())
    first = run_as(
        platform_admin, uuid.uuid4(), "root", REGISTER_TENANT,
        {"partId": part_id, "name": "Northwind", "key": _key()},
    )
    assert result_data(first, "registerTenant")["id"] == part_id

    refused = run_as(
        platform_admin, uuid.uuid4(), "root", REGISTER_TENANT,
        {"partId": part_id, "name": "Southwind", "key": _key()},
    )

    assert result_data(refused, "registerTenant") is None
    assert _message(refused) == str(UserValidationFailedError(message="该租户 ID 已被其他租户使用。"))
    listing = run_as(
        platform_admin, uuid.uuid4(), "root", ACTIVE_TENANTS, {},
    )
    assert [row["tenantName"] for row in listing["data"]["activeTenants"]["items"]] == ["Northwind"]


def _message(result: dict) -> str:
    return result["errors"][0]["message"]


def test_i_reg_01_only_the_platform_admin_may_register(clean_tables):
    own_tenant_id = uuid.uuid4()
    tenant_admin = uuid.uuid4()
    insert_user(tenant_admin, "tenant.admin")
    insert_membership(tenant_admin, own_tenant_id)
    memberless = uuid.uuid4()
    insert_user(memberless, "memberless")
    tenant_admin_result = run_as(
        tenant_admin, uuid.uuid4(), "tenant.admin", REGISTER_TENANT,
        {"partId": str(uuid.uuid4()), "name": "Tenant side", "key": _key()},
        tenant_id=str(own_tenant_id),
    )
    memberless_result = run_as(
        memberless, uuid.uuid4(), "memberless", REGISTER_TENANT,
        {"partId": str(uuid.uuid4()), "name": "Memberless side", "key": _key()},
    )

    for refused in (tenant_admin_result, memberless_result):
        assert result_data(refused, "registerTenant") is None
        assert _message(refused) == str(UserAccessDeniedError(action="RegisterTenant"))


def test_i_reg_01_invalid_part_id_or_name_is_refused(clean_tables):
    platform_admin = _platform_admin()
    refusals = (
        ({"partId": "not-a-uuid", "name": "Bad id", "key": _key()}, "partId 必须是 UUID。"),
        ({"partId": str(uuid.uuid4()), "name": "   ", "key": _key()}, "租户名称不能为空。"),
        (
            {"partId": str(uuid.uuid4()), "name": "x" * 256, "key": _key()},
            "租户名称不能超过 255 个字符。",
        ),
    )
    for variables, text in refusals:
        refused = run_as(platform_admin, uuid.uuid4(), "root", REGISTER_TENANT, variables)
        assert result_data(refused, "registerTenant") is None
        assert _message(refused) == str(UserValidationFailedError(message=text))


def test_i_reg_01_registered_tenant_is_listed_with_the_memberships_flags(clean_tables):
    platform_admin = _platform_admin()
    tenant_id, other_tenant_id = uuid.uuid4(), uuid.uuid4()
    for tenant_uuid, name in ((tenant_id, "Northwind"), (other_tenant_id, "Southwind")):
        registered = run_as(
            platform_admin, uuid.uuid4(), "root", REGISTER_TENANT,
            {"partId": str(tenant_uuid), "name": name, "key": _key()},
        )
        assert result_data(registered, "registerTenant")["id"] == str(tenant_uuid)

    listing = run_as(platform_admin, uuid.uuid4(), "root", ACTIVE_TENANTS, {})

    rows = listing["data"]["activeTenants"]
    assert rows["total"] == 2
    assert [(row["id"], row["tenantName"], row["isPrimary"]) for row in rows["items"]] == [
        (str(tenant_id), "Northwind", False),
        (str(other_tenant_id), "Southwind", False),
    ]
