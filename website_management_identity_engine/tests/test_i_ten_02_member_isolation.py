# -*- coding: utf-8 -*-
"""I-TEN-02: the tenant admin of one tenant sees and manages only that tenant.

Two tenants with one admin each: each ``tenantMembers`` call lists only that
admin's tenant, the other tenant's members are refused, and the membership
mutations only accept the selected tenant. ``activeTenants`` and ``userTenants``
follow the same isolation, and every mutation writes one audit row that names
the operator.
"""
from __future__ import annotations

import uuid

from silvaengine_connections import ConnectionPoolManager
from sqlalchemy import text

from website_management_identity_engine.models.exceptions import (
    UserAccessDeniedError,
    UserNotFoundError,
    UserValidationFailedError,
)
from website_management_identity_engine.tests.conftest import (
    assign_platform_role,
    insert_membership,
    insert_tenant,
    insert_user,
    result_data,
    run_as,
)

ACTIVE_TENANTS = "query { activeTenants { items { id tenantName isPrimary } total } }"
TENANT_MEMBERS = (
    "query Members($tenantId: ID!) { tenantMembers(tenantId: $tenantId) "
    "{ items { id isPrimary status user { id username status } } total limit offset } }"
)
ADD_USER_TO_TENANT = (
    "mutation Add($userId: ID!, $tenantId: ID!, $key: ID!) { "
    "addUserToTenant(userId: $userId, tenantId: $tenantId, idempotencyKey: $key) "
    "{ id tenantId userId isPrimary status } }"
)
UPDATE_USER_TENANT_STATUS = (
    "mutation SetStatus($input: UserTenantStatusUpdateInput!, $key: ID!) { "
    "updateUserTenantStatus(input: $input, idempotencyKey: $key) "
    "{ id tenantId userId status } }"
)
REMOVE_USER_FROM_TENANT = (
    "mutation Remove($userId: ID!, $tenantId: ID!, $key: ID!) { "
    "removeUserFromTenant(userId: $userId, tenantId: $tenantId, idempotencyKey: $key) }"
)
USER_TENANTS = (
    "query UserTenants($userId: ID!) { userTenants(userId: $userId) "
    "{ items { id tenantId userId isPrimary status } total } }"
)
REGISTER_TENANT = (
    "mutation Register($partId: ID!, $name: String!, $key: ID!) { "
    "registerTenant(partId: $partId, tenantName: $name, idempotencyKey: $key) "
    "{ id tenantName } }"
)

NOT_A_MEMBER = "该成员关系不存在。"
ONLY_ACTIVE_OR_SUSPENDED = "成员状态只能是 ACTIVE 或 SUSPENDED。"


def _key() -> str:
    return str(uuid.uuid4())


def _message(result: dict) -> str:
    return result["errors"][0]["message"]


def _run(user_id: uuid.UUID, username: str, query: str, variables: dict, tenant_id=None) -> dict:
    return run_as(user_id, uuid.uuid4(), username, query, variables, tenant_id=tenant_id)


def _platform_admin(username: str = "root") -> uuid.UUID:
    user_id = uuid.uuid4()
    insert_user(user_id, username)
    assign_platform_role(user_id)
    return user_id


def _tenant_admin(tenant_id: uuid.UUID, username: str, *, primary: bool = False) -> uuid.UUID:
    user_id = uuid.uuid4()
    insert_user(user_id, username)
    insert_membership(user_id, tenant_id, is_primary=primary)
    return user_id


def _audit_rows(operator_id: uuid.UUID, operation_type: str, target_type: str) -> list[dict]:
    with ConnectionPoolManager().connection("postgres_main") as conn:
        rows = conn.execute(
            text(
                "SELECT operator_id, operation_type, target_type, target_id, content "
                "FROM audit_user_event WHERE operator_id = CAST(:id AS UUID) "
                "AND operation_type = :operation AND target_type = :target"
            ),
            {"id": str(operator_id), "operation": operation_type, "target": target_type},
        ).mappings().all()
    return [dict(row) for row in rows]


def _membership_count(tenant_id: uuid.UUID) -> int:
    with ConnectionPoolManager().connection("postgres_main") as conn:
        row = conn.execute(
            text(
                "SELECT count(*) AS n FROM tenant_user_tenant "
                "WHERE tenant_id = CAST(:tenant_id AS UUID)"
            ),
            {"tenant_id": str(tenant_id)},
        ).mappings().first()
    return int(row["n"])


def test_i_ten_02_two_tenants_one_admin_each_see_only_their_own_tenant(clean_tables):
    tenant_a, tenant_b = insert_tenant(name="Northwind"), insert_tenant(name="Southwind")
    admin_a = _tenant_admin(tenant_a, "admin.north", primary=True)
    admin_b = _tenant_admin(tenant_b, "admin.south", primary=True)
    member = uuid.uuid4()
    insert_user(member, "member.one")
    insert_membership(member, tenant_a)

    own = _run(admin_a, "admin.north", TENANT_MEMBERS, {"tenantId": str(tenant_a)}, tenant_id=str(tenant_a))
    foreign = _run(admin_a, "admin.north", TENANT_MEMBERS, {"tenantId": str(tenant_b)}, tenant_id=str(tenant_a))
    foreign_side = _run(admin_b, "admin.south", TENANT_MEMBERS, {"tenantId": str(tenant_a)}, tenant_id=str(tenant_b))

    own_page = own["data"]["tenantMembers"]
    assert own_page["total"] == 2
    assert [row["user"]["username"] for row in own_page["items"]] == ["admin.north", "member.one"]
    assert own_page["items"][0]["isPrimary"] is True
    assert own_page["items"][0]["status"] == "ACTIVE"

    for refused in (foreign, foreign_side):
        assert result_data(refused, "tenantMembers") is None
        assert _message(refused) == str(UserAccessDeniedError(action="tenantMembers"))


def test_i_ten_02_active_tenants_lists_the_callers_scope_only(clean_tables):
    tenant_a, tenant_b = insert_tenant(name="Northwind"), insert_tenant(name="Southwind")
    admin_a = _tenant_admin(tenant_a, "admin.north", primary=True)
    _tenant_admin(tenant_b, "admin.south", primary=True)

    own = _run(admin_a, "admin.north", ACTIVE_TENANTS, {}, tenant_id=str(tenant_a))
    assert own["data"]["activeTenants"]["total"] == 1
    assert own["data"]["activeTenants"]["items"] == [
        dict(id=str(tenant_a), tenantName="Northwind", isPrimary=True)
    ]

    platform_admin = _platform_admin()
    wide = _run(platform_admin, "root", ACTIVE_TENANTS, {})
    rows = wide["data"]["activeTenants"]
    assert rows["total"] == 2
    names = {row["tenantName"] for row in rows["items"]}
    assert names == {"Northwind", "Southwind"}
    assert all(row["isPrimary"] is False for row in rows["items"])


def test_i_ten_02_membership_mutations_accept_the_selected_tenant_only(clean_tables):
    tenant_a, tenant_b = insert_tenant(name="Northwind"), insert_tenant(name="Southwind")
    admin_a = _tenant_admin(tenant_a, "admin.north", primary=True)
    admin_b = _tenant_admin(tenant_b, "admin.south", primary=True)
    member = uuid.uuid4()
    insert_user(member, "member.new")

    added = _run(
        admin_a, "admin.north", ADD_USER_TO_TENANT,
        {"userId": str(member), "tenantId": str(tenant_a), "key": _key()},
        tenant_id=str(tenant_a),
    )
    row = added["data"]["addUserToTenant"]
    assert row["tenantId"] == str(tenant_a)
    assert row["userId"] == str(member)
    assert row["isPrimary"] is False
    assert row["status"] == "ACTIVE"

    replay = _run(
        admin_a, "admin.north", ADD_USER_TO_TENANT,
        {"userId": str(member), "tenantId": str(tenant_a), "key": _key()},
        tenant_id=str(tenant_a),
    )
    assert result_data(replay, "addUserToTenant") == row

    other_tenant = _run(
        admin_a, "admin.north", ADD_USER_TO_TENANT,
        {"userId": str(admin_b), "tenantId": str(tenant_b), "key": _key()},
        tenant_id=str(tenant_a),
    )
    assert result_data(other_tenant, "addUserToTenant") is None
    assert _message(other_tenant) == str(UserAccessDeniedError(action="AddUserToTenant"))
    assert _membership_count(tenant_b) == 1


def test_i_ten_02_suspend_reactivate_and_remove_only_in_the_selected_tenant(clean_tables):
    tenant_a, tenant_b = insert_tenant(name="Northwind"), insert_tenant(name="Southwind")
    admin_a = _tenant_admin(tenant_a, "admin.north", primary=True)
    _tenant_admin(tenant_b, "admin.south", primary=True)
    member = uuid.uuid4()
    insert_user(member, "member.two")
    insert_membership(member, tenant_a)
    insert_membership(member, tenant_b)

    suspended = _run(
        admin_a, "admin.north", UPDATE_USER_TENANT_STATUS,
        {
            "input": {"userId": str(member), "tenantId": str(tenant_a), "status": "SUSPENDED"},
            "key": _key(),
        },
        tenant_id=str(tenant_a),
    )
    assert suspended["data"]["updateUserTenantStatus"]["status"] == "SUSPENDED"

    reactivated = _run(
        admin_a, "admin.north", UPDATE_USER_TENANT_STATUS,
        {
            "input": {"userId": str(member), "tenantId": str(tenant_a), "status": "ACTIVE"},
            "key": _key(),
        },
        tenant_id=str(tenant_a),
    )
    assert reactivated["data"]["updateUserTenantStatus"]["status"] == "ACTIVE"

    pending = _run(
        admin_a, "admin.north", UPDATE_USER_TENANT_STATUS,
        {
            "input": {"userId": str(member), "tenantId": str(tenant_a), "status": "PENDING"},
            "key": _key(),
        },
        tenant_id=str(tenant_a),
    )
    assert result_data(pending, "updateUserTenantStatus") is None
    assert _message(pending) == str(UserValidationFailedError(message=ONLY_ACTIVE_OR_SUSPENDED))

    other_tenant = _run(
        admin_a, "admin.north", UPDATE_USER_TENANT_STATUS,
        {
            "input": {"userId": str(member), "tenantId": str(tenant_b), "status": "SUSPENDED"},
            "key": _key(),
        },
        tenant_id=str(tenant_a),
    )
    assert result_data(other_tenant, "updateUserTenantStatus") is None
    assert _message(other_tenant) == str(UserAccessDeniedError(action="UpdateUserTenantStatus"))

    removed = _run(
        admin_a, "admin.north", REMOVE_USER_FROM_TENANT,
        {"userId": str(member), "tenantId": str(tenant_a), "key": _key()},
        tenant_id=str(tenant_a),
    )
    assert removed["data"]["removeUserFromTenant"] is True
    assert _membership_count(tenant_a) == 1

    again = _run(
        admin_a, "admin.north", REMOVE_USER_FROM_TENANT,
        {"userId": str(member), "tenantId": str(tenant_a), "key": _key()},
        tenant_id=str(tenant_a),
    )
    assert result_data(again, "removeUserFromTenant") is None
    assert _message(again) == str(UserValidationFailedError(message=NOT_A_MEMBER))


def test_i_ten_02_user_tenants_of_another_admin_are_hidden(clean_tables):
    tenant_a, tenant_b = insert_tenant(name="Northwind"), insert_tenant(name="Southwind")
    admin_a = _tenant_admin(tenant_a, "admin.north", primary=True)
    admin_b = _tenant_admin(tenant_b, "admin.south", primary=True)

    own = _run(admin_a, "admin.north", USER_TENANTS, {"userId": str(admin_a)}, tenant_id=str(tenant_a))
    assert own["data"]["userTenants"]["total"] == 1
    assert own["data"]["userTenants"]["items"][0]["tenantId"] == str(tenant_a)

    hidden = _run(admin_a, "admin.north", USER_TENANTS, {"userId": str(admin_b)}, tenant_id=str(tenant_a))
    assert result_data(hidden, "userTenants") is None
    assert _message(hidden) == str(UserAccessDeniedError(action="userTenants"))

    platform_admin = _platform_admin()
    wide = _run(platform_admin, "root", USER_TENANTS, {"userId": str(admin_b)})
    assert wide["data"]["userTenants"]["items"][0]["tenantId"] == str(tenant_b)


def test_i_ten_02_unknown_account_or_unregistered_tenant_is_refused(clean_tables):
    tenant_a = insert_tenant(name="Northwind")
    platform_admin = _platform_admin()
    unknown = uuid.uuid4()

    unknown_user = _run(
        platform_admin, "root", ADD_USER_TO_TENANT,
        {"userId": str(unknown), "tenantId": str(tenant_a), "key": _key()},
    )
    assert result_data(unknown_user, "addUserToTenant") is None
    assert _message(unknown_user) == str(UserNotFoundError())

    unregistered_tenant = _run(
        platform_admin, "root", ADD_USER_TO_TENANT,
        {"userId": str(platform_admin), "tenantId": str(uuid.uuid4()), "key": _key()},
    )
    assert result_data(unregistered_tenant, "addUserToTenant") is None
    assert _message(unregistered_tenant).startswith("租户不存在或未开放: ")

    not_a_member = _run(
        platform_admin, "root", REMOVE_USER_FROM_TENANT,
        {"userId": str(platform_admin), "tenantId": str(tenant_a), "key": _key()},
    )
    assert result_data(not_a_member, "removeUserFromTenant") is None
    assert _message(not_a_member) == str(UserValidationFailedError(message=NOT_A_MEMBER))


def test_i_ten_02_each_mutation_writes_one_audit_row_naming_the_operator(clean_tables):
    tenant_id = insert_tenant(name="Northwind")
    platform_admin = _platform_admin()
    member = uuid.uuid4()
    insert_user(member, "member.three")

    registered = _run(
        platform_admin, "root", REGISTER_TENANT,
        {"partId": str(uuid.uuid4()), "name": "Second", "key": _key()},
    )
    assert registered["data"]["registerTenant"]["tenantName"] == "Second"

    added = _run(
        platform_admin, "root", ADD_USER_TO_TENANT,
        {"userId": str(member), "tenantId": str(tenant_id), "key": _key()},
    )
    membership_id = added["data"]["addUserToTenant"]["id"]
    suspended = _run(
        platform_admin, "root", UPDATE_USER_TENANT_STATUS,
        {
            "input": {"userId": str(member), "tenantId": str(tenant_id), "status": "SUSPENDED"},
            "key": _key(),
        },
    )
    suspended_id = suspended["data"]["updateUserTenantStatus"]["id"]
    _run(
        platform_admin, "root", REMOVE_USER_FROM_TENANT,
        {"userId": str(member), "tenantId": str(tenant_id), "key": _key()},
    )

    created_tenants = _audit_rows(platform_admin, "Create", "Tenant")
    assert len(created_tenants) == 1
    assert created_tenants[0]["content"] == "平台管理员注册租户 Second"

    created_memberships = _audit_rows(platform_admin, "Create", "UserTenantMembership")
    assert len(created_memberships) == 1
    assert str(created_memberships[0]["target_id"]) == membership_id
    assert "member.three" in created_memberships[0]["content"]

    updated_memberships = _audit_rows(platform_admin, "Update", "UserTenantMembership")
    assert len(updated_memberships) == 1
    assert str(updated_memberships[0]["target_id"]) == suspended_id

    deleted_memberships = _audit_rows(platform_admin, "Delete", "UserTenantMembership")
    assert len(deleted_memberships) == 1
    assert "member.three" in deleted_memberships[0]["content"]
