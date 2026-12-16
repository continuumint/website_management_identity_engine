# -*- coding: utf-8 -*-
"""I-ADM-01, the role half: only a platform admin reads, assigns and revokes the
platform role, and a platform admin cannot revoke it from their own account.

The classes ``PlatformRoleQueries`` and ``PlatformRoleMutations`` run through
a schema built in this file until the module schema exposes them.
"""
from __future__ import annotations

import uuid

import graphene
from silvaengine_connections import ConnectionPoolManager
from sqlalchemy import text

from website_management_identity_engine.authorizer import load_platform_roles
from website_management_identity_engine.mutations.perm_mutations import PlatformRoleMutations
from website_management_identity_engine.models.exceptions import (
    PermValidationError,
    UserAccessDeniedError,
    UserNotFoundError,
)
from website_management_identity_engine.queries.perm_queries import PlatformRoleQueries
from website_management_identity_engine.tests.conftest import (
    assign_platform_role,
    insert_membership,
    insert_tenant,
    insert_user,
)
from website_management_identity_engine.utils.utils import PLATFORM_SUPER_ADMIN_CODE


class _Query(PlatformRoleQueries, graphene.ObjectType):
    pass


class _Mutations(PlatformRoleMutations, graphene.ObjectType):
    pass


SCHEMA = graphene.Schema(query=_Query, mutation=_Mutations)

ROLES = """
query Roles($filter: RoleFilterInput, $first: Int, $after: String) {
  roles(filter: $filter, first: $first, after: $after) {
    totalCount
    edges { node { id code name status isPreset } cursor }
    pageInfo { hasNextPage hasPreviousPage startCursor endCursor }
  }
}
"""
USER_ROLES = "query UserRoles($userId: ID!) { userRoles(userId: $userId) }"
ASSIGN = """
mutation Assign($userId: ID!, $roleId: ID!, $key: ID!) {
  assignUserRole(userId: $userId, roleId: $roleId, idempotencyKey: $key) { id username roles }
}
"""
REVOKE = """
mutation Revoke($userId: ID!, $roleId: ID!, $key: ID!) {
  revokeUserRole(userId: $userId, roleId: $roleId, idempotencyKey: $key) { id username roles }
}
"""


def _tag() -> str:
    return uuid.uuid4().hex[:12]


def _platform_admin(username: str | None = None) -> uuid.UUID:
    user_id = uuid.uuid4()
    insert_user(user_id, username or f"root-{_tag()}", display_name="Root")
    assign_platform_role(user_id)
    return user_id


def _tenant_admin(tenant_id: uuid.UUID) -> uuid.UUID:
    user_id = uuid.uuid4()
    insert_user(user_id, f"tenant-admin-{_tag()}")
    insert_membership(user_id, tenant_id)
    return user_id


def _member() -> uuid.UUID:
    user_id = uuid.uuid4()
    insert_user(user_id, f"member-{_tag()}")
    return user_id


def _context(user_id: uuid.UUID | None, tenant_id: uuid.UUID | None = None) -> dict:
    context: dict = {"user_id": str(user_id), "username": "tester", "roles": []}
    if user_id is None:
        context.pop("user_id")
    if tenant_id is not None:
        context["tenant_id"] = str(tenant_id)
    return context


def _run(query: str, context: dict, variables: dict | None = None):
    result = SCHEMA.execute(query, context_value=context, variable_values=variables or {})
    assert result.errors is None or len(result.errors) == 1, result.errors
    return result


def _error(result) -> Exception:
    assert result.errors, "the request was expected to fail"
    return result.errors[0].original_error


def _platform_role_id() -> str:
    with ConnectionPoolManager().connection("postgres_main") as conn:
        row = conn.execute(
            text("SELECT id FROM tenant_perm_role WHERE code = :code"),
            {"code": PLATFORM_SUPER_ADMIN_CODE},
        ).mappings().first()
    assert row, "the seeded platform role is missing"
    return str(row["id"])


def _extra_role(code: str) -> str:
    with ConnectionPoolManager().connection("postgres_main") as conn:
        conn.execute(
            text(
                "INSERT INTO tenant_perm_role (code, name, status) VALUES (:code, :name, 'ACTIVE')"
            ),
            {"code": code, "name": code},
        )
        return str(
            conn.execute(
                text("SELECT id FROM tenant_perm_role WHERE code = :code"), {"code": code}
            ).mappings().first()["id"]
        )


def _assignment_count(user_id: uuid.UUID) -> int:
    with ConnectionPoolManager().connection("postgres_main") as conn:
        row = conn.execute(
            text("SELECT COUNT(*) AS n FROM tenant_perm_user_role WHERE user_id = CAST(:id AS UUID)"),
            {"id": str(user_id)},
        ).mappings().first()
    return int(row["n"])


def _audit_rows(operator_id: uuid.UUID) -> list[tuple]:
    """The operating rows of one operator; ``operator_id`` is the query filter."""
    with ConnectionPoolManager().connection("postgres_main") as conn:
        rows = conn.execute(
            text(
                "SELECT user_id, operation_type, target_type, target_id "
                "FROM audit_user_event WHERE operator_id = CAST(:id AS UUID) ORDER BY operated_at"
            ),
            {"id": str(operator_id)},
        ).mappings().all()
    return [
        (
            str(row["user_id"]),
            row["operation_type"],
            row["target_type"],
            str(row["target_id"]),
        )
        for row in rows
    ]


def test_i_adm_01_tenant_admin_and_anonymous_cannot_touch_platform_roles(clean_tables):
    tenant_id = insert_tenant()
    tenant_admin = _tenant_admin(tenant_id)
    member = _member()
    role_id = _platform_role_id()

    for context in (_context(tenant_admin, tenant_id), _context(None)):
        for query, variables in (
            (ROLES, {}),
            (USER_ROLES, {"userId": str(member)}),
            (ASSIGN, {"userId": str(member), "roleId": role_id, "key": str(uuid.uuid4())}),
            (REVOKE, {"userId": str(member), "roleId": role_id, "key": str(uuid.uuid4())}),
        ):
            error = _error(_run(query, context, variables))
            assert isinstance(error, UserAccessDeniedError), (query, type(error))
            assert str(error) == str(UserAccessDeniedError())

    assert _assignment_count(member) == 0
    assert load_platform_roles(str(tenant_admin)) == []


def test_i_adm_01_platform_admin_lists_and_assigns_the_platform_role(clean_tables):
    admin = _platform_admin()
    member = _member()
    role_id = _platform_role_id()

    listed = _run(ROLES, _context(admin)).data["roles"]
    assert listed["totalCount"] == 1
    [(edge)] = listed["edges"]
    assert edge["node"] == {
        "id": role_id,
        "code": PLATFORM_SUPER_ADMIN_CODE,
        "name": "Platform Super Admin",
        "status": "ACTIVE",
        "isPreset": True,
    }
    assert listed["pageInfo"]["hasNextPage"] is False

    assert _run(USER_ROLES, _context(admin), {"userId": str(member)}).data["userRoles"] == []

    assigned = _run(
        ASSIGN, _context(admin), {"userId": str(member), "roleId": role_id, "key": str(uuid.uuid4())}
    ).data["assignUserRole"]
    assert assigned["id"] == str(member)
    assert assigned["roles"] == [PLATFORM_SUPER_ADMIN_CODE]
    assert _run(USER_ROLES, _context(admin), {"userId": str(member)}).data["userRoles"] == [
        PLATFORM_SUPER_ADMIN_CODE
    ]
    assert [row["code"] for row in load_platform_roles(str(member))] == [PLATFORM_SUPER_ADMIN_CODE]

    # The new platform admin may read the role list and revoke, but not revoke from themselves.
    assert _run(ROLES, _context(member)).data["roles"]["totalCount"] == 1
    other = _platform_admin()
    self_error = _error(
        _run(
            REVOKE,
            _context(member),
            {"userId": str(member), "roleId": role_id, "key": str(uuid.uuid4())},
        )
    )
    assert isinstance(self_error, PermValidationError)
    assert [row["code"] for row in load_platform_roles(str(member))] == [PLATFORM_SUPER_ADMIN_CODE]

    revoked = _run(
        REVOKE, _context(other), {"userId": str(member), "roleId": role_id, "key": str(uuid.uuid4())}
    ).data["revokeUserRole"]
    assert revoked["id"] == str(member)
    assert revoked["roles"] == []
    assert _run(USER_ROLES, _context(other), {"userId": str(member)}).data["userRoles"] == []
    assert load_platform_roles(str(member)) == []
    assert _assignment_count(member) == 0


def test_i_adm_01_role_arguments_are_checked(clean_tables):
    admin = _platform_admin()
    member = _member()
    role_id = _platform_role_id()
    context = _context(admin)
    key = {"key": str(uuid.uuid4())}

    foreign_role = _extra_role(f"test:role:{_tag()}")
    missing_role = str(uuid.uuid4())
    missing_user = str(uuid.uuid4())

    for variables in (
        {**key, "userId": str(member), "roleId": foreign_role},
        {**key, "userId": str(member), "roleId": missing_role},
        {**key, "userId": str(member), "roleId": "not-a-uuid"},
        {**key, "userId": "not-a-uuid", "roleId": role_id},
    ):
        assert isinstance(_error(_run(ASSIGN, context, variables)), PermValidationError), variables
    assert isinstance(
        _error(_run(REVOKE, context, {**key, "userId": str(member), "roleId": foreign_role})),
        PermValidationError,
    )

    assert isinstance(
        _error(_run(ASSIGN, context, {**key, "userId": missing_user, "roleId": role_id})),
        UserNotFoundError,
    )
    assert isinstance(
        _error(_run(USER_ROLES, context, {"userId": missing_user})), UserNotFoundError
    )
    assert isinstance(
        _error(_run(USER_ROLES, context, {"userId": "not-a-uuid"})), PermValidationError
    )
    assert _assignment_count(member) == 0
    assert _audit_rows(admin) == []


def test_i_adm_01_roles_filter_and_pages(clean_tables):
    admin = _platform_admin()
    context = _context(admin)
    platform_id = _platform_role_id()
    _extra_role(f"test:role:{_tag()}")
    _extra_role(f"test:role:{_tag()}")

    assert _run(ROLES, context, {"filter": {"status": "ACTIVE"}}).data["roles"]["totalCount"] == 3
    assert _run(ROLES, context, {"filter": {"code": "super"}}).data["roles"]["totalCount"] == 1
    assert _run(ROLES, context, {"filter": {"code": "Super"}}).data["roles"]["totalCount"] == 1
    assert _run(ROLES, context, {"filter": {"name": "Admin"}}).data["roles"]["totalCount"] == 1
    assert _run(ROLES, context, {"filter": {"status": "DRAFT"}}).data["roles"] == {
        "totalCount": 0,
        "edges": [],
        "pageInfo": {
            "hasNextPage": False,
            "hasPreviousPage": False,
            "startCursor": None,
            "endCursor": None,
        },
    }

    first_page = _run(ROLES, context, {"first": 2}).data["roles"]
    assert [edge["node"]["id"] for edge in first_page["edges"]] != [platform_id]
    assert first_page["pageInfo"]["hasNextPage"] is True
    second_page = _run(
        ROLES, context, {"first": 2, "after": first_page["pageInfo"]["endCursor"]}
    ).data["roles"]
    assert [edge["node"]["id"] for edge in second_page["edges"]] == [platform_id]
    assert second_page["pageInfo"] == {
        "hasNextPage": False,
        "hasPreviousPage": True,
        "startCursor": "Mg==",
        "endCursor": "Mw==",
    }


def test_i_adm_01_role_mutations_write_one_audit_row_naming_the_operator(clean_tables):
    admin = _platform_admin()
    member = _member()
    role_id = _platform_role_id()
    context = _context(admin)

    variables = {"userId": str(member), "roleId": role_id, "key": str(uuid.uuid4())}
    assigned = _run(ASSIGN, context, variables).data["assignUserRole"]
    replayed = _run(ASSIGN, context, variables).data["assignUserRole"]
    assert replayed == assigned

    variables = {"userId": str(member), "roleId": role_id, "key": str(uuid.uuid4())}
    revoked = _run(REVOKE, context, variables).data["revokeUserRole"]
    assert _run(REVOKE, context, variables).data["revokeUserRole"] == revoked

    assert _assignment_count(member) == 0
    assert _audit_rows(admin) == [
        (str(member), "Create", "UserRole", str(member)),
        (str(member), "Delete", "UserRole", str(member)),
    ]
