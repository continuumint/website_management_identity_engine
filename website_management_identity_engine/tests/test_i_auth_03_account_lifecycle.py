# -*- coding: utf-8 -*-
"""I-AUTH-03: the account lifecycle on real PostgreSQL.

``changePassword`` stores a new Argon2id hash and keeps the old hash in
the password history; ``adminResetPassword`` sets a value the account
can sign in with; ``enableUser``, ``disableUser`` and ``unlockUser``
move the account between statuses; ``deleteUser`` soft-deletes the
account, ends every session row and drops the role assignments. A wrong
current password is refused, and a LOCKED account cannot change its
password until an administrator unlocks it.
"""
from __future__ import annotations

import uuid

from silvaengine_connections import ConnectionPoolManager
from sqlalchemy import text

from website_management_identity_engine.models.exceptions import (
    AuthLoginFailedError,
    AuthPasswordMismatchError,
    UserAccessDeniedError,
    UserAccountLockedError,
)
from website_management_identity_engine.tests.conftest import (
    assign_platform_role,
    insert_membership,
    insert_session,
    insert_tenant,
    insert_user_with_password,
    login_response,
    result_data,
    run_as,
)
from website_management_identity_engine.utils.security import verify_password

OLD_PASSWORD = "Old-Passw0rd!"
NEW_PASSWORD = "New-Passw0rd!2026"
TEST_PASSWORD = "Test-Passw0rd!"
UNIFORM_LOGIN_MESSAGE = str(AuthLoginFailedError())

CREATE_USER = """
mutation Create($input: UserAdminCreateInput!, $key: ID!) {
  createUser(input: $input, idempotencyKey: $key) { id username email status mfaEnabled createdBy }
}
"""
CHANGE_PASSWORD = """
mutation Change($input: ChangePasswordInput!, $key: ID!) {
  changePassword(input: $input, idempotencyKey: $key) { id status }
}
"""
ADMIN_RESET = """
mutation Reset($id: ID!, $newPassword: String!, $key: ID!) {
  adminResetPassword(id: $id, newPassword: $newPassword, idempotencyKey: $key) { id status }
}
"""
UPDATE_BY_ADMIN = """
mutation Update($id: ID!, $input: UserUpdateInput!, $key: ID!) {
  updateUserByAdmin(id: $id, input: $input, idempotencyKey: $key) { id status jobTitle }
}
"""
DELETE_USER = """
mutation Delete($id: ID!, $key: ID!) {
  deleteUser(id: $id, idempotencyKey: $key) { deletedId deletedAt success }
}
"""


def _status_mutation(operation: str) -> str:
    return (
        f"mutation {operation}($id: ID!, $key: ID!) "
        f"{{ {operation}(id: $id, idempotencyKey: $key) {{ id status }} }}"
    )


def _key() -> str:
    return str(uuid.uuid4())


def _platform_admin(username: str = "root") -> uuid.UUID:
    user_id = uuid.uuid4()
    insert_user_with_password(user_id, username, TEST_PASSWORD)
    assign_platform_role(user_id)
    return user_id


def _tenant_admin(tenant_id: uuid.UUID, username: str = "tenant-admin") -> uuid.UUID:
    user_id = uuid.uuid4()
    insert_user_with_password(user_id, username, TEST_PASSWORD)
    insert_membership(user_id, tenant_id)
    return user_id


def _run(user_id: uuid.UUID, username: str, query: str, variables: dict, tenant_id=None) -> dict:
    return run_as(user_id, uuid.uuid4(), username, query, variables, tenant_id=tenant_id)


def _account_row(user_id: uuid.UUID) -> dict:
    with ConnectionPoolManager().connection("postgres_main") as conn:
        row = conn.execute(
            text(
                "SELECT id, password_hash, status, deleted_at, is_deleted "
                "FROM tenant_user WHERE id = CAST(:id AS UUID)"
            ),
            {"id": str(user_id)},
        ).mappings().first()
    return dict(row)


def _unrevoked_sessions(user_id: uuid.UUID) -> int:
    with ConnectionPoolManager().connection("postgres_main") as conn:
        row = conn.execute(
            text(
                "SELECT COUNT(*) AS n FROM tenant_user_session "
                "WHERE user_id = CAST(:id AS UUID) AND revoked_at IS NULL"
            ),
            {"id": str(user_id)},
        ).mappings().first()
    return int(row["n"])


def _session_count(user_id: uuid.UUID) -> int:
    with ConnectionPoolManager().connection("postgres_main") as conn:
        row = conn.execute(
            text(
                "SELECT COUNT(*) AS n FROM tenant_user_session "
                "WHERE user_id = CAST(:id AS UUID)"
            ),
            {"id": str(user_id)},
        ).mappings().first()
    return int(row["n"])


def _role_assignment_count(user_id: uuid.UUID) -> int:
    with ConnectionPoolManager().connection("postgres_main") as conn:
        row = conn.execute(
            text(
                "SELECT COUNT(*) AS n FROM tenant_perm_user_role "
                "WHERE user_id = CAST(:id AS UUID)"
            ),
            {"id": str(user_id)},
        ).mappings().first()
    return int(row["n"])


def _history_hashes(user_id: uuid.UUID) -> list[str]:
    with ConnectionPoolManager().connection("postgres_main") as conn:
        rows = conn.execute(
            text(
                "SELECT password_hash FROM tenant_user_password_history "
                "WHERE user_id = CAST(:id AS UUID)"
            ),
            {"id": str(user_id)},
        ).mappings().all()
    return [row["password_hash"] for row in rows]


def _error_message(result: dict) -> str:
    return result["errors"][0]["message"]


def test_i_auth_03_change_password_updates_the_password_hash(clean_tables):
    user_id = uuid.uuid4()
    insert_user_with_password(user_id, "changer", OLD_PASSWORD)
    insert_session(user_id)

    result = _run(
        user_id,
        "changer",
        CHANGE_PASSWORD,
        {
            "input": {"currentPassword": OLD_PASSWORD, "newPassword": NEW_PASSWORD},
            "key": _key(),
        },
    )

    assert result_data(result, "changePassword")["id"] == str(user_id)
    row = _account_row(user_id)
    assert verify_password(NEW_PASSWORD, row["password_hash"])
    assert not verify_password(OLD_PASSWORD, row["password_hash"])
    # The hash that was replaced is kept so the reuse rule can see it.
    assert [verify_password(OLD_PASSWORD, h) for h in _history_hashes(user_id)] == [True]
    # Every session, the caller's included, ends; the caller signs in again.
    assert _unrevoked_sessions(user_id) == 0


def test_i_auth_03_change_password_with_a_wrong_current_password_fails(clean_tables):
    user_id = uuid.uuid4()
    insert_user_with_password(user_id, "wrong-old", OLD_PASSWORD)

    result = _run(
        user_id,
        "wrong-old",
        CHANGE_PASSWORD,
        {
            "input": {"currentPassword": "Not-The-0ld!", "newPassword": NEW_PASSWORD},
            "key": _key(),
        },
    )

    assert result_data(result, "changePassword") is None
    assert _error_message(result) == str(AuthPasswordMismatchError())
    row = _account_row(user_id)
    assert verify_password(OLD_PASSWORD, row["password_hash"])
    assert not verify_password(NEW_PASSWORD, row["password_hash"])
    assert _history_hashes(user_id) == []


def test_i_auth_03_locked_account_cannot_change_password_until_unlocked(clean_tables):
    user_id = uuid.uuid4()
    insert_user_with_password(user_id, "locked", OLD_PASSWORD, status="LOCKED")
    admin_id = _platform_admin()

    refused = _run(
        user_id,
        "locked",
        CHANGE_PASSWORD,
        {
            "input": {"currentPassword": OLD_PASSWORD, "newPassword": NEW_PASSWORD},
            "key": _key(),
        },
    )
    assert _error_message(refused) == str(UserAccountLockedError())
    assert verify_password(OLD_PASSWORD, _account_row(user_id)["password_hash"])

    unlocked = _run(admin_id, "root", _status_mutation("unlockUser"), {"id": str(user_id), "key": _key()})
    assert result_data(unlocked, "unlockUser")["status"] == "ACTIVE"

    changed = _run(
        user_id,
        "locked",
        CHANGE_PASSWORD,
        {
            "input": {"currentPassword": OLD_PASSWORD, "newPassword": NEW_PASSWORD},
            "key": _key(),
        },
    )
    assert result_data(changed, "changePassword")["status"] == "ACTIVE"
    assert verify_password(NEW_PASSWORD, _account_row(user_id)["password_hash"])


def test_i_auth_03_admin_reset_password_sets_a_known_value(clean_tables):
    admin_id = _platform_admin()
    created = _run(
        admin_id,
        "root",
        CREATE_USER,
        {
            "input": {
                "username": "member-one",
                "displayName": "Member One",
                "email": "member-one@example.test",
                "password": "Member-Passw0rd!",
            },
            "key": _key(),
        },
    )
    target_id = uuid.UUID(result_data(created, "createUser")["id"])
    assert result_data(created, "createUser")["status"] == "ACTIVE"
    assert result_data(created, "createUser")["createdBy"] == str(admin_id)
    assert result_data(login_response("member-one@example.test", "Member-Passw0rd!"), "login")
    insert_session(target_id)
    insert_session(target_id)

    reset = _run(
        admin_id,
        "root",
        ADMIN_RESET,
        {"id": str(target_id), "newPassword": NEW_PASSWORD, "key": _key()},
    )

    assert result_data(reset, "adminResetPassword")["id"] == str(target_id)
    assert _unrevoked_sessions(target_id) == 0
    old_refused = login_response("member-one@example.test", "Member-Passw0rd!")
    assert _error_message(old_refused) == UNIFORM_LOGIN_MESSAGE
    signed_in = login_response("member-one@example.test", NEW_PASSWORD)
    assert result_data(signed_in, "login")["authToken"]


def test_i_auth_03_disable_enable_and_unlock_change_the_status(clean_tables):
    admin_id = _platform_admin()
    target_id = uuid.uuid4()
    insert_user_with_password(target_id, "statuses", TEST_PASSWORD)
    insert_session(target_id)
    insert_session(target_id)

    disabled = _run(admin_id, "root", _status_mutation("disableUser"), {"id": str(target_id), "key": _key()})
    assert result_data(disabled, "disableUser")["status"] == "DISABLED"
    assert _account_row(target_id)["status"] == "DISABLED"
    assert _unrevoked_sessions(target_id) == 0
    assert _error_message(login_response("statuses@example.test", "Test-Passw0rd!")) == UNIFORM_LOGIN_MESSAGE

    unlocked_while_active = _run(
        admin_id, "root", _status_mutation("unlockUser"), {"id": str(target_id), "key": _key()}
    )
    assert unlocked_while_active["errors"]
    assert "非锁定状态不可解锁" in unlocked_while_active["errors"][0]["message"]
    assert _account_row(target_id)["status"] == "DISABLED"

    enabled = _run(admin_id, "root", _status_mutation("enableUser"), {"id": str(target_id), "key": _key()})
    assert result_data(enabled, "enableUser")["status"] == "ACTIVE"
    assert _account_row(target_id)["status"] == "ACTIVE"

    locked = _run(
        admin_id,
        "root",
        UPDATE_BY_ADMIN,
        {
            "id": str(target_id),
            "input": {"status": "LOCKED", "jobTitle": "Operator"},
            "key": _key(),
        },
    )
    assert result_data(locked, "updateUserByAdmin")["status"] == "LOCKED"
    assert result_data(locked, "updateUserByAdmin")["jobTitle"] == "Operator"

    unlocked = _run(admin_id, "root", _status_mutation("unlockUser"), {"id": str(target_id), "key": _key()})
    assert result_data(unlocked, "unlockUser")["status"] == "ACTIVE"
    assert _account_row(target_id)["status"] == "ACTIVE"
    assert login_response("statuses@example.test", "Test-Passw0rd!")["data"]["login"]["authToken"]


def test_i_auth_03_delete_user_soft_deletes_and_ends_every_session(clean_tables):
    admin_id = _platform_admin()
    tenant_id = insert_tenant()
    target_id = uuid.uuid4()
    insert_user_with_password(target_id, "doomed", TEST_PASSWORD)
    assign_platform_role(target_id)
    insert_membership(target_id, tenant_id)
    for _ in range(3):
        insert_session(target_id)

    result = _run(admin_id, "root", DELETE_USER, {"id": str(target_id), "key": _key()})

    payload = result_data(result, "deleteUser")
    assert payload["deletedId"] == str(target_id)
    assert payload["success"] is True
    assert payload["deletedAt"]
    row = _account_row(target_id)
    assert row["deleted_at"] is not None
    assert row["is_deleted"] is True
    assert row["status"] == "DEACTIVATED"
    assert _session_count(target_id) == 3
    assert _unrevoked_sessions(target_id) == 0
    assert _role_assignment_count(target_id) == 0
    assert _error_message(login_response("doomed@example.test", "Test-Passw0rd!")) == UNIFORM_LOGIN_MESSAGE

    with ConnectionPoolManager().connection("postgres_main") as conn:
        audit = conn.execute(
            text(
                "SELECT target_id, target_type, operation_type, operator_id FROM audit_user_event "
                "WHERE operator_id = CAST(:operator AS UUID)"
            ),
            {"operator": str(admin_id)},
        ).mappings().all()
    assert [(str(row["target_id"]), row["operation_type"]) for row in audit] == [
        (str(target_id), "Delete")
    ]
    assert str(audit[0]["operator_id"]) == str(admin_id)


def test_i_auth_03_tenant_admin_cannot_disable_a_platform_admin(clean_tables):
    tenant_id = insert_tenant()
    admin_id = _tenant_admin(tenant_id)
    platform_admin_id = _platform_admin()

    result = _run(
        admin_id,
        "tenant-admin",
        _status_mutation("disableUser"),
        {"id": str(platform_admin_id), "key": _key()},
        tenant_id=str(tenant_id),
    )

    assert result_data(result, "disableUser") is None
    assert _error_message(result) == str(UserAccessDeniedError())
    assert _account_row(platform_admin_id)["status"] == "ACTIVE"


def test_i_auth_03_create_user_by_a_tenant_admin_joins_that_tenant(clean_tables):
    tenant_id = insert_tenant()
    admin_id = _tenant_admin(tenant_id)

    result = _run(
        admin_id,
        "tenant-admin",
        CREATE_USER,
        {
            "input": {
                "username": "joined",
                "displayName": "Joined",
                "email": "joined@example.test",
                "password": "Joined-Passw0rd!",
            },
            "key": _key(),
        },
        tenant_id=str(tenant_id),
    )

    created_id = uuid.UUID(result_data(result, "createUser")["id"])
    with ConnectionPoolManager().connection("postgres_main") as conn:
        rows = conn.execute(
            text(
                "SELECT tenant_id, status, added_by FROM tenant_user_tenant "
                "WHERE user_id = CAST(:id AS UUID)"
            ),
            {"id": str(created_id)},
        ).mappings().all()
    assert [(str(row["tenant_id"]), row["status"], str(row["added_by"])) for row in rows] == [
        (str(tenant_id), "ACTIVE", str(admin_id))
    ]

    named_tenant = _run(
        admin_id,
        "tenant-admin",
        CREATE_USER,
        {
            "input": {
                "username": "named",
                "displayName": "Named",
                "email": "named@example.test",
                "password": "Named-Passw0rd!",
                "tenantId": str(uuid.uuid4()),
            },
            "key": _key(),
        },
        tenant_id=str(tenant_id),
    )
    assert result_data(named_tenant, "createUser") is None
    assert "不得指定租户" in _error_message(named_tenant)
