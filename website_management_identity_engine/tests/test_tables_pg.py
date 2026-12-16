# -*- coding: utf-8 -*-
"""The eleven tables and the platform role seed, on real PostgreSQL."""
from __future__ import annotations

import threading
import uuid

from silvaengine_connections import ConnectionPoolManager
from sqlalchemy import text

from website_management_identity_engine.models.role import RoleRepository
from website_management_identity_engine.tests.conftest import truncate_allowed
from website_management_identity_engine.utils import utils as utils_module
from website_management_identity_engine.utils.utils import (
    ALL_TABLES,
    PLATFORM_SUPER_ADMIN_CODE,
    initialize_tables,
    seed_platform_role,
)

# Every column of each table of plan §5, as ``utils/utils.py`` creates it.
COLUMNS = {
    "tenant_user": {
        "id", "tenant_id", "username", "display_name", "password_hash", "password_salt",
        "password_algo", "password_changed_at", "email", "phone", "status", "security_level",
        "department_id", "job_title", "mfa_enabled", "email_verified", "avatar_url",
        "last_login_at", "created_at", "updated_at", "deleted_at", "is_deleted", "created_by",
        "updated_by",
    },
    "tenant_user_session": {
        "id", "tenant_id", "user_id", "refresh_token_hash", "device_fingerprint", "device_name",
        "ip_address", "user_agent", "is_remember_me", "expires_at", "revoked_at", "created_at",
        "updated_at", "deleted_at", "is_deleted",
    },
    "tenant_user_mfa": {
        "id", "tenant_id", "user_id", "type", "name", "secret", "backup_codes", "enabled",
        "last_used_at", "fail_count", "locked_until", "created_at", "updated_at", "deleted_at",
        "is_deleted",
    },
    "tenant_user_login_attempt": {
        "id", "tenant_id", "user_id", "account", "status", "ip_address", "user_agent",
        "fail_count", "created_at",
    },
    "tenant_user_password_history": {"id", "tenant_id", "user_id", "password_hash", "created_at"},
    "tenant_user_tenant": {
        "id", "tenant_id", "user_id", "is_primary", "status", "added_by", "joined_at",
        "updated_at", "updated_by",
    },
    "tenant_idempotency_record": {
        "idempotency_scope", "idempotency_key", "mutation_name", "result_payload", "created_at",
    },
    "audit_user_event": {
        "event_id", "tenant_id", "user_id", "operator_id", "operator_name", "operation_type",
        "target_type", "target_id", "content", "before_data", "after_data", "ip_address",
        "user_agent", "operated_at", "prev_hash", "current_hash",
    },
    "tenant_perm_role": {
        "id", "tenant_id", "code", "name", "description", "is_preset", "assignable_user_scope",
        "parent_role_ids", "mutex_role_ids", "data_scope", "data_scope_expr", "max_members",
        "valid_from", "valid_to", "status", "version", "tags", "priority", "ext_info", "remark",
        "created_at", "created_by", "updated_at", "updated_by", "deleted_at", "is_deleted",
    },
    "tenant_perm_user_role": {
        "id", "tenant_id", "user_id", "role_id", "valid_from", "valid_to", "assigned_at",
        "assigned_by", "is_temporary",
    },
    "tenant_tenant": {
        "id", "tenant_name", "status", "created_by", "created_at", "updated_at", "deleted_at",
    },
}


def _fetch(sql: str, params: dict | None = None) -> list[dict]:
    with ConnectionPoolManager().connection("postgres_main") as conn:
        rows = conn.execute(text(sql), params or {}).mappings().all()
    return [{key: str(value) for key, value in dict(row).items()} for row in rows]


def test_eleven_tables_exist(clean_tables):
    rows = _fetch(
        "SELECT table_name FROM information_schema.tables "
        "WHERE table_schema = 'public' AND table_name = ANY(:names)",
        {"names": list(ALL_TABLES)},
    )
    assert {row["table_name"] for row in rows} == set(ALL_TABLES)
    assert len(ALL_TABLES) == 11


def test_each_table_has_exactly_the_columns_of_the_definitions(clean_tables):
    assert set(COLUMNS) == set(ALL_TABLES)
    for table, columns in COLUMNS.items():
        rows = _fetch(
            "SELECT column_name FROM information_schema.columns "
            "WHERE table_schema = 'public' AND table_name = :table",
            {"table": table},
        )
        assert {row["column_name"] for row in rows} == columns, table


def test_tenant_user_has_no_merchant_column(clean_tables):
    rows = _fetch(
        "SELECT column_name FROM information_schema.columns "
        "WHERE table_name = 'tenant_user' AND column_name LIKE '%merchant%'"
    )
    assert rows == []


def test_initialize_tables_creates_the_unique_indexes_without_alter_statements(clean_tables, monkeypatch):
    with ConnectionPoolManager().connection("postgres_main") as conn:
        conn.execute(text("DROP INDEX IF EXISTS uq_tenant_user_email_active, uq_tenant_user_username_active"))
    sent: list[str] = []
    execute_batch = utils_module._execute_batch

    def recording(conn, statements) -> None:
        sent.extend(statements)
        execute_batch(conn, statements)

    monkeypatch.setattr(utils_module, "_execute_batch", recording)

    initialize_tables()

    assert any("uq_tenant_user_email_active" in statement for statement in sent)
    assert any("uq_tenant_user_username_active" in statement for statement in sent)
    assert not any(statement.lstrip().upper().startswith("ALTER TABLE") for statement in sent)
    rows = _fetch(
        "SELECT indexname FROM pg_indexes WHERE indexname = ANY(:names)",
        {"names": ["uq_tenant_user_email_active", "uq_tenant_user_username_active"]},
    )
    assert {row["indexname"] for row in rows} == {
        "uq_tenant_user_email_active",
        "uq_tenant_user_username_active",
    }


def test_seed_row_has_the_reference_values(clean_tables):
    rows = _fetch(
        "SELECT id, tenant_id, code, name, description, is_preset, data_scope, "
        "status, assignable_user_scope, parent_role_ids, mutex_role_ids, "
        "max_members, version, priority, deleted_at "
        "FROM tenant_perm_role WHERE code = :code",
        {"code": PLATFORM_SUPER_ADMIN_CODE},
    )
    assert len(rows) == 1
    row = rows[0]
    assert row["tenant_id"] == "None"
    assert row["code"] == "platform:super_admin"
    assert row["name"] == "Platform Super Admin"
    assert row["description"] == "平台超级管理员（系统预设，冷启动自动初始化）"
    assert row["is_preset"] == "True"
    assert row["data_scope"] == "ALL"
    assert row["status"] == "ACTIVE"
    assert row["assignable_user_scope"] == "PLATFORM"
    assert row["parent_role_ids"] == "[]"
    assert row["mutex_role_ids"] == "[]"
    assert row["max_members"] == "0"
    assert row["version"] == "1"
    assert row["priority"] == "50"
    assert row["deleted_at"] == "None"


def test_second_initialize_changes_nothing(clean_tables):
    before = _fetch("SELECT * FROM tenant_perm_role ORDER BY code")
    initialize_tables()
    after = _fetch("SELECT * FROM tenant_perm_role ORDER BY code")
    assert before == after
    assert len(after) == 1
    assert after[0]["code"] == PLATFORM_SUPER_ADMIN_CODE


def test_seed_makes_a_soft_deleted_or_disabled_row_usable_again(clean_tables):
    role_id = uuid.uuid4()
    with ConnectionPoolManager().connection("postgres_main") as conn:
        conn.execute(
            text(
                "UPDATE tenant_perm_role SET id = CAST(:id AS UUID), tenant_id = CAST(:tenant_id AS UUID), "
                "status = 'DISABLED', deleted_at = NOW() WHERE code = :code"
            ),
            {"id": str(role_id), "tenant_id": str(uuid.uuid4()), "code": PLATFORM_SUPER_ADMIN_CODE},
        )

    seed_platform_role()

    rows = _fetch(
        "SELECT id, tenant_id, status, deleted_at, is_deleted FROM tenant_perm_role WHERE code = :code",
        {"code": PLATFORM_SUPER_ADMIN_CODE},
    )
    assert len(rows) == 1
    assert rows[0] == {
        "id": str(role_id),
        "tenant_id": "None",
        "status": "ACTIVE",
        "deleted_at": "None",
        "is_deleted": "False",
    }


def test_seed_from_two_processes_at_once_leaves_one_usable_row(clean_tables):
    with ConnectionPoolManager().connection("postgres_main") as conn:
        conn.execute(text("DELETE FROM tenant_perm_role"))
    start = threading.Barrier(4)
    failures: list[BaseException] = []

    def seed() -> None:
        try:
            start.wait(timeout=10)
            seed_platform_role()
        except BaseException as error:  # noqa: BLE001 — reported to the test
            failures.append(error)

    threads = [threading.Thread(target=seed) for _ in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=30)

    assert failures == []
    rows = _fetch(
        "SELECT code, tenant_id, status, deleted_at FROM tenant_perm_role WHERE code = :code",
        {"code": PLATFORM_SUPER_ADMIN_CODE},
    )
    assert rows == [
        {"code": PLATFORM_SUPER_ADMIN_CODE, "tenant_id": "None", "status": "ACTIVE", "deleted_at": "None"}
    ]


def test_role_insert_binds_lists_for_the_array_columns(clean_tables):
    parent_role_ids = [str(uuid.uuid4()), str(uuid.uuid4())]
    code = f"test:{uuid.uuid4().hex[:8]}"

    row = RoleRepository.insert(
        {
            "code": code,
            "name": "List role",
            "parent_role_ids": parent_role_ids,
            "mutex_role_ids": [str(uuid.uuid4())],
            "tags": ["a", "b"],
        }
    )

    assert sorted(str(value) for value in row["parent_role_ids"]) == sorted(parent_role_ids)
    assert len(row["mutex_role_ids"]) == 1
    assert row["tags"] == ["a", "b"]
    assert not hasattr(utils_module, "_to_pg_array")


def test_tables_are_emptied_only_in_the_named_database():
    assert truncate_allowed("wmi", None)
    assert truncate_allowed("wmi", "other")
    assert truncate_allowed("other", "other")
    assert not truncate_allowed("other", None)
    assert not truncate_allowed("other", "third")
    assert not truncate_allowed("", "")
