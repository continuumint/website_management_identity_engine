# -*- coding: utf-8 -*-
"""The eleven tables and the platform role seed, on real PostgreSQL."""
from __future__ import annotations

from silvaengine_connections import ConnectionPoolManager
from sqlalchemy import text

from website_management_identity_engine.utils.utils import (
    ALL_TABLES,
    PLATFORM_SUPER_ADMIN_CODE,
    initialize_tables,
)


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


def test_tenant_user_has_no_merchant_column(clean_tables):
    rows = _fetch(
        "SELECT column_name FROM information_schema.columns "
        "WHERE table_name = 'tenant_user' AND column_name LIKE '%merchant%'"
    )
    assert rows == []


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
