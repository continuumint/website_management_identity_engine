# -*- coding: utf-8 -*-
"""角色表 ``tenant_perm_role`` 数据访问层（PRD-12 §11.2.2）。

所有 SQL 语句为模块级常量，所有查询参数化。
时间字段使用 ``pendulum.now("UTC")``。
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional

import pendulum
from silvaengine_connections import ConnectionPoolManager
from sqlalchemy import text

from ..utils.utils import _dump_json, _to_pg_array
from .exceptions import PermValidationError, RoleAlreadyExistsError, generate_uuid

logger = logging.getLogger(__name__)

POOL = "postgres_main"

SQL_FIND_BY_ID = """
SELECT id, tenant_id, code, name, description, is_preset, assignable_user_scope,
       parent_role_ids, mutex_role_ids,
       data_scope, data_scope_expr, max_members, valid_from, valid_to,
       status, version, tags, priority, ext_info, remark,
       created_at, created_by, updated_at, updated_by
FROM tenant_perm_role
WHERE id = :id AND deleted_at IS NULL
"""

SQL_FIND_BY_CODE = """
SELECT id FROM tenant_perm_role
WHERE code = :code AND deleted_at IS NULL
LIMIT 1
"""

SQL_INSERT = """
INSERT INTO tenant_perm_role (
    id, tenant_id, code, name, description, is_preset, assignable_user_scope,
    parent_role_ids, mutex_role_ids, data_scope, data_scope_expr,
    max_members, valid_from, valid_to, status, version,
    tags, priority, ext_info, remark, created_by, created_at, updated_at
) VALUES (
    :id, CAST(:tenant_id AS UUID), :code, :name, :description, :is_preset,
    :assignable_user_scope,
    CAST(:parent_role_ids AS UUID[]), CAST(:mutex_role_ids AS UUID[]),
    :data_scope, CAST(:data_scope_expr AS JSONB),
    :max_members, :valid_from, :valid_to, :status, :version,
    CAST(:tags AS TEXT[]), :priority, CAST(:ext_info AS JSONB), :remark,
    :created_by, :created_at, :updated_at
)
"""


class RoleRepository:
    """对 ``tenant_perm_role`` 表进行读取与写入操作。"""

    POOL = POOL

    @staticmethod
    def find_by_id(role_id: str) -> Optional[Dict[str, Any]]:
        with ConnectionPoolManager().connection(POOL) as conn:
            row = (
                conn.execute(
                    text(SQL_FIND_BY_ID),
                    {"id": role_id},
                )
                .mappings()
                .first()
            )
        return dict(row) if row else None

    @staticmethod
    def find_by_code(code: str) -> Optional[Dict[str, Any]]:
        with ConnectionPoolManager().connection(POOL) as conn:
            row = (
                conn.execute(
                    text(SQL_FIND_BY_CODE),
                    {"code": code},
                )
                .mappings()
                .first()
            )
        return dict(row) if row else None

    @staticmethod
    def insert(data: Dict[str, Any]) -> Dict[str, Any]:
        code = (data.get("code") or "").strip()
        if not code:
            raise PermValidationError(message="角色 code 不能为空。")

        name = (data.get("name") or "").strip()
        if not name:
            raise PermValidationError(message="角色名称不能为空。")

        existing = RoleRepository.find_by_code(code)
        if existing:
            raise RoleAlreadyExistsError(code=code)

        parent_role_ids = data.get("parent_role_ids", [])
        mutex_role_ids = data.get("mutex_role_ids", [])

        now = pendulum.now("UTC")
        new_id = generate_uuid()

        params = {
            "id": new_id,
            "tenant_id": data.get("tenant_id"),
            "code": code,
            "name": name,
            "description": data.get("description"),
            "is_preset": data.get("is_preset", False),
            "assignable_user_scope": data.get("assignable_user_scope"),
            "parent_role_ids": _to_pg_array(parent_role_ids),
            "mutex_role_ids": _to_pg_array(mutex_role_ids),
            "data_scope": data.get("data_scope", "SELF"),
            "data_scope_expr": _dump_json(data.get("data_scope_expr")),
            "max_members": data.get("max_members", 0),
            "valid_from": data.get("valid_from"),
            "valid_to": data.get("valid_to"),
            "status": data.get("status", "DRAFT"),
            "version": 1,
            "tags": _to_pg_array(data.get("tags", [])) if data.get("tags") else "{}",
            "priority": data.get("priority", 50),
            "ext_info": _dump_json(data.get("ext_info", {}))
            if data.get("ext_info")
            else "{}",
            "remark": data.get("remark"),
            "created_by": data.get("created_by"),
            "created_at": now,
            "updated_at": now,
        }

        with ConnectionPoolManager().connection(POOL) as conn:
            conn.execute(text(SQL_INSERT), params)

        return RoleRepository.find_by_id(new_id)
