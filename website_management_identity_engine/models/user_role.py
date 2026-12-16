# -*- coding: utf-8 -*-
"""用户-角色关联表 ``tenant_perm_user_role`` 数据访问层（PRD-12 §11.2.6）。"""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional

import pendulum
from silvaengine_connections import ConnectionPoolManager
from sqlalchemy import text

from .exceptions import generate_uuid

logger = logging.getLogger(__name__)

POOL = "postgres_main"

SQL_FIND_BY_ID = """
SELECT id, user_id, role_id, valid_from, valid_to, assigned_at, assigned_by, is_temporary
FROM tenant_perm_user_role
WHERE id = :id
"""

SQL_FIND_BY_USER = """
SELECT id, user_id, role_id, valid_from, valid_to, assigned_at, assigned_by, is_temporary
FROM tenant_perm_user_role
WHERE user_id = :user_id
  AND (valid_to IS NULL OR valid_to > NOW())
"""

SQL_FIND_BY_USER_ROLE = """
SELECT id FROM tenant_perm_user_role
WHERE user_id = :user_id AND role_id = :role_id
LIMIT 1
"""

SQL_EXTEND_VALID_TO = """
UPDATE tenant_perm_user_role
SET valid_to = :valid_to
WHERE id = :id
"""

SQL_INSERT = """
INSERT INTO tenant_perm_user_role (
    id, user_id, role_id, valid_from, valid_to, assigned_at, assigned_by, is_temporary
) VALUES (
    :id, :user_id, :role_id, :valid_from, :valid_to, :assigned_at, :assigned_by, :is_temporary
)
"""

SQL_DELETE = """
DELETE FROM tenant_perm_user_role
WHERE user_id = :user_id AND role_id = :role_id
"""


class UserRoleRepository:
    """对 ``tenant_perm_user_role`` 表进行 CRUD 操作。"""

    POOL = POOL

    @staticmethod
    def find_by_id(id: str) -> Optional[Dict[str, Any]]:
        with ConnectionPoolManager().connection(POOL) as conn:
            row = (
                conn.execute(text(SQL_FIND_BY_ID), {"id": id})
                .mappings()
                .first()
            )
        return dict(row) if row else None

    @staticmethod
    def find_by_user(user_id: str) -> List[Dict[str, Any]]:
        with ConnectionPoolManager().connection(POOL) as conn:
            rows = (
                conn.execute(
                    text(SQL_FIND_BY_USER), {"user_id": user_id}
                )
                .mappings()
                .all()
            )
        return [dict(r) for r in rows]

    @staticmethod
    def assign( user_id: str, role_id: str, **kwargs: Any
    ) -> Dict[str, Any]:
        with ConnectionPoolManager().connection(POOL) as conn:
            existing = (
                conn.execute(
                    text(SQL_FIND_BY_USER_ROLE),
                    {"user_id": user_id, "role_id": role_id},
                )
                .mappings()
                .first()
            )
        if existing:
            # P2-7：查重命中且调用方携带新 valid_to 时续期（复用既有行，
            # 避免唯一约束下重复插入报错，同时支持过期绑定重新激活）
            renew_valid_to = kwargs.get("valid_to")
            if renew_valid_to is not None:
                with ConnectionPoolManager().connection(POOL) as conn:
                    conn.execute(
                        text(SQL_EXTEND_VALID_TO),
                        {"id": str(existing["id"]), "valid_to": renew_valid_to},
                    )
            return UserRoleRepository.find_by_id(str(existing["id"]))

        now = pendulum.now("UTC")
        new_id = generate_uuid()
        params = {
            "id": new_id,
            "user_id": user_id,
            "role_id": role_id,
            "valid_from": kwargs.get("valid_from"),
            "valid_to": kwargs.get("valid_to"),
            "assigned_at": now,
            "assigned_by": kwargs.get("assigned_by"),
            "is_temporary": kwargs.get("is_temporary", False),
        }
        with ConnectionPoolManager().connection(POOL) as conn:
            conn.execute(text(SQL_INSERT), params)
        return UserRoleRepository.find_by_id(new_id)

    @staticmethod
    def revoke(user_id: str, role_id: str) -> bool:
        with ConnectionPoolManager().connection(POOL) as conn:
            conn.execute(
                text(SQL_DELETE),
                {"user_id": user_id, "role_id": role_id},
            )
        return True
