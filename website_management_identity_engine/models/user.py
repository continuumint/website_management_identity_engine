# -*- coding: utf-8 -*-
"""用户主表 ``tenant_user`` 数据访问层（PRD-08 §26.1）。

所有 SQL 语句为模块级常量，所有查询参数化。
数据域由 claims 过滤承担（R 系列），全局唯一性由 ``id``（UUID）承担。
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional

import pendulum
from silvaengine_connections import ConnectionPoolManager
from sqlalchemy import text

from ..models.exceptions import (
    UserIllegalTransitionError,
    UserNotFoundError,
)

logger = logging.getLogger(__name__)

POOL = "postgres_main"

# PRD-08 §5.3 / §5.9 的合法账户状态转换；update_status 用它把关。
VALID_TRANSITIONS: Dict[str, set] = {
    "PENDING": {"ACTIVE", "INACTIVE"},
    "ACTIVE": {
        "INACTIVE",
        "LOCKED",
        "DISABLED",
        "DEACTIVATED",
        "PASSWORD_EXPIRED",
    },
    "INACTIVE": {"ACTIVE", "DEACTIVATED"},
    "LOCKED": {"ACTIVE", "DISABLED"},
    "DISABLED": {"ACTIVE", "DEACTIVATED"},
    "DEACTIVATED": set(),  # 终态，不可转换
    "PASSWORD_EXPIRED": {"ACTIVE"},
}

# --- 模块级 SQL 常量 ---

SQL_FIND_BY_EMAIL = """
SELECT id FROM tenant_user
WHERE email = :email AND deleted_at IS NULL
LIMIT 1
"""

SQL_UPDATE_STATUS = """
UPDATE tenant_user SET
    status = :status,
    updated_at = :updated_at
WHERE id = :id AND deleted_at IS NULL
"""

SQL_UPDATE_LAST_LOGIN = """
UPDATE tenant_user SET
    last_login_at = :last_login_at,
    updated_at = :updated_at
WHERE id = :id AND deleted_at IS NULL
"""

SQL_FIND_BY_ID = """
SELECT id, username, display_name, password_hash, email, phone, status, security_level,
       department_id, job_title, mfa_enabled, last_login_at, email_verified,
       avatar_url, tenant_id,
       created_by, created_at, updated_at, deleted_at, is_deleted
FROM tenant_user
WHERE id = :id AND deleted_at IS NULL
"""

SQL_FIND_BY_IDS = """
SELECT id, username, display_name, password_hash, email, phone, status, security_level,
       department_id, job_title, mfa_enabled, last_login_at, email_verified,
       avatar_url, tenant_id,
       created_by, created_at, updated_at, deleted_at, is_deleted
FROM tenant_user
WHERE id = ANY(:ids) AND deleted_at IS NULL
"""


class UserRepository:
    """对 ``tenant_user`` 表进行读取操作。"""

    POOL = POOL

    @staticmethod
    def find_by_id(
        user_id: str,
    ) -> Optional[Dict[str, Any]]:
        """根据 ID 检索单个用户。"""
        with ConnectionPoolManager().connection(UserRepository.POOL) as conn:
            row = (
                conn.execute(
                    text(SQL_FIND_BY_ID),
                    {"id": user_id},
                )
                .mappings()
                .first()
            )
        return dict(row) if row else None

    @staticmethod
    def find_by_ids(
        user_ids: List[str],
    ) -> Dict[str, Dict[str, Any]]:
        """根据 ID 列表批量检索用户（单次 SQL，防 N+1）。"""
        if not user_ids:
            return {}
        with ConnectionPoolManager().connection(UserRepository.POOL) as conn:
            rows = (
                conn.execute(
                    text(SQL_FIND_BY_IDS),
                    {"ids": list(user_ids)},
                )
                .mappings()
                .all()
            )
        return {str(r.get("id")): dict(r) for r in rows}

    @staticmethod
    def find_by_email(email: str) -> Optional[str]:
        """登录用：返回未删除账户的 id；不存在时为 ``None``。"""
        if not email:
            return None
        with ConnectionPoolManager().connection(UserRepository.POOL) as conn:
            row = (
                conn.execute(text(SQL_FIND_BY_EMAIL), {"email": email})
                .mappings()
                .first()
            )
        return str(row["id"]) if row else None

    @staticmethod
    def update_status(user_id: str, new_status: str, updated_by: str) -> bool:
        """更新账户状态，按 PRD-08 §5.3 校验状态转换合法性。"""
        existing = UserRepository.find_by_id(user_id)
        if not existing:
            raise UserNotFoundError(user_id=user_id)

        current_status = existing.get("status")
        if current_status == new_status:
            return True

        allowed = VALID_TRANSITIONS.get(current_status, set())
        if new_status not in allowed:
            raise UserIllegalTransitionError(
                message=f"用户状态 {current_status} → {new_status} 非法转换。",
                current_status=current_status,
                new_status=new_status,
            )

        now = pendulum.now("UTC")
        with ConnectionPoolManager().connection(UserRepository.POOL) as conn:
            result = conn.execute(
                text(SQL_UPDATE_STATUS),
                {"id": user_id, "status": new_status, "updated_at": now},
            )
        return result.rowcount > 0

    @staticmethod
    def update_last_login(user_id: str) -> bool:
        """登录成功后写 ``last_login_at``。"""
        now = pendulum.now("UTC")
        with ConnectionPoolManager().connection(UserRepository.POOL) as conn:
            result = conn.execute(
                text(SQL_UPDATE_LAST_LOGIN),
                {"id": user_id, "last_login_at": now, "updated_at": now},
            )
        return result.rowcount > 0
