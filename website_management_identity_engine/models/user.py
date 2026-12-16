# -*- coding: utf-8 -*-
"""用户主表 ``tenant_user`` 数据访问层（PRD-08 §26.1）。

所有 SQL 语句为模块级常量，所有查询参数化。
数据域由 claims 过滤承担（R 系列），全局唯一性由 ``id``（UUID）承担。
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional

from silvaengine_connections import ConnectionPoolManager
from sqlalchemy import text

logger = logging.getLogger(__name__)

POOL = "postgres_main"

# --- 模块级 SQL 常量 ---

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
