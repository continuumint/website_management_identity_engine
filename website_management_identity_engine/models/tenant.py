# -*- coding: utf-8 -*-
"""Tenant registry (``tenant_tenant``) and membership (``tenant_user_tenant``).

The reference left tenant records to another module and the membership SQL to
the model of its dropped team feature; plan §4.3 moves both in here. The
registry row's ``id`` is the gateway partition the workbench sends as
``Part-Id``. A membership row
with status ACTIVE means the account is a tenant admin of that tenant (plan
§5); ``status=ACTIVE`` on a live registry row is what the token checker
requires before a caller may enter the partition.

Module-level SQL constants, all parameters bound, ``pendulum.now("UTC")``
timestamps, ``POOL = postgres_main`` — the conventions of ``models/user.py``.
"""
from __future__ import annotations

from typing import Any, Dict, Optional

import pendulum
from silvaengine_connections import ConnectionPoolManager
from sqlalchemy import text

from .exceptions import UserValidationFailedError

POOL = "postgres_main"

SQL_TENANT_INSERT = """
INSERT INTO tenant_tenant (id, tenant_name, status, created_by, created_at, updated_at)
VALUES (CAST(:id AS UUID), :tenant_name, 'ACTIVE', CAST(:created_by AS UUID), :now, :now)
ON CONFLICT (id) DO NOTHING
RETURNING id, tenant_name, status, created_by, created_at, updated_at, deleted_at
"""

SQL_TENANT_FIND_BY_ID = """
SELECT id, tenant_name, status, created_by, created_at, updated_at, deleted_at
FROM tenant_tenant
WHERE id = CAST(:id AS UUID)
"""

# The checker of the token only enters a registered, ACTIVE, live tenant, so the
# registry listings are limited the same way.
SQL_REGISTERED_TENANTS = """
SELECT t.id, t.tenant_name, COALESCE(m.is_primary, FALSE) AS is_primary
FROM tenant_tenant t
LEFT JOIN tenant_user_tenant m
    ON m.tenant_id = t.id
   AND m.user_id = CAST(:user_id AS UUID)
   AND m.status = 'ACTIVE'
WHERE t.deleted_at IS NULL AND t.status = 'ACTIVE'
ORDER BY COALESCE(m.is_primary, FALSE) DESC, t.tenant_name
LIMIT :limit OFFSET :offset
"""

SQL_REGISTERED_TENANTS_COUNT = """
SELECT count(*) AS total
FROM tenant_tenant
WHERE deleted_at IS NULL AND status = 'ACTIVE'
"""

SQL_ACTIVE_MEMBERSHIP_TENANTS = """
SELECT t.id, t.tenant_name, m.is_primary
FROM tenant_user_tenant m
JOIN tenant_tenant t
    ON t.id = m.tenant_id AND t.deleted_at IS NULL AND t.status = 'ACTIVE'
WHERE m.user_id = CAST(:user_id AS UUID) AND m.status = 'ACTIVE'
ORDER BY m.is_primary DESC, t.tenant_name
LIMIT :limit OFFSET :offset
"""

SQL_ACTIVE_MEMBERSHIP_TENANTS_COUNT = """
SELECT count(*) AS total
FROM tenant_user_tenant m
JOIN tenant_tenant t
    ON t.id = m.tenant_id AND t.deleted_at IS NULL AND t.status = 'ACTIVE'
WHERE m.user_id = CAST(:user_id AS UUID) AND m.status = 'ACTIVE'
"""

SQL_MEMBERSHIP_UPSERT = """
INSERT INTO tenant_user_tenant (
    tenant_id, user_id, is_primary, status, added_by, joined_at, updated_at, updated_by
) VALUES (
    CAST(:tenant_id AS UUID), CAST(:user_id AS UUID), FALSE, 'ACTIVE',
    CAST(:added_by AS UUID), :now, :now, CAST(:added_by AS UUID)
)
ON CONFLICT (user_id, tenant_id) DO UPDATE
SET status = 'ACTIVE', updated_at = :now, updated_by = CAST(:added_by AS UUID)
RETURNING id, tenant_id, user_id, is_primary, status, joined_at
"""

SQL_MEMBERSHIP_FIND = """
SELECT id, tenant_id, user_id, is_primary, status, joined_at
FROM tenant_user_tenant
WHERE user_id = CAST(:user_id AS UUID) AND tenant_id = CAST(:tenant_id AS UUID)
"""

SQL_MEMBERSHIP_SET_STATUS = """
UPDATE tenant_user_tenant
SET status = :status, updated_at = :now, updated_by = CAST(:updated_by AS UUID)
WHERE user_id = CAST(:user_id AS UUID) AND tenant_id = CAST(:tenant_id AS UUID)
RETURNING id, tenant_id, user_id, is_primary, status, joined_at
"""

SQL_MEMBERSHIP_DELETE = """
DELETE FROM tenant_user_tenant
WHERE user_id = CAST(:user_id AS UUID) AND tenant_id = CAST(:tenant_id AS UUID)
"""

SQL_MEMBERSHIPS_BY_USER = """
SELECT id, tenant_id, user_id, is_primary, status, joined_at
FROM tenant_user_tenant
WHERE user_id = CAST(:user_id AS UUID)
ORDER BY is_primary DESC, joined_at
LIMIT :limit OFFSET :offset
"""

SQL_MEMBERSHIPS_BY_USER_COUNT = """
SELECT count(*) AS total
FROM tenant_user_tenant
WHERE user_id = CAST(:user_id AS UUID)
"""

# Soft-deleted accounts keep their (stale) membership rows; the member list
# shows live accounts only.
SQL_TENANT_MEMBERS = """
SELECT ut.id, ut.is_primary, ut.status, ut.joined_at,
       u.id AS user_id, u.username, u.display_name, u.email,
       u.status AS user_status
FROM tenant_user_tenant ut
JOIN tenant_user u
    ON u.id = ut.user_id AND u.deleted_at IS NULL
WHERE ut.tenant_id = CAST(:tenant_id AS UUID)
ORDER BY ut.joined_at, ut.id
LIMIT :limit OFFSET :offset
"""

SQL_TENANT_MEMBERS_COUNT = """
SELECT count(*) AS total
FROM tenant_user_tenant ut
JOIN tenant_user u
    ON u.id = ut.user_id AND u.deleted_at IS NULL
WHERE ut.tenant_id = CAST(:tenant_id AS UUID)
"""


def _fetch_page(conn: Any, rows_sql: str, count_sql: str, params: Dict[str, Any]) -> Dict[str, Any]:
    items = conn.execute(text(rows_sql), params).mappings().all()
    total = (
        conn.execute(text(count_sql), params).mappings().first()["total"]
        if count_sql
        else len(items)
    )
    return {
        "items": [dict(item) for item in items],
        "total": int(total or 0),
        "limit": params["limit"],
        "offset": params["offset"],
    }


class TenantRepository:
    """Registry of the gateway partitions this platform runs as tenants."""

    POOL = POOL

    @staticmethod
    def find_by_id(tenant_id: str) -> Optional[Dict[str, Any]]:
        with ConnectionPoolManager().connection(POOL) as conn:
            row = (
                conn.execute(
                    text(SQL_TENANT_FIND_BY_ID), {"id": str(tenant_id)}
                )
                .mappings()
                .first()
            )
        return dict(row) if row else None

    @staticmethod
    def register(tenant_id: str, tenant_name: str, created_by: str) -> Dict[str, Any]:
        """Create the registry row for ``tenant_id`` or reuse the row already there.

        A row with another name or a deleted row refuses the partition id: the
        ``Part-Id`` names one tenant for the platform's lifetime, so replaying a
        registration with the same name must return the same row and replaying
        it with another name must not rewrite it (I-REG-01).
        """
        now = pendulum.now("UTC")
        with ConnectionPoolManager().connection(POOL) as conn:
            row = (
                conn.execute(
                    text(SQL_TENANT_INSERT),
                    {
                        "id": str(tenant_id),
                        "tenant_name": tenant_name,
                        "created_by": str(created_by),
                        "now": now,
                    },
                )
                .mappings()
                .first()
            )
            if row:
                return dict(row)
            row = (
                conn.execute(
                    text(SQL_TENANT_FIND_BY_ID), {"id": str(tenant_id)}
                )
                .mappings()
                .first()
            )
        if row is None:
            raise UserValidationFailedError(message="租户注册失败。")
        if row["tenant_name"] != tenant_name:
            raise UserValidationFailedError(message="该租户 ID 已被其他租户使用。")
        if row["deleted_at"] is not None:
            raise UserValidationFailedError(message="该租户 ID 曾用于已删除的租户。")
        return dict(row)

    @staticmethod
    def is_registered_active(tenant_id: str) -> bool:
        with ConnectionPoolManager().connection(POOL) as conn:
            row = (
                conn.execute(text(SQL_TENANT_FIND_BY_ID), {"id": str(tenant_id)})
                .mappings()
                .first()
            )
        return bool(row and row["deleted_at"] is None and row["status"] == "ACTIVE")


class UserTenantRepository:
    """Membership rows of ``tenant_user_tenant``."""

    POOL = POOL

    @staticmethod
    def add_or_activate(
        user_id: str, tenant_id: str, added_by: str
    ) -> Dict[str, Any]:
        """Insert the membership ACTIVE or reactivate the row that is there."""
        with ConnectionPoolManager().connection(POOL) as conn:
            row = (
                conn.execute(
                    text(SQL_MEMBERSHIP_UPSERT),
                    {
                        "tenant_id": str(tenant_id),
                        "user_id": str(user_id),
                        "added_by": str(added_by) if added_by else None,
                        "now": pendulum.now("UTC"),
                    },
                )
                .mappings()
                .first()
            )
            return dict(row) if row else {}

    @staticmethod
    def get(user_id: str, tenant_id: str) -> Optional[Dict[str, Any]]:
        with ConnectionPoolManager().connection(POOL) as conn:
            row = (
                conn.execute(
                    text(SQL_MEMBERSHIP_FIND),
                    {"user_id": str(user_id), "tenant_id": str(tenant_id)},
                )
                .mappings()
                .first()
            )
        return dict(row) if row else None

    @staticmethod
    def set_status(
        user_id: str, tenant_id: str, status: str, updated_by: str
    ) -> Optional[Dict[str, Any]]:
        """Move a membership between ACTIVE and SUSPENDED (plan §8.2)."""
        if status not in ("ACTIVE", "SUSPENDED"):
            raise UserValidationFailedError(
                message="成员状态只能是 ACTIVE 或 SUSPENDED。"
            )
        with ConnectionPoolManager().connection(POOL) as conn:
            row = (
                conn.execute(
                    text(SQL_MEMBERSHIP_SET_STATUS),
                    {
                        "user_id": str(user_id),
                        "tenant_id": str(tenant_id),
                        "status": status,
                        "updated_by": str(updated_by) if updated_by else None,
                        "now": pendulum.now("UTC"),
                    },
                )
                .mappings()
                .first()
            )
        return dict(row) if row else None

    @staticmethod
    def remove_membership(user_id: str, tenant_id: str) -> bool:
        with ConnectionPoolManager().connection(POOL) as conn:
            result = conn.execute(
                text(SQL_MEMBERSHIP_DELETE),
                {"user_id": str(user_id), "tenant_id": str(tenant_id)},
            )
        return bool(result.rowcount)

    @staticmethod
    def list_for_user(
        user_id: str, limit: int = 20, offset: int = 0
    ) -> Dict[str, Any]:
        with ConnectionPoolManager().connection(POOL) as conn:
            return _fetch_page(
                conn,
                SQL_MEMBERSHIPS_BY_USER,
                SQL_MEMBERSHIPS_BY_USER_COUNT,
                {
                    "user_id": str(user_id),
                    "limit": min(max(int(limit), 1), 100),
                    "offset": max(int(offset), 0),
                },
            )

    @staticmethod
    def list_tenants(
        user_id: str, limit: int = 100, offset: int = 0, all_tenants: bool = False
    ) -> Dict[str, Any]:
        """Tenants with the caller's primary flag: the registry for a platform
        admin (``all_tenants``), the memberships for anyone else."""
        with ConnectionPoolManager().connection(POOL) as conn:
            rows_sql = SQL_REGISTERED_TENANTS if all_tenants else SQL_ACTIVE_MEMBERSHIP_TENANTS
            count_sql = (
                SQL_REGISTERED_TENANTS_COUNT
                if all_tenants
                else SQL_ACTIVE_MEMBERSHIP_TENANTS_COUNT
            )
            return _fetch_page(
                conn,
                rows_sql,
                count_sql,
                {
                    "user_id": str(user_id),
                    "limit": min(max(int(limit), 1), 200),
                    "offset": max(int(offset), 0),
                },
            )

    @staticmethod
    def list_members(
        tenant_id: str, limit: int = 200, offset: int = 0
    ) -> Dict[str, Any]:
        with ConnectionPoolManager().connection(POOL) as conn:
            return _fetch_page(
                conn,
                SQL_TENANT_MEMBERS,
                SQL_TENANT_MEMBERS_COUNT,
                {
                    "tenant_id": str(tenant_id),
                    "limit": min(max(int(limit), 1), 1000),
                    "offset": max(int(offset), 0),
                },
            )
