# -*- coding: utf-8 -*-
"""MFA factor table ``tenant_user_mfa`` data access.

The DDL ``type`` column is constrained to ``'TOTP'`` (plan §5 keeps TOTP
only). ``backup_codes`` is a JSONB array of SHA-256 hex digests; the
plaintext codes are returned once by ``enableMfa`` and never persisted.
``delete`` is a soft delete (``deleted_at``) so the row can be audited.
"""
from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional

import pendulum
from silvaengine_connections import ConnectionPoolManager
from sqlalchemy import text

from .exceptions import AuthMfaNotFoundError, generate_uuid

logger = logging.getLogger(__name__)

POOL = "postgres_main"

SQL_FIND_BY_ID = """
SELECT id, user_id, type, name, secret, backup_codes, enabled,
       last_used_at, fail_count, locked_until, created_at, updated_at
FROM tenant_user_mfa
WHERE id = :id AND deleted_at IS NULL
"""

SQL_FIND_BY_USER = """
SELECT id, user_id, type, name, secret, backup_codes, enabled,
       last_used_at, fail_count, locked_until, created_at, updated_at
FROM tenant_user_mfa
WHERE user_id = :user_id AND deleted_at IS NULL
ORDER BY created_at ASC
"""

SQL_INSERT = """
INSERT INTO tenant_user_mfa (
    id, user_id, type, name, secret, backup_codes,
    enabled, fail_count, created_at, updated_at
) VALUES (
    :id, :user_id, :type, :name, :secret, :backup_codes,
    :enabled, :fail_count, :created_at, :updated_at
)
"""

SQL_UPDATE = """
UPDATE tenant_user_mfa SET
    enabled = COALESCE(:enabled, enabled),
    name = COALESCE(:name, name),
    last_used_at = COALESCE(:last_used_at, last_used_at),
    fail_count = COALESCE(:fail_count, fail_count),
    locked_until = COALESCE(:locked_until, locked_until),
    backup_codes = COALESCE(:backup_codes, backup_codes),
    updated_at = :updated_at
WHERE id = :id AND deleted_at IS NULL
"""

SQL_SOFT_DELETE = """
UPDATE tenant_user_mfa SET
    deleted_at = :deleted_at,
    updated_at = :updated_at
WHERE id = :id AND deleted_at IS NULL
"""


class MfaFactorRepository:
    """CRUD for ``tenant_user_mfa``."""

    POOL = POOL

    @staticmethod
    def find_by_id(mfa_id: str) -> Optional[Dict[str, Any]]:
        with ConnectionPoolManager().connection(MfaFactorRepository.POOL) as conn:
            row = (
                conn.execute(text(SQL_FIND_BY_ID), {"id": mfa_id})
                .mappings()
                .first()
            )
        return dict(row) if row else None

    @staticmethod
    def find_by_user(user_id: str) -> List[Dict[str, Any]]:
        with ConnectionPoolManager().connection(MfaFactorRepository.POOL) as conn:
            rows = (
                conn.execute(text(SQL_FIND_BY_USER), {"user_id": user_id})
                .mappings()
                .all()
            )
        return [dict(r) for r in rows]

    @staticmethod
    def create(data: Dict[str, Any]) -> Dict[str, Any]:
        """Insert a new factor row.

        ``enabled`` defaults to ``False``; the factor is activated by
        ``verifyMfa`` when the user proves control of the secret.
        """
        now = pendulum.now("UTC")
        mfa_id = data.get("id") or generate_uuid()
        params = {
            "id": mfa_id,
            "user_id": data.get("user_id"),
            "type": data.get("type", "TOTP"),
            "name": data.get("name"),
            "secret": data.get("secret", generate_uuid()),
            "backup_codes": data.get("backup_codes", "[]"),
            "enabled": data.get("enabled", False),
            "fail_count": 0,
            "created_at": now,
            "updated_at": now,
        }
        with ConnectionPoolManager().connection(MfaFactorRepository.POOL) as conn:
            conn.execute(text(SQL_INSERT), params)
        result = MfaFactorRepository.find_by_id(mfa_id)
        return result or {"id": mfa_id}

    @staticmethod
    def update(mfa_id: str, update_data: Dict[str, Any]) -> Dict[str, Any]:
        existing = MfaFactorRepository.find_by_id(mfa_id)
        if not existing:
            raise AuthMfaNotFoundError(mfa_id=mfa_id)

        now = pendulum.now("UTC")
        enabled = update_data.get("enabled")
        if hasattr(enabled, "value"):
            enabled = enabled.value

        params = {
            "id": mfa_id,
            "enabled": enabled,
            "name": update_data.get("name"),
            "last_used_at": update_data.get("last_used_at"),
            "fail_count": update_data.get("fail_count"),
            "locked_until": update_data.get("locked_until"),
            "backup_codes": update_data.get("backup_codes"),
            "updated_at": now,
        }
        with ConnectionPoolManager().connection(MfaFactorRepository.POOL) as conn:
            conn.execute(text(SQL_UPDATE), params)
        result = MfaFactorRepository.find_by_id(mfa_id)
        return result or {"id": mfa_id}

    @staticmethod
    def delete(mfa_id: str) -> bool:
        """Soft-delete the factor row; raises if the id is unknown."""
        existing = MfaFactorRepository.find_by_id(mfa_id)
        if not existing:
            raise AuthMfaNotFoundError(mfa_id=mfa_id)

        now = pendulum.now("UTC")
        with ConnectionPoolManager().connection(MfaFactorRepository.POOL) as conn:
            result = conn.execute(
                text(SQL_SOFT_DELETE),
                {"id": mfa_id, "deleted_at": now, "updated_at": now},
            )
        return result.rowcount > 0
