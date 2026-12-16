# -*- coding: utf-8 -*-
"""Session table ``tenant_user_session`` data access.

The refresh token is an opaque random string; only its SHA-256 hash is
persisted. ``revoke_by_refresh_token`` performs a single conditional UPDATE
so that two concurrent requests presenting the same refresh token are
linearized by ``rowcount`` (H8 in the reference): exactly one caller sees
``rowcount == 1`` and may issue the next pair, the others see ``0`` and
must revoke the session family as a replay.

Refresh tokens are opaque UUIDs; access tokens are signed JWTs whose
``sid`` claim names the session id (plan §7). ``DEFAULT_LIST_LIMIT`` is
the upper bound of ``find_by_user`` when no ``limit`` is passed.
"""
from __future__ import annotations

import hashlib
import logging
from typing import Any, Dict, List, Optional

import pendulum
from silvaengine_connections import ConnectionPoolManager
from sqlalchemy import text

from .audit_log import UNKNOWN_IP
from .exceptions import AuthSessionNotFoundError, generate_uuid

logger = logging.getLogger(__name__)

POOL = "postgres_main"

DEFAULT_LIST_LIMIT = 100

SQL_FIND_BY_ID = """
SELECT id, user_id, refresh_token_hash, device_fingerprint, device_name,
       ip_address, user_agent, is_remember_me, expires_at, revoked_at,
       created_at, updated_at, deleted_at, is_deleted
FROM tenant_user_session
WHERE id = :id AND deleted_at IS NULL
"""

SQL_FIND_BY_TOKEN = """
SELECT id, user_id, refresh_token_hash, device_fingerprint, device_name,
       ip_address, user_agent, is_remember_me, expires_at, revoked_at,
       created_at, updated_at
FROM tenant_user_session
WHERE refresh_token_hash = :hash
      AND revoked_at IS NULL AND deleted_at IS NULL
      AND expires_at > :now
LIMIT 1
"""

SQL_FIND_BY_USER = """
SELECT id, user_id, refresh_token_hash, device_fingerprint, device_name,
       ip_address, user_agent, is_remember_me, expires_at, revoked_at,
       created_at, updated_at
FROM tenant_user_session
WHERE user_id = :user_id
      AND revoked_at IS NULL AND deleted_at IS NULL
ORDER BY created_at DESC
LIMIT :limit
"""

SQL_INSERT = """
INSERT INTO tenant_user_session (
    id, user_id, refresh_token_hash, device_fingerprint,
    device_name, ip_address, user_agent, is_remember_me, expires_at,
    created_at, updated_at
) VALUES (
    :id, :user_id, :refresh_token_hash, :device_fingerprint,
    :device_name, :ip_address, :user_agent, :is_remember_me, :expires_at,
    :created_at, :updated_at
)
"""

SQL_REVOKE = """
UPDATE tenant_user_session SET
    revoked_at = :revoked_at,
    updated_at = :updated_at
WHERE id = :id AND revoked_at IS NULL AND deleted_at IS NULL
"""

SQL_REVOKE_ALL_BY_USER = """
UPDATE tenant_user_session SET
    revoked_at = :revoked_at,
    updated_at = :updated_at
WHERE user_id = :user_id
      AND revoked_at IS NULL AND deleted_at IS NULL
"""

# Conditional UPDATE on the refresh-token hash: a single statement that both
# validates the token (unrevoked, unexpired) and consumes it. Two concurrent
# callers presenting the same token race here; exactly one sees rowcount 1
# and may rotate, the rest see 0 and are treated as replay.
SQL_REVOKE_BY_REFRESH_TOKEN = """
UPDATE tenant_user_session SET
    revoked_at = :revoked_at,
    updated_at = :updated_at
WHERE refresh_token_hash = :hash
      AND revoked_at IS NULL AND deleted_at IS NULL
      AND expires_at > :now
"""


def _hash_token(token: str) -> str:
    """SHA-256 hex digest of the refresh token."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


class UserSessionRepository:
    """CRUD for ``tenant_user_session``."""

    POOL = POOL

    @staticmethod
    def find_by_id(session_id: str) -> Optional[Dict[str, Any]]:
        with ConnectionPoolManager().connection(UserSessionRepository.POOL) as conn:
            row = (
                conn.execute(text(SQL_FIND_BY_ID), {"id": session_id})
                .mappings()
                .first()
            )
        return dict(row) if row else None

    @staticmethod
    def find_by_refresh_token(refresh_token: str) -> Optional[Dict[str, Any]]:
        """Find an unrevoked, unexpired session by its refresh token hash.

        ``expires_at > :now`` is applied so an expired but unrevoked token
        does not pass even before its row is purged.
        """
        token_hash = _hash_token(refresh_token)
        with ConnectionPoolManager().connection(UserSessionRepository.POOL) as conn:
            row = (
                conn.execute(
                    text(SQL_FIND_BY_TOKEN),
                    {"hash": token_hash, "now": pendulum.now("UTC")},
                )
                .mappings()
                .first()
            )
        return dict(row) if row else None

    @staticmethod
    def find_by_user(user_id: str, limit: int = DEFAULT_LIST_LIMIT) -> List[Dict[str, Any]]:
        with ConnectionPoolManager().connection(UserSessionRepository.POOL) as conn:
            rows = (
                conn.execute(
                    text(SQL_FIND_BY_USER),
                    {"user_id": user_id, "limit": limit},
                )
                .mappings()
                .all()
            )
        return [dict(r) for r in rows]

    @staticmethod
    def create(data: Dict[str, Any]) -> Dict[str, Any]:
        """Insert a fresh session row; returns the row plus the plaintext refresh token.

        The plaintext token is returned once so the caller can hand it back
        to the client; the row carries only its SHA-256 hash. ``expires_at``
        defaults to 30 days; the sign-in path overrides it from
        ``Config.JWT_REFRESH_TOKEN_TTL_DAYS``.
        """
        now = pendulum.now("UTC")
        session_id = data.get("id") or generate_uuid()
        refresh_token = data.get("refresh_token") or generate_uuid()
        expires_at = data.get("expires_at") or now.add(days=30)

        params = {
            "id": session_id,
            "user_id": data.get("user_id"),
            "refresh_token_hash": _hash_token(refresh_token),
            "device_fingerprint": data.get("device_fingerprint"),
            "device_name": data.get("device_name"),
            "ip_address": data.get("ip_address", UNKNOWN_IP),
            "user_agent": data.get("user_agent"),
            "is_remember_me": data.get("is_remember_me", False),
            "expires_at": expires_at,
            "created_at": now,
            "updated_at": now,
        }

        with ConnectionPoolManager().connection(UserSessionRepository.POOL) as conn:
            conn.execute(text(SQL_INSERT), params)

        result = UserSessionRepository.find_by_id(session_id)
        if result:
            result["refresh_token"] = refresh_token
        return result or {"id": session_id, "refresh_token": refresh_token}

    @staticmethod
    def revoke(session_id: str) -> bool:
        """Revoke a single session; raises if the session id is unknown."""
        existing = UserSessionRepository.find_by_id(session_id)
        if not existing:
            raise AuthSessionNotFoundError(session_id=session_id)

        now = pendulum.now("UTC")
        with ConnectionPoolManager().connection(UserSessionRepository.POOL) as conn:
            result = conn.execute(
                text(SQL_REVOKE),
                {"id": session_id, "revoked_at": now, "updated_at": now},
            )
        return result.rowcount > 0

    @staticmethod
    def revoke_by_refresh_token(refresh_token: str) -> bool:
        """Atomic ``find + revoke`` keyed by the refresh-token hash.

        Returns ``True`` only when ``rowcount == 1``: the token was valid
        and this caller consumed it. ``False`` means the token was already
        consumed (replay) or was revoked/expired; the caller treats both as
        replay and revokes the session family.
        """
        token_hash = _hash_token(refresh_token)
        now = pendulum.now("UTC")
        with ConnectionPoolManager().connection(UserSessionRepository.POOL) as conn:
            result = conn.execute(
                text(SQL_REVOKE_BY_REFRESH_TOKEN),
                {
                    "hash": token_hash,
                    "now": now,
                    "revoked_at": now,
                    "updated_at": now,
                },
            )
        return result.rowcount == 1

    @staticmethod
    def revoke_all_by_user(user_id: str) -> int:
        """Revoke every active session of one account; returns the count."""
        now = pendulum.now("UTC")
        with ConnectionPoolManager().connection(UserSessionRepository.POOL) as conn:
            result = conn.execute(
                text(SQL_REVOKE_ALL_BY_USER),
                {"user_id": user_id, "revoked_at": now, "updated_at": now},
            )
        return result.rowcount
