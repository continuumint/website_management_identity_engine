# -*- coding: utf-8 -*-
"""Password history table ``tenant_user_password_history`` data access.

Stores the most recent password hashes so a new password cannot repeat
one of them; ``add`` prunes the tail to ``keep_count`` rows in the same
statement batch that inserts the new one.
"""
from __future__ import annotations

import logging
from typing import Any, Dict, List

import pendulum
from silvaengine_connections import ConnectionPoolManager
from sqlalchemy import text

from ..models.exceptions import generate_uuid
from ..utils.security import verify_password

logger = logging.getLogger(__name__)

POOL = "postgres_main"

SQL_INSERT = """
INSERT INTO tenant_user_password_history (
    id, user_id, password_hash, created_at
) VALUES (
    :id, :user_id, :password_hash, :created_at
)
"""

SQL_FIND_BY_USER = """
SELECT id, user_id, password_hash, created_at
FROM tenant_user_password_history
WHERE user_id = :user_id
ORDER BY created_at DESC
LIMIT :limit
"""

SQL_DELETE_OLDEST = """
DELETE FROM tenant_user_password_history
WHERE user_id = :user_id
      AND id NOT IN (
          SELECT id FROM tenant_user_password_history
          WHERE user_id = :user_id
          ORDER BY created_at DESC
          LIMIT :keep
      )
"""


class PasswordHistoryRepository:
    """CRUD for ``tenant_user_password_history``."""

    POOL = POOL

    @staticmethod
    def add(user_id: str, password_hash: str, keep_count: int = 5) -> Dict[str, Any]:
        """Record one password hash, then prune to the ``keep_count`` most recent."""
        now = pendulum.now("UTC")
        history_id = generate_uuid()
        params = {
            "id": history_id,
            "user_id": user_id,
            "password_hash": password_hash,
            "created_at": now,
        }
        with ConnectionPoolManager().connection(PasswordHistoryRepository.POOL) as conn:
            conn.execute(text(SQL_INSERT), params)
            conn.execute(text(SQL_DELETE_OLDEST), {"user_id": user_id, "keep": keep_count})
        return {"id": history_id, "user_id": user_id, "created_at": now}

    @staticmethod
    def find_by_user(user_id: str, limit: int = 5) -> List[Dict[str, Any]]:
        with ConnectionPoolManager().connection(PasswordHistoryRepository.POOL) as conn:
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
    def check_reuse(user_id: str, new_password: str, check_count: int = 5) -> bool:
        """``True`` when ``new_password`` repeats one of the recent hashes."""
        histories = PasswordHistoryRepository.find_by_user(user_id, limit=check_count)
        for history in histories:
            if verify_password(new_password, history.get("password_hash", "")):
                return True
        return False
