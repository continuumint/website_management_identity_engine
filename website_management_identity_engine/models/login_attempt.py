# -*- coding: utf-8 -*-
"""Login attempt log ``tenant_user_login_attempt`` data access.

Every ``login`` and ``loginWithMfa`` writes one row so the auto-lock path
can count recent failures per account within the lockout window.
"""
from __future__ import annotations

import logging
from typing import Any, Dict, Optional

import pendulum
from silvaengine_connections import ConnectionPoolManager
from sqlalchemy import text

from .audit_log import UNKNOWN_IP
from .exceptions import generate_uuid

logger = logging.getLogger(__name__)

POOL = "postgres_main"

SQL_INSERT = """
INSERT INTO tenant_user_login_attempt (
    id, user_id, account, status, ip_address,
    user_agent, fail_count, created_at
) VALUES (
    :id, :user_id, :account, :status, :ip_address,
    :user_agent, :fail_count, :created_at
)
"""

SQL_COUNT_RECENT_FAILURES = """
SELECT COUNT(*) as total
FROM tenant_user_login_attempt
WHERE account = :account
      AND status != 'SUCCESS'
      AND created_at > :since
"""


class LoginAttemptRepository:
    """CRUD for ``tenant_user_login_attempt``."""

    POOL = POOL

    @staticmethod
    def create(data: Dict[str, Any]) -> Dict[str, Any]:
        now = pendulum.now("UTC")
        attempt_id = data.get("id") or generate_uuid()
        params = {
            "id": attempt_id,
            "user_id": data.get("user_id"),
            "account": data.get("account", ""),
            "status": data.get("status", "FAILED_INVALID_PASSWORD"),
            "ip_address": data.get("ip_address", UNKNOWN_IP),
            "user_agent": data.get("user_agent"),
            "fail_count": data.get("fail_count", 0),
            "created_at": now,
        }
        with ConnectionPoolManager().connection(LoginAttemptRepository.POOL) as conn:
            conn.execute(text(SQL_INSERT), params)
        return {"id": attempt_id, **data, "created_at": now}

    @staticmethod
    def count_recent_failures(account: str, since: Optional[Any] = None) -> int:
        """Count non-success attempts for ``account`` since ``since``.

        ``since`` defaults to 30 minutes ago, matching
        ``Config.DEFAULT_LOGIN_LOCKOUT_MINUTES``.
        """
        if since is None:
            since = pendulum.now("UTC").subtract(minutes=30)
        with ConnectionPoolManager().connection(LoginAttemptRepository.POOL) as conn:
            row = (
                conn.execute(
                    text(SQL_COUNT_RECENT_FAILURES),
                    {"account": account, "since": since},
                )
                .mappings()
                .first()
            )
        return int(dict(row).get("total", 0) or 0) if row else 0
