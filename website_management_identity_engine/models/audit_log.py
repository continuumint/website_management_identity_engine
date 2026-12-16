# -*- coding: utf-8 -*-
"""Audit log table ``audit_user_event`` data access (WORM, hash-chained).

A per-tenant advisory lock serializes the read-prev-then-insert sequence
so the ``current_hash`` chain cannot be torn by two writers that both
read the same ``prev_hash`` (BUG-10 in the reference). ``tenant_id IS
NOT DISTINCT FROM`` keeps the platform-level chain (NULL) separate from
per-tenant chains.
"""
from __future__ import annotations

import hashlib
import json
import logging
from typing import Any, Dict, Optional

import pendulum
from silvaengine_connections import ConnectionPoolManager
from sqlalchemy import text

from .exceptions import generate_uuid

logger = logging.getLogger(__name__)

POOL = "postgres_main"

# IP-less placeholder; the column is NOT NULL and "unknown source" is the
# truthful value here (not a literal loopback address).
UNKNOWN_IP = "0.0.0.0"

SQL_INSERT = """
INSERT INTO audit_user_event (
    event_id, tenant_id, user_id, operator_id, operator_name,
    operation_type, target_type, target_id, content,
    before_data, after_data, ip_address, user_agent, operated_at,
    prev_hash, current_hash
) VALUES (
    :event_id, :tenant_id, :user_id, :operator_id, :operator_name,
    :operation_type, :target_type, :target_id, :content,
    :before_data, :after_data, :ip_address, :user_agent, :operated_at,
    :prev_hash, :current_hash
)
"""

SQL_LAST_HASH = """
SELECT current_hash FROM audit_user_event
WHERE tenant_id IS NOT DISTINCT FROM CAST(:tenant_id AS UUID)
ORDER BY operated_at DESC LIMIT 1
"""

SQL_ADVISORY_LOCK = "SELECT pg_advisory_xact_lock(:lock_key)"


def _compute_hash(prev_hash: Optional[str], content: str) -> str:
    h = hashlib.sha256()
    if prev_hash:
        h.update(prev_hash.encode("utf-8"))
    h.update(content.encode("utf-8"))
    return h.hexdigest()


class AuditLogRepository:
    """WORM writes and chained queries for ``audit_user_event``."""

    POOL = POOL

    @staticmethod
    def insert(tenant_id: Optional[str], data: Dict[str, Any]) -> Dict[str, Any]:
        """Append one row; the chain hash is computed under a per-tenant lock."""
        now = pendulum.now("UTC")
        event_id = generate_uuid()
        content = data.get("content", "")

        before_data = data.get("before_data")
        after_data = data.get("after_data")
        if isinstance(before_data, (dict, list)):
            before_data = json.dumps(before_data, ensure_ascii=False, default=str)
        if isinstance(after_data, (dict, list)):
            after_data = json.dumps(after_data, ensure_ascii=False, default=str)

        # Lock key: stable per-tenant hash truncated to fit a bigint. Same
        # convention as the reference's perm_engine and monitor_engine.
        lock_key = int(
            hashlib.sha1(str(tenant_id).encode("utf-8")).hexdigest()[:15], 16
        )

        with ConnectionPoolManager().connection(AuditLogRepository.POOL) as conn:
            conn.execute(text(SQL_ADVISORY_LOCK), {"lock_key": lock_key})
            prev_row = (
                conn.execute(text(SQL_LAST_HASH), {"tenant_id": tenant_id})
                .mappings()
                .first()
            )
            # First row of a chain stores an empty prev_hash; the hash
            # function ignores falsy prev_hash so the genesis hash is the
            # SHA-256 of the content alone.
            prev_hash = prev_row.get("current_hash") if prev_row else ""
            current_hash = _compute_hash(prev_hash, content)

            params = {
                "event_id": event_id,
                "tenant_id": tenant_id,
                "user_id": data.get("user_id"),
                "operator_id": data.get("operator_id", "system"),
                "operator_name": data.get("operator_name", "system"),
                "operation_type": data.get("operation_type", "Update"),
                "target_type": data.get("target_type", "User"),
                "target_id": data.get("target_id", event_id),
                "content": content,
                "before_data": before_data,
                "after_data": after_data,
                "ip_address": data.get("ip_address", "0.0.0.0"),
                "user_agent": data.get("user_agent"),
                "operated_at": now,
                "prev_hash": prev_hash,
                "current_hash": current_hash,
            }
            conn.execute(text(SQL_INSERT), params)
        return {"event_id": event_id, "operated_at": now}
