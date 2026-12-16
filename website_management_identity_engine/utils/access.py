# -*- coding: utf-8 -*-
"""Cross-cutting helpers shared by the sign-in, MFA and session mutations.

``_get_operator_name``, ``_get_ip_address``, ``_get_user_agent`` and
``_check_password_strength`` are the small reads every mutation needs.
``_write_audit_log`` funnels them into ``AuditLogRepository.insert``
through the WORM hash chain. ``is_platform_admin`` and
``is_tenant_admin`` are the two checks plan §6 names: they read the
database on every call so a revoked role or membership stops working on
the next request.
"""
from __future__ import annotations

import logging
from typing import Any, Dict, Optional

from silvaengine_connections import ConnectionPoolManager
from sqlalchemy import text
from silvaengine_utility.auth import get_operator_id

from ..authorizer import load_platform_roles
from ..handlers.config import Config
from ..models.audit_log import UNKNOWN_IP, AuditLogRepository
from ..utils.security import PASSWORD_SPECIAL_CHARS

logger = logging.getLogger(__name__)

POOL = "postgres_main"

# Used by the auto-lock path: a row with no platform-role id, to satisfy a
# NOT NULL column without inventing a real account.
ZERO_UUID = "00000000-0000-0000-0000-000000000000"

# ---------------------------------------------------------------------------
# Operator and request context reads
# ---------------------------------------------------------------------------


def _get_operator_name(info: Any) -> str:
    """Display name of the caller, or ``"system"`` for anonymous calls."""
    return (
        (info.context or {}).get("user_name")
        or (info.context or {}).get("operator_name")
        or "system"
    )


def _get_ip_address(info: Any) -> str:
    """Client IP from the resolver context; ``UNKNOWN_IP`` when absent."""
    return (info.context or {}).get("ip_address") or UNKNOWN_IP


def _get_user_agent(info: Any) -> Optional[str]:
    return (info.context or {}).get("user_agent")


# ---------------------------------------------------------------------------
# Password policy check (used when accepting a new password)
# ---------------------------------------------------------------------------


def _check_password_strength(password: str) -> None:
    """Reject a password that does not meet the ``user_default_auth`` policy."""
    min_length = int(
        (Config.settings.get("user_default_auth") or {}).get(
            "password_min_length", Config.DEFAULT_PASSWORD_MIN_LENGTH
        )
    )
    if len(password) < min_length:
        from ..models.exceptions import AuthPasswordTooShortError

        raise AuthPasswordTooShortError()

    has_upper = any(c.isupper() for c in password)
    has_lower = any(c.islower() for c in password)
    has_digit = any(c.isdigit() for c in password)
    has_symbol = any(c in PASSWORD_SPECIAL_CHARS for c in password)

    classes = sum([has_upper, has_lower, has_digit, has_symbol])
    if classes < 3:
        from ..models.exceptions import AuthPasswordWeakError

        raise AuthPasswordWeakError()


# ---------------------------------------------------------------------------
# Audit log funnel
# ---------------------------------------------------------------------------


def _write_audit_log(
    info: Any,
    user_id: str,
    operation_type: str,
    target_type: str,
    target_id: str,
    content: str,
    before_data: Optional[Dict[str, Any]] = None,
    after_data: Optional[Dict[str, Any]] = None,
) -> None:
    """Append one ``audit_user_event`` row, tenant from R2 claims (NULL = platform)."""
    tenant_id = (info.context or {}).get("tenant_id")
    # Zero-UUID is the audit-layer fallback when an operator_id is missing;
    # callers above should have validated, but the row is NOT NULL.
    operator_id = get_operator_id(info) or ZERO_UUID
    operator_name = _get_operator_name(info)
    ip_address = _get_ip_address(info)
    user_agent = _get_user_agent(info)

    AuditLogRepository.insert(
        tenant_id,
        {
            "user_id": user_id,
            "operator_id": operator_id,
            "operator_name": operator_name,
            "operation_type": operation_type,
            "target_type": target_type,
            "target_id": target_id,
            "content": content,
            "before_data": before_data,
            "after_data": after_data,
            "ip_address": ip_address,
            "user_agent": user_agent,
        },
    )


# ---------------------------------------------------------------------------
# Role and membership checks (plan §6)
# ---------------------------------------------------------------------------

SQL_ACTIVE_MEMBERSHIP = """
SELECT 1
FROM tenant_user_tenant
WHERE user_id = CAST(:user_id AS UUID)
  AND tenant_id = CAST(:tenant_id AS UUID)
  AND status = 'ACTIVE'
"""


def is_platform_admin(info: Any) -> bool:
    """``True`` when the caller holds an active ``platform:super_admin`` role."""
    user_id = (info.context or {}).get("user_id")
    if not user_id:
        return False
    try:
        return bool(load_platform_roles(user_id))
    except Exception:
        logger.warning("is_platform_admin lookup failed", exc_info=True)
        return False


def is_tenant_admin(info: Any, tenant_id: str) -> bool:
    """``True`` when the caller has an ACTIVE membership in ``tenant_id``."""
    user_id = (info.context or {}).get("user_id")
    if not user_id or not tenant_id:
        return False
    try:
        with ConnectionPoolManager().connection(POOL) as conn:
            row = (
                conn.execute(
                    text(SQL_ACTIVE_MEMBERSHIP),
                    {"user_id": user_id, "tenant_id": tenant_id},
                )
                .mappings()
                .first()
            )
    except Exception:
        logger.warning("is_tenant_admin lookup failed", exc_info=True)
        return False
    return row is not None


def tenant_admin_over_user(info: Any, user_id: str) -> bool:
    """Plan §6: ``True`` when a tenant admin of the selected tenant may act on
    ``user_id``: the account is an ACTIVE member of that tenant and holds no
    platform role."""
    tenant_id = (info.context or {}).get("tenant_id")
    if not user_id or not tenant_id or not is_tenant_admin(info, tenant_id):
        return False
    try:
        with ConnectionPoolManager().connection(POOL) as conn:
            row = (
                conn.execute(
                    text(SQL_ACTIVE_MEMBERSHIP),
                    {"user_id": user_id, "tenant_id": tenant_id},
                )
                .mappings()
                .first()
            )
    except Exception:
        logger.warning("tenant_admin_over_user lookup failed", exc_info=True)
        return False
    return row is not None and not load_platform_roles(user_id)
