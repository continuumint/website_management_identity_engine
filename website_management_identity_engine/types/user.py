# -*- coding: utf-8 -*-
"""Graphene GraphQL types for the identity module: enums and the User main type.

The User main output type maps the ``tenant_user`` table; other type files
in this package import from here via relative imports (``.user``).
"""

from __future__ import annotations

import logging
from typing import Any, Optional

import graphene
from silvaengine_connections import ConnectionPoolManager
from silvaengine_utility import ensure_datetime
from sqlalchemy import text

logger = logging.getLogger(__name__)

# user_engine and perm_engine share the same PostgreSQL database
# (postgres_main pool): tenant_perm_user_role + tenant_perm_role are read
# directly for the role codes of an account.
_SQL_USER_ROLE_CODES = """
SELECT r.code
FROM tenant_perm_user_role ur
JOIN tenant_perm_role r ON r.id = ur.role_id
WHERE ur.user_id = :user_id AND r.deleted_at IS NULL
"""


def _query_user_roles_direct(user_id: str) -> Optional[list]:
    """Query user role codes directly from PostgreSQL (shared database).

    Returns a list of role code strings, or None on error.
    """
    try:
        with ConnectionPoolManager().connection("postgres_main") as conn:
            rows = (
                conn.execute(
                    text(_SQL_USER_ROLE_CODES),
                    {"user_id": str(user_id)},
                )
                .mappings()
                .all()
            )
        return [str(r["code"]) for r in rows if r.get("code")]
    except Exception as exc:
        logger.warning("角色查询: 直查 PostgreSQL 失败：%s", exc)
        return None


# ---------------------------------------------------------------------------
# Enums (PRD-08 §5.3 / §A5.3)
# ---------------------------------------------------------------------------
class UserStatusEnum(graphene.Enum):
    PENDING = "PENDING"
    ACTIVE = "ACTIVE"
    LOCKED = "LOCKED"
    INACTIVE = "INACTIVE"
    DISABLED = "DISABLED"
    DEACTIVATED = "DEACTIVATED"
    PASSWORD_EXPIRED = "PASSWORD_EXPIRED"
    # GDPR 两阶段抹除（PRD-12 §A5.2）：perm_engine GdprEraseUser 置入
    PENDING_ERASURE = "PENDING_ERASURE"


# ---------------------------------------------------------------------------
# User main output type (PRD-08 §A5.3)
# ---------------------------------------------------------------------------


class UserType(graphene.ObjectType):
    id = graphene.ID(required=True)
    username = graphene.String(required=True)
    display_name = graphene.String()
    email = graphene.String()
    phone = graphene.String()
    status = UserStatusEnum(required=True)
    security_level = graphene.Int()
    department_id = graphene.ID()
    job_title = graphene.String(description="职位")
    tenant_id = graphene.ID(description="所属租户 ID（空=系统平台级用户）")
    mfa_enabled = graphene.Boolean(required=True)
    email_verified = graphene.Boolean(required=True)
    last_login_at = graphene.DateTime()
    created_by = graphene.ID(required=True)
    created_at = graphene.DateTime(required=True)
    updated_at = graphene.DateTime(required=True)
    is_deleted = graphene.Boolean(required=True)
    roles = graphene.List(graphene.String, description="用户角色列表（来自权限引擎）")

    @staticmethod
    def resolve_id(root, info, **kwargs):
        """Map ``id`` DB column to GraphQL ``id`` field."""
        if root is None:
            return None
        if isinstance(root, dict):
            val = root.get("id")
            return str(val) if val else None
        val = getattr(root, "id", None)
        return str(val) if val else None

    @staticmethod
    def resolve_mfa_enabled(root, info, **kwargs):
        """Map ``mfa_enabled`` DB column to GraphQL ``mfaEnabled`` field."""
        if root is None:
            return False
        if isinstance(root, dict):
            return bool(root.get("mfa_enabled", False))
        return bool(getattr(root, "mfa_enabled", False))

    @staticmethod
    def resolve_email_verified(root, info, **kwargs):
        """Map ``email_verified`` DB column to GraphQL ``emailVerified`` field."""
        if root is None:
            return False
        if isinstance(root, dict):
            return bool(root.get("email_verified", False))
        return bool(getattr(root, "email_verified", False))

    @staticmethod
    def resolve_last_login_at(root, info, **kwargs):
        """Map ``last_login_at`` DB column to GraphQL ``lastLoginAt`` field."""
        if root is None:
            return None
        if isinstance(root, dict):
            return root.get("last_login_at") or root.get("lastLoginAt")
        return getattr(root, "last_login_at", None) or getattr(
            root, "lastLoginAt", None
        )

    @staticmethod
    def resolve_department_id(root, info, **kwargs):
        if root is None:
            return None
        if isinstance(root, dict):
            val = root.get("department_id") or root.get("departmentId")
            return str(val) if val else None
        val = getattr(root, "department_id", None) or getattr(
            root, "departmentId", None
        )
        return str(val) if val else None

    @staticmethod
    def resolve_tenant_id(root, info, **kwargs):
        if root is None:
            return None
        if isinstance(root, dict):
            val = root.get("tenant_id") or root.get("tenantId")
        else:
            val = getattr(root, "tenant_id", None) or getattr(
                root, "tenantId", None
            )
        return str(val) if val else None

    @staticmethod
    def resolve_roles(root, info, **kwargs):
        if root is None:
            return []
        if isinstance(root, dict):
            user_id = root.get("id")
        else:
            user_id = getattr(root, "id", None)
        if not user_id:
            return []
        roles = _query_user_roles_direct(str(user_id))
        return roles if roles is not None else []

    @staticmethod
    def resolve_created_by(root, info, **kwargs):
        if root is None:
            return None
        if isinstance(root, dict):
            val = root.get("created_by") or root.get("createdBy")
            return str(val) if val else None
        val = getattr(root, "created_by", None) or getattr(root, "createdBy", None)
        return str(val) if val else None

    @staticmethod
    def resolve_created_at(root, info, **kwargs):
        """Coerce ``created_at`` to a datetime for graphene DateTime scalar.

        Some environments return the column as a space-separated string
        that graphene 3.x ``DateTime.serialize`` rejects. ``ensure_datetime``
        is a no-op for real datetime objects and parses strings via
        pendulum.
        """
        if root is None:
            return None
        if isinstance(root, dict):
            val = root.get("created_at") or root.get("createdAt")
        else:
            val = getattr(root, "created_at", None) or getattr(
                root, "createdAt", None
            )
        return ensure_datetime(val) if val is not None else None

    @staticmethod
    def resolve_updated_at(root, info, **kwargs):
        """Coerce ``updated_at`` to a datetime — see ``resolve_created_at``."""
        if root is None:
            return None
        if isinstance(root, dict):
            val = root.get("updated_at") or root.get("updatedAt")
        else:
            val = getattr(root, "updated_at", None) or getattr(
                root, "updatedAt", None
            )
        return ensure_datetime(val) if val is not None else None
