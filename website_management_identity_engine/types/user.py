# -*- coding: utf-8 -*-
"""Graphene GraphQL types for the identity module: enums and the User main type.

The User main output type maps the ``tenant_user`` table; other type files
in this package import from here via relative imports (``.user``).
"""

from __future__ import annotations

from typing import Any, Dict, Optional

import graphene
from silvaengine_utility import ensure_datetime

from ..authorizer import load_platform_roles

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


# ---------------------------------------------------------------------------
# User main output type (PRD-08 §A5.3)
# ---------------------------------------------------------------------------


class DeletePayloadType(graphene.ObjectType):
    deleted_id = graphene.ID(required=True)
    deleted_at = graphene.DateTime(required=True)
    success = graphene.Boolean(required=True)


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
    mfa_enabled = graphene.Boolean(required=True)
    email_verified = graphene.Boolean(required=True)
    last_login_at = graphene.DateTime()
    created_by = graphene.ID(required=True)
    created_at = graphene.DateTime(required=True)
    updated_at = graphene.DateTime(required=True)
    is_deleted = graphene.Boolean(required=True)
    roles = graphene.List(
        graphene.String, description="账户当前持有的平台角色 code（与令牌校验同一规则）"
    )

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
    def resolve_roles(root, info, **kwargs):
        """平台角色 code，取自令牌校验器的 ``load_platform_roles``。"""
        if root is None:
            return []
        if isinstance(root, dict):
            user_id = root.get("id")
        else:
            user_id = getattr(root, "id", None)
        if not user_id:
            return []
        return [row["code"] for row in load_platform_roles(str(user_id))]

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

    @classmethod
    def from_model(cls, row: Optional[Dict[str, Any]]) -> Dict[str, Any]:
        """Map a DB row dict (snake_case column names) to a GraphQL field dict.

        - Converts id/created_by/department_id to str.
        - Excludes password_hash (never exposed in output).
        """
        data = dict(row or {})
        data.pop("password_hash", None)
        for id_field in ("id", "created_by", "department_id"):
            if id_field in data and data[id_field] is not None:
                data[id_field] = str(data[id_field])
        return data


# ---------------------------------------------------------------------------
# Account inputs (plan §8.3)
# ---------------------------------------------------------------------------


class UserProfileUpdateInput(graphene.InputObjectType):
    email = graphene.String()
    phone = graphene.String()
    display_name = graphene.String()
    avatar_url = graphene.String()


class UserUpdateInput(graphene.InputObjectType):
    username = graphene.String()
    email = graphene.String()
    phone = graphene.String()
    status = UserStatusEnum()
    security_level = graphene.Int()
    department_id = graphene.ID()
    job_title = graphene.String(description="职位")
    mfa_enabled = graphene.Boolean()


class UserAdminCreateInput(graphene.InputObjectType):
    """管理员创建用户输入。

    password 必填，按密码策略校验后作为初始密码；新账户状态为 ACTIVE
    （plan §8.3）。tenant_id 可选：平台管理员传入时新账户加入该租户；
    租户管理员不得传入，新账户加入其所选租户（plan §6）。
    """

    username = graphene.String(required=True, description="用户名")
    display_name = graphene.String(required=True, description="显示名")
    email = graphene.String(required=True, description="邮箱")
    phone = graphene.String(description="手机号")
    password = graphene.String(required=True, description="初始密码（需满足密码策略）")
    tenant_id = graphene.ID(description="新账户加入的租户（仅平台管理员可传）")
    job_title = graphene.String(description="职位")


# ---------------------------------------------------------------------------
# Account list and summary (plan §8.1)
# ---------------------------------------------------------------------------


class UserFilterInput(graphene.InputObjectType):
    status = UserStatusEnum()
    search = graphene.String(description="匹配 username/email/displayName 的子串（大小写不敏感）")
    tenant_id = graphene.ID(description="仅返回该租户的成员；仅平台管理员可用")
    role = graphene.String(description="平台角色 code；匹配持有该角色的账户")


class UserSummaryByEmailType(graphene.ObjectType):
    id = graphene.ID(required=True)
    username = graphene.String(required=True)
    email = graphene.String()
    display_name = graphene.String()
    status = UserStatusEnum(required=True)

    @staticmethod
    def from_model(row: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
        if not row:
            return None
        return {
            "id": str(row["id"]),
            "username": row.get("username"),
            "email": row.get("email"),
            "display_name": row.get("display_name"),
            "status": row.get("status"),
        }


class UserListConnectionType(graphene.ObjectType):
    items = graphene.List(graphene.NonNull(UserType), required=True)
    total = graphene.Int(required=True)
    limit = graphene.Int(required=True)
    offset = graphene.Int(required=True)
