"""Graphene GraphQL types for the auth status of the identity module.

``AuthStatusType`` is the result of the ``authStatus`` query (PRD-08 §A5.3).
"""
from __future__ import annotations

import graphene

from .user import UserType


class AuthStatusType(graphene.ObjectType):
    """当前认证状态（前端路由守卫使用，PRD-08 §A5.3）。

    ``isValid`` 表示当前 Token 是否有效；``user`` 为当前用户；
    ``expiresAt`` 为 Token 过期时间。
    """

    is_valid = graphene.Boolean(required=True)
    expires_at = graphene.DateTime()
    user = graphene.Field(UserType)

    @staticmethod
    def resolve_is_valid(root, info, **kwargs):
        if root is None:
            return False
        if isinstance(root, dict):
            return bool(root.get("is_valid", False))
        return bool(getattr(root, "is_valid", False))

    @staticmethod
    def resolve_expires_at(root, info, **kwargs):
        if root is None:
            return None
        if isinstance(root, dict):
            return root.get("expires_at") or root.get("expiresAt")
        return getattr(root, "expires_at", None) or getattr(root, "expiresAt", None)

    @staticmethod
    def resolve_user(root, info, **kwargs):
        if root is None:
            return None
        if isinstance(root, dict):
            user = root.get("user")
            if user is not None:
                return user
            user_id = root.get("user_id")
            if user_id:
                from ..models.user import UserRepository

                return UserRepository.find_by_id(user_id)
            return None
        return getattr(root, "user", None)
