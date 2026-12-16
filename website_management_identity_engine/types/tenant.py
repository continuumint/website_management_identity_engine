# -*- coding: utf-8 -*-
"""Graphene types for the tenant registry, membership and member list.

``TenantType`` is the row of ``tenant_tenant`` (plan §5); ``TenantOptionType``
is the row of ``activeTenants`` with the caller's primary membership flag
(plan §8.1). ``UserTenantMembershipType`` and ``UserTenantStatusUpdateInput``
are ported from the reference ``types/user.py``; the status input only accepts
ACTIVE and SUSPENDED because the reference's PENDING paths (invitations and
join requests) are dropped (plan §8.2).
"""
from __future__ import annotations

from typing import Any, Dict, Optional

import graphene
from silvaengine_utility import ensure_datetime

from .user import UserType


class TenantType(graphene.ObjectType):
    """One row of the tenant registry ``tenant_tenant``."""

    id = graphene.ID(required=True)
    tenant_name = graphene.String(required=True)
    status = graphene.String(required=True, description="ACTIVE/INACTIVE")
    created_by = graphene.ID(required=True)
    created_at = graphene.DateTime(required=True)
    updated_at = graphene.DateTime(required=True)

    @staticmethod
    def resolve_id(root, info, **kwargs):
        value = root.get("id") if isinstance(root, dict) else getattr(root, "id", None)
        return str(value) if value is not None else None

    @staticmethod
    def resolve_created_by(root, info, **kwargs):
        value = (
            root.get("created_by")
            if isinstance(root, dict)
            else getattr(root, "created_by", None)
        )
        return str(value) if value is not None else None

    @staticmethod
    def resolve_created_at(root, info, **kwargs):
        return ensure_datetime(
            root.get("created_at") if isinstance(root, dict) else getattr(root, "created_at", None)
        )

    @staticmethod
    def resolve_updated_at(root, info, **kwargs):
        return ensure_datetime(
            root.get("updated_at") if isinstance(root, dict) else getattr(root, "updated_at", None)
        )

    @classmethod
    def from_model(cls, row: Optional[Dict[str, Any]]) -> Dict[str, Any]:
        """Map a ``tenant_tenant`` row to the GraphQL field names."""
        data = dict(row or {})
        for id_field in ("id", "created_by"):
            if data.get(id_field) is not None:
                data[id_field] = str(data[id_field])
        return data


class TenantOptionType(graphene.ObjectType):
    """One row of ``activeTenants``: the partition id, its name and whether it
    is the caller's primary membership (plan §8.1)."""

    id = graphene.ID(required=True)
    tenant_name = graphene.String(required=True)
    is_primary = graphene.Boolean(required=True)


class TenantListConnectionType(graphene.ObjectType):
    """Page of ``activeTenants`` rows."""

    items = graphene.List(graphene.NonNull(TenantOptionType), required=True)
    total = graphene.Int(required=True)
    limit = graphene.Int(required=True)
    offset = graphene.Int(required=True)


class UserTenantMembershipType(graphene.ObjectType):
    """用户 ↔ 租户 成员关系（参考 ``types/user.py`` 保持不变）."""

    id = graphene.ID(required=True)
    tenant_id = graphene.ID(required=True)
    user_id = graphene.ID(required=True)
    is_primary = graphene.Boolean(required=True)
    status = graphene.String(required=True, description="ACTIVE/PENDING/SUSPENDED")
    joined_at = graphene.DateTime(required=True)

    @staticmethod
    def resolve_id(root, info, **kwargs):
        value = root.get("id") if isinstance(root, dict) else getattr(root, "id", None)
        return str(value) if value is not None else None

    @staticmethod
    def resolve_tenant_id(root, info, **kwargs):
        value = (
            root.get("tenant_id") if isinstance(root, dict) else getattr(root, "tenant_id", None)
        )
        return str(value) if value is not None else None

    @staticmethod
    def resolve_user_id(root, info, **kwargs):
        value = (
            root.get("user_id") if isinstance(root, dict) else getattr(root, "user_id", None)
        )
        return str(value) if value is not None else None

    @staticmethod
    def resolve_joined_at(root, info, **kwargs):
        return ensure_datetime(
            root.get("joined_at") if isinstance(root, dict) else getattr(root, "joined_at", None)
        )

    @classmethod
    def from_model(cls, row: Optional[Dict[str, Any]]) -> Dict[str, Any]:
        """Map a ``tenant_user_tenant`` row to the GraphQL field names."""
        data = dict(row or {})
        for id_field in ("id", "tenant_id", "user_id"):
            if data.get(id_field) is not None:
                data[id_field] = str(data[id_field])
        return data


class UserTenantMembershipListConnectionType(graphene.ObjectType):
    """Page of ``userTenants`` rows."""

    items = graphene.List(graphene.NonNull(UserTenantMembershipType), required=True)
    total = graphene.Int(required=True)
    limit = graphene.Int(required=True)
    offset = graphene.Int(required=True)


class TenantMemberType(graphene.ObjectType):
    """One row of ``tenantMembers``: the membership plus the account it names."""

    id = graphene.ID(required=True, description="成员关系行 ID")
    user = graphene.Field(lambda: UserType, required=True)
    is_primary = graphene.Boolean(required=True)
    status = graphene.String(required=True, description="成员关系状态 ACTIVE/PENDING/SUSPENDED")
    joined_at = graphene.DateTime(required=True)

    @staticmethod
    def resolve_id(root, info, **kwargs):
        value = root.get("id") if isinstance(root, dict) else getattr(root, "id", None)
        return str(value) if value is not None else None

    @staticmethod
    def resolve_joined_at(root, info, **kwargs):
        return ensure_datetime(
            root.get("joined_at") if isinstance(root, dict) else getattr(root, "joined_at", None)
        )

    @classmethod
    def from_model(
        cls, membership: Optional[Dict[str, Any]], user: Optional[Dict[str, Any]]
    ) -> Dict[str, Any]:
        """Compose the member row from its membership row and its account row."""
        row = dict(membership or {})
        row["id"] = str(row.get("id")) if row.get("id") is not None else None
        row["user"] = UserType.from_model(user or {})
        return row


class TenantMemberListConnectionType(graphene.ObjectType):
    """Page of ``tenantMembers`` rows."""

    items = graphene.List(graphene.NonNull(TenantMemberType), required=True)
    total = graphene.Int(required=True)
    limit = graphene.Int(required=True)
    offset = graphene.Int(required=True)


class UserTenantStatusUpdateInput(graphene.InputObjectType):
    """成员关系状态修改输入（参考 ``types/user.py``；状态仅 ACTIVE/SUSPENDED）。"""

    user_id = graphene.ID(required=True, description="用户 ID")
    tenant_id = graphene.ID(required=True, description="租户 ID")
    status = graphene.String(required=True, description="ACTIVE/SUSPENDED")
