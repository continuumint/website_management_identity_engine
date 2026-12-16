# -*- coding: utf-8 -*-
"""Tenant registry and membership queries (plan §8.1, package I-1.3).

``activeTenants`` returns the registry to a platform admin and the caller's
memberships to anyone else; ``userTenants`` returns the memberships of one
account (the caller's own, or any account for a platform admin);
``tenantMembers`` lists the live accounts of one tenant. The write permission
gate of plan §6 is shared with ``mutations/tenant_mutations.py``.
"""
from __future__ import annotations

from typing import Any, Dict

from silvaengine_utility.auth import get_operator_id

from ..models.exceptions import UserAccessDeniedError, UserValidationFailedError
from ..models.tenant import UserTenantRepository
from ..models.user import UserRepository
from ..types.tenant import TenantMemberType
from ..utils import access as user_access
from ..mutations.tenant_mutations import _require_uuid, _resolve_membership_scope


def resolve_active_tenants(info: Any, **kwargs: Any) -> Dict[str, Any]:
    """可选租户清单（平台管理员全量注册租户；其余账户取自己的成员关系）。"""
    operator_id = get_operator_id(info)
    if not operator_id:
        raise UserAccessDeniedError(action="activeTenants")
    return UserTenantRepository.list_tenants(
        str(operator_id),
        limit=kwargs.get("limit") or 100,
        offset=kwargs.get("offset") or 0,
        all_tenants=user_access.is_platform_admin(info),
    )


def resolve_user_tenants(info: Any, user_id: str, **kwargs: Any) -> Dict[str, Any]:
    """某用户的多租户成员关系（本人或平台管理员，fail-closed）。"""
    user_id = _require_uuid(user_id, "userId")
    operator_id = get_operator_id(info)
    if not operator_id:
        raise UserAccessDeniedError(action="userTenants")
    if str(operator_id) != user_id and not user_access.is_platform_admin(info):
        raise UserAccessDeniedError(action="userTenants")
    return UserTenantRepository.list_for_user(
        user_id, limit=kwargs.get("limit") or 20, offset=kwargs.get("offset") or 0
    )


def resolve_tenant_members(info: Any, tenant_id: str, **kwargs: Any) -> Dict[str, Any]:
    """目标租户的成员列表（平台管理员或该租户管理员，plan §8.1）。"""
    tenant_id = _require_uuid(tenant_id, "tenantId")
    _resolve_membership_scope(info, tenant_id, "tenantMembers")

    page = UserTenantRepository.list_members(
        tenant_id,
        limit=kwargs.get("limit") or 200,
        offset=kwargs.get("offset") or 0,
    )
    users = UserRepository.find_by_ids([row["user_id"] for row in page["items"]])
    return {
        "items": [
            TenantMemberType.from_model(row, users.get(str(row["user_id"])))
            for row in page["items"]
        ],
        "total": page["total"],
        "limit": page["limit"],
        "offset": page["offset"],
    }
