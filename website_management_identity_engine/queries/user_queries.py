# -*- coding: utf-8 -*-
"""身份管理模块查询 Resolver（PRD-08 §A5.1）。

Resolver 层只调用 ``models/`` Repository 函数，不直接访问数据库。
数据域由 context 的 claims（R6）承担，绝不出现在输出类型 / kwargs / input args 中。
"""

from __future__ import annotations

import logging
from typing import Any, Dict, Optional

from silvaengine_utility.auth import get_operator_id

from ..models.exceptions import UserAccessDeniedError, UserValidationFailedError
from ..models.user import UserRepository
from ..mutations.tenant_mutations import _require_uuid
from ..types.user import UserSummaryByEmailType, UserType
from ..utils import access as user_access

logger = logging.getLogger(__name__)


USERS_DEFAULT_PAGE_SIZE = 20
USERS_MAX_PAGE_SIZE = 200


# ---------------------------------------------------------------------------
# 辅助函数
# ---------------------------------------------------------------------------


def _get_user_id(info: Any) -> Optional[str]:
    """从 GraphQL context 读取当前用户 ID。"""
    return info.context.get("user_id")


def _page_request(
    first: Optional[int], after: Optional[int]
) -> tuple[int, int]:
    """``users`` 的分页参数；越界或负值时抛 ``UserValidationFailedError``。"""
    limit = USERS_DEFAULT_PAGE_SIZE if first is None else int(first)
    if limit < 1 or limit > USERS_MAX_PAGE_SIZE:
        raise UserValidationFailedError(
            message=f"first 必须是 1 到 {USERS_MAX_PAGE_SIZE} 之间的整数。"
        )
    start = int(after) if after is not None else 0
    if start < 0:
        raise UserValidationFailedError(message="after 不能为负数。")
    return limit, start


def _coerce_enum(value: Any) -> Any:
    if hasattr(value, "value"):
        return value.value
    return value


# ---------------------------------------------------------------------------
# Query: me
# ---------------------------------------------------------------------------


def resolve_me(info: Any, **kwargs: Any) -> Optional[Dict[str, Any]]:
    """查询当前登录用户（从 ``info.context["user_id"]``）。"""
    user_id = _get_user_id(info)
    if not user_id:
        return None

    user = UserRepository.find_by_id(user_id)
    return user


# ---------------------------------------------------------------------------
# Query: authStatus (PRD-08 §A5.1 / §10.4 API-AUTH-013)
# ---------------------------------------------------------------------------


def resolve_auth_status(info: Any, **kwargs: Any) -> Dict[str, Any]:
    """检查当前 Token 是否有效（前端路由守卫使用）。

    从 ``info.context`` 读取 ``user_id`` 判断认证状态。
    若 ``user_id`` 存在则 Token 有效，否则无效。
    """
    user_id = _get_user_id(info)

    if not user_id:
        return {"is_valid": False, "expires_at": None, "user": None}

    # 读取用户信息
    user = UserRepository.find_by_id(user_id)

    # expires_at 从 context 读取（网关注入），缺省为 None
    expires_at = info.context.get("token_expires_at")

    return {
        "is_valid": user is not None,
        "expires_at": expires_at,
        "user": user,
        "user_id": user_id,
    }


# ---------------------------------------------------------------------------
# Query: users (plan §8.1)
# ---------------------------------------------------------------------------


def resolve_users(info: Any, **kwargs: Any) -> Dict[str, Any]:
    operator_id = get_operator_id(info)
    if not operator_id:
        raise UserAccessDeniedError(action="users")

    filter_input = kwargs.get("filter")
    wanted = dict(filter_input) if isinstance(filter_input, dict) else {}
    status = _coerce_enum(wanted.get("status")) or None
    search = wanted.get("search") or None
    role_code = wanted.get("role") or None
    filter_tenant = wanted.get("tenant_id") or None

    limit, start = _page_request(kwargs.get("first"), kwargs.get("after"))

    if user_access.is_platform_admin(info):
        scope_tenant = (
            _require_uuid(filter_tenant, "tenantId") if filter_tenant else None
        )
        page = UserRepository.list_accounts(
            scope="platform",
            limit=limit,
            offset=start,
            status=status,
            search=search,
            role_code=role_code,
            tenant_id=scope_tenant,
        )
        return {
            "items": [UserType.from_model(row) for row in page["items"]],
            "total": page["total"],
            "limit": page["limit"],
            "offset": page["offset"],
        }

    selected = (info.context or {}).get("tenant_id")
    if selected and user_access.is_tenant_admin(info, str(selected)):
        if filter_tenant and str(filter_tenant) != str(selected):
            return {"items": [], "total": 0, "limit": limit, "offset": start}
        page = UserRepository.list_accounts(
            scope="tenant",
            limit=limit,
            offset=start,
            status=status,
            search=search,
            role_code=role_code,
            tenant_id=str(selected),
        )
        return {
            "items": [UserType.from_model(row) for row in page["items"]],
            "total": page["total"],
            "limit": page["limit"],
            "offset": page["offset"],
        }

    user = UserRepository.find_by_id(str(operator_id))
    total = 1 if user else 0
    items_all = [UserType.from_model(user)] if user else []
    items = items_all[start:start + limit]
    return {"items": items, "total": total, "limit": limit, "offset": start}


# ---------------------------------------------------------------------------
# Query: userSummaryByEmail (plan §8.1)
# ---------------------------------------------------------------------------


def resolve_user_summary_by_email(
    info: Any, email: str, **kwargs: Any
) -> Any:
    if not user_access.is_platform_admin(info):
        raise UserAccessDeniedError(action="userSummaryByEmail")
    email_norm = str(email or "").strip()
    if "@" not in email_norm:
        raise UserValidationFailedError(message="email 必须包含 '@'。")
    user_id = UserRepository.find_by_email(email_norm)
    if not user_id:
        return None
    row = UserRepository.find_by_id(str(user_id))
    return UserSummaryByEmailType.from_model(row) if row else None
