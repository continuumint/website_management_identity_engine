# -*- coding: utf-8 -*-
"""身份管理模块查询 Resolver（PRD-08 §A5.1）。

Resolver 层只调用 ``models/`` Repository 函数，不直接访问数据库。
数据域由 context 的 claims（R6）承担，绝不出现在输出类型 / kwargs / input args 中。
"""

from __future__ import annotations

import logging
from typing import Any, Dict, Optional

from ..models.user import UserRepository

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# 辅助函数
# ---------------------------------------------------------------------------


def _get_user_id(info: Any) -> Optional[str]:
    """从 GraphQL context 读取当前用户 ID。"""
    return info.context.get("user_id") or info.context.get("operator_id")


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
