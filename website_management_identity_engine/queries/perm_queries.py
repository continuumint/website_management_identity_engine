# -*- coding: utf-8 -*-
"""平台角色查询（plan §8.1）：``roles`` 与 ``userRoles``，仅平台管理员可读。

本项目只有一个平台角色 ``platform:super_admin``；带租户列的角色行不属于本项目，
``roles`` 只列出租户列为空且未删除的行。
"""

from __future__ import annotations

import logging
import uuid
from typing import Any, Dict, List, Optional, Tuple

import graphene
from silvaengine_connections import ConnectionPoolManager
from silvaengine_utility.pagination import (
    DEFAULT_PAGE_SIZE,
    MAX_PAGE_LIMIT,
    build_connection,
    decode_cursor,
)
from sqlalchemy import text

from ..models.exceptions import (
    PermValidationError,
    UserAccessDeniedError,
    UserNotFoundError,
)
from ..models.role import RoleRepository
from ..models.user import UserRepository
from ..models.user_role import UserRoleRepository
from ..types.perm import RoleConnectionType, RoleFilterInput, RoleType
from ..utils.access import is_platform_admin

logger = logging.getLogger(__name__)

POOL = "postgres_main"

SQL_PLATFORM_ROLE_PAGE = """
SELECT id, code, name, description, is_preset, data_scope, status, created_at, updated_at
FROM tenant_perm_role
WHERE deleted_at IS NULL AND tenant_id IS NULL{conditions}
ORDER BY created_at DESC
LIMIT :limit OFFSET :offset
"""

SQL_PLATFORM_ROLE_TOTAL = """
SELECT COUNT(*) AS total
FROM tenant_perm_role
WHERE deleted_at IS NULL AND tenant_id IS NULL{conditions}
"""


def parse_uuid(value: Any, name: str, operation: str) -> str:
    """``value`` 的规范 UUID 文本；不是 UUID 时抛 ``PermValidationError``。"""
    try:
        return str(uuid.UUID(str(value or "").strip()))
    except (ValueError, AttributeError, TypeError) as error:
        raise PermValidationError(
            message=f"{name} 不是合法的 UUID（{operation}）。"
        ) from error


def _ilike(value: str) -> str:
    escaped = str(value).replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"%{escaped}%"


def _role_conditions(filter: Optional[Dict[str, Any]]) -> Tuple[str, Dict[str, Any]]:
    wanted: Dict[str, Any] = dict(filter) if isinstance(filter, dict) else {}
    conditions = ""
    params: Dict[str, Any] = {}
    if wanted.get("status"):
        conditions += " AND status = :status"
        params["status"] = wanted["status"]
    if wanted.get("code"):
        conditions += " AND code ILIKE :code"
        params["code"] = _ilike(wanted["code"])
    if wanted.get("name"):
        conditions += " AND name ILIKE :name"
        params["name"] = _ilike(wanted["name"])
    return conditions, params


def resolve_roles(
    info: Any,
    filter: Optional[Dict[str, Any]] = None,
    first: Optional[int] = None,
    after: Optional[str] = None,
    **kwargs: Any,
) -> Dict[str, Any]:
    """平台角色列表（Relay Connection 分页）。"""
    if not is_platform_admin(info):
        raise UserAccessDeniedError(action="roles")
    conditions, params = _role_conditions(filter)
    limit = min(first if first and first > 0 else DEFAULT_PAGE_SIZE, MAX_PAGE_LIMIT)
    offset = decode_cursor(after)
    with ConnectionPoolManager().connection(POOL) as conn:
        rows = (
            conn.execute(
                text(SQL_PLATFORM_ROLE_PAGE.format(conditions=conditions)),
                {**params, "limit": limit, "offset": offset},
            )
            .mappings()
            .all()
        )
        counted = (
            conn.execute(
                text(SQL_PLATFORM_ROLE_TOTAL.format(conditions=conditions)), params
            )
            .mappings()
            .first()
        )
        total = int(counted["total"]) if counted else 0
    items = [RoleType.from_model(dict(row)) for row in rows]
    return build_connection(items, total, first, after)


def resolve_user_roles(info: Any, user_id: str, **kwargs: Any) -> List[str]:
    """账户持有的角色 code 列表。"""
    if not is_platform_admin(info):
        raise UserAccessDeniedError(action="userRoles")
    user_id = parse_uuid(user_id, "user_id", "userRoles")
    if not UserRepository.find_by_id(user_id):
        raise UserNotFoundError(user_id=user_id)
    codes: List[str] = []
    for assignment in UserRoleRepository.find_by_user(user_id):
        role = RoleRepository.find_by_id(str(assignment["role_id"]))
        if role and role.get("code"):
            codes.append(str(role["code"]))
    return codes


class PlatformRoleQueries(graphene.ObjectType):
    roles = graphene.Field(
        RoleConnectionType,
        filter=graphene.Argument(RoleFilterInput),
        first=graphene.Int(),
        after=graphene.String(),
        description="平台角色列表（仅平台管理员）",
    )
    user_roles = graphene.List(
        graphene.String,
        user_id=graphene.ID(required=True),
        description="账户持有的角色 code（仅平台管理员）",
    )

    def resolve_roles(self, info: Any, **kwargs: Any) -> Any:
        return resolve_roles(info, **kwargs)

    def resolve_user_roles(self, info: Any, user_id: str, **kwargs: Any) -> Any:
        return resolve_user_roles(info, user_id, **kwargs)
