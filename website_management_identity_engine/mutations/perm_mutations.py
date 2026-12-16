# -*- coding: utf-8 -*-
"""平台角色 Mutation（plan §8.2）：``assignUserRole`` 与 ``revokeUserRole``，仅平台管理员可写。

可分配的角色只有 ``platform:super_admin``；平台管理员不能撤收自己持有的平台角色。
每次执行写一行 ``audit_user_event``，操作人来自校验后的 claims。
"""

from __future__ import annotations

import logging
from typing import Any, Dict, Optional

import graphene
from silvaengine_utility.auth import get_operator_id
from silvaengine_utility.idempotency import idempotent_mutation

from ..models.exceptions import (
    PermValidationError,
    UserAccessDeniedError,
    UserNotFoundError,
)
from ..models.role import RoleRepository
from ..models.user import UserRepository
from ..models.user_role import UserRoleRepository
from ..queries.perm_queries import parse_uuid
from ..types.user import UserType
from ..utils.access import _write_audit_log, is_platform_admin
from ..utils.utils import PLATFORM_SUPER_ADMIN_CODE

logger = logging.getLogger(__name__)


def _require_platform_role(role_id: str, operation: str) -> Dict[str, Any]:
    role = RoleRepository.find_by_id(role_id)
    if not role:
        raise PermValidationError(message="角色不存在或已删除。")
    if role.get("code") != PLATFORM_SUPER_ADMIN_CODE:
        raise PermValidationError(
            message=f"仅可分配或撤收平台角色 {PLATFORM_SUPER_ADMIN_CODE}（{operation}）。"
        )
    return role


class AssignUserRole(graphene.Mutation):
    """平台管理员把 ``platform:super_admin`` 分配给一个账户。"""

    class Arguments:
        user_id = graphene.ID(required=True, description="用户 ID")
        role_id = graphene.ID(required=True, description="角色 ID")
        idempotency_key = graphene.ID(required=True, description="幂等键")

    Output = UserType

    @staticmethod
    @idempotent_mutation("AssignUserRole")
    def mutate(
        root: Any,
        info: Any,
        user_id: str,
        role_id: str,
        idempotency_key: Optional[str] = None,
        **kwargs: Any,
    ) -> Dict[str, Any]:
        if not is_platform_admin(info):
            raise UserAccessDeniedError(action="assignUserRole")
        operator_id = get_operator_id(info)
        user_id = parse_uuid(user_id, "user_id", "assignUserRole")
        role_id = parse_uuid(role_id, "role_id", "assignUserRole")
        role = _require_platform_role(role_id, "assignUserRole")
        target = UserRepository.find_by_id(user_id)
        if not target:
            raise UserNotFoundError(user_id=user_id)

        UserRoleRepository.assign(user_id, role_id, assigned_by=operator_id)

        _write_audit_log(
            info,
            user_id,
            "Create",
            "UserRole",
            user_id,
            f"管理员为用户 {target.get('username')} 分配平台角色 {role['code']}",
            after_data={"userId": user_id, "roleId": role_id},
        )
        return UserType.from_model(UserRepository.find_by_id(user_id))


class RevokeUserRole(graphene.Mutation):
    """平台管理员撤收一个账户的 ``platform:super_admin``，不能撤收自己的。"""

    class Arguments:
        user_id = graphene.ID(required=True, description="用户 ID")
        role_id = graphene.ID(required=True, description="角色 ID")
        idempotency_key = graphene.ID(required=True, description="幂等键")

    Output = UserType

    @staticmethod
    @idempotent_mutation("RevokeUserRole")
    def mutate(
        root: Any,
        info: Any,
        user_id: str,
        role_id: str,
        idempotency_key: Optional[str] = None,
        **kwargs: Any,
    ) -> Dict[str, Any]:
        if not is_platform_admin(info):
            raise UserAccessDeniedError(action="revokeUserRole")
        operator_id = parse_uuid(get_operator_id(info), "operator_id", "revokeUserRole")
        user_id = parse_uuid(user_id, "user_id", "revokeUserRole")
        if user_id == operator_id:
            raise PermValidationError(message="平台管理员不能撤收自己持有的平台角色。")
        role_id = parse_uuid(role_id, "role_id", "revokeUserRole")
        role = _require_platform_role(role_id, "revokeUserRole")
        target = UserRepository.find_by_id(user_id)
        if not target:
            raise UserNotFoundError(user_id=user_id)

        UserRoleRepository.revoke(user_id, role_id)

        _write_audit_log(
            info,
            user_id,
            "Delete",
            "UserRole",
            user_id,
            f"管理员撤收用户 {target.get('username')} 的平台角色 {role['code']}",
            before_data={"userId": user_id, "roleId": role_id},
        )
        return UserType.from_model(UserRepository.find_by_id(user_id))


class PlatformRoleMutations(graphene.ObjectType):
    assign_user_role = AssignUserRole.Field(
        required=True, description="平台管理员分配平台角色"
    )
    revoke_user_role = RevokeUserRole.Field(
        required=True, description="平台管理员撤收平台角色"
    )
