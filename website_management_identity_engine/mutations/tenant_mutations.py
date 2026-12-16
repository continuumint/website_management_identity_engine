# -*- coding: utf-8 -*-
"""Tenant registry and membership mutations (plan §8.2, package I-1.3).

``RegisterTenant``, ``AddUserToTenant``, ``UpdateUserTenantStatus``
and ``RemoveUserFromTenant``. The membership SQL is lifted from the reference
membership model and its mutations; ``registerTenant`` is new because the
reference had no way to register a partition (plan §4.3).

Write permission: a platform admin reaches every registered tenant; a tenant
admin reaches the selected tenant only (plan §6, checked on the database on
every call). Every mutation writes one ``audit_user_event`` row that names the
operator.
"""
from __future__ import annotations

import uuid
from typing import Any, Optional

import graphene
from silvaengine_utility.auth import get_operator_id, require_operator_id
from silvaengine_utility.idempotency import idempotent_mutation

from ..models.exceptions import (
    UserAccessDeniedError,
    UserNotFoundError,
    UserValidationFailedError,
)
from ..models.tenant import TenantRepository, UserTenantRepository
from ..models.user import UserRepository
from ..types.tenant import (
    TenantType,
    UserTenantMembershipType,
    UserTenantStatusUpdateInput,
)
from ..utils import access as user_access
from ..utils.access import _write_audit_log

TENANT_NAME_LIMIT = 255


def _require_platform_admin(info: Any, action: str) -> None:
    """Only the platform admin may register partitions (plan §6)."""
    if not user_access.is_platform_admin(info):
        raise UserAccessDeniedError(action=action)


def _resolve_membership_scope(info: Any, tenant_id: str, action: str) -> None:
    """Platform admin passes for any tenant; a tenant admin only for the
    tenant the token checker selected for this request (plan §6)."""
    if user_access.is_platform_admin(info):
        return
    operator_id = get_operator_id(info)
    selected = (info.context or {}).get("tenant_id")
    if (
        operator_id
        and selected
        and str(selected) == str(tenant_id)
        and user_access.is_tenant_admin(info, tenant_id)
    ):
        return
    raise UserAccessDeniedError(action=action)


def _require_uuid(value: Any, label: str) -> str:
    try:
        return str(uuid.UUID(str(value)))
    except (ValueError, AttributeError, TypeError):
        raise UserValidationFailedError(message=f"{label} 必须是 UUID。")


def _require_tenant_name(value: Optional[str]) -> str:
    name = str(value or "").strip()
    if not name:
        raise UserValidationFailedError(message="租户名称不能为空。")
    if len(name) > TENANT_NAME_LIMIT:
        raise UserValidationFailedError(
            message=f"租户名称不能超过 {TENANT_NAME_LIMIT} 个字符。"
        )
    return name


def _require_registered_tenant(tenant_id: str) -> None:
    if not TenantRepository.is_registered_active(tenant_id):
        raise UserValidationFailedError(message=f"租户不存在或未开放: {tenant_id}")


def _target_name(user_id: str) -> str:
    """Account name for the audit content; a stale membership of a deleted
    account is named by its id."""
    target = UserRepository.find_by_id(str(user_id))
    return str(target["username"]) if target else str(user_id)


class RegisterTenant(graphene.Mutation):
    """平台管理员把网关分区登记为租户（``tenant_tenant``, plan §5/§8.2）。"""

    class Arguments:
        part_id = graphene.ID(required=True, description="租户 ID（网关 Part-Id，UUID）")
        tenant_name = graphene.String(required=True, description="租户名称")
        idempotency_key = graphene.ID(required=True, description="幂等键")

    Output = TenantType

    @staticmethod
    @idempotent_mutation("RegisterTenant")
    def mutate(
        root: Any,
        info: Any,
        part_id: str,
        tenant_name: str,
        idempotency_key: Optional[str] = None,
        **kwargs: Any,
    ) -> Dict[str, Any]:
        operator_id = require_operator_id(info, "RegisterTenant")
        _require_platform_admin(info, "RegisterTenant")
        tenant_id = _require_uuid(part_id, "partId")
        name = _require_tenant_name(tenant_name)

        row = TenantRepository.register(tenant_id, name, operator_id)

        _write_audit_log(
            info,
            str(operator_id),
            "Create",
            "Tenant",
            tenant_id,
            f"平台管理员注册租户 {name}",
            after_data=TenantType.from_model(row),
        )
        return TenantType.from_model(row)


class AddUserToTenant(graphene.Mutation):
    """管理员直接把用户加入目标租户（ACTIVE；同一成员关系重复调用幂等）。"""

    class Arguments:
        user_id = graphene.ID(required=True, description="目标用户 ID")
        tenant_id = graphene.ID(required=True, description="目标租户 ID")
        idempotency_key = graphene.ID(required=True, description="幂等键")

    Output = UserTenantMembershipType

    @staticmethod
    @idempotent_mutation("AddUserToTenant")
    def mutate(
        root: Any,
        info: Any,
        user_id: str,
        tenant_id: str,
        idempotency_key: Optional[str] = None,
        **kwargs: Any,
    ) -> Dict[str, Any]:
        operator_id = require_operator_id(info, "AddUserToTenant")
        tenant_id = _require_uuid(tenant_id, "tenantId")
        _resolve_membership_scope(info, tenant_id, "AddUserToTenant")
        # find_by_id 过滤了已删除账户，故软删除账户不可再被加入任何租户。
        target = UserRepository.find_by_id(str(user_id))
        if not target:
            raise UserNotFoundError(user_id=str(user_id))
        _require_registered_tenant(tenant_id)

        row = UserTenantRepository.add_or_activate(str(user_id), tenant_id, operator_id)

        _write_audit_log(
            info,
            str(target.get("id")),
            "Create",
            "UserTenantMembership",
            str(row["id"]),
            f"管理员将用户 {target.get('username')} 加入租户 {tenant_id}",
            after_data=UserTenantMembershipType.from_model(row),
        )
        return UserTenantMembershipType.from_model(row)


class UpdateUserTenantStatus(graphene.Mutation):
    """管理员修改成员关系状态（ACTIVE/SUSPENDED，plan §8.2）。"""

    class Arguments:
        input = graphene.Argument(UserTenantStatusUpdateInput, required=True, description="状态修改输入")
        idempotency_key = graphene.ID(required=True, description="幂等键")

    Output = UserTenantMembershipType

    @staticmethod
    @idempotent_mutation("UpdateUserTenantStatus")
    def mutate(
        root: Any,
        info: Any,
        input: UserTenantStatusUpdateInput,
        idempotency_key: Optional[str] = None,
        **kwargs: Any,
    ) -> Dict[str, Any]:
        operator_id = require_operator_id(info, "UpdateUserTenantStatus")
        tenant_id = _require_uuid(input.tenant_id, "tenantId")
        _resolve_membership_scope(info, tenant_id, "UpdateUserTenantStatus")

        existing = UserTenantRepository.get(str(input.user_id), tenant_id)
        if not existing:
            raise UserValidationFailedError(message="该成员关系不存在。")
        row = UserTenantRepository.set_status(
            str(input.user_id), tenant_id, str(input.status), operator_id
        )
        if not row:
            raise UserValidationFailedError(message="该成员关系不存在。")
        target_name = _target_name(input.user_id)

        _write_audit_log(
            info,
            str(existing.get("user_id")),
            "Update",
            "UserTenantMembership",
            str(row["id"]),
            f"管理员设置用户 {target_name} 在租户 {tenant_id} 的成员状态为 {input.status}",
            before_data=UserTenantMembershipType.from_model(existing),
            after_data=UserTenantMembershipType.from_model(row),
        )
        return UserTenantMembershipType.from_model(row)


class RemoveUserFromTenant(graphene.Mutation):
    """管理员删除一条成员关系：行直接删除，供管理动作移出（plan §8.2）。"""

    class Arguments:
        user_id = graphene.ID(required=True, description="目标用户 ID")
        tenant_id = graphene.ID(required=True, description="目标租户 ID")
        idempotency_key = graphene.ID(required=True, description="幂等键")

    Output = graphene.Boolean

    @staticmethod
    @idempotent_mutation("RemoveUserFromTenant")
    def mutate(
        root: Any,
        info: Any,
        user_id: str,
        tenant_id: str,
        idempotency_key: Optional[str] = None,
        **kwargs: Any,
    ) -> bool:
        operator_id = require_operator_id(info, "RemoveUserFromTenant")
        tenant_id = _require_uuid(tenant_id, "tenantId")
        _resolve_membership_scope(info, tenant_id, "RemoveUserFromTenant")

        existing = UserTenantRepository.get(str(user_id), tenant_id)
        if not existing:
            raise UserValidationFailedError(message="该成员关系不存在。")
        if not UserTenantRepository.remove_membership(str(user_id), tenant_id):
            raise UserValidationFailedError(message="该成员关系不存在。")
        target_name = _target_name(user_id)

        _write_audit_log(
            info,
            str(existing.get("user_id")),
            "Delete",
            "UserTenantMembership",
            str(existing["id"]),
            f"管理员将用户 {target_name} 移出租户 {tenant_id}",
            before_data=UserTenantMembershipType.from_model(existing),
        )
        return True
