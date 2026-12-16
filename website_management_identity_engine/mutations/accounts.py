# -*- coding: utf-8 -*-
"""账户管理 Mutation（I-1.2）。

``CreateUser``/``UpdateUserProfile``/``UpdateUserByAdmin``/``DeleteUser``、
``ChangePassword``/``AdminResetPassword``、``EnableUser``/``DisableUser``/
``UnlockUser`` 来自参考 ``user_mutations.py``；``AdminDisableMfa`` 让平台管理员
不停用目标账户密码即可停用其 MFA 因子（证据行 I-MFA-02）。

写权限闸（plan §6）统一由 ``_resolve_write_scope`` 承担：平台管理员放行全量，
租户管理员只能作用于所选租户的 ACTIVE 成员且该成员不持有平台角色
（``access.tenant_admin_over_user``）。身份只取自 ``proof`` 校验后的 claims。
每次管理员操作写一行 ``audit_user_event``；审计 JSON 不带 ``password_hash``。
"""
from __future__ import annotations

import logging
import uuid
from typing import Any, Dict, Optional

import graphene
import pendulum
from silvaengine_connections import ConnectionPoolManager
from silvaengine_utility.auth import get_operator_id, require_operator_id
from silvaengine_utility.idempotency import idempotent_mutation
from sqlalchemy import text

from ..authorizer import load_platform_roles
from ..models.exceptions import (
    AuthMfaFactorNotBelongError,
    AuthMfaNotFoundError,
    AuthPasswordMismatchError,
    AuthPasswordReuseError,
    UserAccessDeniedError,
    UserNotFoundError,
    UserStatusConflictError,
    UserValidationFailedError,
)
from ..models.mfa import MfaFactorRepository
from ..models.password_history import PasswordHistoryRepository
from ..models.session import UserSessionRepository
from ..models.user import UserRepository
from ..types.auth import ChangePasswordInput
from ..types.user import (
    DeletePayloadType,
    UserAdminCreateInput,
    UserProfileUpdateInput,
    UserUpdateInput,
    UserType,
)
from ..utils import access as user_access
from ..utils.access import _check_password_strength, _write_audit_log
from ..utils.security import verify_password

logger = logging.getLogger(__name__)

# 守卫查询的连接池：tenant_user 与 tenant_perm_* 同库（对齐 perm_engine POOL）
_GUARD_POOL = "postgres_main"

# CreateUser 租户关联插入：新建用户时同步写入 tenant_user_tenant 成员记录，
# 确保新建用户进入租户成员体系（plan §6：租户管理员建户即加入所选租户）。
# UNIQUE(user_id, tenant_id) 约束冲突时幂等跳过。
SQL_INSERT_USER_TENANT = """
INSERT INTO tenant_user_tenant (
    user_id, tenant_id, is_primary, status, added_by
) VALUES (
    CAST(:user_id AS UUID), CAST(:tenant_id AS UUID), FALSE, 'ACTIVE', CAST(:added_by AS UUID)
)
ON CONFLICT (user_id, tenant_id) DO NOTHING
"""


# ---------------------------------------------------------------------------
# 辅助函数
# ---------------------------------------------------------------------------


def _check_user_admin_permission(info: Any) -> bool:
    """校验当前用户是否拥有平台级用户管理权限。

    平台作用域闸规则（plan §6）：持有 ``platform:super_admin`` 的有效分配
    → 全量放行。租户级成员关系不通过此函数放行，走 ``_resolve_write_scope``
    的租户管理员分支。

    Args:
        info: GraphQL resolve info。

    Returns:
        True 如果用户拥有平台级用户域操作权限，否则 False。
    """
    return user_access.is_platform_admin(info)


def _resolve_write_scope(
    info: Any, action: str
) -> Dict[str, Any]:
    """统一写权限闸：平台管理员放行全量，租户管理员放行所选租户。

    返回 dict 含：
    - ``is_platform``: True=平台级管理员（全量）；False=租户管理员
    - ``tenant_id``: 租户管理员所选的租户（平台级为 None）

    平台管理员经 ``_check_user_admin_permission`` 放行；租户管理员经
    ``is_tenant_admin``（所选租户的 ACTIVE 成员关系）放行。两者均不满足时
    抛出 ``UserAccessDeniedError``。
    """
    if _check_user_admin_permission(info):
        return {"is_platform": True, "tenant_id": None}
    operator_id = get_operator_id(info)
    tenant_id = (info.context or {}).get("tenant_id")
    if operator_id and tenant_id and user_access.is_tenant_admin(info, str(tenant_id)):
        return {"is_platform": False, "tenant_id": str(tenant_id)}
    raise UserAccessDeniedError(action=action)


def _caller_is_super_admin(info: Any) -> bool:
    """调用者是否持有预置超管角色（角色记录单查询）。"""
    user_id = get_operator_id(info)
    if not user_id:
        return False
    return bool(load_platform_roles(str(user_id)))


def _user_holds_super_admin_role(user_id: str) -> bool:
    """目标用户是否持有预置超管角色（防弱矩阵管理员重置超管密码）。"""
    return bool(load_platform_roles(str(user_id)))


def _normalize_department_id(value: Optional[str]) -> Optional[str]:
    """规范化 department_id：非合法 UUID 时返回 None。

    组织架构模块尚未落地，前端可能传入部门名称（如 "product"）而非 UUID。
    tenant_user.department_id 列类型为 UUID，非 UUID 值会导致插入失败。
    当组织架构模块上线后，前端应传入真实部门 UUID，此处校验仍然有效。
    """
    if not value:
        return None
    try:
        uuid.UUID(str(value))
        return str(value)
    except (ValueError, TypeError):
        return None


# ---------------------------------------------------------------------------
# CreateUser
# ---------------------------------------------------------------------------


class CreateUser(graphene.Mutation):
    """管理员创建用户（统一用户 CRUD 入口）。

    ``password`` 必填，按密码策略校验后作为初始密码；新账户状态为 ACTIVE
    （plan §8.3）。
    """

    class Arguments:
        input = graphene.Argument(UserAdminCreateInput, required=True, description="管理员创建用户输入")
        idempotency_key = graphene.ID(required=True, description="幂等键")

    Output = UserType

    @staticmethod
    @idempotent_mutation("CreateUser")
    def mutate(
        root: Any,
        info: Any,
        input: UserAdminCreateInput,
        idempotency_key: Optional[str] = None,
        **kwargs: Any,
    ) -> Dict[str, Any]:
        operator_id = require_operator_id(info, "CreateUser")
        # 统一写权限闸：平台管理员放行全量，租户管理员放行所选租户
        write_scope = _resolve_write_scope(info, "CreateUser")
        is_platform_admin = write_scope["is_platform"]

        username = (input.username or "").strip()
        if not username:
            raise UserValidationFailedError(message="用户名不能为空。")
        display_name = (input.display_name or "").strip()
        if not display_name:
            raise UserValidationFailedError(message="显示名不能为空。")

        # 租户归属（plan §6）：租户管理员不得传 tenantId，新账户加入其所选租户；
        # 平台管理员可传 tenantId，不传则新账户不属于任何租户。
        target_tenant_id = str(input.tenant_id) if input.tenant_id else None
        if not is_platform_admin:
            if target_tenant_id:
                raise UserValidationFailedError(
                    message="租户管理员创建用户不得指定租户。"
                )
            target_tenant_id = write_scope["tenant_id"]

        _check_password_strength(input.password)

        data: Dict[str, Any] = {
            "username": username,
            "display_name": display_name,
            "email": input.email,
            "phone": input.phone,
            "password": input.password,
            "status": "ACTIVE",
            "created_by": operator_id,
            "job_title": input.job_title,
        }

        result = UserRepository.insert(data)

        # 租户关联：写入 tenant_user_tenant 成员记录，确保新建用户
        # 进入租户成员体系。
        if target_tenant_id:
            with ConnectionPoolManager().connection(_GUARD_POOL) as conn:
                conn.execute(
                    text(SQL_INSERT_USER_TENANT),
                    {
                        "user_id": str(result.get("id")),
                        "tenant_id": target_tenant_id,
                        "added_by": operator_id,
                    },
                )

        _write_audit_log(
            info,
            str(result.get("id")),
            "Create",
            "User",
            str(result.get("id")),
            f"管理员创建用户 {username}",
            after_data=UserType.from_model(result),
        )

        return UserType.from_model(result)


# ---------------------------------------------------------------------------
# UpdateUserProfile / UpdateUserByAdmin
# ---------------------------------------------------------------------------


class UpdateUserProfile(graphene.Mutation):
    """用户更新自己的个人信息。"""

    class Arguments:
        input = graphene.Argument(UserProfileUpdateInput, required=True, description="更新输入")
        idempotency_key = graphene.ID(required=True, description="幂等键")

    Output = UserType

    @staticmethod
    @idempotent_mutation("UpdateUserProfile")
    def mutate(
        root: Any,
        info: Any,
        input: UserProfileUpdateInput,
        idempotency_key: Optional[str] = None,
        **kwargs: Any,
    ) -> Dict[str, Any]:
        user_id = require_operator_id(info, "UpdateUserProfile")

        existing = UserRepository.find_by_id(user_id)
        if not existing:
            raise UserNotFoundError(user_id=user_id)

        update_data: Dict[str, Any] = {
            "email": input.email,
            "phone": input.phone,
            "display_name": input.display_name,
            "avatar_url": input.avatar_url,
            "updated_by": user_id,
        }

        result = UserRepository.update(user_id, update_data)

        _write_audit_log(
            info,
            user_id,
            "Update",
            "User",
            user_id,
            f"用户 {existing.get('username')} 更新个人信息",
            before_data=UserType.from_model(existing),
            after_data=UserType.from_model(result),
        )

        return UserType.from_model(result)


class UpdateUserByAdmin(graphene.Mutation):
    """管理员更新用户信息。"""

    class Arguments:
        id = graphene.ID(required=True, description="用户 ID")
        input = graphene.Argument(UserUpdateInput, required=True, description="更新输入")
        idempotency_key = graphene.ID(required=True, description="幂等键")

    Output = UserType

    @staticmethod
    @idempotent_mutation("UpdateUserByAdmin")
    def mutate(
        root: Any,
        info: Any,
        id: str,
        input: UserUpdateInput,
        idempotency_key: Optional[str] = None,
        **kwargs: Any,
    ) -> Dict[str, Any]:
        operator_id = require_operator_id(info, "UpdateUserByAdmin")
        # 统一写权限闸：平台管理员放行全量，租户管理员放行所选租户
        write_scope = _resolve_write_scope(info, "UpdateUserByAdmin")
        is_platform_admin = write_scope["is_platform"]

        existing = UserRepository.find_by_id(id)
        if not existing:
            raise UserNotFoundError(user_id=id)

        # 租户管理员数据隔离：目标用户须是所选租户的 ACTIVE 成员且无平台角色
        if not is_platform_admin:
            if not user_access.tenant_admin_over_user(info, str(id)):
                raise UserAccessDeniedError(action="UpdateUserByAdmin")

        update_data: Dict[str, Any] = {
            "username": input.username,
            "email": input.email,
            "phone": input.phone,
            "status": input.status,
            "security_level": input.security_level,
            "department_id": _normalize_department_id(input.department_id),
            "job_title": input.job_title,
            "mfa_enabled": input.mfa_enabled,
            "updated_by": operator_id,
        }

        result = UserRepository.update(id, update_data)

        _write_audit_log(
            info,
            id,
            "Update",
            "User",
            id,
            f"管理员更新用户 {existing.get('username')}",
            before_data=UserType.from_model(existing),
            after_data=UserType.from_model(result),
        )

        return UserType.from_model(result)


# ---------------------------------------------------------------------------
# DeleteUser
# ---------------------------------------------------------------------------


def _cascade_perm_cleanup_for_deleted_user(
    user_id: str,
) -> None:
    """删除用户后级联清理关联数据。

    与 ``DeleteUser`` 的软删链路配套，清理项对齐 perm 引擎
    ``_execute_gdpr_erasure_cascade`` 的语义，只保留本平台的表（plan §5）：

    1. 撤销用户全部会话（``tenant_user_session``，写 ``revoked_at``）
    2. 移除用户-角色绑定（硬删，perm 侧同表同为硬删语义）

    跨引擎直写 perm 表；SQL 形态与各引擎模型层保持一致（``user_id``
    参数直传，不额外 CAST）；任一步骤失败仅 ``logger.warning`` 降级，
    不阻塞用户删除主流程。
    """
    now = pendulum.now("UTC")

    statements = (
        (
            "user_session",
            """
UPDATE tenant_user_session SET revoked_at = :revoked_at, updated_at = :updated_at
WHERE user_id = :user_id
  AND revoked_at IS NULL AND deleted_at IS NULL
""",
            {"user_id": user_id, "revoked_at": now, "updated_at": now},
        ),
        (
            "user_role",
            """
DELETE FROM tenant_perm_user_role
WHERE user_id = :user_id
""",
            {"user_id": user_id},
        ),
    )

    # 单连接顺序执行（pgconn 逐语句自动提交）；每步独立 try/except，
    # 不因某项清理失败而回滚用户删除。
    with ConnectionPoolManager().connection(UserRepository.POOL) as conn:
        for label, sql, params in statements:
            try:
                conn.execute(text(sql), params)
            except Exception as exc:
                logger.warning(
                    "user delete cascade %s failed for user %s: %s",
                    label, user_id, exc,
                )


class DeleteUser(graphene.Mutation):
    """软删除用户。"""

    class Arguments:
        id = graphene.ID(required=True, description="用户 ID")
        idempotency_key = graphene.ID(required=True, description="幂等键")

    Output = DeletePayloadType

    @staticmethod
    @idempotent_mutation("DeleteUser")
    def mutate(
        root: Any,
        info: Any,
        id: str,
        idempotency_key: Optional[str] = None,
        **kwargs: Any,
    ) -> Dict[str, Any]:
        operator_id = require_operator_id(info, "DeleteUser")
        write_scope = _resolve_write_scope(info, "DeleteUser")
        is_platform_admin = write_scope["is_platform"]

        existing = UserRepository.find_by_id(id)
        if not existing:
            raise UserNotFoundError(user_id=id)

        # 租户管理员数据隔离：目标用户须是所选租户的 ACTIVE 成员且无平台角色
        if not is_platform_admin:
            if not user_access.tenant_admin_over_user(info, str(id)):
                raise UserAccessDeniedError(action="DeleteUser")

        UserRepository.soft_delete(id, operator_id)

        # 级联清理：撤销全部会话、移除角色绑定
        try:
            _cascade_perm_cleanup_for_deleted_user(id)
        except Exception as exc:
            logger.warning(
                "deleteUser cascade failed for user %s: %s", id, exc
            )

        _write_audit_log(
            info,
            id,
            "Delete",
            "User",
            id,
            f"删除用户 {existing.get('username')}",
            before_data=UserType.from_model(existing),
        )

        return {
            "deleted_id": id,
            "deleted_at": pendulum.now("UTC"),
            "success": True,
        }


# ---------------------------------------------------------------------------
# ChangePassword / AdminResetPassword
# ---------------------------------------------------------------------------


class ChangePassword(graphene.Mutation):
    """用户修改密码。"""

    class Arguments:
        input = graphene.Argument(ChangePasswordInput, required=True, description="修改密码输入")
        idempotency_key = graphene.ID(required=True, description="幂等键")

    Output = UserType

    @staticmethod
    @idempotent_mutation("ChangePassword")
    def mutate(
        root: Any,
        info: Any,
        input: ChangePasswordInput,
        idempotency_key: Optional[str] = None,
        **kwargs: Any,
    ) -> Dict[str, Any]:
        user_id = require_operator_id(info, "ChangePassword")

        existing = UserRepository.find_by_id(user_id)
        if not existing:
            raise UserNotFoundError(user_id=user_id)

        # 验证当前密码
        if not verify_password(input.current_password, existing.get("password_hash", "")):
            raise AuthPasswordMismatchError()

        # 检查密码强度
        _check_password_strength(input.new_password)

        # 检查密码重用
        if PasswordHistoryRepository.check_reuse(user_id, input.new_password):
            raise AuthPasswordReuseError()

        # 更新密码（LOCKED 账户由 update_password 拒绝，须先解锁）
        UserRepository.update_password(user_id, input.new_password)

        # 添加密码历史
        PasswordHistoryRepository.add(user_id, existing.get("password_hash", ""))

        # 撤销该账户全部会话（含当前会话），调用方须重新登录
        UserSessionRepository.revoke_all_by_user(user_id)

        _write_audit_log(
            info,
            user_id,
            "Update",
            "User",
            user_id,
            f"用户 {existing.get('username')} 修改密码",
        )

        result = UserRepository.find_by_id(user_id)
        return UserType.from_model(result)


class AdminResetPassword(graphene.Mutation):
    """管理员重置用户密码。"""

    class Arguments:
        id = graphene.ID(required=True, description="用户 ID")
        new_password = graphene.String(required=True, description="新密码")
        idempotency_key = graphene.ID(required=True, description="幂等键")

    Output = UserType

    @staticmethod
    @idempotent_mutation("AdminResetPassword")
    def mutate(
        root: Any,
        info: Any,
        id: str,
        new_password: str,
        idempotency_key: Optional[str] = None,
        **kwargs: Any,
    ) -> Dict[str, Any]:
        operator_id = require_operator_id(info, "AdminResetPassword")
        # 统一写权限闸：平台管理员放行全量，租户管理员放行所选租户
        write_scope = _resolve_write_scope(info, "AdminResetPassword")
        is_platform_admin = write_scope["is_platform"]

        existing = UserRepository.find_by_id(id)
        if not existing:
            raise UserNotFoundError(user_id=id)

        # 租户管理员数据隔离：目标用户须是所选租户的 ACTIVE 成员且无平台角色
        if not is_platform_admin:
            if not user_access.tenant_admin_over_user(info, str(id)):
                raise UserAccessDeniedError(action="AdminResetPassword")

        # 防自提权链：目标用户持有预置超管角色时，调用者本身必须持有
        # platform:super_admin（弱矩阵平台管理员不得重置超管密码）
        if _user_holds_super_admin_role(id) and not _caller_is_super_admin(info):
            raise UserAccessDeniedError(action="AdminResetPassword")

        # 检查密码强度
        _check_password_strength(new_password)

        # 更新密码
        UserRepository.update_password(id, new_password)

        # 添加密码历史
        PasswordHistoryRepository.add(id, existing.get("password_hash", ""))

        # 撤销所有会话
        UserSessionRepository.revoke_all_by_user(id)

        _write_audit_log(
            info,
            id,
            "Update",
            "User",
            id,
            f"管理员重置用户 {existing.get('username')} 密码",
        )

        result = UserRepository.find_by_id(id)
        return UserType.from_model(result)


# ---------------------------------------------------------------------------
# EnableUser / DisableUser / UnlockUser
# ---------------------------------------------------------------------------


class EnableUser(graphene.Mutation):
    """启用用户（将状态变更为 ACTIVE，PRD-08 §A5.2 / §10.1 API-U-011）。

    适用于 INACTIVE/DISABLED/PASSWORD_EXPIRED/LOCKED → ACTIVE 转换。
    """

    class Arguments:
        id = graphene.ID(required=True, description="用户 ID")
        idempotency_key = graphene.ID(required=True, description="幂等键")

    Output = UserType

    @staticmethod
    @idempotent_mutation("EnableUser")
    def mutate(
        root: Any,
        info: Any,
        id: str,
        idempotency_key: Optional[str] = None,
        **kwargs: Any,
    ) -> Dict[str, Any]:
        operator_id = require_operator_id(info, "EnableUser")
        # 统一写权限闸：平台管理员放行全量，租户管理员放行所选租户
        write_scope = _resolve_write_scope(info, "EnableUser")
        is_platform_admin = write_scope["is_platform"]

        existing = UserRepository.find_by_id(id)
        if not existing:
            raise UserNotFoundError(user_id=id)

        # 租户管理员数据隔离：目标用户须是所选租户的 ACTIVE 成员且无平台角色
        if not is_platform_admin:
            if not user_access.tenant_admin_over_user(info, str(id)):
                raise UserAccessDeniedError(action="EnableUser")

        UserRepository.update_status(id, "ACTIVE", operator_id)

        _write_audit_log(
            info,
            id,
            "Update",
            "User",
            id,
            f"管理员启用用户 {existing.get('username')}",
            before_data=UserType.from_model(existing),
        )

        result = UserRepository.find_by_id(id)
        return UserType.from_model(result)


class DisableUser(graphene.Mutation):
    """禁用用户（将状态变更为 DISABLED，PRD-08 §A5.2 / §10.1 API-U-012）。

    适用于 ACTIVE/LOCKED → DISABLED 转换。
    禁用时强制失效所有会话（PRD-08 §6.1 BR-08-036）。
    """

    class Arguments:
        id = graphene.ID(required=True, description="用户 ID")
        idempotency_key = graphene.ID(required=True, description="幂等键")

    Output = UserType

    @staticmethod
    @idempotent_mutation("DisableUser")
    def mutate(
        root: Any,
        info: Any,
        id: str,
        idempotency_key: Optional[str] = None,
        **kwargs: Any,
    ) -> Dict[str, Any]:
        operator_id = require_operator_id(info, "DisableUser")
        # 统一写权限闸：平台管理员放行全量，租户管理员放行所选租户
        write_scope = _resolve_write_scope(info, "DisableUser")
        is_platform_admin = write_scope["is_platform"]

        existing = UserRepository.find_by_id(id)
        if not existing:
            raise UserNotFoundError(user_id=id)

        # 租户管理员数据隔离：目标用户须是所选租户的 ACTIVE 成员且无平台角色
        if not is_platform_admin:
            if not user_access.tenant_admin_over_user(info, str(id)):
                raise UserAccessDeniedError(action="DisableUser")

        UserRepository.update_status(id, "DISABLED", operator_id)

        # 禁用时强制失效所有会话（BR-08-036）
        UserSessionRepository.revoke_all_by_user(id)

        _write_audit_log(
            info,
            id,
            "Update",
            "User",
            id,
            f"管理员禁用用户 {existing.get('username')}",
            before_data=UserType.from_model(existing),
        )

        result = UserRepository.find_by_id(id)
        return UserType.from_model(result)


class UnlockUser(graphene.Mutation):
    """解锁用户（将状态从 LOCKED 变更为 ACTIVE，PRD-08 §A5.2 / §10.1 API-U-013）。"""

    class Arguments:
        id = graphene.ID(required=True, description="用户 ID")
        idempotency_key = graphene.ID(required=True, description="幂等键")

    Output = UserType

    @staticmethod
    @idempotent_mutation("UnlockUser")
    def mutate(
        root: Any,
        info: Any,
        id: str,
        idempotency_key: Optional[str] = None,
        **kwargs: Any,
    ) -> Dict[str, Any]:
        operator_id = require_operator_id(info, "UnlockUser")
        # 统一写权限闸：平台管理员放行全量，租户管理员放行所选租户
        write_scope = _resolve_write_scope(info, "UnlockUser")
        is_platform_admin = write_scope["is_platform"]

        existing = UserRepository.find_by_id(id)
        if not existing:
            raise UserNotFoundError(user_id=id)

        # 租户管理员数据隔离：目标用户须是所选租户的 ACTIVE 成员且无平台角色
        if not is_platform_admin:
            if not user_access.tenant_admin_over_user(info, str(id)):
                raise UserAccessDeniedError(action="UnlockUser")

        if existing.get("status") != "LOCKED":
            raise UserStatusConflictError(
                message=f"用户 {id} 当前状态为 {existing.get('status')},非锁定状态不可解锁。"
            )

        UserRepository.update_status(id, "ACTIVE", operator_id)

        _write_audit_log(
            info,
            id,
            "Update",
            "User",
            id,
            f"管理员解锁用户 {existing.get('username')}",
            before_data=UserType.from_model(existing),
        )

        result = UserRepository.find_by_id(id)
        return UserType.from_model(result)


# ---------------------------------------------------------------------------
# AdminDisableMfa
# ---------------------------------------------------------------------------


class AdminDisableMfa(graphene.Mutation):
    """平台管理员停用目标账户的一个 MFA 因子，不需要该账户的密码。

    该账户不再有启用的因子时，账户的 ``mfa_enabled`` 标志随之清除，
    下次登录不再要求一次性验证码。
    """

    class Arguments:
        id = graphene.ID(required=True, description="用户 ID")
        factor_id = graphene.ID(required=True, description="MFA 因子 ID")
        idempotency_key = graphene.ID(required=True, description="幂等键")

    Output = UserType

    @staticmethod
    @idempotent_mutation("AdminDisableMfa")
    def mutate(
        root: Any,
        info: Any,
        id: str,
        factor_id: str,
        idempotency_key: Optional[str] = None,
        **kwargs: Any,
    ) -> Dict[str, Any]:
        operator_id = require_operator_id(info, "AdminDisableMfa")
        # plan §6 只把账户的一切操作交给平台管理员；租户管理员不在此列
        if not _check_user_admin_permission(info):
            raise UserAccessDeniedError(action="AdminDisableMfa")

        existing = UserRepository.find_by_id(id)
        if not existing:
            raise UserNotFoundError(user_id=id)

        factor = MfaFactorRepository.find_by_id(factor_id)
        if not factor:
            raise AuthMfaNotFoundError(mfa_id=factor_id)
        # 校验因子归属：因子必须属于目标账户
        if str(factor.get("user_id") or "") != str(id):
            raise AuthMfaFactorNotBelongError(mfa_id=factor_id)

        MfaFactorRepository.delete(factor_id)

        remaining = [
            f for f in MfaFactorRepository.find_by_user(id) if f.get("enabled")
        ]
        if not remaining:
            UserRepository.update(id, {"mfa_enabled": False, "updated_by": operator_id})

        _write_audit_log(
            info,
            id,
            "Delete",
            "MfaFactor",
            factor_id,
            f"管理员停用用户 {existing.get('username')} 的 MFA 因子 {factor_id}",
        )

        result = UserRepository.find_by_id(id)
        return UserType.from_model(result)
