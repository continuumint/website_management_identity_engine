# -*- coding: utf-8 -*-
"""身份管理模块的契约层，聚合 Query 和 Mutations。

导入 ``queries/`` 中的 resolver，
定义 ``Query`` GraphQL ObjectType，
并提供 ``type_class()`` 函数返回需要注册的类型用于 schema 构建。
"""

from __future__ import annotations

from typing import Any, List

import graphene

from .mutations.accounts import (
    AdminDisableMfa,
    AdminResetPassword,
    ChangePassword,
    CreateUser,
    DeleteUser,
    DisableUser,
    EnableUser,
    UnlockUser,
    UpdateUserByAdmin,
    UpdateUserProfile,
)
from .mutations.sign_in import (
    DisableMfa,
    EnableMfa,
    ForceLogout,
    Login,
    LoginWithMfa,
    Logout,
    LogoutAll,
    RefreshToken,
    VerifyMfa,
)
from .mutations.tenant_mutations import (
    AddUserToTenant,
    RegisterTenant,
    RemoveUserFromTenant,
    UpdateUserTenantStatus,
)
from .queries.perm_queries import PlatformRoleQueries
from .queries.tenant_queries import (
    resolve_active_tenants,
    resolve_tenant_members,
    resolve_user_tenants,
)
from .queries.user_queries import (
    resolve_auth_status,
    resolve_me,
    resolve_user_summary_by_email as resolve_user_summary_by_email_query,
    resolve_users as resolve_users_query,
)
from .mutations.perm_mutations import PlatformRoleMutations
from .types.auth import MfaTypeEnum
from .types.auth_extras import AuthStatusType
from .types.user import (
    UserFilterInput,
    UserListConnectionType,
    UserStatusEnum,
    UserSummaryByEmailType,
    UserType,
)
from .types.tenant import (
    TenantListConnectionType,
    TenantMemberListConnectionType,
    UserTenantMembershipListConnectionType,
)


class Query(PlatformRoleQueries, graphene.ObjectType):
    """身份管理模块的根 Query 类型。

    字段名采用 snake_case，对应 ``main.py`` deploy() 中
    camelCase action 名（gateway 自动转换）。
    """

    me = graphene.Field(
        UserType,
        description="获取当前登录用户",
    )
    auth_status = graphene.Field(
        AuthStatusType,
        description="检查当前 Token 是否有效（§10.4 API-AUTH-013）",
    )
    users = graphene.Field(
        UserListConnectionType,
        filter=graphene.Argument(UserFilterInput),
        first=graphene.Int(),
        after=graphene.Int(),
        description="账户列表（plan §8.1）",
    )
    user_summary_by_email = graphene.Field(
        UserSummaryByEmailType,
        email=graphene.String(required=True),
        description="按邮箱查找账户摘要（仅平台管理员，plan §8.1）",
    )
    active_tenants = graphene.Field(
        TenantListConnectionType,
        limit=graphene.Int(),
        offset=graphene.Int(),
        description="可选租户清单（plan §8.1，I-1.3）",
    )
    user_tenants = graphene.Field(
        UserTenantMembershipListConnectionType,
        user_id=graphene.ID(required=True),
        limit=graphene.Int(),
        offset=graphene.Int(),
        description="某用户的多租户成员关系（plan §8.1，I-1.3）",
    )
    tenant_members = graphene.Field(
        TenantMemberListConnectionType,
        tenant_id=graphene.ID(required=True),
        limit=graphene.Int(),
        offset=graphene.Int(),
        description="目标租户的成员列表（plan §8.1，I-1.3）",
    )

    def resolve_me(self, info: Any, **kwargs: Any) -> Any:
        return resolve_me(info, **kwargs)

    def resolve_auth_status(self, info: Any, **kwargs: Any) -> Any:
        return resolve_auth_status(info, **kwargs)

    def resolve_users(self, info: Any, **kwargs: Any) -> Any:
        return resolve_users_query(info, **kwargs)

    def resolve_user_summary_by_email(self, info: Any, **kwargs: Any) -> Any:
        return resolve_user_summary_by_email_query(info, **kwargs)

    def resolve_active_tenants(self, info: Any, **kwargs: Any) -> Any:
        return resolve_active_tenants(info, **kwargs)

    def resolve_user_tenants(self, info: Any, **kwargs: Any) -> Any:
        return resolve_user_tenants(info, **kwargs)

    def resolve_tenant_members(self, info: Any, **kwargs: Any) -> Any:
        return resolve_tenant_members(info, **kwargs)


class Mutations(PlatformRoleMutations, graphene.ObjectType):
    """身份管理模块的根 Mutations 类型（I-1.1：sign-in、MFA、会话；I-1.2：账户；
    I-1.3：租户与成员；I-1.4：平台角色）。"""

    login = Login.Field(
        required=True,
        description="Email + password sign-in; issues token pair or MFA step",
    )
    login_with_mfa = LoginWithMfa.Field(
        required=True,
        description="Complete a pending sign-in with the TOTP code or a recovery code",
    )
    refresh_token = RefreshToken.Field(
        required=True, description="Rotate the refresh token pair"
    )
    logout = Logout.Field(
        required=True, description="Revoke one session of the caller"
    )
    logout_all = LogoutAll.Field(
        required=True, description="Revoke every active session of the caller"
    )
    force_logout = ForceLogout.Field(
        required=True,
        description="Administrator revokes every session of a target account",
    )
    enable_mfa = EnableMfa.Field(
        required=True, description="Begin a TOTP enrollment"
    )
    verify_mfa = VerifyMfa.Field(
        required=True, description="Verify a TOTP code and activate the factor"
    )
    disable_mfa = DisableMfa.Field(
        required=True, description="Re-authenticate and remove a TOTP factor"
    )
    create_user = CreateUser.Field(
        required=True, description="Administrator creates an ACTIVE account"
    )
    update_user_profile = UpdateUserProfile.Field(
        required=True, description="Caller updates their own profile"
    )
    update_user_by_admin = UpdateUserByAdmin.Field(
        required=True, description="Administrator updates an account"
    )
    delete_user = DeleteUser.Field(
        required=True, description="Administrator soft-deletes an account and ends its sessions"
    )
    change_password = ChangePassword.Field(
        required=True, description="Caller changes their own password"
    )
    admin_reset_password = AdminResetPassword.Field(
        required=True, description="Administrator sets a new password for an account"
    )
    enable_user = EnableUser.Field(
        required=True, description="Administrator sets an account ACTIVE"
    )
    disable_user = DisableUser.Field(
        required=True, description="Administrator sets an account DISABLED and ends its sessions"
    )
    unlock_user = UnlockUser.Field(
        required=True, description="Administrator sets a LOCKED account ACTIVE"
    )
    admin_disable_mfa = AdminDisableMfa.Field(
        required=True,
        description="Platform administrator removes a factor of another account without its password",
    )
    register_tenant = RegisterTenant.Field(
        required=True,
        description="Platform administrator registers a gateway partition as a tenant (package I-1.3)",
    )
    add_user_to_tenant = AddUserToTenant.Field(
        required=True,
        description="Administrator adds an account to the tenant as an ACTIVE member (package I-1.3)",
    )
    update_user_tenant_status = UpdateUserTenantStatus.Field(
        required=True,
        description="Administrator sets a membership ACTIVE or SUSPENDED (package I-1.3)",
    )
    remove_user_from_tenant = RemoveUserFromTenant.Field(
        required=True,
        description="Administrator removes a member of the tenant (package I-1.3)",
    )


def type_class() -> List[type]:
    """返回需要显式注册到 schema 的 GraphQL 类型。

    Returns:
        GraphQL 类型类列表。
    """
    return [
        UserStatusEnum,
        MfaTypeEnum,
    ]
