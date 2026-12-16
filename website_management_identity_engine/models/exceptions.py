# -*- coding: utf-8 -*-
"""角色管理模块的业务异常基类与通用工具（PRD-12 §16 / §A7）。

所有业务异常必须继承 ``BusinessModuleError``，
``error_code`` 严格遵循 ``BIZ_PERM_<DOMAIN>_<REASON>`` 格式。
"""

from __future__ import annotations

import uuid as _uuid
from typing import Any, Dict, Optional


class BusinessModuleError(Exception):
    """角色管理业务异常的基类。

    Attributes:
        message: 人类可读的错误描述。
        error_code: ``BIZ_PERM_<DOMAIN>_<REASON>`` 格式的机器可读错误码。
        details: 可选字典，包含额外的结构化上下文。
    """

    def __init__(
        self,
        message: Optional[str] = None,
        error_code: str = "BIZ_PERM_INTERNAL_ERROR",
        **kwargs: Any,
    ) -> None:
        self.message = message or "角色管理模块发生未知错误。"
        self.error_code = error_code
        self.details: Dict[str, Any] = kwargs
        super().__init__(self.message)


def generate_uuid() -> str:
    """生成 UUID v4 字符串。"""
    return str(_uuid.uuid4())


# ---------------------------------------------------------------------------
# BIZ_PERM_INTERNAL 通用
# ---------------------------------------------------------------------------

class PermValidationError(BusinessModuleError):
    def __init__(self, message: Optional[str] = None, **kwargs: Any) -> None:
        super().__init__(
            message=message or "参数校验失败。",
            error_code="BIZ_PERM_VALIDATION",
            **kwargs,
        )


# ---------------------------------------------------------------------------
# BIZ_PERM_ROLE_* 角色 CRUD、继承、互斥
# ---------------------------------------------------------------------------

class RoleAlreadyExistsError(BusinessModuleError):
    def __init__(self, message: Optional[str] = None, **kwargs: Any) -> None:
        super().__init__(
            message=message or "角色 code 已存在。",
            error_code="BIZ_PERM_ROLE_CODE_DUPLICATE",
            **kwargs,
        )


# ---------------------------------------------------------------------------
# BIZ_AUTH_*  登录/令牌/MFA（user_engine 的错误体系，按 §4.1 保留仍在抛出的类）
# ---------------------------------------------------------------------------


class AuthLoginFailedError(BusinessModuleError):
    """统一登录失败 (BIZ_AUTH_LOGIN_FAILED)。

    参考 user_engine 的四个失败原因（未知邮箱、密码错误、账户停用、
    已锁定）在本模块全部收敛到这一个异常，响应不再区分。
    """

    def __init__(self, message: Optional[str] = None, **kwargs: Any) -> None:
        super().__init__(
            message=message or "用户名或密码错误。",
            error_code="BIZ_AUTH_LOGIN_FAILED",
            **kwargs,
        )


class AuthRefreshTokenInvalidError(BusinessModuleError):
    """Refresh Token 无效或已过期 (BIZ_AUTH_REFRESH_TOKEN_INVALID)。"""

    def __init__(self, message: Optional[str] = None, **kwargs: Any) -> None:
        super().__init__(
            message=message or "Refresh Token 无效或已过期。",
            error_code="BIZ_AUTH_REFRESH_TOKEN_INVALID",
            **kwargs,
        )


class AuthRefreshTokenRevokedError(BusinessModuleError):
    """Refresh Token 已被撤销（含重放与停用账户）(BIZ_AUTH_REFRESH_TOKEN_REVOKED)。"""

    def __init__(self, message: Optional[str] = None, **kwargs: Any) -> None:
        super().__init__(
            message=message or "Refresh Token 已被撤销。",
            error_code="BIZ_AUTH_REFRESH_TOKEN_REVOKED",
            **kwargs,
        )


class AuthSessionNotFoundError(BusinessModuleError):
    """会话不存在或归属其他账户 (BIZ_AUTH_SESSION_NOT_FOUND)。"""

    def __init__(self, message: Optional[str] = None, **kwargs: Any) -> None:
        super().__init__(
            message=message or "会话不存在。",
            error_code="BIZ_AUTH_SESSION_NOT_FOUND",
            **kwargs,
        )


class AuthMfaNotFoundError(BusinessModuleError):
    """MFA 因子不存在 (BIZ_AUTH_MFA_NOT_FOUND)。"""

    def __init__(self, message: Optional[str] = None, **kwargs: Any) -> None:
        super().__init__(
            message=message or "MFA 因子不存在。",
            error_code="BIZ_AUTH_MFA_NOT_FOUND",
            **kwargs,
        )


class AuthMfaFactorNotBelongError(BusinessModuleError):
    """MFA 因子不属于当前操作人 (BIZ_AUTH_MFA_FACTOR_NOT_BELONG)。"""

    def __init__(self, message: Optional[str] = None, **kwargs: Any) -> None:
        super().__init__(
            message=message or "MFA 因子不属于当前用户。",
            error_code="BIZ_AUTH_MFA_FACTOR_NOT_BELONG",
            **kwargs,
        )


class AuthMfaLockedError(BusinessModuleError):
    """MFA 验证已被锁定 (BIZ_AUTH_MFA_LOCKED)。"""

    def __init__(self, message: Optional[str] = None, **kwargs: Any) -> None:
        super().__init__(
            message=message or "MFA 验证次数过多，请稍后再试。",
            error_code="BIZ_AUTH_MFA_LOCKED",
            **kwargs,
        )


class AuthPasswordMismatchError(BusinessModuleError):
    """当前密码不匹配 (BIZ_AUTH_PASSWORD_MISMATCH)。"""

    def __init__(self, message: Optional[str] = None, **kwargs: Any) -> None:
        super().__init__(
            message=message or "当前密码不正确。",
            error_code="BIZ_AUTH_PASSWORD_MISMATCH",
            **kwargs,
        )


class AuthPasswordTooShortError(BusinessModuleError):
    """密码长度不足 (BIZ_AUTH_PASSWORD_TOO_SHORT)。"""

    def __init__(self, message: Optional[str] = None, **kwargs: Any) -> None:
        super().__init__(
            message=message or "密码长度不得少于12位。",
            error_code="BIZ_AUTH_PASSWORD_TOO_SHORT",
            **kwargs,
        )


class AuthPasswordWeakError(BusinessModuleError):
    """密码强度不足 (BIZ_AUTH_PASSWORD_WEAK)。"""

    def __init__(self, message: Optional[str] = None, **kwargs: Any) -> None:
        super().__init__(
            message=message or "密码强度不足。",
            error_code="BIZ_AUTH_PASSWORD_WEAK",
            **kwargs,
        )


class AuthPasswordReuseError(BusinessModuleError):
    """密码与历史密码重复 (BIZ_AUTH_PASSWORD_REUSE)。"""

    def __init__(self, message: Optional[str] = None, **kwargs: Any) -> None:
        super().__init__(
            message=message or "新密码不能与最近5次密码相同。",
            error_code="BIZ_AUTH_PASSWORD_REUSE",
            **kwargs,
        )


# ---------------------------------------------------------------------------
# BIZ_USER_*  账户（user_engine 仍在抛出的类）
# ---------------------------------------------------------------------------


class UserIllegalTransitionError(BusinessModuleError):
    """不合法的账户状态转换 (BIZ_USER_STATUS_ILLEGAL_TRANSITION)。"""

    def __init__(self, message: Optional[str] = None, **kwargs: Any) -> None:
        super().__init__(
            message=message or "用户状态非法转换。",
            error_code="BIZ_USER_STATUS_ILLEGAL_TRANSITION",
            **kwargs,
        )


class UserEmailDuplicatedError(BusinessModuleError):
    """邮箱已被注册 (BIZ_USER_EMAIL_DUPLICATED, 100002)。"""

    def __init__(self, message: Optional[str] = None, **kwargs: Any) -> None:
        super().__init__(
            message=message or "该邮箱已被注册。",
            error_code="BIZ_USER_EMAIL_DUPLICATED",
            **kwargs,
        )


class UserNameDuplicatedError(BusinessModuleError):
    """用户名已被注册 (BIZ_USER_NAME_DUPLICATED, 100004)。"""

    def __init__(self, message: Optional[str] = None, **kwargs: Any) -> None:
        super().__init__(
            message=message or "用户名已被注册。",
            error_code="BIZ_USER_NAME_DUPLICATED",
            **kwargs,
        )


class UserStatusConflictError(BusinessModuleError):
    """用户状态冲突 (BIZ_USER_STATUS_CONFLICT, 100005)。"""

    def __init__(self, message: Optional[str] = None, **kwargs: Any) -> None:
        super().__init__(
            message=message or "用户状态不允许此操作。",
            error_code="BIZ_USER_STATUS_CONFLICT",
            **kwargs,
        )


class UserValidationFailedError(BusinessModuleError):
    """用户参数校验失败 (BIZ_USER_VALIDATION_FAILED)。"""

    def __init__(self, message: Optional[str] = None, **kwargs: Any) -> None:
        super().__init__(
            message=message or "用户参数校验失败。",
            error_code="BIZ_USER_VALIDATION_FAILED",
            **kwargs,
        )


class UserAccountLockedError(BusinessModuleError):
    """账户已锁定 (BIZ_USER_ACCOUNT_LOCKED, 100201)。"""

    def __init__(self, message: Optional[str] = None, **kwargs: Any) -> None:
        super().__init__(
            message=message or "账户已被锁定。",
            error_code="BIZ_USER_ACCOUNT_LOCKED",
            **kwargs,
        )


class UserNotFoundError(BusinessModuleError):
    """用户不存在 (BIZ_USER_NOT_FOUND)。"""

    def __init__(self, message: Optional[str] = None, **kwargs: Any) -> None:
        super().__init__(
            message=message or "用户不存在。",
            error_code="BIZ_USER_NOT_FOUND",
            **kwargs,
        )


class UserAccessDeniedError(BusinessModuleError):
    """跨租户或跨角色访问被拒绝 (BIZ_USER_ACCESS_DENIED, plan §6 闸)。"""

    def __init__(self, message: Optional[str] = None, **kwargs: Any) -> None:
        super().__init__(
            message=message or "无权访问该用户数据。",
            error_code="BIZ_USER_ACCESS_DENIED",
            **kwargs,
        )
