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
