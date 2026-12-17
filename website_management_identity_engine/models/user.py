# -*- coding: utf-8 -*-
"""用户主表 ``tenant_user`` 数据访问层（PRD-08 §26.1）。

所有 SQL 语句为模块级常量，所有查询参数化。
数据域由 claims 过滤承担（R 系列），全局唯一性由 ``id``（UUID）承担。
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional

import pendulum
from silvaengine_connections import ConnectionPoolManager
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError

from ..models.exceptions import (
    UserAccountLockedError,
    UserEmailDuplicatedError,
    UserIllegalTransitionError,
    UserNameDuplicatedError,
    UserNotFoundError,
    UserStatusConflictError,
    UserValidationFailedError,
    generate_uuid,
)
from .tenant import _fetch_page
from ..utils.security import hash_password

logger = logging.getLogger(__name__)

POOL = "postgres_main"

# PRD-08 §5.3 / §5.9 的合法账户状态转换；update_status 用它把关。
VALID_TRANSITIONS: Dict[str, set] = {
    "PENDING": {"ACTIVE", "INACTIVE"},
    "ACTIVE": {
        "INACTIVE",
        "LOCKED",
        "DISABLED",
        "DEACTIVATED",
        "PASSWORD_EXPIRED",
    },
    "INACTIVE": {"ACTIVE", "DEACTIVATED"},
    "LOCKED": {"ACTIVE", "DISABLED"},
    "DISABLED": {"ACTIVE", "DEACTIVATED"},
    "DEACTIVATED": set(),  # 终态，不可转换
    "PASSWORD_EXPIRED": {"ACTIVE"},
}

# --- 模块级 SQL 常量 ---

SQL_FIND_BY_EMAIL = """
SELECT id FROM tenant_user
WHERE email = :email AND deleted_at IS NULL
LIMIT 1
"""

SQL_FIND_BY_USERNAME = """
SELECT id FROM tenant_user
WHERE username = :username AND deleted_at IS NULL
LIMIT 1
"""

# plan §5：没有任何代码写 tenant_id 列，租户归属只记在 tenant_user_tenant。
SQL_INSERT = """
INSERT INTO tenant_user (
    id, username, display_name, password_hash, password_salt, password_algo,
    email, phone, status,
    security_level, job_title,
    created_by, created_at, updated_at
) VALUES (
    CAST(:id AS UUID), :username, :display_name, :password_hash, :password_salt, :password_algo,
    :email, :phone, :status,
    :security_level, :job_title,
    CAST(:created_by AS UUID), :created_at, :updated_at
)
"""

SQL_UPDATE = """
UPDATE tenant_user SET
    username = COALESCE(:username, username),
    display_name = COALESCE(:display_name, display_name),
    email = COALESCE(:email, email),
    phone = COALESCE(:phone, phone),
    status = COALESCE(:status, status),
    security_level = COALESCE(:security_level, security_level),
    department_id = COALESCE(CAST(:department_id AS UUID), department_id),
    job_title = COALESCE(:job_title, job_title),
    avatar_url = COALESCE(:avatar_url, avatar_url),
    mfa_enabled = COALESCE(:mfa_enabled, mfa_enabled),
    updated_by = CAST(:updated_by AS UUID),
    updated_at = :updated_at
WHERE id = CAST(:id AS UUID) AND deleted_at IS NULL
"""

SQL_SOFT_DELETE = """
UPDATE tenant_user SET
    deleted_at = :deleted_at,
    status = 'DEACTIVATED',
    updated_at = :updated_at
WHERE id = CAST(:id AS UUID) AND deleted_at IS NULL
"""

SQL_UPDATE_PASSWORD = """
UPDATE tenant_user SET
    password_hash = :password_hash,
    password_salt = :password_salt,
    password_algo = :password_algo,
    password_changed_at = :password_changed_at,
    updated_at = :updated_at
WHERE id = CAST(:id AS UUID) AND deleted_at IS NULL
"""

SQL_UPDATE_STATUS = """
UPDATE tenant_user SET
    status = :status,
    updated_at = :updated_at
WHERE id = :id AND deleted_at IS NULL
"""

SQL_UPDATE_LAST_LOGIN = """
UPDATE tenant_user SET
    last_login_at = :last_login_at,
    updated_at = :updated_at
WHERE id = :id AND deleted_at IS NULL
"""

SQL_FIND_BY_ID = """
SELECT id, username, display_name, password_hash, email, phone, status, security_level,
       department_id, job_title, mfa_enabled, last_login_at, email_verified,
       avatar_url, tenant_id,
       created_by, created_at, updated_at, deleted_at, is_deleted
FROM tenant_user
WHERE id = :id AND deleted_at IS NULL
"""

SQL_FIND_BY_IDS = """
SELECT id, username, display_name, password_hash, email, phone, status, security_level,
       department_id, job_title, mfa_enabled, last_login_at, email_verified,
       avatar_url, tenant_id,
       created_by, created_at, updated_at, deleted_at, is_deleted
FROM tenant_user
WHERE id = ANY(:ids) AND deleted_at IS NULL
"""

SQL_ACCOUNT_COLUMNS = (
    "u.id, u.username, u.display_name, u.email, u.phone, u.status, u.security_level, "
    "u.department_id, u.job_title, u.mfa_enabled, u.last_login_at, u.email_verified, "
    "u.avatar_url, u.created_by, u.created_at, u.updated_at, u.is_deleted"
)

SQL_ACCOUNT_PAGE = (
    "SELECT " + SQL_ACCOUNT_COLUMNS + " FROM tenant_user u "
    "WHERE u.deleted_at IS NULL{extra} "
    "ORDER BY u.created_at DESC, u.id LIMIT :limit OFFSET :offset"
)

SQL_ACCOUNT_COUNT = (
    "SELECT count(*) AS total FROM tenant_user u WHERE u.deleted_at IS NULL{extra}"
)

SQL_ACCOUNT_ROLE_EXISTS = (
    "EXISTS (SELECT 1 FROM tenant_perm_user_role ur "
    "JOIN tenant_perm_role r ON r.id = ur.role_id "
    "WHERE ur.user_id = u.id AND r.code = :role_code "
    "AND r.tenant_id IS NULL AND r.deleted_at IS NULL AND r.status = 'ACTIVE' "
    "AND (ur.valid_from IS NULL OR ur.valid_from <= NOW()) "
    "AND (ur.valid_to IS NULL OR ur.valid_to > NOW()))"
)

SQL_ACCOUNT_TENANT_EXISTS = (
    "EXISTS (SELECT 1 FROM tenant_user_tenant ut "
    "WHERE ut.user_id = u.id AND ut.tenant_id = CAST(:tenant_id AS UUID) "
    "AND ut.status IN ('ACTIVE', 'SUSPENDED'))"
)


class UserRepository:
    """对 ``tenant_user`` 表进行 CRUD 操作。"""

    POOL = POOL

    @staticmethod
    def find_by_id(
        user_id: str,
    ) -> Optional[Dict[str, Any]]:
        """根据 ID 检索单个用户。"""
        with ConnectionPoolManager().connection(UserRepository.POOL) as conn:
            row = (
                conn.execute(
                    text(SQL_FIND_BY_ID),
                    {"id": user_id},
                )
                .mappings()
                .first()
            )
        return dict(row) if row else None

    @staticmethod
    def find_by_ids(
        user_ids: List[str],
    ) -> Dict[str, Dict[str, Any]]:
        """根据 ID 列表批量检索用户（单次 SQL，防 N+1）。"""
        if not user_ids:
            return {}
        with ConnectionPoolManager().connection(UserRepository.POOL) as conn:
            rows = (
                conn.execute(
                    text(SQL_FIND_BY_IDS),
                    {"ids": list(user_ids)},
                )
                .mappings()
                .all()
            )
        return {str(r.get("id")): dict(r) for r in rows}

    @staticmethod
    def find_by_email(email: str) -> Optional[str]:
        """登录用：返回未删除账户的 id；不存在时为 ``None``。"""
        if not email:
            return None
        with ConnectionPoolManager().connection(UserRepository.POOL) as conn:
            row = (
                conn.execute(text(SQL_FIND_BY_EMAIL), {"email": email})
                .mappings()
                .first()
            )
        return str(row["id"]) if row else None

    @staticmethod
    def find_by_username(username: str) -> Optional[str]:
        """根据 username 检查是否已存在，返回 id。"""
        if not username:
            return None
        with ConnectionPoolManager().connection(UserRepository.POOL) as conn:
            row = (
                conn.execute(text(SQL_FIND_BY_USERNAME), {"username": username})
                .mappings()
                .first()
            )
        return str(row["id"]) if row else None

    @staticmethod
    def insert(data: Dict[str, Any]) -> Dict[str, Any]:
        """插入新用户。"""
        email = data.get("email")
        username = data.get("username")
        password = data.get("password")

        if not email:
            raise UserValidationFailedError(message="邮箱不能为空。")
        if not username:
            raise UserValidationFailedError(message="用户名不能为空。")
        if not password:
            raise UserValidationFailedError(message="密码不能为空。")

        # 检查邮箱重复
        existing_email = UserRepository.find_by_email(email)
        if existing_email:
            raise UserEmailDuplicatedError(email=email)

        # 检查用户名重复
        existing_username = UserRepository.find_by_username(username)
        if existing_username:
            raise UserNameDuplicatedError(username=username)

        now = pendulum.now("UTC")
        user_id = data.get("id") or generate_uuid()

        status = data.get("status") or "PENDING"
        if hasattr(status, "value"):
            status = status.value

        # Argon2id hash is self-describing: $argon2id$v=19$m=65536,t=3,p=4$<salt>$<hash>
        # Split by $: ['', 'argon2id', 'v=19', 'm=65536,t=3,p=4', '<salt>', '<hash>']
        password_hash = hash_password(password)
        parts = password_hash.split("$")
        password_salt = parts[4] if len(parts) >= 6 else ""

        params = {
            "id": user_id,
            "username": username,
            "display_name": data.get("display_name") or username,
            "password_hash": password_hash,
            "password_salt": password_salt,
            "password_algo": "ARGON2ID",
            "email": email,
            "phone": data.get("phone"),
            "status": status,
            "security_level": data.get("security_level", 0),
            "job_title": data.get("job_title"),
            "created_by": data.get("created_by"),
            "created_at": now,
            "updated_at": now,
        }

        with ConnectionPoolManager().connection(UserRepository.POOL) as conn:
            try:
                conn.execute(text(SQL_INSERT), params)
            except IntegrityError as exc:
                # P0-3: partial unique index (email) WHERE
                # deleted_at IS NULL 并发注册双写时由 DB 约束兜底，
                # 先查后写的应用层检查在此竞态下不可靠。
                # 用户名唯一约束冲突仍走 ``UserNameDuplicatedError``。
                constraint_msg = str(getattr(exc, "orig", exc)).lower()
                if "username" in constraint_msg:
                    raise UserNameDuplicatedError(username=username)
                if "email" in constraint_msg or "uq_tenant_user_email_active" in constraint_msg:
                    raise UserEmailDuplicatedError(email=email)
                raise UserEmailDuplicatedError(email=email)

        result = UserRepository.find_by_id(user_id)
        return result if result else {"id": user_id}

    @staticmethod
    def update(
        user_id: str,
        update_data: Dict[str, Any],
    ) -> Dict[str, Any]:
        """更新用户。"""
        existing = UserRepository.find_by_id(user_id)
        if not existing:
            raise UserNotFoundError(user_id=user_id)

        now = pendulum.now("UTC")

        status = update_data.get("status")
        if hasattr(status, "value"):
            status = status.value

        mfa_enabled = update_data.get("mfa_enabled")
        if hasattr(mfa_enabled, "value"):
            mfa_enabled = mfa_enabled.value

        params: Dict[str, Any] = {
            "id": user_id,
            "username": update_data.get("username"),
            "display_name": update_data.get("display_name"),
            "email": update_data.get("email"),
            "phone": update_data.get("phone"),
            "status": status,
            "security_level": update_data.get("security_level"),
            "department_id": update_data.get("department_id"),
            "job_title": update_data.get("job_title"),
            "avatar_url": update_data.get("avatar_url"),
            "mfa_enabled": mfa_enabled,
            "updated_by": update_data.get("updated_by"),
            "updated_at": now,
        }

        with ConnectionPoolManager().connection(UserRepository.POOL) as conn:
            try:
                conn.execute(text(SQL_UPDATE), params)
            except IntegrityError as exc:
                # P0-3: UpdateUserProfile/UpdateUserByAdmin 改邮箱时同样由
                # partial unique index 兜底，并发改同邮箱时转业务异常。
                constraint_msg = str(getattr(exc, "orig", exc)).lower()
                new_email = update_data.get("email") or existing.get("email")
                new_username = update_data.get("username") or existing.get("username")
                if "username" in constraint_msg:
                    raise UserNameDuplicatedError(username=new_username)
                raise UserEmailDuplicatedError(email=new_email)

        result = UserRepository.find_by_id(user_id)
        return result if result else {"id": user_id}

    @staticmethod
    def soft_delete(
        user_id: str,
        deleted_by: str,
    ) -> bool:
        """软删除用户；会话撤销与角色解绑由 ``_cascade_perm_cleanup_for_deleted_user`` 承担。"""
        existing = UserRepository.find_by_id(user_id)
        if not existing:
            raise UserNotFoundError(user_id=user_id)
        if existing.get("status") == "DEACTIVATED":
            raise UserStatusConflictError(
                message=f"用户 {user_id} 已注销，不可重复操作。"
            )

        now = pendulum.now("UTC")
        with ConnectionPoolManager().connection(UserRepository.POOL) as conn:
            result = conn.execute(
                text(SQL_SOFT_DELETE),
                {
                    "id": user_id,
                    "deleted_at": now,
                    "updated_at": now,
                },
            )
        return result.rowcount > 0

    @staticmethod
    def update_status(user_id: str, new_status: str, updated_by: str) -> bool:
        """更新账户状态，按 PRD-08 §5.3 校验状态转换合法性。"""
        existing = UserRepository.find_by_id(user_id)
        if not existing:
            raise UserNotFoundError(user_id=user_id)

        current_status = existing.get("status")
        if current_status == new_status:
            return True

        allowed = VALID_TRANSITIONS.get(current_status, set())
        if new_status not in allowed:
            raise UserIllegalTransitionError(
                message=f"用户状态 {current_status} → {new_status} 非法转换。",
                current_status=current_status,
                new_status=new_status,
            )

        now = pendulum.now("UTC")
        with ConnectionPoolManager().connection(UserRepository.POOL) as conn:
            result = conn.execute(
                text(SQL_UPDATE_STATUS),
                {"id": user_id, "status": new_status, "updated_at": now},
            )
        return result.rowcount > 0

    @staticmethod
    def update_last_login(user_id: str) -> bool:
        """登录成功后写 ``last_login_at``。"""
        now = pendulum.now("UTC")
        with ConnectionPoolManager().connection(UserRepository.POOL) as conn:
            result = conn.execute(
                text(SQL_UPDATE_LAST_LOGIN),
                {"id": user_id, "last_login_at": now, "updated_at": now},
            )
        return result.rowcount > 0

    @staticmethod
    def update_password(
        user_id: str,
        new_password: str,
    ) -> bool:
        """更新用户密码哈希。"""
        existing = UserRepository.find_by_id(user_id)
        if not existing:
            raise UserNotFoundError(user_id=user_id)

        if existing.get("status") == "LOCKED":
            raise UserAccountLockedError(user_id=user_id)

        now = pendulum.now("UTC")
        new_hash = hash_password(new_password)
        parts = new_hash.split("$")
        new_salt = parts[4] if len(parts) >= 6 else ""
        with ConnectionPoolManager().connection(UserRepository.POOL) as conn:
            result = conn.execute(
                text(SQL_UPDATE_PASSWORD),
                {
                    "id": user_id,
                    "password_hash": new_hash,
                    "password_salt": new_salt,
                    "password_algo": "ARGON2ID",
                    "password_changed_at": now,
                    "updated_at": now,
                },
            )
        return result.rowcount > 0

    @staticmethod
    def list_accounts(
        *,
        scope: str,
        limit: int,
        offset: int,
        status: Optional[str] = None,
        search: Optional[str] = None,
        role_code: Optional[str] = None,
        tenant_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        if scope not in ("platform", "tenant"):
            raise UserValidationFailedError(message="不支持的查询范围。")
        conds = ""
        params: Dict[str, Any] = {"limit": limit, "offset": offset}
        if status:
            if hasattr(status, "value"):
                status = status.value
            conds += " AND u.status = :status"
            params["status"] = status
        if search:
            escaped = (
                str(search)
                .replace("\\", "\\\\")
                .replace("%", "\\%")
                .replace("_", "\\_")
            )
            conds += (
                " AND (u.username ILIKE :search OR u.display_name ILIKE :search "
                "OR u.email ILIKE :search)"
            )
            params["search"] = f"%{escaped}%"
        if role_code:
            conds += " AND " + SQL_ACCOUNT_ROLE_EXISTS
            params["role_code"] = role_code
        if scope == "tenant":
            if not tenant_id:
                raise UserValidationFailedError(message="缺少租户上下文。")
            conds += " AND " + SQL_ACCOUNT_TENANT_EXISTS
        elif tenant_id:
            conds += " AND " + SQL_ACCOUNT_TENANT_EXISTS
        params["tenant_id"] = tenant_id
        rows_sql = SQL_ACCOUNT_PAGE.format(extra=conds)
        count_sql = SQL_ACCOUNT_COUNT.format(extra=conds)
        with ConnectionPoolManager().connection(UserRepository.POOL) as conn:
            return _fetch_page(conn, rows_sql, count_sql, params)
