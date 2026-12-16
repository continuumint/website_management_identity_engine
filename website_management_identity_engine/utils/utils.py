# -*- coding: utf-8 -*-
"""身份管理模块的通用工具函数。

包含 DDL 常量、表初始化、平台角色种子、时间与 UUID 工具等。
所有时间字段使用 ``pendulum.now("UTC")``。

对应 plan §5 的 11 张 PostgreSQL 表的 DDL 定义。
"""

from __future__ import annotations

import json
import logging
from typing import Any, Dict, Optional, Tuple

from silvaengine_connections import ConnectionPoolManager
from sqlalchemy import text

logger = logging.getLogger(__name__)

POOL = "postgres_main"

# ---------------------------------------------------------------------------
# DDL 常量（plan §5）
# ---------------------------------------------------------------------------

DDL_TENANT_USER = """
CREATE TABLE IF NOT EXISTS tenant_user (
    id                  UUID          NOT NULL DEFAULT gen_random_uuid(),
    tenant_id           UUID         NULL,
    username            VARCHAR(64)   NOT NULL,
    display_name        VARCHAR(128)  NOT NULL,
    password_hash       VARCHAR(256)  NOT NULL,
    password_salt       VARCHAR(64)   NULL,
    password_algo       VARCHAR(32)   NULL DEFAULT 'ARGON2ID',
    password_changed_at TIMESTAMPTZ   NULL,
    email               VARCHAR(128)  NULL,
    phone               VARCHAR(20)   NULL,
    status              VARCHAR(32)   NOT NULL DEFAULT 'PENDING'
                        CHECK (status IN ('PENDING', 'ACTIVE', 'LOCKED', 'INACTIVE', 'DISABLED', 'DEACTIVATED', 'PASSWORD_EXPIRED', 'PENDING_ERASURE')),
    security_level      INTEGER       NOT NULL DEFAULT 0,
    department_id       UUID          NULL,
    job_title            VARCHAR(200)  NULL,
    mfa_enabled         BOOLEAN       NOT NULL DEFAULT FALSE,
    email_verified      BOOLEAN       NOT NULL DEFAULT FALSE,
    avatar_url          TEXT          NULL,
    last_login_at       TIMESTAMPTZ   NULL,
    created_at          TIMESTAMPTZ   NOT NULL DEFAULT NOW(),
    updated_at          TIMESTAMPTZ   NOT NULL DEFAULT NOW(),
    deleted_at          TIMESTAMPTZ   NULL,
    is_deleted          BOOLEAN       NOT NULL GENERATED ALWAYS AS (deleted_at IS NOT NULL) STORED,
    created_by          UUID          NOT NULL,
    updated_by          UUID          NULL,
    PRIMARY KEY (id),
    UNIQUE (username, deleted_at)
)
"""

DDL_TENANT_USER_MFA = """
CREATE TABLE IF NOT EXISTS tenant_user_mfa (
    id                  UUID          NOT NULL DEFAULT gen_random_uuid(),
    tenant_id           UUID         NULL,
    user_id             UUID          NOT NULL,
    type                VARCHAR(32)   NOT NULL CHECK (type IN ('TOTP')),
    name                VARCHAR(128)  NULL,
    secret              VARCHAR(256)  NOT NULL,
    backup_codes        JSONB         NOT NULL DEFAULT '[]',
    enabled             BOOLEAN       NOT NULL DEFAULT FALSE,
    last_used_at        TIMESTAMPTZ   NULL,
    fail_count          INTEGER       NOT NULL DEFAULT 0,
    locked_until        TIMESTAMPTZ   NULL,
    created_at          TIMESTAMPTZ   NOT NULL DEFAULT NOW(),
    updated_at          TIMESTAMPTZ   NOT NULL DEFAULT NOW(),
    deleted_at          TIMESTAMPTZ   NULL,
    is_deleted          BOOLEAN       NOT NULL GENERATED ALWAYS AS (deleted_at IS NOT NULL) STORED,
    PRIMARY KEY (id)
)
"""

DDL_TENANT_USER_SESSION = """
CREATE TABLE IF NOT EXISTS tenant_user_session (
    id                  UUID          NOT NULL DEFAULT gen_random_uuid(),
    tenant_id           UUID         NULL,
    user_id             UUID          NOT NULL,
    refresh_token_hash  VARCHAR(64)   NOT NULL,
    device_fingerprint  VARCHAR(256)  NULL,
    device_name         VARCHAR(128)  NULL,
    ip_address          VARCHAR(45)   NOT NULL,
    user_agent          VARCHAR(512)  NULL,
    is_remember_me      BOOLEAN       NOT NULL DEFAULT FALSE,
    expires_at          TIMESTAMPTZ   NOT NULL,
    revoked_at          TIMESTAMPTZ   NULL,
    created_at          TIMESTAMPTZ   NOT NULL DEFAULT NOW(),
    updated_at          TIMESTAMPTZ   NOT NULL DEFAULT NOW(),
    deleted_at          TIMESTAMPTZ   NULL,
    is_deleted          BOOLEAN       NOT NULL GENERATED ALWAYS AS (deleted_at IS NOT NULL) STORED,
    PRIMARY KEY (id)
)
"""

DDL_TENANT_USER_LOGIN_ATTEMPT = """
CREATE TABLE IF NOT EXISTS tenant_user_login_attempt (
    id                  UUID          NOT NULL DEFAULT gen_random_uuid(),
    tenant_id           UUID         NULL,
    user_id             UUID          NULL,
    account             VARCHAR(128)  NOT NULL,
    status              VARCHAR(32)   NOT NULL CHECK (status IN ('SUCCESS', 'FAILED_INVALID_PASSWORD', 'FAILED_MFA', 'FAILED_NO_USER', 'LOCKED')),
    ip_address          VARCHAR(45)   NOT NULL,
    user_agent          VARCHAR(512)  NULL,
    fail_count          INTEGER       NOT NULL DEFAULT 0,
    created_at          TIMESTAMPTZ   NOT NULL DEFAULT NOW(),
    PRIMARY KEY (id)
)
"""

DDL_TENANT_USER_PASSWORD_HISTORY = """
CREATE TABLE IF NOT EXISTS tenant_user_password_history (
    id                  UUID          NOT NULL DEFAULT gen_random_uuid(),
    tenant_id           UUID         NULL,
    user_id             UUID          NOT NULL,
    password_hash       VARCHAR(256)  NOT NULL,
    created_at          TIMESTAMPTZ   NOT NULL DEFAULT NOW(),
    PRIMARY KEY (id)
)
"""

DDL_AUDIT_USER_EVENT = """
CREATE TABLE IF NOT EXISTS audit_user_event (
    event_id            UUID          NOT NULL DEFAULT gen_random_uuid(),
    tenant_id           UUID          NULL,
    user_id             UUID          NULL,
    operator_id         UUID          NOT NULL,
    operator_name       VARCHAR(64)   NOT NULL,
    operation_type      VARCHAR(32)   NOT NULL,
    target_type         VARCHAR(32)   NOT NULL,
    target_id           UUID          NOT NULL,
    content             VARCHAR(1000) NOT NULL,
    before_data         JSONB         NULL,
    after_data          JSONB         NULL,
    ip_address          VARCHAR(45)   NOT NULL,
    user_agent          VARCHAR(512)  NULL,
    operated_at         TIMESTAMPTZ   NOT NULL DEFAULT NOW(),
    prev_hash           CHAR(64)      NULL,
    current_hash        CHAR(64)      NOT NULL,
    PRIMARY KEY (event_id)
)
"""

DDL_TENANT_IDEMPOTENCY_RECORD = """
CREATE TABLE IF NOT EXISTS tenant_idempotency_record (
    idempotency_scope   VARCHAR(128)  NOT NULL,
    idempotency_key     VARCHAR(128)  NOT NULL,
    mutation_name       VARCHAR(128)  NULL,
    result_payload      JSONB         NULL,
    created_at          TIMESTAMPTZ   NOT NULL DEFAULT NOW(),
    PRIMARY KEY (idempotency_scope, idempotency_key)
)
"""

DDL_TENANT_USER_TENANT = """
CREATE TABLE IF NOT EXISTS tenant_user_tenant (
    id                  UUID          NOT NULL DEFAULT gen_random_uuid(),
    tenant_id           UUID          NOT NULL,
    user_id             UUID          NOT NULL,
    is_primary          BOOLEAN       NOT NULL DEFAULT FALSE,
    status              VARCHAR(32)   NOT NULL DEFAULT 'PENDING',
    added_by            UUID          NULL,
    joined_at           TIMESTAMPTZ   NOT NULL DEFAULT NOW(),
    updated_at          TIMESTAMPTZ   NOT NULL DEFAULT NOW(),
    updated_by          UUID          NULL,
    PRIMARY KEY (id),
    UNIQUE (user_id, tenant_id)
)
"""

DDL_TENANT_PERM_ROLE = """
CREATE TABLE IF NOT EXISTS tenant_perm_role (
    id              UUID NOT NULL DEFAULT gen_random_uuid(),
    tenant_id           UUID         NULL,
    code            VARCHAR(64) NOT NULL,
    name            VARCHAR(64) NOT NULL,
    description     TEXT,
    is_preset       BOOLEAN NOT NULL DEFAULT FALSE,
    assignable_user_scope VARCHAR(16) NULL,
    parent_role_ids UUID[] NOT NULL DEFAULT '{}',
    mutex_role_ids  UUID[] NOT NULL DEFAULT '{}',
    data_scope      VARCHAR(32) NOT NULL DEFAULT 'SELF',
    data_scope_expr JSONB,
    max_members     INT NOT NULL DEFAULT 0,
    valid_from      TIMESTAMPTZ,
    valid_to        TIMESTAMPTZ,
    status          VARCHAR(16) NOT NULL DEFAULT 'DRAFT',
    version         INT NOT NULL DEFAULT 1,
    tags            TEXT[] NOT NULL DEFAULT '{}',
    priority        INT NOT NULL DEFAULT 50,
    ext_info        JSONB NOT NULL DEFAULT '{}',
    remark          TEXT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    created_by      UUID,
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_by      UUID,
    deleted_at      TIMESTAMPTZ NULL,
    is_deleted      BOOLEAN NOT NULL GENERATED ALWAYS AS (deleted_at IS NOT NULL) STORED,
    PRIMARY KEY (id),
    UNIQUE (code)
)
"""

DDL_TENANT_PERM_USER_ROLE = """
CREATE TABLE IF NOT EXISTS tenant_perm_user_role (
    id            UUID NOT NULL DEFAULT gen_random_uuid(),
    tenant_id           UUID         NULL,
    user_id       UUID NOT NULL,
    role_id       UUID NOT NULL,
    valid_from    TIMESTAMPTZ,
    valid_to      TIMESTAMPTZ,
    assigned_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    assigned_by   UUID,
    is_temporary  BOOLEAN NOT NULL DEFAULT FALSE,
    PRIMARY KEY (id),
    UNIQUE (user_id, role_id)
)
"""

DDL_TENANT_TENANT = """
CREATE TABLE IF NOT EXISTS tenant_tenant (
    id          UUID         NOT NULL,
    tenant_name  VARCHAR(255) NOT NULL,
    status       VARCHAR(16)  NOT NULL DEFAULT 'ACTIVE',
    created_by   UUID         NOT NULL,
    created_at   TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at   TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    deleted_at   TIMESTAMPTZ  NULL,
    PRIMARY KEY (id)
)
"""

# 登录流水按用户查询支撑索引（login_attempt SQL_FIND_BY_USER：
# WHERE user_id ORDER BY created_at DESC，历史查询路径）
DDL_IDX_LOGIN_ATTEMPT_PK_USER_CREATED = """
CREATE INDEX IF NOT EXISTS idx_login_attempt_pk_user_created
    ON tenant_user_login_attempt (user_id, created_at DESC)
"""

# 已落库索引补登记，IF NOT EXISTS 幂等版保障全新部署形态一致。
# - idx_idempotency_pk_created：silvaengine_utility.idempotency
#   SQL_PURGE_EXPIRED（WHERE scope AND created_at < cutoff）专用；
# - idx_user_session_pk_expires：session SQL_FIND_BY_TOKEN
#   （expires_at > :now 逐请求过滤）与 TTL 清理（expires_at < cutoff）；
# - idx_user_session_pk_user：session SQL_FIND_BY_USER /
#   revoke_all_by_user（列表/撤销路径）；
# - idx_user_session_pk_refresh_hash：session SQL_FIND_BY_TOKEN
#   （WHERE refresh_token_hash，每请求校验，原全表扫）；
# - idx_login_attempt_pk_created：登录流水 TTL 清理（created_at < cutoff）；
# - idx_login_attempt_pk_account_created：login_attempt
#   SQL_COUNT_RECENT_FAILURES（同账户最近尝试，锁定判定）。
DDL_IDX_IDEMPOTENCY_PK_CREATED = """
CREATE INDEX IF NOT EXISTS idx_idempotency_pk_created
    ON tenant_idempotency_record (idempotency_scope, created_at)
"""

DDL_IDX_USER_SESSION_PK_EXPIRES = """
CREATE INDEX IF NOT EXISTS idx_user_session_pk_expires
    ON tenant_user_session (expires_at)
"""

DDL_IDX_USER_SESSION_PK_USER = """
CREATE INDEX IF NOT EXISTS idx_user_session_pk_user
    ON tenant_user_session (user_id)
"""

DDL_IDX_USER_SESSION_PK_REFRESH_HASH = """
CREATE INDEX IF NOT EXISTS idx_user_session_pk_refresh_hash
    ON tenant_user_session (refresh_token_hash)
"""

DDL_IDX_LOGIN_ATTEMPT_PK_CREATED = """
CREATE INDEX IF NOT EXISTS idx_login_attempt_pk_created
    ON tenant_user_login_attempt (created_at)
"""

DDL_IDX_LOGIN_ATTEMPT_PK_ACCOUNT_CREATED = """
CREATE INDEX IF NOT EXISTS idx_login_attempt_pk_account_created
    ON tenant_user_login_attempt (account, created_at DESC)
"""

DDL_IDX_USER_TENANT_BY_USER = """
CREATE INDEX IF NOT EXISTS idx_user_tenant_by_user
    ON tenant_user_tenant (user_id, tenant_id)
"""

DDL_IDX_USER_TENANT_PENDING = """
CREATE INDEX IF NOT EXISTS idx_user_tenant_pending
    ON tenant_user_tenant (tenant_id, status)
"""

ALL_TABLES: Tuple[str, ...] = (
    "tenant_user",
    "tenant_user_session",
    "tenant_user_mfa",
    "tenant_user_login_attempt",
    "tenant_user_password_history",
    "tenant_user_tenant",
    "tenant_idempotency_record",
    "audit_user_event",
    "tenant_perm_role",
    "tenant_perm_user_role",
    "tenant_tenant",
)

ALL_DDL = [
    DDL_TENANT_USER,
    DDL_TENANT_USER_MFA,
    DDL_TENANT_USER_SESSION,
    DDL_TENANT_USER_LOGIN_ATTEMPT,
    DDL_TENANT_USER_PASSWORD_HISTORY,
    DDL_AUDIT_USER_EVENT,
    DDL_TENANT_IDEMPOTENCY_RECORD,
    DDL_IDX_LOGIN_ATTEMPT_PK_USER_CREATED,
    DDL_IDX_IDEMPOTENCY_PK_CREATED,
    DDL_IDX_USER_SESSION_PK_EXPIRES,
    DDL_IDX_USER_SESSION_PK_USER,
    DDL_IDX_USER_SESSION_PK_REFRESH_HASH,
    DDL_IDX_LOGIN_ATTEMPT_PK_CREATED,
    DDL_IDX_LOGIN_ATTEMPT_PK_ACCOUNT_CREATED,
    DDL_TENANT_USER_TENANT,
    DDL_IDX_USER_TENANT_BY_USER,
    DDL_IDX_USER_TENANT_PENDING,
    DDL_TENANT_PERM_ROLE,
    DDL_TENANT_PERM_USER_ROLE,
    DDL_TENANT_TENANT,
]


# ---------------------------------------------------------------------------
# 幂等迁移补丁（ALTER TABLE ADD COLUMN IF NOT EXISTS）
# 用于对齐已有表结构与新 DDL（CREATE TABLE IF NOT EXISTS 不会修改已存在的表）
# ---------------------------------------------------------------------------

MIGRATION_ADD_SECURITY_LEVEL = """
ALTER TABLE tenant_user
    ADD COLUMN IF NOT EXISTS security_level INTEGER NOT NULL DEFAULT 0
"""

MIGRATION_ADD_PASSWORD_SALT = """
ALTER TABLE tenant_user
    ADD COLUMN IF NOT EXISTS password_salt VARCHAR(64) NULL
"""

MIGRATION_ADD_PASSWORD_ALGO = """
ALTER TABLE tenant_user
    ADD COLUMN IF NOT EXISTS password_algo VARCHAR(32) NULL DEFAULT 'ARGON2ID'
"""

MIGRATION_ADD_PASSWORD_CHANGED_AT = """
ALTER TABLE tenant_user
    ADD COLUMN IF NOT EXISTS password_changed_at TIMESTAMPTZ NULL
"""

MIGRATION_ADD_EMAIL_VERIFIED = """
ALTER TABLE tenant_user
    ADD COLUMN IF NOT EXISTS email_verified BOOLEAN NOT NULL DEFAULT FALSE
"""

MIGRATION_ADD_JOB_TITLE = """
ALTER TABLE tenant_user
    ADD COLUMN IF NOT EXISTS job_title VARCHAR(200) NULL
"""

# email 软删除唯一性：未删除用户 email 唯一。
# ``CREATE UNIQUE INDEX IF NOT EXISTS`` 幂等，安全重复执行。
# partial index ``WHERE deleted_at IS NULL`` 允许软删除后 email 被重新注册。
MIGRATION_ADD_EMAIL_UNIQUE_INDEX = """
CREATE UNIQUE INDEX IF NOT EXISTS uq_tenant_user_email_active
    ON tenant_user (email)
    WHERE deleted_at IS NULL
"""

# 活跃行 username 唯一。DDL_TENANT_USER 的 UNIQUE (username, deleted_at)
# 因 NULL 互异不拦截活跃行重名，补录迁移使新部署与实库收敛。
MIGRATION_ADD_USERNAME_UNIQUE_INDEX = """
CREATE UNIQUE INDEX IF NOT EXISTS uq_tenant_user_username_active
    ON tenant_user (username)
    WHERE deleted_at IS NULL
"""

ALL_MIGRATIONS = [
    MIGRATION_ADD_SECURITY_LEVEL,
    MIGRATION_ADD_PASSWORD_SALT,
    MIGRATION_ADD_PASSWORD_ALGO,
    MIGRATION_ADD_PASSWORD_CHANGED_AT,
    MIGRATION_ADD_EMAIL_VERIFIED,
    MIGRATION_ADD_JOB_TITLE,
    MIGRATION_ADD_EMAIL_UNIQUE_INDEX,
    MIGRATION_ADD_USERNAME_UNIQUE_INDEX,
]


# ---------------------------------------------------------------------------
# 平台角色种子（plan §5：tenant_perm_role 预置一行 platform:super_admin）
# ---------------------------------------------------------------------------

PLATFORM_SUPER_ADMIN_CODE = "platform:super_admin"

# 列值取自 perm_engine utils/resource_seed.py 的 platform:super_admin 补建插入。
PLATFORM_SUPER_ADMIN_ROLE: Dict[str, Any] = {
    "code": PLATFORM_SUPER_ADMIN_CODE,
    "name": "Platform Super Admin",
    "description": "平台超级管理员（系统预设，冷启动自动初始化）",
    "is_preset": True,
    "data_scope": "ALL",
    "status": "ACTIVE",
    "assignable_user_scope": "PLATFORM",
    "tenant_id": None,
}


def _execute_batch(conn, statements) -> None:
    """单次往返执行多条幂等 SQL（DDL/迁移批处理）。

    psycopg3 简单查询协议支持一次 execute 发送多条语句。
    批执行失败时回退逐条执行（全部语句幂等，安全）。
    """
    if not statements:
        return
    joined = ";\n".join(s.strip().rstrip(";") for s in statements if s and s.strip())
    try:
        conn.execute(text(joined))
    except Exception:
        for statement in statements:
            if statement and statement.strip():
                conn.execute(text(statement))


def initialize_tables() -> None:
    """初始化身份管理模块的所有 PostgreSQL 表。

    先执行 CREATE TABLE IF NOT EXISTS，再执行幂等迁移补丁
    （ALTER TABLE 对齐列），确保已存在的表结构与新 DDL 对齐，
    最后补建平台角色种子行。全部语句单次往返批量执行，失败回退逐条。
    """
    with ConnectionPoolManager().connection(POOL) as conn:
        _execute_batch(conn, ALL_DDL)
        _execute_batch(conn, ALL_MIGRATIONS)
    seed_platform_role()
    logger.info("身份管理模块表初始化完成。")


def run_migrations() -> None:
    """执行幂等迁移补丁（列级 ALTER / 唯一索引，均幂等安全）。

    与 ``initialize_tables`` 解耦，便于在未开启建表标志时仍能对齐表结构，
    避免代码引用新列但表结构滞后导致 UndefinedColumn 运行时错误。
    """
    with ConnectionPoolManager().connection(POOL) as conn:
        _execute_batch(conn, ALL_MIGRATIONS)
    logger.info("身份管理模块迁移补丁执行完成。")


def seed_platform_role() -> None:
    """补建平台超级管理员角色；已存在时不写入（plan §5 幂等种子）。"""
    from ..models.role import RoleRepository

    if RoleRepository.find_by_code(PLATFORM_SUPER_ADMIN_CODE) is not None:
        return
    RoleRepository.insert(dict(PLATFORM_SUPER_ADMIN_ROLE))
    logger.info("资源自检: platform:super_admin 角色缺失，已自动补建")


# ---------------------------------------------------------------------------
# JSON / PostgreSQL 数组工具
# ---------------------------------------------------------------------------


def _dump_json(value: Any) -> Optional[str]:
    """安全 JSON 序列化为字符串（用于 JSONB 列）。"""
    if value is None:
        return None
    if isinstance(value, str):
        return value
    return json.dumps(value, ensure_ascii=False, default=str)


def _to_pg_array(value: Any) -> str:
    """将 Python 列表转换为 PostgreSQL 数组字面量字符串（用于 UUID[] 等数组列）。

    PostgreSQL 数组字面量格式: ``{elem1,elem2}`` 或空数组 ``{}``。
    """
    if not value:
        return "{}"
    if isinstance(value, str):
        return value
    return "{" + ",".join(str(v) for v in value) + "}"
