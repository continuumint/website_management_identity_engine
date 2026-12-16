# -*- coding: utf-8 -*-
"""身份管理模块的配置类。

接收 gateway 注入的 ``setting`` 字典，向下游层提供统一的配置访问入口。
"""

from __future__ import annotations

import logging
from typing import Any, Dict
from urllib.parse import unquote, urlparse

from silvaengine_connections import ConnectionConfig, ConnectionPoolManager
from sqlalchemy import text

from ..utils.utils import PLATFORM_SUPER_ADMIN_CODE

POOL = "postgres_main"
DEFAULT_DATABASE_PORT = 5432


def postgres_connection_settings(setting: Dict[str, Any]) -> Dict[str, Any]:
    """The PostgreSQL ``host``, ``port``, ``database``, ``username`` and ``password``.

    ``database_url`` names all of them; its user name and password are
    percent-decoded, and a missing port means 5432. Without the URL the
    ``db_host``, ``db_port``, ``db_user``, ``db_password`` and ``db_schema`` keys
    are read, as in the reference.
    """
    url = setting.get("database_url")
    if url:
        parsed = urlparse(url)
        if parsed.scheme not in ("postgresql", "postgres"):
            raise ValueError(
                f"database_url must start with postgresql://, not {parsed.scheme!r}://"
            )
        database = parsed.path.lstrip("/")
        if not database:
            raise ValueError(
                "database_url names no database: postgresql://user:password@host:port/<database>"
            )
        return {
            "host": parsed.hostname or setting.get("db_host"),
            "port": parsed.port or DEFAULT_DATABASE_PORT,
            "database": database,
            "username": unquote(parsed.username) if parsed.username else setting.get("db_user"),
            "password": unquote(parsed.password)
            if parsed.password is not None
            else setting.get("db_password", ""),
        }
    return {
        "host": setting.get("db_host"),
        "port": setting.get("db_port"),
        "database": setting.get("db_schema", "silvaengine"),
        "username": setting.get("db_user"),
        "password": setting.get("db_password", ""),
    }


def probe_database(settings: Dict[str, Any]) -> None:
    """Open one connection with a short timeout, then close it.

    The connection pool opens its connections lazily and only reports an
    unreachable database on the first query, after a long wait; this probe
    makes such a database stop the start here.

    Raises:
        RuntimeError: The database refused the connection.
    """
    import psycopg

    try:
        with psycopg.connect(
            host=settings["host"],
            port=settings["port"],
            dbname=settings["database"],
            user=settings["username"],
            password=settings["password"],
            connect_timeout=5,
        ):
            pass
    except psycopg.Error as error:
        raise RuntimeError(
            f"PostgreSQL connection to {settings['host']}:{settings['port']}/"
            f"{settings['database']} as {settings['username']} failed: {error}"
        ) from error


def redis_setting(url: str) -> Dict[str, Any]:
    """Turn a Redis URL into the nested ``redis`` setting of plan §9."""
    parsed = urlparse(url)
    return {
        "host": parsed.hostname or "localhost",
        "port": int(parsed.port or 6379),
        "db": int(parsed.path.lstrip("/") or 0),
        "password": parsed.password,
    }


class Config:
    """模块级配置容器。

    由 ``main.py`` 的引擎类在 ``__init__`` 中调用 ``initialize()``，
    之后下游业务代码通过 ``Config.settings["..."]`` 读取运行时配置。
    """

    _initialized: bool = False
    logger: logging.Logger | None = None
    settings: Dict[str, Any] = {}

    # PRD-08 §A6 user.default.auth 默认值
    DEFAULT_PASSWORD_MIN_LENGTH: int = 12
    DEFAULT_PASSWORD_REQUIRE_UPPERCASE: bool = True
    DEFAULT_PASSWORD_REQUIRE_DIGIT: bool = True
    DEFAULT_PASSWORD_REQUIRE_SYMBOL: bool = True
    DEFAULT_PASSWORD_HISTORY_COUNT: int = 5
    DEFAULT_PASSWORD_MAX_AGE_DAYS: int = 90
    DEFAULT_LOGIN_MAX_FAILED_ATTEMPTS: int = 5
    DEFAULT_LOGIN_LOCKOUT_MINUTES: int = 30
    DEFAULT_SESSION_TIMEOUT_MINUTES: int = 60
    DEFAULT_SESSION_ABSOLUTE_HOURS: int = 720
    DEFAULT_SESSION_RENEWAL_MINUTES: int = 30
    DEFAULT_MFA_REQUIRED: bool = True

    # plan §9 jwt_config 默认值：access token 60 分钟，refresh token 7 天
    JWT_ALGORITHM: str = "HS256"
    JWT_ACCESS_TOKEN_TTL_MINUTES: int = 60
    JWT_REFRESH_TOKEN_TTL_DAYS: int = 7
    JWT_ISSUER: str = "website-management"
    JWT_AUDIENCE: str = "website-management-graphql"

    # plan §9 redis 默认值
    REDIS_HOST: str = "localhost"
    REDIS_PORT: int = 6379
    REDIS_DB: int = 0
    REDIS_PASSWORD: str | None = None

    # plan §5：启动后必须可用的平台角色（ACTIVE、无租户、未删除）。
    SQL_PLATFORM_ROLE_ACTIVE = """
SELECT 1 FROM tenant_perm_role
WHERE code = :code AND tenant_id IS NULL AND status = 'ACTIVE' AND deleted_at IS NULL
LIMIT 1
"""

    @classmethod
    def initialize(
        cls,
        logger: logging.Logger,
        **setting: Any,
    ) -> None:
        """初始化配置容器。

        Args:
            logger: 由 gateway 注入的 logger 实例。
            **setting: gateway 注入的运行时配置字典。

        Raises:
            ValueError: ``jwt_secret`` 缺失；``db_backend`` 不是 ``postgresql``；
                数据库连接配置缺失或无法连接。
            RuntimeError: 未开启建表时库中没有可用的平台角色。
        """
        db_backend = str(setting.get("db_backend", "postgresql")).strip().lower()
        if db_backend != "postgresql":
            raise ValueError(
                f"db_backend must be postgresql; {db_backend!r} is not supported"
            )
        if cls._initialized:
            return
        if not setting.get("jwt_secret"):
            raise ValueError(
                "jwt_secret is required: the module refuses to start without "
                "the access-token signing key."
            )
        cls.logger = logger
        cls.settings = dict(setting)
        cls._init_auth_defaults()
        cls._init_jwt_defaults()
        cls._init_redis_defaults()
        cls._init_connection_pool(logger)
        if setting.get("initialize_tables"):
            from ..utils.utils import initialize_tables

            initialize_tables()
        else:
            cls._require_platform_role()
        cls._initialized = True
        logger.info("身份管理模块配置初始化成功。")

    @classmethod
    def _init_connection_pool(cls, logger: logging.Logger) -> None:
        """注册 ``postgres_main`` 连接池，供所有 Repository 使用。

        连接池按需打开连接，注册本身不连数据库，所以注册前先探测一次：
        连不上数据库，模块就不启动。
        """
        from silvaengine_connections.connections.postgresql import (
            PostgreSQLConnection,
            PostgreSQLConnectionPool,
        )

        settings = postgres_connection_settings(cls.settings)
        missing = [
            name
            for name, key in (
                ("db_host", "host"),
                ("db_port", "port"),
                ("db_user", "username"),
            )
            if not settings[key]
        ]
        if missing:
            raise ValueError("PostgreSQL 连接配置缺失: %s" % ", ".join(missing))
        settings["port"] = int(settings["port"])
        probe_database(settings)

        mgr = ConnectionPoolManager()
        if "postgres_main" not in mgr.get_pool_names():
            if "postgresql" not in mgr.get_connection_types():
                mgr.register_connection_type(
                    "postgresql", PostgreSQLConnectionPool, PostgreSQLConnection
                )
            mgr.create_pool(
                POOL,
                ConnectionConfig(
                    type="postgresql",
                    settings=settings,
                    pool_settings={
                        "min_size": 2,
                        "max_size": int(cls.settings.get("db_pool_size", 10)),
                        "max_idle_time": 300,
                        "wait_timeout": 60,
                    },
                ),
            )
        logger.info("Connection pool 'postgres_main' initialized.")

    @classmethod
    def _require_platform_role(cls) -> None:
        """未开启 ``initialize_tables`` 时，库中必须已有 ACTIVE 的平台角色。"""
        with ConnectionPoolManager().connection(POOL) as conn:
            row = conn.execute(
                text(cls.SQL_PLATFORM_ROLE_ACTIVE), {"code": PLATFORM_SUPER_ADMIN_CODE}
            ).mappings().first()
        if row is None:
            raise RuntimeError(
                f"role {PLATFORM_SUPER_ADMIN_CODE} is missing or not ACTIVE; "
                "start the module once with initialize_tables enabled"
            )

    @classmethod
    def get_setting(cls) -> Dict[str, Any]:
        """返回 gateway 注入的原始 setting 字典。"""
        return cls.settings

    @classmethod
    def _reset(cls) -> None:
        """重置配置状态（仅用于测试）。"""
        cls._initialized = False
        cls.logger = None
        cls.settings = {}

    @classmethod
    def _init_auth_defaults(cls) -> None:
        """从 settings 中解析 ``user_default_auth`` 默认值。"""
        cfg = cls.settings.get("user_default_auth", {})
        if not isinstance(cfg, dict):
            cfg = {}

        def _get_int(key: str, default: int) -> int:
            return int(cfg.get(key, default))

        def _get_bool(key: str, default: bool) -> bool:
            return bool(cfg.get(key, default))

        cls.DEFAULT_PASSWORD_MIN_LENGTH = _get_int("password_min_length", 12)
        cls.DEFAULT_PASSWORD_REQUIRE_UPPERCASE = _get_bool(
            "password_require_uppercase", True
        )
        cls.DEFAULT_PASSWORD_REQUIRE_DIGIT = _get_bool("password_require_digit", True)
        cls.DEFAULT_PASSWORD_REQUIRE_SYMBOL = _get_bool("password_require_symbol", True)
        cls.DEFAULT_PASSWORD_HISTORY_COUNT = _get_int("password_history_count", 5)
        cls.DEFAULT_PASSWORD_MAX_AGE_DAYS = _get_int("password_max_age_days", 90)
        cls.DEFAULT_LOGIN_MAX_FAILED_ATTEMPTS = _get_int("login_max_failed_attempts", 5)
        cls.DEFAULT_LOGIN_LOCKOUT_MINUTES = _get_int("login_lockout_minutes", 30)
        cls.DEFAULT_SESSION_TIMEOUT_MINUTES = _get_int("session_timeout_minutes", 60)
        cls.DEFAULT_SESSION_ABSOLUTE_HOURS = _get_int("session_absolute_hours", 720)
        cls.DEFAULT_SESSION_RENEWAL_MINUTES = _get_int("session_renewal_minutes", 30)
        cls.DEFAULT_MFA_REQUIRED = _get_bool("mfa_required", True)

    @classmethod
    def _init_jwt_defaults(cls) -> None:
        """从 settings 中解析 ``jwt_config`` 默认值。"""
        cfg = cls.settings.get("jwt_config", {})
        if not isinstance(cfg, dict):
            cfg = {}

        cls.JWT_ALGORITHM = str(cfg.get("algorithm", "HS256"))
        cls.JWT_ACCESS_TOKEN_TTL_MINUTES = int(cfg.get("access_token_ttl_minutes", 60))
        cls.JWT_REFRESH_TOKEN_TTL_DAYS = int(cfg.get("refresh_token_ttl_days", 7))
        cls.JWT_ISSUER = str(cfg.get("issuer", "website-management"))
        cls.JWT_AUDIENCE = str(cfg.get("audience", "website-management-graphql"))

    @classmethod
    def _init_redis_defaults(cls) -> None:
        """从 settings 中解析 ``redis`` 默认值。"""
        cfg = cls.settings.get("redis", {})
        if not isinstance(cfg, dict):
            cfg = {}

        cls.REDIS_HOST = str(cfg.get("host", "localhost"))
        cls.REDIS_PORT = int(cfg.get("port", 6379))
        cls.REDIS_DB = int(cfg.get("db", 0))
        cls.REDIS_PASSWORD = cfg.get("password")
