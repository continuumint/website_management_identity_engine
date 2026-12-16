# -*- coding: utf-8 -*-
"""身份管理模块的配置类。

接收 gateway 注入的 ``setting`` 字典，向下游层提供统一的配置访问入口。
"""

from __future__ import annotations

import logging
from typing import Any, Dict
from urllib.parse import urlparse

from silvaengine_connections import ConnectionPoolManager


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

    # plan §9 jwt_config 默认值
    JWT_ALGORITHM: str = "HS256"
    JWT_ACCESS_TOKEN_TTL_MINUTES: int = 60
    JWT_ISSUER: str = "website-management"
    JWT_AUDIENCE: str = "website-management-graphql"

    # plan §9 redis 默认值
    REDIS_HOST: str = "localhost"
    REDIS_PORT: int = 6379
    REDIS_DB: int = 0
    REDIS_PASSWORD: str | None = None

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
            ValueError: ``jwt_secret`` 缺失。
        """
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
        # 先建表（CREATE TABLE IF NOT EXISTS）再跑幂等列级迁移：
        # 空库首启时 run_migrations 的 ALTER/DROP 依赖基表存在，
        # 先跑会 UndefinedTable 整体跳过（2026-10-10 容器实测，对齐
        # capability/memory/monitor 先例）
        if setting.get("initialize_tables"):
            from ..utils.utils import initialize_tables

            initialize_tables()
        # 幂等迁移始终执行，确保已存在表结构与新 DDL 对齐
        # （run_migrations 使用 ALTER/DROP IF EXISTS，幂等安全）
        try:
            from ..utils.utils import run_migrations
            run_migrations()
        except Exception as exc:
            logger.error("身份管理模块迁移补丁跳过: %s", exc, exc_info=True)
        cls._initialized = True
        logger.info("身份管理模块配置初始化成功。")

    @classmethod
    def _init_connection_pool(cls, logger: logging.Logger) -> None:
        """初始化 silvaengine_connections 连接池。

        当 db_backend=postgresql 时，注册 ``postgres_main`` 连接池，
        供所有 Repository 使用。
        """
        db_backend = str(cls.settings.get("db_backend", "dynamodb")).lower()
        if db_backend != "postgresql":
            return

        try:
            from silvaengine_connections import ConnectionConfig, ConnectionPoolManager
            from silvaengine_connections.connections.postgresql import (
                PostgreSQLConnection,
                PostgreSQLConnectionPool,
            )

            mgr = ConnectionPoolManager()

            # Skip if pool already exists
            if "postgres_main" in mgr.get_pool_names():
                return

            # Register the postgresql plugin if not already registered
            if "postgresql" not in mgr.get_connection_types():
                mgr.register_connection_type(
                    "postgresql", PostgreSQLConnectionPool, PostgreSQLConnection
                )

            # Build connection string from settings.
            # 配置缺失即抛错（静默兜底会把数据写错地方）。
            db_host = cls.settings.get("db_host")
            db_port: Any = cls.settings.get("db_port")
            db_user = cls.settings.get("db_user")
            db_password = cls.settings.get("db_password", "")
            db_schema = cls.settings.get("db_schema", "silvaengine")

            # Use DATABASE_URL if provided
            database_url = cls.settings.get("database_url")
            if database_url:
                parsed = urlparse(database_url)
                db_host = parsed.hostname or db_host
                db_port = str(parsed.port or db_port)
                db_user = parsed.username or db_user
                db_password = parsed.password or db_password
                db_schema = parsed.path.lstrip("/") or db_schema

            missing = [
                name
                for name, value in (
                    ("db_host", db_host),
                    ("db_port", db_port),
                    ("db_user", db_user),
                )
                if not value
            ]
            if missing:
                raise ValueError(
                    "PostgreSQL 连接配置缺失: %s" % ", ".join(missing)
                )

            config = ConnectionConfig(
                type="postgresql",
                settings={
                    "host": db_host,
                    "port": int(db_port),
                    "database": db_schema,
                    "username": db_user,
                    "password": db_password,
                },
                pool_settings={
                    "min_size": 2,
                    "max_size": int(cls.settings.get("db_pool_size", 10)),
                    "max_idle": 300,
                    "timeout": 60,
                },
            )
            mgr.create_pool("postgres_main", config)
            logger.info("Connection pool 'postgres_main' initialized.")
        except ValueError:
            # 配置缺失必须显式失败，不得降级吞掉
            raise
        except Exception as e:
            logger.warning(f"Failed to initialize connection pool: {e}")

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
