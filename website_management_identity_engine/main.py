# -*- coding: utf-8 -*-
"""身份管理模块的入口层。

定义 ``IdentityEngine(Graphql)`` 引擎类，
由 gateway 注入 ``setting`` 字典进行初始化。
包含 ``deploy()`` 部署函数和 ``build_graphql_schema()`` 类方法。
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional

from graphene import Schema
from silvaengine_utility import Graphql

from .handlers.config import Config
from .schema import Query, type_class

logger = logging.getLogger(__name__)


def _operation_actions(schema: Schema, operation: str) -> List[Dict[str, str]]:
    """Return ``{"action", "label"}`` entries for one root type of the schema."""
    graphql_schema = schema.graphql_schema
    root_type = (
        graphql_schema.query_type
        if operation == "query"
        else graphql_schema.mutation_type
    )
    if root_type is None:
        return []
    return [
        {"action": name, "label": field.description or name}
        for name, field in root_type.fields.items()
    ]


def deploy() -> List[Dict[str, Any]]:
    """返回模块部署配置（plan §13 的模块清单）。

    操作列表由 schema 的根类型派生，不手工维护，因此不会落后于 schema。

    Returns:
        部署配置列表。
    """
    schema = IdentityEngine.build_graphql_schema()
    return [
        {
            "name": "website_management_identity_engine",
            "package": "website_management_identity_engine",
            "transport": "graphql",
            "auth_bridge": "identity",
            "config_class": "website_management_identity_engine.handlers.config:Config",
            "config_init_style": "kwargs",
            "routes": [
                {
                    "path": "/{endpoint_id}/identity_graphql",
                    "handler_type": "graphql",
                    "dispatch": "website_management_identity_engine.main:dispatch_graphql",
                    "methods": ["POST"],
                    "auth": False,
                    "query": _operation_actions(schema, "query"),
                    "mutation": _operation_actions(schema, "mutation"),
                }
            ],
        }
    ]


class IdentityEngine(Graphql):
    """身份管理引擎类，继承自 ``Graphql`` 基类。

    由 gateway 通过 ``__init__`` 注入 logger 和 setting，
    在 ``__init__`` 中初始化 ``Config`` 配置容器，
    通过 ``identity_graphql`` 方法处理 GraphQL 请求。
    """

    # Schema 类级缓存：类型系统静态，仅首次构建。
    _schema_cache: Optional[Schema] = None

    def __init__(
        self,
        logger: logging.Logger,
        **setting: Dict[str, Any],
    ) -> None:
        """初始化身份管理引擎。

        Args:
            logger: 日志记录器实例。
            **setting: gateway 注入的运行时配置字典。
        """
        Graphql.__init__(self, logger, **setting)

        # 初始化配置容器
        Config.initialize(logger, **setting)

        self.logger = logger
        self.setting = setting

    def _apply_partition_defaults(self, params: Dict[str, Any]) -> None:
        """应用 context 默认值。

        从 ``params`` 或 ``setting`` 中读取 ``endpoint_id`` 和 ``part_id``
        写入 ``params["context"]``（网关链路透传保留），并完成网关注入
        user → user_id 的审计映射。

        Args:
            params: 请求参数字典，将被原地修改。
        """
        endpoint_id = params.get("endpoint_id", self.setting.get("endpoint_id"))
        part_id = params.get("metadata", {}).get(
            "part_id",
            params.get("part_id", self.setting.get("part_id")),
        )

        if params.get("context") is None:
            params["context"] = {}

        # 写入 context 默认值
        if "endpoint_id" not in params["context"]:
            params["context"]["endpoint_id"] = endpoint_id
        if "part_id" not in params["context"]:
            params["context"]["part_id"] = part_id
        if "connection_id" not in params:
            params["connection_id"] = self.setting.get("connection_id")

        # Map gateway-injected user to user_id for audit
        user = params["context"].get("user")
        if user and not params["context"].get("user_id"):
            if isinstance(user, dict):
                raw_id = user.get("sub") or user.get("username") or user.get("user_id")
            elif isinstance(user, str):
                raw_id = user
            else:
                raw_id = None
            if raw_id:
                # Ensure user_id is a valid UUID for DB columns that require UUID type
                try:
                    import uuid as _uuid
                    _uuid.UUID(str(raw_id))
                    params["context"]["user_id"] = str(raw_id)
                except (ValueError, AttributeError):
                    # Non-UUID string — use a deterministic UUID
                    import uuid as _uuid
                    params["context"]["user_id"] = str(_uuid.uuid5(_uuid.NAMESPACE_DNS, str(raw_id)))

    def identity_graphql(self, **params: Dict[str, Any]) -> Any:
        """处理身份管理模块的 GraphQL 请求。

        应用 context 默认值后，
        使用构建好的 schema 执行 GraphQL 查询。

        Args:
            **params: 请求参数字典，包含 query、variables 等。

        Returns:
            GraphQL 执行结果。
        """
        try:
            self._apply_partition_defaults(params)
        except ValueError as e:
            return Graphql.error_response(errors=str(e), status_code=400)

        query = params.get("query")
        if not query or not str(query).strip():
            return Graphql.error_response(
                errors="GraphQL query 不能为空。", status_code=200
            )

        try:
            schema = self.__class__.build_graphql_schema()
        except Exception as e:
            self.logger.error(f"Failed to build GraphQL schema: {e}", exc_info=True)
            return Graphql.error_response(
                errors=f"Schema build failed: {e}",
                status_code=500,
            )
        return self.execute(schema, **params)

    @classmethod
    def build_graphql_schema(cls) -> Schema:
        """构建 GraphQL Schema（类级缓存）。

        聚合 ``Query`` 和 ``type_class()`` 返回的所有类型，
        构建完整的 graphene Schema 实例。第一个 mutation 落地前没有
        mutation 根类型。

        Returns:
            graphene Schema 实例。
        """
        if cls._schema_cache is None:
            cls._schema_cache = Schema(
                query=Query,
                types=type_class(),
            )
        return cls._schema_cache


# --------------------------------------------------------------------------- #
# Module-level dispatch wrapper for gateway integration
#
# The SilvaEngine Gateway resolves it via importlib from the module route:
#   dispatch: "website_management_identity_engine.main:dispatch_graphql"
# --------------------------------------------------------------------------- #

# Cache the engine instance to avoid re-running Graphql.__init__ on every request.
_engine_instance: Optional["IdentityEngine"] = None


def _build_engine_from_config() -> "IdentityEngine":
    """Return a cached engine from the initialized Config singleton."""
    global _engine_instance
    if _engine_instance is None:
        _engine_instance = IdentityEngine(
            Config.logger, **Config.get_setting()
        )
    return _engine_instance


def dispatch_graphql(**params: Any) -> Any:
    """Execute a GraphQL query using gateway-initialized settings.

    The gateway calls this function with ``**params`` containing the
    GraphQL query, variables, and context (claims, endpoint_id, part_id).
    """
    return _build_engine_from_config().identity_graphql(**params)
