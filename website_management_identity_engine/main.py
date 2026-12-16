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
from graphql import GraphQLError
from silvaengine_utility import Graphql, HttpResponse, Invoker, Serializer
from sqlalchemy.exc import DBAPIError

from silvaengine_connections.exceptions import ConnectionError as PoolConnectionError

from .authorizer import verified_claims
from .handlers.config import Config
from .models.exceptions import BusinessModuleError
from .schema import Mutations, Query, type_class

logger = logging.getLogger(__name__)

#: The only text a client reads for an error that is not a ``BusinessModuleError``.
INTERNAL_ERROR = "Internal error"


def _location(error: GraphQLError) -> str:
    """Where in the request an error happened: the field path, or the document position."""
    if error.path:
        return "/".join(str(item) for item in error.path)
    positions = ", ".join(f"{item.line}:{item.column}" for item in error.locations or ())
    return f"document {positions}" if positions else "document"


def log_internal_error(where: str, error: BaseException, logger: logging.Logger) -> None:
    """Write an error's details to the server log without the values it was given.

    A database failure reaches this as a ``DBAPIError`` or as the connection
    pool's ``ConnectionError`` around one; their text repeats the statement with
    its values and the bound parameters. Only the first line is written: the
    driver's class and message, with the SQLSTATE when the driver reports one.
    """
    if isinstance(error, (DBAPIError, PoolConnectionError)):
        logger.error(
            "%s: %s (SQLSTATE %s)",
            where,
            str(error).splitlines()[0],
            getattr(getattr(error, "orig", None), "pgcode", None),
        )
        return
    logger.error(
        "%s: %s: %s",
        where,
        type(error).__name__,
        error,
        exc_info=(type(error), error, error.__traceback__),
    )


def client_error(error: GraphQLError, logger: logging.Logger) -> Dict[str, str]:
    """The ``errors`` entry a client receives for one GraphQL error.

    A ``BusinessModuleError`` raised by a resolver keeps its message, which is
    written for the client. Every other error is ``INTERNAL_ERROR``; its details
    go to the server log. The text of an error raised before execution (parse,
    validation, variable coercion) repeats the client's document and variable
    values, so only its position is logged.
    """
    original = error.original_error
    if isinstance(original, BusinessModuleError):
        return {"message": str(original)}
    where = f"GraphQL error at {_location(error)}"
    if error.path:
        log_internal_error(where, original if original is not None else error, logger)
    else:
        logger.warning("%s: %s before execution", where, type(error).__name__)
    return {"message": INTERNAL_ERROR}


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
        # 共享基类在 GraphQL 出错时把查询与变量写进日志，除非 debug_mode 关闭；
        # 变量里有登录口令，所以本模块默认关闭。
        setting.setdefault("debug_mode", False)
        Graphql.__init__(self, logger, **setting)

        Config.initialize(logger, **setting)

        self.logger = logger
        self.setting = setting

    def _apply_partition_defaults(self, params: Dict[str, Any]) -> None:
        """Build the resolver context from the top-level parameters and the verified claims.

        For a request without a token the gateway passes the JSON body of the
        client to ``dispatch_graphql`` as the parameters, so the incoming
        ``context`` and ``metadata`` are client input and nothing of them is
        copied. Identity comes only from ``context["user"]`` when the token
        checker's ``proof`` on it verifies; otherwise the context holds no
        identity key.

        Args:
            params: 请求参数字典，将被原地修改。
        """
        incoming = params.get("context")
        user = incoming.get("user") if isinstance(incoming, dict) else None
        params.pop("metadata", None)

        endpoint_id = params.get("endpoint_id", self.setting.get("endpoint_id"))
        part_id = params.get("part_id", self.setting.get("part_id"))
        context: Dict[str, Any] = {"endpoint_id": endpoint_id, "part_id": part_id}
        if params.get("partition_key") is not None:
            context["partition_key"] = params["partition_key"]

        claims = verified_claims(user, Config.settings["jwt_secret"])
        if claims:
            context["user"] = claims
            for key in ("user_id", "sub", "is_admin", "roles", "session_id", "username"):
                if claims.get(key) is not None:
                    context[key] = claims[key]
            if claims.get("tenant_id") is not None:
                context["tenant_id"] = claims["tenant_id"]

        params["context"] = context
        if "connection_id" not in params:
            params["connection_id"] = self.setting.get("connection_id")

    def identity_graphql(self, **params: Dict[str, Any]) -> Any:
        """处理身份管理模块的 GraphQL 请求：先定 context，再交给 ``execute``。

        Args:
            **params: 请求参数字典，包含 query、variables 等。

        Returns:
            网关响应字典（``statusCode`` 与 JSON 文本 ``body``）。
        """
        query = params.get("query")
        if not query or not str(query).strip():
            return Graphql.error_response(
                errors="GraphQL query 不能为空。", status_code=200
            )

        try:
            self._apply_partition_defaults(params)
            schema = self.__class__.build_graphql_schema()
        except Exception as error:
            log_internal_error("identity_graphql failed before execution", error, self.logger)
            return Graphql.error_response(errors=INTERNAL_ERROR, status_code=500)
        return self.execute(schema, **params)

    def execute(self, schema: Schema, **params: Dict[str, Any]) -> Any:
        """Run one GraphQL request and shape the answer for the client.

        The flow of ``Graphql.execute`` without subscriptions: the context of
        the base class, the variables with their Decimal values converted, and
        the execution through ``Invoker.sync_call_async_compatible``. Errors are
        formatted here, through ``client_error``.
        """
        context: Dict[str, Any] = {
            "logger": self.logger,
            "setting": self.setting,
            "aws_api_key": params.get("api_key"),
            "aws_api_stage": params.get("stage"),
            "aws_api_area": params.get("area"),
            "endpoint_id": params.get("endpoint_id"),
            "connection_id": params.get("connection_id"),
            "aws_lambda_arn": params.get("aws_lambda_arn"),
        }
        context.update(params.get("context") or {})
        variable_values = Serializer.json_handler.convert_decimal_to_number(
            params.get("variables", {})
        )
        try:
            result = Invoker.sync_call_async_compatible(
                schema.execute_async(
                    params.get("query"),
                    context_value=context,
                    variable_values=variable_values,
                    operation_name=params.get("operation_name"),
                )
            )
        except Exception as error:
            log_internal_error("GraphQL execution failed", error, self.logger)
            return Graphql.error_response(errors=INTERNAL_ERROR, status_code=500)

        if not result:
            return Graphql.error_response(errors=INTERNAL_ERROR, status_code=500)
        if result.errors:
            body: Dict[str, Any] = {
                "errors": [client_error(error, self.logger) for error in result.errors]
            }
            if result.data is not None:
                body["data"] = result.data
            return HttpResponse.format_response(body, 200)
        if result.data is not None:
            return Graphql.success_response(data=result.data)
        return Graphql.error_response(errors=INTERNAL_ERROR, status_code=500)

    @classmethod
    def build_graphql_schema(cls) -> Schema:
        """构建 GraphQL Schema（类级缓存）。

        聚合 ``Query``、``Mutations`` 与 ``type_class()`` 返回的类型，
        构建完整的 graphene Schema 实例（类级缓存，类型系统静态）。

        Returns:
            graphene Schema 实例。
        """
        if cls._schema_cache is None:
            cls._schema_cache = Schema(
                query=Query,
                mutation=Mutations,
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
