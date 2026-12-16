# -*- coding: utf-8 -*-
"""网关级令牌校验器 — ``IdentityAuthorizer``（plan §7）。

由 ``gateway_bridge.py``（网关）或 ``dev_server.py``（本地 harness）以
``(logger, **setting)`` 构造，调用 ``verify_permission(event, context)``。
``event`` 是网关代理事件：``headers`` 小写、``body`` 为请求体文本
（``build_proxy_event``）。

调用契约::

    IdentityAuthorizer(logger=..., **setting).verify_permission(event, None)
      → event | raise

返回值规则：
  - 返回 event：``event["requestContext"]["authorizer"]`` 持有 plan §7 step 7
    的 claims，外加 ``proof``（以 ``jwt_secret`` 计算的 HMAC-SHA256，
    ``stamp_claims``）。``gateway_bridge.py`` 把它存到 ``request.state.user``；
    ``main.py`` 只在 ``verified_claims`` 核验 ``proof`` 通过时把它当作身份，
    因为网关把客户端的 JSON 请求体原样作为 dispatch 参数传入。
  - ``AuthenticationError`` → HTTP 401；其他 ``PermissionError`` → HTTP 403。

每次请求都读库核验账户状态、会话、平台角色与租户成员关系，不使用缓存，
因此停用的账户或已登出的会话在下一次请求即失效。

匿名操作（plan §6「No token」行）无 JWT Token，通过 ``ANONYMOUS_OPS`` 白名单
放行（H5：按 graphql-core 解析后的 AST 根字段语义判定，全部根字段均在
白名单内才放行，防字符串匹配被别名/附加字段/多操作文档/注释绕过）。
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import uuid
from typing import Any, Dict, List, Mapping, Optional

from silvaengine_connections import ConnectionPoolManager
from sqlalchemy import text

from .exceptions import AuthenticationError
from .handlers.config import Config
from .models.user import UserRepository
from .utils.utils import PLATFORM_SUPER_ADMIN_CODE

logger = logging.getLogger(__name__)

POOL = "postgres_main"

# 允许通过网关访问的账户状态（与 user_engine 登录闸 ``_assert_login_allowed``
# 同集）：禁止 LOCKED/DISABLED/PENDING/DEACTIVATED/PENDING_ERASURE，
# 允许 ACTIVE/INACTIVE/PASSWORD_EXPIRED。
_ACCOUNT_BLOCKED_STATUSES = frozenset(
    {"LOCKED", "DISABLED", "PENDING", "DEACTIVATED", "PENDING_ERASURE"}
)

# 选中租户后写入 claims 的角色名：引擎 ``utils/actors.py`` 的角色闸按字符串比较。
TENANT_ADMIN_ROLE = "tenant_admin"

# 匿名 GraphQL 根字段白名单 — 这些根字段无需 JWT Token（plan §6）。
# ``_is_anonymous_operation`` 按 AST 语义消费本清单——目标操作的全部顶层
# 根字段都在本清单内才放行，任一越权字段同现即拒绝；新增匿名根字段时须
# 同步更新此列表。
ANONYMOUS_OPS: frozenset[str] = frozenset(
    {
        "login",
        "loginWithMfa",
        "refreshToken",
        "checkPasswordStrength",
        "authStatus",
        "me",  # 无 token 时返回 None，不拒绝
    }
)

# 会话回验：``expires_at > NOW()`` 由数据库时钟判定，应用与数据库的时钟偏差不影响结果。
SQL_FIND_SESSION = """
SELECT user_id, expires_at, revoked_at, deleted_at, expires_at > NOW() AS unexpired
FROM tenant_user_session
WHERE id = CAST(:id AS UUID)
"""

SQL_ACTIVE_MEMBERSHIP = """
SELECT 1
FROM tenant_user_tenant m
JOIN tenant_tenant t
    ON t.id = m.tenant_id AND t.deleted_at IS NULL AND t.status = 'ACTIVE'
WHERE m.user_id = CAST(:user_id AS UUID)
  AND m.tenant_id = CAST(:tenant_id AS UUID)
  AND m.status = 'ACTIVE'
"""

# 账户当前持有的平台角色：code 为 platform:super_admin、tenant 列为空、角色状态 ACTIVE、
# 分配的有效期未结束。
SQL_PLATFORM_ROLES = """
SELECT r.id, r.code, r.name, r.tenant_id, r.status
FROM tenant_perm_role r
JOIN tenant_perm_user_role ur ON ur.role_id = r.id
WHERE ur.user_id = CAST(:user_id AS UUID)
  AND (ur.valid_to IS NULL OR ur.valid_to > NOW())
  AND r.code = :code
  AND r.tenant_id IS NULL
  AND r.status = 'ACTIVE'
  AND r.deleted_at IS NULL
"""

# 账户的全部成员关系；``usable`` 为 ACTIVE 成员关系且租户已注册、ACTIVE。
SQL_MEMBERSHIPS = """
SELECT m.tenant_id, m.is_primary,
       (m.status = 'ACTIVE' AND t.id IS NOT NULL) AS usable
FROM tenant_user_tenant m
LEFT JOIN tenant_tenant t
    ON t.id = m.tenant_id AND t.deleted_at IS NULL AND t.status = 'ACTIVE'
WHERE m.user_id = CAST(:user_id AS UUID)
ORDER BY m.is_primary DESC, m.joined_at
"""


def build_proxy_event(
    method: str,
    path: str,
    headers: Mapping[str, Any],
    body: Optional[str] = None,
) -> Dict[str, Any]:
    """构造 ``verify_permission`` 读取的网关代理事件。

    ``headers`` 小写化；``body`` 为请求体文本，匿名判定从中解析 GraphQL 查询。
    """
    return {
        "httpMethod": method,
        "path": path,
        "headers": {str(key).lower(): value for key, value in headers.items()},
        "body": body,
        "requestContext": {"http": {"method": method}},
    }


#: claims 中保存 HMAC 摘要的键。
PROOF_KEY = "proof"


def _claims_text(claims: Dict[str, Any]) -> bytes:
    """计算 proof 的文本：不含 ``proof`` 的 claims，键序固定，分隔符固定。"""
    payload = {key: value for key, value in claims.items() if key != PROOF_KEY}
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _proof_digest(claims: Dict[str, Any], secret: str) -> str:
    return hmac.new(secret.encode("utf-8"), _claims_text(claims), hashlib.sha256).hexdigest()


def stamp_claims(claims: Dict[str, Any], secret: str) -> Dict[str, Any]:
    """返回 ``claims`` 的副本，加上 ``proof``：以 ``secret`` 为键、对 claims 文本
    计算的 HMAC-SHA256 十六进制摘要。

    没有签名密钥的客户端伪造不出 ``proof``，所以 ``verified_claims`` 通过的
    claims 才被当作身份。
    """
    stamped = dict(claims)
    stamped[PROOF_KEY] = _proof_digest(stamped, secret)
    return stamped


def verified_claims(claims: Any, secret: str) -> Optional[Dict[str, Any]]:
    """``proof`` 核验通过时返回不带 ``proof`` 的 claims。

    保存的摘要等于以 ``secret`` 重新计算的摘要（``hmac.compare_digest``）才算
    通过；``claims`` 不是字典、缺少 ``proof`` 或两个摘要不同时返回 ``None``。
    """
    if not isinstance(claims, dict) or not isinstance(claims.get(PROOF_KEY), str):
        return None
    if not hmac.compare_digest(claims[PROOF_KEY], _proof_digest(claims, secret)):
        return None
    return {key: value for key, value in claims.items() if key != PROOF_KEY}


def _as_uuid(raw: Any) -> Optional[str]:
    """UUID 规范化：UUID 字符串 → 规范形式；非法值 → None。"""
    try:
        return str(uuid.UUID(str(raw)))
    except (ValueError, TypeError, AttributeError):
        return None


def load_platform_roles(user_id: str) -> List[Dict[str, Any]]:
    """账户当前持有的平台角色行（``id``、``code``、``name``、``tenant_id``、``status``）。

    一条 SQL：角色 code 为 ``platform:super_admin``、tenant 列为空、角色状态 ACTIVE、
    分配的有效期未结束。每次调用读库，不使用缓存。
    """
    with ConnectionPoolManager().connection(POOL) as conn:
        rows = (
            conn.execute(
                text(SQL_PLATFORM_ROLES),
                {"user_id": user_id, "code": PLATFORM_SUPER_ADMIN_CODE},
            )
            .mappings()
            .all()
        )
    return [dict(row) for row in rows]


class IdentityAuthorizer:
    """网关级令牌校验器：每次请求读库核验账户、会话、平台角色与所选租户。"""

    def __init__(self, logger: logging.Logger, **setting: Any) -> None:
        """每次请求由网关桥重新构造，``setting`` 含 ``jwt_secret``/``jwt_config``。

        Args:
            logger: 网关的 logger 实例。
            **setting: 网关注入的配置字典。
        """
        self.logger = logger
        self.setting = setting

    # ------------------------------------------------------------------
    # 公共接口 — 与 silvaengine_authorizer.Authorizer.verify_permission 签名一致
    # ------------------------------------------------------------------

    def verify_permission(self, event: Dict[str, Any], context: Any) -> Dict[str, Any]:
        """网关级令牌校验。

        流程：
        1. 提取 ``Authorization: Bearer <token>`` header。
        2. 有 token → 验证 JWT → 回验账户与会话 → 加载平台角色 → 选择租户
           → 注入 authorizer claims → 返回 event。
        3. 无 token → 解析 GraphQL body 定位目标操作 → 收集全部顶层
           根字段（AST 语义）→ 全部在匿名白名单才放行，否则拒绝。
        """
        try:
            token = self._extract_bearer_token(event)

            if token:
                return self._verify_authenticated_request(event, token)

            # 无 token — 检查是否为匿名操作
            if self._is_anonymous_operation(event):
                self.logger.debug("Anonymous operation allowed (no token)")
                return event

            # 无 token 且非匿名操作 — 认证失败（401）
            raise AuthenticationError("Authentication required")

        except AuthenticationError:
            raise
        except PermissionError:
            # 授权失败（403）— 保留原样
            raise
        except Exception as e:
            self.logger.warning("verify_permission error: %s", e, exc_info=True)
            # 未知异常视为认证失败（401），而非授权失败（403）
            raise AuthenticationError(f"Authentication failed: {e}") from e

    # ------------------------------------------------------------------
    # 内部方法
    # ------------------------------------------------------------------

    @staticmethod
    def _extract_bearer_token(event: Dict[str, Any]) -> Optional[str]:
        """从 ``Authorization`` header 提取 Bearer token。"""
        headers = event.get("headers") or {}
        for key, value in headers.items():
            if str(key).strip().lower() == "authorization":
                token = str(value or "").strip()
                lower = token.lower()
                if lower == "bearer":
                    return None  # "Bearer" 后无 token
                if lower.startswith("bearer "):
                    return token[7:].strip() or None
                return token if token else None
        return None

    def _verify_authenticated_request(
        self, event: Dict[str, Any], token: str
    ) -> Dict[str, Any]:
        """验证 JWT Token，回验账户与会话，选择租户并注入 claims。

        Args:
            event: 网关代理事件字典。
            token: JWT access token 字符串。

        Returns:
            修改后的 event，``requestContext.authorizer`` 包含 plan §7 step 7
            的 claims 及其 ``proof``。

        Raises:
            AuthenticationError: token 无效、过期或无会话 id；账户不存在、
                已删除或状态受限；会话不存在、已删除、已过期或已撤销。
            PermissionError: ``Part-Id`` 非 UUID，或账户不能进入所选租户。
        """
        # 1. 验证 JWT
        settings = self._jwt_settings()
        claims = self._verify_jwt(token, settings)

        user_id = str(claims.get("sub", "")).strip()
        if not user_id:
            raise AuthenticationError("Invalid token subject")

        # 2. 账户回验（fail-closed）：不存在、已删除、状态受限一律拒绝
        account = self._load_account(user_id)
        if account is None:
            raise AuthenticationError("Account not found")
        status = str(account.get("status") or "")
        if status in _ACCOUNT_BLOCKED_STATUSES:
            raise AuthenticationError(f"Account status does not permit access ({status})")

        # 3. 会话回验：令牌 ``sid`` 指向的会话必须存在且未结束
        session_id = claims["sid"]
        self._check_session(session_id)

        # 4. 平台角色：持有 platform:super_admin 的有效分配即为平台管理员
        is_admin = bool(load_platform_roles(user_id))

        # 5. 选择租户
        tenant_id = self._selected_tenant_id(event, user_id, is_admin)

        # 6. 注入 authorizer context
        request_context = event.get("requestContext") or {}
        authorizer = request_context.get("authorizer") or {}
        authorizer["user_id"] = user_id
        authorizer["sub"] = user_id
        authorizer["is_admin"] = is_admin
        if tenant_id is None:
            authorizer.pop("tenant_id", None)
        else:
            authorizer["tenant_id"] = tenant_id
        authorizer["roles"] = [TENANT_ADMIN_ROLE] if tenant_id else []
        authorizer["session_id"] = session_id
        authorizer["username"] = str(account.get("username") or "")

        request_context["authorizer"] = stamp_claims(authorizer, settings["secret"])
        event["requestContext"] = request_context

        self.logger.debug(
            "verify_permission: user_id=%s, is_admin=%s, tenant_id=%s",
            user_id,
            is_admin,
            tenant_id,
        )
        return event

    def _jwt_settings(self) -> Dict[str, Any]:
        """解码令牌用的签名密钥与 ``jwt_config``（algorithm/issuer/audience）。

        优先取 ``self.setting``（网关注入）；缺项由已初始化的 ``Config`` 补齐，
        ``Config.initialize(logger, **setting)`` 解析的是同一份 setting 的默认值
        （plan §9：issuer/audience 的默认值与参考项目不同，参考项目签发的令牌在此不被接受）。
        """
        Config.initialize(self.logger, **self.setting)
        config = self.setting.get("jwt_config")
        config = config if isinstance(config, dict) else {}
        secret = self.setting.get("jwt_secret") or Config.settings.get("jwt_secret")
        return {
            "secret": secret,
            "algorithm": config.get("algorithm", Config.JWT_ALGORITHM),
            "issuer": config.get("issuer", Config.JWT_ISSUER),
            "audience": config.get("audience", Config.JWT_AUDIENCE),
        }

    def _verify_jwt(self, token: str, settings: Dict[str, Any]) -> Dict[str, Any]:
        """验证 JWT access token（内联验证）。

        ``jwt.decode`` 按 ``jwt_config`` 的 algorithm/issuer/audience 验证并拒绝
        过期令牌；随后要求 ``type = access`` 与会话 id ``sid``（plan §7 step 2）。
        """
        if not settings["secret"]:
            raise AuthenticationError("JWT secret not configured")

        import jwt

        try:
            claims = jwt.decode(
                token,
                settings["secret"],
                algorithms=[settings["algorithm"]],
                issuer=settings["issuer"],
                audience=settings["audience"],
            )
        except jwt.ExpiredSignatureError:
            raise AuthenticationError("Token expired")
        except jwt.InvalidTokenError as e:
            raise AuthenticationError(f"Invalid token: {e}")

        if claims.get("type") != "access":
            raise AuthenticationError("Token is not an access token")
        session_id = _as_uuid(claims.get("sid"))
        if session_id is None:
            raise AuthenticationError("Token carries no session id")
        claims["sid"] = session_id
        return claims

    @staticmethod
    def _load_account(user_id: str) -> Optional[Dict[str, Any]]:
        """按 token ``sub`` 回验账户（tenant_user）：名称与状态。

        fail-closed：账户不存在/已删除/``sub`` 非 UUID → None（调用方拒绝）；
        查询异常向上抛出（认证失败 401）。
        """
        if _as_uuid(user_id) is None:
            return None
        return UserRepository.find_by_id(user_id)

    @staticmethod
    def _check_session(session_id: str) -> None:
        """按 token ``sid`` 回验会话（tenant_user_session）。"""
        with ConnectionPoolManager().connection(POOL) as conn:
            row = (
                conn.execute(text(SQL_FIND_SESSION), {"id": session_id})
                .mappings()
                .first()
            )
        if row is None:
            raise AuthenticationError("Session not found")
        if row.get("deleted_at") is not None:
            raise AuthenticationError("Session deleted")
        if row.get("revoked_at") is not None:
            raise AuthenticationError("Session revoked")
        if not row.get("unexpired"):
            raise AuthenticationError("Session expired")

    def _selected_tenant_id(
        self, event: Dict[str, Any], user_id: str, is_admin: bool
    ) -> Optional[str]:
        """选择本次请求的租户（plan §7 step 6）。

        ``Part-Id`` 头必须是 UUID。平台管理员可发任意 UUID，包括尚未注册的租户
        （``registerTenant`` 在该分区运行）；其余账户必须持有该租户的 ACTIVE
        成员关系，且租户已注册、ACTIVE。无头时取账户的主成员关系；无主成员
        关系且恰有一个可用成员关系时取之。

        Returns:
            所选租户 UUID；平台管理员无头且无可用成员关系时为 None（平台级）。

        Raises:
            PermissionError: ``Part-Id`` 非 UUID；或无平台角色且无可用成员关系；
                非平台管理员发送的 ``Part-Id`` 不是其 ACTIVE 成员关系的租户。
        """
        raw = ""
        for key, value in (event.get("headers") or {}).items():
            if str(key).strip().lower() in ("part-id", "part_id"):
                raw = str(value or "").strip()
                break

        if raw:
            tenant_id = _as_uuid(raw)
            if tenant_id is None:
                raise PermissionError("Part-Id header must be a tenant UUID")
            if not is_admin and not self._holds_active_membership(user_id, tenant_id):
                raise PermissionError("Caller may not enter this tenant")
            return tenant_id

        memberships = self._load_memberships(user_id)
        usable = [m for m in memberships if m.get("usable")]
        primary = next((m for m in memberships if m.get("is_primary")), None)
        if primary is not None:
            tenant_id = _as_uuid(primary.get("tenant_id")) if primary.get("usable") else None
        elif len(usable) == 1:
            tenant_id = _as_uuid(usable[0].get("tenant_id"))
        else:
            tenant_id = None
        if tenant_id is None and not is_admin:
            raise PermissionError("Caller holds no usable tenant membership")
        return tenant_id

    @staticmethod
    def _holds_active_membership(user_id: str, tenant_id: str) -> bool:
        """账户是否持有 ``tenant_id`` 的 ACTIVE 成员关系，且租户已注册、ACTIVE。"""
        with ConnectionPoolManager().connection(POOL) as conn:
            row = (
                conn.execute(
                    text(SQL_ACTIVE_MEMBERSHIP),
                    {"user_id": user_id, "tenant_id": tenant_id},
                )
                .mappings()
                .first()
            )
        return row is not None

    @staticmethod
    def _load_memberships(user_id: str) -> List[Dict[str, Any]]:
        """账户的全部成员关系（主成员关系在前），每行带 ``usable`` 标记。"""
        with ConnectionPoolManager().connection(POOL) as conn:
            rows = (
                conn.execute(text(SQL_MEMBERSHIPS), {"user_id": user_id})
                .mappings()
                .all()
            )
        return [dict(r) for r in rows]

    @staticmethod
    def _is_anonymous_operation(event: Dict[str, Any]) -> bool:
        r"""检查请求是否为匿名操作（H5：AST 语义放行，防字符串绕过）。

        用 graphql-core 解析 GraphQL 文档，按 AST 语义判定：

        1. 按 ``operationName`` 定位目标操作；无 ``operationName``
           且文档含多个操作 → 拒绝（无法确定执行目标）。
        2. 收集目标操作全部顶层根字段名（剥离别名）。
        3. 仅当全部根字段都在 ``ANONYMOUS_OPS`` 白名单内才放行；
           白名单字段与越权字段同现（混合文档）→ 拒绝。

        fail-closed（一律拒绝）：graphql-core 导入失败、文档不可解析、
        文档无操作定义、``operationName`` 无唯一匹配、文档混入匿名
        （未命名）操作、顶层含片段展开/内联片段（无法静态穷举根
        字段）。

        旧实现的 ``\b{op}\s*[({]`` 字符串匹配可被别名、附加字段、
        多操作文档、参数/注释中的字面量等绕过，已废弃。
        """
        body = event.get("body")

        if not body:
            return False

        # 解析 JSON body 提取 query 字符串与 operationName
        query = ""
        operation_name: Optional[str] = None
        if isinstance(body, dict):
            query = str(body.get("query", ""))
            operation_name = (
                str(body.get("operationName") or "").strip() or None
            )
        elif isinstance(body, str):
            try:
                body_json = json.loads(body)
                query = str(body_json.get("query", ""))
                operation_name = (
                    str(body_json.get("operationName") or "").strip()
                    or None
                )
            except (json.JSONDecodeError, ValueError):
                # 非 JSON，可能是裸 GraphQL query（无 operationName）
                query = body

        if not query or not str(query).strip():
            return False

        # graphql-core 不可用 → fail-closed 拒绝（白名单形同虚设，
        # 不能退化为字符串匹配放行）
        try:
            from graphql.language import (
                FieldNode,
                OperationDefinitionNode,
                parse,
            )
        except ImportError:
            return False

        # 文档不可解析（语法错误）→ fail-closed 拒绝
        try:
            document = parse(query)
        except Exception:
            return False

        operations = [
            definition
            for definition in document.definitions
            if isinstance(definition, OperationDefinitionNode)
        ]
        if not operations:
            return False

        # 定位目标操作（H5 fail-closed）
        target: Optional[OperationDefinitionNode] = None
        if operation_name:
            # 有 operationName：精确匹配目标操作；混入未命名操作
            # （规范非法形态）或同名多操作 → 拒绝
            if any(op.name is None for op in operations):
                return False
            matches = [
                op
                for op in operations
                if op.name is not None and op.name.value == operation_name
            ]
            if len(matches) != 1:
                return False
            target = matches[0]
        else:
            # 无 operationName：仅接受单操作文档（多操作无法确定
            # 执行目标，任一匿名即放行的旧语义已废弃）
            if len(operations) != 1:
                return False
            target = operations[0]

        # 收集目标操作全部顶层根字段名（剥离别名：FieldNode.name
        # 恒为真实字段名，alias 不参与白名单判定）；顶层片段展开/
        # 内联片段无法静态穷举根字段 → fail-closed 拒绝
        root_fields: List[str] = []
        for selection in target.selection_set.selections:
            if not isinstance(selection, FieldNode):
                return False
            root_fields.append(selection.name.value)

        if not root_fields:
            return False

        # 仅当全部根字段都在匿名白名单内才放行（混合文档拒绝）
        return all(field in ANONYMOUS_OPS for field in root_fields)
