# -*- coding: utf-8 -*-
"""用户安全工具模块 — Argon2id 密码哈希 + TOTP MFA + JWT 签发（PRD-08 §6.6 BR-08-005）。

提供：
  - ``hash_password`` / ``verify_password`` — Argon2id 哈希与验证（含随机盐值）
  - ``generate_totp_secret`` / ``verify_totp_code`` — TOTP MFA
    （otpauth URI 由 mutations 层 ``EnableMfa`` 用 ``TOTP_ISSUER`` 内联构建）
  - ``issue_access_token`` — access token JWT 签发（refresh token 由会话层
    ``UserSessionRepository`` 以 opaque UUID 签发、SHA-256 落库，非 JWT；
    JWT 验证由 ``IdentityAuthorizer`` 承担）

Argon2id 哈希为自描述格式（``$argon2id$v=19$m=...$<salt>$<hash>``），
盐值内嵌于哈希字符串中，无需单独存储。

向后兼容：``verify_password`` 检测到非 Argon2 格式时，
回退到 SHA-256 旧逻辑验证，验证成功后应调用方重新哈希为新格式。
"""

from __future__ import annotations

import hashlib
import logging
from typing import Any, Dict, Optional

import pyotp

logger = logging.getLogger(__name__)

# Argon2id 参数（OWASP 推荐基线：m=64MB, t=3, p=4）
_ARGON2_TIME_COST = 3
_ARGON2_MEMORY_COST = 65536  # 64 MiB
_ARGON2_PARALLELISM = 4
_ARGON2_HASH_LEN = 32

# TOTP 配置
_TOTP_DIGITS = 6
_TOTP_INTERVAL = 30
# HC-4: otpauth URI issuer（品牌标识，qr_url 两处引用的单一事实源）
TOTP_ISSUER = "Website Management"

# HC-8: 密码强度检查的特殊字符集（与原内联字面量严格一致，行为不变；
# 密码策略三套并存的统一属 DEC-21，暂缓）
PASSWORD_SPECIAL_CHARS = "!@#$%^&*()_+-=[]{}|;':\",./<>?"


def _get_hasher():
    """惰性加载 PasswordHasher，避免在未安装 argon2-cffi 时 import 失败。"""
    from argon2 import PasswordHasher
    from argon2.exceptions import InvalidHashError, VerifyMismatchError

    return (
        PasswordHasher(
            time_cost=_ARGON2_TIME_COST,
            memory_cost=_ARGON2_MEMORY_COST,
            parallelism=_ARGON2_PARALLELISM,
            hash_len=_ARGON2_HASH_LEN,
        ),
        VerifyMismatchError,
        InvalidHashError,
    )


def hash_password(password: str) -> str:
    """使用 Argon2id 哈希密码（含随机盐值）。

    返回自描述格式的哈希字符串，可直接存入 ``password_hash`` 列。
    """
    hasher, _, _ = _get_hasher()
    return hasher.hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    """验证密码是否匹配哈希值。

    支持 Argon2id 格式和旧版 SHA-256 格式（向后兼容）。
    旧 SHA-256 哈希验证成功时返回 True，调用方应在登录后重新哈希为新格式。
    """
    if not password_hash:
        return False

    # Argon2id 哈希（$argon2id$ 前缀）
    if password_hash.startswith("$argon2"):
        hasher, VerifyMismatchError, InvalidHashError = _get_hasher()
        try:
            return hasher.verify(password_hash, password)
        except VerifyMismatchError:
            return False
        except InvalidHashError:
            logger.warning("Invalid Argon2 hash format, falling back to SHA-256.")
            pass

    # 旧版 SHA-256 回退（向后兼容）
    return hashlib.sha256(password.encode("utf-8")).hexdigest() == password_hash


# ---------------------------------------------------------------------------
# TOTP MFA 工具（PRD-08 §6.8）
# ---------------------------------------------------------------------------


def generate_totp_secret() -> str:
    """生成 TOTP 密钥（Base32 编码）。"""
    return pyotp.random_base32()


def verify_totp_code(secret: str, code: str, valid_window: int = 1) -> bool:
    """验证 TOTP 验证码。

    Args:
        secret: Base32 编码的 TOTP 密钥
        code: 用户输入的 6 位验证码
        valid_window: 允许的时间窗口偏移（±N 个 30s 周期），默认 1

    Returns:
        True 表示验证通过
    """
    if not secret or not code:
        return False
    totp = pyotp.TOTP(secret, digits=_TOTP_DIGITS, interval=_TOTP_INTERVAL)
    return totp.verify(code, valid_window=valid_window)


# ---------------------------------------------------------------------------
# JWT 签发与验证（与 perm_engine 共享同一密钥）
# ---------------------------------------------------------------------------


def _get_jwt_secret() -> str:
    """从 Config.settings 读取 JWT 签名密钥。"""
    from ..handlers.config import Config

    secret = Config.settings.get("jwt_secret", "")
    if not secret:
        raise RuntimeError(
            "jwt_secret not configured in se-configdata. "
            "Set JWT_SECRET environment variable and redeploy."
        )
    return secret


def _get_jwt_config() -> Dict[str, Any]:
    """读取 Config 解析后的 JWT 配置。"""
    from ..handlers.config import Config

    return {
        "algorithm": Config.JWT_ALGORITHM,
        "access_ttl_minutes": Config.JWT_ACCESS_TOKEN_TTL_MINUTES,
        "issuer": Config.JWT_ISSUER,
        "audience": Config.JWT_AUDIENCE,
    }


def issue_access_token(
    user_id: str,
    username: str,
    session_id: Optional[str] = None,
    extra_claims: Optional[Dict[str, Any]] = None,
) -> str:
    """Issue an access token.

    The payload always holds ``sub``, ``username``, ``jti``, ``type``,
    ``iat``, ``exp``, ``iss`` and ``aud``. It holds ``sid`` when a session id
    is given. It never names a tenant, because the tenant is chosen on each
    request.
    """
    import uuid

    import jwt
    import pendulum

    cfg = _get_jwt_config()
    now = pendulum.now("UTC")
    exp = now.add(minutes=cfg["access_ttl_minutes"])

    payload: Dict[str, Any] = {
        "sub": user_id,
        "username": username,
        "jti": uuid.uuid4().hex,
        "type": "access",
        "iat": int(now.timestamp()),
        "exp": int(exp.timestamp()),
        "iss": cfg["issuer"],
        "aud": cfg["audience"],
    }
    if session_id:
        payload["sid"] = session_id
    if extra_claims:
        payload.update(extra_claims)

    return jwt.encode(payload, _get_jwt_secret(), algorithm=cfg["algorithm"])


