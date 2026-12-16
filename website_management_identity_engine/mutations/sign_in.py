# -*- coding: utf-8 -*-
"""Sign-in, MFA and session mutations.

``Login`` accepts email + password and either issues a token pair (when
no MFA is enrolled) or returns ``requiresMfa`` with a one-time
``mfaSessionToken`` (when at least one enabled TOTP factor exists).
``loginWithMfa`` consumes that token and a TOTP code (or a recovery
code) to issue the pair. ``refreshToken`` rotates the pair atomically.
``logout``/``logoutAll`` revoke the caller's sessions; ``forceLogout``
revokes another account's sessions under plan §6's admin gate.
``enableMfa``/``verifyMfa``/``disableMfa`` manage TOTP factors.

The four sign-in failure cases (unknown email, wrong password, disabled
account, locked account) all raise the same ``AuthLoginFailedError``
per plan §8 and evidence row I-AUTH-01; only the MFA-wrong-code and
invalid-MFA-session paths carry their own message.
"""
from __future__ import annotations

import hashlib
import json
import logging
import secrets
import string
from typing import Any, Dict, List, Optional

import graphene
import pendulum
from silvaengine_connections import ConnectionPoolManager
from silvaengine_utility.auth import require_operator_id
from silvaengine_utility.idempotency import idempotent_mutation
from sqlalchemy import text

from ..authorizer import load_platform_roles
from ..handlers.config import Config
from ..models.exceptions import (
    AuthLoginFailedError,
    AuthMfaFactorNotBelongError,
    AuthMfaLockedError,
    AuthMfaNotFoundError,
    AuthPasswordMismatchError,
    AuthRefreshTokenInvalidError,
    AuthRefreshTokenRevokedError,
    AuthSessionNotFoundError,
    UserAccessDeniedError,
    UserNotFoundError,
    generate_uuid,
)
from ..models.login_attempt import LoginAttemptRepository
from ..models.mfa import MfaFactorRepository
from ..models.mfa_fail_guard import MfaFailGuard
from ..models.mfa_session import MfaSessionRepository, _build_key
from ..models.redis_client import _get_redis_client
from ..models.session import UserSessionRepository
from ..models.user import UserRepository
from ..types.auth import (
    AuthLoginInput,
    AuthLoginResultType,
    AuthMfaInput,
    AuthRefreshInput,
    MfaDisableInput,
    MfaEnableInput,
    MfaEnrollmentType,
    MfaVerifyInput,
)
from ..utils import access
from ..utils.access import (
    _get_ip_address,
    _get_user_agent,
    _write_audit_log,
    is_platform_admin,
    is_tenant_admin,
)
from ..utils.security import (
    generate_totp_secret,
    issue_access_token,
    verify_password,
    verify_totp_code,
)

logger = logging.getLogger(__name__)

_MSG_MFA_CODE_INCORRECT = "MFA 验证码不正确。"
_MSG_MFA_SESSION_TOKEN_INVALID = "MFA 会话令牌无效或已过期，请重新登录。"

# One-time recovery codes are generated and revealed here; the factor row
# keeps only their SHA-256 hex digests.
_RECOVERY_CODE_ALPHABET = string.ascii_letters + string.digits
_RECOVERY_CODE_LENGTH = 10
_RECOVERY_CODE_COUNT = 8


def _generate_recovery_codes() -> List[str]:
    return [
        "".join(secrets.choice(_RECOVERY_CODE_ALPHABET) for _ in range(_RECOVERY_CODE_LENGTH))
        for _ in range(_RECOVERY_CODE_COUNT)
    ]


def _hash_recovery_code(code: str) -> str:
    return hashlib.sha256(code.encode("utf-8")).hexdigest()


def _match_and_consume_recovery_code(factor: Dict[str, Any], code: str) -> bool:
    """Consume ``code`` from ``factor['backup_codes']`` when it matches.

    ``backup_codes`` is a JSONB array of digests; on a match the digest is
    removed and the row updated so the code cannot be used twice.
    """
    raw = factor.get("backup_codes")
    if isinstance(raw, str):
        try:
            hashes = json.loads(raw)
        except (TypeError, ValueError):
            return False
    elif isinstance(raw, list):
        hashes = raw
    else:
        return False

    digest = _hash_recovery_code(code)
    if digest not in hashes:
        return False
    MfaFactorRepository.update(
        str(factor["id"]),
        {"backup_codes": json.dumps([h for h in hashes if h != digest])},
    )
    return True


def _enabled_factors(user_id: str) -> List[Dict[str, Any]]:
    return [
        f for f in MfaFactorRepository.find_by_user(user_id) if f.get("enabled")
    ]


# ---------------------------------------------------------------------------
# Status guard — the four sign-in failure cases collapse to one error
# ---------------------------------------------------------------------------


def _assert_login_allowed(user: Dict[str, Any]) -> None:
    """Re-check the account before a session is issued.

    ``Login`` checked the status before the password, but the account can
    be disabled or locked between the password check and the session
    create. Blocked statuses raise the same uniform ``AuthLoginFailedError``
    so the response never becomes a status oracle.
    """
    status = user.get("status")
    if status in (
        "LOCKED",
        "DISABLED",
        "PENDING",
        "DEACTIVATED",
        "PENDING_ERASURE",
    ):
        raise AuthLoginFailedError()


# ---------------------------------------------------------------------------
# Direct secret rotation helper (kept for parity with the reference)
# ---------------------------------------------------------------------------


def _update_mfa_secret(mfa_id: str, secret: str) -> None:
    """Write ``secret`` straight to ``tenant_user_mfa``.

    Bypasses the field whitelist of ``MfaFactorRepository.update``; kept
    for out-of-band secret rotation, which no in-tree operation invokes
    today.
    """
    now = pendulum.now("UTC")
    sql = """
    UPDATE tenant_user_mfa SET
        secret = :secret,
        updated_at = :updated_at
    WHERE id = :id AND deleted_at IS NULL
    """
    with ConnectionPoolManager().connection(MfaFactorRepository.POOL) as conn:
        conn.execute(text(sql), {"id": mfa_id, "secret": secret, "updated_at": now})


# ---------------------------------------------------------------------------
# Login
# ---------------------------------------------------------------------------


class Login(graphene.Mutation):
    """Email + password sign-in; issues a token pair unless MFA is pending."""

    class Arguments:
        input = graphene.Argument(AuthLoginInput, required=True)

    Output = AuthLoginResultType

    @staticmethod
    def mutate(root: Any, info: Any, input: AuthLoginInput, **kwargs: Any) -> Dict[str, Any]:
        ip = _get_ip_address(info)
        ua = _get_user_agent(info)

        user_id = UserRepository.find_by_email(input.email)
        if not user_id:
            LoginAttemptRepository.create(
                {
                    "account": input.email,
                    "status": "FAILED_NO_USER",
                    "ip_address": ip,
                    "user_agent": ua,
                    "fail_count": 1,
                }
            )
            raise AuthLoginFailedError()

        user = UserRepository.find_by_id(user_id)
        if not user:
            raise AuthLoginFailedError()

        _assert_login_allowed(user)

        if not verify_password(input.password, user.get("password_hash", "")):
            LoginAttemptRepository.create(
                {
                    "user_id": user_id,
                    "account": input.email,
                    "status": "FAILED_INVALID_PASSWORD",
                    "ip_address": ip,
                    "user_agent": ua,
                    "fail_count": 1,
                }
            )
            # Auto-lock: ``DEFAULT_LOGIN_MAX_FAILED_ATTEMPTS`` wrong attempts
            # within ``DEFAULT_LOGIN_LOCKOUT_MINUTES`` flips the account to
            # LOCKED. The response stays the uniform ``AuthLoginFailedError``
            # so a caller cannot distinguish a wrong password from a lock.
            try:
                since = pendulum.now("UTC").subtract(
                    minutes=Config.DEFAULT_LOGIN_LOCKOUT_MINUTES
                )
                recent = LoginAttemptRepository.count_recent_failures(
                    input.email, since=since
                )
                if recent >= Config.DEFAULT_LOGIN_MAX_FAILED_ATTEMPTS:
                    UserRepository.update_status(user_id, "LOCKED", user_id)
                    _write_audit_log(
                        info,
                        str(user_id),
                        "Update",
                        "User",
                        str(user_id),
                        f"用户 {input.email} 因连续登录失败 {recent} 次被自动锁定",
                    )
            except Exception:
                logger.warning("[login] 自动锁定检查失败 user_id=%s", user_id, exc_info=True)
            raise AuthLoginFailedError()

        LoginAttemptRepository.create(
            {
                "user_id": user_id,
                "account": input.email,
                "status": "SUCCESS",
                "ip_address": ip,
                "user_agent": ua,
                "fail_count": 0,
            }
        )
        UserRepository.update_last_login(user_id)

        enabled = _enabled_factors(user_id)
        if enabled:
            mfa_token = generate_uuid()
            MfaSessionRepository.store_token(str(user_id), mfa_token)
            return {
                "requires_mfa": True,
                "mfa_type": "TOTP",
                "mfa_session_token": mfa_token,
                "mfa_factors": [
                    {"id": str(f["id"]), "type": f["type"], "enabled": bool(f["enabled"])}
                    for f in enabled
                ],
                "auth_token": None,
                "refresh_token": None,
                "expires_in": Config.JWT_ACCESS_TOKEN_TTL_MINUTES * 60,
                "user": user,
            }

        return _issue_session_result(info, user)


# ---------------------------------------------------------------------------
# LoginWithMfa
# ---------------------------------------------------------------------------


class LoginWithMfa(graphene.Mutation):
    """Complete a pending sign-in with the TOTP code or a recovery code."""

    class Arguments:
        input = graphene.Argument(AuthMfaInput, required=True)

    Output = AuthLoginResultType

    @staticmethod
    def mutate(root: Any, info: Any, input: AuthMfaInput, **kwargs: Any) -> Dict[str, Any]:
        ip = _get_ip_address(info)
        ua = _get_user_agent(info)

        # The session token alone identifies the account (the key holds
        # user_id as its value). Peek, do not consume, so a wrong code
        # leaves the token usable.
        user_id = _peek_mfa_session_user(input.session_token)
        if not user_id:
            raise AuthLoginFailedError(message=_MSG_MFA_SESSION_TOKEN_INVALID)

        factors = _enabled_factors(user_id)
        if not factors:
            raise AuthLoginFailedError(message=_MSG_MFA_CODE_INCORRECT)

        if MfaFailGuard.is_locked(user_id):
            raise AuthMfaLockedError()

        matched = False
        for factor in factors:
            if verify_totp_code(factor.get("secret", ""), input.code):
                matched = True
                MfaFactorRepository.update(
                    str(factor["id"]), {"last_used_at": pendulum.now("UTC")}
                )
                break
        if not matched:
            for factor in factors:
                if _match_and_consume_recovery_code(factor, input.code):
                    matched = True
                    break
        if not matched:
            # Record the failure before raising; the guard locks the
            # account once the threshold is reached.
            MfaFailGuard.record_failure(user_id)
            raise AuthLoginFailedError(message=_MSG_MFA_CODE_INCORRECT)
        MfaFailGuard.clear_failures(user_id)

        # Atomic one-time consume. A token peeked above but consumed by a
        # concurrent request between the peek and here fails here.
        if not MfaSessionRepository.verify_and_consume(user_id, input.session_token):
            raise AuthLoginFailedError(message=_MSG_MFA_SESSION_TOKEN_INVALID)

        user = UserRepository.find_by_id(user_id)
        if not user:
            raise AuthLoginFailedError(message=_MSG_MFA_SESSION_TOKEN_INVALID)
        _assert_login_allowed(user)

        session = UserSessionRepository.create(
            {
                "user_id": user_id,
                "ip_address": ip,
                "user_agent": ua,
                "expires_at": pendulum.now("UTC").add(
                    days=Config.JWT_REFRESH_TOKEN_TTL_DAYS
                ),
            }
        )
        return _session_result(user, session)


def _peek_mfa_session_user(token: str) -> Optional[str]:
    """User id bound to the MFA session token, without consuming it."""
    return _get_redis_client().get(_build_key(token))


# ---------------------------------------------------------------------------
# RefreshToken
# ---------------------------------------------------------------------------


class RefreshToken(graphene.Mutation):
    """Rotate the refresh token and issue a fresh access token."""

    class Arguments:
        input = graphene.Argument(AuthRefreshInput, required=True)

    Output = AuthLoginResultType

    @staticmethod
    def mutate(root: Any, info: Any, input: AuthRefreshInput, **kwargs: Any) -> Dict[str, Any]:
        refresh_token = input.refresh_token

        session = UserSessionRepository.find_by_refresh_token(refresh_token)
        if not session:
            raise AuthRefreshTokenInvalidError()

        user_id = str(session.get("user_id"))
        user = UserRepository.find_by_id(user_id)
        if not user:
            raise AuthRefreshTokenInvalidError()

        status = user.get("status")
        if status in ("LOCKED", "DISABLED", "DEACTIVATED", "PENDING_ERASURE"):
            raise AuthRefreshTokenRevokedError()

        # Atomic consume: rowcount 1 means this caller rotated the pair;
        # rowcount 0 means a concurrent caller already consumed the same
        # token (replay). The session family is revoked as a defense
        # against a replaying client.
        if not UserSessionRepository.revoke_by_refresh_token(refresh_token):
            UserSessionRepository.revoke_all_by_user(user_id)
            raise AuthRefreshTokenRevokedError()

        session = UserSessionRepository.create(
            {
                "user_id": user_id,
                "ip_address": session.get("ip_address"),
                "user_agent": session.get("user_agent"),
                "expires_at": pendulum.now("UTC").add(
                    days=Config.JWT_REFRESH_TOKEN_TTL_DAYS
                ),
            }
        )
        return _session_result(user, session)


# ---------------------------------------------------------------------------
# Session issuance helpers
# ---------------------------------------------------------------------------


def _session_result(user: Dict[str, Any], session: Dict[str, Any]) -> Dict[str, Any]:
    """Shape the response around a freshly created session row."""
    auth_token = issue_access_token(
        user_id=str(user.get("id")),
        username=str(user.get("username") or ""),
        session_id=str(session["id"]),
    )
    return {
        "requires_mfa": False,
        "mfa_session_token": None,
        "mfa_type": None,
        "mfa_factors": [],
        "auth_token": auth_token,
        "refresh_token": session.get("refresh_token"),
        "expires_in": Config.JWT_ACCESS_TOKEN_TTL_MINUTES * 60,
        "user": user,
    }


def _issue_session_result(info: Any, user: Dict[str, Any]) -> Dict[str, Any]:
    """Create a session row for ``user`` and shape the response."""
    session = UserSessionRepository.create(
        {
            "user_id": str(user.get("id")),
            "ip_address": _get_ip_address(info),
            "user_agent": _get_user_agent(info),
            "expires_at": pendulum.now("UTC").add(
                days=Config.JWT_REFRESH_TOKEN_TTL_DAYS
            ),
        }
    )
    return _session_result(user, session)


# ---------------------------------------------------------------------------
# Logout / LogoutAll / ForceLogout
# ---------------------------------------------------------------------------


class Logout(graphene.Mutation):
    Output = graphene.Boolean
    """Revoke one session of the caller (default: the token's own session)."""

    class Arguments:
        session_id = graphene.ID()
        idempotency_key = graphene.ID(required=True)

    Output = graphene.Boolean

    @staticmethod
    @idempotent_mutation("Logout")
    def mutate(root: Any, info: Any, session_id: Optional[str] = None,
               idempotency_key: Optional[str] = None, **kwargs: Any) -> bool:
        caller_id = str(require_operator_id(info, "Logout"))
        target = session_id or (info.context or {}).get("session_id")
        if not target:
            raise AuthSessionNotFoundError(session_id=session_id or "current")

        session = UserSessionRepository.find_by_id(target)
        if not session or str(session.get("user_id")) != caller_id:
            # Unknown and foreign ids answer the same error so the
            # response reveals nothing about other accounts.
            raise AuthSessionNotFoundError(session_id=target)

        UserSessionRepository.revoke(target)
        return True


class LogoutAll(graphene.Mutation):
    Output = graphene.Boolean
    """Revoke every active session of the caller."""

    class Arguments:
        idempotency_key = graphene.ID(required=True)

    Output = graphene.Boolean

    @staticmethod
    @idempotent_mutation("LogoutAll")
    def mutate(root: Any, info: Any, idempotency_key: Optional[str] = None,
               **kwargs: Any) -> bool:
        caller_id = str(require_operator_id(info, "LogoutAll"))
        count = UserSessionRepository.revoke_all_by_user(caller_id)
        _write_audit_log(
            info,
            caller_id,
            "Delete",
            "Session",
            caller_id,
            f"用户 {caller_id} 退出所有会话（撤销 {count} 个）",
        )
        return True


class ForceLogout(graphene.Mutation):
    Output = graphene.Boolean
    """Administrator revokes every session of a target account.

    Plan §6: a platform admin may target any account; a tenant admin may
    only target an account that is an ACTIVE member of the selected
    tenant and holds no platform role.
    """

    class Arguments:
        id = graphene.ID(required=True)
        idempotency_key = graphene.ID(required=True)

    Output = graphene.Boolean

    @staticmethod
    @idempotent_mutation("ForceLogout")
    def mutate(root: Any, info: Any, id: str, idempotency_key: Optional[str] = None,
               **kwargs: Any) -> bool:
        require_operator_id(info, "ForceLogout")

        target = UserRepository.find_by_id(id)
        if not target:
            raise UserNotFoundError(user_id=id)

        if not is_platform_admin(info):
            tenant_id = (info.context or {}).get("tenant_id")
            if (
                not tenant_id
                or not is_tenant_admin(info, tenant_id)
                or not _holds_active_membership(id, tenant_id)
                or load_platform_roles(id)
            ):
                raise UserAccessDeniedError()

        count = UserSessionRepository.revoke_all_by_user(id)
        _write_audit_log(
            info,
            id,
            "Delete",
            "Session",
            id,
            f"管理员强制用户 {target.get('username')} 下线（撤销 {count} 个会话）",
        )
        return True


def _holds_active_membership(user_id: str, tenant_id: str) -> bool:
    """Whether ``user_id`` has an ACTIVE membership in ``tenant_id``."""
    with ConnectionPoolManager().connection(access.POOL) as conn:
        row = (
            conn.execute(
                text(access.SQL_ACTIVE_MEMBERSHIP),
                {"user_id": user_id, "tenant_id": tenant_id},
            )
            .mappings()
            .first()
        )
    return row is not None


# ---------------------------------------------------------------------------
# EnableMfa / VerifyMfa / DisableMfa
# ---------------------------------------------------------------------------


def _qr_code_url(issuer: str, user_id: str, secret: str) -> str:
    # otpauth://totp/<issuer>:<account>?secret=<b32>&issuer=<issuer>
    return f"otpauth://totp/{issuer}:{user_id}?secret={secret}&issuer={issuer}"


class EnableMfa(graphene.Mutation):
    """Begin a TOTP enrollment; the factor stays disabled until verified.

    Returns the secret, its otpauth URL and the recovery codes in plain
    text once; the factor row keeps only their SHA-256 hashes.
    """

    class Arguments:
        input = graphene.Argument(MfaEnableInput, required=True)
        idempotency_key = graphene.ID(required=True)

    Output = MfaEnrollmentType

    @staticmethod
    @idempotent_mutation("EnableMfa")
    def mutate(root: Any, info: Any, input: MfaEnableInput,
               idempotency_key: Optional[str] = None, **kwargs: Any) -> Dict[str, Any]:
        caller_id = str(require_operator_id(info, "EnableMfa"))

        mfa_type = getattr(getattr(input.type, "value", input.type), "value",
                           getattr(input.type, "value", input.type)) or "TOTP"
        secret = generate_totp_secret()
        recovery_codes = _generate_recovery_codes()
        factor = MfaFactorRepository.create(
            {
                "user_id": caller_id,
                "type": mfa_type,
                "name": input.name or mfa_type,
                "secret": secret,
                "backup_codes": json.dumps(
                    [_hash_recovery_code(code) for code in recovery_codes]
                ),
                "enabled": False,
            }
        )

        _write_audit_log(
            info,
            caller_id,
            "Create",
            "MfaFactor",
            str(factor["id"]),
            f"用户启用 MFA ({mfa_type})",
        )

        return {
            "factor": factor,
            "secret": secret,
            "qr_code_url": _qr_code_url("Website Management", caller_id, secret),
            "recovery_codes": recovery_codes,
        }


class VerifyMfa(graphene.Mutation):
    Output = graphene.Boolean
    """Confirm control of the TOTP secret and activate the factor."""

    class Arguments:
        input = graphene.Argument(MfaVerifyInput, required=True)
        idempotency_key = graphene.ID(required=True)

    Output = graphene.Boolean

    @staticmethod
    @idempotent_mutation("VerifyMfa")
    def mutate(root: Any, info: Any, input: MfaVerifyInput,
               idempotency_key: Optional[str] = None, **kwargs: Any) -> bool:
        caller_id = str(require_operator_id(info, "VerifyMfa"))

        factor = MfaFactorRepository.find_by_id(input.factor_id)
        if not factor:
            raise AuthMfaNotFoundError(mfa_id=input.factor_id)
        if str(factor.get("user_id") or "") != caller_id:
            raise AuthMfaFactorNotBelongError(mfa_id=input.factor_id)

        if not verify_totp_code(factor.get("secret", ""), input.code):
            raise AuthLoginFailedError(message=_MSG_MFA_CODE_INCORRECT)

        now = pendulum.now("UTC")
        MfaFactorRepository.update(
            input.factor_id, {"enabled": True, "last_used_at": now}
        )
        # Account-level flag: any enabled factor switches the sign-in
        # path to the MFA branch, so the flag must follow.
        with ConnectionPoolManager().connection(access.POOL) as conn:
            conn.execute(
                text(
                    "UPDATE tenant_user SET mfa_enabled = TRUE, "
                    "updated_by = CAST(:updated_by AS UUID), "
                    "updated_at = :updated_at "
                    "WHERE id = CAST(:id AS UUID) AND deleted_at IS NULL"
                ),
                {"id": caller_id, "updated_by": caller_id, "updated_at": now},
            )

        _write_audit_log(
            info,
            caller_id,
            "Update",
            "MfaFactor",
            input.factor_id,
            f"用户验证并启用 MFA 因子 {input.factor_id}",
        )
        return True


class DisableMfa(graphene.Mutation):
    Output = graphene.Boolean
    """Re-authenticate with the password and soft-delete a TOTP factor."""

    class Arguments:
        input = graphene.Argument(MfaDisableInput, required=True)
        idempotency_key = graphene.ID(required=True)

    Output = graphene.Boolean

    @staticmethod
    @idempotent_mutation("DisableMfa")
    def mutate(root: Any, info: Any, input: MfaDisableInput,
               idempotency_key: Optional[str] = None, **kwargs: Any) -> bool:
        caller_id = str(require_operator_id(info, "DisableMfa"))

        factor = MfaFactorRepository.find_by_id(input.factor_id)
        if not factor:
            raise AuthMfaNotFoundError(mfa_id=input.factor_id)
        if str(factor.get("user_id") or "") != caller_id:
            raise AuthMfaFactorNotBelongError(mfa_id=input.factor_id)

        user = UserRepository.find_by_id(caller_id)
        if not user or not verify_password(input.password, user.get("password_hash", "")):
            raise AuthPasswordMismatchError()

        MfaFactorRepository.delete(input.factor_id)

        if not _enabled_factors(caller_id):
            now = pendulum.now("UTC")
            with ConnectionPoolManager().connection(access.POOL) as conn:
                conn.execute(
                    text(
                        "UPDATE tenant_user SET mfa_enabled = FALSE, "
                        "updated_by = CAST(:updated_by AS UUID), "
                        "updated_at = :updated_at "
                        "WHERE id = CAST(:id AS UUID) AND deleted_at IS NULL"
                    ),
                    {"id": caller_id, "updated_by": caller_id, "updated_at": now},
                )

        _write_audit_log(
            info,
            caller_id,
            "Delete",
            "MfaFactor",
            input.factor_id,
            f"用户禁用 MFA 因子 {input.factor_id}",
        )
        return True
