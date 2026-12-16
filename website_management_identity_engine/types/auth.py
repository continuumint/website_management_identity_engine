# -*- coding: utf-8 -*-
"""Graphene types and inputs for the sign-in, MFA and session mutations.

``AuthLoginResultType`` is the common return shape for ``login``,
``loginWithMfa`` and ``refreshToken``: ``user`` and ``expiresIn`` are
required, the rest are populated only on the path that needs them
(``requiresMfa``/``mfaSessionToken``/``mfaType``/``mfaFactors`` for the
MFA step, ``authToken``/``refreshToken`` for the session-issuing steps).
``AuthLoginInput``/``AuthMfaInput``/``AuthRefreshInput`` are the
corresponding inputs; the reference's extra sign-in options beyond
email and password are dropped per plan §8.3.

``MfaFactorForSignInType`` is the trimmed factor view the sign-in
response carries when ``requiresMfa`` is true (plan §8.3): ``id``, ``type``
and ``enabled`` only — no secret, no QR code.
"""
from __future__ import annotations

import graphene

from .user import UserType


# ---------------------------------------------------------------------------
# MFA enums and types
# ---------------------------------------------------------------------------


class MfaTypeEnum(graphene.Enum):
    """Only TOTP factors exist (plan §5); the DDL CHECK enforces this."""

    TOTP = "TOTP"


class MfaFactorForSignInType(graphene.ObjectType):
    """Factor shape returned alongside ``requiresMfa: true``."""

    id = graphene.ID(required=True)
    type = graphene.String(required=True)
    enabled = graphene.Boolean(required=True)


class MfaFactorType(graphene.ObjectType):
    """Factor shape returned by ``enableMfa``; no secret leak in the field."""

    id = graphene.ID(required=True)
    type = graphene.String(required=True)
    name = graphene.String()
    enabled = graphene.Boolean(required=True)

    @staticmethod
    def resolve_id(root, info, **kwargs):
        if root is None:
            return None
        val = root.get("id") if isinstance(root, dict) else getattr(root, "id", None)
        return str(val) if val else None

    @staticmethod
    def resolve_type(root, info, **kwargs):
        if root is None:
            return None
        return (
            root.get("type") if isinstance(root, dict) else getattr(root, "type", None)
        )

    @staticmethod
    def resolve_enabled(root, info, **kwargs):
        if root is None:
            return False
        return bool(
            root.get("enabled") if isinstance(root, dict) else getattr(root, "enabled", False)
        )


class MfaEnrollmentType(graphene.ObjectType):
    """Returned by ``enableMfa``: the factor plus the secret and the one-time
    recovery codes that the client must save now (they are never shown again)."""

    factor = graphene.Field(MfaFactorType, required=True)
    secret = graphene.String(required=True)
    qr_code_url = graphene.String(required=True)
    recovery_codes = graphene.List(graphene.String, required=True)


# ---------------------------------------------------------------------------
# Sign-in inputs and outputs
# ---------------------------------------------------------------------------


class AuthLoginInput(graphene.InputObjectType):
    email = graphene.String(required=True)
    password = graphene.String(required=True)


class AuthMfaInput(graphene.InputObjectType):
    session_token = graphene.String(required=True)
    code = graphene.String(required=True)


class AuthRefreshInput(graphene.InputObjectType):
    refresh_token = graphene.String(required=True)


class AuthLoginResultType(graphene.ObjectType):
    auth_token = graphene.String(description="JWT access token")
    refresh_token = graphene.String(description="Opaque refresh token")
    expires_in = graphene.Int(required=True, description="Access token TTL, seconds")
    user = graphene.Field(UserType, required=True)
    requires_mfa = graphene.Boolean(required=True, default_value=False)
    mfa_session_token = graphene.String(description="One-time token; consumed by loginWithMfa")
    mfa_type = graphene.String(description="\"TOTP\" when requiresMfa is true")
    mfa_factors = graphene.List(
        MfaFactorForSignInType,
        description="Enabled factors to show on the MFA step; empty list when requiresMfa is false",
    )

    @staticmethod
    def resolve_expires_in(root, info, **kwargs):
        if root is None:
            return 0
        if isinstance(root, dict):
            return int(root.get("expires_in") or root.get("expiresIn") or 0)
        return int(getattr(root, "expires_in", 0) or getattr(root, "expiresIn", 0) or 0)

    @staticmethod
    def resolve_requires_mfa(root, info, **kwargs):
        if root is None:
            return False
        return bool(
            root.get("requires_mfa", False)
            if isinstance(root, dict)
            else getattr(root, "requires_mfa", False)
        )

    @staticmethod
    def resolve_mfa_session_token(root, info, **kwargs):
        if root is None:
            return None
        return (
            root.get("mfa_session_token")
            if isinstance(root, dict)
            else getattr(root, "mfa_session_token", None)
        )

    @staticmethod
    def resolve_mfa_type(root, info, **kwargs):
        if root is None:
            return None
        return (
            root.get("mfa_type")
            if isinstance(root, dict)
            else getattr(root, "mfa_type", None)
        )

    @staticmethod
    def resolve_mfa_factors(root, info, **kwargs):
        if root is None:
            return []
        return root.get("mfa_factors") if isinstance(root, dict) else getattr(root, "mfa_factors", [])

    @staticmethod
    def resolve_user(root, info, **kwargs):
        if root is None:
            return None
        return root.get("user") if isinstance(root, dict) else getattr(root, "user", None)


# ---------------------------------------------------------------------------
# MFA management inputs
# ---------------------------------------------------------------------------


class MfaEnableInput(graphene.InputObjectType):
    type = graphene.Field(MfaTypeEnum, required=True)
    name = graphene.String()


class MfaVerifyInput(graphene.InputObjectType):
    factor_id = graphene.ID(required=True)
    code = graphene.String(required=True)


class MfaDisableInput(graphene.InputObjectType):
    factor_id = graphene.ID(required=True)
    password = graphene.String(required=True)


# ---------------------------------------------------------------------------
# Password input
# ---------------------------------------------------------------------------


class ChangePasswordInput(graphene.InputObjectType):
    current_password = graphene.String(required=True)
    new_password = graphene.String(required=True)
