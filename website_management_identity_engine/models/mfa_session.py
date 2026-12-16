# -*- coding: utf-8 -*-
"""MFA session token in Redis.

``login`` issues an opaque ``mfa_session_token`` and stores it for five
minutes; ``loginWithMfa`` consumes it once. The key is the token alone
(``mfa_session:{token}`` → ``user_id``): the second call does not carry a
``factorId`` and must therefore locate the user from the token itself.
``GETDEL`` is atomic (Redis ≥ 6.2), so concurrent verifications cannot
double-consume a one-time token.
"""
from __future__ import annotations

import logging

from .redis_client import _get_redis_client

logger = logging.getLogger(__name__)

KEY_PREFIX = "mfa_session"
DEFAULT_TTL_SECONDS = 300


def _build_key(token: str) -> str:
    return f"{KEY_PREFIX}:{token}"


class MfaSessionRepository:
    """MFA session token storage (one-time)."""

    @staticmethod
    def store_token(user_id: str, token: str, ttl: int = DEFAULT_TTL_SECONDS) -> None:
        """Store the token → ``user_id`` mapping with a five-minute TTL."""
        _get_redis_client().set(_build_key(token), user_id, ex=ttl)

    @staticmethod
    def verify_and_consume(user_id: str, token: str) -> bool:
        """Atomically read-and-delete the token.

        Returns ``True`` iff the token was present and its stored value
        equals ``user_id``. A token issued for another account returns
        ``False`` even if it has not expired, so callers cannot use a
        guessed or shared token.
        """
        client = _get_redis_client()
        stored = client.getdel(_build_key(token))
        return stored is not None and stored == user_id
