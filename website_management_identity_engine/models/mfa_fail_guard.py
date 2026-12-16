# -*- coding: utf-8 -*-
"""MFA failure counter and temporary lockout in Redis.

Six-digit TOTP codes rotate every 30 seconds, so brute-force protection
sits in front of the verification step. After ``MFA_FAIL_THRESHOLD`` wrong
codes within ``MFA_LOCK_TTL_SECONDS`` a lockout key is written; the next
``loginWithMfa`` rejects with ``AuthMfaLockedError`` until the TTL elapses.
"""
from __future__ import annotations

import logging

from .redis_client import _get_redis_client

logger = logging.getLogger(__name__)

FAIL_PREFIX = "mfa_fail"
LOCKED_PREFIX = "mfa_locked"

MFA_FAIL_THRESHOLD = 5
MFA_LOCK_TTL_SECONDS = 1800


def _fail_key(user_id: str) -> str:
    return f"{FAIL_PREFIX}:{user_id}"


def _locked_key(user_id: str) -> str:
    return f"{LOCKED_PREFIX}:{user_id}"


class MfaFailGuard:
    """TOTP brute-force guard backed by Redis."""

    @staticmethod
    def is_locked(user_id: str) -> bool:
        return bool(_get_redis_client().get(_locked_key(user_id)))

    @staticmethod
    def record_failure(user_id: str) -> int:
        """Increment the failure counter and lock on threshold.

        Returns the post-increment count; the TTL is set on the first
        failure so a counter left from a previous window expires on its
        own rather than carrying forward.
        """
        client = _get_redis_client()
        count = client.incr(_fail_key(user_id))
        if count == 1:
            client.expire(_fail_key(user_id), MFA_LOCK_TTL_SECONDS)
        if count >= MFA_FAIL_THRESHOLD:
            client.set(_locked_key(user_id), "1", ex=MFA_LOCK_TTL_SECONDS)
        return count

    @staticmethod
    def clear_failures(user_id: str) -> None:
        """Drop both the counter and the lockout marker."""
        client = _get_redis_client()
        client.delete(_fail_key(user_id))
        client.delete(_locked_key(user_id))
