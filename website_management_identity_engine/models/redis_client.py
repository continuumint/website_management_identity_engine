# -*- coding: utf-8 -*-
"""Redis client for the sign-in path.

``Config.settings["redis"]`` carries ``host``, ``port``, ``db`` and
``password`` (plan §9). The single helper builds a URL from those values
and returns a ``redis.Redis.from_url`` client; ``models.mfa_session`` and
``models.mfa_fail_guard`` share this one helper instead of duplicating the
connection logic.

A missing Redis host is allowed to fall back to ``localhost``:6379 so the
test harness can boot before ``Config.initialize`` has populated the
nested ``redis`` block — ``Config._init_redis_defaults`` always sets
``localhost``/``6379`` defaults.
"""
from __future__ import annotations

from typing import Any, Optional
from urllib.parse import quote_plus

import redis

REDIS_SOCKET_TIMEOUT_SECONDS = 10

_redis_client: Optional[Any] = None


def _get_redis_client() -> Any:
    """Lazy singleton Redis client built from ``Config.settings["redis"]``.

    The client decodes responses to ``str`` so keys and values can be
    compared with plain ``==``. ``decode_responses=True`` does not affect
    binary payloads (the sign-in path stores only ASCII values).
    """
    global _redis_client

    if _redis_client is not None:
        return _redis_client

    from ..handlers.config import Config

    cfg = (Config.settings or {}).get("redis") or {}
    host = cfg.get("host") or "localhost"
    port = int(cfg.get("port") or 6379)
    db = int(cfg.get("db") or 0)
    password = cfg.get("password")

    if password:
        netloc = f":{quote_plus(str(password))}@{host}:{port}"
    else:
        netloc = f"{host}:{port}"
    url = f"redis://{netloc}/{db}"

    _redis_client = redis.Redis.from_url(
        url,
        decode_responses=True,
        socket_connect_timeout=REDIS_SOCKET_TIMEOUT_SECONDS,
        socket_timeout=REDIS_SOCKET_TIMEOUT_SECONDS,
    )
    return _redis_client


def _reset_client_for_tests() -> None:
    """Drop the cached client so the next call rebuilds it.

    Tests run in a single process; ``Config.initialize`` may be called more
    than once across sessions and the Redis URL can change between them.
    """
    global _redis_client
    _redis_client = None
