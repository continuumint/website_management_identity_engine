# -*- coding: utf-8 -*-
"""Gateway-level authentication and authorization errors — for ``IdentityAuthorizer``.

Hierarchy::

    PermissionError (built in)
      └── AuthenticationError   — failed sign-in → HTTP 401
      └── PermissionError        — caller may not enter the tenant → HTTP 403

``AuthenticationError`` inherits ``PermissionError`` so that a catcher of
``PermissionError`` still works, at 403. ``gateway_bridge.py`` catches
``AuthenticationError`` first and answers 401, so a client can refresh or
sign in again; any other ``PermissionError`` is a 403.
"""

from __future__ import annotations


class AuthenticationError(PermissionError):
    """A failed sign-in — corresponds to HTTP 401 Unauthorized.

    Raised for an expired or invalid token, a missing or blocked account,
    an ended session, and a request without a token for an operation outside
    the anonymous list.
    """

    pass
