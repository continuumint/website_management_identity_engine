# -*- coding: utf-8 -*-
"""Gateway auth bridge — the identity module's ``IdentityAuthorizer`` as the gateway gate.

The gateway constructs the bridge as ``(app, route_templates, setting)``,
the same shape as its own module bridges (``app.py`` registers it in
``_AUTH_BRIDGES`` under the label ``identity``). For requests whose path
matches one of the route templates it synthesizes the proxy event the
checker reads, runs ``IdentityAuthorizer.verify_permission`` in a thread
executor (its database reads are blocking) and stores the outcome on the
request state:

- ``request.state.user`` — the claims dict of plan §7 when the caller is
  authenticated. The dispatch handler promotes them into the GraphQL context
  (``router_builder._inject_user_claims``).
- the request-state marker named by ``AUTH_CHECKED_ATTR`` — set whenever
  the checker allowed the request (authenticated or anonymous), so the
  gateway's JWT layer hands off instead of re-rejecting it.

Failure semantics (fail-closed): ``AuthenticationError`` → 401, any other
``PermissionError`` → 403. A bridge error never results in an unauthenticated
request reaching a module.
"""

from __future__ import annotations

import asyncio
import logging
from typing import Any, Dict, List, Optional

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse

from .authorizer import IdentityAuthorizer, build_proxy_event
from .exceptions import AuthenticationError

logger = logging.getLogger(__name__)

#: Request-state marker set once the checker allowed the request. The gateway's
#: own JWT layer reads this exact attribute name to let the request through
#: (``silvaengine_gateway/auth/middleware.py``), so the name is not ours to choose.
AUTH_CHECKED_ATTR = "banyan_auth_checked"

#: Methods whose body may carry the GraphQL query (the anonymous check parses
#: it); bodies of other methods are not forwarded to the checker.
_BODY_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})


class IdentityAuthorizerBridge(BaseHTTPMiddleware):
    """Authenticate requests to ``auth_bridge: identity`` modules through
    ``IdentityAuthorizer``.

    ``route_templates`` is the fixed set of path templates the gateway builds
    at startup from the module manifests that name this bridge; ``setting``
    is the gateway setting dict, carrying ``jwt_secret`` and ``jwt_config``
    exactly like the module's own setting.
    """

    def __init__(
        self, app, route_templates: List[List[str]], setting: Dict[str, Any]
    ) -> None:
        super().__init__(app)
        self.route_templates = route_templates
        self.setting = dict(setting or {})

    def _is_identity_path(self, path: str) -> bool:
        """True when the (already normalized) path matches one of this
        bridge's route templates — ``{...}`` segments (``{endpoint_id}``,
        ``{task_id}``, ...) are wildcards, matched positionally against
        whatever the real request contains, never compared to a fixed value.
        """
        segments = [seg for seg in path.split("/") if seg]
        return any(
            len(segments) == len(template)
            and all(
                seg == tpl or (tpl.startswith("{") and tpl.endswith("}"))
                for seg, tpl in zip(segments, template)
            )
            for template in self.route_templates
        )

    async def dispatch(self, request: Request, call_next):
        # CORS preflight carries no Authorization header; let the CORS
        # middleware answer it.
        if request.method == "OPTIONS":
            return await call_next(request)

        if not self._is_identity_path(request.url.path):
            return await call_next(request)

        # BaseHTTPMiddleware replays a consumed body to the downstream handler
        # (Starlette's _CachedRequest), so buffering it here is safe.
        raw_body: Optional[str] = None
        if request.method in _BODY_METHODS:
            raw_body = (await request.body()).decode("utf-8", errors="replace")
        event = build_proxy_event(
            request.method, request.url.path, request.headers, raw_body
        )

        authorizer = IdentityAuthorizer(logger, **self.setting)

        def _verify() -> Any:
            # Context is unused by verify_permission — pass None.
            return authorizer.verify_permission(event, None)

        loop = asyncio.get_running_loop()
        try:
            result = await loop.run_in_executor(None, _verify)
        except AuthenticationError as e:  # must precede PermissionError
            return JSONResponse(
                status_code=401,
                content={"detail": str(e) or "Authentication required"},
            )
        except PermissionError as e:
            return JSONResponse(
                status_code=403,
                content={"detail": str(e) or "Forbidden"},
            )

        # verify_permission returned the (allowed) event. Mark the handoff so
        # the gateway's JWT layer does not re-reject an approved request, and
        # promote claims when the caller is authenticated.
        setattr(request.state, AUTH_CHECKED_ATTR, True)
        claims = ((result or {}).get("requestContext") or {}).get("authorizer")
        if isinstance(claims, dict) and claims:
            request.state.user = claims

        return await call_next(request)
