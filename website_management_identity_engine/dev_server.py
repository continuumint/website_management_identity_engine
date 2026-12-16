# -*- coding: utf-8 -*-
"""Local HTTP harness for the identity module's real GraphQL dispatch.

Run from the project folder with the local services configured::

    set WMI_DATABASE_URL=postgresql://wme:wme-local@127.0.0.1:5432/wmi
    set WMI_JWT_SECRET=<local signing key>
    set WMI_REDIS_URL=redis://127.0.0.1:6399/0
    set WMI_INITIALIZE_TABLES=1
    python -m website_management_identity_engine.dev_server --port 3199

Routes:

- ``GET /health``
- ``POST /graphql``: JSON body with ``query``, ``variables`` and
  ``operationName``; the ``Part-Id`` header names the tenant. Every request
  runs the token checker of ``authorizer.py`` first: with an ``Authorization``
  header the account, the session, the platform role and the tenant membership
  are read from the database, and the answer is 401 or 403 when the checker
  refuses. Without the header the request runs as an anonymous operation.
  The request body never supplies identity: only the three keys above are read
  from it.
- ``POST /verify``: the ``Authorization`` and ``Part-Id`` headers and the
  GraphQL query in the JSON body; answers 200 with the checker's claims of
  plan §7 including their ``proof``, 401 or 403.
"""
from __future__ import annotations

import argparse
import json
import logging
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, Mapping, Optional, Tuple

from .authorizer import IdentityAuthorizer, build_proxy_event
from .exceptions import AuthenticationError
from .handlers.config import Config, redis_setting
from .main import dispatch_graphql

logger = logging.getLogger("wmi.dev_server")

REQUIRED_ENV = ("WMI_DATABASE_URL", "WMI_JWT_SECRET", "WMI_REDIS_URL")
DEFAULT_ENDPOINT_ID = "wmi-local"


def read_settings(env: Mapping[str, str]) -> Dict[str, Any]:
    """Build the gateway-style ``setting`` dict from the WMI_* variables."""
    missing = [name for name in REQUIRED_ENV if not env.get(name)]
    if missing:
        raise SystemExit(
            "Missing environment variables: %s. Local values: "
            "WMI_DATABASE_URL=postgresql://wme:wme-local@127.0.0.1:5432/wmi, "
            "WMI_JWT_SECRET=<any local signing key>, "
            "WMI_REDIS_URL=redis://127.0.0.1:6399/0" % ", ".join(missing)
        )
    return {
        "db_backend": "postgresql",
        "database_url": env["WMI_DATABASE_URL"],
        "jwt_secret": env["WMI_JWT_SECRET"],
        "redis": redis_setting(env["WMI_REDIS_URL"]),
        "initialize_tables": env.get("WMI_INITIALIZE_TABLES") == "1",
        "endpoint_id": env.get("WMI_ENDPOINT_ID") or DEFAULT_ENDPOINT_ID,
    }


def configure(env: Mapping[str, str] = os.environ) -> None:
    """Initialize the module's Config singleton for this process."""
    Config.initialize(logger.getChild("config"), **read_settings(env))


def _dispatch_params(
    request_body: Dict[str, Any],
    part_id: Optional[str],
    user: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Build the dispatch params a gateway route handler would build.

    ``query``, ``variables`` and ``operationName`` come from the JSON body and
    nothing else. Identity comes from the token checker's result for the
    ``Authorization`` header: ``identity_graphql`` verifies the ``proof`` on
    ``user`` and builds the context from the claims, as it does behind the gateway.
    """
    endpoint_id = Config.settings.get("endpoint_id") or DEFAULT_ENDPOINT_ID
    context: Dict[str, Any] = {"user": user} if user else {}
    return {
        "endpoint_id": endpoint_id,
        "part_id": part_id,
        "context": context,
        "query": request_body.get("query"),
        "variables": request_body.get("variables") or {},
        "operation_name": request_body.get("operationName"),
    }


def handle_graphql(
    request_body: Dict[str, Any],
    part_id: Optional[str],
    user: Optional[Dict[str, Any]] = None,
) -> Tuple[int, Any]:
    """One HTTP request through the real dispatch. Returns (status, json)."""
    try:
        response = dispatch_graphql(**_dispatch_params(request_body, part_id, user))
    except Exception as exc:  # transport-level failure: never a resolver result
        logger.exception("dispatch_graphql failed")
        return 500, {"errors": [{"message": str(exc)}]}

    status = response.get("statusCode") if isinstance(response, dict) else None
    body = response.get("body") if isinstance(response, dict) else response
    try:
        result = json.loads(body) if isinstance(body, str) else body
    except (TypeError, ValueError):
        result = {"errors": [{"message": "unparseable dispatch response"}]}
    return (int(status) if isinstance(status, int) else 200), result


def check_request(event: Dict[str, Any]) -> Tuple[int, Any]:
    """Run the token checker on one proxy event.

    Returns ``(200, claims)`` — the claims are ``None`` for an allowed
    anonymous request — ``(401, errors)`` for a failed sign-in, or
    ``(403, errors)`` when the caller may not enter the tenant.
    """
    try:
        result = IdentityAuthorizer(logger, **Config.get_setting()).verify_permission(
            event, None
        )
    except AuthenticationError as exc:
        return 401, {"errors": [{"message": str(exc)}]}
    except PermissionError as exc:
        return 403, {"errors": [{"message": str(exc)}]}
    claims = ((result or {}).get("requestContext") or {}).get("authorizer")
    return 200, claims if isinstance(claims, dict) and claims else None


class Handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        if self.path.rstrip("/") != "/health":
            self._send(404, {"errors": [{"message": "unknown path"}]})
            return
        self._send(200, {"status": "ok", "service": "website_management_identity_engine"})

    def do_POST(self) -> None:
        path = self.path.rstrip("/")
        if path not in ("/graphql", "/verify"):
            self._send(404, {"errors": [{"message": "unknown path"}]})
            return
        try:
            length = int(self.headers.get("Content-Length") or 0)
            raw_body = self.rfile.read(length).decode("utf-8") if length else ""
            request_body = json.loads(raw_body or "{}")
        except (UnicodeDecodeError, ValueError):
            self._send(400, {"errors": [{"message": "malformed JSON body"}]})
            return
        if not isinstance(request_body, dict) or not request_body.get("query"):
            self._send(
                400,
                {"errors": [{"message": 'expected {"query": ..., "variables": ...}'}]},
            )
            return
        status, claims = check_request(
            build_proxy_event("POST", path, self.headers, raw_body)
        )
        if path == "/verify":
            self._send(status, claims)
            return
        if status != 200:
            self._send(status, claims)
            return
        part_id = self.headers.get("Part-Id") or (claims or {}).get("tenant_id")
        status, result = handle_graphql(request_body, part_id, claims)
        self._send(status, result)

    def _send(self, status: int, payload: Any) -> None:
        data = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, format: str, *args: Any) -> None:
        logger.info("%s %s", self.command, self.path)


def make_server(host: str = "127.0.0.1", port: int = 0) -> ThreadingHTTPServer:
    """Bind the harness; port 0 picks a free port (for in-process tests)."""
    server = ThreadingHTTPServer((host, port), Handler)
    server.daemon_threads = True
    return server


def serve(host: str, port: int, env: Mapping[str, str] = os.environ) -> None:
    configure(env)
    server = make_server(host, port)
    logger.info(
        "wmi dev harness listening on http://%s:%d (POST /graphql, POST /verify, GET /health)",
        host,
        server.server_address[1],
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


def main() -> None:
    logging.basicConfig(level=logging.INFO)
    parser = argparse.ArgumentParser(
        description="Local HTTP harness for the identity module's GraphQL dispatch",
    )
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=3199)
    args = parser.parse_args()
    serve(args.host, args.port)


if __name__ == "__main__":
    main()
