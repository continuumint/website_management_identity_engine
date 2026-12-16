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

The harness listens on loopback only and answers 403 to a ``Host`` header
that names another machine. A POST body must be ``application/json``, at most
1 MiB (413 over that), and a request whose client stops sending is closed
after 10 seconds.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import logging
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, Mapping, Optional, Tuple

from .authorizer import IdentityAuthorizer, build_proxy_event
from .exceptions import AuthenticationError
from .handlers.config import Config, redis_setting
from .main import INTERNAL_ERROR, dispatch_graphql, log_internal_error

logger = logging.getLogger("wmi.dev_server")

REQUIRED_ENV = ("WMI_DATABASE_URL", "WMI_JWT_SECRET", "WMI_REDIS_URL")
DEFAULT_ENDPOINT_ID = "wmi-local"
LOOPBACK_HOST = "127.0.0.1"
MAX_BODY_BYTES = 1024 * 1024
HANDLER_TIMEOUT_SECONDS = 10


def is_loopback_host(value: Optional[str]) -> bool:
    """True when a ``Host`` header names this machine: ``localhost``, an
    address of 127.0.0.0/8 or ``::1``, each with or without a port."""
    host = (value or "").strip().lower()
    if host.startswith("[") and "]" in host:
        host = host[1 : host.index("]")]
    else:
        host = host.rsplit(":", 1)[0]
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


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
        log_internal_error("dispatch_graphql failed", exc, logger)
        return 500, {"errors": [{"message": INTERNAL_ERROR}]}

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
    #: A client that stops sending is disconnected after this many seconds.
    timeout = HANDLER_TIMEOUT_SECONDS

    def _refused_by_host(self) -> bool:
        if is_loopback_host(self.headers.get("Host")):
            return False
        self._send(403, {"errors": [{"message": "Host must name this machine"}]})
        return True

    def do_GET(self) -> None:
        if self._refused_by_host():
            return
        if self.path.rstrip("/") != "/health":
            self._send(404, {"errors": [{"message": "unknown path"}]})
            return
        self._send(200, {"status": "ok", "service": "website_management_identity_engine"})

    def _content_length(self) -> Optional[int]:
        """The body length to read, or ``None`` after answering 400 for a header
        that is not a non-negative integer."""
        raw = self.headers.get("Content-Length")
        if raw is None:
            return 0
        try:
            length = int(raw)
        except ValueError:
            length = -1
        if length < 0:
            self._send(
                400, {"errors": [{"message": "Content-Length must be a non-negative integer"}]}
            )
            return None
        return length

    def do_POST(self) -> None:
        if self._refused_by_host():
            return
        path = self.path.rstrip("/")
        if path not in ("/graphql", "/verify"):
            self._send(404, {"errors": [{"message": "unknown path"}]})
            return
        if self.headers.get_content_type() != "application/json":
            self._send(415, {"errors": [{"message": "Content-Type must be application/json"}]})
            return
        length = self._content_length()
        if length is None:
            return
        if length > MAX_BODY_BYTES:
            self._send(413, {"errors": [{"message": "request body exceeds 1 MiB"}]})
            return
        try:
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


def make_server(port: int = 0) -> ThreadingHTTPServer:
    """Bind the harness to loopback; port 0 picks a free port (for in-process tests)."""
    server = ThreadingHTTPServer((LOOPBACK_HOST, port), Handler)
    server.daemon_threads = True
    return server


def serve(port: int, env: Mapping[str, str] = os.environ) -> None:
    configure(env)
    server = make_server(port)
    logger.info(
        "wmi dev harness listening on http://%s:%d (POST /graphql, POST /verify, GET /health)",
        LOOPBACK_HOST,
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
        description="Local HTTP harness for the identity module's GraphQL dispatch (loopback only)",
    )
    parser.add_argument("--port", type=int, default=3199)
    args = parser.parse_args()
    serve(args.port)


if __name__ == "__main__":
    main()
