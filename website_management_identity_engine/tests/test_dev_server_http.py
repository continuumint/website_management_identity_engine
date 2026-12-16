# -*- coding: utf-8 -*-
"""The local HTTP harness on a free port, in a thread."""
from __future__ import annotations

import http.client
import inspect
import json
import pathlib
import socket
import subprocess
import sys
import threading
import urllib.error
import urllib.request
import uuid

import pytest
from silvaengine_connections import ConnectionPoolManager
from sqlalchemy import text

from website_management_identity_engine import dev_server
from website_management_identity_engine.authorizer import PROOF_KEY, verified_claims
from website_management_identity_engine.handlers.config import Config
from website_management_identity_engine.tests.conftest import (
    assign_platform_role,
    insert_membership,
    insert_session,
    insert_tenant,
    insert_user,
    signed_token,
)

ME = "query { me { id username } }"
FORGED_ID = "11111111-1111-4111-8111-111111111111"
FORGED_IDENTITY = {"user_id": FORGED_ID, "sub": FORGED_ID, "is_admin": True}
FORGED_BODY = {
    "query": ME,
    **FORGED_IDENTITY,
    "context": {**FORGED_IDENTITY, "user": FORGED_IDENTITY, "roles": ["tenant_admin"]},
    "metadata": FORGED_IDENTITY,
}


def _platform_admin():
    user_id, session_id = uuid.uuid4(), uuid.uuid4()
    insert_user(user_id, "platform.admin")
    assign_platform_role(user_id)
    insert_session(user_id, session_id)
    return user_id, session_id


@pytest.fixture
def harness(wmi_settings, monkeypatch):
    """The harness on a free loopback port, configured from the real environment values."""
    for name, value in wmi_settings.items():
        monkeypatch.setenv(name, value)
    monkeypatch.setenv("WMI_INITIALIZE_TABLES", "1")
    dev_server.configure()
    server = dev_server.make_server(0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


@pytest.fixture
def harness_url(harness) -> str:
    return f"http://127.0.0.1:{harness.server_address[1]}"


def _post(url: str, body: dict, headers: dict | None = None) -> tuple[int, dict]:
    request = urllib.request.Request(
        url,
        data=json.dumps(body).encode("utf-8"),
        headers={"Content-Type": "application/json", **(headers or {})},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            return response.status, json.loads(response.read())
    except urllib.error.HTTPError as error:
        return error.code, json.loads(error.read())


def _get(url: str) -> tuple[int, dict]:
    with urllib.request.urlopen(url, timeout=10) as response:
        return response.status, json.loads(response.read())


def _exchange(
    port: int,
    method: str,
    path: str,
    body: bytes = b"",
    headers: dict | None = None,
    skip_host: bool = False,
) -> tuple[int, dict]:
    """One raw HTTP exchange: every header is the caller's, except ``Host``."""
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    connection.putrequest(method, path, skip_host=skip_host)
    for key, value in (headers or {}).items():
        connection.putheader(key, value)
    if "Content-Length" not in (headers or {}):
        connection.putheader("Content-Length", str(len(body)))
    connection.endheaders(body)
    response = connection.getresponse()
    status, data = response.status, json.loads(response.read())
    connection.close()
    return status, data


def _port(url: str) -> int:
    return int(url.rsplit(":", 1)[1])


def test_health_answers_200(harness_url):
    status, body = _get(f"{harness_url}/health")

    assert status == 200
    assert body["status"] == "ok"


def test_anonymous_graphql_returns_null_me(harness_url):
    status, body = _post(
        f"{harness_url}/graphql",
        {"query": "query { me { id } }", "variables": {}},
        headers={"Part-Id": str(uuid.uuid4())},
    )

    assert status == 200
    assert body == {"data": {"me": None}}


def test_verify_answers_200_with_the_claims(harness_url, clean_tables):
    user_id, session_id = _platform_admin()

    status, body = _post(
        f"{harness_url}/verify",
        {"query": ME},
        headers={"Authorization": f"Bearer {signed_token(user_id, session_id)}"},
    )

    assert status == 200
    assert PROOF_KEY in body
    assert verified_claims(body, Config.settings["jwt_secret"]) == {
        "user_id": str(user_id),
        "sub": str(user_id),
        "is_admin": True,
        "roles": [],
        "session_id": str(session_id),
        "username": "platform.admin",
    }


def test_verify_answers_401_for_a_revoked_session(harness_url, clean_tables):
    user_id, session_id = _platform_admin()
    token = signed_token(user_id, session_id)
    with ConnectionPoolManager().connection("postgres_main") as conn:
        conn.execute(
            text("UPDATE tenant_user_session SET revoked_at = NOW() WHERE id = CAST(:id AS UUID)"),
            {"id": str(session_id)},
        )

    status, body = _post(
        f"{harness_url}/verify", {"query": ME}, headers={"Authorization": f"Bearer {token}"}
    )

    assert status == 401
    assert body == {"errors": [{"message": "Session revoked"}]}


def test_verify_answers_403_for_the_part_id_of_another_tenant(harness_url, clean_tables):
    own_tenant_id, other_tenant_id = uuid.uuid4(), uuid.uuid4()
    insert_tenant(own_tenant_id)
    insert_tenant(other_tenant_id)
    user_id, session_id = uuid.uuid4(), uuid.uuid4()
    insert_user(user_id, "tenant.admin")
    insert_session(user_id, session_id)
    insert_membership(user_id, own_tenant_id, is_primary=True)

    status, body = _post(
        f"{harness_url}/verify",
        {"query": ME},
        headers={
            "Authorization": f"Bearer {signed_token(user_id, session_id)}",
            "Part-Id": str(other_tenant_id),
        },
    )

    assert status == 403
    assert body == {"errors": [{"message": "Caller may not enter this tenant"}]}


def test_graphql_with_a_valid_token_answers_me_for_the_account(harness_url, clean_tables):
    user_id, session_id = _platform_admin()

    status, body = _post(
        f"{harness_url}/graphql",
        {"query": ME},
        headers={"Authorization": f"Bearer {signed_token(user_id, session_id)}"},
    )

    assert status == 200
    assert body == {"data": {"me": {"id": str(user_id), "username": "platform.admin"}}}


def test_graphql_with_a_revoked_session_answers_401(harness_url, clean_tables):
    user_id, session_id = _platform_admin()
    token = signed_token(user_id, session_id)
    with ConnectionPoolManager().connection("postgres_main") as conn:
        conn.execute(
            text("UPDATE tenant_user_session SET revoked_at = NOW() WHERE id = CAST(:id AS UUID)"),
            {"id": str(session_id)},
        )

    status, body = _post(
        f"{harness_url}/graphql", {"query": ME}, headers={"Authorization": f"Bearer {token}"}
    )

    assert status == 401
    assert body == {"errors": [{"message": "Session revoked"}]}


def test_graphql_ignores_a_forged_context_or_metadata_in_the_body(harness_url, clean_tables):
    user_id, session_id = _platform_admin()

    signed_in, signed_in_body = _post(
        f"{harness_url}/graphql",
        FORGED_BODY,
        headers={"Authorization": f"Bearer {signed_token(user_id, session_id)}"},
    )
    anonymous, anonymous_body = _post(f"{harness_url}/graphql", FORGED_BODY)

    assert (signed_in, signed_in_body) == (
        200,
        {"data": {"me": {"id": str(user_id), "username": "platform.admin"}}},
    )
    assert (anonymous, anonymous_body) == (200, {"data": {"me": None}})


JSON_BODY = json.dumps({"query": ME}).encode()


def test_body_over_one_mib_answers_413(harness_url):
    status, body = _exchange(
        _port(harness_url),
        "POST",
        "/graphql",
        headers={"Content-Type": "application/json", "Content-Length": str(dev_server.MAX_BODY_BYTES + 1)},
    )

    assert (status, body) == (413, {"errors": [{"message": "request body exceeds 1 MiB"}]})


def test_body_of_exactly_one_mib_is_read(harness_url):
    document = json.dumps({"query": ME})
    body = document[:-1] + " " * (dev_server.MAX_BODY_BYTES - len(document)) + "}"
    assert len(body.encode()) == dev_server.MAX_BODY_BYTES

    status, result = _exchange(
        _port(harness_url), "POST", "/graphql", body.encode(), {"Content-Type": "application/json"}
    )

    assert (status, result) == (200, {"data": {"me": None}})


def test_negative_content_length_answers_400(harness_url):
    status, body = _exchange(
        _port(harness_url),
        "POST",
        "/graphql",
        headers={"Content-Type": "application/json", "Content-Length": "-1"},
    )

    assert (status, body) == (
        400,
        {"errors": [{"message": "Content-Length must be a non-negative integer"}]},
    )


def test_content_type_other_than_json_answers_415(harness_url):
    status, body = _exchange(
        _port(harness_url), "POST", "/graphql", JSON_BODY, {"Content-Type": "text/plain"}
    )

    assert (status, body) == (415, {"errors": [{"message": "Content-Type must be application/json"}]})
    status, body = _exchange(
        _port(harness_url),
        "POST",
        "/graphql",
        JSON_BODY,
        {"Content-Type": "application/json; charset=utf-8"},
    )
    assert (status, body) == (200, {"data": {"me": None}})


def test_host_header_of_another_machine_answers_403(harness_url):
    for method, path in (("GET", "/health"), ("POST", "/graphql")):
        status, body = _exchange(
            _port(harness_url),
            method,
            path,
            JSON_BODY if method == "POST" else b"",
            {"Content-Type": "application/json", "Host": "evil.example"},
            skip_host=True,
        )

        assert (status, body) == (403, {"errors": [{"message": "Host must name this machine"}]})
    status, body = _exchange(
        _port(harness_url), "GET", "/health", b"", {"Host": "localhost"}, skip_host=True
    )
    assert status == 200


def test_harness_binds_to_loopback_and_takes_no_interface_option(harness):
    assert harness.server_address[0] == "127.0.0.1"
    assert list(inspect.signature(dev_server.make_server).parameters) == ["port"]

    refused = subprocess.run(
        [sys.executable, "-m", "website_management_identity_engine.dev_server", "--host", "0.0.0.0"],
        cwd=pathlib.Path(__file__).resolve().parents[2],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert refused.returncode == 2
    assert "unrecognized arguments" in refused.stderr


def test_client_that_stops_sending_is_disconnected_after_the_timeout(monkeypatch):
    assert dev_server.Handler.timeout == 10
    monkeypatch.setattr(dev_server.Handler, "timeout", 0.5)
    server = dev_server.make_server(0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        with socket.create_connection(server.server_address, timeout=5) as client:
            client.sendall(b"POST /graphql HTTP/1.1\r\nHost: 127.0.0.1\r\n")
            assert client.recv(1024) == b""
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
