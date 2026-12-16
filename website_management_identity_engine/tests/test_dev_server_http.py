# -*- coding: utf-8 -*-
"""The local HTTP harness on a free port, in a thread."""
from __future__ import annotations

import json
import threading
import urllib.error
import urllib.request
import uuid

import pytest

from website_management_identity_engine import dev_server
from website_management_identity_engine.tests.conftest import LOCAL_VALUES


@pytest.fixture
def harness_url(monkeypatch):
    for name, value in LOCAL_VALUES.items():
        monkeypatch.setenv(name, value)
    monkeypatch.setenv("WMI_INITIALIZE_TABLES", "1")
    dev_server.configure()
    server = dev_server.make_server("127.0.0.1", 0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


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


def test_request_with_authorization_header_gets_501(harness_url):
    status, body = _post(
        f"{harness_url}/graphql",
        {"query": "query { me { id } }"},
        headers={"Authorization": "Bearer not-a-token"},
    )

    assert status == 501
    assert "I-0.2" in body["errors"][0]["message"]
