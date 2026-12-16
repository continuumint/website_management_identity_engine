# -*- coding: utf-8 -*-
"""What a client and the server log read for a failed GraphQL request: no
variable reaches the log, and only a business error keeps its message."""
from __future__ import annotations

import json
import logging
import uuid

from silvaengine_utility import Graphql

from website_management_identity_engine import dev_server
from website_management_identity_engine.main import INTERNAL_ERROR, IdentityEngine, dispatch_graphql
from website_management_identity_engine.handlers.config import Config
from website_management_identity_engine.models.exceptions import PermValidationError
from website_management_identity_engine.models import user as user_module
from website_management_identity_engine.models.user import UserRepository
from website_management_identity_engine.tests.conftest import (
    assign_platform_role,
    insert_session,
    insert_user,
    proxy_event,
    signed_token,
)

ME = "query { me { id } }"
SECRET_VARIABLE = "S3cret-pass-value"
WRONG_VARIABLE_QUERY = (
    "query ($loginSecretValue: String) { me(wrongArgument: $loginSecretValue) { id } }"
)


def _signed_in_context(authorizer) -> dict:
    """The checker's claims of a platform admin, as the harness hands them to the dispatch."""
    user_id, session_id = uuid.uuid4(), uuid.uuid4()
    insert_user(user_id, "platform.admin")
    assign_platform_role(user_id)
    insert_session(user_id, session_id)
    checked = authorizer.verify_permission(proxy_event(token=signed_token(user_id, session_id)), None)
    return {"user": checked["requestContext"]["authorizer"]}


def _dispatch(query: str, variables: dict | None = None, context: dict | None = None):
    response = dispatch_graphql(
        query=query, variables=variables or {}, context=context or {}
    )
    return response["statusCode"], json.loads(response["body"])


def test_variables_of_a_failed_request_stay_out_of_the_log(clean_tables, caplog):
    caplog.set_level(logging.DEBUG)

    status, body = _dispatch(WRONG_VARIABLE_QUERY, {"loginSecretValue": SECRET_VARIABLE})

    assert (status, body) == (200, {"errors": [{"message": INTERNAL_ERROR}]})
    assert "loginSecretValue" not in caplog.text
    assert SECRET_VARIABLE not in caplog.text


def test_the_shared_base_class_logs_no_variables_with_the_module_setting(wmi_config, caplog):
    caplog.set_level(logging.DEBUG)
    engine = IdentityEngine(logging.getLogger("wmi.tests"), **Config.get_setting())
    assert engine.setting["debug_mode"] is False

    Graphql.execute(
        engine,
        IdentityEngine.build_graphql_schema(),
        query=WRONG_VARIABLE_QUERY,
        variables={"loginSecretValue": SECRET_VARIABLE},
    )

    assert "loginSecretValue" not in caplog.text
    assert SECRET_VARIABLE not in caplog.text


def test_sql_error_inside_a_resolver_is_an_internal_error_without_parameters(
    clean_tables, authorizer, caplog, monkeypatch
):
    context = _signed_in_context(authorizer)
    user_id = context["user"]["user_id"]
    monkeypatch.setattr(
        user_module,
        "SQL_FIND_BY_ID",
        "SELECT password_hash FROM tenant_user WHERE id = :id AND no_such_column = 1",
    )
    caplog.set_level(logging.ERROR)

    status, body = _dispatch(ME, context=context)

    assert status == 200
    assert body["errors"] == [{"message": INTERNAL_ERROR}]
    assert "UndefinedColumn" in caplog.text
    assert user_id not in caplog.text
    assert user_id not in json.dumps(body)


def test_business_error_keeps_its_message(clean_tables, authorizer, monkeypatch):
    context = _signed_in_context(authorizer)

    def raising(user_id: str):
        raise PermValidationError(message="Account not found.")

    monkeypatch.setattr(UserRepository, "find_by_id", staticmethod(raising))

    status, body = _dispatch(ME, context=context)

    assert status == 200
    assert body["errors"] == [{"message": "Account not found."}]


def test_non_database_error_is_logged_with_its_text(clean_tables, authorizer, caplog, monkeypatch):
    context = _signed_in_context(authorizer)

    def failing(user_id: str):
        raise RuntimeError("resolver detail")

    monkeypatch.setattr(UserRepository, "find_by_id", staticmethod(failing))
    caplog.set_level(logging.ERROR)

    status, body = _dispatch(ME, context=context)

    assert status == 200
    assert body["errors"] == [{"message": INTERNAL_ERROR}]
    assert "RuntimeError: resolver detail" in caplog.text


def test_harness_transport_failure_is_an_internal_error(monkeypatch):
    def failing(**params):
        raise RuntimeError("transport detail")

    monkeypatch.setattr(dev_server, "dispatch_graphql", failing)

    assert dev_server.handle_graphql({"query": ME}, None) == (
        500,
        {"errors": [{"message": INTERNAL_ERROR}]},
    )
