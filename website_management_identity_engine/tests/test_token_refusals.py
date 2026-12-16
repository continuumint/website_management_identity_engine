# -*- coding: utf-8 -*-
"""Refusals raised as AuthenticationError, and the anonymous list of plan §6."""
from __future__ import annotations

import json
import logging
import uuid
from datetime import datetime, timedelta, timezone

import jwt
import pytest
from sqlalchemy.exc import OperationalError

from website_management_identity_engine.authorizer import IdentityAuthorizer
from website_management_identity_engine.exceptions import AuthenticationError
from website_management_identity_engine.handlers.config import Config
from website_management_identity_engine.tests.conftest import (
    craft_token,
    insert_session,
    insert_user,
    proxy_event,
    signed_token,
)

ME = "query { me { id } }"


def _account():
    user_id, session_id = uuid.uuid4(), uuid.uuid4()
    insert_user(user_id, "admin")
    insert_session(user_id, session_id)
    return user_id, session_id


def test_expired_token_is_refused(clean_tables, authorizer):
    user_id, session_id = _account()
    expired_at = int((datetime.now(timezone.utc) - timedelta(minutes=5)).timestamp())

    with pytest.raises(AuthenticationError, match="Token expired"):
        authorizer.verify_permission(
            proxy_event(token=craft_token(sub=str(user_id), sid=str(session_id), exp=expired_at)),
            None,
        )


def test_token_with_a_wrong_issuer_is_refused(clean_tables, authorizer):
    user_id, session_id = _account()

    with pytest.raises(AuthenticationError, match="Invalid token"):
        authorizer.verify_permission(
            proxy_event(token=craft_token(sub=str(user_id), sid=str(session_id), iss="other")),
            None,
        )


def test_token_with_a_wrong_audience_is_refused(clean_tables, authorizer):
    user_id, session_id = _account()

    with pytest.raises(AuthenticationError, match="Invalid token"):
        authorizer.verify_permission(
            proxy_event(token=craft_token(sub=str(user_id), sid=str(session_id), aud="other")),
            None,
        )


def test_token_without_a_session_id_is_refused(clean_tables, authorizer):
    user_id, _ = _account()

    with pytest.raises(AuthenticationError, match="no session id"):
        authorizer.verify_permission(
            proxy_event(token=craft_token(sub=str(user_id))), None
        )


def test_token_signed_with_another_key_is_refused(clean_tables, authorizer):
    user_id, session_id = _account()
    now = int(datetime.now(timezone.utc).timestamp())
    token = jwt.encode(
        {
            "sub": str(user_id),
            "sid": str(session_id),
            "type": "access",
            "iat": now,
            "exp": now + 3600,
            "iss": Config.JWT_ISSUER,
            "aud": Config.JWT_AUDIENCE,
        },
        "another signing key of well over thirty-two bytes",
        algorithm=Config.JWT_ALGORITHM,
    )

    with pytest.raises(AuthenticationError, match="Invalid token"):
        authorizer.verify_permission(proxy_event(token=token), None)


def test_token_that_is_not_an_access_token_is_refused(clean_tables, authorizer):
    user_id, session_id = _account()

    with pytest.raises(AuthenticationError, match="not an access token"):
        authorizer.verify_permission(
            proxy_event(token=craft_token(sub=str(user_id), sid=str(session_id), type="refresh")),
            None,
        )


def test_token_for_a_missing_account_is_refused(clean_tables, authorizer):
    session_id = uuid.uuid4()
    insert_user(uuid.uuid4(), "someone.else")
    insert_session(uuid.uuid4(), session_id)

    with pytest.raises(AuthenticationError, match="Account not found"):
        authorizer.verify_permission(
            proxy_event(token=signed_token(uuid.uuid4(), session_id)), None
        )


def test_garbage_token_is_refused(clean_tables, authorizer):
    with pytest.raises(AuthenticationError, match="Invalid token"):
        authorizer.verify_permission(proxy_event(token="not-a-token"), None)


def test_unexpected_error_is_refused_with_the_fixed_text_only(clean_tables, authorizer, caplog, monkeypatch):
    def failing_account_lookup(user_id: str):
        raise OperationalError(
            "SELECT password_hash FROM tenant_user WHERE id = %(id)s",
            {"id": "PARAM-VALUE-42"},
            RuntimeError("driver detail"),
        )

    monkeypatch.setattr(IdentityAuthorizer, "_load_account", staticmethod(failing_account_lookup))
    caplog.set_level(logging.WARNING)
    user_id, session_id = _account()

    with pytest.raises(AuthenticationError) as refused:
        authorizer.verify_permission(proxy_event(token=signed_token(user_id, session_id)), None)

    assert str(refused.value) == "Authentication failed"
    assert "driver detail" in caplog.text


@pytest.mark.parametrize(
    "operation",
    ["login", "loginWithMfa", "refreshToken", "checkPasswordStrength", "authStatus", "me"],
)
def test_anonymous_operations_pass_without_a_token(clean_tables, authorizer, operation):
    event = proxy_event(query=f"query {{ {operation} }}")

    assert authorizer.verify_permission(event, None) is event
    assert "authorizer" not in event["requestContext"]


def test_operation_outside_the_anonymous_list_without_a_token_is_refused(
    clean_tables, authorizer
):
    with pytest.raises(AuthenticationError, match="Authentication required"):
        authorizer.verify_permission(proxy_event(query="query { users { id } }"), None)


def test_mixed_document_with_an_anonymous_and_a_protected_field_is_refused(
    clean_tables, authorizer
):
    with pytest.raises(AuthenticationError, match="Authentication required"):
        authorizer.verify_permission(
            proxy_event(query="query { alias: me { id } users { id } }"), None
        )


def test_document_with_two_operations_and_no_operation_name_is_refused(
    clean_tables, authorizer
):
    document = "query A { me { id } } query B { me { id } }"

    with pytest.raises(AuthenticationError, match="Authentication required"):
        authorizer.verify_permission(proxy_event(query=document), None)
    named = proxy_event()
    named["body"] = json.dumps({"query": document, "operationName": "A"})
    assert authorizer.verify_permission(named, None) is named


def test_request_without_a_body_is_refused(clean_tables, authorizer):
    event = proxy_event()
    event["body"] = None

    with pytest.raises(AuthenticationError, match="Authentication required"):
        authorizer.verify_permission(event, None)
