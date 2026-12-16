# -*- coding: utf-8 -*-
"""The resolver context takes identity only from the token checker's proven claims.

Each test runs the real ``dispatch_graphql`` and asserts on the context the
``me`` resolver ran with and on the result.
"""
from __future__ import annotations

import json
import uuid

import pytest

from website_management_identity_engine import schema as schema_module
from website_management_identity_engine.authorizer import PROOF_KEY, stamp_claims
from website_management_identity_engine.handlers.config import Config
from website_management_identity_engine.main import dispatch_graphql
from website_management_identity_engine.queries import user_queries
from website_management_identity_engine.tests.conftest import (
    IDENTITY_KEYS,
    assign_platform_role,
    checked_claims,
    insert_membership,
    insert_session,
    insert_tenant,
    insert_user,
    proxy_event,
    signed_token,
)

ME = "query { me { id username } }"
CONTEXT_KEYS = ("user_id", "sub", "is_admin", "roles", "session_id", "username")


@pytest.fixture
def resolver_context(monkeypatch) -> dict:
    """The context ``me`` ran with, captured around the real resolver."""
    seen: dict = {}
    resolve = user_queries.resolve_me

    def spy(info, **kwargs):
        seen.update(dict(info.context))
        return resolve(info, **kwargs)

    monkeypatch.setattr(schema_module, "resolve_me", spy)
    return seen


def _dispatch(**params) -> dict:
    return json.loads(dispatch_graphql(variables={}, **params)["body"])


def _platform_admin():
    user_id, session_id = uuid.uuid4(), uuid.uuid4()
    insert_user(user_id, "platform.admin")
    assign_platform_role(user_id)
    insert_session(user_id, session_id)
    return user_id, session_id


def _checker_claims(authorizer, user_id, session_id) -> dict:
    """The claims as the checker returns them, proof included."""
    result = authorizer.verify_permission(
        proxy_event(token=signed_token(user_id, session_id)), None
    )
    return result["requestContext"]["authorizer"]


def test_context_from_a_client_without_a_token_holds_no_identity(
    clean_tables, resolver_context
):
    user_id, session_id = uuid.uuid4(), uuid.uuid4()
    insert_user(user_id, "platform.admin")
    assign_platform_role(user_id)
    insert_session(user_id, session_id)

    result = _dispatch(
        query=ME,
        context={
            "user_id": str(user_id),
            "user": {"sub": str(user_id), "user_id": str(user_id), "is_admin": True},
            "is_admin": True,
            "roles": ["tenant_admin"],
            "tenant_id": str(uuid.uuid4()),
        },
        metadata={"user_id": str(user_id), "part_id": "forged"},
    )

    assert result == {"data": {"me": None}}
    assert not set(resolver_context) & set(IDENTITY_KEYS)


def test_context_from_the_checker_result_names_the_account(
    clean_tables, resolver_context, authorizer
):
    user_id, session_id = _platform_admin()
    checked = _checker_claims(authorizer, user_id, session_id)

    result = _dispatch(query=ME, context={"user": checked})

    assert result == {"data": {"me": {"id": str(user_id), "username": "platform.admin"}}}
    claims = checked_claims({"requestContext": {"authorizer": checked}})
    assert resolver_context["user"] == claims
    for key in CONTEXT_KEYS:
        assert resolver_context[key] == claims[key]
    assert "tenant_id" not in resolver_context
    assert "proof" not in resolver_context["user"]


def test_context_carries_the_tenant_only_when_the_claims_hold_it(
    clean_tables, resolver_context, authorizer
):
    user_id, session_id, tenant_id = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
    insert_tenant(tenant_id)
    insert_user(user_id, "tenant.admin")
    insert_session(user_id, session_id)
    insert_membership(user_id, tenant_id, is_primary=True)

    _dispatch(query=ME, context={"user": _checker_claims(authorizer, user_id, session_id)})

    assert resolver_context["tenant_id"] == str(tenant_id)
    assert resolver_context["roles"] == ["tenant_admin"]


@pytest.mark.parametrize("tamper", ["changed", "missing", "other_key"])
def test_context_from_tampered_claims_holds_no_identity(
    clean_tables, resolver_context, authorizer, tamper
):
    user_id, session_id = _platform_admin()
    claims = _checker_claims(authorizer, user_id, session_id)
    bare = {key: value for key, value in claims.items() if key != PROOF_KEY}
    if tamper == "changed":
        user = dict(claims, proof="0" * 64)
    elif tamper == "missing":
        user = bare
    else:
        user = stamp_claims(bare, Config.settings["jwt_secret"] + "-other")

    result = _dispatch(query=ME, context={"user": user, "user_id": str(user_id)})

    assert result == {"data": {"me": None}}
    assert not set(resolver_context) & set(IDENTITY_KEYS)
