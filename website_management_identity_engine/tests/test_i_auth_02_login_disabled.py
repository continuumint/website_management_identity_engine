# -*- coding: utf-8 -*-
"""I-AUTH-02: every non-ACTIVE account is refused the same way; ACTIVE signs in.

A PENDING, DISABLED, DEACTIVATED or LOCKED account answers one uniform
``AuthLoginFailedError``; only the ACTIVE account is given a token pair.
"""
from __future__ import annotations

import uuid

from website_management_identity_engine.models.exceptions import AuthLoginFailedError
from website_management_identity_engine.tests.conftest import (
    insert_user_with_password,
    login_response,
    result_data,
)

UNIFORM_MESSAGE = str(AuthLoginFailedError())
TEST_PASSWORD = "Test-Passw0rd!"


def test_i_auth_02_pending_account_is_refused(clean_tables):
    user_id = uuid.uuid4()
    email = f"pending@example.test"
    insert_user_with_password(user_id, "pending", TEST_PASSWORD, status="PENDING")

    result = login_response(email, TEST_PASSWORD)

    assert result_data(result, "login") is None
    assert result["errors"][0]["message"] == UNIFORM_MESSAGE


def test_i_auth_02_disabled_account_is_refused(clean_tables):
    user_id = uuid.uuid4()
    email = f"disabled@example.test"
    insert_user_with_password(user_id, "disabled", TEST_PASSWORD, status="DISABLED")

    result = login_response(email, TEST_PASSWORD)

    assert result_data(result, "login") is None
    assert result["errors"][0]["message"] == UNIFORM_MESSAGE


def test_i_auth_02_deactivated_account_is_refused(clean_tables):
    user_id = uuid.uuid4()
    email = f"deact@example.test"
    insert_user_with_password(user_id, "deact", TEST_PASSWORD, status="DEACTIVATED")

    result = login_response(email, TEST_PASSWORD)

    assert result_data(result, "login") is None
    assert result["errors"][0]["message"] == UNIFORM_MESSAGE


def test_i_auth_02_locked_account_is_refused(clean_tables):
    user_id = uuid.uuid4()
    email = f"locked@example.test"
    insert_user_with_password(user_id, "locked", TEST_PASSWORD, status="LOCKED")

    result = login_response(email, TEST_PASSWORD)

    assert result_data(result, "login") is None
    assert result["errors"][0]["message"] == UNIFORM_MESSAGE


def test_i_auth_02_active_account_answers_a_token_pair(clean_tables):
    user_id = uuid.uuid4()
    email = f"active@example.test"
    insert_user_with_password(user_id, "active", TEST_PASSWORD)

    result = login_response(email, TEST_PASSWORD)

    data = result["data"]["login"]
    assert data["authToken"]
    assert data["refreshToken"]
    assert data["user"]["id"] == str(user_id)
    assert data["requiresMfa"] is False
