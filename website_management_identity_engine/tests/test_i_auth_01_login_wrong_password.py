# -*- coding: utf-8 -*-
"""I-AUTH-01: the four sign-in failure cases answer the same ``AuthLoginFailedError``.

Unknown email, wrong password, a disabled account and a locked account are
indistinguishable in the response: they share one error class, one error
code and one message. The test asserts the full message equality so the
uniformity itself is what is proven, not an incidental detail.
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


def test_i_auth_01_wrong_password(clean_tables):
    user_id = uuid.uuid4()
    username = "wrong.pw"
    email = f"{username}@example.test"
    insert_user_with_password(user_id, username, TEST_PASSWORD)

    result = login_response(email, "Not-The-Password-1!")

    assert result_data(result, "login") is None
    assert result["errors"][0]["message"] == UNIFORM_MESSAGE


def test_i_auth_01_unknown_email(clean_tables):
    result = login_response("nobody@example.test", TEST_PASSWORD)

    assert result_data(result, "login") is None
    assert result["errors"][0]["message"] == UNIFORM_MESSAGE


def test_i_auth_01_disabled_account(clean_tables):
    user_id = uuid.uuid4()
    username = "disabled"
    email = f"{username}@example.test"
    insert_user_with_password(user_id, username, TEST_PASSWORD, status="DISABLED")

    result = login_response(email, TEST_PASSWORD)

    assert result_data(result, "login") is None
    assert result["errors"][0]["message"] == UNIFORM_MESSAGE


def test_i_auth_01_locked_account(clean_tables):
    user_id = uuid.uuid4()
    username = "locked"
    email = f"{username}@example.test"
    insert_user_with_password(user_id, username, TEST_PASSWORD, status="LOCKED")

    result = login_response(email, TEST_PASSWORD)

    assert result_data(result, "login") is None
    assert result["errors"][0]["message"] == UNIFORM_MESSAGE
