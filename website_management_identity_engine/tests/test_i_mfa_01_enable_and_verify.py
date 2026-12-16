# -*- coding: utf-8 -*-
"""I-MFA-01: enableMfa issues a factor; the right TOTP code signs in; wrong codes fail.

The MFA session token works exactly once: a code accepted by
``loginWithMfa`` consumes the token, and a second attempt with the same
token is refused.
"""
from __future__ import annotations

import uuid

import pyotp
from silvaengine_connections import ConnectionPoolManager
from sqlalchemy import text

from website_management_identity_engine.models.exceptions import (
    AuthLoginFailedError,
    AuthPasswordMismatchError,
)
from website_management_identity_engine.tests.conftest import (
    insert_user_with_password,
    login_response,
    result_data,
    run_as,
)

ENABLE_QUERY = """
mutation Enable($input: MfaEnableInput!, $key: ID!) {
  enableMfa(input: $input, idempotencyKey: $key) {
    factor { id type enabled }
    secret qrCodeUrl recoveryCodes
  }
}
"""
VERIFY_QUERY = """
mutation Verify($input: MfaVerifyInput!, $key: ID!) {
  verifyMfa(input: $input, idempotencyKey: $key)
}
"""
DISABLE_QUERY = """
mutation Disable($input: MfaDisableInput!, $key: ID!) {
  disableMfa(input: $input, idempotencyKey: $key)
}
"""
MFA_LOGIN_QUERY = """
mutation MfaStep($input: AuthMfaInput!) {
  loginWithMfa(input: $input) {
    authToken refreshToken user { id username } requiresMfa
  }
}
"""
TEST_PASSWORD = "Test-Passw0rd!"
WRONG_CODE = "000000"


def _email(username: str) -> str:
    return f"{username}@example.test"


def _factor_rows(user_id: uuid.UUID) -> list[dict]:
    with ConnectionPoolManager().connection("postgres_main") as conn:
        rows = conn.execute(
            text(
                "SELECT id, secret, enabled, deleted_at FROM tenant_user_mfa "
                "WHERE user_id = CAST(:id AS UUID) ORDER BY created_at"
            ),
            {"id": str(user_id)},
        ).mappings().all()
    return [dict(row) for row in rows]


def _enroll(username: str) -> tuple[uuid.UUID, dict]:
    """Create an account, enroll a verified TOTP factor, and return the enrollment."""
    user_id = uuid.uuid4()
    insert_user_with_password(user_id, username, TEST_PASSWORD)
    session_id = uuid.uuid4()
    enabled = run_as(
        user_id,
        session_id,
        username,
        ENABLE_QUERY,
        {"input": {"type": "TOTP", "name": "Authenticator"}, "key": str(uuid.uuid4())},
    )
    enrollment = enabled["data"]["enableMfa"]
    verified = run_as(
        user_id,
        session_id,
        username,
        VERIFY_QUERY,
        {
            "input": {
                "factorId": enrollment["factor"]["id"],
                "code": pyotp.TOTP(enrollment["secret"]).now(),
            },
            "key": str(uuid.uuid4()),
        },
    )
    assert result_data(verified, "verifyMfa") is True, verified
    return user_id, enrollment


def _pending_login(username: str) -> dict:
    """A ``login`` that answered ``requiresMfa`` for an MFA-enrolled account."""
    step = login_response(_email(username), TEST_PASSWORD)["data"]["login"]
    assert step["requiresMfa"] is True
    assert step["mfaFactors"], "the factor list must be present"
    return step


def _mfa_step(username: str, session_token: str, code: str) -> dict:
    return run_as(
        uuid.uuid4(),
        uuid.uuid4(),
        username,
        MFA_LOGIN_QUERY,
        {"input": {"sessionToken": session_token, "code": code}},
    )


def test_i_mfa_01_enable_returns_factor_secret_qr_and_recovery_codes(clean_tables):
    user_id = uuid.uuid4()
    username = "enroll.user"
    insert_user_with_password(user_id, username, TEST_PASSWORD)

    data = run_as(
        user_id,
        uuid.uuid4(),
        username,
        ENABLE_QUERY,
        {"input": {"type": "TOTP", "name": "Authenticator"}, "key": str(uuid.uuid4())},
    )["data"]["enableMfa"]

    assert data["factor"]["enabled"] is False
    assert data["factor"]["type"] == "TOTP"
    assert data["qrCodeUrl"].startswith("otpauth://totp/")
    assert data["secret"] in data["qrCodeUrl"]
    codes = data["recoveryCodes"]
    assert isinstance(codes, list) and len(codes) == 8
    assert len(set(codes)) == 8
    assert all(len(code) == 10 and code.isalnum() for code in codes)


def test_i_mfa_01_verify_marks_the_factor_active(clean_tables):
    user_id, enrollment = _enroll("verify.user")

    factor = _factor_rows(user_id)[0]
    assert factor["enabled"] is True
    assert str(factor["id"]) == enrollment["factor"]["id"]
    assert enrollment["factor"]["id"]


def test_i_mfa_01_verify_with_a_wrong_code_is_refused(clean_tables):
    user_id = uuid.uuid4()
    username = "verify.bad"
    insert_user_with_password(user_id, username, TEST_PASSWORD)
    enrollment = run_as(
        user_id,
        uuid.uuid4(),
        username,
        ENABLE_QUERY,
        {"input": {"type": "TOTP", "name": "Authenticator"}, "key": str(uuid.uuid4())},
    )["data"]["enableMfa"]

    result = run_as(
        user_id,
        uuid.uuid4(),
        username,
        VERIFY_QUERY,
        {
            "input": {"factorId": enrollment["factor"]["id"], "code": WRONG_CODE},
            "key": str(uuid.uuid4()),
        },
    )

    assert result_data(result, "verifyMfa") is None
    assert result["errors"][0]["message"] == str(
        AuthLoginFailedError("MFA 验证码不正确。")
    )
    assert _factor_rows(user_id)[0]["enabled"] is False


def test_i_mfa_01_the_right_code_signs_in(clean_tables):
    user_id, _ = _enroll("right.user")
    username = "right.user"
    step = _pending_login(username)
    factor = next(f for f in _factor_rows(user_id) if f["enabled"])

    result = _mfa_step(
        username, step["mfaSessionToken"], pyotp.TOTP(factor["secret"]).now()
    )

    signed = result["data"]["loginWithMfa"]
    assert signed["authToken"] and signed["refreshToken"]
    assert signed["requiresMfa"] is False
    assert signed["user"]["id"] == str(user_id)


def test_i_mfa_01_wrong_code_at_the_second_step_is_refused(clean_tables):
    user_id, _ = _enroll("wrong.user")
    username = "wrong.user"
    step = _pending_login(username)

    result = _mfa_step(username, step["mfaSessionToken"], WRONG_CODE)

    assert result_data(result, "loginWithMfa") is None
    assert result["errors"][0]["message"] == str(
        AuthLoginFailedError("MFA 验证码不正确。")
    )


def test_i_mfa_01_mfa_session_token_is_one_time(clean_tables):
    user_id, _ = _enroll("once.user")
    username = "once.user"
    step = _pending_login(username)
    factor = next(f for f in _factor_rows(user_id) if f["enabled"])
    token = step["mfaSessionToken"]
    code = pyotp.TOTP(factor["secret"]).now()

    first = _mfa_step(username, token, code)
    assert first["data"]["loginWithMfa"]["authToken"]

    replay = _mfa_step(username, token, code)

    assert result_data(replay, "loginWithMfa") is None
    assert replay["errors"][0]["message"] == str(
        AuthLoginFailedError("MFA 会话令牌无效或已过期，请重新登录。")
    )


def test_i_mfa_01_recovery_code_signs_in_once(clean_tables):
    user_id, enrollment = _enroll("recovery.user")
    username = "recovery.user"
    code = enrollment["recoveryCodes"][0]

    step = _pending_login(username)
    first = _mfa_step(username, step["mfaSessionToken"], code)
    assert first["data"]["loginWithMfa"]["authToken"]

    again = _pending_login(username)
    replay = _mfa_step(username, again["mfaSessionToken"], code)

    assert result_data(replay, "loginWithMfa") is None


def test_i_mfa_01_disable_mfa_with_the_password_removes_the_factor(clean_tables):
    user_id, enrollment = _enroll("unroll.user")
    username = "unroll.user"

    ok = run_as(
        user_id,
        uuid.uuid4(),
        username,
        DISABLE_QUERY,
        {
            "input": {"factorId": enrollment["factor"]["id"], "password": TEST_PASSWORD},
            "key": str(uuid.uuid4()),
        },
    )
    assert result_data(ok, "disableMfa") is True

    rows = _factor_rows(user_id)
    assert rows and rows[0]["deleted_at"] is not None


def test_i_mfa_01_disable_mfa_with_a_wrong_password_is_refused(clean_tables):
    user_id, enrollment = _enroll("unroll.bad")
    username = "unroll.bad"

    result = run_as(
        user_id,
        uuid.uuid4(),
        username,
        DISABLE_QUERY,
        {
            "input": {
                "factorId": enrollment["factor"]["id"],
                "password": "Not-The-Password-1!",
            },
            "key": str(uuid.uuid4()),
        },
    )

    assert result_data(result, "disableMfa") is None
    assert result["errors"][0]["message"] == str(AuthPasswordMismatchError())
    assert _factor_rows(user_id)[0]["deleted_at"] is None
