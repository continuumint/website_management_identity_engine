# -*- coding: utf-8 -*-
"""I-MFA-02: a platform admin disables another account's MFA factor.

``adminDisableMfa`` takes the account and the factor, never the
account's password. Afterwards the factor row is soft-deleted, the
account's ``mfaEnabled`` flag is cleared and a plain password sign-in
issues a token pair again. A factor that belongs to another account,
and a caller who is not a platform admin, are both refused and leave
the factor in place.
"""
from __future__ import annotations

import uuid

import pyotp
from silvaengine_connections import ConnectionPoolManager
from sqlalchemy import text

from website_management_identity_engine.models.exceptions import (
    AuthMfaFactorNotBelongError,
    UserAccessDeniedError,
)
from website_management_identity_engine.tests.conftest import (
    assign_platform_role,
    insert_membership,
    insert_tenant,
    insert_user_with_password,
    login_response,
    result_data,
    run_as,
)

TEST_PASSWORD = "Test-Passw0rd!"
ENABLE_QUERY = """
mutation Enable($input: MfaEnableInput!, $key: ID!) {
  enableMfa(input: $input, idempotencyKey: $key) { factor { id type enabled } secret }
}
"""
VERIFY_QUERY = """
mutation Verify($input: MfaVerifyInput!, $key: ID!) {
  verifyMfa(input: $input, idempotencyKey: $key)
}
"""
ADMIN_DISABLE_QUERY = """
mutation AdminDisable($id: ID!, $factorId: ID!, $key: ID!) {
  adminDisableMfa(id: $id, factorId: $factorId, idempotencyKey: $key) { id mfaEnabled }
}
"""


def _key() -> str:
    return str(uuid.uuid4())


def _platform_admin(username: str = "root") -> uuid.UUID:
    user_id = uuid.uuid4()
    insert_user_with_password(user_id, username, TEST_PASSWORD)
    assign_platform_role(user_id)
    return user_id


def _enrolled_account(username: str) -> tuple[uuid.UUID, str]:
    """An account with one verified TOTP factor; returns the account and the factor id."""
    user_id = uuid.uuid4()
    insert_user_with_password(user_id, username, TEST_PASSWORD)
    session_id = uuid.uuid4()
    enabled = run_as(
        user_id,
        session_id,
        username,
        ENABLE_QUERY,
        {"input": {"type": "TOTP", "name": "Authenticator"}, "key": _key()},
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
            "key": _key(),
        },
    )
    assert result_data(verified, "verifyMfa") is True, verified
    return user_id, enrollment["factor"]["id"]


def _factor_row(factor_id: str) -> dict:
    with ConnectionPoolManager().connection("postgres_main") as conn:
        row = conn.execute(
            text(
                "SELECT user_id, enabled, deleted_at FROM tenant_user_mfa "
                "WHERE id = CAST(:id AS UUID)"
            ),
            {"id": factor_id},
        ).mappings().first()
    return dict(row)


def _mfa_enabled(user_id: uuid.UUID) -> bool:
    with ConnectionPoolManager().connection("postgres_main") as conn:
        row = conn.execute(
            text("SELECT mfa_enabled FROM tenant_user WHERE id = CAST(:id AS UUID)"),
            {"id": str(user_id)},
        ).mappings().first()
    return bool(row["mfa_enabled"])


def _admin_disable(admin_id: uuid.UUID, target_id: uuid.UUID, factor_id: str) -> dict:
    return run_as(
        admin_id,
        uuid.uuid4(),
        "root",
        ADMIN_DISABLE_QUERY,
        {"id": str(target_id), "factorId": factor_id, "key": _key()},
    )


def test_i_mfa_02_platform_admin_disables_another_accounts_factor_without_its_password(clean_tables):
    admin_id = _platform_admin()
    target_id, factor_id = _enrolled_account("mfa-user")
    step = login_response("mfa-user@example.test", TEST_PASSWORD)["data"]["login"]
    assert step["requiresMfa"] is True
    assert _mfa_enabled(target_id) is True

    result = _admin_disable(admin_id, target_id, factor_id)

    assert result_data(result, "adminDisableMfa") == {
        "id": str(target_id),
        "mfaEnabled": False,
    }
    factor = _factor_row(factor_id)
    assert factor["deleted_at"] is not None
    assert factor["enabled"] is True  # the row is removed, not re-labelled
    assert _mfa_enabled(target_id) is False
    signed_in = login_response("mfa-user@example.test", TEST_PASSWORD)["data"]["login"]
    assert signed_in["requiresMfa"] is False
    assert signed_in["authToken"]


def test_i_mfa_02_factor_of_another_account_is_refused(clean_tables):
    admin_id = _platform_admin()
    target_id, _ = _enrolled_account("mfa-target")
    other_id, other_factor_id = _enrolled_account("mfa-other")

    result = _admin_disable(admin_id, target_id, other_factor_id)

    assert result_data(result, "adminDisableMfa") is None
    assert result["errors"][0]["message"] == str(AuthMfaFactorNotBelongError(mfa_id=other_factor_id))
    assert _factor_row(other_factor_id)["deleted_at"] is None
    assert _mfa_enabled(other_id) is True


def test_i_mfa_02_tenant_admin_is_refused(clean_tables):
    tenant_id = insert_tenant()
    tenant_admin_id = uuid.uuid4()
    insert_user_with_password(tenant_admin_id, "tenant-admin", TEST_PASSWORD)
    insert_membership(tenant_admin_id, tenant_id)
    member_id, factor_id = _enrolled_account("mfa-member")
    insert_membership(member_id, tenant_id)

    result = run_as(
        tenant_admin_id,
        uuid.uuid4(),
        "tenant-admin",
        ADMIN_DISABLE_QUERY,
        {"id": str(member_id), "factorId": factor_id, "key": _key()},
        tenant_id=str(tenant_id),
    )

    assert result_data(result, "adminDisableMfa") is None
    assert result["errors"][0]["message"] == str(UserAccessDeniedError())
    assert _factor_row(factor_id)["deleted_at"] is None
    assert _mfa_enabled(member_id) is True
