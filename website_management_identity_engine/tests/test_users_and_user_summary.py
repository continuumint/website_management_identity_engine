# -*- coding: utf-8 -*-
"""Plan §8.1 account reads: ``users`` page and ``userSummaryByEmail``.

Eleven assertions, each test names what it proves. Every test runs against
the real PostgreSQL the suite already targets; ``clean_tables`` empties the
eleven tables and reseeds the platform role before each test.
"""
from __future__ import annotations

import pathlib
import uuid

from website_management_identity_engine.models.exceptions import (
    UserAccessDeniedError,
    UserValidationFailedError,
)
from website_management_identity_engine.queries.user_queries import (
    USERS_MAX_PAGE_SIZE,
)
from website_management_identity_engine.tests.conftest import (
    assign_platform_role,
    insert_membership,
    insert_tenant,
    insert_user,
    result_data,
    run_as,
    run_graphql,
)

PROJECT_ROOT = pathlib.Path(__file__).resolve().parents[2]
SNAPSHOT = PROJECT_ROOT / "schema_snapshot.graphql"

USERS_QUERY = """
query Users($filter: UserFilterInput, $first: Int, $after: Int) {
  users(filter: $filter, first: $first, after: $after) {
    items { id username displayName email status }
    total limit offset
  }
}
"""
USER_SUMMARY_QUERY = """
query Summary($email: String!) {
  userSummaryByEmail(email: $email) {
    id username email displayName status
  }
}
"""


def _run(user_id: uuid.UUID, username: str, query: str, variables: dict | None = None,
         tenant_id: str | None = None) -> dict:
    return run_as(user_id, uuid.uuid4(), username, query, variables, tenant_id=tenant_id)


def _platform_admin(username: str = "root.admin") -> uuid.UUID:
    uid = uuid.uuid4()
    insert_user(uid, username, display_name="Root")
    assign_platform_role(uid)
    return uid


def _tenant_admin(tenant_id: uuid.UUID, username: str, *,
                  primary: bool = False) -> uuid.UUID:
    uid = uuid.uuid4()
    insert_user(uid, username)
    insert_membership(uid, tenant_id, is_primary=primary)
    return uid


def _message(result: dict) -> str:
    return result["errors"][0]["message"]


def _first_message(result: dict) -> str | None:
    errors = result.get("errors") or []
    return errors[0]["message"] if errors else None


def test_users_platform_admin_sees_every_account_including_no_tenant(clean_tables):
    tenant = insert_tenant(name="Northwind")
    admin = _platform_admin("root.admin")
    in_tenant_uid = uuid.uuid4(); insert_user(in_tenant_uid, "in.tenant")
    insert_membership(in_tenant_uid, tenant)
    loner_uid = uuid.uuid4(); insert_user(loner_uid, "loner", display_name="Loner Account")
    south_tenant = insert_tenant(name="Southwind")
    south_uid = uuid.uuid4(); insert_user(south_uid, "south.admin")
    insert_membership(south_uid, south_tenant)

    result = _run(admin, "root.admin", USERS_QUERY, {})
    page = result["data"]["users"]
    usernames = {item["username"] for item in page["items"]}

    assert page["total"] == 4
    assert page["limit"] == 20
    assert page["offset"] == 0
    assert usernames == {"root.admin", "in.tenant", "loner", "south.admin"}

    loner = next(item for item in page["items"] if item["username"] == "loner")
    assert loner["displayName"] == "Loner Account"
    assert loner["status"] == "ACTIVE"
    assert loner["email"] == "loner@example.test"


def test_users_tenant_admin_sees_only_selected_tenant_members(clean_tables):
    tenant_a = insert_tenant(name="Northwind")
    tenant_b = insert_tenant(name="Southwind")
    admin_a = _tenant_admin(tenant_a, "admin.a", primary=True)
    admin_b = _tenant_admin(tenant_b, "admin.b", primary=True)
    member_a_uid = uuid.uuid4(); insert_user(member_a_uid, "member.a")
    insert_membership(member_a_uid, tenant_a)

    result = _run(admin_a, "admin.a", USERS_QUERY, {}, tenant_id=str(tenant_a))
    page = result["data"]["users"]
    usernames = {item["username"] for item in page["items"]}

    assert page["total"] == 2
    assert usernames == {"admin.a", "member.a"}
    assert "admin.b" not in usernames


def test_users_plain_signer_sees_only_self(clean_tables):
    other_uid = uuid.uuid4(); insert_user(other_uid, "other.person")
    me_uid = uuid.uuid4(); insert_user(me_uid, "me.person")

    result = _run(me_uid, "me.person", USERS_QUERY, {})

    page = result["data"]["users"]
    assert page["total"] == 1
    assert [item["username"] for item in page["items"]] == ["me.person"]


def test_users_no_identity_is_refused(clean_tables):
    result = run_graphql(USERS_QUERY, {})

    assert result_data(result, "users") is None
    assert _message(result) == str(UserAccessDeniedError(action="users"))


def test_users_first_above_200_is_refused_and_negative_offset_is_refused(clean_tables):
    admin = _platform_admin()

    too_big = _run(admin, "root.admin", USERS_QUERY, {"first": 201})
    assert result_data(too_big, "users") is None
    assert _message(too_big) == str(
        UserValidationFailedError(
            message=f"first 必须是 1 到 {USERS_MAX_PAGE_SIZE} 之间的整数。"
        )
    )

    negative = _run(admin, "root.admin", USERS_QUERY, {"after": -1})
    assert result_data(negative, "users") is None
    assert _message(negative) == str(
        UserValidationFailedError(message="after 不能为负数。")
    )


def test_users_search_matches_display_name_case_insensitive_and_excludes_unrelated(clean_tables):
    admin = _platform_admin()
    target_uid = uuid.uuid4(); insert_user(target_uid, "target.user",
                                           display_name="Casey Display")
    other_uid = uuid.uuid4(); insert_user(other_uid, "other.user",
                                          display_name="Other Person")

    result = _run(admin, "root.admin", USERS_QUERY, {"filter": {"search": "casey"}})
    page = result["data"]["users"]
    usernames = {item["username"] for item in page["items"]}

    assert "target.user" in usernames
    assert "other.user" not in usernames
    assert "root.admin" not in usernames


def test_users_tenant_admin_filtering_other_tenant_gets_empty_page(clean_tables):
    tenant_a = insert_tenant(name="Northwind")
    tenant_b = insert_tenant(name="Southwind")
    admin_a = _tenant_admin(tenant_a, "admin.a", primary=True)
    member_b_uid = uuid.uuid4(); insert_user(member_b_uid, "member.b")
    insert_membership(member_b_uid, tenant_b)

    result = _run(
        admin_a, "admin.a", USERS_QUERY,
        {"filter": {"tenantId": str(tenant_b)}},
        tenant_id=str(tenant_a),
    )
    page = result["data"]["users"]

    assert page["total"] == 0
    assert page["items"] == []
    assert page["limit"] == 20
    assert page["offset"] == 0


def test_users_platform_admin_filter_by_role_returns_only_holders(clean_tables):
    admin = _platform_admin("admin.user")
    holder_uid = uuid.uuid4(); insert_user(holder_uid, "holder.user")
    assign_platform_role(holder_uid)
    non_holder_uid = uuid.uuid4(); insert_user(non_holder_uid, "non.holder")

    result = _run(admin, "admin.user", USERS_QUERY,
                  {"filter": {"role": "platform:super_admin"}})
    page = result["data"]["users"]
    usernames = {item["username"] for item in page["items"]}

    assert "admin.user" in usernames
    assert "holder.user" in usernames
    assert "non.holder" not in usernames


def test_user_summary_by_email_platform_admin_returns_five_fields(clean_tables):
    admin = _platform_admin()
    target_uid = uuid.uuid4(); insert_user(target_uid, "target.user",
                                           display_name="Target Display")

    result = _run(admin, "root.admin", USER_SUMMARY_QUERY,
                  {"email": "target.user@example.test"})
    summary = result["data"]["userSummaryByEmail"]

    assert summary is not None
    assert set(summary.keys()) == {"id", "username", "email", "displayName", "status"}
    assert summary["id"] == str(target_uid)
    assert summary["username"] == "target.user"
    assert summary["email"] == "target.user@example.test"
    assert summary["displayName"] == "Target Display"
    assert summary["status"] == "ACTIVE"

    sdl = SNAPSHOT.read_text(encoding="utf-8")
    block = sdl.split("type UserSummaryByEmailType {", 1)[1].split("}", 1)[0]
    for field in ("id", "username", "email", "displayName", "status"):
        assert field in block, f"UserSummaryByEmailType missing {field}"
    for forbidden in ("passwordHash", "phone", "roles", "tenantId"):
        assert forbidden not in block, (
            f"UserSummaryByEmailType must not expose {forbidden}"
        )


def test_user_summary_by_email_tenant_admin_is_refused(clean_tables):
    tenant = insert_tenant(name="Northwind")
    admin = _tenant_admin(tenant, "admin.a")
    target_uid = uuid.uuid4(); insert_user(target_uid, "target.user")

    result = _run(
        admin, "admin.a", USER_SUMMARY_QUERY,
        {"email": "target.user@example.test"},
        tenant_id=str(tenant),
    )
    assert result_data(result, "userSummaryByEmail") is None
    assert _message(result) == str(
        UserAccessDeniedError(action="userSummaryByEmail")
    )


def test_user_summary_by_email_unknown_email_returns_null(clean_tables):
    admin = _platform_admin()

    result = _run(admin, "root.admin", USER_SUMMARY_QUERY,
                  {"email": "nobody@example.test"})

    assert result["data"]["userSummaryByEmail"] is None
    assert _first_message(result) is None
