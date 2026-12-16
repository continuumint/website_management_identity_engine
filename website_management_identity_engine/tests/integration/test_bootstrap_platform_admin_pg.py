# -*- coding: utf-8 -*-
"""``scripts/bootstrap_platform_admin.py`` on the real PostgreSQL (plan §10, I-0.3)."""
from __future__ import annotations

import os
import pathlib
import subprocess
import sys
import uuid
from datetime import datetime, timedelta, timezone

import pytest
from silvaengine_connections import ConnectionPoolManager
from sqlalchemy import text

from website_management_identity_engine.tests.conftest import (
    assign_platform_role,
    insert_user,
)
from website_management_identity_engine.utils.security import verify_password
from website_management_identity_engine.utils.utils import PLATFORM_SUPER_ADMIN_CODE

PROJECT_ROOT = pathlib.Path(__file__).resolve().parents[3]
SCRIPT = PROJECT_ROOT / "scripts" / "bootstrap_platform_admin.py"
PASSWORD = "Boot-strap-Admin-2026!"


def run_script(wmi_settings: dict, *arguments: str, password: str | None = PASSWORD):
    env = dict(os.environ)
    env.update(wmi_settings)
    if password is None:
        env.pop("WMI_ADMIN_PASSWORD", None)
    else:
        env["WMI_ADMIN_PASSWORD"] = password
    return subprocess.run(
        [sys.executable, str(SCRIPT), *arguments],
        cwd=PROJECT_ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=180,
    )


def run_script_without(wmi_settings: dict, name: str):
    env = dict(os.environ)
    env.update(wmi_settings)
    env["WMI_ADMIN_PASSWORD"] = PASSWORD
    env.pop(name, None)
    return subprocess.run(
        [sys.executable, str(SCRIPT), "--email", "root@example.test", "--display-name", "Root"],
        cwd=PROJECT_ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=180,
    )


def fetch(sql: str, params: dict | None = None) -> list[dict]:
    with ConnectionPoolManager().connection("postgres_main") as conn:
        rows = conn.execute(text(sql), params or {}).mappings().all()
    return [dict(row) for row in rows]


def counts() -> tuple[int, int]:
    users = fetch("SELECT count(*) AS n FROM tenant_user")[0]["n"]
    assignments = fetch("SELECT count(*) AS n FROM tenant_perm_user_role")[0]["n"]
    return int(users), int(assignments)


def test_empty_database_gets_the_first_platform_admin(clean_tables, wmi_settings):
    assert counts() == (0, 0)

    result = run_script(wmi_settings, "--email", "root@example.test", "--display-name", "Root Admin")

    assert result.returncode == 0, result.stderr
    assert PASSWORD not in result.stdout + result.stderr
    lines = result.stdout.strip().splitlines()
    assert len(lines) == 1

    users = fetch(
        "SELECT id, username, display_name, email, status, password_hash, tenant_id, "
        "email_verified, deleted_at FROM tenant_user"
    )
    assert len(users) == 1
    user = users[0]
    assert str(user["id"]) in lines[0]
    assert user["username"] == "root"
    assert user["display_name"] == "Root Admin"
    assert user["email"] == "root@example.test"
    assert user["status"] == "ACTIVE"
    assert user["tenant_id"] is None
    assert user["deleted_at"] is None
    assert user["email_verified"] is True
    assert user["password_hash"].startswith("$argon2id$")
    assert verify_password(PASSWORD, user["password_hash"])
    assert not verify_password(PASSWORD + "x", user["password_hash"])

    assignments = fetch(
        "SELECT ur.user_id, r.code, r.tenant_id, ur.valid_from, ur.valid_to "
        "FROM tenant_perm_user_role ur JOIN tenant_perm_role r ON r.id = ur.role_id"
    )
    assert len(assignments) == 1
    assert str(assignments[0]["user_id"]) == str(user["id"])
    assert assignments[0]["code"] == PLATFORM_SUPER_ADMIN_CODE
    assert assignments[0]["tenant_id"] is None


def test_username_option_replaces_the_email_local_part(clean_tables, wmi_settings):
    result = run_script(
        wmi_settings, "--email", "root@example.test", "--display-name", "Root", "--username", "boss"
    )

    assert result.returncode == 0, result.stderr
    assert [row["username"] for row in fetch("SELECT username FROM tenant_user")] == ["boss"]


def test_second_run_exits_1_and_changes_nothing(clean_tables, wmi_settings):
    first = run_script(wmi_settings, "--email", "root@example.test", "--display-name", "Root")
    assert first.returncode == 0, first.stderr
    before = counts()
    assert before == (1, 1)

    second = run_script(wmi_settings, "--email", "second@example.test", "--display-name", "Second")

    assert second.returncode == 1
    assert counts() == before
    assert PASSWORD not in second.stdout + second.stderr


@pytest.mark.parametrize(
    "weak",
    ["short", "NoSymbolPassword1234", "lowercase-2026!", "UPPER-2026!"],
)
def test_weak_password_exits_2_and_creates_nothing(clean_tables, wmi_settings, weak):
    result = run_script(
        wmi_settings, "--email", "weak@example.test", "--display-name", "Weak", password=weak
    )

    assert result.returncode == 2
    assert counts() == (0, 0)
    assert weak not in result.stdout + result.stderr


@pytest.mark.parametrize(
    "name", ["WMI_ADMIN_PASSWORD", "WMI_DATABASE_URL", "WMI_JWT_SECRET", "WMI_REDIS_URL"]
)
def test_missing_variable_exits_2_and_creates_nothing(clean_tables, wmi_settings, name):
    result = run_script_without(wmi_settings, name)

    assert result.returncode == 2
    assert name in result.stderr
    assert counts() == (0, 0)
    assert PASSWORD not in result.stdout + result.stderr


def test_existing_email_exits_2_and_creates_nothing(clean_tables, wmi_settings):
    insert_user(uuid.uuid4(), "taken")
    before = counts()
    assert before == (1, 0)

    result = run_script(wmi_settings, "--email", "taken@example.test", "--display-name", "Taken")

    assert result.returncode == 2
    assert counts() == before


def test_existing_username_exits_2_and_creates_nothing(clean_tables, wmi_settings):
    insert_user(uuid.uuid4(), "taken")
    before = counts()

    result = run_script(
        wmi_settings, "--email", "other@example.test", "--display-name", "Other", "--username", "taken"
    )

    assert result.returncode == 2
    assert counts() == before


def test_deactivated_assignment_does_not_count_as_platform_admin(clean_tables, wmi_settings):
    past = uuid.uuid4()
    insert_user(past, "former-admin")
    assign_platform_role(past)
    with ConnectionPoolManager().connection("postgres_main") as conn:
        conn.execute(
            text("UPDATE tenant_perm_user_role SET valid_to = now() - interval '1 day' WHERE user_id = :user_id"),
            {"user_id": str(past)},
        )

    result = run_script(wmi_settings, "--email", "root@example.test", "--display-name", "Root")

    assert result.returncode == 0, result.stderr
    assert counts() == (2, 2)


def test_assignment_that_has_not_started_does_not_count_as_platform_admin(clean_tables, wmi_settings):
    future = uuid.uuid4()
    insert_user(future, "future-admin")
    assign_platform_role(
        future, valid_from=datetime.now(timezone.utc) + timedelta(days=1)
    )

    result = run_script(wmi_settings, "--email", "root@example.test", "--display-name", "Root")

    assert result.returncode == 0, result.stderr
    assert counts() == (2, 2)
