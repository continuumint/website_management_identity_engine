# -*- coding: utf-8 -*-
"""``scripts/purge_expired_records.py`` on real PostgreSQL (plan §10, I-1.3).

Expired sessions, sign-in rows and idempotency keys are deleted with the
reference's retention values; rows inside their retention survive, including
one under the platform's empty idempotency scope.
"""
from __future__ import annotations

import os
import pathlib
import subprocess
import sys
import uuid
from datetime import timedelta

import pendulum
from silvaengine_connections import ConnectionPoolManager
from sqlalchemy import text

PROJECT_ROOT = pathlib.Path(__file__).resolve().parents[2]
SCRIPT = PROJECT_ROOT / "scripts" / "purge_expired_records.py"


def run_script(env, *arguments: str):
    return subprocess.run(
        [sys.executable, str(SCRIPT), *arguments],
        cwd=PROJECT_ROOT,
        env=dict(env),
        capture_output=True,
        text=True,
        timeout=180,
    )


def parsed_deleted(result) -> dict:
    last_line = result.stdout.strip().splitlines()[-1].strip()
    return dict(item.split("=", 1) for item in last_line.split(" "))


def insert_session(*, expires_in: timedelta, revoked_in: timedelta | None) -> uuid.UUID:
    session_id = uuid.uuid4()
    with ConnectionPoolManager().connection("postgres_main") as conn:
        conn.execute(
            text(
                """
                INSERT INTO tenant_user_session (
                    id, user_id, refresh_token_hash, ip_address, expires_at, revoked_at
                ) VALUES (
                    CAST(:id AS UUID), CAST(:user_id AS UUID), :token_hash,
                    '127.0.0.1', :expires_at, :revoked_at
                )
                """
            ),
            {
                "id": str(session_id),
                "user_id": str(uuid.uuid4()),
                "token_hash": uuid.uuid4().hex + uuid.uuid4().hex,
                "expires_at": pendulum.now("UTC") + expires_in,
                "revoked_at": pendulum.now("UTC") + revoked_in if revoked_in is not None else None,
            },
        )
    return session_id


def insert_login_attempt(*, created_in: timedelta) -> uuid.UUID:
    attempt_id = uuid.uuid4()
    with ConnectionPoolManager().connection("postgres_main") as conn:
        conn.execute(
            text(
                """
                INSERT INTO tenant_user_login_attempt (id, account, status, ip_address, created_at)
                VALUES (CAST(:id AS UUID), :account, 'FAILED_INVALID_PASSWORD', '127.0.0.1', :created_at)
                """
            ),
            {
                "id": str(attempt_id),
                "account": f"{uuid.uuid4().hex}@example.test",
                "created_at": pendulum.now("UTC") + created_in,
            },
        )
    return attempt_id


def insert_idempotency(scope: str, *, created_in: timedelta) -> None:
    with ConnectionPoolManager().connection("postgres_main") as conn:
        conn.execute(
            text(
                """
                INSERT INTO tenant_idempotency_record (
                    idempotency_scope, idempotency_key, mutation_name, created_at
                ) VALUES (:scope, :key, 'CreateUser', :created_at)
                """
            ),
            {
                "scope": scope,
                "key": uuid.uuid4().hex,
                "created_at": pendulum.now("UTC") + created_in,
            },
        )


def count_all(table: str) -> int:
    with ConnectionPoolManager().connection("postgres_main") as conn:
        row = conn.execute(text(f"SELECT count(*) AS n FROM {table}")).mappings().first()
    return int(row["n"]) if row else 0


def row_exists(table: str, row_id: object) -> bool:
    with ConnectionPoolManager().connection("postgres_main") as conn:
        row = conn.execute(
            text(f"SELECT count(*) AS n FROM {table} WHERE id::text = :id AND TRUE"),
            {"id": str(row_id)},
        ).mappings().first()
    return bool(row and row["n"])


def test_purge_deletes_expired_rows_only(clean_tables):
    expired_session, revoked_session, fresh_session, fresh_revoked = (
        insert_session(**case)
        for case in (
            {"expires_in": -timedelta(days=40), "revoked_in": None},
            {"expires_in": timedelta(days=30), "revoked_in": -timedelta(days=40)},
            {"expires_in": timedelta(hours=1), "revoked_in": None},
            {"expires_in": timedelta(hours=1), "revoked_in": -timedelta(hours=1)},
        )
    )
    old_attempt = insert_login_attempt(created_in=-timedelta(days=200))
    fresh_attempt = insert_login_attempt(created_in=-timedelta(hours=1))
    insert_idempotency("tenant-a", created_in=-timedelta(days=8))
    insert_idempotency("", created_in=-timedelta(days=8))
    insert_idempotency("tenant-a", created_in=-timedelta(hours=1))

    result = run_script(os.environ)

    assert result.returncode == 0, result.stderr
    deleted = parsed_deleted(result)
    assert int(deleted["sessions"]) == 2
    assert int(deleted["login_attempts"]) == 1
    assert int(deleted["idempotency"]) == 2

    assert not row_exists("tenant_user_session", expired_session)
    assert not row_exists("tenant_user_session", revoked_session)
    assert row_exists("tenant_user_session", fresh_session)
    assert row_exists("tenant_user_session", fresh_revoked)
    assert not row_exists("tenant_user_login_attempt", old_attempt)
    assert row_exists("tenant_user_login_attempt", fresh_attempt)
    assert count_all("tenant_idempotency_record") == 1


def test_purge_accepts_a_shorter_retention(clean_tables):
    nearly_expiring = insert_session(
        expires_in=-timedelta(minutes=5), revoked_in=None
    )
    recent_attempt = insert_login_attempt(created_in=-timedelta(minutes=5))
    recent_key = insert_idempotency("tenant-b", created_in=-timedelta(hours=1))

    result = run_script(
        os.environ, "--session-days", "0", "--login-attempt-days", "0", "--idempotency-days", "0"
    )

    assert result.returncode == 0, result.stderr
    deleted = parsed_deleted(result)
    assert int(deleted["sessions"]) == 1
    assert int(deleted["login_attempts"]) == 1
    assert int(deleted["idempotency"]) == 1
    assert not row_exists("tenant_user_session", nearly_expiring)
    assert not row_exists("tenant_user_login_attempt", recent_attempt)
    assert count_all("tenant_idempotency_record") == 0


def test_purge_requires_the_database_url():
    env = {name: value for name, value in os.environ.items() if name != "WMI_DATABASE_URL"}
    result = subprocess.run(
        [sys.executable, str(SCRIPT)],
        cwd=PROJECT_ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert result.returncode == 2
    assert "WMI_DATABASE_URL is not set" in result.stderr
