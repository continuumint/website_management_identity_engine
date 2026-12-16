#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Delete expired operational records (plan §10, package I-1.3).

This is the reference ``PurgeExpiredOperationalRecords`` as a script instead
of a GraphQL operation (plan §4.1); it holds the SQL of the reference
``models/ops_purge.py`` for the three tables this project keeps:

- ``tenant_user_session``       sessions expired or revoked over 30 days ago
- ``tenant_user_login_attempt`` sign-in rows older than 180 days
- ``tenant_idempotency_record`` replay keys older than 7 days

The server carries no context that would select the idempotency scope, so the
script purges every scope, including the platform-level one. Deletions run in
batches (ctid, 1,000 rows each, 10,000 rows per rule per run) so no single
transaction locks a bulk delete.

Run from the project root; ``WMI_DATABASE_URL`` is required:

    python scripts/purge_expired_records.py

Exit code 0 when the deletions ran, 2 when the environment is unusable.
"""
from __future__ import annotations

import argparse
import os
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

import pendulum  # noqa: E402
from sqlalchemy import create_engine, text  # noqa: E402

ENV_DATABASE_URL = "WMI_DATABASE_URL"

# Retention in seconds, the reference's DB-D5 values: idempotency 7 days,
# sessions 30 days, sign-in rows 180 days.
RETENTION_SECONDS_IDEMPOTENCY = 604800
RETENTION_SECONDS_SESSION = 2_592_000
RETENTION_SECONDS_LOGIN_ATTEMPT = 15_552_000

BATCH_SIZE = 1000
MAX_DELETE_PER_RULE = 10_000

SQL_PURGE_SESSION_BATCH = """
DELETE FROM tenant_user_session
WHERE ctid IN (
    SELECT ctid FROM tenant_user_session
    WHERE expires_at < :cutoff OR revoked_at < :cutoff
    LIMIT :batch
)
"""

SQL_PURGE_LOGIN_ATTEMPT_BATCH = """
DELETE FROM tenant_user_login_attempt
WHERE ctid IN (
    SELECT ctid FROM tenant_user_login_attempt
    WHERE created_at < :cutoff
    LIMIT :batch
)
"""

SQL_PURGE_IDEMPOTENCY_BATCH = """
DELETE FROM tenant_idempotency_record
WHERE ctid IN (
    SELECT ctid FROM tenant_idempotency_record
    WHERE created_at < :cutoff
    LIMIT :batch
)
"""


def delete_in_batches(conn, sql: str, cutoff, batch_size: int, max_delete: int) -> int:
    """Run one batched DELETE rule; commits after every batch."""
    total = 0
    while total < max_delete:
        batch = min(batch_size, max_delete - total)
        deleted = conn.execute(text(sql), {"cutoff": cutoff, "batch": batch}).rowcount or 0
        conn.commit()
        total += deleted
        if deleted < batch:
            break
    return total


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Delete expired sessions, sign-in rows and idempotency keys.",
    )
    parser.add_argument(
        "--session-days", type=int, default=None,
        help="session retention in days (default 30)",
    )
    parser.add_argument(
        "--login-attempt-days", type=int, default=None,
        help="sign-in row retention in days (default 180)",
    )
    parser.add_argument(
        "--idempotency-days", type=int, default=None,
        help="idempotency key retention in days (default 7)",
    )
    parser.add_argument("--batch-size", type=int, default=BATCH_SIZE)
    parser.add_argument("--max-delete", type=int, default=MAX_DELETE_PER_RULE)
    arguments = parser.parse_args()

    url = os.environ.get(ENV_DATABASE_URL)
    if not url:
        print(f"error: {ENV_DATABASE_URL} is not set", file=sys.stderr)
        return 2

    now = pendulum.now("UTC")
    day = 86_400
    rules = (
        (
            "sessions",
            SQL_PURGE_SESSION_BATCH,
            now.subtract(seconds=arguments.session_days * day if arguments.session_days is not None else RETENTION_SECONDS_SESSION),
        ),
        (
            "login_attempts",
            SQL_PURGE_LOGIN_ATTEMPT_BATCH,
            now.subtract(days=arguments.login_attempt_days) if arguments.login_attempt_days is not None else now.subtract(seconds=RETENTION_SECONDS_LOGIN_ATTEMPT),
        ),
        (
            "idempotency",
            SQL_PURGE_IDEMPOTENCY_BATCH,
            now.subtract(days=arguments.idempotency_days) if arguments.idempotency_days is not None else now.subtract(seconds=RETENTION_SECONDS_IDEMPOTENCY),
        ),
    )

    engine = create_engine(url, pool_pre_ping=True)
    deleted = {}
    try:
        with engine.connect() as conn:
            for label, sql, cutoff in rules:
                deleted[label] = delete_in_batches(
                    conn, sql, cutoff, arguments.batch_size, arguments.max_delete
                )
    finally:
        engine.dispose()

    print(
        f"sessions={deleted['sessions']} login_attempts={deleted['login_attempts']} "
        f"idempotency={deleted['idempotency']}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
