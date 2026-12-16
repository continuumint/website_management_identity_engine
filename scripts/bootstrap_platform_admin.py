#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Create the first platform admin of a fresh deployment (plan §10, I-0.3).

A new database holds no account, and ``assignUserRole`` accepts only a caller
who already holds ``platform:super_admin``. This script writes the first
account and its role assignment directly in PostgreSQL, in one transaction.
When an account already holds an active assignment of that role, it changes
nothing and exits with code 1. Run from the project root:

    WMI_ADMIN_PASSWORD=... python scripts/bootstrap_platform_admin.py \\
        --email <address> --display-name <name> [--username <name>]

The password is read from ``WMI_ADMIN_PASSWORD`` only and is never printed.
``WMI_DATABASE_URL``, ``WMI_JWT_SECRET`` and ``WMI_REDIS_URL`` are the
variables the module's local harness and tests use. Exit codes: 0 the account
was created, 1 a platform admin already exists, 2 nothing was created.
"""

from __future__ import annotations

import argparse
import logging
import os
import pathlib
import sys
import uuid

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from sqlalchemy import create_engine, text  # noqa: E402
from sqlalchemy.exc import DBAPIError  # noqa: E402

from website_management_identity_engine.handlers.config import (  # noqa: E402
    Config,
    redis_setting,
)
from website_management_identity_engine.utils.security import (  # noqa: E402
    PASSWORD_SPECIAL_CHARS,
    hash_password,
)
from website_management_identity_engine.utils.utils import (  # noqa: E402
    ALL_TABLES,
    PLATFORM_SUPER_ADMIN_CODE,
)

ENV_DATABASE_URL = "WMI_DATABASE_URL"
ENV_PASSWORD = "WMI_ADMIN_PASSWORD"
ENV_JWT_SECRET = "WMI_JWT_SECRET"
ENV_REDIS_URL = "WMI_REDIS_URL"

SQL_TABLES = """
SELECT table_name FROM information_schema.tables
WHERE table_schema = current_schema() AND table_name = ANY(:names)
"""

# Mirrors the authorizer's ``is_admin``: the role has no tenant and is ACTIVE,
# the account is not deleted and the assignment is within its validity period.
SQL_PLATFORM_ADMIN_EXISTS = """
SELECT u.id
FROM tenant_perm_user_role ur
JOIN tenant_perm_role r ON r.id = ur.role_id
JOIN tenant_user u ON u.id = ur.user_id
WHERE r.code = :code
  AND r.tenant_id IS NULL
  AND r.status = 'ACTIVE'
  AND r.deleted_at IS NULL
  AND u.deleted_at IS NULL
  AND (ur.valid_from IS NULL OR ur.valid_from <= now())
  AND (ur.valid_to IS NULL OR ur.valid_to > now())
LIMIT 1
"""

SQL_EMAIL_EXISTS = """
SELECT 1 FROM tenant_user WHERE email = :email AND deleted_at IS NULL
"""

SQL_USERNAME_EXISTS = """
SELECT 1 FROM tenant_user WHERE username = :username AND deleted_at IS NULL
"""

SQL_ROLE_ID = """
SELECT id FROM tenant_perm_role
WHERE code = :code AND tenant_id IS NULL AND deleted_at IS NULL
"""

SQL_INSERT_USER = """
INSERT INTO tenant_user (
    id, username, display_name, password_hash, password_changed_at, email,
    status, email_verified, created_by
) VALUES (
    CAST(:id AS UUID), :username, :display_name, :password_hash, now(), :email,
    'ACTIVE', TRUE, CAST(:id AS UUID)
)
"""

SQL_INSERT_USER_ROLE = """
INSERT INTO tenant_perm_user_role (user_id, role_id)
VALUES (CAST(:user_id AS UUID), CAST(:role_id AS UUID))
"""


def password_problems(password: str) -> list[str]:
    """Return the password rules of ``Config`` the password does not meet."""
    problems = []
    if len(password) < Config.DEFAULT_PASSWORD_MIN_LENGTH:
        problems.append(f"at least {Config.DEFAULT_PASSWORD_MIN_LENGTH} characters")
    if Config.DEFAULT_PASSWORD_REQUIRE_UPPERCASE and not any(c.isupper() for c in password):
        problems.append("an uppercase letter")
    if Config.DEFAULT_PASSWORD_REQUIRE_DIGIT and not any(c.isdigit() for c in password):
        problems.append("a digit")
    if Config.DEFAULT_PASSWORD_REQUIRE_SYMBOL and not any(c in PASSWORD_SPECIAL_CHARS for c in password):
        problems.append("a symbol")
    return problems


def main() -> int:
    parser = argparse.ArgumentParser(description="Create the first platform admin account.")
    parser.add_argument("--email", required=True)
    parser.add_argument("--display-name", required=True)
    parser.add_argument("--username", help="defaults to the local part of the e-mail")
    args = parser.parse_args()

    values = {}
    for name in (ENV_DATABASE_URL, ENV_PASSWORD, ENV_JWT_SECRET, ENV_REDIS_URL):
        if not os.environ.get(name):
            print(f"error: {name} is not set", file=sys.stderr)
            return 2
        values[name] = os.environ[name]

    # The script reports its own results; the module's start-up logging stays quiet.
    logger = logging.getLogger("website_management_identity_engine.bootstrap")
    logger.addHandler(logging.NullHandler())
    logger.propagate = False
    try:
        Config.initialize(
            logger,
            db_backend="postgresql",
            database_url=values[ENV_DATABASE_URL],
            jwt_secret=values[ENV_JWT_SECRET],
            redis=redis_setting(values[ENV_REDIS_URL]),
        )
    except (ValueError, RuntimeError, DBAPIError) as error:
        print(f"error: {error}; nothing changed", file=sys.stderr)
        return 2

    email = args.email.strip()
    local, at, _ = email.partition("@")
    if not (local and at):
        print("error: --email must be an address with a local part and a domain", file=sys.stderr)
        return 2
    username = (args.username or local).strip()
    display_name = args.display_name.strip()
    for label, value, limit in (
        ("e-mail", email, 128),
        ("user name", username, 64),
        ("display name", display_name, 128),
    ):
        if not value:
            print(f"error: the {label} is empty", file=sys.stderr)
            return 2
        if len(value) > limit:
            print(f"error: the {label} is longer than {limit} characters", file=sys.stderr)
            return 2

    password = values[ENV_PASSWORD]
    problems = password_problems(password)
    if problems:
        print(f"error: {ENV_PASSWORD} is too weak: it needs " + ", ".join(problems), file=sys.stderr)
        return 2
    password_hash = hash_password(password)

    engine = create_engine(values[ENV_DATABASE_URL], pool_pre_ping=True)
    try:
        with engine.begin() as conn:
            found = {
                row["table_name"]
                for row in conn.execute(text(SQL_TABLES), {"names": list(ALL_TABLES)}).mappings().all()
            }
            missing = sorted(set(ALL_TABLES) - found)
            if missing:
                print(
                    "error: tables are missing: " + ", ".join(missing)
                    + "; start the module once with initialize_tables enabled; nothing changed",
                    file=sys.stderr,
                )
                return 2

            existing = conn.execute(
                text(SQL_PLATFORM_ADMIN_EXISTS), {"code": PLATFORM_SUPER_ADMIN_CODE}
            ).mappings().first()
            if existing:
                print(
                    f"error: a platform admin already exists (user_id={existing['id']}); nothing changed",
                    file=sys.stderr,
                )
                return 1

            if conn.execute(text(SQL_EMAIL_EXISTS), {"email": email}).mappings().first():
                print(f"error: an account with e-mail {email} already exists; nothing changed", file=sys.stderr)
                return 2
            if conn.execute(text(SQL_USERNAME_EXISTS), {"username": username}).mappings().first():
                print(
                    f"error: an account with user name {username} already exists; "
                    "pass --username; nothing changed",
                    file=sys.stderr,
                )
                return 2

            role_id = conn.execute(
                text(SQL_ROLE_ID), {"code": PLATFORM_SUPER_ADMIN_CODE}
            ).mappings().first()
            if not role_id:
                print(
                    f"error: role {PLATFORM_SUPER_ADMIN_CODE} is missing; start the module once "
                    "with initialize_tables enabled; nothing changed",
                    file=sys.stderr,
                )
                return 2

            user_id = uuid.uuid4()
            conn.execute(
                text(SQL_INSERT_USER),
                {
                    "id": str(user_id),
                    "username": username,
                    "display_name": display_name,
                    "password_hash": password_hash,
                    "email": email,
                },
            )
            conn.execute(
                text(SQL_INSERT_USER_ROLE),
                {"user_id": str(user_id), "role_id": str(role_id["id"])},
            )
    finally:
        engine.dispose()

    print(f"platform admin created (user_id={user_id})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
