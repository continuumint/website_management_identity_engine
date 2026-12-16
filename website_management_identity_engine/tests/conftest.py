# -*- coding: utf-8 -*-
"""Fixtures for the identity module's tests.

Every test runs against the real PostgreSQL database and the real Redis
named by the WMI_* environment variables; nothing is mocked and nothing
is skipped when a variable is missing.
"""
from __future__ import annotations

import json
import logging
import os
import pathlib
import sys
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import urlparse

import jwt
import pytest
import redis as redis_lib
from silvaengine_connections import ConnectionPoolManager
from sqlalchemy import text

PROJECT_ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(PROJECT_ROOT))

from website_management_identity_engine.authorizer import (  # noqa: E402
    IdentityAuthorizer,
    PROOF_KEY,
    build_proxy_event,
    stamp_claims,
    verified_claims,
)
from website_management_identity_engine.handlers.config import Config, redis_setting  # noqa: E402
from website_management_identity_engine.main import dispatch_graphql  # noqa: E402
from website_management_identity_engine.utils.security import (  # noqa: E402
    hash_password,
    issue_access_token,
)
from website_management_identity_engine.utils.utils import ALL_TABLES, seed_platform_role  # noqa: E402

#: The environment variables that name the real database, Redis and token key.
ENV_NAMES = ("WMI_DATABASE_URL", "WMI_REDIS_URL", "WMI_JWT_SECRET")

#: The database the tests may empty, and the variable that names another one.
LOCAL_DATABASE = "wmi"
ALLOW_DATABASE_VARIABLE = "WMI_TEST_ALLOW_DATABASE"


def truncate_allowed(database: str, allow_variable: str | None) -> bool:
    """True when the current database is the local ``wmi`` or is named by
    ``WMI_TEST_ALLOW_DATABASE``; the tests empty their tables only then."""
    return database == LOCAL_DATABASE or bool(allow_variable) and database == allow_variable


@pytest.fixture(scope="session")
def wmi_settings() -> dict:
    missing = [name for name in ENV_NAMES if not os.environ.get(name)]
    if missing:
        pytest.fail(
            "Integration tests need the real local services named by the WMI_* "
            "environment variables (see docker-website-management-gateway/.env); "
            "set " + ", ".join(missing)
        )
    return {name: os.environ[name] for name in ENV_NAMES}


@pytest.fixture(scope="session")
def wmi_config(wmi_settings: dict) -> None:
    redis_lib.Redis.from_url(wmi_settings["WMI_REDIS_URL"]).ping()
    Config.initialize(
        logging.getLogger("wmi.tests"),
        db_backend="postgresql",
        database_url=wmi_settings["WMI_DATABASE_URL"],
        jwt_secret=wmi_settings["WMI_JWT_SECRET"],
        redis=redis_setting(wmi_settings["WMI_REDIS_URL"]),
        initialize_tables=True,
    )
    # The pool every test uses must be the database the environment names, not
    # one left over from an earlier initialize.
    with ConnectionPoolManager().connection("postgres_main") as conn:
        row = conn.execute(text("SELECT current_database() AS name")).mappings().first()
        database = dict(row)["name"] if row else None
    expected = urlparse(wmi_settings["WMI_DATABASE_URL"]).path.lstrip("/")
    assert database == expected, (
        f"pool 'postgres_main' is connected to database {database!r}, "
        f"not {expected!r} as WMI_DATABASE_URL names"
    )


@pytest.fixture
def clean_tables(wmi_config) -> None:
    """Empty the eleven tables, then run the seed again.

    The tables are emptied only in the local ``wmi`` database, or in the one
    ``WMI_TEST_ALLOW_DATABASE`` names; on any other database the test fails.
    """
    with ConnectionPoolManager().connection("postgres_main") as conn:
        database = conn.execute(text("SELECT current_database() AS name")).mappings().first()["name"]
    allowed = os.environ.get(ALLOW_DATABASE_VARIABLE)
    if not truncate_allowed(database, allowed):
        pytest.fail(
            f"refusing to empty the tables of database {database!r}: the tests empty "
            f"tables only in {LOCAL_DATABASE!r}, or in the database named by "
            f"{ALLOW_DATABASE_VARIABLE}"
        )
    with ConnectionPoolManager().connection("postgres_main") as conn:
        conn.execute(text("TRUNCATE TABLE " + ", ".join(ALL_TABLES)))
    seed_platform_role()


@pytest.fixture
def authorizer() -> IdentityAuthorizer:
    """The token checker with the session's settings."""
    return IdentityAuthorizer(logging.getLogger("wmi.tests"), **Config.get_setting())


def run_graphql(query: str, context: dict | None = None, variables: dict | None = None) -> dict:
    """Run one GraphQL request through the real dispatch and return the JSON."""
    response = dispatch_graphql(
        query=query,
        variables=dict(variables or {}),
        context=dict(context or {}),
    )
    return json.loads(response["body"])


def result_data(result: dict, field: str):
    """The mutation's payload; ``None`` when the field null-propagated.

    The sign-in mutations are non-null, so a failed one carries only
    ``errors`` — no ``data`` key at all.
    """
    return (result.get("data") or {}).get(field)


def login_response(
    email: str,
    password: str,
) -> dict:
    """Run the anonymous ``login`` mutation through ``dispatch_graphql``."""
    return run_graphql(
        "mutation Login($input: AuthLoginInput!) { login(input: $input) { authToken refreshToken expiresIn requiresMfa mfaSessionToken mfaType mfaFactors { id type enabled } user { id username } } }",
        variables={"input": {"email": email, "password": password}},
    )


def run_as(
    user_id: uuid.UUID,
    session_id: uuid.UUID,
    username: str,
    query: str,
    variables: dict | None = None,
    tenant_id: str | None = None,
) -> dict:
    """Run one GraphQL request with the caller's claims verified by ``proof``."""
    raw = {
        "user_id": str(user_id),
        "sub": str(user_id),
        "is_admin": False,
        "roles": [],
        "session_id": str(session_id),
        "username": username,
        "tenant_id": tenant_id,
    }
    stamped = stamp_claims(raw, Config.settings["jwt_secret"])
    # The dispatch verifies ``proof`` itself; here the stamp round-trips.
    assert verified_claims(stamped, Config.settings["jwt_secret"]) == raw
    return run_graphql(query, {"user": stamped}, variables)


def insert_user_with_password(
    user_id: uuid.UUID,
    username: str,
    password: str,
    status: str = "ACTIVE",
) -> uuid.UUID:
    """Insert an account row whose password hash is the real Argon2id hash.

    Login tests call this instead of ``insert_user`` (which stores a
    non-verifiable placeholder hash).
    """
    insert_user(user_id, username, status)
    with ConnectionPoolManager().connection("postgres_main") as conn:
        conn.execute(
            text(
                "UPDATE tenant_user SET password_hash = :hash, password_salt = '', "
                "password_algo = 'ARGON2ID' WHERE id = CAST(:id AS UUID)"
            ),
            {"id": str(user_id), "hash": hash_password(password)},
        )
    return user_id


def insert_user(
    user_id: uuid.UUID,
    username: str,
    status: str = "ACTIVE",
    display_name: str = "Admin",
) -> None:
    with ConnectionPoolManager().connection("postgres_main") as conn:
        conn.execute(
            text(
                """
                INSERT INTO tenant_user (
                    id, username, display_name, password_hash, email, status,
                    created_by, created_at, updated_at
                ) VALUES (
                    CAST(:id AS UUID), :username, :display_name, 'not-a-real-hash',
                    :email, :status, CAST(:created_by AS UUID), NOW(), NOW()
                )
                """
            ),
            {
                "id": str(user_id),
                "username": username,
                "display_name": display_name,
                "email": f"{username}@example.test",
                "status": status,
                "created_by": str(user_id),
            },
        )


def assign_platform_role(
    user_id: uuid.UUID,
    valid_from: datetime | None = None,
    valid_to: datetime | None = None,
) -> None:
    with ConnectionPoolManager().connection("postgres_main") as conn:
        conn.execute(
            text(
                """
                INSERT INTO tenant_perm_user_role (user_id, role_id, valid_from, valid_to)
                SELECT CAST(:user_id AS UUID), r.id, :valid_from, :valid_to
                FROM tenant_perm_role r
                WHERE r.code = 'platform:super_admin'
                """
            ),
            {"user_id": str(user_id), "valid_from": valid_from, "valid_to": valid_to},
        )


def insert_session(
    user_id: uuid.UUID,
    session_id: uuid.UUID | None = None,
    expires_at: datetime | None = None,
    revoked_at: datetime | None = None,
    deleted: bool = False,
) -> uuid.UUID:
    """Insert one session row; a fresh id and one hour of life by default."""
    session_id = session_id or uuid.uuid4()
    expires_at = expires_at or datetime.now(timezone.utc) + timedelta(hours=1)
    deleted_at = datetime.now(timezone.utc) if deleted else None
    with ConnectionPoolManager().connection("postgres_main") as conn:
        conn.execute(
            text(
                """
                INSERT INTO tenant_user_session (
                    id, user_id, refresh_token_hash, ip_address, expires_at,
                    revoked_at, deleted_at
                ) VALUES (
                    CAST(:id AS UUID), CAST(:user_id AS UUID), :token_hash,
                    '127.0.0.1', :expires_at, :revoked_at, :deleted_at
                )
                """
            ),
            {
                "id": str(session_id),
                "user_id": str(user_id),
                "token_hash": uuid.uuid4().hex + uuid.uuid4().hex,
                "expires_at": expires_at,
                "revoked_at": revoked_at,
                "deleted_at": deleted_at,
            },
        )
    return session_id


def insert_tenant(
    tenant_id: uuid.UUID | None = None,
    name: str = "Tenant",
    status: str = "ACTIVE",
    deleted: bool = False,
) -> uuid.UUID:
    """Insert one row of the tenant registry."""
    tenant_id = tenant_id or uuid.uuid4()
    deleted_at = datetime.now(timezone.utc) if deleted else None
    with ConnectionPoolManager().connection("postgres_main") as conn:
        conn.execute(
            text(
                """
                INSERT INTO tenant_tenant (id, tenant_name, status, created_by, deleted_at)
                VALUES (CAST(:id AS UUID), :name, :status, CAST(:created_by AS UUID), :deleted_at)
                """
            ),
            {
                "id": str(tenant_id),
                "name": name,
                "status": status,
                "created_by": str(uuid.uuid4()),
                "deleted_at": deleted_at,
            },
        )
    return tenant_id


def insert_membership(
    user_id: uuid.UUID,
    tenant_id: uuid.UUID,
    status: str = "ACTIVE",
    is_primary: bool = False,
) -> None:
    """Insert one membership row of ``tenant_user_tenant``."""
    with ConnectionPoolManager().connection("postgres_main") as conn:
        conn.execute(
            text(
                """
                INSERT INTO tenant_user_tenant (tenant_id, user_id, is_primary, status)
                VALUES (CAST(:tenant_id AS UUID), CAST(:user_id AS UUID), :is_primary, :status)
                """
            ),
            {
                "tenant_id": str(tenant_id),
                "user_id": str(user_id),
                "is_primary": is_primary,
                "status": status,
            },
        )


def signed_token(user_id: uuid.UUID, session_id: uuid.UUID, username: str = "admin") -> str:
    """An access token as the sign-in of I-1.1 will issue it."""
    return issue_access_token(str(user_id), username, str(session_id))


def craft_token(**claims: Any) -> str:
    """Sign claims with the configured key, for tokens the issuer never writes.

    The defaults make a valid access token; a test overrides what it needs.
    """
    now = int(datetime.now(timezone.utc).timestamp())
    payload: dict[str, Any] = {
        "type": "access",
        "iat": now,
        "exp": now + 3600,
        "iss": Config.JWT_ISSUER,
        "aud": Config.JWT_AUDIENCE,
    }
    payload.update(claims)
    return jwt.encode(payload, Config.settings["jwt_secret"], algorithm=Config.JWT_ALGORITHM)


IDENTITY_KEYS = (
    "user",
    "user_id",
    "sub",
    "is_admin",
    "roles",
    "session_id",
    "username",
    "tenant_id",
)


def checked_claims(result: dict) -> dict:
    """The claims of a checker result without ``proof``, after verifying the proof
    with the configured ``jwt_secret``."""
    claims = verified_claims(
        result["requestContext"]["authorizer"], Config.settings["jwt_secret"]
    )
    assert claims is not None, "the checker's claims carry no valid proof"
    return claims


def unproven(claims: dict) -> dict:
    """``claims`` without ``proof``, for comparisons that do not verify it."""
    return {key: value for key, value in claims.items() if key != PROOF_KEY}


def proxy_event(
    token: str | None = None,
    part_id: str | None = None,
    query: str = "query { me { id } }",
) -> dict:
    """The gateway proxy event of one GraphQL request."""
    headers: dict[str, str] = {}
    if token:
        headers["authorization"] = f"Bearer {token}"
    if part_id:
        headers["part-id"] = part_id
    return build_proxy_event(
        "POST",
        "/wmi-local/identity_graphql",
        headers,
        json.dumps({"query": query, "variables": {}}),
    )
