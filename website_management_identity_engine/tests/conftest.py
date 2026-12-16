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

import pytest
import redis as redis_lib
from silvaengine_connections import ConnectionPoolManager
from sqlalchemy import text

PROJECT_ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(PROJECT_ROOT))

from website_management_identity_engine.handlers.config import Config, redis_setting  # noqa: E402
from website_management_identity_engine.main import dispatch_graphql  # noqa: E402
from website_management_identity_engine.utils.utils import ALL_TABLES, seed_platform_role  # noqa: E402

LOCAL_VALUES = {
    "WMI_DATABASE_URL": "postgresql://wme:wme-local@127.0.0.1:5432/wmi",
    "WMI_JWT_SECRET": "any local signing key for the harness and the tests",
    "WMI_REDIS_URL": "redis://127.0.0.1:6399/0",
}


@pytest.fixture(scope="session")
def wmi_settings() -> dict:
    missing = [
        f"{name} (local value: {value})"
        for name, value in LOCAL_VALUES.items()
        if not os.environ.get(name)
    ]
    if missing:
        pytest.fail(
            "Integration tests need the real local services; set "
            + ", ".join(missing)
        )
    return {name: os.environ[name] for name in LOCAL_VALUES}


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


@pytest.fixture
def clean_tables(wmi_config) -> None:
    """Empty the eleven tables, then run the seed again."""
    with ConnectionPoolManager().connection("postgres_main") as conn:
        conn.execute(text("TRUNCATE TABLE " + ", ".join(ALL_TABLES)))
    seed_platform_role()


def run_graphql(query: str, context: dict | None = None) -> dict:
    """Run one GraphQL request through the real dispatch and return the JSON."""
    response = dispatch_graphql(
        query=query,
        variables={},
        context=dict(context or {}),
    )
    return json.loads(response["body"])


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


def assign_platform_role(user_id: uuid.UUID) -> None:
    with ConnectionPoolManager().connection("postgres_main") as conn:
        conn.execute(
            text(
                """
                INSERT INTO tenant_perm_user_role (user_id, role_id)
                SELECT CAST(:user_id AS UUID), r.id
                FROM tenant_perm_role r
                WHERE r.code = 'platform:super_admin'
                """
            ),
            {"user_id": str(user_id)},
        )
