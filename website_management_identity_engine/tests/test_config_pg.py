# -*- coding: utf-8 -*-
"""``Config`` on the real PostgreSQL: PostgreSQL only, every failure raises,
and without table initialization the platform role must already be there."""
from __future__ import annotations

import logging
from urllib.parse import urlparse

import pytest
from silvaengine_connections import ConnectionPoolManager
from silvaengine_connections.exceptions import ConnectionError as PoolConnectionError
from sqlalchemy import text

from website_management_identity_engine.handlers.config import (
    Config,
    postgres_connection_settings,
    redis_setting,
)
from website_management_identity_engine.utils import utils as utils_module

ENCODED_URL = "postgresql://wme%40corp:p%40ss%2Dword@127.0.0.1/wmi"


def _encoded(database_url: str) -> str:
    """The same URL with every character of the user name and the password
    written as a percent escape, so that only decoding reaches the database."""
    def _escape(value: str) -> str:
        return "".join(f"%{ord(char):02X}" for char in value)

    parsed = urlparse(database_url)
    return (
        f"postgresql://{_escape(parsed.username)}:{_escape(parsed.password)}"
        f"@{parsed.hostname}/{parsed.path.lstrip('/')}"
    )


@pytest.fixture
def reinitialize(wmi_settings):
    """Initialize ``Config`` afresh with the given keys. The session's
    configuration, pool included, is restored afterwards."""
    base = {
        "db_backend": "postgresql",
        "jwt_secret": wmi_settings["WMI_JWT_SECRET"],
        "redis": redis_setting(wmi_settings["WMI_REDIS_URL"]),
    }

    def _initialize(**setting) -> None:
        Config._reset()
        Config.initialize(
            logging.getLogger("wmi.tests.config"),
            **{
                **base,
                "database_url": wmi_settings["WMI_DATABASE_URL"],
                **setting,
            },
        )

    yield _initialize
    _initialize(initialize_tables=True)


def current_database() -> str:
    with ConnectionPoolManager().connection("postgres_main") as conn:
        return conn.execute(text("SELECT current_database() AS name")).mappings().first()["name"]


def test_db_backend_other_than_postgresql_is_refused(reinitialize):
    with pytest.raises(ValueError, match="must be postgresql"):
        reinitialize(db_backend="mysql")
    assert Config._initialized is False


def test_database_url_without_a_database_is_refused():
    for url in (
        "postgresql://wme:wme-local@127.0.0.1:5432",
        "postgresql://wme:wme-local@127.0.0.1:5432/",
    ):
        with pytest.raises(ValueError, match="names no database"):
            postgres_connection_settings({"database_url": url})


def test_database_url_without_a_port_reads_5432_and_decodes_the_credentials():
    settings = postgres_connection_settings({"database_url": ENCODED_URL})

    assert settings == {
        "host": "127.0.0.1",
        "port": 5432,
        "database": "wmi",
        "username": "wme@corp",
        "password": "p@ss-word",
    }


def test_pool_connects_with_the_decoded_credentials(reinitialize, wmi_settings):
    ConnectionPoolManager().remove_pool("postgres_main")

    reinitialize(database_url=_encoded(wmi_settings["WMI_DATABASE_URL"]))

    assert Config._initialized is True
    assert current_database() == "wmi"


def test_unreachable_database_stops_initialization(reinitialize, wmi_settings):
    ConnectionPoolManager().remove_pool("postgres_main")
    wrong_password = wmi_settings["WMI_DATABASE_URL"].rsplit("@", 1)[0].rsplit(":", 1)[0] + ":wrong@127.0.0.1:5432/wmi"

    with pytest.raises(RuntimeError, match="failed"):
        reinitialize(database_url=wrong_password)
    assert Config._initialized is False


def test_failed_table_statement_stops_initialization(reinitialize, monkeypatch):
    monkeypatch.setattr(utils_module, "ALL_DDL", [*utils_module.ALL_DDL, "CREATE TABLE wmi_broken ("])

    with pytest.raises(PoolConnectionError, match="wmi_broken"):
        reinitialize(initialize_tables=True)
    assert Config._initialized is False


def test_without_table_initialization_the_platform_role_is_required(reinitialize, clean_tables):
    reinitialize(initialize_tables=False)
    assert Config._initialized is True

    with ConnectionPoolManager().connection("postgres_main") as conn:
        conn.execute(
            text("UPDATE tenant_perm_role SET status = 'DISABLED' WHERE code = 'platform:super_admin'")
        )
    with pytest.raises(RuntimeError, match="platform:super_admin"):
        reinitialize(initialize_tables=False)
    assert Config._initialized is False
