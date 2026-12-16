# -*- coding: utf-8 -*-
"""I-0.1 snapshot contract: the committed file equals, in memory, what the
export script renders. The script is run by its command line only."""
from __future__ import annotations

import hashlib
import importlib.util
import pathlib

from website_management_identity_engine import deploy

PROJECT_ROOT = pathlib.Path(__file__).resolve().parents[2]
SNAPSHOT = PROJECT_ROOT / "schema_snapshot.graphql"
EXPORT_SCRIPT = PROJECT_ROOT / "scripts" / "export_graphql_schema.py"


def _rendered() -> str:
    spec = importlib.util.spec_from_file_location("export_graphql_schema", EXPORT_SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.render()


def test_snapshot_equals_the_export_script_output():
    committed = SNAPSHOT.read_text(encoding="utf-8")
    rendered = _rendered()

    assert committed == rendered, (
        "schema_snapshot.graphql is stale (committed "
        f"{hashlib.sha256(committed.encode()).hexdigest()[:16]}... vs rendered "
        f"{hashlib.sha256(rendered.encode()).hexdigest()[:16]}...). Regenerate: "
        "python scripts/export_graphql_schema.py"
    )


MUTATION_ACTIONS = [
    "login",
    "loginWithMfa",
    "refreshToken",
    "logout",
    "logoutAll",
    "forceLogout",
    "enableMfa",
    "verifyMfa",
    "disableMfa",
]


def test_snapshot_lists_the_queries_and_the_mutation_root():
    sdl = SNAPSHOT.read_text(encoding="utf-8")

    assert "  me: UserType" in sdl
    assert "  authStatus: AuthStatusType" in sdl
    assert "type Mutations {" in sdl
    mutation_root = sdl.split("type Mutations {", 1)[1].split("}", 1)[0]
    listed = [
        line.strip().split("(", 1)[0].split(":", 1)[0]
        for line in mutation_root.splitlines()
        if line.strip() and '"""' not in line
    ]
    assert listed == MUTATION_ACTIONS


def test_user_type_carries_no_pending_erasure_or_tenant_id():
    sdl = SNAPSHOT.read_text(encoding="utf-8")

    assert "PENDING_ERASURE" not in sdl
    assert "tenantId" not in sdl
    assert "roles: [String]" in sdl


def test_deploy_manifest_is_derived_from_the_schema():
    manifest = deploy()
    route = manifest[0]["routes"][0]

    assert manifest[0]["config_class"] == (
        "website_management_identity_engine.handlers.config:Config"
    )
    assert route["dispatch"] == "website_management_identity_engine.main:dispatch_graphql"
    assert route["methods"] == ["POST"]
    assert [entry["action"] for entry in route["query"]] == ["me", "authStatus"]
    assert [entry["action"] for entry in route["mutation"]] == MUTATION_ACTIONS
