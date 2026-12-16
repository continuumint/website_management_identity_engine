# -*- coding: utf-8 -*-
"""I-0.1 snapshot contract: the export script rewrites the committed file byte for byte."""
from __future__ import annotations

import hashlib
import pathlib
import subprocess
import sys

from website_management_identity_engine import deploy

PROJECT_ROOT = pathlib.Path(__file__).resolve().parents[2]
SNAPSHOT = PROJECT_ROOT / "schema_snapshot.graphql"
EXPORT_SCRIPT = PROJECT_ROOT / "scripts" / "export_graphql_schema.py"


def test_export_script_rewrites_an_identical_snapshot():
    before = SNAPSHOT.read_bytes()
    subprocess.run(
        [sys.executable, str(EXPORT_SCRIPT)],
        cwd=PROJECT_ROOT,
        check=True,
        capture_output=True,
    )
    after = SNAPSHOT.read_bytes()

    assert before == after, (
        "schema_snapshot.graphql is stale (committed "
        f"{hashlib.sha256(before).hexdigest()[:16]}... vs exported "
        f"{hashlib.sha256(after).hexdigest()[:16]}...). Regenerate: "
        "python scripts/export_graphql_schema.py"
    )


def test_snapshot_lists_the_queries_and_no_mutation_root():
    sdl = SNAPSHOT.read_text(encoding="utf-8")

    assert "  me: UserType" in sdl
    assert "  authStatus: AuthStatusType" in sdl
    assert "type Mutation" not in sdl
    assert "mutation:" not in sdl


def test_deploy_manifest_is_derived_from_the_schema():
    manifest = deploy()
    route = manifest[0]["routes"][0]

    assert manifest[0]["config_class"] == (
        "website_management_identity_engine.handlers.config:Config"
    )
    assert route["dispatch"] == "website_management_identity_engine.main:dispatch_graphql"
    assert route["methods"] == ["POST"]
    assert [entry["action"] for entry in route["query"]] == ["me", "authStatus"]
    assert route["mutation"] == []
