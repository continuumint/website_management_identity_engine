# -*- coding: utf-8 -*-
"""I-0.1 snapshot contract: the committed file equals, in memory, what the
export script renders. The script is run by its command line only."""
from __future__ import annotations

import hashlib
import importlib.util
import pathlib
import re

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
    # I-1.4 appends its role mutations first, from the mixin on ``Mutations``.
    "assignUserRole",
    "revokeUserRole",
    "login",
    "loginWithMfa",
    "refreshToken",
    "logout",
    "logoutAll",
    "forceLogout",
    "enableMfa",
    "verifyMfa",
    "disableMfa",
    "createUser",
    "updateUserProfile",
    "updateUserByAdmin",
    "deleteUser",
    "changePassword",
    "adminResetPassword",
    "enableUser",
    "disableUser",
    "unlockUser",
    "adminDisableMfa",
    "registerTenant",
    "addUserToTenant",
    "updateUserTenantStatus",
    "removeUserFromTenant",
]


def test_snapshot_lists_the_queries_and_the_mutation_root():
    sdl = SNAPSHOT.read_text(encoding="utf-8")

    assert "  me: UserType" in sdl
    assert "  authStatus: AuthStatusType" in sdl
    assert re.search(r"^\s*users\([^)]*\): UserListConnectionType", sdl, re.M)
    assert re.search(
        r"^\s*userSummaryByEmail\([^)]*\): UserSummaryByEmailType", sdl, re.M
    )
    assert "type Mutations {" in sdl
    # Field lines sit at two spaces; arguments and descriptions sit deeper.
    mutation_root = sdl.split("type Mutations {", 1)[1].split("\n}\n", 1)[0]
    without_descriptions = re.sub(r'""".*?"""', "", mutation_root, flags=re.S)
    listed = re.findall(r"^  (\w+)(?:\(|:)", without_descriptions, flags=re.M)
    assert listed == MUTATION_ACTIONS


def test_user_type_carries_no_pending_erasure_or_tenant_id():
    """plan §5: the account row never stores its tenant; only ``UserAdminCreateInput``
    names one to add the new account to."""
    sdl = SNAPSHOT.read_text(encoding="utf-8")
    user_type = sdl.split("type UserType {", 1)[1].split("}", 1)[0]

    assert "PENDING_ERASURE" not in sdl
    assert "tenantId" not in user_type
    assert "roles: [String]" in sdl
    assert "tenantId: ID" in sdl.split("input UserAdminCreateInput {", 1)[1].split("}", 1)[0]


def test_deploy_manifest_is_derived_from_the_schema():
    manifest = deploy()
    route = manifest[0]["routes"][0]

    assert manifest[0]["config_class"] == (
        "website_management_identity_engine.handlers.config:Config"
    )
    assert route["dispatch"] == "website_management_identity_engine.main:dispatch_graphql"
    assert route["methods"] == ["POST"]
    assert [entry["action"] for entry in route["query"]] == [
        # I-1.4 appends its role queries first, from the mixin on ``Query``.
        "roles",
        "userRoles",
        "me",
        "authStatus",
        "users",
        "userSummaryByEmail",
        "activeTenants",
        "userTenants",
        "tenantMembers",
    ]
    assert [entry["action"] for entry in route["mutation"]] == MUTATION_ACTIONS
