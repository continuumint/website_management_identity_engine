# AGENTS.md — `website_management_identity_engine`
> Shared baseline: see [CODING_STANDARDS.md](CODING_STANDARDS.md).

> **Status banner — planning only.** This package was created 2026-12-15 and has not yet produced implementation code. Every guidance below is provisional; it will tighten as the implementation lands. Do not treat the layout or invariants below as committed contracts until the first executable acceptance scenario passes.

Guidance for AI coding agents and developers. The [development plan](docs/DEVELOPMENT_PLAN.md) (v1.0, 2026-12-15) is authoritative for scope, role model, and the porting plan. The [reference analysis](docs/REFERENCE_ANALYSIS.md) (2026-12-15) is authoritative for what to keep vs. drop from the Banyan `user_engine` and `perm_engine`. Companion packages are the [Engine](../website_management_engine/docs/DEVELOPMENT_PLAN.md), the [Agent](../website_management_agent_system/docs/DEVELOPMENT_PLAN.md), and the [Workbench](../website_management_workbench/docs/DEVELOPMENT_PLAN.md). Architecture v5 lives in [`project_drafts/multi_tenant_website_management/multi-tenant-website-management-architecture.md`](../project_drafts/multi_tenant_website_management/multi-tenant-website-management-architecture.md).

## What this repo is

Signs administrators in and decides which tenants each one may work in. **Two roles only:** platform admin and tenant admin. No other role exists in this project. The code is ported from the Banyan projects `user_engine` and `perm_engine`; what this platform does not use is left out.

- **Platform admin** — manages every tenant: creates tenants and accounts, names platform admins, opens any tenant.
- **Tenant admin** — manages the tenants they belong to: accounts and members of each.
- **No self-registration, no joining by request, no invitations.** An administrator creates every account.
- **Sign-in:** email + password; a one-time MFA code when the account has one.

## Setup

**Not yet implemented.** The intended layout is captured below; once the implementation lands, the standard setup will be:

```bash
pip install -e ".[dev]"
python scripts/bootstrap_platform_admin.py    # one-time, names the first platform admin
```

The dev extra will add pytest, the lint/format tooling, and database-test helpers matching the engine's two-suite pattern.

## Testing

**Not yet implemented.** Once the implementation lands:

- **Offline suite** — `python -m pytest website_management_identity_engine/tests -q`. Manifest and schema surface, account/session/MFA state machines, RBAC matrix, role enum coverage, platform-admin boundary, tenant-admin boundary, per-request DB reads (no cache), schema-level allow-list, bridge module name, authorizer error taxonomy.
- **Database suite** — `IWM_TEST_DATABASE_URL="postgresql+psycopg2://..." python -m pytest website_management_identity_engine/tests -q`. Additionally creates the runtime role with `NOSUPERUSER NOBYPASSRLS`, migrates to head, drives `identity_graphql` as that role for two tenants, races guarded writes from two independent worker processes, then cleans up.

**Acceptance scenario to land first** (mirrors the engine's wave-16 pattern):
- `test_session_disabled_at_next_call` — a disabled account or signed-out session stops working at the next call, with no cache.
- `test_tenant_admin_cannot_open_other_tenant` — a tenant admin calling `openTenant(tenant_uuid)` for a tenant they do not belong to is refused with `[IWM_FORBIDDEN]`.
- `test_platform_admin_only_can_create_tenant` — the platform-admin-only mutations are denied to every tenant-admin principal.
- `test_no_self_registration_paths` — no GraphQL surface accepts a self-registration, invitation acceptance, or join-by-request payload.

## Layout (planned)

```text
website_management_identity_engine/
  docs/                                       # DEVELOPMENT_PLAN.md, REFERENCE_ANALYSIS.md
  scripts/
    bootstrap_platform_admin.py
    export_graphql_schema.py
    purge_expired_records.py
  website_management_identity_engine/
    __init__.py
    main.py                                   # IdentityEngine, identity_graphql, dispatch_graphql, deploy()
    schema.py                                 # Query, Mutations, type_class
    authorizer.py                             # token checking (plan §7)
    gateway_bridge.py                         # IdentityAuthorizerBridge (loaded by the gateway)
    models/postgresql/                        # SQLAlchemy models; file per entity
    models/repositories/                      # dispatch.get_repo boundary
    mutations/ queries/ types/                # guarded writes; tenant-scoped reads
    utils/                                    # actors, errors, normalization, rls
    tests/                                    # offline + database acceptance suites
  schema_snapshot.graphql                     # pinned SDL; drift-tested
  pyproject.toml
```

## Non-negotiable invariants

These are non-negotiable **once the implementation lands.** They are listed here so that any code added now is shaped to satisfy them; a partial implementation is not a release.

1. **Two roles only.** Platform admin and tenant admin. No other role exists in this project. Every role check is binary at the principal layer.
2. **No self-service account creation.** Every account is created by an administrator. Self-registration, joining by request, and invitations are dropped — not stubbed, not gated by a feature flag, just absent from the GraphQL surface. Adding any of them back is a contract change.
3. **No cache for auth state.** Account status, session, platform role, and membership are read from the database on every request. A disabled account or a signed-out session stops working at the next call.
4. **Sealed session cookie.** The session cookie (`wb_session`, set by the workbench from the identity project's tokens) is httpOnly + secure + sameSite=lax; the domain/path are pinned to the operator origin. Cookie model decision belongs in plan §4.1; the cookie lives only on the workbench side, but the identity project is the source of truth.
5. **Tenant id is the `Part-Id`.** A tenant is a gateway partition; its id is the `Part-Id` header sent with every request. Identity decisions are scoped by `partition_key = endpoint_id#part_id` to match the engine.
6. **Engine migrations are not touched.** Tables in this project use the reference names but are created at startup from SQL lists, the way `user_engine` and `perm_engine` do. Do not extend or edit the engine's migration chain from this package.
7. **Gateway bridge contract.** The gateway loads the authorizer by the fixed module name `IdentityAuthorizerBridge`. Adding a side channel that bypasses the bridge is a contract violation.
8. **RBAC matrix is checked at the mutation, not the schema.** The GraphQL surface does not encode role restrictions; the resolver / guard does. Tests assert the guard, not the schema.
9. **Tables start with `wms_` or the package's own prefix** and live on the same PostgreSQL database as the engine — separate schema, shared instance, distinct `NOSUPERUSER NOBYPASSRLS` runtime role.

## Implementation rules

**Porting from Banyan.**
- Port the code for what this platform uses; drop the rest. `REFERENCE_ANALYSIS.md` §6 names the lines re-read for each finding. Do not bring Banyan's scoring, recommendation, or commercial eligibility surfaces.
- The reference's table names are kept (`users`, `memberships`, `sessions`, `mfa_secrets`, `audit_log` etc., as captured in the analysis); the engine's migration chain is not edited.

**Schema snapshot discipline.**
- `schema_snapshot.graphql` is pinned at package commit. Drift test fails CI. The workbench re-mirrors against this snapshot for the identity routes it consumes (`me`, `activeTenants`, `login`, `loginWithMfa`, `refreshToken`, `logout`).

**Errors.**
- Typed errors in `utils/errors.py` with `[IWM_<CODE>]` messages. `[IWM_UNAUTHENTICATED]`, `[IWM_FORBIDDEN]`, `[IWM_IDENTITY_FORGERY]`, `[IWM_INVALID_TRANSITION]`, `[IWM_REVISION_CONFLICT]` are the canonical codes for now. Add new codes with a test, never silently.

**Account lifecycle.**
- An administrator creating an account for a tenant admin joins the new account to the selected tenant at once. A tenant admin cannot create a platform admin.
- Disabling an account is reversible only by a platform admin (or, for a tenant admin's own tenant, by the tenant admin who owns the tenant).

**MFA.**
- One-time code path runs after email + password. The code lifetime and rotation rules come from `REFERENCE_ANALYSIS.md` and the Banyan reference; do not change them without recording a session bookmark and updating the workbench's `wb_mfa` cookie contract.

## Working conventions

- Follow `CODING_STANDARDS.md` for lint, format and CI; this file does not duplicate those rules.
- Stage files by name; never `git add -A`.
- Each wave that lands an identity contract must add a wave-16-style acceptance scenario under `tests/`. Fixture-only code does not certify.
- Any new role or any new self-service path is a contract change that requires updating the workbench's `signedInGatewayClient()` consumer.
- Until the first acceptance scenario is green, mark the package as "planning" in any release notes, OWNER_HANDOFF entries, and PR descriptions.
