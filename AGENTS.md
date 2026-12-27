# AGENTS.md: `website_management_identity_engine`

Rules for people and coding agents changing this project. [CODING_STANDARDS.md](CODING_STANDARDS.md) is the shared baseline; this file adds what is specific to Identity.

| Read | For |
|---|---|
| [Development plan](docs/DEVELOPMENT_PLAN.md) | Roles, operations, token checks, tests and open work |
| [Porting decisions](docs/DEVELOPMENT_PLAN.md#porting-decisions) | What was kept, changed or excluded from the reference engines |
| [Decision log](docs/decisions.tsv) | What was delivered and verified, in order |
| [Platform plan](https://github.com/continuumint/website_management_platform/blob/main/docs/DEVELOPMENT_PLAN.md) | Cross-project status and launch gates |

## What this project does

It signs administrators in and decides which tenants each one may enter. It runs as a module of the gateway and publishes one GraphQL route. It is implemented and runs locally; it is not approved for public use.

There are two roles:

| Role | May |
|---|---|
| Platform administrator | Manage every tenant, account and platform administrator |
| Tenant administrator | Manage accounts and members of the tenants they belong to |

An administrator creates every account. There is no self-registration, invitation or request to join.

## Set up and test

Use Python 3.12 or later. Some dependencies are private SilvaEngine packages, so install those first from the list in the [gateway's requirements](../docker-website-management-gateway/requirements-silvaengine.txt). Then:

```sh
pip install -e ".[postgresql,dev]"
python -m pytest website_management_identity_engine/tests -q
```

The tests use a real PostgreSQL and Redis; nothing is mocked. They fail, rather than skip, if a variable is missing:

| Variable | Value |
|---|---|
| `WMI_DATABASE_URL` | A disposable PostgreSQL database |
| `WMI_REDIS_URL` | A disposable Redis database |
| `WMI_JWT_SECRET` | A signing key for the tests |
| `WMI_TEST_ALLOW_DATABASE` | The database's name, if it is not `wmi` |

> **The tests empty every Identity table.** They refuse any database except `wmi` and the one you name. The local stack's own database is called `wmi`, so running them against it deletes its accounts. Never run them against shared or production data.

To run the module without the gateway, set the same three variables plus `WMI_INITIALIZE_TABLES=1`, then run `python -m website_management_identity_engine.dev_server`. It listens on port 3199 and accepts local connections only.

## Layout

```text
website_management_identity_engine/
  schema_snapshot.graphql         published schema, checked by a test
  docs/
  scripts/
    bootstrap_platform_admin.py   creates the first administrator
    export_graphql_schema.py      regenerates the schema snapshot
    purge_expired_records.py      deletes old sessions, sign-in rows and replay keys
    e2e_gateway.py                checks a running gateway
    e2e_with_bootstrap.sh         creates a test administrator, then runs e2e_gateway.py
  website_management_identity_engine/
    main.py  schema.py            module entry points and GraphQL root
    authorizer.py                 checks every token
    gateway_bridge.py             connects the authorizer to the gateway
    dev_server.py                 local server
    handlers/ loaders/ types/     configuration, account loading, GraphQL types
    queries/ mutations/ models/   operations and SQL
    utils/                        access rules, passwords, tokens and tables
    tests/
```

## Rules you must not break

1. **Two roles only.** Adding a role changes the contract with the Engine and the Workbench.
2. **Only administrators create accounts.** Do not add self-registration, invitations or requests to join, even behind a flag.
3. **Never cache authorization.** Account status, session, role and membership are read from the database on every request, so that disabling an account or signing out works at once.
4. **The bridge is the only way in.** The gateway loads `IdentityAuthorizerBridge`. The module accepts an identity only when the bridge's signed `proof` verifies.
5. **Never take the tenant or caller from the request body or the token.** The tenant comes from the `Part-Id` header and must be one the caller may enter.
6. **Check permissions in the operation.** The schema does not express who may call what. Use `is_platform_admin` and `is_tenant_admin`, and test the refusal.
7. **A tenant administrator can never act on a platform administrator**, or on another tenant's members.
8. **All failed sign-ins look the same.** An unknown email, a wrong password and a locked account return one message.
9. **Tables are created at startup from SQL lists**, using the names in the plan. Do not touch the Engine's migrations.
10. **Every administrator change writes an audit row** that names the operator.

## When you change something

| Change | Also do |
|---|---|
| An operation or type | Run `python scripts/export_graphql_schema.py`. Update sections 8.1 and 8.2 of the plan. From the repository root, run `python website_management_platform/scripts/check_schema_drift.py`. |
| An operation the Workbench uses | Update its [identity client](../website_management_workbench/src/server/identity.ts) and tests |
| Claims, roles or the token | Update section 7 of the plan, and check the Engine's `utils/actors.py` and the Workbench's session code |
| A table | Update section 5 of the plan and `test_tables_pg.py` |
| Permissions | Test both the allowed caller and the refused one |

- Do not copy Banyan features into this project unless the plan calls for them. The merchant concept in particular was removed on purpose.
- Never print or log a password, token, one-time code or connection string.
- Stage files by name; never use `git add -A`.
