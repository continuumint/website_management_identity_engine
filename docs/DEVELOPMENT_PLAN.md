# Website Management Identity Engine: Development Plan

**Status:** Sign-in, MFA, sessions, tenant membership and administration are implemented. The local gateway and browser results in the [decision log](decisions.tsv) are not production acceptance. See the [delivery plan](../../DEVELOPMENT_PLAN.md) for pilot dependencies and [reference analysis](REFERENCE_ANALYSIS.md) for the porting rationale.

**Version:** 1.1 · **Date:** December 23, 2026

**Project:** `C:\Users\bibo7\gitrepo\continuumint\website_management_identity_engine`

## 1. Purpose

This project signs administrators in and decides which tenants each one may work in. It has two kinds of user. A platform admin manages every tenant: creating tenants and accounts, naming platform admins and opening any tenant. A tenant admin manages the tenants they belong to: the accounts and members of each one. No other role exists in this project.

The code is ported from the Banyan projects `user_engine` and `perm_engine`, as described in [REFERENCE_ANALYSIS.md](./REFERENCE_ANALYSIS.md). What this platform does not use is left out.

The other projects keep their own plans: the [engine](../../website_management_engine/docs/DEVELOPMENT_PLAN.md) and the [workbench](../../website_management_workbench/docs/DEVELOPMENT_PLAN.md). Section 11 lists the changes each needs. The [agent system](../../website_management_agent_system/docs/DEVELOPMENT_PLAN.md) is not changed by this plan; its credentials stay on the test-harness path.

## 2. Decisions

| Subject | Decision | Basis |
|---|---|---|
| How the reference code comes in | Port the code for what this platform uses and drop the rest | User's choice, December 15, 2026 |
| Roles | Platform admin and tenant admin, no other | User's direction, December 15, 2026 |
| Who creates accounts | Both admins. A tenant admin's new account joins the selected tenant at once | User's choice, December 15, 2026 |
| How people get an account | An administrator creates it. No self-registration, no joining by request, no invitations | User's choice; those operations are dropped |
| Sign-in | Email and password, then a one-time code when the account has one | User's choice |
| Shape | One gateway module, one GraphQL route, one schema snapshot | One contract to check in the workbench |
| Tables | Reference table names, created at startup from SQL lists, as the reference does | Porting keeps the reference behavior. The engine's migrations are not touched |
| Tenant | A tenant is a gateway partition. Its id is the `Part-Id` sent with a request | The engine already identifies tenants this way |
| Who checks tokens | This project's authorizer, called by the gateway through a bridge shipped in this project | The gateway's own bridge loads `perm_engine` by a fixed module name |
| What each check reads | Account status, session, platform role and membership, read from the database on every request, with no cache | A disabled account or a signed-out session stops working at the next call |

## 3. Folder layout

Layout at the end of phase 1.

```text
website_management_identity_engine/
  docs/
    DEVELOPMENT_PLAN.md
    REFERENCE_ANALYSIS.md
  pyproject.toml
  schema_snapshot.graphql
  scripts/
    bootstrap_platform_admin.py
    export_graphql_schema.py
    purge_expired_records.py
  website_management_identity_engine/
    __init__.py
    main.py                 IdentityEngine, identity_graphql, dispatch_graphql, deploy
    schema.py               Query, Mutations, type_class
    authorizer.py           token checking (section 7)
    gateway_bridge.py       IdentityAuthorizerBridge
    exceptions.py           AuthenticationError and the reference error classes still raised
    dev_server.py           local harness (section 12)
    handlers/config.py      Config
    types/                  user.py, auth.py, session.py, tenant.py, perm.py
    queries/                user_queries.py, tenant_queries.py, perm_queries.py
    mutations/              user_mutations.py, tenant_mutations.py, perm_mutations.py
    models/                 user, session, mfa, mfa_session, mfa_fail_guard,
                            login_attempt, password_history, audit_log, idempotency,
                            tenant, role, user_role
    utils/                  utils.py, security.py, access.py, redis_client.py,
                            auth_idempotency.py
    tests/                  unit/, integration/, e2e/
```

## 4. What is ported and what is dropped

### 4.1 From user_engine

| Kept | Dropped |
|---|---|
| `main.py`, `schema.py`, `handlers/config.py`, `loaders/user_loader.py` | `queries/corp_queries.py`, `mutations/corp_mutations.py`, `mutations/purge_mutations.py` |
| `types/user.py`, `types/auth.py`, `types/session.py`, `types/auth_extras.py` (its device and email-code types are dropped) | `utils/oidc.py`, `utils/pdp.py` |
| `queries/user_queries.py`, `mutations/user_mutations.py` | None |
| `models/` for the eight kept tables, plus `mfa_session.py` and `mfa_fail_guard.py` | `models/corp.py` (its membership SQL moves into the new `models/tenant.py`), `models/email_code.py`, `models/email_service.py`, `models/s3_assets.py`, `models/external_identity.py`, `models/consent.py`, `models/ops_purge.py` (its SQL moves into `scripts/purge_expired_records.py`) |
| `utils/utils.py`, `utils/security.py`, `utils/access.py`, `utils/auth_idempotency.py`, `models/exceptions.py` | Every error class no longer raised |

Rules for every kept file:

1. Delete each function, class, SQL statement and import whose only callers or subjects are dropped operations or dropped tables. After the port, a search for any dropped name in the package finds nothing.
2. Keep operation names, argument names, table names and SQL of kept operations as they are, except where this plan names a change.
3. `utils/access.py` loses its merchant gate. Section 6 gives its two replacement checks.
4. `issue_access_token` loses its `merchant_ids` parameter and gains `session_id`. The token it writes is described in section 7.

### 4.2 From perm_engine

| Kept | Dropped |
|---|---|
| `authorizer.py`, with the changes in section 7 | `pdp.py`, `types/perm.py`, `queries/perm_queries.py`, `mutations/perm_mutations.py` |
| `exceptions.py` (`AuthenticationError`) | `utils/resource_seed.py`, except the code that seeds one preset role |
| `models/role.py`, `models/user_role.py` | the other 17 model files |
| The SQL that creates `tenant_perm_role` and `tenant_perm_user_role` | every other table |

### 4.3 Added, because the platform needs them

| Addition | Why |
|---|---|
| Table `tenant_tenant` and `models/tenant.py` | In Banyan another module owns the tenant records. Here this project keeps the registry |
| Operations `registerTenant`, `tenantMembers`, `removeUserFromTenant` | The reference has no way to register a tenant, list its members or remove one |
| `mfaFactors` on the sign-in response | The second sign-in call needs a factor id that the first response did not carry |
| `session_id` on the access token; `logout` without a session id | Nothing told a client which session is its own |
| `gateway_bridge.py` | The gateway bridge loads `perm_engine` by a fixed module name |

## 5. Tables

Table definitions are copied unchanged, except for the changes in the third column.

| Table | From | Change |
|---|---|---|
| `tenant_user` | `user_engine` | The `merchant_ids` column is removed. No code writes the `tenant_id` column |
| `tenant_user_session` | `user_engine` | None |
| `tenant_user_mfa` | `user_engine` | The type constraint allows only TOTP |
| `tenant_user_login_attempt` | `user_engine` | None |
| `tenant_user_password_history` | `user_engine` | None |
| `tenant_user_tenant` | `user_engine` | None. A row with status ACTIVE means: this account is a tenant admin of that tenant |
| `tenant_idempotency_record` | `user_engine` | None |
| `audit_user_event` | `user_engine` | None |
| `tenant_perm_role` | `perm_engine` | None. Seeded with one row: `platform:super_admin`, empty tenant, status ACTIVE, data scope ALL |
| `tenant_perm_user_role` | `perm_engine` | None |
| `tenant_tenant` | New; the name of the table another module owns in Banyan | Definition below |

```sql
CREATE TABLE IF NOT EXISTS tenant_tenant (
    id          UUID         NOT NULL,
    tenant_name  VARCHAR(255) NOT NULL,
    status       VARCHAR(16)  NOT NULL DEFAULT 'ACTIVE',
    created_by   UUID         NOT NULL,
    created_at   TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at   TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    deleted_at   TIMESTAMPTZ  NULL,
    PRIMARY KEY (id)
)
```

The `id` of a tenant is its `Part-Id`: a UUID generated by the workbench when a platform admin creates a tenant.

## 6. Who may call what

Two checks replace the merchant gate. Both live in `utils/access.py`, read the database and return `False` on any error.

| Check | Rule |
|---|---|
| `is_platform_admin(info)` | The operator holds an active assignment of a role with code `platform:super_admin` and an empty tenant column |
| `is_tenant_admin(info, tenant_id)` | The operator has an ACTIVE membership row for `tenant_id` |

The operator is `info.context["user_id"]`. The tenant an administrator is working in is `info.context["tenant_id"]`, set by the token check. It is absent for a platform admin who sent no `Part-Id`.

| Caller | May |
|---|---|
| No token | `login`, `loginWithMfa`, `refreshToken`, `checkPasswordStrength`, `authStatus`, `me` |
| Any signed-in administrator | Read and change their own account: profile, password, one-time codes, sessions, `switchActiveTenant`, `logout`, `logoutAll` |
| Platform admin | Everything, for every account, tenant and role |
| Tenant admin | Act on the selected tenant only. Create an account, which joins that tenant at once. Change, disable, unlock, reset the password of, force sign-out of, or delete an account that is an active member of that tenant and holds no platform role. Add, suspend, reactivate or remove a member of that tenant |

Four limits follow from the table:

- A tenant admin cannot change, disable, delete or remove a platform admin, and cannot assign or revoke platform roles.
- A tenant admin's `createUser` request must not carry `tenantId`. The new account is added to the selected tenant as an active member.
- A platform admin's `createUser` may carry `tenantId`, which adds the new account to that tenant. Without it the account belongs to no tenant.
- An account with neither a platform role nor a membership can sign in and sees no tenant.

## 7. Token checking

`authorizer.py` holds `IdentityAuthorizer(logger, **setting)` with the method `verify_permission(event, context)` of the reference. It raises `AuthenticationError` for a failed sign-in and `PermissionError` when the caller may not enter the tenant.

Access token, written by the ported `issue_access_token`:

| Claim | Value |
|---|---|
| `sub` | Account id |
| `username`, `jti`, `type`, `iat`, `exp`, `iss`, `aud` | As in the reference. `type` is always `access` |
| `sid` | Session id. New |

No `tenant_id` and no `merchant_ids` claim is written. The tenant is chosen on each request.

`verify_permission` works in this order. Each step raises on failure and does not continue.

1. Read the `Authorization` header. With no token, let the request through only when every root field of the operation is in the anonymous list of section 6. The check of the reference that parses the GraphQL document is kept.
2. Decode the token with `jwt_secret` and `jwt_config`. Refuse a token without `type = access`, an expired token, a wrong issuer or a wrong audience.
3. Read the account row for `sub`. Refuse a missing or deleted account, and a status in the blocked set of the reference.
4. Read the session row for `sid`. Refuse a missing, deleted, expired or revoked session.
5. Read the account's platform roles with the reference `_load_user_roles`. `is_admin` is true when one of them has code `platform:super_admin`, an empty tenant column and status ACTIVE.
6. Choose the tenant:
   - A `Part-Id` header must parse as a UUID, or the request is refused.
   - A platform admin may send any `Part-Id`, also one that names no registered tenant yet, because `createTenant` runs there.
   - Any other account must hold an ACTIVE membership in a registered, active tenant with that id.
   - Without the header, the tenant is the account's primary membership. When no membership is primary and exactly one is active, that one is used. Without a platform role and without a usable membership, no tenant is selected.
   - A platform admin without a header and without a membership works at platform level and has no selected tenant.
7. Write these claims. The gateway copies the first four into the module context.

| Claim | Value |
|---|---|
| `user_id`, `sub` | Account id |
| `is_admin` | `True` or `False` |
| `tenant_id` | The selected tenant's id; absent when none is selected |
| `roles` | `["tenant_admin"]` when a tenant is selected, else `[]`. Written as strings, which is what the engine's role gate compares |
| `session_id` | Session id |
| `username` | Account name |
| `proof` | A signature of the claims with `jwt_secret`. The module accepts an identity from the request context only when this signature verifies |

Two results differ from Banyan on purpose. Roles are strings, so the engine's gate in `utils/actors.py` works without change. The token check never trusts a tenant named in the token.

## 8. Operations

GraphQL names are in camelCase. Every mutation except `login`, `loginWithMfa` and `refreshToken` takes `idempotencyKey: ID!`. The three token operations take none, as in the reference. A replayed sign-in answer could return tokens for a request with other credentials, and `refreshToken` consumes its token in one update, so a replay has nothing to return. Names not listed as changed keep the reference's arguments and return types.

### 8.1 Queries

The snapshot exports nine root queries. Six reference names — `checkPasswordStrength`, `user`, `userLogs`, `userMfaFactors`, `userSessions` and `userLoginHistory` — are not in the schema; `checkPasswordStrength` survives only as a name in `authorizer.py:65` (`ANONYMOUS_OPS`) and should be removed when the authorizer list is next touched.

| Operation | Arguments | Caller |
|---|---|---|
| `me` | none | Any signed-in administrator; `null` without a token. `roles` lists the platform role codes of the account |
| `authStatus` | none | No token needed (listed in `ANONYMOUS_OPS`); signed-in administrator returns `{isValid, expiresAt, user}` |
| `roles` | `filter: RoleFilterInput`, `first: Int`, `after: String` | Platform admin |
| `userRoles` | `userId: ID!` | Platform admin |
| `users` | `filter: UserFilterInput`, `first: Int`, `after: Int` | Platform admin; a tenant admin for members of the selected tenant; an account for its own id |
| `userSummaryByEmail` | `email: String!` | Platform admin |
| `activeTenants` | `limit: Int`, `offset: Int` | Platform admin: every registered tenant. Tenant admin: the tenants they belong to. Each row has `id`, `tenantName`, `isPrimary` |
| `userTenants` | `userId: ID!`, `limit: Int`, `offset: Int` | Platform admin; the account named by `userId` |
| `tenantMembers` | `tenantId: ID!`, `limit: Int` (default 200), `offset: Int` (default 0) | Platform admin; a tenant admin of that tenant |

### 8.2 Mutations

The snapshot exports twenty-five root mutations. The reference's `switchActiveTenant` is not in the schema; tenant selection happens once per request in the authorizer. Every mutation in the table takes `idempotencyKey: ID!` except `login`, `loginWithMfa` and `refreshToken`. Argument types follow `schema_snapshot.graphql` (lines 230–end).

| Operation | Arguments | Caller |
|---|---|---|
| `login` | `input: AuthLoginInput!` | No token needed |
| `loginWithMfa` | `input: AuthMfaInput!` | No token needed |
| `refreshToken` | `input: AuthRefreshInput!` | Whoever holds the refresh token |
| `logout` | `idempotencyKey: ID!`, `sessionId: ID` (optional) | Own account. Without `sessionId`, the session named by the token's `sid` |
| `logoutAll` | `idempotencyKey: ID!` | Own account |
| `forceLogout` | `id: ID!`, `idempotencyKey: ID!` | Platform admin; a tenant admin within the limits of section 6 |
| `enableMfa` | `idempotencyKey: ID!`, `input: MfaEnableInput!` | Own account |
| `verifyMfa` | `idempotencyKey: ID!`, `input: MfaVerifyInput!` | Own account |
| `disableMfa` | `idempotencyKey: ID!`, `input: MfaDisableInput!` | Own account |
| `adminDisableMfa` | `factorId: ID!`, `id: ID!`, `idempotencyKey: ID!` | Platform admin: removes a factor of another account without its password |
| `updateUserProfile` | `idempotencyKey: ID!`, `input: UserProfileUpdateInput!` | Own account |
| `changePassword` | `idempotencyKey: ID!`, `input: ChangePasswordInput!` | Own account |
| `createUser` | `idempotencyKey: ID!`, `input: UserAdminCreateInput!` | Both admins, within the limits of section 6 |
| `updateUserByAdmin` | `id: ID!`, `idempotencyKey: ID!`, `input: UserUpdateInput!` | Same as `forceLogout` |
| `enableUser` | `id: ID!`, `idempotencyKey: ID!` | Same as `forceLogout` |
| `disableUser` | `id: ID!`, `idempotencyKey: ID!` | Same as `forceLogout` |
| `unlockUser` | `id: ID!`, `idempotencyKey: ID!` | Same as `forceLogout` |
| `adminResetPassword` | `id: ID!`, `idempotencyKey: ID!`, `newPassword: String!` | Same as `forceLogout` |
| `deleteUser` | `id: ID!`, `idempotencyKey: ID!` | Same as `forceLogout` |
| `assignUserRole` | `idempotencyKey: ID!`, `userId: ID!`, `roleId: ID!` | Platform admin. The role must be `platform:super_admin` |
| `revokeUserRole` | `idempotencyKey: ID!`, `userId: ID!`, `roleId: ID!` | Platform admin, not on the platform admin's own account |
| `registerTenant` | `idempotencyKey: ID!`, `partId: ID!`, `tenantName: String!` | Platform admin |
| `addUserToTenant` | `idempotencyKey: ID!`, `userId: ID!`, `tenantId: ID!` | Platform admin; a tenant admin only for the selected tenant |
| `updateUserTenantStatus` | `idempotencyKey: ID!`, `input: UserTenantStatusUpdateInput!` | Same as `addUserToTenant`. Status is ACTIVE or SUSPENDED |
| `removeUserFromTenant` | `idempotencyKey: ID!`, `userId: ID!`, `tenantId: ID!` | Same as `addUserToTenant` |

### 8.3 Changes to ported operations and types

| Name | Change |
|---|---|
| `LoginInput` | `captchaToken` removed |
| `LoginResultType` | New field `mfaFactors: [MfaFactorForSignInType]`, filled when `requiresMfa` is true. The new type has `id`, `type` and `enabled` and nothing secret |
| `UserAdminCreateInput` | `password` is required. `status`, `mfaEnabled`, `sendVerification`, `merchantId`, `departmentId` and `securityLevel` are removed. `tenantId` is added, optional. Every new account is ACTIVE |
| `UserUpdateInput`, `UserFilterInput`, `UserType` | Every field named after a merchant is removed |
| `issue_access_token` | `merchant_ids` parameter removed; `session_id` parameter added |
| `deploy()` in `main.py` | The operation lists are built from the schema, so they cannot fall behind it |
| Audit | Every mutation in 8.2 except the four sign-in and session ones for the caller's own account writes one `audit_user_event` row naming the operator |

## 9. Settings

`Config.initialize(logger, **setting)` reads these keys from the gateway setting.

| Key | Content | Default |
|---|---|---|
| `db_backend`, `database_url` or `db_host`, `db_port`, `db_user`, `db_password`, `db_schema`, `db_pool_size` | PostgreSQL connection, as in the reference | Pool size 10 |
| `initialize_tables` | When true, the module creates missing tables and seeds the platform role at startup | `false` |
| `jwt_secret` | Signing key of the access token. Must equal the gateway's value | None; the module refuses to start without it |
| `jwt_config` | `algorithm`, `access_token_ttl_minutes`, `issuer`, `audience` | HS256, 60, `website-management`, `website-management-graphql` |
| `redis` | `host`, `port`, `db`, `password`. Replaces the reference key named for email codes | `localhost`, 6379, 0, none |
| `user_default_auth` | Password rules, lockout and session time limits, as in the reference | The reference defaults |
| `endpoint_id`, `part_id`, `connection_id` | Set by the gateway | None |

The issuer differs from the Banyan default so that a Banyan token is not accepted here.

## 10. Delivery packages

These are Identity implementation phases, not the platform release phases. The [decision log](decisions.tsv) records 165 tests and nine gateway checks passing at I-1.4 on December 16. It later records X-1 token revocation through the gateway, X-2 Workbench sign-in and X-3 administration screens. Recheck X-4 on the target deployment; a revoked token is not the same test as a token from another issuer.

### Phase 0: the module runs

| Package | Delivers | Done when |
|---|---|---|
| I-0.1 Skeleton | Folder layout of section 3, `pyproject.toml`, `Config`, the table definitions, the platform role seed, `me` and `authStatus`, `schema_snapshot.graphql`, `dev_server.py` | The module answers `me` for a context that holds the account id of a signed-in administrator. `python scripts/export_graphql_schema.py` writes the snapshot. The harness answers `me` over HTTP in package I-0.2 |
| I-0.2 Token checking | `authorizer.py`, `exceptions.py`, `gateway_bridge.py` | I-CTX-01, I-SESS-02 and I-TEN-01 pass. A session revoked in the database fails at the next request. The sign-in rows I-AUTH-01, I-AUTH-02, I-MFA-01 and I-SESS-01 pass with package I-1.1, which delivers the operations that they call |
| I-0.3 First platform admin | `scripts/bootstrap_platform_admin.py` | On an empty database it creates one account with the platform role. When a platform admin exists it changes nothing and exits with code 1 |

### Phase 1: the operations

| Package | Delivers | Done when |
|---|---|---|
| I-1.1 Sign-in and sessions | The operations of section 8 for sign-in, one-time codes, refresh, sign-out, lockout | I-AUTH-01, I-AUTH-02, I-MFA-01, I-SESS-01, I-SESS-02 |
| I-1.2 Accounts | Account reads and mutations, profile and password changes, audit rows | I-ADM-01, I-LOG-01 |
| I-1.3 Tenants and members | `tenant_tenant`, tenant registry, membership operations, member list, `scripts/purge_expired_records.py` | I-TEN-01, I-TEN-02, I-REG-01 |
| I-1.4 Platform roles | `roles`, `userRoles`, `assignUserRole`, `revokeUserRole` | I-ADM-01 |

The phase 1 snapshot was the initial contract. X-3 subsequently added `users` and `userSummaryByEmail`. Validate Workbench documents against the [current snapshot](../schema_snapshot.graphql), not the original query count.

### Phase 2: the other projects

| Package | Project | Delivers | Done when |
|---|---|---|---|
| X-1 | Engine | Section 11.1 | The engine suite passes with the changes; I-ENG-01 and I-ENG-02 |
| X-2 | Workbench | Section 11.2 | I-WB-01 to I-WB-04 in a browser |
| X-3 | Workbench | Section 11.3 | I-WB-05 to I-WB-07 in a browser |
| X-4 | Gateway | Identity bridge and module routes (§13) | A token from this project passes the gateway to the engine, and a token signed by Banyan is refused |

## 11. Changes in the other projects

### 11.1 Engine

1. `utils/actors.py`:
   - Add `TENANT_ADMIN = "tenant_admin"` and `PLATFORM_ONLY_MUTATIONS = frozenset({"createTenant"})`.
   - `ROLE_ALLOWED` gains `TENANT_ADMIN: ALL_MUTATIONS - PLATFORM_ONLY_MUTATIONS`. `OPERATOR` becomes `ALL_MUTATIONS - PLATFORM_ONLY_MUTATIONS`. `EDITOR` and `APPROVER` stay as they are.
   - `resolve_actor` adds `"is_platform_admin": context.get("is_admin") is True` to the actor.
   - `authorize`, person path: a platform admin is allowed every mutation. For anyone else, a mutation in `PLATFORM_ONLY_MUTATIONS` raises `EngineError(FORBIDDEN, "createTenant is a platform administrator operation")`.
2. `dev_server.py`: when the environment variable `WMS_IDENTITY_URL` is set, a request with an `Authorization` header is checked by `POST <WMS_IDENTITY_URL>/verify` with the `Authorization`, `Part-Id` and GraphQL query forwarded. A 401 or 403 is returned as such. `X-Test-Principal` is accepted only when `WMS_IDENTITY_URL` is not set.
3. Tests: every test that calls `createTenant` as an operator sends a platform admin principal instead (`is_admin` true in the principal). New tests: a tenant admin role passes every mutation except `createTenant`; an operator is refused at `createTenant`; through `dev_server.py` with `WMS_IDENTITY_URL` set, a real token from the identity project runs `ping` and a revoked token gets 401.
4. The GraphQL contract does not change, so both consumers keep their pinned snapshot.

### 11.2 Workbench: sign-in, session and tenant choice

Server-only environment variables:

| Variable | Content |
|---|---|
| `WMS_IDENTITY_URL` | Full URL of the identity project's GraphQL route |
| `WMS_ENGINE_URL` | Full URL of the engine's GraphQL route |
| `WMS_SESSION_KEY` | Base64 of 32 random bytes, used to seal the session cookie |

Without `WMS_IDENTITY_URL` and `WMS_ENGINE_URL` the sign-in page keeps the pending state it shows today and fetches nothing. `WMS_GATEWAY_URL` is removed; the two URLs replace it.

1. `src/server/identity.ts` calls `login`, `loginWithMfa`, `refreshToken`, `logout`, `me` and `activeTenants`. Tokens never leave the server and never appear in a log.
2. `src/server/session.ts` replaces its pending stubs. The cookie `wb_session` holds the access token, the refresh token, their expiry, the user name and the selected tenant, sealed with AES-256-GCM. `getSession()` returns pending, missing, expired or signed-in. Within 60 seconds of expiry it refreshes the pair; a failed refresh clears the cookie.
3. Pages `/sign-in` (email and password) and `/sign-in/mfa` (code and factor). A rejected sign-in shows one message for an unknown email, a wrong password and a locked account: "Email or password was not accepted."
4. `src/middleware.ts` sends a visitor without the cookie from a console route to `/sign-in`, with a return path limited to the same origin.
5. Page `/scope` lists the tenants from `activeTenants` with an Open button. An administrator with one tenant goes straight to `/overview`. After a tenant is chosen, every engine call sends its access token and the `Part-Id` of that tenant.

### 11.3 Workbench: administration screens

Navigation group "Administration".

| Route | Who | Shows and does |
|---|---|---|
| `/admin/tenants` | Platform admin | Registered tenants with name and id. A form creates one: a new UUID is sent as `Part-Id` to the engine's `createTenant` and then to `registerTenant` |
| `/admin/accounts` | Both admins | Accounts the caller may see. Create, enable, disable, unlock, reset password, delete |
| `/admin/members` | Both admins, for the selected tenant | Members of the tenant with status. Add an account, suspend, reactivate, remove |
| `/admin/platform-admins` | Platform admin | Accounts with the platform role. Assign and revoke |

Each server action reads the session again and calls `me` again to decide the caller's rights. A hidden form field never decides them. A caller without the right sees `AvailabilityNotice` with code `permission-denied`.

The ten operator screens keep showing that their live reads are not connected. Connecting them is a separate plan.

## 12. Verification

### 12.1 Local run

- PostgreSQL: a database named `wmi` on the PostgreSQL instance the engine uses.
- Redis: `docker run -d --name wmi-redis -p 6399:6379 redis:7`.
- Harness: from `website_management_identity_engine`, with `WMI_DATABASE_URL`, `WMI_JWT_SECRET`, `WMI_REDIS_URL` and `WMI_INITIALIZE_TABLES=1` set, run `python -m website_management_identity_engine.dev_server`. It listens on port 3199 and answers `POST /graphql`, `POST /verify` and `GET /health`. `/verify` takes the `Authorization` and `Part-Id` headers and the GraphQL query in the body, and answers 200 with the claims of section 7, 401 or 403.
- Tests: `python -m pytest website_management_identity_engine/tests -q`.

The reference tests of each kept feature are ported. A test is dropped when it names a dropped operation, table or helper.

### 12.2 Evidence

Rows marked PostgreSQL run against the real database and the real Redis, not against mocks.

| Id | Proof |
|---|---|
| I-AUTH-01 | A wrong password, an unknown email, a locked account and a non-ACTIVE account all fail sign-in with the same result. PostgreSQL |
| I-AUTH-02 | Five wrong passwords lock the account; `unlockUser` ends the lock. PostgreSQL |
| I-MFA-01 | An account with a one-time code receives `requiresMfa` and a factor list. The right code signs in. The MFA session token works once. PostgreSQL |
| I-SESS-01 | `refreshToken` rotates the pair and refuses the old refresh token. A session ended by `logout`, `logoutAll` or `forceLogout` fails at the next request. PostgreSQL |
| I-SESS-02 | A disabled account fails at the next request, with no delay. PostgreSQL |
| I-CTX-01 | After the checks the claims equal the table in section 7, for a platform admin and for a tenant admin |
| I-TEN-01 | A tenant admin who sends the `Part-Id` of another tenant gets 403. An account with no membership and no platform role that sends a `Part-Id` gets 403. PostgreSQL |
| I-TEN-02 | Two tenants with one admin each: each `tenantMembers` call lists only that admin's tenant. PostgreSQL |
| I-REG-01 | `registerTenant` twice with the same `partId` replays. A used `partId` with another name returns an error. PostgreSQL |
| I-ADM-01 | A tenant admin cannot change or remove a platform admin or a member of another tenant, and cannot touch platform roles. A platform admin can. PostgreSQL |
| I-LOG-01 | Each administrator mutation writes one audit row that names the operator. PostgreSQL |
| I-ENG-01 | Engine: a tenant admin role passes every mutation except `createTenant`; an operator is refused at `createTenant` |
| I-ENG-02 | Engine through its local harness: a real token from this project is accepted; the same token after `logoutAll` gets 401 |
| I-WB-01 | Browser: a wrong password shows the one message and sets no cookie |
| I-WB-02 | Browser: the right password lands on `/overview` with the user name in the header; an account with a one-time code shows the code step first |
| I-WB-03 | Browser: opening `/leads` without a cookie goes to `/sign-in` |
| I-WB-04 | Browser: an administrator with one tenant skips `/scope`; one with two chooses on `/scope` |
| I-WB-05 | Browser: a platform admin creates a tenant on `/admin/tenants`, and it appears on `/scope` |
| I-WB-06 | Browser: a tenant admin adds an account on `/admin/members`; that account signs in and sees the tenant |
| I-WB-07 | Browser: a tenant admin gets `permission-denied` on `/admin/tenants` and `/admin/platform-admins` |

### 12.3 Evidence index

Each row ID in §12.2 is proved by the test file named below. The path is absolute from the repository root. Cross-project rows (`I-ENG-*`, `I-WB-*`) are not tested in this project; they are tracked in `website_management_engine/docs/DEVELOPMENT_PLAN.md` and `website_management_workbench/docs/DEVELOPMENT_PLAN.md`.

| Id | Test file |
|---|---|
| I-AUTH-01 | `C:/Users/bibo7/gitrepo/continuumint/website_management_identity_engine/website_management_identity_engine/tests/test_i_auth_01_login_wrong_password.py` |
| I-AUTH-02 | `C:/Users/bibo7/gitrepo/continuumint/website_management_identity_engine/website_management_identity_engine/tests/test_i_auth_02_login_disabled.py` |
| I-AUTH-03 | `C:/Users/bibo7/gitrepo/continuumint/website_management_identity_engine/website_management_identity_engine/tests/test_i_auth_03_account_lifecycle.py` (full account lifecycle, including audit rows) |
| I-MFA-01 | `C:/Users/bibo7/gitrepo/continuumint/website_management_identity_engine/website_management_identity_engine/tests/test_i_mfa_01_enable_and_verify.py` |
| I-MFA-02 | `C:/Users/bibo7/gitrepo/continuumint/website_management_identity_engine/website_management_identity_engine/tests/test_i_mfa_02_admin_disables_mfa.py` (platform admin removes another account's factor) |
| I-SESS-01 | `C:/Users/bibo7/gitrepo/continuumint/website_management_identity_engine/website_management_identity_engine/tests/test_i_sess_01_session_lifecycle.py` |
| I-SESS-02 | `C:/Users/bibo7/gitrepo/continuumint/website_management_identity_engine/website_management_identity_engine/tests/test_i_sess_02_session_checks.py` |
| I-CTX-01 | `C:/Users/bibo7/gitrepo/continuumint/website_management_identity_engine/website_management_identity_engine/tests/test_i_ctx_01_claims.py` and `C:/Users/bibo7/gitrepo/continuumint/website_management_identity_engine/website_management_identity_engine/tests/test_context_from_verified_claims.py` |
| I-TEN-01 | `C:/Users/bibo7/gitrepo/continuumint/website_management_identity_engine/website_management_identity_engine/tests/test_i_ten_01_tenant_access.py` |
| I-TEN-02 | `C:/Users/bibo7/gitrepo/continuumint/website_management_identity_engine/website_management_identity_engine/tests/test_i_ten_02_member_isolation.py` |
| I-REG-01 | `C:/Users/bibo7/gitrepo/continuumint/website_management_identity_engine/website_management_identity_engine/tests/test_i_reg_01_register_tenant.py` |
| I-ADM-01 | `C:/Users/bibo7/gitrepo/continuumint/website_management_identity_engine/website_management_identity_engine/tests/test_i_adm_01_platform_roles.py` |
| I-LOG-01 | `C:/Users/bibo7/gitrepo/continuumint/website_management_identity_engine/website_management_identity_engine/tests/test_i_auth_03_account_lifecycle.py` (audit assertions at lines 349–359) and `C:/Users/bibo7/gitrepo/continuumint/website_management_identity_engine/website_management_identity_engine/tests/test_i_adm_01_platform_roles.py` |
| I-PURGE-01 | `C:/Users/bibo7/gitrepo/continuumint/website_management_identity_engine/website_management_identity_engine/tests/test_purge_expired_records_pg.py` (script `purge_expired_records.py` from package I-1.3) |
| I-TBL-01 | `C:/Users/bibo7/gitrepo/continuumint/website_management_identity_engine/website_management_identity_engine/tests/test_tables_pg.py` (eleven tables and the platform role seed) |
| I-USR-01 | `C:/Users/bibo7/gitrepo/continuumint/website_management_identity_engine/website_management_identity_engine/tests/test_users_and_user_summary.py` (plan §8.1 reads `users` and `userSummaryByEmail`) |
| I-MEAS-01 | `C:/Users/bibo7/gitrepo/continuumint/website_management_identity_engine/website_management_identity_engine/tests/test_me_auth_status_pg.py` |
| I-SNAP-01 | `C:/Users/bibo7/gitrepo/continuumint/website_management_identity_engine/website_management_identity_engine/tests/test_schema_snapshot.py` (I-0.1 snapshot equality) |
| I-DISP-01 | `C:/Users/bibo7/gitrepo/continuumint/website_management_identity_engine/website_management_identity_engine/tests/test_dispatch_errors.py` |
| I-TOKN-01 | `C:/Users/bibo7/gitrepo/continuumint/website_management_identity_engine/website_management_identity_engine/tests/test_token_refusals.py` (anonymous list of plan §6 and refusals as `AuthenticationError`) |
| I-CFG-01 | `C:/Users/bibo7/gitrepo/continuumint/website_management_identity_engine/website_management_identity_engine/tests/test_config_pg.py` |
| I-DEV-01 | `C:/Users/bibo7/gitrepo/continuumint/website_management_identity_engine/website_management_identity_engine/tests/test_dev_server_http.py` |
| I-BRG-01 | `C:/Users/bibo7/gitrepo/continuumint/website_management_identity_engine/website_management_identity_engine/tests/test_gateway_bridge.py` |
| I-BOOT-01 | `C:/Users/bibo7/gitrepo/continuumint/website_management_identity_engine/website_management_identity_engine/tests/integration/test_bootstrap_platform_admin_pg.py` (I-0.3 first platform admin) |

## 13. Owner steps before live use

1. Follow the [gateway setup](../../docker-website-management-gateway/README.md). The [Identity](../../docker-website-management-gateway/addons/website_management_identity_engine.yaml) and [Engine](../../docker-website-management-gateway/addons/website_management_engine.yaml) routes already request `auth_bridge: identity`. Verify the running image loads `IdentityAuthorizerBridge` for both. Stop if it falls back to signature-only validation.
2. Provision PostgreSQL and Redis, align the gateway and module token settings through the deployment secret store, and verify runtime permissions separately from migration and initialization privileges.
3. Bootstrap the first platform administrator once with `scripts/bootstrap_platform_admin.py`. Supply `WMI_ADMIN_PASSWORD` through the environment, never a command argument.
4. On an isolated stack, repeat the §12 scenarios and X-4. Confirm that the gateway discards untrusted request context and metadata, and that a disabled account, revoked session or removed membership cannot continue to use the protected scope.
5. Record the image revision, route configuration, sanitized results and owner approval. Keep the deployment closed to users until the checks pass. Never point the integration fixtures at shared or production data.
