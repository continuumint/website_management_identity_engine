# Reference analysis: `user_engine` and `perm_engine`

> **Dated record, December 15, 2026.** This analysis explains what was kept and dropped when Identity was ported from two Banyan projects. It describes those projects as they were on that date, before this project had any code. For how Identity works now, read the [development plan](DEVELOPMENT_PLAN.md).

**Sources:** `banyanos/user_engine`, `banyanos/perm_engine` and the gateway source in `silvaengine`, all outside this repository. They were read as code; nothing was run. Section 6 shows which findings were checked a second time. The operation and table lists come from a single automated read.

**In short:**

- `user_engine` handles accounts, passwords, sessions and one-time codes. `perm_engine` checks tokens and permissions.
- This platform needs only part of each. It takes sign-in, account administration, tenant membership, platform roles and the token check.
- Two behaviors were changed on purpose: signing out ends access at once, and account status is never cached.

## 1. What the two projects are

Both are modules of the SilvaEngine gateway. Each is a Python package built on Graphene that runs its SQL through the connection pool of `silvaengine_connections`. `user_engine` decides who a caller is: accounts, passwords, sessions and one-time codes. `perm_engine` decides what a caller may reach, and the gateway calls it to check every token.

| | `user_engine` | `perm_engine` |
|---|---|---|
| Size | 36 files, 14,931 lines | about 18,600 lines |
| GraphQL operations | 22 queries, 56 mutations | 38 queries, 60 mutations |
| Tables | 13 | 19 of its own, plus a copy of the account table that `user_engine` owns |
| Tests | 305 test functions in 18 unit files, one integration file, one end-to-end file | 1,060 test functions in 37 files |
| Services needed | PostgreSQL, Redis, SMTP, S3, an OIDC provider | PostgreSQL |
| Route on the gateway | `/{endpoint_id}/user_engine_graphql` | `/{endpoint_id}/perm_engine_graphql` |
| Entry point | `user_engine/main.py:296` `dispatch_graphql` | `perm_engine/main.py:262` `dispatch_graphql` |

Line counts are for the files as they are on that date. Test counts are counts of `def test_` lines.

## 2. How a request is checked today

1. The gateway reads its route list from `silvaengine_gateway/routes.yaml` and from one small YAML file per module under `module_routes/`.
2. A module whose YAML file has `auth_bridge: banyan` is guarded by `BanyanAuthorizerBridge` in `silvaengine_gateway/auth/middleware.py`. The bridge loads `perm_engine.authorizer.PermAuthorizer` under that fixed module name (`middleware.py:157-176`) and calls `verify_permission(event, None)` on each request (`middleware.py:255-264`). A missing or bad token gets 401; a caller who may not enter the tenant gets 403 (`middleware.py:264-294`).
3. A module without `auth_bridge` gets `FlexJWTMiddleware`, which checks the token signature and expiry only (`silvaengine_gateway/auth/jwt_local.py:31`).
4. `PermAuthorizer.verify_permission` (`perm_engine/authorizer.py:230`) does this, in order:
   - With a token, it decodes the JWT with the `jwt_secret` and `jwt_config` settings (`authorizer.py:363`).
   - It reads the account row named by the `sub` claim and refuses blocked account statuses (`authorizer.py:330-346`).
   - It loads the account's roles from `tenant_perm_user_role` and `tenant_perm_role` (`authorizer.py:474`) and sets `is_admin` when a role has no tenant (`authorizer.py:563`).
   - It requires the tenant named in the token to equal the tenant on the account row and to be an active row of `tenant_tenant` (`authorizer.py:344-358`). A platform admin without a tenant names the tenant in the `Part-Id` header instead (`authorizer.py:520`).
   - Without a token it lets the request through only when every root field of the GraphQL operation is in `ANONYMOUS_OPS` (`authorizer.py:175`).
5. The bridge stores the result as the request's user claims. The gateway copies `user_id`, `is_admin`, `roles`, `tenant_id` and `merchant_id` into the context that module resolvers read (`silvaengine_gateway/router_builder.py:419-449`). A value in the request body cannot override them.
6. The gateway builds the tenant partition from the endpoint in the URL and the `Part-Id` header, as `"{endpoint_id}#{part_id}"` (`router_builder.py:382-411`). Without the header it uses the `tenant_id` claim, then a configured default.

The engine in this repository is the same kind of module. It reads `user_id`, `roles`, `endpoint_id` and `part_id` from that context (`website_management_engine/website_management_engine/utils/actors.py:291-311`).

## 3. user_engine

Paths in this section are relative to `user_engine/user_engine/`.

### 3.1 Operations by feature

| Feature | Queries | Mutations | Needs | For admin sign-in |
|---|---|---|---|---|
| Accounts | `me`, `user`, `users` | `createUser`, `updateUserProfile`, `updateUserByAdmin`, `deleteUser`, `batchDeleteUsers`, `enableUser`, `disableUser`, `unlockUser`, `resendWelcome`, `registerUser` | PostgreSQL; SMTP for `resendWelcome` | Kept, except `batchDeleteUsers`, `resendWelcome` and `registerUser` |
| Passwords | `checkPasswordStrength` | `changePassword`, `adminResetPassword`, `requestPasswordReset`, `confirmPasswordReset` | PostgreSQL; Redis and SMTP for the two reset operations | `changePassword` and `adminResetPassword` kept; reset by mail dropped |
| One-time codes | `userMfaFactors` | `enableMfa`, `verifyMfa`, `disableMfa` | PostgreSQL; Redis during sign-in | Kept |
| Sessions | `userSessions`, `userLoginHistory`, `authStatus`, `authDevices` | `login`, `loginWithMfa`, `refreshToken`, `logout`, `logoutAll`, `forceLogout`, `deleteAuthDevice` | PostgreSQL, Redis | Kept, except `authDevices` and `deleteAuthDevice` |
| Tenant membership | `activeTenants`, `userTenants`, `userSummaryByEmail` | `addUserToTenant`, `updateUserTenantStatus`, `switchActiveTenant` | PostgreSQL | Kept. The reference has no member list and no remove operation |
| Membership by request or invitation | `publicTenants`, `myTenantInvites` | `joinTenant`, `approveTenantJoin`, `inviteUserToTenant`, `respondTenantInvite` | PostgreSQL | Dropped |
| Passkeys | none | `beginWebAuthnRegistration`, `completeWebAuthnRegistration`, `beginWebAuthnAuthentication`, `completeWebAuthnAuthentication` | Redis, the `fido2` library | Dropped |
| Email codes | none | `sendEmailVerificationCode`, `verifyEmailCode`, `verifyResetCode`, `resendActivationEmail` | Redis, SMTP | Dropped |
| Single sign-on | `userSsoIdentities` | `loginWithSso`, `linkSsoIdentity`, `unlinkSsoIdentity` | An OIDC provider | Dropped |
| Company teams | `corp`, `corpMembers`, `corpTenants`, `corpList`, `myCorps` | `createCorp`, `updateCorp`, `deleteCorp`, `addCorpMember`, `removeCorpMember`, `updateCorpMemberRole`, `linkCorpTenant`, `unlinkCorpTenant` | PostgreSQL | Dropped |
| Avatars | none | `avatarUploadUrl` | S3 | Dropped |
| Consent and data | `userConsents`, `userLogs` | `grantConsent`, `revokeConsent`, `exportUserData`, `deleteUserData` | PostgreSQL | Only `userLogs` kept |
| Cleanup | none | `purgeExpiredOperationalRecords` | PostgreSQL | Kept as a script, not as an operation |

### 3.2 Tables

All table definitions are in `utils/utils.py`.

| Table | Holds |
|---|---|
| `tenant_user` | One account per row: name, email, Argon2id password hash, status, MFA flag (`utils/utils.py:34`) |
| `tenant_user_session` | One session per row with the SHA-256 of its refresh token, expiry and revocation time (`utils/utils.py:88`) |
| `tenant_user_mfa` | One-time code factors |
| `tenant_user_login_attempt` | One row per sign-in attempt; the lockout counts these rows |
| `tenant_user_password_history` | Earlier password hashes, for the rule against reusing a password |
| `tenant_user_tenant` | Membership: one row per account and tenant, with `is_primary` and a status of PENDING, ACTIVE or SUSPENDED (`utils/utils.py:325`) |
| `tenant_idempotency_record` | Keys of mutations that already ran |
| `audit_user_event` | Audit rows joined by a hash chain |
| `tenant_user_external_identity` | Single sign-on identities |
| `tenant_user_consent` | Consent records |
| `tenant_user_corp`, `tenant_user_corp_member`, `tenant_user_corp_tenant` | Company teams, their members and their tenants |

### 3.3 How a person gets an account and signs in

- **Self-registration.** `registerUser` creates the account with status PENDING and mails a code. `verifyEmailCode` makes it ACTIVE.
- **By an administrator.** `createUser` creates the account with a status chosen by the administrator. Only an administrator who passes the platform gate may create accounts without limits; in Banyan that gate also accepts merchant administrators.
- **Sign-in.** `Login` (`mutations/user_mutations.py:2282`) checks the password. After five wrong passwords the account is locked for 30 minutes (`handlers/config.py:36-37`). An account without a one-time code receives an access token and a refresh token. An account with a code receives `requiresMfa` and a `mfaSessionToken` instead (`types/auth.py:96-105`). The second call, `loginWithMfa`, takes `mfaSessionToken`, `factorId` and `code` (`types/auth.py:287-290`).
- **Access token.** `issue_access_token` (`utils/security.py:159-211`) writes `sub`, `username`, `jti`, `type`, `iat`, `exp`, `iss` and `aud`, plus `tenant_id` and `merchant_ids` when they are set.
- **Session.** A session row keeps the hash of a fresh refresh token and expires after 30 days unless another time is passed (`models/session.py:176-184`).
- **Refresh.** `refreshToken` consumes the old refresh token in one atomic update, refuses a reused token and issues a new pair.

### 3.4 Tables of other projects that user_engine uses

`user_engine` reads `tenant_merchant` to decide that a tenant exists and to list tenants, writes merchant membership into `tenant_perm_user_merchant`, reads two role tables for its administrator gate, and deletes rows of six permission tables when an account is deleted. Removing the merchant concept without a replacement breaks the tenant existence check, the tenant lists and the administrator gate.

## 4. perm_engine

Paths in this section are relative to `perm_engine/perm_engine/`. Every operation requires a token; none is anonymous.

### 4.1 Operations by feature

| Feature | Queries | Mutations | For two admin roles |
|---|---|---|---|
| Permission view | `userEffectivePermissions`, `userDecisionPath`, `myPermissions`, `userRoles`, `whyDeny` | none | Only `userRoles` |
| Roles | `role`, `roles`, `roleInheritanceTree`, `roleVersions`, `permissionMatrix`, `matrixDiff` | `createRole`, `updateRole`, `deleteRole`, `grantRolePermission`, `revokeRolePermission`, `copyRole`, `createRoleVersion`, `rollbackRoleVersion`, `batchUpdateMatrix`, `assignUserRole`, `revokeUserRole` | `roles`, `assignUserRole`, `revokeUserRole` |
| Direct permissions | none | `grantUserPermission`, `revokeUserPermission` | Dropped |
| User groups | `userGroup`, `userGroups`, `userGroupTree`, `userGroupMembers`, `userGroupRoles` | `createUserGroup`, `updateUserGroup`, `deleteUserGroup`, `addGroupMember`, `removeGroupMember`, `assignGroupRole`, `revokeGroupRole` | Dropped |
| Resource catalog | `resource`, `resources`, `resourceRegistrationStats`, `permissionResourcesExported` | `createResource`, `updateResource`, `deleteResource`, `importResources`, `exportResources`, `registerResources` | Dropped |
| Policies | `policy`, `policies`, `policyVersions`, `diagnose`, `policyHitStats` | nine `createPolicy` to `validatePolicy` operations | Dropped |
| Permission requests | `permissionRequest`, `permissionRequests` | `createPermissionRequest`, `cancelPermissionRequest`, `approveRequest`, `rejectRequest`, `delegateRequest` | Dropped |
| Single sign-on providers | `ssoProvider`, `ssoProviders` | `createSsoProvider`, `updateSsoProvider`, `deleteSsoProvider`, `testSsoConnection` | Dropped |
| One-time codes | `mfaFactors`, `mfaBackupCodes`, `mfaBackupCodesHistory` | `enrollMfaFactor`, `removeMfaFactor`, `generateMfaBackupCodes` | Dropped; the operations of `user_engine` are used |
| Audit | `auditChanges`, `auditDecisions` | none | Dropped |
| Temporary elevation | `elevations` | `createTemporaryElevation`, `revokeTemporaryElevation` | Dropped |
| Data export and erase | none | `gdprEraseUser`, `completeGdprErase`, `gdprExportUserData` | Dropped |
| Settings and whitelists | `configs`, `ipWhitelists`, `userWhitelists` | `updateConfig`, `rollbackConfig`, `addIpWhitelist`, `removeIpWhitelist`, `addUserWhitelist`, `removeUserWhitelist` | Dropped |
| Diagnosis | none | `batchDiagnose`, `generateComplianceReport` | Dropped |

### 4.2 Tables

All table definitions are in `utils/utils.py`.

| Table | Holds |
|---|---|
| `tenant_perm_role` | Roles: a code that is unique, a name, a preset flag, a tenant column that is empty for platform roles, a status and a data scope (`utils/utils.py:102`) |
| `tenant_perm_user_role` | Which account holds which role, with an optional validity period (`utils/utils.py:172`) |
| `tenant_perm_role_resource` | The permission matrix: what each role may do on each resource |
| `tenant_perm_user_permission` | Permissions given to one account directly |
| `tenant_perm_resource` | The catalog of menus, pages, buttons and API actions of the Banyan engines |
| `tenant_perm_role_version` | Saved copies of roles |
| `tenant_perm_policy`, `tenant_perm_policy_version` | Attribute-based policies and their saved copies |
| `tenant_perm_request` | Requests for permission and their decisions |
| `tenant_perm_temporary_elevation` | Time-limited permission elevation |
| `tenant_perm_user_group`, `tenant_perm_user_group_member`, `tenant_perm_group_role` | User groups, their members and their roles |
| `tenant_perm_user_merchant` | Which accounts belong to which merchant and which of them administer it |
| `sys_perm_config`, `sys_perm_whitelist` | Global settings and IP or account whitelists |
| `audit_perm_change`, `audit_perm_decision` | Audit rows for changes and for permission decisions |
| `tenant_idempotency_record` | Keys of mutations that already ran; the same table name as in `user_engine` |
| `tenant_user` | A copy of the account table definition; `user_engine` owns the table |

### 4.3 Role model

- A role row with an empty tenant column is a platform role. Three are seeded at startup: `platform:super_admin`, `platform:tenant_admin` and `platform:merchant_admin` (`utils/resource_seed.py`).
- `is_admin` is true for an account that holds a platform role other than the last two (`authorizer.py:563-581`).
- The gateway receives roles as objects with `role_id`, `name` and `tenant_id` (`authorizer.py:388-396`). The engine in this repository compares role names as strings (`utils/actors.py:311`), so behind this gateway every person was refused at the time.
- The first platform admin is inserted by a script that writes the role assignment directly to the database (`docker-banyanos-gateway/scripts/bootstrap_platform_admin.py:83-91`).
- The permission matrix is read by the guards inside `perm_engine`. The engine in this repository has a fixed role matrix in code, so nothing here would read the matrix.

## 5. Parts that exist only for Banyan

- **Merchant.** The `merchant_ids` column on accounts, the `merchant_ids` token claim, merchant membership tables, merchant administrator gates and the last-merchant-administrator guards.
- **Tenant records.** Both projects read tenants from tables that `merchant_engine` owns: `tenant_merchant` for lists and existence, `tenant_tenant` for the active check.
- **Resource catalog.** The catalog lists the menus, pages and actions of thirteen other engines, built from their deployment manifests.
- **Anonymous operations of other modules.** The anonymous list also covers operations of `merchant_engine`.
- **Service tokens between engines.** The gateway accepts a second kind of token for engine-to-engine calls that this platform has no counterpart for.

## 6. Findings in the reference code

"Re-read" means that the cited lines were read a second time for this analysis. "Single read" means that they were not.

| Finding | Where | Consequence for the port | How checked |
|---|---|---|---|
| The token check looks at the account status only. A token stays valid until it expires after `logout`, `logoutAll` or `forceLogout` | `perm_engine/authorizer.py:283-346` | The port adds a session check on every request | Re-read |
| Account status and tenant activity are cached for 60 seconds | `perm_engine/authorizer.py:43-47`, `79-96` | Disabling an account can take up to 60 seconds. The port uses no cache | Re-read |
| Three session time limits are configured; one expiry time is stored and checked | `user_engine/handlers/config.py:36-38`, `models/session.py:176-184` | Keep as it is | Re-read |
| The sign-in response for an account with a one-time code names no factor, and the second call needs one | `user_engine/types/auth.py:96-105`, `287-290` | The first response also lists the factors | Re-read |
| `logout` needs a session id, and nothing tells a client which session is its own | `user_engine/mutations/user_mutations.py:2731-2764`, `types/session.py:56-60` | The access token carries its session id and `logout` works without the argument | Re-read |
| Switching the active tenant changes the membership flag only; later tokens still take the tenant from the account row | `user_engine/models/corp.py:693-716`, `utils/security.py:204-205` | The port reads the selected tenant on each request instead of from the token | Re-read |
| There is no query that lists the members of a tenant and no operation that removes one; the remove helper refuses a primary membership | `user_engine/models/corp.py:739-749` | Both are added | Re-read |
| `CreateCorp` lets any signed-in caller through, though its docstring says administrator | `user_engine/mutations/corp_mutations.py:125-143` | Dropped with company teams | Re-read |
| `whyDeny` returns one fixed answer, and `generateComplianceReport` is not implemented | `perm_engine/queries/perm_queries.py:1326-1338`, `perm_engine/tests/unit/test_perm_module.py:1103` | Both dropped | Re-read |
| The deployment manifest lists 12 queries and 41 mutations; the schema has 22 and 56 | `user_engine/main.py:43-120` | The port derives the manifest from the schema, as the engine here does | Single read |
| Unit tests replace the database with mocks; real PostgreSQL runs only in the integration tests | `user_engine/tests/conftest.py:78-87` | The sign-in, session, membership and token checks of the port are tested on real PostgreSQL | Single read |
| Tables are created at startup from lists of SQL statements, not by versioned migrations | `perm_engine/utils/utils.py:766-772`, `user_engine/utils/utils.py` | Kept, because the user chose porting | Single read |
| `captchaToken` on the sign-in input is never read | `user_engine/types/auth.py:278` | Removed from the input | Field re-read, use not re-read |
| The gateway bridge loads the authorizer under the fixed module name `perm_engine` | `silvaengine_gateway/auth/middleware.py:157-176` | This platform ships its own bridge and registers it in the gateway | Re-read |

## 7. What this platform takes

From `user_engine`: accounts, passwords, sessions, sign-in with a one-time code, lockout, account administration by administrators, tenant membership, the audit table and idempotency. From `perm_engine`: the role table with the platform role, role assignments and the token check. Everything in section 5 and every operation marked "Dropped" in sections 3.1 and 4.1 stays out.
