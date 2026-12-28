# Phase 0 mapping additions

This file holds the Phase 0 additions to the identity and gateway
mapping matrix that live in the identity engine. The cross-project
record at `website_management_platform/docs/PHASE_0_MAPPING_MATRIX.md`
names the row that links to this file.

## Identity roles and claims

The identity engine exposes a single platform role
`platform:super_admin` and a tenant claim `tenant_admin`. The
identity authorizer writes the `tenant_admin` claim into the JWT
when a tenant is selected
(`website_management_identity_engine/website_management_identity_engine/authorizer.py:329`).

| Role code | Stored in | Granted by |
|---|---|---|
| `platform:super_admin` | `tenant_perm_role` (`utils.py:357`) | `assignUserRole` (`schema_snapshot.graphql`) |
| `tenant_admin` | JWT claims (`authorizer.py:329`) | tenant membership + selection |

Anonymous operations (no token) are allowed only for the six root
fields named in `authorizer.py:72-79`.

## Account state

`UserStatusEnum` (`schema_snapshot.graphql:10-19`):
`PENDING`, `ACTIVE`, `LOCKED`, `INACTIVE`, `DISABLED`,
`DEACTIVATED`, `PASSWORD_EXPIRED`. The Agent never sees a non-active
account; the Engine returns `FORBIDDEN` if the actor cannot be
resolved.

## MFA

`MfaTypeEnum` (`schema_snapshot.graphql:24-27`): only `TOTP`.

## Restricted database role

The Engine certification suite defines `wme_runtime`
(`website_management_engine/website_management_engine/tests/test_postgres_certification.py:108`)
with `NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE` and CRUD on
engine tables. The deployed gateway does not yet use a separate
runtime role; that is Phase 1 task T1-01.

## Foreign-token rejection

The deployed gateway does not currently reject tokens minted by an
external identity provider. Phase 1 task T1-02 covers the
certification.

## Membership removal

Membership removal takes effect on the next request. The identity
test suite asserts the behavior at
`website_management_identity_engine/website_management_identity_engine/tests/test_i_ten_01_tenant_access.py:35,67,125`.

## Revocation

`logoutAll`, `logout` and `forceLogout` end different sets of
sessions. The behavior is asserted in the identity test suite.
