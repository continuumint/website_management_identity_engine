# Phase 0 task slice

This repository carries the Phase 0 work that names it in [PHASE_TASKS.md](../../website_management_platform/docs/PHASE_TASKS.md) on the platform repo.

## Tasks owned by this project

| Task | Title | Owner | Depends on | Acceptance |
|---|---|---|---|---|
| T0-02 | Map memberships, roles, service principals, tenant selectors and restricted database/migration identities. | Identity / Gateway | T0-01 | P0-01/02 |

## Acceptance evidence

The full acceptance register lives in the [platform development plan](../../website_management_platform/blob/main/docs/DEVELOPMENT_PLAN.md#acceptance-evidence-register).

For T0-02 the acceptance is **P0-01** and **P0-02**:

- **P0-01** — Each pilot decision has a named person, date and approved value. Two synthetic tenants, distinct users, service identities, valid and invalid mappings and site fallback are specified.
  - Pass evidence: Signed scope and mapping matrix, access and rollback roster.

- **P0-02** — Schema drift and link checks exit 0. Consumer digests match pinned contracts. Valid, denied, duplicate, conflicting and pending fixtures have defined results.
  - Pass evidence: Revision manifest, check logs, fixture results, migration and restricted-role design.

## Workflow state

Open, in progress, blocked, ready for review, and closed live on the [GitHub issue](https://github.com/continuumint/website_management_platform/issues/7) for T0-02. This file does not carry a workflow column.
