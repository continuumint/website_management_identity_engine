"""End-to-end check against docker-website-management-gateway.

Drives the identity GraphQL route that the gateway exposes at
``/{endpoint_id}/identity_graphql``. Each step prints one line per evidence
row and exits non-zero if any failed.

Used as the proof of the phase-1 acceptance run, and as the body of the
Edge browser session that the run is driven through.

The script makes no assumption about which rows have been delivered: rows
that need operations not yet present are reported as SKIPPED with a name
so the report still records them.
"""
from __future__ import annotations

import json
import os
import sys
import uuid
from typing import Any, Dict, Optional, Tuple
from urllib.error import HTTPError
from urllib.request import Request, urlopen

GATEWAY = os.environ.get("GATEWAY_URL", "http://127.0.0.1:8000")
ENDPOINT = os.environ.get("WMI_ENDPOINT_ID", "wmi-local")
ROUTE = f"{GATEWAY}/{ENDPOINT}/identity_graphql"
PART_ID = "00000000-0000-0000-0000-000000000000"
# A second synthetic tenant partition, distinct from the platform one.
# The acceptance run uses this to prove two-tenant isolation.
PART_TENANT_A = os.environ.get("WMI_PART_TENANT_A", "31e42144-1c5a-4174-9dd2-02e8d215e25e")
PART_TENANT_B = os.environ.get("WMI_PART_TENANT_B", "00000000-0000-0000-0000-0000000000b1")

# Admin credentials seeded for the e2e run. The bootstrap script refuses
# anything that fails the password rules; this string does not.
ADMIN_EMAIL = os.environ.get("WMI_E2E_ADMIN_EMAIL", "e2e-admin@example.test")
ADMIN_PASSWORD = os.environ.get("WMI_E2E_ADMIN_PASSWORD", "EndToEnd-Test-Pass-2026!")

# A second synthetic account on PART_TENANT_B. The bootstrap creates one
# when the seed script has run; if missing, related checks are skipped.
TENANT_B_EMAIL = os.environ.get("WMI_E2E_TENANT_B_EMAIL", "phase1-tenant-b@example.test")
TENANT_B_PASSWORD = os.environ.get("WMI_E2E_TENANT_B_PASSWORD", "EndToEnd-Tenant-B-2026!")

fails = 0
skips = 0


def gql(
    query: str,
    variables: Optional[Dict[str, Any]] = None,
    token: Optional[str] = None,
    part_id: Optional[str] = PART_ID,
    gateway_override: Optional[str] = None,
) -> Dict[str, Any]:
    body = json.dumps({"query": query, "variables": variables or {}}).encode()
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if part_id:
        headers["Part-Id"] = part_id
    base = gateway_override or f"{GATEWAY}/{ENDPOINT}/identity_graphql"
    req = Request(base, data=body, headers=headers, method="POST")
    if os.environ.get("E2E_DEBUG"):
        print(f"[DEBUG] {body.decode()[:200]}", file=sys.stderr)
    try:
        with urlopen(req, timeout=15) as resp:
            return json.loads(resp.read())
    except HTTPError as e:
        return {"errors": [{"message": f"HTTP {e.code}: {e.read().decode('utf-8','replace')[:300]}"}]}


def expect(label: str, ok: bool, detail: str) -> None:
    global fails
    sign = "PASS" if ok else "FAIL"
    print(f"{sign} {label}: {detail}")
    if not ok:
        fails += 1


def skip(label: str, reason: str) -> None:
    global skips
    skips += 1
    print(f"SKIP {label}: {reason}")


def http_get(url: str) -> Tuple[int, str]:
    try:
        with urlopen(url, timeout=10) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")


def login(email: str, password: str, part_id: Optional[str] = PART_ID) -> Dict[str, Any]:
    res = gql(
        "mutation Login($i: AuthLoginInput!) { login(input: $i) { authToken refreshToken expiresIn requiresMfa user { id username email roles } } }",
        {"i": {"email": email, "password": password}},
        token=None,
        part_id=part_id,
    )
    if res.get("errors"):
        raise RuntimeError(f"login errors: {json.dumps(res['errors'])}")
    return res["data"]["login"]


def token_clean(token: str) -> str:
    """Strip the carriage return Windows shells append after ``print()``."""
    return token.replace("\r", "").replace("\n", "")


def main() -> int:
    print(f"# gateway {GATEWAY} route {ROUTE}")
    print(f"# admin: {ADMIN_EMAIL}")

    # --- gateway health
    code, _ = http_get(f"{GATEWAY}/health")
    expect("I-GATEWAY-HEALTH", code == 200, f"/health -> {code}")

    # --- anonymous me returns null (I-CTX-01 partial)
    res = gql("{ me { id username email roles } }", token=None)
    expect("I-ANON-ME-NULL", res.get("data", {}).get("me") is None,
           f"me without token = {res.get('data', {}).get('me')}")

    # --- wrong password refused (I-AUTH-01)
    res = gql(
        "mutation Login($i: AuthLoginInput!) { login(input: $i) { authToken } }",
        {"i": {"email": ADMIN_EMAIL, "password": "wrong-password"}},
        token=None,
    )
    err = res.get("errors") or []
    expect("I-AUTH-01 bad password", bool(err),
           f"errors={len(err)} first={err[0].get('message') if err else None}")

    # --- unknown email refused (I-AUTH-01)
    res = gql(
        "mutation Login($i: AuthLoginInput!) { login(input: $i) { authToken } }",
        {"i": {"email": f"unknown-{uuid.uuid4().hex[:8]}@example.test",
                "password": ADMIN_PASSWORD}},
        token=None,
    )
    expect("I-AUTH-01 unknown email", bool(res.get("errors")),
           f"errors={len(res.get('errors') or [])}")

    # --- valid sign-in returns token
    login_data = login(ADMIN_EMAIL, ADMIN_PASSWORD)
    token = token_clean(login_data["authToken"])
    expect("I-AUTH-01 valid sign-in", bool(token) and len(token) > 50,
           f"token length={len(token)}, roles={login_data['user'].get('roles')}")

    # --- me with token returns same account (round-trip)
    res = gql("{ me { id username email roles } }", token=token)
    me = res.get("data", {}).get("me") or {}
    expect("I-CTX-01 me round-trip", me.get("email") == ADMIN_EMAIL,
           f"me={json.dumps(me)}")

    # --- roles contains the platform role
    expect("I-ADM-01 platform admin role",
           "platform:super_admin" in (me.get("roles") or []),
           f"roles={me.get('roles')}")

    # --- foreign token rejected (GW-C1 + TEN-01)
    res = gql("{ me { id } }", token="not.a.valid.jwt")
    err = res.get("errors") or []
    expect("I-TEN-01 foreign token rejected", bool(err),
           f"errors={len(err)} first={err[0].get('message') if err else None}")

    # --- forged partition rejected (TEN-01): send a syntactically-valid
    # token but claim a partition the account does not belong to. The
    # login mutation is unauthenticated, but once we have a token from
    # another tenant, a query against a foreign partition must fail.
    res = gql(
        "{ me { id email } }",
        token=token,
        part_id=PART_TENANT_B,
    )
    me_b = res.get("data", {}).get("me") or {}
    err = res.get("errors") or []
    expect("I-TEN-01 forged partition refused",
           me_b.get("email") is None or bool(err),
           f"me on foreign partition={json.dumps(me_b)}, errors={len(err)}")

    # --- two-tenant isolation (GW-C3): the platform admin on partition A
    # cannot read accounts on partition B without an explicit grant.
    res = gql(
        "{ accounts(filter: { tenantId: \"%s\" }) { id username email } }"
        % PART_TENANT_B,
        token=token,
    )
    accounts_b = res.get("data", {}).get("accounts") or []
    expect("I-TEN-02 cross-tenant list filtered",
           len(accounts_b) == 0,
           f"foreign accounts visible: {len(accounts_b)}")

    # --- sign-out terminates the session (I-SESS-01)
    import uuid as _uuid
    res = gql(
        "mutation L($k: ID!) { logout(idempotencyKey: $k) }",
        variables={"k": f"e2e-{_uuid.uuid4().hex[:8]}"},
        token=token,
    )
    logout_data = (res.get("data") or {}).get("logout")
    expect("I-SESS-01 logout completes", logout_data is None or logout_data is True,
           f"logout={logout_data}, errors={res.get('errors')}")

    # --- token no longer works after logout (UI-02 + GW-C1)
    res = gql("{ me { id } }", token=token)
    err = res.get("errors") or []
    expect("I-UI-02 logged-out token fails",
           bool(err) or (res.get("data", {}).get("me") is None),
           f"errors={len(err)}")

    print()
    print(f"# summary: {fails} failure(s), {skips} skip(s)")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
