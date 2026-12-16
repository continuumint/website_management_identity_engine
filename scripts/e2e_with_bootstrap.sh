#!/usr/bin/env bash
# Run the e2e Gateway script with a freshly bootstrapped admin in the compose stack.
# The identity tests truncate their tables, so the admin can disappear between calls.

set -e
cd "$(dirname "$0")/../.."

PG_PW=$(awk -F= '/^POSTGRES_PASSWORD=/{print $2}' docker-website-management-gateway/.env | sed -E "s/[\"']//g; s/^ +//; s/ +$//")
RP=$(awk -F= '/^REDIS_PASSWORD=/{print $2}' docker-website-management-gateway/.env | sed -E "s/[\"']//g; s/^ +//; s/ +$//")
JWT=$(awk -F= '/^JWT_SECRET=/{print $2}' docker-website-management-gateway/.env | sed -E "s/[\"']//g; s/^ +//; s/ +$//")

export WMI_ADMIN_PASSWORD='EndToEnd-Test-Pass-2026!'

docker exec -e WMI_ADMIN_PASSWORD website-management-gateway \
    python /app/identity/scripts/bootstrap_platform_admin.py \
    --email e2e-admin@example.test --display-name "E2E Admin" 2>&1 | tail -1

# The bad-password probe in e2e_gateway.py writes failed-login attempts; if
# those reach DEFAULT_LOGIN_MAX_FAILED_ATTEMPTS the account is auto-locked
# and the valid sign-in below would fail. Wipe attempts and unlock first.
docker exec website-management-postgres psql -U wme -d wmi \
    -c "delete from tenant_user_login_attempt where account like 'e2e-%';" \
    -c "update tenant_user set status='ACTIVE' where email like 'e2e-%';" 2>&1 | tail -2

export WMI_DATABASE_URL="postgresql://wme:${PG_PW}@127.0.0.1:5432/wmi"
export WMI_REDIS_URL="redis://:${RP}@127.0.0.1:6399/0"
export WMI_JWT_SECRET="${JWT}"
python website_management_identity_engine/scripts/e2e_gateway.py
