#!/usr/bin/env bash
################################################################################
# Unit tests for the administration UI gate in appmesh-auth.sh.
#
# The administration UI and its Dex gRPC listener are off by default. Only an
# explicit APPMESH_AUTH_ADMIN_UI=on enables them, and the rendered Dex
# configuration includes the gRPC listener only when the TLS material exists.
# No daemon or network is needed.
#
# Run: bash test/identity/test_admin_ui_gate.sh
################################################################################
set -euo pipefail

SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
REPO_ROOT=$(cd -- "${SCRIPT_DIR}/../.." && pwd -P)
AUTH_SCRIPT="${REPO_ROOT}/src/apps/identity/appmesh-auth.sh"
UI_REPO_ROOT="${REPO_ROOT}"

fail() {
    echo "FAIL: $*" >&2
    exit 1
}

ok() {
    echo "ok - $*"
}

CASE_DIR=$(mktemp -d "${TMPDIR:-/tmp}/appmesh-admin-ui.XXXXXX")
trap 'rm -rf "${CASE_DIR}"' EXIT

export APPMESH_HOME="${CASE_DIR}"
export APPMESH_WORK_DIR="${CASE_DIR}/work"
export APPMESH_AUTH_ISSUER="http://127.0.0.1:6065/auth"
export APPMESH_AUTH_BROWSER_ENTRY="http://127.0.0.1:6060"
export APPMESH_AUTH_LISTEN="127.0.0.1:6065"
export APPMESH_AUTH_TELEMETRY_LISTEN="127.0.0.1:6066"
mkdir -p "${APPMESH_HOME}/config" \
    "${APPMESH_WORK_DIR}/auth/secrets" \
    "${APPMESH_WORK_DIR}/auth/dex" \
    "${APPMESH_WORK_DIR}/ssl"
chmod 700 "${APPMESH_WORK_DIR}/auth" "${APPMESH_WORK_DIR}/auth/secrets" "${APPMESH_WORK_DIR}/auth/dex"
cp "${REPO_ROOT}/src/apps/identity/dex.yaml" "${APPMESH_HOME}/config/dex.yaml"

# shellcheck disable=SC1090
. "${AUTH_SCRIPT}"

password_hash=$(printf "\$2y\$10\$%053s" '' | tr ' ' 'A')

# Out-of-box Dex must bind loopback only; the agent/UI proxy is the public entry.
grep -Eq '^  listen: 127\.0\.0\.1:6065$' "${REPO_ROOT}/src/daemon/security/auth-stack.yaml" ||
    fail "packaged auth-stack.yaml must bind the Dex web listener on loopback"
grep -Eq '^  telemetry_listen: 127\.0\.0\.1:6066$' "${REPO_ROOT}/src/daemon/security/auth-stack.yaml" ||
    fail "packaged auth-stack.yaml must bind Dex telemetry on loopback"
ok "packaged auth-stack defaults bind Dex on loopback"

write_credentials() {
    local file=$1 email=$2 username=$3 user_id=$4
    {
        printf 'email=%s\n' "${email}"
        printf 'username=%s\n' "${username}"
        printf 'user_id=%s\n' "${user_id}"
        printf 'password_hash=%s\n' "${password_hash}"
    } >"${file}"
    chmod 600 "${file}"
}

write_credentials "${APPMESH_WORK_DIR}/auth/secrets/initial-admin-credentials" \
    "admin@appmesh.local" "admin" "2d1c8c38-3898-4c89-a78b-3caa42f203c1"
write_credentials "${APPMESH_WORK_DIR}/auth/secrets/initial-viewer-credentials" \
    "guest@appmesh.local" "guest" "93ad39b4-eb6f-4945-97a1-3366451867fb"
{
    printf 'client_id=appmesh-automation\n'
    printf 'secret=%064s\n' '' | tr ' ' 'a'
} >"${APPMESH_WORK_DIR}/auth/secrets/automation-client"
chmod 600 "${APPMESH_WORK_DIR}/auth/secrets/automation-client"
for leaf in server.pem server-key.pem ca.pem; do
    : >"${APPMESH_WORK_DIR}/ssl/${leaf}"
done

DEX_RUNTIME="${APPMESH_WORK_DIR}/auth/dex/dex.yaml"

unset APPMESH_AUTH_ADMIN_UI
admin_ui_disabled || fail "the administration UI must be disabled when APPMESH_AUTH_ADMIN_UI is unset"
ok "unset APPMESH_AUTH_ADMIN_UI disables the administration UI"

(
    unset APPMESH_AUTH_LISTEN APPMESH_AUTH_TELEMETRY_LISTEN
    render_dex_config || exit 1
    grep -Fq "http: '127.0.0.1:6065'" "${DEX_RUNTIME}" || exit 1
    grep -Fq "http: '127.0.0.1:6066'" "${DEX_RUNTIME}" || exit 1
) || fail "default Dex configuration must bind loopback when APPMESH_AUTH_LISTEN is unset"
ok "default Dex configuration binds loopback without APPMESH_AUTH_LISTEN"

APPMESH_AUTH_ADMIN_UI=off admin_ui_disabled || fail "APPMESH_AUTH_ADMIN_UI=off must disable the administration UI"
ok "APPMESH_AUTH_ADMIN_UI=off disables the administration UI"

if APPMESH_AUTH_ADMIN_UI=on admin_ui_disabled; then
    fail "APPMESH_AUTH_ADMIN_UI=on must enable the administration UI"
fi
ok "APPMESH_AUTH_ADMIN_UI=on enables the administration UI"

render_dex_config || fail "render_dex_config failed with the administration UI disabled"
if grep -q '^grpc:' "${DEX_RUNTIME}"; then
    fail "the default Dex configuration includes the gRPC administration listener"
fi
grep -q '127.0.0.1:6067' "${DEX_RUNTIME}" && fail "the default Dex configuration names the gRPC port"
ok "the default Dex configuration omits the gRPC administration listener"

APPMESH_AUTH_ADMIN_UI=off render_dex_config || fail "render_dex_config failed with APPMESH_AUTH_ADMIN_UI=off"
grep -q '^grpc:' "${DEX_RUNTIME}" && fail "APPMESH_AUTH_ADMIN_UI=off still renders the gRPC administration listener"
ok "APPMESH_AUTH_ADMIN_UI=off omits the gRPC administration listener"

APPMESH_AUTH_ADMIN_UI=on render_dex_config || fail "render_dex_config failed with the administration UI enabled"
grep -q '^grpc:' "${DEX_RUNTIME}" || fail "APPMESH_AUTH_ADMIN_UI=on did not render the gRPC administration listener"
grep -Fq "addr: '127.0.0.1:6067'" "${DEX_RUNTIME}" || fail "the gRPC listener is not on 127.0.0.1:6067"
grep -Fq "tlsCert: '${APPMESH_WORK_DIR}/ssl/server.pem'" "${DEX_RUNTIME}" ||
    fail "the gRPC listener does not reference the mutual-TLS certificate"
ok "APPMESH_AUTH_ADMIN_UI=on renders the loopback mutual-TLS gRPC listener"

rm -f "${APPMESH_WORK_DIR}/ssl/server.pem"
APPMESH_AUTH_ADMIN_UI=on render_dex_config || fail "render_dex_config failed without TLS material"
grep -q '^grpc:' "${DEX_RUNTIME}" && fail "the gRPC listener was rendered without the TLS material"
ok "the gRPC listener is omitted when the TLS material is incomplete"

echo "== loopback-only listener enforcement =="
for listen in 127.0.0.1:6068 localhost:6068 "[::1]:6068"; do
    listen_is_loopback "${listen}" || fail "loopback listener rejected: ${listen}"
done
for listen in 0.0.0.0:6068 ":6068" 192.0.2.10:6068 example.com:6068; do
    if listen_is_loopback "${listen}"; then
        fail "non-loopback listener accepted: ${listen}"
    fi
done
if require_loopback_listen APPMESH_AUTH_ADMIN_LISTEN 0.0.0.0:6068 2>/dev/null; then
    fail "require_loopback_listen accepted a non-loopback value"
fi
ok "administration UI listeners must be loopback"

echo "== the web gateway never forwards the administration UI =="
if grep -Fq "/dexuser/" "${UI_REPO_ROOT}/ui/nginx/default.conf.template" ||
    grep -Fq "APP_MESH_ADMIN_UI_URL" "${UI_REPO_ROOT}/ui/nginx/default.conf.template" ||
    grep -Fq "APP_MESH_ADMIN_UI_URL" "${UI_REPO_ROOT}/ui/Dockerfile"; then
    fail "the UI image still exposes an administration proxy"
fi
if grep -Eq "^[[:space:]]*-[[:space:]]*APPMESH_AUTH_ADMIN_UI=on" "${UI_REPO_ROOT}/script/docker/docker-compose.yaml"; then
    fail "the compose sample enables the administration UI"
fi
ok "no product proxy or sample enables the administration UI"

echo "== default configuration omits the password grant and guest identity =="
rm -f "${DEX_RUNTIME}"
export APPMESH_AUTH_LISTEN="127.0.0.1:6065"
export APPMESH_AUTH_TELEMETRY_LISTEN="127.0.0.1:6066"
export APPMESH_AUTH_ISSUER="http://127.0.0.1:6065/auth"
unset APPMESH_AUTH_GUEST
render_dex_config || fail "render_dex_config failed with secure defaults"
grep -Fq 'grantTypes: ["authorization_code", "refresh_token", "urn:ietf:params:oauth:grant-type:device_code", "client_credentials"]' "${DEX_RUNTIME}" ||
    fail "the Dex grantTypes line is not the expected set"
if grep -Fq '"password"' "${DEX_RUNTIME}"; then
    fail "the password grant is rendered"
fi
if grep -Fq "__APPMESH_AUTH_INITIAL_GUEST_EMAIL__" "${DEX_RUNTIME}" || grep -Fq "guest@appmesh.local" "${DEX_RUNTIME}"; then
    fail "the guest identity is rendered by default"
fi
grep -Fq "__APPMESH_AUTH_INITIAL_ADMIN_EMAIL__" "${DEX_RUNTIME}" && fail "the admin email placeholder was not rendered"
for marker in __APPMESH_AUTH_AUTOMATION_SECRET__ __APPMESH_AUTH_CONTAINER_AGENT_SECRET__ __APPMESH_AUTH_DIGITAL_HUMAN_SECRET__; do
    grep -Fq "${marker}" "${DEX_RUNTIME}" && fail "the ${marker} placeholder was not rendered"
done
for client in appmesh-container-agent appmesh-digital-human; do
    grep -Fq "id: ${client}" "${DEX_RUNTIME}" || fail "the service client ${client} is missing"
done
ok "default Dex configuration disables the password grant and guest; machine clients are rendered"

echo "== non-loopback Dex listener uses TLS =="
: > "${APPMESH_WORK_DIR}/ssl/server.pem"
APPMESH_AUTH_LISTEN="0.0.0.0:6065" APPMESH_AUTH_ISSUER="https://appmesh_master:6065/auth"     render_dex_config || fail "non-loopback Dex render failed"
grep -Fq "https: '0.0.0.0:6065'" "${DEX_RUNTIME}" || fail "non-loopback Dex listener is not HTTPS"
grep -Fq "tlsCert:" "${DEX_RUNTIME}" || fail "Dex HTTPS lacks tlsCert"
grep -Fq "tlsKey:" "${DEX_RUNTIME}" || fail "Dex HTTPS lacks tlsKey"
if APPMESH_AUTH_LISTEN="0.0.0.0:6065" APPMESH_AUTH_ISSUER="http://appmesh_master:6065/auth" render_dex_config 2>/dev/null; then
    fail "non-loopback Dex listener accepted an http issuer"
fi
ok "non-loopback Dex listener requires TLS"

echo "== guest is an explicit opt-in =="
APPMESH_AUTH_GUEST=on render_dex_config || fail "guest opt-in render failed"
grep -Fq "guest@appmesh.local" "${DEX_RUNTIME}" || fail "APPMESH_AUTH_GUEST=on did not render the guest"
if grep -Fq '"password"' "${DEX_RUNTIME}"; then
    fail "a password grant was rendered"
fi
ok "guest requires explicit opt-in"

echo "PASS: administration UI gate verified"
