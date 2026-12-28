#!/usr/bin/env bash
################################################################################
# Unit tests for the packaged machine clients in appmesh-auth.sh.
#
# Each confidential client gets its own 0600 credential file, a stable subject,
# and a token exchange that uses that client's own secret (not another
# client's). Runs with a fake curl; no daemon or network is needed.
#
# Run: bash test/identity/test_service_clients.sh
################################################################################
set -euo pipefail

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
REPO_ROOT=$(cd -- "${SCRIPT_DIR}/../.." && pwd -P)
AUTH_SCRIPT="${REPO_ROOT}/src/apps/identity/appmesh-auth.sh"

fail() { echo "FAIL: $*" >&2; exit 1; }
ok() { echo "ok - $*"; }

TMP=$(mktemp -d "${TMPDIR:-/tmp}/appmesh-service-clients.XXXXXX")
trap 'rm -rf "${TMP}"' EXIT
export APPMESH_HOME="${TMP}"
export APPMESH_WORK_DIR="${TMP}/work"
mkdir -p "${APPMESH_WORK_DIR}/auth/secrets" "${APPMESH_WORK_DIR}/config"
chmod 700 "${APPMESH_WORK_DIR}/auth" "${APPMESH_WORK_DIR}/auth/secrets"
# shellcheck disable=SC1090
. "${AUTH_SCRIPT}"

STUB_BIN="${TMP}/bin"
mkdir -p "${STUB_BIN}"
cat >"${STUB_BIN}/curl" <<'STUB'
#!/usr/bin/env bash
cat >"${CURL_STUB_BODY:?}"
printf '%s\n' "$@" >"${CURL_STUB_ARGS:?}"
printf '%s' '{"access_token":"stub-machine.jwt","token_type":"Bearer","expires_in":1800}'
STUB
chmod 755 "${STUB_BIN}/curl"
export CURL_STUB_BODY="${TMP}/body"
export CURL_STUB_ARGS="${TMP}/args"
export PATH="${STUB_BIN}:${PATH}"

ensure_service_clients
for spec in \
    "appmesh-automation:${DEX_AUTOMATION_CLIENT_FILE}" \
    "appmesh-container-agent:${DEX_CONTAINER_AGENT_CLIENT_FILE}" \
    "appmesh-digital-human:${DEX_DIGITAL_HUMAN_CLIENT_FILE}"; do
    client_id=${spec%%:*}
    file=${spec#*:}
    private_file_metadata "${file}" >/dev/null || fail "${client_id} credential file is missing or not 0600"
    [[ "$(service_client_value "${file}" client_id)" == "${client_id}" ]] || fail "${client_id} file has the wrong client_id"
    [[ "$(service_client_value "${file}" secret)" =~ ^[0-9a-f]{64}$ ]] || fail "${client_id} secret is malformed"
done
before=$(cat "${DEX_CONTAINER_AGENT_CLIENT_FILE}")
ensure_service_clients
[[ "$(cat "${DEX_CONTAINER_AGENT_CLIENT_FILE}")" == "${before}" ]] || fail "ensure_service_clients rotated an existing secret"
ok "service clients get separate immutable 0600 credential files"

for client_id in appmesh-automation appmesh-container-agent appmesh-digital-human; do
    token=$(request_service_client_token "${client_id}") || fail "token exchange failed for ${client_id}"
    [[ "${token}" == "stub-machine.jwt" ]] || fail "unexpected token for ${client_id}: ${token}"
    file=$(service_client_file_for_id "${client_id}")
    secret=$(service_client_value "${file}" secret)
    grep -Fq "client_id=${client_id}&client_secret=${secret}" "${CURL_STUB_BODY}" ||
        fail "${client_id} token exchange used another client's credential"
done
ok "each machine client exchanges its own credential"

if (request_service_client_token appmesh-unknown) >/dev/null 2>&1; then
    fail "an unknown machine client was accepted"
fi
ok "unknown machine clients are rejected"

echo "PASS: machine client credentials verified"
