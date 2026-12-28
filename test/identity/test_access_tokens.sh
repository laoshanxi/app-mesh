#!/usr/bin/env bash
################################################################################
# Unit tests for the local admin access-token commands in appmesh-auth.sh.
#
# Tokens are issued with an explicit lifetime, stored as hashes only, listed
# without secrets, replaced (old revoked, new issued), and revoked immediately.
# No daemon or network is needed.
#
# Run: bash test/identity/test_access_tokens.sh
################################################################################
set -euo pipefail

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
REPO_ROOT=$(cd -- "${SCRIPT_DIR}/../.." && pwd -P)
AUTH_SCRIPT="${REPO_ROOT}/src/apps/identity/appmesh-auth.sh"

fail() { echo "FAIL: $*" >&2; exit 1; }
ok() { echo "ok - $*"; }

TMP=$(mktemp -d "${TMPDIR:-/tmp}/appmesh-access-tokens.XXXXXX")
trap 'rm -rf "${TMP}"' EXIT
export APPMESH_HOME="${TMP}"
export APPMESH_WORK_DIR="${TMP}/work"
export APPMESH_AUTH_ISSUER="http://127.0.0.1:6065/auth"
mkdir -p "${APPMESH_WORK_DIR}/config"
chmod 700 "${APPMESH_WORK_DIR}"
# shellcheck disable=SC1090
. "${AUTH_SCRIPT}"

PRINCIPAL=$(stable_principal_id "${APPMESH_AUTH_ISSUER}" "${DEX_CONTAINER_AGENT_SUBJECT}")
cat >"${APPMESH_WORK_DIR}/config/authorization.yaml" <<YAML
Authorization:
  roles:
    appmesh-agent:
      - app-view
  principals:
    ${PRINCIPAL}:
      kind: service
      issuer: ${APPMESH_AUTH_ISSUER}
      subject: ${DEX_CONTAINER_AGENT_SUBJECT}
      status: active
      roles: [appmesh-agent]
YAML
chmod 600 "${APPMESH_WORK_DIR}/config/authorization.yaml"

TOKEN=$("${AUTH_SCRIPT}" access-token issue appmesh-container-agent 30d nightly 2>"${TMP}/issue.err") ||
    fail "issue failed: $(cat "${TMP}/issue.err")"
[[ "${TOKEN}" =~ ^ampt_[0-9a-f]{32}_[0-9a-f]{64}$ ]] || fail "unexpected token shape: ${TOKEN}"
TOKEN_ID=${TOKEN#ampt_}
TOKEN_ID=${TOKEN_ID%%_*}
grep -Fq "token_id=${TOKEN_ID}" "${TMP}/issue.err" || fail "issue did not report the token id"
TOKEN_FILE="${APPMESH_WORK_DIR}/auth/tokens/${TOKEN_ID}.token"
[[ -f "${TOKEN_FILE}" && ! -L "${TOKEN_FILE}" ]] || fail "token file is missing"
TOKEN_META=$(stat_fmt '%u:%g:%a' "${TOKEN_FILE}")
[[ "${TOKEN_META##*:}" == "600" ]] || fail "token file mode is not 0600"
[[ "$(credential_value "${TOKEN_FILE}" principal)" == "${PRINCIPAL}" ]] || fail "token bound to the wrong principal"
[[ "$(credential_value "${TOKEN_FILE}" label)" == "nightly" ]] || fail "token label was not stored"
[[ "$(credential_value "${TOKEN_FILE}" token_sha256)" == "$(printf '%s' "${TOKEN}" | openssl dgst -sha256 | awk '{print $NF}')" ]] ||
    fail "stored token hash does not match"
if grep -Fq "${TOKEN}" "${TOKEN_FILE}"; then
    fail "plaintext token is stored on disk"
fi
created=$(credential_value "${TOKEN_FILE}" created_at)
expires=$(credential_value "${TOKEN_FILE}" expires_at)
[[ $((expires - created)) -eq $((30 * 86400)) ]] || fail "30d lifetime was not applied: $((expires - created))"
ok "issue stores a hashed token bound to the principal with the requested lifetime"

LIST=$("${AUTH_SCRIPT}" access-token list)
printf '%s\n' "${LIST}" | grep -Fq "${TOKEN_ID}" || fail "list does not include the token id"
printf '%s\n' "${LIST}" | grep -Fq "${PRINCIPAL}" || fail "list does not include the principal"
printf '%s\n' "${LIST}" | grep -Fq "nightly" || fail "list does not include the label"
printf '%s\n' "${LIST}" | grep -Fq "active" || fail "list does not show the active status"
if printf '%s\n' "${LIST}" | grep -Fq "${TOKEN}"; then
    fail "list exposes the token secret"
fi
ok "list reports token metadata without secrets"

REPLACED=$("${AUTH_SCRIPT}" access-token replace "${TOKEN_ID}" 12h 2>"${TMP}/replace.err") ||
    fail "replace failed: $(cat "${TMP}/replace.err")"
[[ "${REPLACED}" =~ ^ampt_[0-9a-f]{32}_[0-9a-f]{64}$ ]] || fail "replacement token has an unexpected shape"
[[ "${REPLACED}" != "${TOKEN}" ]] || fail "replace returned the old token"
NEW_ID=${REPLACED#ampt_}
NEW_ID=${NEW_ID%%_*}
[[ ! -e "${TOKEN_FILE}" ]] || fail "replace did not revoke the old token"
NEW_FILE="${APPMESH_WORK_DIR}/auth/tokens/${NEW_ID}.token"
[[ -f "${NEW_FILE}" ]] || fail "replace did not create the new token"
[[ "$(credential_value "${NEW_FILE}" label)" == "nightly" ]] || fail "replace lost the label"
created=$(credential_value "${NEW_FILE}" created_at)
expires=$(credential_value "${NEW_FILE}" expires_at)
[[ $((expires - created)) -eq $((12 * 3600)) ]] || fail "replace did not apply the new lifetime"
ok "replace issues a new token and revokes the old token"

REVOKE=$("${AUTH_SCRIPT}" access-token revoke "${NEW_ID}")
[[ "${REVOKE}" == "revoked ${NEW_ID}" ]] || fail "unexpected revoke output: ${REVOKE}"
[[ ! -e "${NEW_FILE}" ]] || fail "revoke left the token file behind"
if "${AUTH_SCRIPT}" access-token revoke "${NEW_ID}" >/dev/null 2>&1; then
    fail "revoking an unknown token succeeded"
fi
ok "revoke deletes the token immediately"

for duration in 0m 30x 999999999d; do
    if "${AUTH_SCRIPT}" access-token issue appmesh-container-agent "${duration}" >/dev/null 2>&1; then
        fail "invalid duration accepted: ${duration}"
    fi
done
if "${AUTH_SCRIPT}" access-token issue unknown-principal 10m >/dev/null 2>&1; then
    fail "unknown principal was accepted"
fi
if "${AUTH_SCRIPT}" access-token issue system:appmesh 10m >/dev/null 2>&1; then
    fail "system principal was accepted"
fi
if "${AUTH_SCRIPT}" access-token issue appmesh-container-agent 10m 'bad;label' >/dev/null 2>&1; then
    fail "unsupported label was accepted"
fi
ok "invalid durations, unknown principals, and invalid labels are rejected"

MONTH=$("${AUTH_SCRIPT}" access-token issue appmesh-container-agent 1mo 2>/dev/null)
MONTH_ID=${MONTH#ampt_}
MONTH_ID=${MONTH_ID%%_*}
MONTH_FILE="${APPMESH_WORK_DIR}/auth/tokens/${MONTH_ID}.token"
[[ "$(credential_value "${MONTH_FILE}" expires_at)" -ge $(( $(date +%s) + 29 * 86400 )) ]] ||
    fail "1mo duration did not apply (approximate 30-day month expected)"
"${AUTH_SCRIPT}" access-token revoke "${MONTH_ID}" >/dev/null
ok "1mo is accepted as a 30-day lifetime"

# Non-default BaseConfig.WorkingDirectory in config.yaml must resolve like the daemon.
CUSTOM_ROOT="${TMP}/custom-root"
CUSTOM_WORK="${CUSTOM_ROOT}/custom-work"
mkdir -p "${CUSTOM_ROOT}/config" "${CUSTOM_WORK}/config"
chmod 700 "${CUSTOM_ROOT}" "${CUSTOM_WORK}"
cat >"${CUSTOM_ROOT}/config/config.yaml" <<YAML
BaseConfig:
  WorkingDirectory: custom-work
YAML
cat >"${CUSTOM_WORK}/config/authorization.yaml" <<YAML
Authorization:
  roles:
    appmesh-agent:
      - app-view
  principals:
    ${PRINCIPAL}:
      kind: service
      issuer: ${APPMESH_AUTH_ISSUER}
      subject: ${DEX_CONTAINER_AGENT_SUBJECT}
      status: active
      roles: [appmesh-agent]
YAML
chmod 600 "${CUSTOM_WORK}/config/authorization.yaml"

CUSTOM_TOKEN=$(env -u APPMESH_WORK_DIR -u APPMESH_BaseConfig_WorkingDirectory \
    APPMESH_HOME="${CUSTOM_ROOT}" APPMESH_AUTH_ISSUER="${APPMESH_AUTH_ISSUER}" \
    "${AUTH_SCRIPT}" access-token issue appmesh-container-agent 10m workdir 2>"${TMP}/workdir.err") ||
    fail "config.yaml WorkingDirectory issue failed: $(cat "${TMP}/workdir.err")"
CUSTOM_ID=${CUSTOM_TOKEN#ampt_}
CUSTOM_ID=${CUSTOM_ID%%_*}
[[ -f "${CUSTOM_WORK}/auth/tokens/${CUSTOM_ID}.token" ]] ||
    fail "token was not stored under BaseConfig.WorkingDirectory"
[[ ! -e "${CUSTOM_ROOT}/work/auth/tokens/${CUSTOM_ID}.token" ]] ||
    fail "token was stored under the default work directory"
ok "BaseConfig.WorkingDirectory in config.yaml is resolved for access tokens"

echo "PASS: access token commands verified"
