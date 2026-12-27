#!/usr/bin/env bash
################################################################################
# Unit tests for native install service-user selection in setup.sh.
#
# A fresh native install must not create an OS account: the daemon service uses
# the OS user that starts the install unless APPMESH_DAEMON_EXEC_USER is set.
# root is never selected implicitly, and upgrades keep the persisted identity.
#
# Run: bash test/pack/test_setup_service_user.sh
################################################################################
set -euo pipefail

SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
REPO_ROOT=$(cd -- "${SCRIPT_DIR}/../.." && pwd -P)
SETUP_SCRIPT="${REPO_ROOT}/script/pack/setup.sh"

fail() {
    echo "FAIL: $*" >&2
    exit 1
}

ok() {
    echo "ok - $*"
}

CASE_DIR=$(mktemp -d "${TMPDIR:-/tmp}/appmesh-setup-user.XXXXXX")
trap 'rm -rf "${CASE_DIR}"' EXIT

# Keep platform fallbacks out of the deterministic env-driven cases.
mkdir -p "${CASE_DIR}/bin" "${CASE_DIR}/alias-bin"
printf '#!/bin/sh\necho TestOS\n' >"${CASE_DIR}/bin/uname"
cat >"${CASE_DIR}/alias-bin/id" <<'EOF'
#!/bin/sh
if [ "$*" = "-u toor" ]; then
    echo 0
    exit 0
fi
exec /usr/bin/id "$@"
EOF
chmod +x "${CASE_DIR}/bin/uname" "${CASE_DIR}/alias-bin/id"
export PATH="${CASE_DIR}/bin:${PATH}"

# shellcheck disable=SC1090
. "${SETUP_SCRIPT}"

unset APPMESH_DAEMON_EXEC_USER APPMESH_DAEMON_EXEC_USER_GROUP

user=$(SUDO_USER=nobody SUDO_UID='' PKEXEC_UID='' DOAS_USER='' detect_install_user)
[ "${user}" = "nobody" ] || fail "SUDO_USER was not selected: '${user}'"
ok "sudo caller is selected"

user=$(SUDO_USER=root SUDO_UID='' PKEXEC_UID='' DOAS_USER='' detect_install_user || true)
[ -z "${user}" ] || fail "root must not be selected: '${user}'"
user=$(SUDO_USER=appmesh-missing-user SUDO_UID='' PKEXEC_UID='' DOAS_USER='' detect_install_user || true)
[ -z "${user}" ] || fail "missing user must not be selected: '${user}'"
user=$(PATH="${CASE_DIR}/alias-bin:${PATH}" SUDO_USER=toor SUDO_UID='' PKEXEC_UID='' DOAS_USER='' \
    detect_install_user || true)
[ -z "${user}" ] || fail "UID 0 alias must not be selected: '${user}'"
ok "root, UID 0 aliases, and missing users are rejected"

ENV_FILE="${CASE_DIR}/appmesh.default"
: >"${ENV_FILE}"
chmod 600 "${ENV_FILE}"
USER_MODE=0
SUDO_UID='' PKEXEC_UID='' DOAS_USER='' SUDO_USER=nobody resolve_default_service_user 1
[ "${APPMESH_DAEMON_EXEC_USER}" = "nobody" ] || fail "service user was not exported"
grep -qx 'APPMESH_DAEMON_EXEC_USER=nobody' "${ENV_FILE}" || fail "service user was not persisted"
grep -qx "APPMESH_DAEMON_EXEC_USER_GROUP=$(id -gn nobody)" "${ENV_FILE}" ||
    fail "service group was not persisted"
ok "fresh install persists the installing user and group"

: >"${ENV_FILE}"
unset APPMESH_DAEMON_EXEC_USER APPMESH_DAEMON_EXEC_USER_GROUP
SUDO_UID='' PKEXEC_UID='' DOAS_USER='' SUDO_USER=nobody resolve_default_service_user 0
[ -z "${APPMESH_DAEMON_EXEC_USER:-}" ] || fail "upgrade must not select a service user implicitly"
[ ! -s "${ENV_FILE}" ] || fail "upgrade must not write a service user"
ok "upgrade without a persisted service user keeps root"

cat >"${ENV_FILE}" <<'EOF'
APPMESH_DAEMON_EXEC_USER=persisted-user
APPMESH_DAEMON_EXEC_USER_GROUP=persisted-group
EOF
chmod 600 "${ENV_FILE}"
unset APPMESH_DAEMON_EXEC_USER APPMESH_DAEMON_EXEC_USER_GROUP
SUDO_USER=nobody setup_env_file
[ "${APPMESH_DAEMON_EXEC_USER}" = "persisted-user" ] || fail "persisted service user was lost"
SUDO_UID='' PKEXEC_UID='' DOAS_USER='' SUDO_USER=nobody resolve_default_service_user 1
[ "${APPMESH_DAEMON_EXEC_USER}" = "persisted-user" ] || fail "persisted service user was overwritten"
grep -qx 'APPMESH_DAEMON_EXEC_USER_GROUP=persisted-group' "${ENV_FILE}" ||
    fail "persisted service group was lost"
ok "persisted service user and group survive a rerun"

cat >"${ENV_FILE}" <<'EOF'
APPMESH_DAEMON_EXEC_USER=old-user
APPMESH_DAEMON_EXEC_USER_GROUP=old-group
EOF
chmod 600 "${ENV_FILE}"
export APPMESH_DAEMON_EXEC_USER=nobody
unset APPMESH_DAEMON_EXEC_USER_GROUP
SUDO_USER=nobody setup_env_file
[ "${APPMESH_DAEMON_EXEC_USER}" = "nobody" ] || fail "explicit service user was not applied"
[ -z "${APPMESH_DAEMON_EXEC_USER_GROUP:-}" ] || fail "stale service group was restored"
grep -qx 'APPMESH_DAEMON_EXEC_USER=nobody' "${ENV_FILE}" || fail "explicit service user was not persisted"
if grep -q '^APPMESH_DAEMON_EXEC_USER_GROUP=' "${ENV_FILE}"; then
    fail "stale service group stayed in the environment file"
fi
ok "explicit service user drops the stale persisted group"

: >"${ENV_FILE}"
SUDO_UID='' PKEXEC_UID='' DOAS_USER='' SUDO_USER=nobody resolve_default_service_user 1
[ "${APPMESH_DAEMON_EXEC_USER}" = "nobody" ] || fail "explicit service user was overwritten"
[ ! -s "${ENV_FILE}" ] || fail "explicit service user was rewritten"
unset APPMESH_DAEMON_EXEC_USER
ok "explicit APPMESH_DAEMON_EXEC_USER is kept"

# shellcheck disable=SC2034
USER_MODE=1
SUDO_UID='' PKEXEC_UID='' DOAS_USER='' SUDO_USER=nobody resolve_default_service_user 1
[ -z "${APPMESH_DAEMON_EXEC_USER:-}" ] || fail "user mode must not select a system service user"
ok "user mode is unchanged"
