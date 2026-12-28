#!/usr/bin/env bash
################################################################################
# Unit tests for the packaged guest-principal seeding in appmesh-auth.sh.
#
# The authentication bootstrap must add a missing guest, repair an existing
# guest whose display_name/email were blanked by an older policy or a JIT
# record, restore the packaged appmesh-viewer role, leave a complete guest
# byte-identical, and never disturb the other principals or roles. No daemon
# or network is needed.
#
# Run: bash test/identity/test_seed_principals.sh
################################################################################
set -euo pipefail

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
REPO_ROOT=$(CDPATH= cd -- "${SCRIPT_DIR}/../.." && pwd -P)
AUTH_SCRIPT="${REPO_ROOT}/src/apps/identity/appmesh-auth.sh"

# The tests run with a custom issuer; the factory default is kept only so the
# retirement path can be checked for a no-op on an unrelated policy.
ISSUER="https://auth.example.test/auth"
GUEST_SUBJECT="CiQ5M2FkMzliNC1lYjZmLTQ5NDUtOTdhMS0zMzY2NDUxODY3ZmISBWxvY2Fs"
AUTOMATION_SUBJECT="ChJhcHBtZXNoLWF1dG9tYXRpb24"
CONTAINER_SUBJECT="ChdhcHBtZXNoLWNvbnRhaW5lci1hZ2VudA"
DIGITAL_SUBJECT="ChVhcHBtZXNoLWRpZ2l0YWwtaHVtYW4"
GUEST_EMAIL="guest@appmesh.local"

fail() {
    echo "FAIL: $*" >&2
    exit 1
}

ok() {
    echo "ok - $*"
}

# The block of one principal, including its four-space key line.
block_of() {
    awk -v header="    $2:" '
        $0 == header { found = 1; print; next }
        found && /^      / { print; next }
        found { exit }
    ' "$1"
}

# One scalar field of a principal, with the surrounding YAML quotes removed.
field_of() {
    block_of "$1" "$2" |
        sed -n "s/^      $3:[[:space:]]*//p" |
        head -n 1 |
        sed -e "s/^'//" -e "s/'$//" -e 's/^"//' -e 's/"$//'
}

# The policy must name the guest with the packaged display name and email.
assert_guest_normalized() {
    local policy=$1 guest_id=$2
    local field
    for field in kind:user "issuer:${ISSUER}" "subject:${GUEST_SUBJECT}" \
        display_name:guest "email:${GUEST_EMAIL}" status:active execution_user:; do
        local key=${field%%:*} want=${field#*:}
        local got
        got=$(field_of "${policy}" "${guest_id}" "${key}")
        [[ "${got}" == "${want}" ]] || fail "guest ${key} is <${got}>, want <${want}>"
    done
    block_of "${policy}" "${guest_id}" | grep -Eq -- '(- appmesh-viewer$|roles: \[[^]]*appmesh-viewer)' ||
        fail "guest does not hold appmesh-viewer"
}

new_case() {
    CASE_NAME=$1
    CASE_DIR=$(mktemp -d "${TMPDIR:-/tmp}/appmesh-seed.XXXXXX")
    trap 'rm -rf "${CASE_DIR}"' EXIT
    mkdir -p "${CASE_DIR}/config" "${CASE_DIR}/work/config"
    export APPMESH_HOME="${CASE_DIR}"
    export APPMESH_WORK_DIR="${CASE_DIR}/work"
    export APPMESH_AUTH_ISSUER="${ISSUER}"
    # Guest seeding is opt-in; these cases exercise the enabled path.
    export APPMESH_AUTH_GUEST=on
    # shellcheck disable=SC1090
    . "${AUTH_SCRIPT}"
    GUEST_ID=$(stable_principal_id "${ISSUER}" "${GUEST_SUBJECT}")
    AUTOMATION_ID=$(stable_principal_id "${ISSUER}" "${AUTOMATION_SUBJECT}")
    CONTAINER_ID=$(stable_principal_id "${ISSUER}" "${CONTAINER_SUBJECT}")
    DIGITAL_ID=$(stable_principal_id "${ISSUER}" "${DIGITAL_SUBJECT}")
    POLICY="${CASE_DIR}/work/config/authorization.yaml"
    write_template
}

# The packaged template, with the built-in bindings deliberately absent.
write_template() {
    cat >"${CASE_DIR}/config/authorization.yaml" <<'YAML'
Authorization:
  provisioning: explicit-or-minimal
  principals:
    system:appmesh:
      kind: system
      issuer: appmesh-internal
      subject: appmesh
      status: active
      execution_user: ""
      roles: []
  roles:
    appmesh-maintenance:
      - app-control
    appmesh-viewer:
      - app-view
YAML
}

# An engine-persisted service binding, so the seed does not add it.
automation_block() {
    printf '    %s:\n' "${AUTOMATION_ID}"
    printf '      kind: service\n'
    printf '      issuer: %s\n' "${ISSUER}"
    printf '      subject: %s\n' "${AUTOMATION_SUBJECT}"
    printf '      status: active\n'
    printf '      execution_user: ""\n'
    printf '      roles: [appmesh-maintenance]\n'
}

service_block() { # id subject role
    printf '    %s:\n' "$1"
    printf '      kind: service\n'
    printf '      issuer: %s\n' "${ISSUER}"
    printf '      subject: %s\n' "$2"
    printf '      status: active\n'
    printf '      execution_user: ""\n'
    printf '      roles: [%s]\n' "$3"
}

# An engine-persisted guest binding, with blank identity claims.
stale_guest_block() {
    printf '    %s:\n' "${GUEST_ID}"
    printf '      connector_id: ""\n'
    printf '      display_name: ""\n'
    printf '      email: ""\n'
    printf '      execution_user: ""\n'
    printf '      issuer: %s\n' "${ISSUER}"
    printf '      kind: user\n'
    printf '      principal_id: %s\n' "${GUEST_ID}"
    printf '      roles:\n'
    printf '        - appmesh-viewer\n'
    printf '        - custom-viewer\n'
    printf '      status: active\n'
    printf '      subject: %s\n' "${GUEST_SUBJECT}"
}

# A complete engine-persisted guest binding (the seed must not rewrite it).
complete_guest_block() {
    printf '    %s:\n' "${GUEST_ID}"
    printf '      connector_id: "local"\n'
    printf '      display_name: guest\n'
    printf '      email: %s\n' "${GUEST_EMAIL}"
    printf '      execution_user: ""\n'
    printf '      issuer: %s\n' "${ISSUER}"
    printf '      kind: user\n'
    printf '      principal_id: %s\n' "${GUEST_ID}"
    printf '      roles:\n'
    printf '        - appmesh-viewer\n'
    printf '      status: active\n'
    printf '      subject: %s\n' "${GUEST_SUBJECT}"
}

# A guest record that is otherwise complete but lacks the packaged viewer role
# (the JIT auto-provisioning shape: roles: []).
viewerless_guest_block() {
    printf '    %s:\n' "${GUEST_ID}"
    printf '      display_name: guest\n'
    printf '      email: %s\n' "${GUEST_EMAIL}"
    printf '      execution_user: ""\n'
    printf '      issuer: %s\n' "${ISSUER}"
    printf '      kind: user\n'
    printf '      roles: []\n'
    printf '      status: active\n'
    printf '      subject: %s\n' "${GUEST_SUBJECT}"
}

unrelated_block() {
    printf '    oidc:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa:\n'
    printf '      display_name: "Other User"\n'
    printf '      email: "other@example.test"\n'
    printf '      issuer: "https://other.example/auth"\n'
    printf '      kind: user\n'
    printf '      roles:\n'
    printf '        - appmesh-viewer\n'
    printf '      status: active\n'
    printf '      subject: other-subject\n'
}

retired_block() {
    printf '    # Stale guest binding pinned to the factory-default issuer.\n'
    printf '    %s:\n' "${RETIRED_ID}"
    printf '      kind: user\n'
    printf '      issuer: %s\n' "${DEX_FACTORY_DEFAULT_ISSUER}"
    printf '      subject: %s\n' "${GUEST_SUBJECT}"
    printf '      status: active\n'
    printf '      execution_user: ""\n'
    printf '      roles: [appmesh-viewer]\n'
}

write_policy() {
    local with_automation=$1 guest_mode=$2 with_unrelated=$3 with_retired=${4:-0}
    {
        printf 'Authorization:\n'
        printf '  provisioning: explicit-or-minimal\n'
        printf '  principals:\n'
        printf '    system:appmesh:\n'
        printf '      kind: system\n'
        printf '      issuer: appmesh-internal\n'
        printf '      subject: appmesh\n'
        printf '      status: active\n'
        printf '      execution_user: ""\n'
        printf '      roles: []\n'
        if [[ "${with_automation}" == 1 ]]; then
            automation_block
            service_block "${CONTAINER_ID}" "${CONTAINER_SUBJECT}" appmesh-agent
            service_block "${DIGITAL_ID}" "${DIGITAL_SUBJECT}" digital-human
        fi
        case "${guest_mode}" in
            stale) stale_guest_block ;;
            complete) complete_guest_block ;;
            viewerless) viewerless_guest_block ;;
        esac
        [[ "${with_unrelated}" == 1 ]] && unrelated_block
        [[ "${with_retired}" == 1 ]] && retired_block
        printf '  roles:\n'
        printf '    appmesh-maintenance:\n'
        printf '      - app-control\n'
        printf '    appmesh-viewer:\n'
        printf '      - app-view\n'
        printf '    appmesh-agent:\n'
        printf '      - app-run-async\n'
        printf '    digital-human:\n'
        printf '      - app-run-task\n'
        printf '    custom-viewer:\n'
        printf '      - app-view\n'
    } >"${POLICY}"
}

# (a) A missing guest is added with every packaged field.
case_missing_guest() {
    new_case "missing guest is added"
    write_template
    cp "${CASE_DIR}/config/authorization.yaml" "${POLICY}"
    seed_builtin_principals
    assert_guest_normalized "${POLICY}" "${GUEST_ID}"
    [[ "$(grep -Fxc "    ${GUEST_ID}:" "${POLICY}")" == 1 ]] || fail "guest was duplicated"
    block_of "${POLICY}" "system:appmesh" | grep -Fq "kind: system" || fail "system principal was lost"
    for service in "${AUTOMATION_ID}|appmesh-maintenance" "${CONTAINER_ID}|appmesh-agent" "${DIGITAL_ID}|digital-human"; do
        block_of "${POLICY}" "${service%%|*}" | grep -Fq "roles: [${service#*|}]" ||
            fail "service principal ${service%%|*} was not seeded"
    done
    for role in appmesh-maintenance appmesh-agent digital-human; do
        grep -Fqx "    ${role}:" "${POLICY}" || fail "role ${role} was not seeded"
    done
    ok "${CASE_NAME}"
}

# (b) An existing guest with empty display_name/email is repaired in place.
case_stale_guest() {
    new_case "stale guest is repaired"
    write_policy 1 stale 0
    seed_builtin_principals
    assert_guest_normalized "${POLICY}" "${GUEST_ID}"
    [[ "$(grep -Fxc "    ${GUEST_ID}:" "${POLICY}")" == 1 ]] || fail "guest was duplicated"
    block_of "${POLICY}" "${GUEST_ID}" | grep -Fq -- "- custom-viewer" ||
        fail "an existing extra role was lost"
    block_of "${POLICY}" "${GUEST_ID}" | grep -Fq "principal_id: ${GUEST_ID}" ||
        fail "the preserved principal_id field was lost"
    # A second run is a no-op.
    cp "${POLICY}" "${CASE_DIR}/after-repair.yaml"
    seed_builtin_principals
    cmp -s "${CASE_DIR}/after-repair.yaml" "${POLICY}" || fail "the repair is not idempotent"
    ok "${CASE_NAME}"
}

# (c) A complete guest is left byte-identical (engine field order included).
case_complete_guest() {
    new_case "complete guest is unchanged"
    write_policy 1 complete 0
    cp "${POLICY}" "${CASE_DIR}/before.yaml"
    seed_builtin_principals
    cmp -s "${CASE_DIR}/before.yaml" "${POLICY}" || {
        diff -u "${CASE_DIR}/before.yaml" "${POLICY}" >&2 || true
        fail "a complete policy was rewritten"
    }
    ok "${CASE_NAME}"
}

# (d) Other principals and their blocks are preserved during a repair.
case_other_principals() {
    new_case "other principals are preserved"
    write_policy 1 stale 1
    local before after
    before=$(block_of "${POLICY}" "oidc:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
    seed_builtin_principals
    after=$(block_of "${POLICY}" "oidc:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
    [[ -n "${before}" && "${before}" == "${after}" ]] || fail "an unrelated principal was changed"
    block_of "${POLICY}" "system:appmesh" | grep -Fq "kind: system" || fail "system principal was lost"
    assert_guest_normalized "${POLICY}" "${GUEST_ID}"
    ok "${CASE_NAME}"
}

# (e) The factory-default-issuer guest binding (and its comment) is retired.
case_factory_retirement() {
    new_case "factory-default guest binding is retired"
    RETIRED_ID=$(stable_principal_id "${DEX_FACTORY_DEFAULT_ISSUER}" "${GUEST_SUBJECT}")
    write_policy 1 complete 0 1
    seed_builtin_principals
    if grep -Fqx "    ${RETIRED_ID}:" "${POLICY}"; then
        fail "the factory-default guest binding survived"
    fi
    grep -Fq "Stale guest binding pinned to the factory-default issuer" "${POLICY}" &&
        fail "the retired binding's comment survived"
    assert_guest_normalized "${POLICY}" "${GUEST_ID}"
    ok "${CASE_NAME}"
}

# (f) A JIT-era guest without the viewer role gains the packaged role.
case_viewerless_guest() {
    new_case "viewerless guest gains appmesh-viewer"
    write_policy 1 viewerless 0
    seed_builtin_principals
    assert_guest_normalized "${POLICY}" "${GUEST_ID}"
    cp "${POLICY}" "${CASE_DIR}/after-viewer-repair.yaml"
    seed_builtin_principals
    cmp -s "${CASE_DIR}/after-viewer-repair.yaml" "${POLICY}" || fail "the viewer repair is not idempotent"
    ok "${CASE_NAME}"
}

# A default deployment does not add the guest identity.
case_guest_off() {
    new_case "guest is not added by default"
    APPMESH_AUTH_GUEST=off
    write_template
    cp "${CASE_DIR}/config/authorization.yaml" "${POLICY}"
    seed_builtin_principals
    if grep -Fqx "    ${GUEST_ID}:" "${POLICY}"; then
        fail "guest was added while APPMESH_AUTH_GUEST is off"
    fi
    ok "${CASE_NAME}"
}

# Turning guest off retires an existing guest binding.
case_guest_disabled_retires() {
    new_case "disabling guest retires the existing binding"
    APPMESH_AUTH_GUEST=off
    write_policy 1 complete 0
    seed_builtin_principals
    if grep -Fqx "    ${GUEST_ID}:" "${POLICY}"; then
        fail "existing guest binding survived APPMESH_AUTH_GUEST=off"
    fi
    block_of "${POLICY}" "system:appmesh" | grep -Fq "kind: system" || fail "system principal was lost"
    ok "${CASE_NAME}"
}

( case_missing_guest )
( case_stale_guest )
( case_complete_guest )
( case_other_principals )
( case_factory_retirement )
( case_viewerless_guest )
# Disabling guest removes its legacy credential file and marker.
case_guest_credentials_retired() {
    new_case "disabling guest removes legacy viewer credentials"
    local secret_dir="${APPMESH_WORK_DIR}/auth/secrets"
    mkdir -p "${secret_dir}"
    printf 'password=legacy\n' > "${DEX_GUEST_CREDENTIALS}"
    printf 'ready\n' > "${DEX_GUEST_CREDENTIAL_MARKER}"
    retire_guest_credentials
    [[ ! -e "${DEX_GUEST_CREDENTIALS}" ]] || fail "guest credential file survived retirement"
    [[ ! -e "${DEX_GUEST_CREDENTIAL_MARKER}" ]] || fail "guest credential marker survived retirement"
    ok "${CASE_NAME}"
}

( case_guest_off )
( case_guest_disabled_retires )
( case_guest_credentials_retired )
echo "PASS: guest principal seeding and repair verified"
