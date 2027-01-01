#!/usr/bin/env bash
set -euo pipefail

umask 077

resolve_script_dir() {
    local source=${BASH_SOURCE[0]}
    local resolved
    if resolved=$(readlink -f "${source}" 2>/dev/null) && [[ -n "${resolved}" ]]; then
        CDPATH= cd -- "$(dirname -- "${resolved}")" && pwd -P
        return
    fi
    while [[ -L "${source}" ]]; do
        local dir link
        dir=$(CDPATH= cd -- "$(dirname -- "${source}")" && pwd -P)
        link=$(readlink "${source}")
        if [[ "${link}" == /* ]]; then
            source=${link}
        else
            source="${dir}/${link}"
        fi
    done
    CDPATH= cd -- "$(dirname -- "${source}")" && pwd -P
}

peek_working_directory() {
    local root=$1 config value=""
    for config in "${root}/work/config/config.yaml" "${root}/config/config.yaml"; do
        [[ -f "${config}" ]] || continue
        value=$(awk '
            /^[^ \t#]/ { in_base = ($0 ~ /^BaseConfig:[ \t]*(#.*)?$/) }
            in_base && $1 == "WorkingDirectory:" {
                sub(/^[^:]*:[ \t]*/, "")
                sub(/[ \t]+#.*$/, "")
                gsub(/^["\047]|["\047]$/, "")
                print
                exit
            }' "${config}" 2>/dev/null || true)
        break
    done
    printf '%s' "${value}"
}

SCRIPT_DIR=$(resolve_script_dir)
APPMESH_ROOT=${APPMESH_HOME:-$(CDPATH= cd -- "${SCRIPT_DIR}/.." && pwd -P)}
if [[ -z "${APPMESH_WORK_DIR:-}" && -z "${APPMESH_BaseConfig_WorkingDirectory:-}" ]]; then
    CONFIG_WORK_DIR=$(peek_working_directory "${APPMESH_ROOT}")
    APPMESH_WORK_DIR=${CONFIG_WORK_DIR:-${APPMESH_ROOT}/work}
else
    APPMESH_WORK_DIR=${APPMESH_WORK_DIR:-${APPMESH_BaseConfig_WorkingDirectory}}
fi
if [[ "${APPMESH_WORK_DIR}" != /* ]]; then
    APPMESH_WORK_DIR="${APPMESH_ROOT}/${APPMESH_WORK_DIR}"
fi
AUTH_STATE_DIR="${APPMESH_WORK_DIR}/auth"
AUTH_SECRET_DIR="${AUTH_STATE_DIR}/secrets"
AUTH_STACK_CONFIG="${APPMESH_WORK_DIR}/config/auth-stack.yaml"
OIDC_CONFIG="${APPMESH_WORK_DIR}/config/oidc.yaml"
DEX_CONFIG_TEMPLATE="${APPMESH_ROOT}/config/dex.yaml"
DEX_RUNTIME_CONFIG="${AUTH_STATE_DIR}/dex/dex.yaml"
DEX_INITIAL_CREDENTIALS="${AUTH_SECRET_DIR}/initial-admin-credentials"
DEX_INITIAL_CREDENTIAL_MARKER="${AUTH_SECRET_DIR}/dex-initial-admin-initialized"
DEX_GUEST_CREDENTIALS="${AUTH_SECRET_DIR}/initial-viewer-credentials"
DEX_GUEST_CREDENTIAL_MARKER="${AUTH_SECRET_DIR}/dex-initial-guest-initialized"
DEX_AUTOMATION_CLIENT_FILE="${AUTH_SECRET_DIR}/automation-client"
DEX_CONTAINER_AGENT_CLIENT_FILE="${AUTH_SECRET_DIR}/container-agent-client"
DEX_DIGITAL_HUMAN_CLIENT_FILE="${AUTH_SECRET_DIR}/digital-human-client"
AUTHORIZATION_TEMPLATE="${APPMESH_ROOT}/config/authorization.yaml"
AUTHORIZATION_RUNTIME="${APPMESH_WORK_DIR}/config/authorization.yaml"
PASSHASH_HELPER="${APPMESH_ROOT}/bin/passhash"
ADMIN_UI_BIN="${APPMESH_ROOT}/bin/dexuser"
AUTH_TLS_DIR="${APPMESH_WORK_DIR}/ssl"
AUTH_TLS_READ_DIR="${AUTH_TLS_DIR}"
if [[ ! -f "${AUTH_TLS_DIR}/server.pem" && -f "${APPMESH_ROOT}/ssl/server.pem" ]]; then
    AUTH_TLS_READ_DIR="${APPMESH_ROOT}/ssl"
fi
AUTH_GRPC_TLS_CERT="${AUTH_TLS_READ_DIR}/server.pem"
AUTH_GRPC_TLS_KEY="${AUTH_TLS_READ_DIR}/server-key.pem"
AUTH_GRPC_TLS_CLIENT_CA="${AUTH_TLS_READ_DIR}/ca.pem"
AUTH_GRPC_CLIENT_CERT="${AUTH_TLS_READ_DIR}/client.pem"
AUTH_GRPC_CLIENT_KEY="${AUTH_TLS_READ_DIR}/client-key.pem"
readonly DEX_INITIAL_ADMIN_EMAIL="admin@appmesh.local"
readonly DEX_INITIAL_ADMIN_USERNAME="admin"
readonly DEX_AUTOMATION_CLIENT_ID="appmesh-automation"
readonly DEX_AUTOMATION_SUBJECT="ChJhcHBtZXNoLWF1dG9tYXRpb24"
readonly DEX_AUTOMATION_ROLE="appmesh-maintenance"
readonly DEX_CONTAINER_AGENT_CLIENT_ID="appmesh-container-agent"
readonly DEX_CONTAINER_AGENT_SUBJECT="ChdhcHBtZXNoLWNvbnRhaW5lci1hZ2VudA"
readonly DEX_CONTAINER_AGENT_ROLE="appmesh-agent"
readonly DEX_DIGITAL_HUMAN_CLIENT_ID="appmesh-digital-human"
readonly DEX_DIGITAL_HUMAN_SUBJECT="ChVhcHBtZXNoLWRpZ2l0YWwtaHVtYW4"
readonly DEX_DIGITAL_HUMAN_ROLE="digital-human"
readonly DEX_INITIAL_ADMIN_USER_ID="2d1c8c38-3898-4c89-a78b-3caa42f203c1"
readonly DEX_INITIAL_GUEST_EMAIL="guest@appmesh.local"
readonly DEX_INITIAL_GUEST_USERNAME="guest"
readonly DEX_INITIAL_GUEST_USER_ID="93ad39b4-eb6f-4945-97a1-3366451867fb"
readonly DEX_INITIAL_GUEST_SUBJECT="CiQ5M2FkMzliNC1lYjZmLTQ5NDUtOTdhMS0zMzY2NDUxODY3ZmISBWxvY2Fs"
readonly DEX_FACTORY_DEFAULT_ISSUER="http://127.0.0.1:6065/auth"

AUTH_MODE=${APPMESH_AUTH_MODE:-builtin}
case "${AUTH_MODE}" in
    builtin|external) ;;
    *) echo "invalid APPMESH_AUTH_MODE" >&2; exit 2 ;;
esac

if [[ ! -f "${AUTH_STACK_CONFIG}" ]]; then
    AUTH_STACK_CONFIG="${APPMESH_ROOT}/config/auth-stack.yaml"
fi
if [[ ! -f "${OIDC_CONFIG}" ]]; then
    OIDC_CONFIG="${APPMESH_ROOT}/config/oidc.yaml"
fi
DAEMON_CONFIG="${APPMESH_WORK_DIR}/config/config.yaml"
if [[ ! -f "${DAEMON_CONFIG}" ]]; then
    DAEMON_CONFIG="${APPMESH_ROOT}/config/config.yaml"
fi

config_value() {
    yaml_value "${AUTH_STACK_CONFIG}" "$1" "$2"
}

oidc_value() {
    yaml_value "${OIDC_CONFIG}" "$1" "$2"
}

yaml_value() {
    local file=$1
    local key=$2
    local fallback=$3
    local value
    [[ -f "${file}" ]] || {
        printf '%s' "${fallback}"
        return
    }
    # mawk 1.3.3 has no POSIX character classes; use plain space/tab.
    value=$(awk -v wanted="${key}:" '$1 == wanted { $1=""; sub(/^[ \t]+/, ""); gsub(/^"|"$/, ""); print; exit }' "${file}")
    if [[ -n "${value}" ]]; then
        printf '%s' "${value}"
    else
        printf '%s' "${fallback}"
    fi
}

oidc_auth_value() {
    local key=$1
    local fallback=$2
    local value
    value=$(oidc_value "${key}" '')
    if [[ -n "${value}" ]]; then
        printf '%s' "${value}"
    else
        printf '%s' "${fallback}"
    fi
}

listen_is_loopback() {
    case "$1" in
        127.0.0.1:*|localhost:*|\[::1\]:*) return 0 ;;
        *) return 1 ;;
    esac
}

require_loopback_listen() {
    local name=$1 value=$2
    if ! listen_is_loopback "${value}"; then
        echo "${name} must bind to loopback (127.0.0.1, localhost, or [::1]): ${value}" >&2
        return 1
    fi
}

AUTH_ROLE=${APPMESH_AUTH_ROLE:-$(config_value role standalone)}
case "${AUTH_ROLE}" in
    standalone|owner|follower) ;;
    *) echo "invalid AuthStack.role" >&2; exit 2 ;;
esac

is_auth_owner() {
    [[ "${AUTH_ROLE}" == "standalone" || "${AUTH_ROLE}" == "owner" ]]
}

is_builtin_auth() {
    [[ "${AUTH_MODE}" == "builtin" ]]
}

# GNU stat and BSD stat (macOS) use different format switches. Probe the
# dialect once and map the GNU formats used in this script.
STAT_DIALECT=unknown
stat_fmt() {
    local format=$1
    local file=$2
    if [[ "${STAT_DIALECT}" == "unknown" ]]; then
        if stat -c '%u' / >/dev/null 2>&1; then
            STAT_DIALECT=gnu
        else
            STAT_DIALECT=bsd
        fi
    fi
    if [[ "${STAT_DIALECT}" == "gnu" ]]; then
        stat -c "${format}" "${file}"
        return
    fi
    case "${format}" in
        '%u:%g:%a') stat -f '%u:%g:%Lp' "${file}" ;;
        '%u:%g') stat -f '%u:%g' "${file}" ;;
        '%h') stat -f '%l' "${file}" ;;
        *) echo "unsupported stat format: ${format}" >&2; return 1 ;;
    esac
}

match_owner() {
    local owner=$1
    local target=$2
    if [[ "$(id -u)" -eq 0 ]]; then
        chown "${owner}" "${target}"
        return
    fi
    local current_owner
    current_owner=$(stat_fmt '%u:%g' "${target}") || return 1
    if [[ "${current_owner}" == "${owner}" ]]; then
        return 0
    fi
    chown "${owner}" "${target}"
}

hold_system_app() {
    trap 'exit 0' INT TERM
    while :; do
        sleep 3600
    done
}

private_file_metadata() {
    local file=$1
    [[ ! -L "${file}" && -f "${file}" ]] || {
        echo "authentication state is not a regular file: ${file}" >&2
        return 1
    }
    local metadata
    metadata=$(stat_fmt '%u:%g:%a' "${file}") || return 1
    [[ "${metadata##*:}" == "600" ]] || {
        echo "authentication state must have mode 0600: ${file}" >&2
        return 1
    }
    local directory_owner
    directory_owner=$(stat_fmt '%u:%g' "$(dirname "${file}")") || return 1
    [[ "${metadata%:*}" == "${directory_owner}" ]] || {
        echo "authentication state owner must match its private directory: ${file}" >&2
        return 1
    }
    [[ "$(stat_fmt '%h' "${file}")" == "1" ]] || {
        echo "authentication state must not have additional hard links: ${file}" >&2
        return 1
    }
    printf '%s' "${metadata%:*}"
}

credential_value() {
    local file=$1
    local key=$2
    awk -F= -v wanted="${key}" '$1 == wanted {sub(/^[^=]*=/, ""); print; found=1; exit} END {if (!found) exit 1}' "${file}"
}

service_client_value() {
    local file=$1 key=$2
    awk -F= -v wanted="${key}" '$1 == wanted {sub(/^[^=]*=/, ""); print; found=1; exit} END {if (!found) exit 1}' "${file}"
}

valid_service_client_secret() {
    [[ "$1" =~ ^[0-9a-f]{64}$ ]]
}

validate_service_client() {
    local file=$1 expected_id=$2 label=$3
    private_file_metadata "${file}" >/dev/null
    [[ "$(service_client_value "${file}" client_id)" == "${expected_id}" ]] || {
        echo "${label} client credential file has an unexpected client_id" >&2
        return 1
    }
    valid_service_client_secret "$(service_client_value "${file}" secret)" || {
        echo "${label} client secret is invalid" >&2
        return 1
    }
}

ensure_service_client() {
    local file=$1 client_id=$2 label=$3
    if [[ -e "${file}" || -L "${file}" ]]; then
        validate_service_client "${file}" "${client_id}" "${label}"
        return
    fi
    local secret owner temporary
    secret=$(openssl rand -hex 32) || {
        echo "failed to generate ${label} client secret" >&2
        return 1
    }
    owner=$(stat_fmt '%u:%g' "${AUTH_SECRET_DIR}") || return 1
    temporary=$(mktemp "${AUTH_SECRET_DIR}/.${label}-client.XXXXXX") || return 1
    chmod 600 "${temporary}"
    match_owner "${owner}" "${temporary}"
    {
        printf 'client_id=%s\n' "${client_id}"
        printf 'secret=%s\n' "${secret}"
    } >"${temporary}"
    [[ ! -L "${file}" ]] || {
        rm -f "${temporary}"
        echo "refusing symbolic-link ${label} client credential file" >&2
        return 1
    }
    mv -f "${temporary}" "${file}"
    chmod 600 "${file}"
    validate_service_client "${file}" "${client_id}" "${label}"
    secret=""
}

ensure_service_clients() {
    ensure_service_client "${DEX_AUTOMATION_CLIENT_FILE}" "${DEX_AUTOMATION_CLIENT_ID}" automation || return 1
    ensure_service_client "${DEX_CONTAINER_AGENT_CLIENT_FILE}" "${DEX_CONTAINER_AGENT_CLIENT_ID}" container-agent || return 1
    ensure_service_client "${DEX_DIGITAL_HUMAN_CLIENT_FILE}" "${DEX_DIGITAL_HUMAN_CLIENT_ID}" digital-human || return 1
}

service_client_file_for_id() {
    case "$1" in
        "${DEX_AUTOMATION_CLIENT_ID}") printf '%s' "${DEX_AUTOMATION_CLIENT_FILE}" ;;
        "${DEX_CONTAINER_AGENT_CLIENT_ID}") printf '%s' "${DEX_CONTAINER_AGENT_CLIENT_FILE}" ;;
        "${DEX_DIGITAL_HUMAN_CLIENT_ID}") printf '%s' "${DEX_DIGITAL_HUMAN_CLIENT_FILE}" ;;
        *) return 1 ;;
    esac
}

stable_principal_id() {
    local issuer=$1
    local subject=$2
    local digest
    digest=$(
        { printf '%s' "${issuer}"; printf '\0'; printf '%s' "${subject}"; } |
            openssl dgst -sha256 | awk '{print $NF}'
    )
    [[ "${digest}" =~ ^[0-9a-fA-F]{64}$ ]] || return 1
    printf 'oidc:%s' "$(printf '%s' "${digest}" | tr 'A-F' 'a-f')"
}

seed_builtin_principals() {
    [[ -f "${AUTHORIZATION_TEMPLATE}" ]] || {
        echo "authorization template is unavailable: ${AUTHORIZATION_TEMPLATE}" >&2
        return 1
    }
    [[ ! -L "${AUTHORIZATION_RUNTIME}" ]] || {
        echo "refusing symbolic-link authorization policy: ${AUTHORIZATION_RUNTIME}" >&2
        return 1
    }

    local issuer issuer_yaml automation_id guest_id guest_name guest_name_yaml guest_email guest_email_yaml
    local container_id digital_id
    local source temporary retired_id="" retired_list="" stripped=""
    local add_automation=1 add_container=1 add_digital=1 add_guest=0
    local add_role=1 add_agent_role=1 add_digital_role=1
    local guest_enabled_flag=0
    guest_enabled || guest_enabled_flag=$?
    case ${guest_enabled_flag} in
        0) guest_enabled_flag=1 ;;
        1) guest_enabled_flag=0 ;;
        *) return 1 ;;
    esac
    issuer=${APPMESH_AUTH_ISSUER:-$(oidc_value issuer http://127.0.0.1:6065/auth)}
    issuer_yaml=$(yaml_quote "${issuer}") || return 1
    guest_name=${DEX_INITIAL_GUEST_USERNAME}
    guest_email=${DEX_INITIAL_GUEST_EMAIL}
    guest_name_yaml=$(yaml_quote "${guest_name}") || return 1
    guest_email_yaml=$(yaml_quote "${guest_email}") || return 1
    automation_id=$(stable_principal_id "${issuer}" "${DEX_AUTOMATION_SUBJECT}") || {
        echo "failed to derive the automation Principal ID" >&2
        return 1
    }
    guest_id=$(stable_principal_id "${issuer}" "${DEX_INITIAL_GUEST_SUBJECT}") || {
        echo "failed to derive the guest Principal ID" >&2
        return 1
    }
    container_id=$(stable_principal_id "${issuer}" "${DEX_CONTAINER_AGENT_SUBJECT}") || {
        echo "failed to derive the container agent Principal ID" >&2
        return 1
    }
    digital_id=$(stable_principal_id "${issuer}" "${DEX_DIGITAL_HUMAN_SUBJECT}") || {
        echo "failed to derive the digital human Principal ID" >&2
        return 1
    }

    install -d -m 700 "$(dirname "${AUTHORIZATION_RUNTIME}")"
    source=${AUTHORIZATION_RUNTIME}
    if [[ ! -e "${source}" ]]; then
        source=${AUTHORIZATION_TEMPLATE}
    elif [[ ! -f "${source}" ]]; then
        echo "authorization runtime policy is not a regular file: ${source}" >&2
        return 1
    fi

    grep -Fqx "    ${automation_id}:" "${source}" && add_automation=0
    grep -Fqx "    ${container_id}:" "${source}" && add_container=0
    grep -Fqx "    ${digital_id}:" "${source}" && add_digital=0
    if [[ ${guest_enabled_flag} -eq 1 ]]; then
        grep -Fqx "    ${guest_id}:" "${source}" || add_guest=1
    fi
    grep -Fqx "    ${DEX_AUTOMATION_ROLE}:" "${source}" && add_role=0
    grep -Fqx "    ${DEX_CONTAINER_AGENT_ROLE}:" "${source}" && add_agent_role=0
    grep -Fqx "    ${DEX_DIGITAL_HUMAN_ROLE}:" "${source}" && add_digital_role=0
    retired_list=""
    if [[ ${guest_enabled_flag} -eq 0 ]] && grep -Fqx "    ${guest_id}:" "${source}"; then
        retired_list+=" ${guest_id}"
    fi
    if [[ "${issuer}" != "${DEX_FACTORY_DEFAULT_ISSUER}" ]]; then
        retired_id=$(stable_principal_id "${DEX_FACTORY_DEFAULT_ISSUER}" "${DEX_INITIAL_GUEST_SUBJECT}") || return 1
        if grep -Fqx "    ${retired_id}:" "${source}"; then
            retired_list+=" ${retired_id}"
        fi
    fi

    if [[ -n "${retired_list}" ]]; then
        stripped=$(mktemp "${AUTHORIZATION_RUNTIME}.XXXXXX") || return 1
        chmod 600 "${stripped}"
        if ! awk -v retired_list="${retired_list}" '
            function retired(id) { return index(" " retired_list " ", " " id " ") > 0 }
            dropping {
                if ($0 ~ /^      / || $0 == "") next
                dropping = 0
            }
            /^    [^ ]+:$/ {
                id = $0
                sub(/^    /, "", id)
                sub(/:$/, "", id)
                if (retired(id)) { dropping = 1; n = 0; next }
            }
            /^    #/ { comments[n++] = $0; next }
            {
                for (i = 0; i < n; i++) print comments[i]
                n = 0
                print
            }
            END { for (i = 0; i < n; i++) print comments[i] }
        ' "${source}" >"${stripped}"; then
            rm -f "${stripped}"
            echo "failed to retire the guest binding" >&2
            return 1
        fi
        source=${stripped}
    fi

    temporary=$(mktemp "${AUTHORIZATION_RUNTIME}.XXXXXX") || return 1
    chmod 600 "${temporary}"
    if ! awk \
        -v add_automation="${add_automation}" \
        -v add_container="${add_container}" \
        -v add_digital="${add_digital}" \
        -v add_guest="${add_guest}" \
        -v guest_enabled="${guest_enabled_flag}" \
        -v add_role="${add_role}" \
        -v add_agent_role="${add_agent_role}" \
        -v add_digital_role="${add_digital_role}" \
        -v automation_id="${automation_id}" \
        -v container_id="${container_id}" \
        -v digital_id="${digital_id}" \
        -v guest_id="${guest_id}" \
        -v issuer="${issuer}" \
        -v issuer_yaml="${issuer_yaml}" \
        -v automation_subject="${DEX_AUTOMATION_SUBJECT}" \
        -v container_subject="${DEX_CONTAINER_AGENT_SUBJECT}" \
        -v digital_subject="${DEX_DIGITAL_HUMAN_SUBJECT}" \
        -v guest_subject="${DEX_INITIAL_GUEST_SUBJECT}" \
        -v guest_name="${guest_name}" \
        -v guest_name_yaml="${guest_name_yaml}" \
        -v guest_email="${guest_email}" \
        -v guest_email_yaml="${guest_email_yaml}" \
        -v role="${DEX_AUTOMATION_ROLE}" \
        -v agent_role="${DEX_CONTAINER_AGENT_ROLE}" \
        -v digital_role="${DEX_DIGITAL_HUMAN_ROLE}" '
            function strip_quotes(value,   trimmed) {
                trimmed = value
                sub(/^[ \t]+/, "", trimmed)
                sub(/[ \t]+$/, "", trimmed)
                if (trimmed ~ /^'\''.*'\''$/)
                    return substr(trimmed, 2, length(trimmed) - 2)
                if (trimmed ~ /^".*"$/)
                    return substr(trimmed, 2, length(trimmed) - 2)
                return trimmed
            }
            function remember_role(value,   name, i) {
                name = strip_quotes(value)
                if (name == "")
                    return
                for (i = 0; i < role_count; i++)
                    if (roles[i] == name)
                        return
                roles[role_count++] = name
                if (name == "appmesh-viewer")
                    guest_role_ok = 1
            }
            function flush_guest(   i) {
                guest_complete = (guest_kind_ok && guest_issuer_ok && guest_subject_ok &&
                                  guest_display_ok && guest_email_ok && guest_status_ok &&
                                  guest_exec_ok && guest_role_ok)
                if ((("kind" in seen) && seen["kind"] > 1) ||
                    (("issuer" in seen) && seen["issuer"] > 1) ||
                    (("subject" in seen) && seen["subject"] > 1) ||
                    (("display_name" in seen) && seen["display_name"] > 1) ||
                    (("email" in seen) && seen["email"] > 1) ||
                    (("status" in seen) && seen["status"] > 1) ||
                    (("execution_user" in seen) && seen["execution_user"] > 1) ||
                    (("roles" in seen) && seen["roles"] > 1))
                    guest_complete = 0
                if (!guest_role_ok)
                    roles[role_count++] = "appmesh-viewer"
                print guest_header
                if (guest_complete) {
                    for (i = 0; i < block_count; i++)
                        print block[i]
                } else {
                    print "      kind: user"
                    print "      issuer: " issuer_yaml
                    print "      subject: " guest_subject
                    print "      display_name: " guest_name_yaml
                    print "      email: " guest_email_yaml
                    print "      status: active"
                    print "      execution_user: \"\""
                    if (role_count == 0) {
                        print "      roles: []"
                    } else {
                        print "      roles:"
                        for (i = 0; i < role_count; i++)
                            print "        - " roles[i]
                    }
                    for (i = 0; i < extra_count; i++)
                        print extras[i]
                }
                in_guest = 0
            }
            in_guest == 0 && guest_enabled == 1 && $0 == "    " guest_id ":" {
                in_guest = 1
                guest_header = $0
                block_count = 0
                extra_count = 0
                role_count = 0
                guest_kind_ok = guest_issuer_ok = guest_subject_ok = 0
                guest_display_ok = guest_email_ok = guest_status_ok = guest_exec_ok = 0
                guest_role_ok = guest_complete = 0
                in_roles = 0
                delete seen
                next
            }
            in_guest == 1 && ($0 ~ /^      / || $0 == "") {
                block[block_count++] = $0
                if ($0 == "")
                    next
                field = $0
                sub(/^      /, "", field)
                if (field ~ /^#/) {
                    extras[extra_count++] = $0
                    next
                }
                if (in_roles && field ~ /^[ \t]*-[ \t]*/) {
                    role_value = field
                    sub(/^[ \t]*-[ \t]*/, "", role_value)
                    remember_role(role_value)
                    next
                }
                if (field !~ /^[^:]+:/) {
                    extras[extra_count++] = $0
                    next
                }
                key = field
                sub(/:.*/, "", key)
                value = field
                sub(/^[^:]*:[ \t]*/, "", value)
                seen[key] = (key in seen) ? seen[key] + 1 : 1
                if (key == "kind") {
                    guest_kind_ok = (strip_quotes(value) == "user"); in_roles = 0
                } else if (key == "issuer") {
                    guest_issuer_ok = (strip_quotes(value) == issuer); in_roles = 0
                } else if (key == "subject") {
                    guest_subject_ok = (strip_quotes(value) == guest_subject); in_roles = 0
                } else if (key == "display_name") {
                    guest_display_ok = (strip_quotes(value) == guest_name); in_roles = 0
                } else if (key == "email") {
                    guest_email_ok = (strip_quotes(value) == guest_email); in_roles = 0
                } else if (key == "status") {
                    guest_status_ok = (strip_quotes(value) == "active"); in_roles = 0
                } else if (key == "execution_user") {
                    guest_exec_ok = (strip_quotes(value) == ""); in_roles = 0
                } else if (key == "roles") {
                    if (value ~ /^\[/) {
                        inline = value
                        sub(/^\[/, "", inline)
                        sub(/\][ \t]*$/, "", inline)
                        count = split(inline, parts, ",")
                        for (i = 1; i <= count; i++)
                            remember_role(parts[i])
                        in_roles = 0
                    } else {
                        in_roles = 1
                    }
                } else {
                    extras[extra_count++] = $0
                    in_roles = 0
                }
                next
            }
            in_guest == 1 {
                flush_guest()
            }
            $0 == "  principals:" && (add_automation == 1 || add_container == 1 || add_digital == 1 || add_guest == 1) {
                print
                if (add_automation == 1) {
                    print "    " automation_id ":"
                    print "      kind: service"
                    print "      issuer: " issuer_yaml
                    print "      subject: " automation_subject
                    print "      status: active"
                    print "      execution_user: \"\""
                    print "      roles: [" role "]"
                    automation_added = 1
                }
                if (add_container == 1) {
                    print "    " container_id ":"
                    print "      kind: service"
                    print "      issuer: " issuer_yaml
                    print "      subject: " container_subject
                    print "      status: active"
                    print "      execution_user: \"\""
                    print "      roles: [" agent_role "]"
                    container_added = 1
                }
                if (add_digital == 1) {
                    print "    " digital_id ":"
                    print "      kind: service"
                    print "      issuer: " issuer_yaml
                    print "      subject: " digital_subject
                    print "      status: active"
                    print "      execution_user: \"\""
                    print "      roles: [" digital_role "]"
                    digital_added = 1
                }
                if (add_guest == 1) {
                    print "    " guest_id ":"
                    print "      kind: user"
                    print "      issuer: " issuer_yaml
                    print "      subject: " guest_subject
                    print "      display_name: " guest_name_yaml
                    print "      email: " guest_email_yaml
                    print "      status: active"
                    print "      execution_user: \"\""
                    print "      roles: [appmesh-viewer]"
                    guest_added = 1
                }
                next
            }
            $0 == "  roles:" && (add_role == 1 || add_agent_role == 1 || add_digital_role == 1) {
                print
                if (add_role == 1) {
                    print "    " role ":"
                    print "      - app-control"
                    print "      - app-manage-all"
                    print "      - app-view-all"
                    print "      - config-view"
                    print "      - host-resource-view"
                    role_added = 1
                }
                if (add_agent_role == 1) {
                    print "    " agent_role ":"
                    print "      - app-delete"
                    print "      - app-output-view"
                    print "      - app-run-async"
                    print "      - app-view"
                    agent_role_added = 1
                }
                if (add_digital_role == 1) {
                    print "    " digital_role ":"
                    print "      - app-run-task"
                    print "      - app-view"
                    print "      - app-output-view"
                    digital_role_added = 1
                }
                next
            }
            { print }
            END {
                if (in_guest == 1)
                    flush_guest()
                if ((add_automation == 1 && automation_added != 1) ||
                    (add_container == 1 && container_added != 1) ||
                    (add_digital == 1 && digital_added != 1) ||
                    (add_guest == 1 && guest_added != 1) ||
                    (add_role == 1 && role_added != 1) ||
                    (add_agent_role == 1 && agent_role_added != 1) ||
                    (add_digital_role == 1 && digital_role_added != 1))
                    exit 42
            }
        ' "${source}" >"${temporary}"; then
        rm -f "${temporary}" "${stripped}"
        # A corrupt runtime policy must not fail bootstrap before the daemon can fall back to the packaged policy.
        if [[ -f "${AUTHORIZATION_RUNTIME}" ]]; then
            mv "${AUTHORIZATION_RUNTIME}" "${AUTHORIZATION_RUNTIME}.corrupt"
            echo "authorization policy ${AUTHORIZATION_RUNTIME} failed to parse; quarantined as ${AUTHORIZATION_RUNTIME}.corrupt and authentication state resets to the packaged defaults" >&2
            seed_builtin_principals
            return
        fi
        echo "authorization policy has no mergeable principals/roles sections; preserving it unchanged" >&2
        return 1
    fi
    if [[ "${source}" == "${AUTHORIZATION_RUNTIME}" ]] && cmp -s "${temporary}" "${source}"; then
        rm -f "${temporary}" "${stripped}"
        return 0
    fi
    mv "${temporary}" "${AUTHORIZATION_RUNTIME}"
    chmod 600 "${AUTHORIZATION_RUNTIME}"
    rm -f "${stripped}"
    echo "Seeded or repaired built-in authorization bindings for issuer ${issuer}" >&2
}

refresh_tokens_disabled() {
    local refresh_token_value
    refresh_token_value="${APPMESH_AUTH_REFRESH_TOKEN:-$(oidc_value refresh_token true)}"
    refresh_token_value="$(printf '%s' "${refresh_token_value}" | tr '[:upper:]' '[:lower:]')"
    case "${refresh_token_value}" in
        0|false|off|disabled) return 0 ;;
        1|true) return 1 ;;
        *)
            echo "APPMESH_AUTH_REFRESH_TOKEN must be true or false" >&2
            return 2
            ;;
    esac
}

guest_enabled() {
    case "${APPMESH_AUTH_GUEST:-off}" in
        on|ON|true|1|enabled) return 0 ;;
        off|OFF|false|0|disabled|"") return 1 ;;
        *)
            echo "APPMESH_AUTH_GUEST must be on or off" >&2
            return 2
            ;;
    esac
}

request_service_client_token() {
    local client_id=$1 client_file label
    is_builtin_auth && is_auth_owner || {
        echo "Machine client tokens are available only from the built-in auth owner" >&2
        return 1
    }
    client_file=$(service_client_file_for_id "${client_id}") || {
        echo "usage: appmesh-auth.sh service-client-token {appmesh-automation|appmesh-container-agent|appmesh-digital-human}" >&2
        return 1
    }
    label=${client_id#appmesh-}
    validate_service_client "${client_file}" "${client_id}" "${label}"

    local access_url tls_verify ca_path client_secret response token
    access_url=${APPMESH_AUTH_ACCESS_URL:-$(oidc_auth_value access_url http://127.0.0.1:6065/auth)}
    tls_verify=${APPMESH_AUTH_TLS_VERIFY:-$(oidc_auth_value tls_verify true)}
    ca_path=${APPMESH_AUTH_CA_PATH:-$(oidc_auth_value ca_path '')}
    if [[ -z "${ca_path}" && "${access_url}" == https://* && -f "${AUTH_GRPC_TLS_CLIENT_CA}" ]]; then
        ca_path="${AUTH_GRPC_TLS_CLIENT_CA}"
    fi
    client_secret=$(service_client_value "${client_file}" secret)

    local curl_args=(--fail --silent --show-error --connect-timeout 2 --max-time 8 --request POST)
    case "${tls_verify}" in false|FALSE|False|0) curl_args+=(--insecure) ;; esac
    if [[ -n "${ca_path}" ]]; then
        if [[ -f "${ca_path}" ]]; then
            curl_args+=(--cacert "${ca_path}")
        elif [[ -d "${ca_path}" ]]; then
            curl_args+=(--capath "${ca_path}")
        fi
    fi

    response=$(
        printf 'grant_type=client_credentials&client_id=%s&client_secret=%s&scope=audience%%3Aserver%%3Aclient_id%%3Aappmesh-api' \
            "${client_id}" "${client_secret}" |
            curl "${curl_args[@]}" --header 'Content-Type: application/x-www-form-urlencoded' \
                --data-binary @- --url "${access_url%/}/token"
    ) || return 1
    client_secret=""
    token=$(printf '%s' "${response}" |
        sed -n 's/.*"access_token"[[:space:]]*:[[:space:]]*"\([A-Za-z0-9._~-]*\)".*/\1/p')
    response=""
    [[ -n "${token}" ]] || {
        echo "The token response has no access_token" >&2
        return 1
    }
    printf '%s' "${token}"
}

request_automation_token() {
    request_service_client_token "${DEX_AUTOMATION_CLIENT_ID}"
}

access_token_dir() {
    printf '%s' "${AUTH_STATE_DIR}/tokens"
}

access_token_file_for_id() {
    local token_id=$1
    [[ "${token_id}" =~ ^[0-9a-f]{16,64}$ ]] || {
        echo "invalid token id: ${token_id}" >&2
        return 1
    }
    printf '%s/%s.token' "$(access_token_dir)" "${token_id}"
}

prepare_access_token_dir() {
    local dir owner
    dir=$(access_token_dir)
    [[ ! -L "${dir}" ]] || {
        echo "refusing symbolic-link access token directory: ${dir}" >&2
        return 1
    }
    [[ ! -L "${AUTH_STATE_DIR}" ]] || {
        echo "refusing symbolic-link authentication state directory: ${AUTH_STATE_DIR}" >&2
        return 1
    }
    install -d -m 700 "${AUTH_STATE_DIR}" || return 1
    owner=$(stat_fmt '%u:%g' "${AUTH_STATE_DIR}") || return 1
    if [[ ! -e "${dir}" ]]; then
        mkdir -m 700 "${dir}" || return 1
    fi
    [[ -d "${dir}" ]] || {
        echo "access token path is not a directory: ${dir}" >&2
        return 1
    }
    [[ "$(stat_fmt '%u:%g' "${dir}")" == "${owner}" ]] || {
        echo "access token directory owner must match ${AUTH_STATE_DIR}: ${dir}" >&2
        return 1
    }
    chmod 700 "${dir}" || return 1
}

release_access_token_lock() {
    local dir=${ACCESS_TOKEN_LOCK:-}
    [[ -n "${dir}" && -d "${dir}" ]] || return 0
    [[ "$(cat "${dir}/pid" 2>/dev/null || true)" == "$$" ]] || return 0
    rm -f "${dir}/pid" 2>/dev/null || true
    rmdir "${dir}" 2>/dev/null || true
}

acquire_access_token_lock() {
    local dir attempt holder stale
    prepare_access_token_dir || return 1
    dir=$(access_token_dir)
    ACCESS_TOKEN_LOCK="${dir}/.lock"
    # Bounded queueing: a live holder gets ~10s (50 x 0.2s), so concurrent issue/revoke
    # commands queue rather than error out.
    for ((attempt = 1; attempt <= 50; attempt++)); do
        if mkdir "${ACCESS_TOKEN_LOCK}" 2>/dev/null; then
            if ! printf '%s\n' "$$" > "${ACCESS_TOKEN_LOCK}/pid" 2>/dev/null; then
                rmdir "${ACCESS_TOKEN_LOCK}" 2>/dev/null || true
                echo "failed to record access-token lock owner" >&2
                return 1
            fi
            trap 'release_access_token_lock' EXIT
            return 0
        fi
        holder=""
        if [[ -f "${ACCESS_TOKEN_LOCK}/pid" ]]; then
            holder=$(cat "${ACCESS_TOKEN_LOCK}/pid" 2>/dev/null || true)
        else
            # A live holder may not have written its PID yet.
            sleep 1
            holder=$(cat "${ACCESS_TOKEN_LOCK}/pid" 2>/dev/null || true)
        fi
        if [[ "${holder}" =~ ^[0-9]+$ ]] && kill -0 "${holder}" 2>/dev/null; then
            sleep 0.2
            continue
        fi
        stale="${ACCESS_TOKEN_LOCK}.stale.$$"
        rm -rf "${stale}" 2>/dev/null || true
        if mv "${ACCESS_TOKEN_LOCK}" "${stale}" 2>/dev/null; then
            rm -rf "${stale}" 2>/dev/null || true
        fi
    done
    echo "another access-token command is running" >&2
    return 1
}

access_token_ttl_seconds() {
    local value=$1 amount unit multiplier total
    if [[ ! "${value}" =~ ^([0-9]{1,9})(mo|s|m|h|d|w|y)$ ]]; then
        echo "duration must look like 30m, 12h, 30d, or 1mo (units: s, m, h, d, w, mo, y)" >&2
        return 1
    fi
    amount=$((10#${BASH_REMATCH[1]}))
    unit=${BASH_REMATCH[2]}
    if (( amount <= 0 )); then
        echo "duration must be greater than zero" >&2
        return 1
    fi
    case "${unit}" in
        s) multiplier=1 ;;
        m) multiplier=60 ;;
        h) multiplier=3600 ;;
        d) multiplier=86400 ;;
        w) multiplier=604800 ;;
        mo) multiplier=2592000 ;;
        y) multiplier=31536000 ;;
    esac
    total=$((amount * multiplier))
    if (( total > 315360000 )); then
        echo "duration must not exceed 3650 days" >&2
        return 1
    fi
    printf '%s' "${total}"
}

format_epoch_utc() {
    local epoch=$1
    date -u -d "@${epoch}" '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null ||
        date -u -r "${epoch}" '+%Y-%m-%dT%H:%M:%SZ'
}

resolve_access_token_principal() {
    local requested=$1 issuer
    case "${requested}" in
        "${DEX_AUTOMATION_CLIENT_ID}")
            issuer=${APPMESH_AUTH_ISSUER:-$(oidc_value issuer http://127.0.0.1:6065/auth)}
            stable_principal_id "${issuer}" "${DEX_AUTOMATION_SUBJECT}" || return 1
            ;;
        "${DEX_CONTAINER_AGENT_CLIENT_ID}")
            issuer=${APPMESH_AUTH_ISSUER:-$(oidc_value issuer http://127.0.0.1:6065/auth)}
            stable_principal_id "${issuer}" "${DEX_CONTAINER_AGENT_SUBJECT}" || return 1
            ;;
        "${DEX_DIGITAL_HUMAN_CLIENT_ID}")
            issuer=${APPMESH_AUTH_ISSUER:-$(oidc_value issuer http://127.0.0.1:6065/auth)}
            stable_principal_id "${issuer}" "${DEX_DIGITAL_HUMAN_SUBJECT}" || return 1
            ;;
        oidc:*)
            [[ "${requested}" =~ ^oidc:[0-9a-f]{64}$ ]] || {
                echo "invalid principal id: ${requested}" >&2
                return 1
            }
            printf '%s' "${requested}"
            ;;
        *)
            echo "unknown principal '${requested}'; use a built-in client id or an oidc:<sha256> principal id" >&2
            return 1
            ;;
    esac
}

validate_access_token_principal() {
    local principal=$1 admin_role forbidden_hits
    [[ -f "${AUTHORIZATION_RUNTIME}" ]] || {
        echo "authorization policy is not initialized: ${AUTHORIZATION_RUNTIME}" >&2
        return 1
    }
    admin_role=$(awk '$1 == "first_admin_role:" { sub(/^[^:]*:[[:space:]]*/, ""); gsub(/["\047]/, ""); print; exit }' "${AUTHORIZATION_RUNTIME}")
    admin_role=${admin_role:-appmesh-admin}
    local rc=0
    forbidden_hits=$(awk -v key="    ${principal}:" -v admin_role="${admin_role}" '
        BEGIN {
            forbidden_list = "app-manage-all,config-set,config-view,host-forward,file-download,file-upload,file-delete,principal-set,principal-delete,principal-list,role-set,role-delete,role-view,policy-set,policy-view,permission-list,namespace-set,workflow-admin,workflow-secret,app-run-task,app-run-async,app-view-all,app-subscribe,label-set,label-delete,label-view"
            forbidden_count = split(forbidden_list, forbidden_items, ",")
            for (i = 1; i <= forbidden_count; i++)
                forbidden[forbidden_items[i]] = 1
            in_principals=0; in_block=0; in_roles=0; found=0; status=""; roles=""
            in_roles_section=0; current_role=""
        }
        /^  roles:[[:space:]]*$/ { in_roles_section=1; current_role=""; next }
        in_roles_section && /^  [^[:space:]]/ { in_roles_section=0; current_role="" }
        in_roles_section {
            if ($0 ~ /^    [^[:space:]]/) {
                line=$0
                sub(/^    /, "", line)
                colon=index(line, ":")
                if (colon > 0) {
                    role_name=substr(line, 1, colon - 1)
                    rest=substr(line, colon + 1)
                    gsub(/^[ \t]+|[ \t]+$/, "", role_name)
                    gsub(/["\047]/, "", role_name)
                    current_role=role_name
                    defined[current_role]=1
                    gsub(/^[ \t]+|[ \t]+$/, "", rest)
                    if (rest ~ /^\[/) {
                        sub(/^\[/, "", rest)
                        sub(/\][ \t]*$/, "", rest)
                        count=split(rest, parts, ",")
                        for (i=1; i<=count; i++) {
                            perm=parts[i]
                            gsub(/["\047 \t]/, "", perm)
                            if (perm != "") permissions[current_role]=permissions[current_role] "," perm
                        }
                    }
                }
                next
            }
            if (current_role != "" && $0 ~ /^      - /) {
                perm=$0
                sub(/^      - /, "", perm)
                gsub(/["\047 \t]/, "", perm)
                if (perm != "") permissions[current_role]=permissions[current_role] "," perm
            }
            next
        }
        /^  principals:[[:space:]]*$/ { in_principals=1; next }
        in_principals && /^  [^[:space:]]/ { in_principals=0 }
        !in_principals { next }
        $0 == key { found=1; in_block=1; in_roles=0; next }
        in_block && /^    [^[:space:]]/ { in_block=0 }
        in_block {
            line=$0
            if (line ~ /^      status:/) {
                sub(/^      status:[[:space:]]*/, "", line); gsub(/["\047]/, "", line); status=line
            } else if (line ~ /^      roles:/) {
                sub(/^      roles:[[:space:]]*/, "", line)
                if (line ~ /^\[/) {
                    gsub(/[][[:space:]"\047]/, "", line); roles=roles "," line
                } else if (line == "") { in_roles=1 }
            } else if (in_roles && line ~ /^        - /) {
                sub(/^        - /, "", line); gsub(/["\047]/, "", line); roles=roles "," line
            } else if (in_roles && line ~ /^      [^[:space:]]/) { in_roles=0 }
        }
        END {
            if (!found) exit 2
            if (status != "active") exit 3
            gsub(/^,|,$/, "", roles)
            n=split(roles, arr, ",")
            for (i=1; i<=n; i++)
                if (arr[i] == admin_role || arr[i] == "appmesh-admin" || arr[i] == "appmesh-maintenance") exit 4
            hits=""
            for (i=1; i<=n; i++) {
                role=arr[i]
                if (role in defined) {
                    count=split(permissions[role], perms, ",")
                    for (j=1; j<=count; j++) {
                        perm=perms[j]
                        if (perm != "" && (perm in forbidden)) forbidden_hit[perm]=1
                    }
                }
            }
            for (i=1; i<=forbidden_count; i++)
                if (forbidden_items[i] in forbidden_hit) hits = hits (hits == "" ? "" : ",") forbidden_items[i]
            if (hits != "") {
                print hits
                exit 5
            }
            exit 0
        }' "${AUTHORIZATION_RUNTIME}") || rc=$?
    if [[ ${rc} -ne 0 ]]; then
        case ${rc} in
            2) echo "principal is not present in the authorization policy: ${principal}" >&2 ;;
            3) echo "principal is not active: ${principal}" >&2 ;;
            4) echo "privileged principals cannot receive local access tokens: ${principal}" >&2 ;;
            5) echo "principal ${principal} has permissions that local access tokens cannot use: ${forbidden_hits}" >&2 ;;
            *) echo "invalid authorization policy: ${AUTHORIZATION_RUNTIME}" >&2 ;;
        esac
        return 1
    fi
}

validate_access_token_label() {
    local label=$1
    [[ "${#label}" -le 128 ]] || {
        echo "label must be at most 128 characters" >&2
        return 1
    }
    [[ "${label}" =~ ^[A-Za-z0-9._:@/\ -]*$ ]] || {
        echo "label contains unsupported characters" >&2
        return 1
    }
}

write_access_token_file() {
    local principal=$1 label=$2 ttl_seconds=$3 token=$4
    local token_id=${token#ampt_}
    token_id=${token_id%%_*}
    local file owner temporary
    file=$(access_token_file_for_id "${token_id}") || return 1
    owner=$(stat_fmt '%u:%g' "${AUTH_STATE_DIR}") || return 1
    temporary=$(mktemp "$(access_token_dir)/.${token_id}.XXXXXX") || return 1
    chmod 600 "${temporary}"
    match_owner "${owner}" "${temporary}" || {
        rm -f "${temporary}"
        return 1
    }
    local now expires sha256 now_ms
    # Millisecond clock rounded up, so a token never loses up to a whole second of life to the
    # whole-second truncation of `date +%s`.
    now_ms=$(date +%s%3N)
    now=$((now_ms / 1000))
    expires=$(( (now_ms + ttl_seconds * 1000 + 999) / 1000 ))
    sha256=$(printf '%s' "${token}" | openssl dgst -sha256 | awk '{print $NF}' | tr 'A-F' 'a-f')
    [[ "${sha256}" =~ ^[0-9a-f]{64}$ ]] || {
        rm -f "${temporary}"
        echo "failed to hash access token" >&2
        return 1
    }
    {
        printf 'token_id=%s\n' "${token_id}"
        printf 'principal=%s\n' "${principal}"
        printf 'label=%s\n' "${label}"
        printf 'created_at=%s\n' "${now}"
        printf 'expires_at=%s\n' "${expires}"
        printf 'token_sha256=%s\n' "${sha256}"
    } >"${temporary}"
    mv -f "${temporary}" "${file}"
    chmod 600 "${file}"
}

issue_access_token_file() {
    local principal=$1 label=$2 ttl_seconds=$3
    prepare_access_token_dir || return 1
    local token_id token
    token_id=$(openssl rand -hex 16) || return 1
    [[ ! -e "$(access_token_dir)/${token_id}.token" ]] || {
        echo "access token id collision" >&2
        return 1
    }
    token="ampt_${token_id}_$(openssl rand -hex 32)" || return 1
    write_access_token_file "${principal}" "${label}" "${ttl_seconds}" "${token}" || return 1
    printf '%s' "${token}"
}

issue_access_token() {
    local requested=$1 duration=$2 label=${3:-}
    if [[ -z "${requested}" || -z "${duration}" ]]; then
        echo "usage: appmesh-auth.sh access-token issue <principal> <duration> [label]" >&2
        return 2
    fi
    local principal ttl_seconds token token_id file expires
    principal=$(resolve_access_token_principal "${requested}") || return 1
    validate_access_token_principal "${principal}" || return 1
    ttl_seconds=$(access_token_ttl_seconds "${duration}") || return 1
    validate_access_token_label "${label}" || return 1
    acquire_access_token_lock || return 1
    token=$(issue_access_token_file "${principal}" "${label}" "${ttl_seconds}") || return 1
    token_id=${token#ampt_}
    token_id=${token_id%%_*}
    file=$(access_token_file_for_id "${token_id}") || return 1
    expires=$(credential_value "${file}" expires_at) || return 1
    printf '%s\n' "${token}"
    printf 'token_id=%s principal=%s expires_at=%s\n' "${token_id}" "${principal}" "$(format_epoch_utc "${expires}")" >&2
}

list_access_tokens() {
    local dir file token_id file_id principal label expires expired now
    dir=$(access_token_dir)
    [[ ! -L "${dir}" ]] || {
        echo "refusing symbolic-link access token directory: ${dir}" >&2
        return 1
    }
    [[ -d "${dir}" ]] || {
        echo "access token directory does not exist: ${dir}" >&2
        return 1
    }
    now=$(date +%s)
    printf 'TOKEN_ID\tPRINCIPAL\tEXPIRES_AT\tLABEL\tSTATUS\n'
    for file in "${dir}"/*.token; do
        [[ ! -L "${file}" && -f "${file}" ]] || continue
        file_id=$(basename "${file}" .token)
        [[ "${file_id}" =~ ^[0-9a-f]{16,64}$ ]] || continue
        token_id=$(credential_value "${file}" token_id) || continue
        [[ "${token_id}" == "${file_id}" ]] || continue
        principal=$(credential_value "${file}" principal) || continue
        [[ "${principal}" =~ ^oidc:[0-9a-f]{64}$ ]] || continue
        label=$(credential_value "${file}" label) || label=""
        validate_access_token_label "${label}" >/dev/null 2>&1 || continue
        expires=$(credential_value "${file}" expires_at) || expires=""
        [[ "${expires}" =~ ^[0-9]+$ ]] || continue
        expired=active
        if (( now >= expires )); then
            expired=expired
        fi
        printf '%s\t%s\t%s\t%s\t%s\n' "${file_id}" "${principal}" "$(format_epoch_utc "${expires}")" "${label}" "${expired}"
    done
}

revoke_access_token() {
    local token_id=$1 file
    if [[ -z "${token_id}" ]]; then
        echo "usage: appmesh-auth.sh access-token revoke <token-id>" >&2
        return 2
    fi
    acquire_access_token_lock || return 1
    file=$(access_token_file_for_id "${token_id}") || return 1
    if [[ -L "${file}" || ! -f "${file}" ]]; then
        echo "access token not found: ${token_id}" >&2
        return 1
    fi
    rm -f "${file}" || return 1
    printf 'revoked %s\n' "${token_id}"
}

replace_access_token() {
    local old_id=$1 duration=$2 label_override=${3-}
    if [[ -z "${old_id}" || -z "${duration}" ]]; then
        echo "usage: appmesh-auth.sh access-token replace <token-id> <duration> [label]" >&2
        return 2
    fi
    local old_file principal old_label label ttl_seconds token new_id new_file expires
    acquire_access_token_lock || return 1
    old_file=$(access_token_file_for_id "${old_id}") || return 1
    if [[ -L "${old_file}" || ! -f "${old_file}" ]]; then
        echo "access token not found: ${old_id}" >&2
        return 1
    fi
    principal=$(credential_value "${old_file}" principal) || {
        echo "access token is corrupted: ${old_id}" >&2
        return 1
    }
    validate_access_token_principal "${principal}" || return 1
    old_label=$(credential_value "${old_file}" label) || old_label=""
    if [[ -n "${label_override}" ]]; then
        label=${label_override}
    else
        label=${old_label}
    fi
    validate_access_token_label "${label}" || return 1
    ttl_seconds=$(access_token_ttl_seconds "${duration}") || return 1
    token=$(issue_access_token_file "${principal}" "${label}" "${ttl_seconds}") || return 1
    new_id=${token#ampt_}
    new_id=${new_id%%_*}
    new_file=$(access_token_file_for_id "${new_id}") || return 1
    if [[ -L "${new_file}" || ! -f "${new_file}" ]]; then
        echo "failed to create replacement access token" >&2
        return 1
    fi
    expires=$(credential_value "${new_file}" expires_at) || return 1
    if ! rm -f "${old_file}"; then
        rm -f "${new_file}"
        echo "failed to revoke the old access token; replacement rolled back" >&2
        return 1
    fi
    printf '%s\n' "${token}"
    printf 'replaced %s with token_id=%s principal=%s expires_at=%s\n' "${old_id}" "${new_id}" "${principal}" \
        "$(format_epoch_utc "${expires}")" >&2
}

valid_bcrypt_hash() {
    [[ "$1" =~ ^\$2[aby]\$10\$[./A-Za-z0-9]{53}$ ]]
}

validate_initial_credentials() {
    local file=$1
    local expected_email=$2
    local expected_username=$3
    local expected_user_id=$4
    local label=$5
    private_file_metadata "${file}" >/dev/null
    local email username user_id password_hash
    email=$(credential_value "${file}" email) || return 1
    username=$(credential_value "${file}" username) || return 1
    user_id=$(credential_value "${file}" user_id) || return 1
    password_hash=$(credential_value "${file}" password_hash) || return 1
    [[ "${email}" == "${expected_email}" && \
       "${username}" == "${expected_username}" && \
       "${user_id}" == "${expected_user_id}" ]] || {
        echo "The initial ${label} identity is invalid" >&2
        return 1
    }
    valid_bcrypt_hash "${password_hash}" || {
        echo "The initial ${label} password hash is invalid" >&2
        return 1
    }
}

validate_admin_credentials() {
    validate_initial_credentials "${DEX_INITIAL_CREDENTIALS}" \
        "${DEX_INITIAL_ADMIN_EMAIL}" "${DEX_INITIAL_ADMIN_USERNAME}" \
        "${DEX_INITIAL_ADMIN_USER_ID}" administrator
}

validate_guest_credentials() {
    validate_initial_credentials "${DEX_GUEST_CREDENTIALS}" \
        "${DEX_INITIAL_GUEST_EMAIL}" "${DEX_INITIAL_GUEST_USERNAME}" \
        "${DEX_INITIAL_GUEST_USER_ID}" guest
}

publish_initial_credential_marker() {
    local marker_file=$1
    local temporary_name=$2
    if [[ -e "${marker_file}" || -L "${marker_file}" ]]; then
        private_file_metadata "${marker_file}" >/dev/null
        return
    fi
    local temporary owner
    owner=$(stat_fmt '%u:%g' "${AUTH_SECRET_DIR}") || return 1
    temporary=$(mktemp "${AUTH_SECRET_DIR}/${temporary_name}.XXXXXX") || return 1
    chmod 600 "${temporary}"
    match_owner "${owner}" "${temporary}"
    printf '%s\n' initialized >"${temporary}"
    if ! ln "${temporary}" "${marker_file}" 2>/dev/null; then
        [[ ! -L "${marker_file}" && -f "${marker_file}" ]] || {
            rm -f "${temporary}"
            echo "failed to publish the initial credential marker" >&2
            return 1
        }
    fi
    rm -f "${temporary}"
    private_file_metadata "${marker_file}" >/dev/null
}

write_initial_credentials() {
    local file=$1
    local email=$2
    local username=$3
    local user_id=$4
    local label=$5
    local password=$6
    local temporary hash_file password_hash owner

    [[ ! -L "${PASSHASH_HELPER}" && -f "${PASSHASH_HELPER}" && -x "${PASSHASH_HELPER}" ]] || {
        echo "The passhash helper is unavailable" >&2
        return 1
    }
    if [[ -e "${file}" || -L "${file}" ]]; then
        private_file_metadata "${file}" >/dev/null
    fi
    owner=$(stat_fmt '%u:%g' "${AUTH_SECRET_DIR}") || return 1
    hash_file=$(mktemp "${AUTH_SECRET_DIR}/.passhash.XXXXXX") || return 1
    chmod 600 "${hash_file}"
    if ! printf '%s\n' "${password}" | "${PASSHASH_HELPER}" >"${hash_file}"; then
        rm -f "${hash_file}"
        echo "failed to hash the initial ${label} password" >&2
        return 1
    fi
    IFS= read -r password_hash <"${hash_file}"
    rm -f "${hash_file}"
    valid_bcrypt_hash "${password_hash}" || {
        echo "The passhash helper returned an invalid hash" >&2
        return 1
    }

    temporary=$(mktemp "${AUTH_SECRET_DIR}/.dex-initial-credential.XXXXXX") || return 1
    chmod 600 "${temporary}"
    match_owner "${owner}" "${temporary}"
    {
        printf 'username=%s\n' "${username}"
        printf 'email=%s\n' "${email}"
        printf 'user_id=%s\n' "${user_id}"
        printf 'password_hash=%s\n' "${password_hash}"
    } >"${temporary}"
    [[ ! -L "${file}" ]] || {
        rm -f "${temporary}"
        echo "refusing a symbolic-link initial credential file" >&2
        return 1
    }
    mv -f "${temporary}" "${file}"
    chmod 600 "${file}"
    password=""
    password_hash=""
}

ensure_initial_credentials() {
    local file=$1
    local marker_file=$2
    local email=$3
    local username=$4
    local user_id=$5
    local label=$6
    local temporary_name=$7
    if [[ -e "${file}" || -L "${file}" ]]; then
        validate_initial_credentials "${file}" "${email}" "${username}" "${user_id}" "${label}"
        publish_initial_credential_marker "${marker_file}" "${temporary_name}"
        return
    fi
    if [[ -e "${marker_file}" || -L "${marker_file}" ]]; then
        private_file_metadata "${marker_file}" >/dev/null
        echo "The initial ${label} credential was removed. rotate-initial-password can create an administrator replacement." >&2
        return 1
    fi
    local password
    password=$(openssl rand -hex 24) || {
        echo "failed to generate the initial ${label} password" >&2
        return 1
    }
    write_initial_credentials "${file}" "${email}" "${username}" "${user_id}" "${label}" "${password}"
    publish_initial_credential_marker "${marker_file}" "${temporary_name}"
    password=""
}

ensure_admin_credentials() {
    ensure_initial_credentials "${DEX_INITIAL_CREDENTIALS}" "${DEX_INITIAL_CREDENTIAL_MARKER}" \
        "${DEX_INITIAL_ADMIN_EMAIL}" "${DEX_INITIAL_ADMIN_USERNAME}" \
        "${DEX_INITIAL_ADMIN_USER_ID}" administrator .dex-initialized
}

ensure_guest_credentials() {
    ensure_initial_credentials "${DEX_GUEST_CREDENTIALS}" "${DEX_GUEST_CREDENTIAL_MARKER}" \
        "${DEX_INITIAL_GUEST_EMAIL}" "${DEX_INITIAL_GUEST_USERNAME}" \
        "${DEX_INITIAL_GUEST_USER_ID}" guest .dex-guest-initialized
}

retire_guest_credentials() {
    local path
    for path in "${DEX_GUEST_CREDENTIALS}" "${DEX_GUEST_CREDENTIAL_MARKER}"; do
        if [[ -L "${path}" || -e "${path}" ]]; then
            rm -f "${path}" || return 1
        fi
    done
}

rotate_initial_credentials() {
    prepare_owner_directories
    local password
    password=$(openssl rand -hex 24) || {
        echo "failed to generate the initial administrator password" >&2
        return 1
    }
    write_initial_credentials "${DEX_INITIAL_CREDENTIALS}" \
        "${DEX_INITIAL_ADMIN_EMAIL}" "${DEX_INITIAL_ADMIN_USERNAME}" \
        "${DEX_INITIAL_ADMIN_USER_ID}" administrator "${password}"
    publish_initial_credential_marker "${DEX_INITIAL_CREDENTIAL_MARKER}" .dex-initialized
    printf '%s\n' "${password}"
    password=""
    echo "The initial administrator password was rotated. The password is printed once above and is not stored on disk; restart App Mesh to apply it." >&2
}

set_initial_password() {
    local password
    IFS= read -r password || [[ -n "${password}" ]] || {
        echo "Provide the initial administrator password on standard input" >&2
        return 1
    }
    if IFS= read -r _; then
        echo "The initial administrator password must be a single line" >&2
        return 1
    fi
    [[ -n "${password}" ]] || {
        echo "The initial administrator password must not be empty" >&2
        return 1
    }
    # bcrypt rejects inputs past 72 bytes; fail early with a clear message.
    if (( $(printf '%s' "${password}" | LC_ALL=C wc -c) > 72 )); then
        echo "The initial administrator password must be at most 72 bytes" >&2
        return 1
    fi
    prepare_owner_directories
    write_initial_credentials "${DEX_INITIAL_CREDENTIALS}" \
        "${DEX_INITIAL_ADMIN_EMAIL}" "${DEX_INITIAL_ADMIN_USERNAME}" \
        "${DEX_INITIAL_ADMIN_USER_ID}" administrator "${password}"
    publish_initial_credential_marker "${DEX_INITIAL_CREDENTIAL_MARKER}" .dex-initialized
    password=""
    echo "The initial administrator password was updated. Restart App Mesh to apply it." >&2
}

print_initial_password() {
    validate_admin_credentials || return 1
    local password
    if ! password=$(credential_value "${DEX_INITIAL_CREDENTIALS}" password); then
        echo "The initial administrator password is not stored on disk. Set one with set-initial-password or generate one with rotate-initial-password." >&2
        return 1
    fi
    printf '%s\n' "${password}"
}

forget_initial_password() {
    bootstrap_owner
    validate_admin_credentials
    local password_hash owner temporary
    password_hash=$(credential_value "${DEX_INITIAL_CREDENTIALS}" password_hash)
    owner=$(private_file_metadata "${DEX_INITIAL_CREDENTIALS}")
    temporary=$(mktemp "${AUTH_SECRET_DIR}/.dex-initial-admin.XXXXXX") || return 1
    chmod 600 "${temporary}"
    match_owner "${owner}" "${temporary}"
    {
        printf 'username=%s\n' "${DEX_INITIAL_ADMIN_USERNAME}"
        printf 'email=%s\n' "${DEX_INITIAL_ADMIN_EMAIL}"
        printf 'user_id=%s\n' "${DEX_INITIAL_ADMIN_USER_ID}"
        printf 'password_hash=%s\n' "${password_hash}"
    } >"${temporary}"
    mv -f "${temporary}" "${DEX_INITIAL_CREDENTIALS}"
    chmod 600 "${DEX_INITIAL_CREDENTIALS}"
    password_hash=""
    echo "Removed the initial administrator plaintext password. The existing password hash remains configured." >&2
}

admin_ui() {
    [[ ! -L "${ADMIN_UI_BIN}" && -f "${ADMIN_UI_BIN}" && -x "${ADMIN_UI_BIN}" ]] || {
        echo "The administration UI is unavailable: ${ADMIN_UI_BIN}" >&2
        return 1
    }
    if [[ ! -f "${AUTH_GRPC_TLS_CERT}" || ! -f "${AUTH_GRPC_TLS_KEY}" || \
        ! -f "${AUTH_GRPC_TLS_CLIENT_CA}" || ! -f "${AUTH_GRPC_CLIENT_CERT}" || \
        ! -f "${AUTH_GRPC_CLIENT_KEY}" ]]; then
        echo "The administration UI is unavailable because the TLS material is incomplete in ${AUTH_TLS_READ_DIR}" >&2
        return 1
    fi
    local listen issuer grpc_listen
    listen=${APPMESH_AUTH_ADMIN_LISTEN:-127.0.0.1:6068}
    issuer=${APPMESH_AUTH_ISSUER:-$(oidc_value issuer http://127.0.0.1:6065/auth)}
    grpc_listen=${APPMESH_AUTH_GRPC_LISTEN:-127.0.0.1:6067}
    require_loopback_listen APPMESH_AUTH_ADMIN_LISTEN "${listen}" || return 1
    require_loopback_listen APPMESH_AUTH_GRPC_LISTEN "${grpc_listen}" || return 1
    export APP_MESH_DEXUSER_ISSUER="${issuer}"
    export APP_MESH_DEXUSER_ENGINE_URL="${APP_MESH_DEXUSER_ENGINE_URL:-https://127.0.0.1:6063}"
    exec "${ADMIN_UI_BIN}" \
        --listen "http://${listen}" \
        --issuer "${issuer}" \
        --issuer-root-ca "${AUTH_GRPC_TLS_CLIENT_CA}" \
        --grpc-addr "${grpc_listen}" \
        --grpc-ca "${AUTH_GRPC_TLS_CLIENT_CA}" \
        --grpc-client-cert "${AUTH_GRPC_CLIENT_CERT}" \
        --grpc-client-key "${AUTH_GRPC_CLIENT_KEY}"
}

admin_ui_disabled() {
    case "${APPMESH_AUTH_ADMIN_UI:-off}" in
        on|ON|true|1|enabled) return 1 ;;
        *) return 0 ;;
    esac
}

admin_ui_health() {
    local listen
    listen=${APPMESH_AUTH_ADMIN_LISTEN:-127.0.0.1:6068}
    exec curl --fail --silent --show-error --max-time 2 "http://${listen}/"
}

authorization_policy_source() {
    if [[ -e "${AUTHORIZATION_RUNTIME}" ]]; then
        [[ ! -L "${AUTHORIZATION_RUNTIME}" && -f "${AUTHORIZATION_RUNTIME}" ]] || {
            echo "authorization runtime policy is not a regular file: ${AUTHORIZATION_RUNTIME}" >&2
            return 1
        }
        printf '%s' "${AUTHORIZATION_RUNTIME}"
        return 0
    fi
    [[ -f "${AUTHORIZATION_TEMPLATE}" ]] || {
        echo "authorization template is unavailable: ${AUTHORIZATION_TEMPLATE}" >&2
        return 1
    }
    printf '%s' "${AUTHORIZATION_TEMPLATE}"
}

policy_defines_role() {
    local source
    source=$(authorization_policy_source) || return 1
    awk -v role="$1" '
        $0 == "  roles:" { in_roles = 1; next }
        /^  [^ ]/ { in_roles = 0 }
        in_roles && $0 == "    " role ":" { found = 1 }
        END { exit(found == 1 ? 0 : 1) }
    ' "${source}"
}

bind_principal() {
    local principal_id=$1
    local issuer=$2
    local subject=$3
    local role=$4
    local source
    source=$(authorization_policy_source) || return 1
    policy_defines_role "${role}" || {
        echo "The authorization policy does not define the role ${role}" >&2
        return 1
    }
    if grep -Fqx "    ${principal_id}:" "${source}"; then
        echo "The authorization policy already lists ${principal_id}" >&2
        return 0
    fi
    install -d -m 700 "$(dirname "${AUTHORIZATION_RUNTIME}")"
    local issuer_yaml temporary
    issuer_yaml=$(yaml_quote "${issuer}") || return 1
    temporary=$(mktemp "${AUTHORIZATION_RUNTIME}.XXXXXX") || return 1
    chmod 600 "${temporary}"
    if ! awk \
        -v principal_id="${principal_id}" \
        -v issuer="${issuer_yaml}" \
        -v subject="${subject}" \
        -v role="${role}" '
            $0 == "  principals:" {
                print
                print "    " principal_id ":"
                print "      kind: user"
                print "      issuer: " issuer
                print "      subject: " subject
                print "      status: active"
                print "      execution_user: \"\""
                print "      roles: [" role "]"
                added = 1
                next
            }
            { print }
            END { if (added != 1) exit 42 }
        ' "${source}" >"${temporary}"; then
        rm -f "${temporary}"
        echo "authorization policy has no principals section; preserving it unchanged" >&2
        return 1
    fi
    mv "${temporary}" "${AUTHORIZATION_RUNTIME}"
    chmod 600 "${AUTHORIZATION_RUNTIME}"
}

unbind_principal() {
    local principal_id=$1
    local source
    source=$(authorization_policy_source) || return 1
    if ! grep -Fqx "    ${principal_id}:" "${source}"; then
        echo "The authorization policy does not list ${principal_id}" >&2
        return 0
    fi
    install -d -m 700 "$(dirname "${AUTHORIZATION_RUNTIME}")"
    local temporary
    temporary=$(mktemp "${AUTHORIZATION_RUNTIME}.XXXXXX") || return 1
    chmod 600 "${temporary}"
    if ! awk -v principal_id="${principal_id}" '
            $0 == "    " principal_id ":" { removing = 1; removed = 1; next }
            removing && /^      / { next }
            removing { removing = 0 }
            { print }
            END { exit(removed == 1 ? 0 : 42) }
        ' "${source}" >"${temporary}"; then
        rm -f "${temporary}"
        echo "authorization policy does not contain the Principal ${principal_id}" >&2
        return 1
    fi
    mv "${temporary}" "${AUTHORIZATION_RUNTIME}"
    chmod 600 "${AUTHORIZATION_RUNTIME}"
}

# OIDC subject for a local password user: base64url_raw of the IDTokenSubject
# protobuf (field 1 user_id, field 2 connector id "local"), mirroring Dex's
# GenSubject. add-user generates a UUID, but delete-user recovers the identifier
# from the administration UI, where the form takes free text. Encode the length
# prefix instead of assuming it, or the subject of any other identifier is
# wrong and the Principal it names is not the one Dex issues.
oidc_subject_for_user_id() {
    local user_id=$1 length remaining byte prefix=""
    length=$(printf '%s' "${user_id}" | LC_ALL=C wc -c)
    remaining=${length}
    # A protobuf length is a varint: seven bits per byte, high bit set while
    # more bytes follow.
    while ((remaining > 127)); do
        printf -v byte '\\x%02x' "$((remaining & 127 | 128))"
        prefix+="${byte}"
        remaining=$((remaining >> 7))
    done
    printf -v byte '\\x%02x' "${remaining}"
    prefix+="${byte}"
    printf "\x0a${prefix}%s\x12\x05local" "${user_id}" |
        openssl base64 -A | tr '+/' '-_' | tr -d '='
}

# POST one form to the administration UI (the dexuser System App, loopback
# only). The UI answers every administrative write with a redirect: ?notice=
# on success and ?error= on failure, so the Location header carries the result.
# The administration routes require the automation bearer; only the ?notice=
# redirect confirms a write; any other answer is a rejection.
admin_ui_post() {
    local path=$1
    shift
    local listen headers location detail status token
    listen=${APPMESH_AUTH_ADMIN_LISTEN:-127.0.0.1:6068}
    token=$(request_automation_token 2>/dev/null || true)
    if ! headers=$(curl --silent --show-error --max-time 10 --request POST \
        --output /dev/null --dump-header - --write-out '\n%{http_code}' \
        ${token:+--header "Authorization: Bearer ${token}"} \
        "http://${listen}${path}" "$@"); then
        echo "The administration UI is not reachable at http://${listen}; enable it with APPMESH_AUTH_ADMIN_UI=on and restart" >&2
        return 1
    fi
    status=${headers##*$'\n'}
    location=$(printf '%s\n' "${headers}" | sed -n 's/^[Ll]ocation:[[:space:]]*//p' | tr -d '\r' | tail -n 1)
    case "${location#*\?}" in
        notice=*) ;;
        error=*)
            detail=${location#*\?error=}
            detail=${detail//+/ }
            detail=$(printf '%b' "${detail//%/\\x}")
            echo "The administration UI rejected the request: ${detail}" >&2
            return 1
            ;;
        *)
            echo "The administration UI did not confirm the request (HTTP ${status})" >&2
            return 1
            ;;
    esac
}

add_user() {
    local email=$1
    local role=${2:-appmesh-viewer}
    [[ -n "${email}" ]] || {
        echo "usage: appmesh-auth.sh add-user <email> [role]" >&2
        return 1
    }
    # Dex compares static emails case-insensitively, so this guard does too.
    # Otherwise a mixed-case address reaches Dex and fails with its own error.
    local email_lower
    email_lower=$(printf '%s' "${email}" | tr '[:upper:]' '[:lower:]')
    case "${email_lower}" in
        "${DEX_INITIAL_ADMIN_EMAIL}"|"${DEX_INITIAL_GUEST_EMAIL}")
            # Dex serves these from its static list, which is read-only
            # through the administrative API.
            echo "The ${email} identity is a static entry in the authentication configuration. Dex cannot change it through the administrative API." >&2
            return 1
            ;;
    esac
    # A malformed address would create a stray identity, because Dex keys
    # password users by email. Reject it before creation.
    case "${email}" in
        ?*@?*) ;;
        *)
            echo "The user address must be an email address: ${email}" >&2
            return 1
            ;;
    esac
    policy_defines_role "${role}" || {
        echo "The authorization policy does not define the role ${role}" >&2
        return 1
    }

    local password
    IFS= read -r password || [[ -n "${password}" ]] || {
        echo "Provide the user password on standard input" >&2
        return 1
    }
    if IFS= read -r _; then
        echo "The user password must be a single line" >&2
        return 1
    fi
    [[ -n "${password}" ]] || {
        echo "The user password must not be empty" >&2
        return 1
    }
    # bcrypt rejects inputs past 72 bytes; fail early with a clear message.
    if (( $(printf '%s' "${password}" | LC_ALL=C wc -c) > 72 )); then
        echo "The user password must be at most 72 bytes" >&2
        return 1
    fi

    prepare_owner_directories
    local random_hex user_id username
    random_hex=$(openssl rand -hex 16) || return 1
    user_id="${random_hex:0:8}-${random_hex:8:4}-${random_hex:12:4}-${random_hex:16:4}-${random_hex:20:12}"
    username=${email%%@*}

    local password_file
    password_file=$(mktemp "${AUTH_SECRET_DIR}/.add-user.XXXXXX") || return 1
    chmod 600 "${password_file}"
    printf '%s' "${password}" >"${password_file}"
    password=""
    local ui_result
    if ! ui_result=$(admin_ui_post "/admin/password/create" \
        --data-urlencode "email=${email}" \
        --data-urlencode "username=${username}" \
        --data-urlencode "user_id=${user_id}" \
        --data-urlencode "password@${password_file}" 2>&1); then
        rm -f "${password_file}"
        printf '%s\n' "${ui_result}" >&2
        case "${ui_result}" in
            *"already exists"*)
                echo "Bind the role to the Principal that identity already uses:" >&2
                echo "  PATCH /appmesh/principals/<principal-id>  {\"roles\": [\"${role}\"]}" >&2
                ;;
        esac
        return 1
    fi
    rm -f "${password_file}"

    local issuer subject principal_id
    issuer=${APPMESH_AUTH_ISSUER:-$(oidc_value issuer http://127.0.0.1:6065/auth)}
    subject=$(oidc_subject_for_user_id "${user_id}")
    principal_id=$(stable_principal_id "${issuer}" "${subject}") || {
        echo "failed to derive the Principal ID" >&2
        return 1
    }
    bind_principal "${principal_id}" "${issuer}" "${subject}" "${role}" || return 1

    echo "Created the Dex password user ${email}" >&2
    echo "  user_id:      ${user_id}" >&2
    echo "  OIDC subject: ${subject}" >&2
    echo "  Principal ID: ${principal_id}" >&2
    echo "  role:         ${role}" >&2

    local engine_state=unknown
    if command -v pgrep >/dev/null 2>&1; then
        if pgrep -x appmesh >/dev/null 2>&1; then
            engine_state=running
        else
            engine_state=stopped
        fi
    fi
    if [[ "${engine_state}" != "stopped" ]]; then
        echo "Note: a running Engine adopts this binding on the user's first request. If the user has already authenticated before, the Engine holds a role-less record; apply the role through the REST API while the Engine is ${engine_state}:" >&2
        echo "  PATCH /appmesh/principals/${principal_id}  {\"roles\": [\"${role}\"]}" >&2
    fi
    echo "${principal_id}"
}

delete_user() {
    local email=$1
    [[ -n "${email}" ]] || {
        echo "usage: appmesh-auth.sh delete-user <email>" >&2
        return 1
    }
    local email_lower
    email_lower=$(printf '%s' "${email}" | tr '[:upper:]' '[:lower:]')
    case "${email_lower}" in
        "${DEX_INITIAL_ADMIN_EMAIL}"|"${DEX_INITIAL_GUEST_EMAIL}")
            echo "The ${email} identity is a static entry in the authentication configuration. Dex cannot delete it through the administrative API." >&2
            return 1
            ;;
    esac

    # The Principal binding keys on the OIDC subject, which embeds the user_id.
    # Recover it from the UI password list before the entry disappears; the
    # column layout mirrors the fork's admin.html passwords table.
    local listen list_page user_id="" token
    listen=${APPMESH_AUTH_ADMIN_LISTEN:-127.0.0.1:6068}
    token=$(request_automation_token 2>/dev/null || true)
    if ! list_page=$(curl --fail --silent --show-error --max-time 10 \
        ${token:+--header "Authorization: Bearer ${token}"} \
        "http://${listen}/admin?section=passwords"); then
        echo "The administration UI is not reachable at http://${listen}; enable it with APPMESH_AUTH_ADMIN_UI=on and restart" >&2
        return 1
    fi
    user_id=$(printf '%s\n' "${list_page}" |
        { grep -F -A2 "<td class=\"mono\">${email}</td>" || true; } |
        sed -n 's/.*<td class="mono small">\([^<]*\)<\/td>.*/\1/p' |
        head -n 1)

    local issuer subject principal_id=""
    if [[ -n "${user_id}" ]]; then
        issuer=${APPMESH_AUTH_ISSUER:-$(oidc_value issuer http://127.0.0.1:6065/auth)}
        subject=$(oidc_subject_for_user_id "${user_id}")
        principal_id=$(stable_principal_id "${issuer}" "${subject}") || principal_id=""
    fi

    admin_ui_post "/admin/password/delete" --data-urlencode "email=${email}" || return 1

    if [[ -n "${principal_id}" ]]; then
        unbind_principal "${principal_id}" || true
    fi

    echo "Removed the Dex password user ${email}" >&2
    if [[ -n "${user_id}" ]]; then
        echo "  user_id:      ${user_id}" >&2
    fi
    if [[ -n "${principal_id}" ]]; then
        echo "  Principal ID: ${principal_id}" >&2
    else
        echo "  The user identifier is unknown, so no Principal record was removed." >&2
    fi

    local engine_state=unknown
    if command -v pgrep >/dev/null 2>&1; then
        if pgrep -x appmesh >/dev/null 2>&1; then
            engine_state=running
        else
            engine_state=stopped
        fi
    fi
    if [[ -n "${principal_id}" && "${engine_state}" != "stopped" ]]; then
        echo "Warning: the Engine owns the authorization policy and rewrites it from memory. Remove the Principal through the REST API when the Engine is ${engine_state}:" >&2
        echo "  DELETE /appmesh/principals/${principal_id}" >&2
    fi
    [[ -n "${principal_id}" ]] && echo "${principal_id}"
    return 0
}

yaml_quote() {
    local value=$1
    case "${value}" in
        *$'\n'*|*$'\r'*)
            echo "Authentication configuration values must not contain newlines" >&2
            return 1
            ;;
    esac
    value=${value//\'/\'\'}
    printf "'%s'" "${value}"
}

# Single web redirect URI: <origin of browser_entry>/oauth/callback. An empty
# browser_entry derives the daemon's own REST listener, scheme included, so a
# plaintext listener registers http:// and Dex does not reject the redirect.
derive_web_redirect_uri() {
    local browser_entry=${APPMESH_AUTH_BROWSER_ENTRY:-$(oidc_value browser_entry "")}
    if [[ -z "${browser_entry}" ]]; then
        local address=${APPMESH_REST_RestListenAddress:-$(yaml_value "${DAEMON_CONFIG}" RestListenAddress 127.0.0.1)}
        local port=${APPMESH_REST_RestListenPort:-$(yaml_value "${DAEMON_CONFIG}" RestListenPort 6060)}
        local ssl=${APPMESH_REST_SSL_SSLEnabled:-$(yaml_value "${DAEMON_CONFIG}" SSLEnabled true)}
        local scheme=http
        case "${ssl}" in
            true) scheme=https ;;
            *[!0-9]*) ;;
            *) [ "${ssl:-0}" -gt 0 ] && scheme=https ;;
        esac
        browser_entry="${scheme}://${address}:${port}"
    fi
    local scheme=${browser_entry%%://*}
    [[ "${scheme}" != "${browser_entry}" ]] || {
        echo "browser_entry must be an absolute http(s) URL: ${browser_entry}" >&2
        return 1
    }
    local rest=${browser_entry#*://}
    printf '%s://%s/oauth/callback' "${scheme}" "${rest%%[/?#]*}"
}

render_dex_config() {
    [[ -f "${DEX_CONFIG_TEMPLATE}" ]] || {
        echo "The authentication configuration template is unavailable: ${DEX_CONFIG_TEMPLATE}" >&2
        return 1
    }

    local issuer=${APPMESH_AUTH_ISSUER:-$(oidc_value issuer http://127.0.0.1:6065/auth)}
    local listen=${APPMESH_AUTH_LISTEN:-$(config_value listen 127.0.0.1:6065)}
    local telemetry_listen=${APPMESH_AUTH_TELEMETRY_LISTEN:-$(config_value telemetry_listen 127.0.0.1:6066)}
    local web_tls=0
    if ! listen_is_loopback "${listen}"; then
        web_tls=1
        if [[ ! -f "${AUTH_GRPC_TLS_CERT}" || ! -f "${AUTH_GRPC_TLS_KEY}" || \
            -L "${AUTH_GRPC_TLS_CERT}" || -L "${AUTH_GRPC_TLS_KEY}" ]]; then
            echo "A non-loopback APPMESH_AUTH_LISTEN requires TLS material: ${AUTH_GRPC_TLS_CERT} and ${AUTH_GRPC_TLS_KEY}" >&2
            return 1
        fi
        case "${issuer}" in
            http://127.0.0.1:*|http://localhost:*|http://\[::1\]:*) ;;
            http://*)
                echo "The OIDC issuer must use https when Dex listens on a non-loopback address: ${issuer}" >&2
                return 1
                ;;
        esac
    fi
    local web_redirect_uri
    web_redirect_uri=$(derive_web_redirect_uri) || return 1
    validate_admin_credentials
    local guest_render_flag=0 guest_status=0
    guest_enabled || guest_status=$?
    case ${guest_status} in
        0) guest_render_flag=1 ;;
        1) ;;
        *) return 1 ;;
    esac
    if [[ ${guest_render_flag} -eq 1 ]]; then
        validate_guest_credentials
    fi
    ensure_service_clients
    local password_hash guest_password_hash automation_secret container_agent_secret digital_human_secret
    password_hash=$(credential_value "${DEX_INITIAL_CREDENTIALS}" password_hash)
    guest_password_hash=""
    if [[ ${guest_render_flag} -eq 1 ]]; then
        guest_password_hash=$(credential_value "${DEX_GUEST_CREDENTIALS}" password_hash)
    fi
    automation_secret=$(service_client_value "${DEX_AUTOMATION_CLIENT_FILE}" secret)
    container_agent_secret=$(service_client_value "${DEX_CONTAINER_AGENT_CLIENT_FILE}" secret)
    digital_human_secret=$(service_client_value "${DEX_DIGITAL_HUMAN_CLIENT_FILE}" secret)
    # The administrative gRPC listener is rendered only when the administration
    # UI is enabled and the mutual-TLS material is present: the UI is its only
    # caller, and Dex refuses to start when a configured certificate file is
    # missing.
    local grpc_enabled=0 grpc_skip=0 grpc_listen
    grpc_listen=${APPMESH_AUTH_GRPC_LISTEN:-127.0.0.1:6067}
    if ! admin_ui_disabled && [[ -f "${AUTH_GRPC_TLS_CERT}" && -f "${AUTH_GRPC_TLS_KEY}" && \
        -f "${AUTH_GRPC_TLS_CLIENT_CA}" ]]; then
        require_loopback_listen APPMESH_AUTH_GRPC_LISTEN "${grpc_listen}" || return 1
        grpc_enabled=1
    fi
    local refresh_token_disabled=0 grant_types_rendered=0 refresh_token_status=0
    refresh_tokens_disabled || refresh_token_status=$?
    case ${refresh_token_status} in
        0) refresh_token_disabled=1 ;;
        1) ;;
        *) return 1 ;;
    esac
    # Absolute cap of a refresh-token chain (Dex expiry.refreshTokens
    # absoluteLifetime); rotation does not extend it. Dex enforces it alone.
    local refresh_max_lifetime absolute_lifetime_rendered=0
    refresh_max_lifetime="${APPMESH_AUTH_REFRESH_TOKEN_MAX_LIFETIME:-$(oidc_value refresh_token_max_lifetime 168h)}"
    if [[ ! "${refresh_max_lifetime}" =~ ^[0-9]+(s|m|h)$ ]]; then
        echo "APPMESH_AUTH_REFRESH_TOKEN_MAX_LIFETIME must be a duration like 30m or 168h" >&2
        return 1
    fi
    yaml_quote "${refresh_max_lifetime}" >/dev/null
    local public_value
    for public_value in \
        "${issuer}" "${listen}" "${telemetry_listen}" "${web_redirect_uri}" \
        "${DEX_INITIAL_ADMIN_EMAIL}" "${DEX_INITIAL_ADMIN_USERNAME}" \
        "${DEX_INITIAL_ADMIN_USER_ID}" "${password_hash}" \
        "${DEX_INITIAL_GUEST_EMAIL}" "${DEX_INITIAL_GUEST_USERNAME}" \
        "${DEX_INITIAL_GUEST_USER_ID}" "${guest_password_hash}" \
        "${automation_secret}" "${container_agent_secret}" "${digital_human_secret}" "${grpc_listen}" \
        "${AUTH_STATE_DIR}/dex/dex.db"; do
        yaml_quote "${public_value}" >/dev/null
    done
    if [[ ${grpc_enabled} -eq 1 || ${web_tls} -eq 1 ]]; then
        for public_value in \
            "${AUTH_GRPC_TLS_CERT}" "${AUTH_GRPC_TLS_KEY}" "${AUTH_GRPC_TLS_CLIENT_CA}"; do
            yaml_quote "${public_value}" >/dev/null
        done
    fi
    local temporary
    temporary=$(mktemp "${DEX_RUNTIME_CONFIG}.XXXXXX")
    chmod 600 "${temporary}"

    local line guest_skip=0
    while IFS= read -r line || [[ -n "${line}" ]]; do
        case "${line}" in
            "# __APPMESH_AUTH_GRPC_BEGIN__")
                [[ ${grpc_enabled} -eq 1 ]] || grpc_skip=1
                continue
                ;;
            "# __APPMESH_AUTH_GRPC_END__")
                grpc_skip=0
                continue
                ;;
            "# __APPMESH_AUTH_GUEST_BEGIN__")
                [[ ${guest_render_flag} -eq 1 ]] || guest_skip=1
                continue
                ;;
            "# __APPMESH_AUTH_GUEST_END__")
                guest_skip=0
                continue
                ;;
        esac
        [[ ${grpc_skip} -eq 0 && ${guest_skip} -eq 0 ]] || continue
        case "${line}" in
            "issuer: __APPMESH_AUTH_ISSUER__")
                printf 'issuer: %s\n' "$(yaml_quote "${issuer}")"
                ;;
            "    file: __APPMESH_AUTH_STORAGE_PATH__")
                printf '    file: %s\n' "$(yaml_quote "${AUTH_STATE_DIR}/dex/dex.db")"
                ;;
            "  http: __APPMESH_AUTH_LISTEN__")
                if [[ ${web_tls} -eq 1 ]]; then
                    printf '  https: %s\n' "$(yaml_quote "${listen}")"
                    printf '  tlsCert: %s\n' "$(yaml_quote "${AUTH_GRPC_TLS_CERT}")"
                    printf '  tlsKey: %s\n' "$(yaml_quote "${AUTH_GRPC_TLS_KEY}")"
                else
                    printf '  http: %s\n' "$(yaml_quote "${listen}")"
                fi
                ;;
            "  http: __APPMESH_AUTH_TELEMETRY_LISTEN__")
                printf '  http: %s\n' "$(yaml_quote "${telemetry_listen}")"
                ;;
            "    redirectURIs: [__APPMESH_AUTH_WEB_CALLBACK__]")
                printf '    redirectURIs: [%s]\n' "$(yaml_quote "${web_redirect_uri}")"
                ;;
            "  - email: __APPMESH_AUTH_INITIAL_ADMIN_EMAIL__")
                printf '  - email: %s\n' "$(yaml_quote "${DEX_INITIAL_ADMIN_EMAIL}")"
                ;;
            "    hash: __APPMESH_AUTH_INITIAL_ADMIN_PASSWORD_HASH__")
                printf '    hash: %s\n' "$(yaml_quote "${password_hash}")"
                ;;
            "    username: __APPMESH_AUTH_INITIAL_ADMIN_USERNAME__")
                printf '    username: %s\n' "$(yaml_quote "${DEX_INITIAL_ADMIN_USERNAME}")"
                ;;
            "    userID: __APPMESH_AUTH_INITIAL_ADMIN_USER_ID__")
                printf '    userID: %s\n' "$(yaml_quote "${DEX_INITIAL_ADMIN_USER_ID}")"
                ;;
            "  - email: __APPMESH_AUTH_INITIAL_GUEST_EMAIL__")
                printf '  - email: %s\n' "$(yaml_quote "${DEX_INITIAL_GUEST_EMAIL}")"
                ;;
            "    hash: __APPMESH_AUTH_INITIAL_GUEST_PASSWORD_HASH__")
                printf '    hash: %s\n' "$(yaml_quote "${guest_password_hash}")"
                ;;
            "    username: __APPMESH_AUTH_INITIAL_GUEST_USERNAME__")
                printf '    username: %s\n' "$(yaml_quote "${DEX_INITIAL_GUEST_USERNAME}")"
                ;;
            "    userID: __APPMESH_AUTH_INITIAL_GUEST_USER_ID__")
                printf '    userID: %s\n' "$(yaml_quote "${DEX_INITIAL_GUEST_USER_ID}")"
                ;;
            "    secret: __APPMESH_AUTH_AUTOMATION_SECRET__")
                printf '    secret: %s\n' "$(yaml_quote "${automation_secret}")"
                ;;
            "    secret: __APPMESH_AUTH_CONTAINER_AGENT_SECRET__")
                printf '    secret: %s\n' "$(yaml_quote "${container_agent_secret}")"
                ;;
            "    secret: __APPMESH_AUTH_DIGITAL_HUMAN_SECRET__")
                printf '    secret: %s\n' "$(yaml_quote "${digital_human_secret}")"
                ;;
            "  addr: __APPMESH_AUTH_GRPC_LISTEN__")
                printf '  addr: %s\n' "$(yaml_quote "${grpc_listen}")"
                ;;
            "  tlsCert: __APPMESH_AUTH_GRPC_TLS_CERT__")
                printf '  tlsCert: %s\n' "$(yaml_quote "${AUTH_GRPC_TLS_CERT}")"
                ;;
            "  tlsKey: __APPMESH_AUTH_GRPC_TLS_KEY__")
                printf '  tlsKey: %s\n' "$(yaml_quote "${AUTH_GRPC_TLS_KEY}")"
                ;;
            "  tlsClientCA: __APPMESH_AUTH_GRPC_TLS_CLIENT_CA__")
                printf '  tlsClientCA: %s\n' "$(yaml_quote "${AUTH_GRPC_TLS_CLIENT_CA}")"
                ;;
            '  grantTypes: ["authorization_code", "refresh_token", "urn:ietf:params:oauth:grant-type:device_code", "client_credentials"]')
                grant_types_rendered=1
                if [[ ${refresh_token_disabled} -eq 1 ]]; then
                    printf '  grantTypes: ["authorization_code", "urn:ietf:params:oauth:grant-type:device_code", "client_credentials"]\n'
                else
                    printf '%s\n' "${line}"
                fi
                ;;
            "    absoluteLifetime: 168h")
                absolute_lifetime_rendered=1
                printf '    absoluteLifetime: %s\n' "$(yaml_quote "${refresh_max_lifetime}")"
                ;;
            *)
                printf '%s\n' "${line}"
                ;;
        esac
    done < "${DEX_CONFIG_TEMPLATE}" > "${temporary}"

    if grep -q '__APPMESH_' "${temporary}"; then
        rm -f "${temporary}"
        echo "The authentication configuration template contains an unresolved marker" >&2
        return 1
    fi
    if [[ ${refresh_token_disabled} -eq 1 && ${grant_types_rendered} -eq 0 ]]; then
        rm -f "${temporary}"
        echo "The authentication configuration template grantTypes line does not match; cannot drop the refresh_token grant" >&2
        return 1
    fi
    if [[ "${refresh_max_lifetime}" != "168h" && ${absolute_lifetime_rendered} -eq 0 ]]; then
        rm -f "${temporary}"
        echo "The authentication configuration template absoluteLifetime line does not match; cannot set the refresh-token maximum lifetime" >&2
        return 1
    fi
    mv -f "${temporary}" "${DEX_RUNTIME_CONFIG}"
    chmod 600 "${DEX_RUNTIME_CONFIG}"
    password_hash=""
    guest_password_hash=""
    automation_secret=""
    container_agent_secret=""
    digital_human_secret=""
}

prepare_owner_directories() {
    local directory
    for directory in "${AUTH_STATE_DIR}" "${AUTH_SECRET_DIR}" "${AUTH_STATE_DIR}/dex"; do
        [[ ! -L "${directory}" ]] || {
            echo "refusing symbolic-link authentication state directory: ${directory}" >&2
            return 1
        }
    done
    install -d -m 700 \
        "${AUTH_STATE_DIR}" \
        "${AUTH_SECRET_DIR}" \
        "${AUTH_STATE_DIR}/dex"
}

bootstrap_owner() {
    prepare_owner_directories
    ensure_admin_credentials
    local guest_status=0
    guest_enabled || guest_status=$?
    case ${guest_status} in
        0) ensure_guest_credentials ;;
        1) retire_guest_credentials || return 1 ;;
        *) return 1 ;;
    esac
    ensure_service_clients
    seed_builtin_principals
    ensure_replication_follower_tokens

    local ready_file="${AUTH_STATE_DIR}/bootstrap.ready"
    local temporary owner
    if [[ -e "${ready_file}" || -L "${ready_file}" ]]; then
        private_file_metadata "${ready_file}" >/dev/null
        return
    fi
    owner=$(stat_fmt '%u:%g' "${AUTH_STATE_DIR}") || return 1
    temporary=$(mktemp "${AUTH_STATE_DIR}/.bootstrap-ready.XXXXXX") || return 1
    chmod 600 "${temporary}"
    match_owner "${owner}" "${temporary}"
    printf '%s\n' ready >"${temporary}"
    if ! ln "${temporary}" "${ready_file}" 2>/dev/null; then
        [[ ! -L "${ready_file}" && -f "${ready_file}" ]] || {
            rm -f "${temporary}"
            echo "failed to publish authentication bootstrap marker" >&2
            return 1
        }
    fi
    rm -f "${temporary}"
    private_file_metadata "${ready_file}" >/dev/null
}

prepare_dex_config() {
    render_dex_config
}

replication_token_file() {
    echo "${APPMESH_AUTH_REPLICATION_TOKEN_FILE:-${AUTH_STATE_DIR}/replication/replication-token}"
}

replication_vault_addr() {
    [ "${APPMESH_AUTH_REPLICATION_TOKEN_SOURCE:-file}" = "vault" ] || return 1
    [ -n "${APPMESH_AUTH_REPLICATION_TOKEN_VAULT_ADDR:-}" ] || return 1
    echo "${APPMESH_AUTH_REPLICATION_TOKEN_VAULT_ADDR}"
}

replication_vault_kv_path() {
    echo "secret/data/${APPMESH_REPLICATION_VAULT_KV_PATH:-appmesh/replication}"
}

replication_vault_meta_path() {
    echo "secret/metadata/${APPMESH_REPLICATION_VAULT_KV_PATH:-appmesh/replication}"
}

vault_curl() {
    # vault_curl <ADDR> <TOKEN> <METHOD> <PATH> [JSON_BODY] — one bounded
    # curl shared by both Vault helpers: timeouts keep a network black hole
    # failing fast instead of hanging bootstrap, and the token rides in a
    # header file so it never appears in a process listing. Fails on a
    # transport error, on HTTP >= 400, and on a Vault error envelope (a JSON
    # errors array that is present and non-empty — Vault answers a missing KV
    # key with 404 and {"errors":[]}, which is a miss, not an outage). The
    # exit code separates the miss: 2 for HTTP 404, 1 for any other failure,
    # so callers can tell "no such entry" from "Vault is broken".
    # APPMESH_VAULT_CACERT (a PEM file) makes https:// addresses verify
    # against a private CA; the same variable drives the engine's VaultClient.
    local addr=$1 token=$2 method=$3 path=$4 body=${5:-} out status rc header ca
    header=$(mktemp) || return 1
    printf 'X-Vault-Token: %s\n' "${token}" >"${header}"
    ca=""
    if [ -n "${APPMESH_VAULT_CACERT:-}" ]; then
        [ -f "${APPMESH_VAULT_CACERT}" ] || {
            echo "APPMESH_VAULT_CACERT is not a readable file: ${APPMESH_VAULT_CACERT}" >&2
            rm -f "${header}"
            return 1
        }
        ca="--cacert ${APPMESH_VAULT_CACERT}"
    fi
    if [ -n "${body}" ]; then
        out=$(curl -sS ${ca} --connect-timeout 3 --max-time 10 -X "${method}" -H @"${header}" \
            -H 'Content-Type: application/json' -d "${body}" -w '\n%{http_code}' "${addr}${path}" 2>&1)
    else
        out=$(curl -sS ${ca} --connect-timeout 3 --max-time 10 -X "${method}" -H @"${header}" \
            -w '\n%{http_code}' "${addr}${path}" 2>&1)
    fi
    rc=$?
    rm -f "${header}"
    [ "${rc}" -eq 0 ] || { echo "${out}" >&2; return 1; }
    status=${out##*$'\n'}
    out=${out%$'\n'*}
    if [ "${status}" -ge 400 ] 2>/dev/null; then
        [ "${status}" -eq 404 ] && return 2
        echo "${out}" >&2
        return 1
    fi
    if ! printf '%s' "${out}" | python3 -c '
import sys, json
try:
    data = json.load(sys.stdin)
except Exception:
    sys.exit(0)
errors = data.get("errors") if isinstance(data, dict) else None
sys.exit(1 if isinstance(errors, list) and errors else 0)' 2>/dev/null; then
        echo "${out}" >&2
        return 1
    fi
    printf '%s' "${out}"
}

vault_api() {
    local token
    token=$(sed -n '1p' "${APPMESH_AUTH_REPLICATION_TOKEN_VAULT_TOKEN_FILE:?vault token file unset}" 2>/dev/null) || {
        echo "The Vault token file is not readable" >&2
        return 1
    }
    vault_curl "${APPMESH_AUTH_REPLICATION_TOKEN_VAULT_ADDR}" "${token}" "$@"
}

validate_replication_label() {
    case "${1:-}" in
        ''|*[!A-Za-z0-9._-]*)
            echo "The follower label may only use letters, digits, '.', '_' or '-'" >&2
            return 1
            ;;
    esac
}

issue_replication_token() {
    validate_replication_label "${1:-}" || return 1
    local token payload
    if replication_vault_addr >/dev/null; then
        if vault_api GET "/v1/$(replication_vault_kv_path)/$1.revoked" >/dev/null 2>&1; then
            echo "Follower <$1> is revoked; delete the tombstone first (replication-token-restore $1)" >&2
            return 1
        fi
        token=$(openssl rand -hex 32) || { echo "Could not generate a token" >&2; return 1; }
        payload=$(python3 -c 'import json,sys;print(json.dumps({"data":{"token":sys.argv[1]}}))' "${token}") || return 1
        vault_api PUT "/v1/$(replication_vault_kv_path)/$1" "${payload}" >/dev/null || return 1
        local dir
        dir=$(dirname "$(replication_token_file)")
        mkdir -p "${dir}"
        ensure_replication_vault_token "$1" "${dir}" || return 1
        echo "${token}"
        return 0
    fi
    token=$(openssl rand -hex 32) || { echo "Could not generate a token" >&2; return 1; }
    local file slot rotate
    file=$(replication_token_file)
    mkdir -p "$(dirname "${file}")"
    slot="$(dirname "${file}")/$1.token"
    rotate=0
    [ -f "${slot}" ] && rotate=1
    if [ "${rotate}" -eq 0 ] && [ -f "${file}" ] &&
        awk -v n="$1" 'NF >= 2 && $2 == n { found = 1 } END { exit !found }' "${file}"; then
        echo "A replication token labeled <${1}> already exists; revoke it first" >&2
        return 1
    fi
    if [ "${rotate}" -eq 1 ]; then
        local tmp="${file}.tmp.$$"
        awk -v n="$1" '!(NF >= 2 && $2 == n)' "${file}" > "${tmp}" || { rm -f "${tmp}"; return 1; }
        chmod 600 "${tmp}"
        mv "${tmp}" "${file}"
    fi
    printf '%s %s\n' "${token}" "$1" >> "${file}"
    if [ "${rotate}" -eq 1 ]; then
        printf '%s\n' "${token}" > "${slot}"
        chmod 600 "${slot}"
        echo "Rotated the replication token for <${1}>" >&2
    fi
    chmod 600 "${file}"
    echo "${token}"
}

revoke_replication_token() {
    validate_replication_label "${1:-}" || return 1
    if replication_vault_addr >/dev/null; then
        local dir payload
        dir=$(dirname "$(replication_token_file)")
        payload=$(python3 -c 'import json,time;print(json.dumps({"data":{"revoked_at":time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}}))') || return 1
        vault_api PUT "/v1/$(replication_vault_kv_path)/$1.revoked" "${payload}" >/dev/null ||
            { echo "Could not write the revocation tombstone for <${1}> in Vault (check Vault reachability and the owner credential)" >&2; return 1; }
        local del_rc=0
        vault_api DELETE "/v1/$(replication_vault_kv_path)/$1" >/dev/null 2>&1 || del_rc=$?
        case "${del_rc}" in
            0|2) ;;
            *) echo "Could not revoke replication token <${1}> in Vault (check Vault reachability and the owner credential)" >&2; return 1 ;;
        esac
        vault_api DELETE "/v1/auth/approle/role/appmesh-follower-$1" >/dev/null 2>&1 || true
        vault_api DELETE "/v1/sys/policies/acl/appmesh-follower-$1" >/dev/null 2>&1 || true
        rm -f "${dir}/$1.vault-token" 2>/dev/null || true
        echo "Revoked replication token <$1> in Vault; its next pull is rejected"
        echo "To re-enable: replication-token-restore $1" >&2
        return 0
    fi
    local file tmp slot
    file=$(replication_token_file)
    [ -f "${file}" ] || { echo "No replication token file at <${file}>" >&2; return 1; }
    tmp="${file}.tmp.$$"
    if ! awk -v n="$1" '!(NF >= 2 && $2 == n)' "${file}" > "${tmp}"; then
        rm -f "${tmp}"
        return 1
    fi
    if [ "$(wc -l < "${file}")" -eq "$(wc -l < "${tmp}")" ]; then
        rm -f "${tmp}"
        echo "No replication token labeled <${1}>" >&2
        return 1
    fi
    chmod 600 "${tmp}"
    mv "${tmp}" "${file}"
    slot="$(dirname "${file}")/$1.token"
    [ -f "${slot}" ] && : > "${slot}" && chmod 600 "${slot}"
    echo "Revoked replication token <${1}>; its next pull is rejected"
}

restore_replication_token() {
    validate_replication_label "${1:-}" || return 1
    replication_vault_addr >/dev/null || {
        echo "The file source keeps no tombstone: rotate with replication-token <${1}>" >&2
        return 1
    }
    local rc=0
    vault_api DELETE "/v1/$(replication_vault_kv_path)/$1.revoked" >/dev/null 2>&1 || rc=$?
    [ "${rc}" -eq 2 ] && { echo "No revocation tombstone for <${1}>" >&2; return 1; }
    [ "${rc}" -eq 0 ] || { echo "Could not delete the tombstone for <${1}> in Vault" >&2; return 1; }
    local dir
    dir=$(dirname "$(replication_token_file)")
    mkdir -p "${dir}"
    ensure_replication_vault_token "$1" "${dir}" || return 1
    echo "Re-enabled follower <${1}>: a fresh token, AppRole and credential file are issued" >&2
    echo "Recreate (or re-deliver credentials to) the follower so it picks up the new file" >&2
}

list_replication_tokens() {
    if replication_vault_addr >/dev/null; then
        # An empty KV store answers the metadata list with 404: that is "no
        # entries", not an outage. Any other failure propagates — a broken
        # Vault must not exit 0 behind an empty listing.
        local body rc=0
        body=$(vault_api GET "/v1/$(replication_vault_meta_path)?list=true") || rc=$?
        case "${rc}" in
            0) ;;
            2) return 0 ;;
            *) return 1 ;;
        esac
        printf '%s' "${body}" | python3 -c '
import sys, json
for key in json.load(sys.stdin)["data"]["keys"]:
    label = key.rstrip("/")
    print(label + " (revoked)" if label.endswith(".revoked") else label)'
        return 0
    fi
    local file
    file=$(replication_token_file)
    [ -f "${file}" ] || { echo "(no replication token file)" >&2; return 0; }
    awk 'NF && $1 !~ /^#/ { print (NF >= 2 ? $2 : "shared") }' "${file}"
}

ensure_replication_follower_tokens() {
    local followers=${APPMESH_AUTH_REPLICATION_FOLLOWERS:-}
    [ -n "${followers}" ] || return 0
    local label dir
    dir="$(dirname "$(replication_token_file)")"
    mkdir -p "${dir}"
    followers=${followers//,/ }
    printf '%s\n' "${followers}" | tr -s ' \t' '\n' | while IFS= read -r label; do
        [ -n "${label}" ] || continue
        validate_replication_label "${label}" || exit 1
        if replication_vault_addr >/dev/null; then
            ensure_replication_vault_token "${label}" "${dir}" || exit 1
        else
            ensure_replication_file_token "${label}" "${dir}" || exit 1
        fi
    done
}

ensure_replication_file_token() {
    local label=$1 dir=$2 token
    [ -f "${dir}/${label}.token" ] && return 0
    token=$(openssl rand -hex 32) || { echo "Could not generate a replication token" >&2; return 1; }
    printf '%s %s\n' "${token}" "${label}" >> "$(replication_token_file)"
    printf '%s\n' "${token}" > "${dir}/${label}.token"
    chmod 600 "$(replication_token_file)" "${dir}/${label}.token"
    echo "Issued the replication token for follower <${label}>" >&2
}

ensure_replication_vault_token() {
    local label=$1 dir=$2 token payload policy role role_id secret_id
    if vault_api GET "/v1/$(replication_vault_kv_path)/${label}.revoked" >/dev/null 2>&1; then
        echo "Skipping follower <${label}>: revoked (tombstone at $(replication_vault_kv_path)/${label}.revoked)" >&2
        return 0
    fi
    if ! vault_api GET "/v1/$(replication_vault_kv_path)/${label}" >/dev/null 2>&1; then
        token=$(openssl rand -hex 32) || return 1
        payload=$(python3 -c 'import json,sys;print(json.dumps({"data":{"token":sys.argv[1]}}))' "${token}") || return 1
        vault_api PUT "/v1/$(replication_vault_kv_path)/${label}" "${payload}" >/dev/null || return 1
        echo "Issued the Vault replication token for follower <${label}>" >&2
    fi
    # The policy is rewritten on every bootstrap (a delivered credential does
    # not stop the rewrite: that is exactly how a follower provisioned before
    # the PKI source gains its pki/issue path). A policy upsert invalidates
    # nothing; the KV path follows APPMESH_REPLICATION_VAULT_KV_PATH like
    # every other reader. The role is created once and never replaced: a PUT
    # would mint a new role_id and silently invalidate every delivered
    # credential. Changing a role is an explicit operator action.
    policy=$(
        python3 - "${label}" "$(ssl_vault_pki_role)" "$(replication_vault_kv_path)" <<'PY'
import json, sys
label, role, kv = sys.argv[1], sys.argv[2], sys.argv[3]
rules = (
    f'path "{kv}/{label}" {{ capabilities = ["read"] }}\n'
    f'path "pki/issue/{role}" {{ capabilities = ["create", "update"] }}'
)
print(json.dumps({"policy": rules}))
PY
    ) || return 1
    vault_api PUT "/v1/sys/policies/acl/appmesh-follower-${label}" "${policy}" >/dev/null || return 1
    if ! vault_api GET "/v1/auth/approle/role/appmesh-follower-${label}/role-id" >/dev/null 2>&1; then
        # Every pull mints a fresh token through this role, so the tokens stay
        # use-bounded and short-lived: a login per pull cycle would otherwise
        # accumulate month-long tokens in the token table (a pull needs at
        # most three calls: its KV read and two PKI issues).
        role=$(python3 - "${label}" <<'PY'
import json, sys
print(json.dumps({"token_policies": ["appmesh-follower-" + sys.argv[1]], "token_ttl": "1h", "token_num_uses": 10}))
PY
        ) || return 1
        vault_api PUT "/v1/auth/approle/role/appmesh-follower-${label}" "${role}" >/dev/null || return 1
    fi
    # A delivered credential is final: re-issuing would rewrite the AppRole
    # (PUT replaces the role and invalidates every delivered secret_id) while
    # the follower keeps the old file. Rotate explicitly instead.
    [ -f "${dir}/${label}.vault-token" ] && return 0
    # Field order in Vault's JSON is not contractual (secret_id_accessor
    # sorts before secret_id); parse it properly instead of positional awk.
    role_id=$(vault_api GET "/v1/auth/approle/role/appmesh-follower-${label}/role-id" |
        python3 -c 'import sys,json;print(json.load(sys.stdin)["data"]["role_id"])') || return 1
    secret_id=$(vault_api POST "/v1/auth/approle/role/appmesh-follower-${label}/secret-id" '{}' |
        python3 -c 'import sys,json;print(json.load(sys.stdin)["data"]["secret_id"])') || return 1
    printf '%s\n%s\n' "${role_id}" "${secret_id}" > "${dir}/${label}.vault-token"
    chmod 600 "${dir}/${label}.vault-token"
    echo "Issued the AppRole Vault access for follower <${label}>" >&2
}


ssl_vault_addr() {
    [ "${APPMESH_SSL_SOURCE:-file}" = "vault" ] || return 1
    echo "${APPMESH_SSL_VAULT_ADDR:-${APPMESH_AUTH_REPLICATION_TOKEN_VAULT_ADDR:-}}"
}

ssl_vault_token_file() {
    echo "${APPMESH_SSL_VAULT_TOKEN_FILE:-${APPMESH_AUTH_REPLICATION_TOKEN_VAULT_TOKEN_FILE:-}}"
}

ssl_vault_pki_role() {
    echo "${APPMESH_SSL_VAULT_PKI_ROLE:-appmesh-node}"
}

vault_tls_api() {
    vault_curl "$@"
}

vault_tls_token() {
    local addr=$1 file token secret_id payload
    file=$(ssl_vault_token_file)
    [ -n "${file}" ] && [ -f "${file}" ] || {
        echo "The Vault token file for TLS is unavailable: ${file:-unset}" >&2
        return 1
    }
    token=$(sed -n '1p' "${file}")
    secret_id=$(sed -n '2p' "${file}")
    if [ -n "$(printf '%s' "${secret_id}" | tr -d '[:space:]')" ]; then
        payload=$(printf '%s\n%s\n' "${token}" "${secret_id}" |
            python3 -c 'import json,sys;print(json.dumps(dict(zip(("role_id", "secret_id"), sys.stdin.read().splitlines()))))') || return 1
        token=$(vault_tls_api "${addr}" "" POST /v1/auth/approle/login "${payload}" |
            python3 -c 'import sys,json;print(json.load(sys.stdin)["auth"]["client_token"])') || return 1
    fi
    [ -n "${token}" ] || { echo "The Vault credential for TLS is empty" >&2; return 1; }
    printf '%s' "${token}"
}

tls_trusts_vault_ca() {
    local ca_file=$1 leaf
    for leaf in ca.pem server.pem server-key.pem client.pem client-key.pem; do
        [ -f "${AUTH_TLS_DIR}/${leaf}" ] || return 1
    done
    cmp -s "${ca_file}" "${AUTH_TLS_DIR}/ca.pem" || return 1
    openssl verify -CAfile "${ca_file}" \
        "${AUTH_TLS_DIR}/server.pem" "${AUTH_TLS_DIR}/client.pem" >/dev/null 2>&1
}

issue_vault_certificate() {
    # POST pki/issue/<role> for one leaf; prints the Vault response. Empty SAN
    # lists are omitted rather than sent as empty strings; the API takes DNS
    # names as alt_names and addresses as ip_sans (unknown fields are ignored
    # silently, so a wrong name means a silently missing SAN).
    local addr=$1 token=$2 role=$3 common_name=$4 dns=$5 ips=$6 payload
    payload=$(python3 -c '
import json, sys
payload = {"common_name": sys.argv[1]}
if sys.argv[2]:
    payload["alt_names"] = sys.argv[2]
if sys.argv[3]:
    payload["ip_sans"] = sys.argv[3]
print(json.dumps(payload))' "${common_name}" "${dns}" "${ips}") || return 1
    vault_tls_api "${addr}" "${token}" POST "/v1/pki/issue/${role}" "${payload}"
}

write_vault_leaf() {
    local cert_path=$1 key_path=$2
    python3 -c '
import json, os, sys
data = json.load(sys.stdin)["data"]
for path, field, mode in ((sys.argv[1], "certificate", 0o644), (sys.argv[2], "private_key", 0o600)):
    temporary = path + ".tmp"
    with open(temporary, "w") as handle:
        handle.write(data[field])
    os.chmod(temporary, mode)
    os.replace(temporary, path)
' "${cert_path}" "${key_path}"
}

provision_tls_vault() {
    local force=${1:-0}
    local addr role token temporary sans san_dns san_ip common_name response server_response leaf
    addr=$(ssl_vault_addr) || return 1
    [ -n "${addr}" ] || { echo "The Vault address for TLS is unset" >&2; return 1; }
    role=$(ssl_vault_pki_role)
    token=$(vault_tls_token "${addr}") || return 1

    [ ! -L "${AUTH_TLS_DIR}" ] || { echo "refusing symbolic-link TLS directory: ${AUTH_TLS_DIR}" >&2; return 1; }
    install -d -m 700 "${AUTH_TLS_DIR}"
    for leaf in ca.pem server.pem server-key.pem client.pem client-key.pem; do
        [ ! -L "${AUTH_TLS_DIR}/${leaf}" ] || {
            echo "refusing symbolic-link TLS material: ${AUTH_TLS_DIR}/${leaf}" >&2
            return 1
        }
    done
    temporary="${AUTH_TLS_DIR}/.vault-ca.$$"
    rm -f "${temporary}"

    vault_tls_api "${addr}" "" GET /v1/pki/cert/ca |
        python3 -c 'import sys,json;print(json.load(sys.stdin)["data"]["certificate"])' \
        >"${temporary}" || { rm -f "${temporary}"; return 1; }
    if [ "${force}" -eq 0 ] && tls_trusts_vault_ca "${temporary}"; then
        rm -f "${temporary}"
        rm -f "${AUTH_TLS_DIR}/ca-key.pem"
        return 0
    fi

    # Same name coverage as the self-signed generator: hostname, FQDN, local
    # addresses and the APPMESH_SSL_EXTRA_SAN peers, split the way the Vault
    # API wants them (alt_names takes DNS names, ip_names takes addresses).
    [ -x "${APPMESH_ROOT}/ssl/generate_ssl_cert.sh" ] || {
        echo "The SAN listing tool is unavailable: ${APPMESH_ROOT}/ssl/generate_ssl_cert.sh" >&2
        rm -f "${temporary}"
        return 1
    }
    sans=$("${APPMESH_ROOT}/ssl/generate_ssl_cert.sh" --san-list) || { rm -f "${temporary}"; return 1; }
    san_dns=$(printf '%s\n' "${sans}" | sed -n '1p')
    san_ip=$(printf '%s\n' "${sans}" | sed -n '2p')
    common_name=$(hostname 2>/dev/null) || common_name=""
    [ -n "${common_name}" ] && [ "${#common_name}" -le 64 ] || common_name="AppMesh-Server"
    # Vault PKI rejects underscore hostnames as common_name once the issuing
    # role enforces hostnames; the hyphenated form is the same node under
    # the alias the overlay already dials.
    common_name=${common_name//_/-}

    response=$(issue_vault_certificate "${addr}" "${token}" "${role}" \
        "${common_name}" "${san_dns}" "${san_ip}") || { rm -f "${temporary}"; return 1; }
    server_response=${response}
    response=$(issue_vault_certificate "${addr}" "${token}" "${role}" \
        "appmesh-client" "${san_dns}" "${san_ip}") || { rm -f "${temporary}"; return 1; }
    if [ -f "${AUTH_TLS_DIR}/ca.pem" ]; then
        cat "${temporary}" >"${AUTH_TLS_DIR}/ca.pem" || { rm -f "${temporary}"; return 1; }
        rm -f "${temporary}"
    else
        chmod 644 "${temporary}"
        mv -f "${temporary}" "${AUTH_TLS_DIR}/ca.pem" || return 1
    fi
    printf '%s' "${server_response}" | write_vault_leaf "${AUTH_TLS_DIR}/server.pem" "${AUTH_TLS_DIR}/server-key.pem" || return 1
    printf '%s' "${response}" | write_vault_leaf "${AUTH_TLS_DIR}/client.pem" "${AUTH_TLS_DIR}/client-key.pem" || return 1
    rm -f "${AUTH_TLS_DIR}/ca-key.pem"
    echo "Issued the TLS certificates for <${common_name}> from the Vault PKI" >&2
}

ensure_tls_material() {
    ssl_vault_addr >/dev/null || return 0
    provision_tls_vault 0
}

wait_vault_ready() {
    replication_vault_addr >/dev/null || ssl_vault_addr >/dev/null || return 0
    local delay=1
    until vault_credential_ready; do
        echo "Vault is not ready yet; retrying in ${delay}s" >&2
        sleep "${delay}"
        delay=$(( delay < 30 ? delay * 2 : 30 ))
    done
}

vault_credential_ready() {
    local addr token
    if is_auth_owner && replication_vault_addr >/dev/null; then
        vault_api GET /v1/auth/token/lookup-self >/dev/null 2>&1 || return 1
    fi
    if ssl_vault_addr >/dev/null; then
        addr=$(ssl_vault_addr)
        [ -n "${addr}" ] || return 0
        token=$(vault_tls_token "${addr}" 2>/dev/null) || return 1
        vault_tls_api "${addr}" "${token}" GET /v1/pki/cert/ca >/dev/null 2>&1 || return 1
    fi
    return 0
}

if [[ "${BASH_SOURCE[0]}" != "$0" ]]; then
    return 0
fi

action=${1:-}
case "${action}" in
    bootstrap)
        wait_vault_ready
        ensure_tls_material
        if is_builtin_auth && is_auth_owner; then
            bootstrap_owner
            prepare_dex_config
            echo "App Mesh authentication state initialized" >&2
        fi
        ;;
    service|dex)
        if ! is_builtin_auth || ! is_auth_owner; then
            hold_system_app
        fi
        bootstrap_owner
        prepare_dex_config
        export DEX_CLIENT_CREDENTIAL_GRANT_ENABLED_BY_DEFAULT=true
        exec "${APPMESH_ROOT}/bin/dex" serve "${DEX_RUNTIME_CONFIG}"
        ;;
    service-health|dex-health)
        if ! is_builtin_auth || ! is_auth_owner; then
            exit 0
        fi
        telemetry_listen=${APPMESH_AUTH_TELEMETRY_LISTEN:-$(config_value telemetry_listen 127.0.0.1:6066)}
        exec curl --fail --silent --show-error --max-time 2 "http://${telemetry_listen}/healthz"
        ;;
    automation-token)
        request_automation_token
        ;;
    service-client-token)
        request_service_client_token "${2:-}"
        ;;
    service-client-secret)
        is_builtin_auth || { echo "Service client credentials are unavailable in external authentication mode" >&2; exit 1; }
        is_auth_owner || { echo "Service client credentials are managed only on the authentication owner" >&2; exit 1; }
        client_file=$(service_client_file_for_id "${2:-}") || {
            echo "usage: appmesh-auth.sh service-client-secret {appmesh-automation|appmesh-container-agent|appmesh-digital-human}" >&2
            exit 2
        }
        validate_service_client "${client_file}" "${2}" "${2#appmesh-}" || exit 1
        cat "${client_file}"
        ;;
    access-token)
        is_builtin_auth || { echo "Access tokens are unavailable in external authentication mode" >&2; exit 1; }
        is_auth_owner || { echo "Access tokens are managed only on the authentication owner" >&2; exit 1; }
        case "${2:-}" in
            issue)
                if (( $# > 5 )); then
                    echo "usage: appmesh-auth.sh access-token issue <principal> <duration> [label]" >&2
                    exit 2
                fi
                issue_access_token "${3:-}" "${4:-}" "${5:-}"
                ;;
            list)
                if (( $# != 2 )); then
                    echo "usage: appmesh-auth.sh access-token list" >&2
                    exit 2
                fi
                list_access_tokens
                ;;
            revoke)
                if (( $# > 3 )); then
                    echo "usage: appmesh-auth.sh access-token revoke <token-id>" >&2
                    exit 2
                fi
                revoke_access_token "${3:-}"
                ;;
            replace)
                if (( $# > 5 )); then
                    echo "usage: appmesh-auth.sh access-token replace <token-id> <duration> [label]" >&2
                    exit 2
                fi
                replace_access_token "${3:-}" "${4:-}" "${5:-}"
                ;;
            *)
                echo "usage: appmesh-auth.sh access-token {issue <principal> <duration> [label]|list|revoke <token-id>|replace <token-id> <duration> [label]}" >&2
                exit 2
                ;;
        esac
        ;;
    print-initial-password)
        is_builtin_auth || { echo "The initial password is unavailable in external authentication mode" >&2; exit 1; }
        is_auth_owner || { echo "The initial password is managed only on the authentication owner" >&2; exit 1; }
        print_initial_password
        ;;
    rotate-initial-password)
        is_builtin_auth || { echo "The initial password is unavailable in external authentication mode" >&2; exit 1; }
        is_auth_owner || { echo "The initial password is managed only on the authentication owner" >&2; exit 1; }
        rotate_initial_credentials
        ;;
    set-initial-password)
        is_builtin_auth || { echo "The initial password is unavailable in external authentication mode" >&2; exit 1; }
        is_auth_owner || { echo "The initial password is managed only on the authentication owner" >&2; exit 1; }
        set_initial_password
        ;;
    forget-initial-password)
        is_builtin_auth || { echo "The initial password is unavailable in external authentication mode" >&2; exit 1; }
        is_auth_owner || { echo "The initial password is managed only on the authentication owner" >&2; exit 1; }
        forget_initial_password
        ;;
    admin-ui)
        if ! is_builtin_auth || ! is_auth_owner || admin_ui_disabled; then
            hold_system_app
        fi
        admin_ui
        ;;
    admin-ui-health)
        if ! is_builtin_auth || ! is_auth_owner || admin_ui_disabled; then
            exit 0
        fi
        admin_ui_health
        ;;
    add-user)
        is_builtin_auth || { echo "The user management API is unavailable in external authentication mode" >&2; exit 1; }
        is_auth_owner || { echo "Users are managed only on the authentication owner" >&2; exit 1; }
        add_user "${2:-}" "${3:-}"
        ;;
    replication-token)
        is_auth_owner || { echo "Replication tokens are managed only on the authentication owner" >&2; exit 1; }
        issue_replication_token "${2:-}"
        ;;
    replication-token-revoke)
        is_auth_owner || { echo "Replication tokens are managed only on the authentication owner" >&2; exit 1; }
        revoke_replication_token "${2:-}"
        ;;
    replication-token-restore)
        is_auth_owner || { echo "Replication tokens are managed only on the authentication owner" >&2; exit 1; }
        restore_replication_token "${2:-}"
        ;;
    replication-token-list)
        is_auth_owner || { echo "Replication tokens are managed only on the authentication owner" >&2; exit 1; }
        list_replication_tokens
        ;;
    tls-renew)
        ssl_vault_addr >/dev/null || {
            echo "TLS renewal requires the Vault PKI source (APPMESH_SSL_SOURCE=vault)" >&2
            exit 1
        }
        provision_tls_vault 1
        echo "TLS certificates re-issued; restart the daemon to serve them" >&2
        ;;
    delete-user)
        is_builtin_auth || { echo "The user management API is unavailable in external authentication mode" >&2; exit 1; }
        is_auth_owner || { echo "Users are managed only on the authentication owner" >&2; exit 1; }
        delete_user "${2:-}"
        ;;
    *)
        echo "usage: appmesh-auth.sh {bootstrap|service|service-health|admin-ui|admin-ui-health|automation-token|service-client-token|service-client-secret|access-token|print-initial-password|rotate-initial-password|set-initial-password|forget-initial-password|add-user|delete-user|replication-token|replication-token-revoke|replication-token-restore|replication-token-list|tls-renew}" >&2
        echo "  access-token issue <principal> <duration> [label]  issue a bearer token (e.g. 30m, 12h, 30d, 1mo); prints the token once" >&2
        echo "  access-token list                                  list issued tokens without secrets" >&2
        echo "  access-token revoke <token-id>                     revoke a token immediately" >&2
        echo "  access-token replace <token-id> <duration> [label] revoke one token and issue its replacement" >&2
        echo "  service-client-token <client-id>   print a client_credentials access token for a machine client" >&2
        echo "  service-client-secret <client-id>  print the machine client client_id and secret for deployment" >&2
        echo "  replication-token <label>  issue a per-follower replication token (printed once); revoke with replication-token-revoke <label>; undo a Vault revocation with replication-token-restore <label>" >&2
        echo "  tls-renew  re-issue this node's TLS certificates from the Vault PKI, then restart the daemon to serve them" >&2
        exit 2
        ;;
esac
