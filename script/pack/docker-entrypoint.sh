#!/usr/bin/env bash
################################################################################
# Docker-only initialization; native services execute bin/appmesh directly.
################################################################################

set -eu
umask 077

readonly PROG_HOME="$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}" 2>/dev/null || echo "${BASH_SOURCE[0]}")")/.." && pwd -P)"
readonly PROGRAM="${PROG_HOME}/bin/appmesh"
readonly WORK_DIR="${APPMESH_WORK_DIR:-${PROG_HOME}/work}"
export APPMESH_HOME="${PROG_HOME}"
export APPMESH_WORK_DIR="${WORK_DIR}"
# Legacy daemon resolves the packaged relative ssl/ paths against PROG_HOME,
# so certificates must stay there (not work/ssl like the two-root build).
readonly TLS_DIR="${PROG_HOME}/ssl"
readonly TLS_GENERATOR="${PROG_HOME}/ssl/generate_ssl_cert.sh"
readonly AUTH_LAUNCHER="${PROG_HOME}/script/appmesh-auth.sh"
readonly WORKFLOW_TEMPLATE="${PROG_HOME}/config/templates/workflow.yaml"
# Legacy daemon loads Apps from getHomeDir()/work only, so the definition
# must land there even when APPMESH_WORK_DIR points elsewhere.
readonly WORKFLOW_APP="${PROG_HOME}/work/apps/workflow.yaml"

log() {
    printf '[docker-entrypoint] %s\n' "$*" >&2
}

die() {
    log "$*"
    exit 1
}

ensure_private_directory() {
    local directory="$1"
    [ ! -L "$directory" ] || die "Refusing symbolic-link runtime directory: $directory"
    mkdir -p "$directory"
    [ -d "$directory" ] || die "Runtime path is not a directory: $directory"
    chmod 700 "$directory"
}

publish_default_workflow() {
    ensure_private_directory "$(dirname "$WORKFLOW_APP")"
    [ -f "$WORKFLOW_TEMPLATE" ] || die "Workflow template is unavailable: $WORKFLOW_TEMPLATE"
    [ ! -L "$WORKFLOW_APP" ] || die "Refusing symbolic-link Workflow definition: $WORKFLOW_APP"
    if [ -e "$WORKFLOW_APP" ]; then
        [ -f "$WORKFLOW_APP" ] || die "Workflow definition is not a regular file: $WORKFLOW_APP"
        return
    fi

    local temporary
    temporary=$(mktemp "$(dirname "$WORKFLOW_APP")/.workflow.XXXXXX") || die "Cannot create Workflow definition"
    install -m 600 "$WORKFLOW_TEMPLATE" "$temporary"
    if ! ln "$temporary" "$WORKFLOW_APP" 2>/dev/null; then
        [ ! -L "$WORKFLOW_APP" ] && [ -f "$WORKFLOW_APP" ] || {
            rm -f "$temporary"
            die "Cannot publish Workflow definition"
        }
    fi
    rm -f "$temporary"
}

# True when the daemon listens in plaintext. Mirrors the daemon: the
# APPMESH_REST_SSL_SSLEnabled override wins (numeric > 0 or exactly "true"
# enables), else work/config/config.yaml shadows config/config.yaml and a bare
# `SSLEnabled: false` decides; absent key = TLS. Quoted values the daemon
# rejects at startup assume TLS with a warning.
tls_disabled() {
    if [ -n "${APPMESH_REST_SSL_SSLEnabled+x}" ]; then
        local value="${APPMESH_REST_SSL_SSLEnabled}"
        if [[ "${value}" =~ ^[+-]?[0-9]+$ ]]; then
            # std::stoi(envValue) > 0 enables: negative or all-zero digits disable.
            [[ "${value}" == -* || "${value}" != *[1-9]* ]]
            return
        fi
        [ "${value}" != "true" ]
        return
    fi
    local config="${WORK_DIR}/config/config.yaml"
    [ -f "${config}" ] || config="${PROG_HOME}/config/config.yaml"
    [ -f "${config}" ] || return 1
    if grep -Eq "^[[:space:]]*SSLEnabled:[[:space:]]*[\"']" "${config}"; then
        log "WARN: SSLEnabled in ${config} is a quoted string the daemon rejects at startup; assuming TLS"
        return 1
    fi
    grep -Eq "^[[:space:]]*SSLEnabled:[[:space:]]+false[[:space:]]*(#.*)?$" "${config}"
}

prepare_tls() {
    # Plaintext (TLS-at-gateway) deployments ignore certificate material
    # entirely: nothing is required and nothing is generated.
    if tls_disabled; then
        log "SSL is disabled (SSLEnabled=false): skipping TLS material preparation"
        return 0
    fi
    ensure_private_directory "$TLS_DIR"
    local existing=0
    local path

    if [ "${APPMESH_SSL_SOURCE:-file}" = "vault" ]; then
        # The Vault PKI bootstrap (already run) issued the five daemon-consumed
        # files. The CA private key stays in Vault: there is no ca-key.pem and
        # nothing to generate locally.
        for path in \
            "$TLS_DIR/ca.pem" "$TLS_DIR/server.pem" "$TLS_DIR/server-key.pem" \
            "$TLS_DIR/client.pem" "$TLS_DIR/client-key.pem"; do
            [ ! -L "$path" ] || die "Refusing symbolic-link TLS material: $path"
            [ -f "$path" ] || die "TLS state is incomplete: $path was not issued by the Vault PKI bootstrap"
        done
        chmod 644 "$TLS_DIR/ca.pem" "$TLS_DIR/server.pem" "$TLS_DIR/client.pem"
        chmod 600 "$TLS_DIR/server-key.pem" "$TLS_DIR/client-key.pem"
        return
    fi

    for path in \
        "$TLS_DIR/ca.pem" "$TLS_DIR/ca-key.pem" \
        "$TLS_DIR/server.pem" "$TLS_DIR/server-key.pem" \
        "$TLS_DIR/client.pem" "$TLS_DIR/client-key.pem"; do
        [ ! -L "$path" ] || die "Refusing symbolic-link TLS material: $path"
        if [ -e "$path" ]; then
            [ -f "$path" ] || die "TLS material is not a regular file: $path"
            existing=$((existing + 1))
        fi
    done

    if [ "$existing" -eq 0 ]; then
        [ -x "$TLS_GENERATOR" ] || die "TLS generator is unavailable: $TLS_GENERATOR"
        APPMESH_SSL_OUTPUT_DIR="$TLS_DIR" "$TLS_GENERATOR"
    elif [ "$existing" -ne 6 ]; then
        die "TLS state is incomplete; restore all six files or an empty ssl directory"
    fi

    chmod 600 "$TLS_DIR/ca-key.pem" "$TLS_DIR/server-key.pem" "$TLS_DIR/client-key.pem"
    chmod 644 "$TLS_DIR/ca.pem" "$TLS_DIR/server.pem" "$TLS_DIR/client.pem"
}

seed_admin_password() {
    # Declarative first-boot password: the operator mounts a secret file and
    # points APPMESH_ADMIN_PASSWORD_FILE at it. The password never travels in
    # an environment variable value, which would leak through docker inspect.
    # Applied only before the first bootstrap creates the credential, so later
    # set-initial-password/rotate changes survive container restarts.
    local password_file="${APPMESH_ADMIN_PASSWORD_FILE:-}"
    [ -n "$password_file" ] || return 0
    local credentials="${WORK_DIR}/auth/secrets/initial-admin-credentials"
    if [ -e "$credentials" ]; then
        log "Administrator credential already exists; ignoring APPMESH_ADMIN_PASSWORD_FILE"
        return 0
    fi
    [ ! -L "$password_file" ] && [ -f "$password_file" ] ||
        die "APPMESH_ADMIN_PASSWORD_FILE is not a regular file: $password_file"
    log "Seeding the initial administrator password from $password_file"
    "$AUTH_LAUNCHER" set-initial-password <"$password_file" ||
        die "Failed to seed the initial administrator password"
}

initialize_runtime() {
    case "${APPMESH_AUTH_MODE:-builtin}" in
        builtin|external) ;;
        *) die "APPMESH_AUTH_MODE must be builtin or external" ;;
    esac
    export APPMESH_AUTH_MODE="${APPMESH_AUTH_MODE:-builtin}"
    ensure_private_directory "$WORK_DIR"
    [ -x "$AUTH_LAUNCHER" ] || die "Authentication bootstrap is unavailable"
    if [ "${APPMESH_AUTH_MODE}" = "builtin" ]; then
        seed_admin_password
    fi
    "$AUTH_LAUNCHER" bootstrap || die "Authentication bootstrap failed"
    configure_admin_ui
    publish_default_workflow
    prepare_tls
}

# The administration UI is a bundled System App. Switching its definition to
# disabled is a hard gate: the daemon will not start it, and the application
# API refuses to re-enable system Apps, so no remote caller can turn it back on.
configure_admin_ui() {
    local definition="${PROG_HOME}/apps/dexuser.yaml"
    local flag="${APPMESH_AUTH_ADMIN_UI:-}"
    [ -n "$flag" ] || return 0
    [ -f "$definition" ] || return 0
    case "$flag" in
        on|ON|true|1|enabled)
            sed -i 's/^enabled:.*/enabled: true/' "$definition" ||
                die "Cannot enable the administration UI definition: $definition"
            log "Administration UI enabled (APPMESH_AUTH_ADMIN_UI=$flag)"
            ;;
        off|OFF|false|0|disabled)
            sed -i 's/^enabled:.*/enabled: false/' "$definition" ||
                die "Cannot disable the administration UI definition: $definition"
            log "Administration UI disabled (APPMESH_AUTH_ADMIN_UI=$flag)"
            ;;
        *) die "APPMESH_AUTH_ADMIN_UI must be on or off" ;;
    esac
}

prepare_start_command() {
    [ "$#" -gt 0 ] || return 0

    if [ "$1" = "appm" ]; then
        shift
        [ "$#" -gt 0 ] || die "A command is required after the appm marker"
        exec "$@"
    fi

    local yaml_file="${WORK_DIR}/apps/start_app.yaml"
    mkdir -p "${WORK_DIR}/apps"
    {
        printf '%s\n' "name: start_app"
        printf '%s\n' "owner_principal_id: system:appmesh"
        # OTHER_DENY (10): the container operator's startup command is a system
        # definition; other principals must not view or mutate it. The system
        # owner retains full control.
        printf '%s\n' "permission: 10"
        printf '%s\n' "command: |"
        printf '  %s\n' "$*"
    } >"$yaml_file"
    chmod 600 "$yaml_file"
    log "Registered the startup command in $yaml_file"
}

cd "$PROG_HOME" || die "Cannot enter App Mesh home: $PROG_HOME"
initialize_runtime
prepare_start_command "$@"

log "Starting App Mesh as $(id -u):$(id -g)"
exec "$PROGRAM"
