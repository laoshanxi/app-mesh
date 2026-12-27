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
# Prefer WORK_DIR/ssl; fall back to PROG_HOME/ssl only when legacy certs exist there.
if [ ! -f "${WORK_DIR}/ssl/server.pem" ] && [ -f "${PROG_HOME}/ssl/server.pem" ]; then
    readonly TLS_DIR="${PROG_HOME}/ssl"
else
    readonly TLS_DIR="${WORK_DIR}/ssl"
fi
readonly TLS_GENERATOR="${PROG_HOME}/ssl/generate_ssl_cert.sh"
readonly AUTH_LAUNCHER="${PROG_HOME}/script/appmesh-auth.sh"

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
        # The CA private key stays in Vault; drop a legacy local copy.
        rm -f "$TLS_DIR/ca-key.pem"
        return
    fi

    for path in \
        "$TLS_DIR/ca.pem" "$TLS_DIR/server.pem" "$TLS_DIR/server-key.pem" \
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
    elif [ "$existing" -ne 5 ]; then
        die "TLS state is incomplete; restore all five files or an empty ssl directory"
    fi

    # The CA private key is not runtime material; drop a legacy copy.
    rm -f "$TLS_DIR/ca-key.pem"
    chmod 600 "$TLS_DIR/server-key.pem" "$TLS_DIR/client-key.pem"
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
    local credentials_existed=0
    if [ -e "${WORK_DIR}/auth/secrets/initial-admin-credentials" ]; then
        credentials_existed=1
    fi
    # The file source self-signs before authentication bootstrap renders the
    # Dex configuration; the Vault source issues TLS during bootstrap, so it
    # validates the material afterwards.
    if [ "${APPMESH_SSL_SOURCE:-file}" != "vault" ]; then
        prepare_tls
    fi
    if [ "${APPMESH_AUTH_MODE}" = "builtin" ]; then
        seed_admin_password
    fi
    "$AUTH_LAUNCHER" bootstrap || die "Authentication bootstrap failed"
    if [ "${APPMESH_AUTH_MODE}" = "builtin" ] && [ "${credentials_existed}" -eq 0 ] &&
        [ -z "${APPMESH_ADMIN_PASSWORD_FILE:-}" ]; then
        log "No administrator password is stored. Run 'docker exec <name> /opt/appmesh/script/appmesh-auth.sh set-initial-password' and restart, or set APPMESH_ADMIN_PASSWORD_FILE on first boot."
    fi
    validate_admin_ui_setting
    if [ "${APPMESH_SSL_SOURCE:-file}" = "vault" ]; then
        prepare_tls
    fi
}

# The administration UI and its Dex gRPC listener are off by default; the auth
# launcher owns the gate, so APPMESH_AUTH_ADMIN_UI=on enables both at start.
# Validate an explicit value so a typo fails at start instead of silently
# leaving the UI off.
validate_admin_ui_setting() {
    local flag="${APPMESH_AUTH_ADMIN_UI:-off}"
    case "$flag" in
        on|ON|true|1|enabled)
            log "Administration UI enabled (APPMESH_AUTH_ADMIN_UI=$flag)"
            ;;
        off|OFF|false|0|disabled)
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
