#!/usr/bin/env bash

################################################################################
# Setup script for App Mesh
# Supports: Linux (systemd, sysvinit) and macOS (launchd)
# Purpose: Register and set up system files for initialization after installation
################################################################################

set -e # Exit on error
# set -u # Exit on undefined variables

# Constants and paths
readonly PROG_HOME="$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}" 2>/dev/null || echo "${BASH_SOURCE[0]}")")/.." && pwd -P)"
if [[ "$(uname)" == "Darwin" ]]; then
    readonly BASH_COMPLETION_DIR="$(brew --prefix 2>/dev/null || echo /opt/homebrew)/etc/bash_completion.d"
else
    # Prefer modern path, fallback to legacy
    if [[ -d /usr/share/bash-completion/completions ]]; then
        readonly BASH_COMPLETION_DIR="/usr/share/bash-completion/completions"
    else
        readonly BASH_COMPLETION_DIR="/etc/bash_completion.d"
    fi
fi
readonly BASH_COMPLETION_PATH="$BASH_COMPLETION_DIR/appm"
readonly APPM_SOFTLINK=/usr/local/bin/appm
readonly INITD_SOFTLINK=/etc/init.d/appmesh
readonly AUTH_LAUNCHER="${PROG_HOME}/script/appmesh-auth.sh"
readonly AUTH_APP_NAMES=(identity dexuser)

# Resolved in init_paths() after argument parsing.
USER_MODE=0
SYSTEMD_FILE=""
LAUNCHD_FILE=""
WORK_DIR=""
ENV_FILE=""
NEXT_STEPS_FILE=""
SECRET_MASTER_KEY_FILE=""

AUTH_ACCESS_URL_EXPLICIT=0
AUTH_ISSUER_EXPLICIT=0
AUTH_BROWSER_ENTRY_EXPLICIT=0
AUTH_TLS_VERIFY_EXPLICIT=0
AUTH_CA_PATH_EXPLICIT=0
AUTH_ROLE_EXPLICIT=0
PREVIOUS_AUTH_MODE=""
if [ "${APPMESH_AUTH_ACCESS_URL+x}" = x ]; then
    AUTH_ACCESS_URL_EXPLICIT=1
fi
if [ "${APPMESH_AUTH_ISSUER+x}" = x ]; then
    AUTH_ISSUER_EXPLICIT=1
fi
if [ "${APPMESH_AUTH_BROWSER_ENTRY+x}" = x ]; then
    AUTH_BROWSER_ENTRY_EXPLICIT=1
fi
if [ "${APPMESH_AUTH_TLS_VERIFY+x}" = x ]; then
    AUTH_TLS_VERIFY_EXPLICIT=1
fi
if [ "${APPMESH_AUTH_CA_PATH+x}" = x ]; then
    AUTH_CA_PATH_EXPLICIT=1
fi
if [ "${APPMESH_AUTH_ROLE+x}" = x ]; then
    AUTH_ROLE_EXPLICIT=1
fi

################################################################################
# Utility Functions
################################################################################

log() { echo "[$(date '+%Y-%m-%d %H:%M:%S')] $*"; }
info() { log "INFO" "$@"; }
warn() { log "WARN" "$@"; }
error() { log "ERROR" "$@"; }
die() { error "$@" && exit 1; }

usage() {
    cat <<'EOF'
Usage: setup.sh [options]

Options (Linux/macOS):
  --user                        Install a user-level service without root privileges
  --auth-mode builtin|external  Select the bundled or external authentication service
  --auth-role standalone|owner|follower
                                Cluster role of the bundled authentication service.
                                owner runs the authentication service; follower joins
                                an owner and runs no local authentication service
  --oidc-issuer URL             Canonical issuer (required for external mode and follower role)
  --oidc-access-url URL         Per-node discovery/JWKS route (defaults to the issuer)
  --oidc-browser-entry URL      Browser entry that fronts the issuer path
                                (defaults to the issuer; required for the follower role)
  --oidc-tls-verify BOOL        Verify the external route certificate: true or false (default: true)
  --oidc-ca-path PATH           Optional CA file or directory for the external route
  --clear-oidc-ca               Remove a previously configured external CA path
  -h, --help                    Show this help

The equivalent non-interactive environment variables are APPMESH_AUTH_MODE,
APPMESH_AUTH_ROLE, APPMESH_AUTH_ISSUER, APPMESH_AUTH_ACCESS_URL,
APPMESH_AUTH_BROWSER_ENTRY, APPMESH_AUTH_TLS_VERIFY, APPMESH_AUTH_CA_PATH, and
APPMESH_WORK_DIR. They also select the settings during package installation,
which runs this script with the administrator environment. This interface never
accepts user or client passwords.
EOF
}

require_option_value() {
    local option="$1"
    local value="${2:-}"
    [ -n "$value" ] || die "Missing value for $option"
}

parse_arguments() {
    while [ "$#" -gt 0 ]; do
        case "$1" in
        --user)
            USER_MODE=1
            shift
            ;;
        --auth-mode)
            require_option_value "$1" "${2:-}"
            export APPMESH_AUTH_MODE="$2"
            shift 2
            ;;
        --auth-mode=*) export APPMESH_AUTH_MODE="${1#*=}"; shift ;;
        --auth-role)
            require_option_value "$1" "${2:-}"
            export APPMESH_AUTH_ROLE="$2"
            AUTH_ROLE_EXPLICIT=1
            shift 2
            ;;
        --auth-role=*) export APPMESH_AUTH_ROLE="${1#*=}"; AUTH_ROLE_EXPLICIT=1; shift ;;
        --oidc-issuer)
            require_option_value "$1" "${2:-}"
            export APPMESH_AUTH_ISSUER="$2"
            AUTH_ISSUER_EXPLICIT=1
            shift 2
            ;;
        --oidc-issuer=*) export APPMESH_AUTH_ISSUER="${1#*=}"; AUTH_ISSUER_EXPLICIT=1; shift ;;
        --oidc-access-url)
            require_option_value "$1" "${2:-}"
            export APPMESH_AUTH_ACCESS_URL="$2"
            AUTH_ACCESS_URL_EXPLICIT=1
            shift 2
            ;;
        --oidc-access-url=*) export APPMESH_AUTH_ACCESS_URL="${1#*=}"; AUTH_ACCESS_URL_EXPLICIT=1; shift ;;
        --oidc-browser-entry)
            require_option_value "$1" "${2:-}"
            export APPMESH_AUTH_BROWSER_ENTRY="$2"
            AUTH_BROWSER_ENTRY_EXPLICIT=1
            shift 2
            ;;
        --oidc-browser-entry=*) export APPMESH_AUTH_BROWSER_ENTRY="${1#*=}"; AUTH_BROWSER_ENTRY_EXPLICIT=1; shift ;;
        --oidc-tls-verify)
            require_option_value "$1" "${2:-}"
            export APPMESH_AUTH_TLS_VERIFY="$2"
            AUTH_TLS_VERIFY_EXPLICIT=1
            shift 2
            ;;
        --oidc-tls-verify=*) export APPMESH_AUTH_TLS_VERIFY="${1#*=}"; AUTH_TLS_VERIFY_EXPLICIT=1; shift ;;
        --oidc-ca-path)
            require_option_value "$1" "${2:-}"
            export APPMESH_AUTH_CA_PATH="$2"
            AUTH_CA_PATH_EXPLICIT=1
            shift 2
            ;;
        --oidc-ca-path=*) export APPMESH_AUTH_CA_PATH="${1#*=}"; AUTH_CA_PATH_EXPLICIT=1; shift ;;
        --clear-oidc-ca)
            export APPMESH_AUTH_CA_PATH=""
            AUTH_CA_PATH_EXPLICIT=1
            shift
            ;;
        -h | --help)
            usage
            exit 0
            ;;
        *) die "Unknown setup option: $1" ;;
        esac
    done
}

get_os_type() {
    case "$(uname)" in
    "Darwin") echo "macos" ;;
    "Linux")
        if [ -f /etc/os-release ]; then
            # shellcheck source=/dev/null
            . /etc/os-release
            echo "$ID"
        elif [ -f /etc/redhat-release ]; then
            echo "rhel"
        elif [ -f /etc/debian_version ]; then
            echo "debian"
        else
            echo "unknown"
        fi
        ;;
    *) echo "unknown" ;;
    esac
}

detect_init_system() {
    case "$(uname)" in
    "Darwin") echo "launchd" ;;
    "Linux")
        if [ "$USER_MODE" -eq 1 ]; then
            if command -v systemctl >/dev/null 2>&1 &&
                { systemctl --user list-units >/dev/null 2>&1 || [ -d /run/systemd/system ]; }; then
                echo "systemd"
            else
                echo "init"
            fi
        elif command -v systemctl >/dev/null 2>&1 && systemctl list-units >/dev/null 2>&1; then
            echo "systemd"
        else
            echo "init"
        fi
        ;;
    *) echo "unknown" ;;
    esac
}

init_paths() {
    if [ "$USER_MODE" -eq 1 ]; then
        SYSTEMD_FILE="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user/appmesh.service"
        LAUNCHD_FILE="${HOME}/Library/LaunchAgents/com.laoshanxi.appmesh.plist"
    else
        SYSTEMD_FILE="/etc/systemd/system/appmesh.service"
        LAUNCHD_FILE="/Library/LaunchDaemons/com.laoshanxi.appmesh.plist"
    fi

    ENV_FILE="${PROG_HOME}/appmesh.default"
    NEXT_STEPS_FILE="${PROG_HOME}/NEXT_STEPS.txt"

    # Restore persisted APPMESH_WORK_DIR on non-fresh reruns when env is unset.
    # User mode relocates the env file into the work tree, so probe both.
    local persisted_work_dir=""
    if [ -z "${APPMESH_WORK_DIR:-}" ] && [ "${APPMESH_FRESH_INSTALL:-}" != "Y" ]; then
        if [ -r "$ENV_FILE" ]; then
            persisted_work_dir=$(read_env_entry APPMESH_WORK_DIR 2>/dev/null || true)
        fi
        if [ -z "$persisted_work_dir" ] && [ -r "${PROG_HOME}/work/appmesh.default" ]; then
            persisted_work_dir=$(ENV_FILE="${PROG_HOME}/work/appmesh.default" read_env_entry APPMESH_WORK_DIR 2>/dev/null || true)
        fi
    fi
    WORK_DIR="${APPMESH_WORK_DIR:-${persisted_work_dir:-${PROG_HOME}/work}}"
    WORK_DIR="${WORK_DIR%/}"
    # A root or top-level work directory turns the fresh-install clean into a filesystem wipe.
    case "$WORK_DIR" in
    "" | "/") die "APPMESH_WORK_DIR must name a dedicated directory, got: '${WORK_DIR}'" ;;
    /usr | /etc | /var | /opt | /home | "$HOME") die "APPMESH_WORK_DIR must not be a system root: '$WORK_DIR'" ;;
    esac

    # Read-only program tree: move user-mode state to the user's data directory.
    if [ "$USER_MODE" -eq 1 ] && [ -z "${APPMESH_WORK_DIR:-}" ] && [ -z "$persisted_work_dir" ] &&
        ! [ -w "$WORK_DIR" ] && { [ -e "$WORK_DIR" ] || ! [ -w "$(dirname "$WORK_DIR")" ]; }; then
        WORK_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/appmesh/work"
        export APPMESH_WORK_DIR="$WORK_DIR"
        info "Program directory is not writable; work directory set to: $WORK_DIR"
    fi

    if [ "$USER_MODE" -eq 1 ] && [ ! -w "$PROG_HOME" ]; then
        ENV_FILE="${WORK_DIR}/appmesh.default"
        NEXT_STEPS_FILE="${WORK_DIR}/NEXT_STEPS.txt"
    fi

    SECRET_MASTER_KEY_FILE="${WORK_DIR}/auth/secrets/secret-master-key"
}

################################################################################
# Path and Environment Setup Functions
################################################################################

escape_sed_replacement() {
    printf '%s' "$1" | sed -e 's/[\\&|]/\\&/g'
}

update_appmesh_paths() {
    local appmesh_dir="$PROG_HOME"
    local input_file_path="$1"

    [ ! -f "$input_file_path" ] && die "Input file '$input_file_path' does not exist."

    local escaped_appmesh_dir
    escaped_appmesh_dir=$(escape_sed_replacement "$appmesh_dir")
    local temp_file
    temp_file=$(mktemp)

    # Replace literal /opt/appmesh prefix in the copied service file.
    sed -e "s|/opt/appmesh|${escaped_appmesh_dir}|g" "$input_file_path" >"$temp_file"

    if ! cmp -s "$input_file_path" "$temp_file"; then
        mv "$temp_file" "$input_file_path"
        info "File '$input_file_path' updated successfully with directory: '$appmesh_dir'."
    else
        rm -f "$temp_file"
    fi
    return 0
}

clean_environment() {
    mkdir -p "${WORK_DIR}"

    # Stop existing service
    info "Stopping existing service if running..."
    if [ "$USER_MODE" -eq 1 ]; then
        if [ "$(uname)" = "Darwin" ]; then
            if [ -f "$LAUNCHD_FILE" ]; then
                launchctl unload -w "$LAUNCHD_FILE" 2>/dev/null || true
                sleep 2
            fi
        elif [ -f "$SYSTEMD_FILE" ]; then
            systemctl --user stop appmesh 2>/dev/null || true
            systemctl --user kill --kill-whom=all --signal=TERM appmesh 2>/dev/null || true
            sleep 2
            systemctl --user kill --kill-whom=all --signal=KILL appmesh 2>/dev/null || true
        fi
    else
        if [ -f "$SYSTEMD_FILE" ]; then
            systemctl stop appmesh 2>/dev/null || true
            # Older installed units used KillMode=process; terminate remaining cgroup members.
            systemctl kill --kill-whom=all --signal=TERM appmesh 2>/dev/null || true
            sleep 2
            systemctl kill --kill-whom=all --signal=KILL appmesh 2>/dev/null || true
        elif [ -f "$INITD_SOFTLINK" ]; then
            service appmesh stop 2>/dev/null || true
            sleep 2
        elif [ -f "$LAUNCHD_FILE" ]; then
            launchctl unload -w "$LAUNCHD_FILE" 2>/dev/null || true
            sleep 2
        fi
    fi

    # Clean work directory for fresh install while preserving authentication state.
    if [ "${APPMESH_FRESH_INSTALL:-}" = "Y" ]; then
        find "${WORK_DIR}" -mindepth 1 -maxdepth 1 ! -name auth -exec rm -rf {} +
        info "Work directory cleaned for fresh installation (authentication state preserved)"
    fi
}

remove_obsolete_auth_app_definition() {
    local obsolete_file="${PROG_HOME}/apps/auth-dex.yaml"

    if [ "$USER_MODE" -eq 1 ] && [ ! -w "${PROG_HOME}/apps" ]; then
        return 0
    fi
    [ -e "$obsolete_file" ] || [ -L "$obsolete_file" ] || return 0
    [ ! -L "$obsolete_file" ] || die "Refusing symbolic-link application definition: $obsolete_file"
    [ -f "$obsolete_file" ] || die "Obsolete application definition is not a regular file: $obsolete_file"
    grep -Eq '^name:[[:space:]]*auth-dex[[:space:]]*$' "$obsolete_file" || \
        die "Refusing to remove an unrecognized application definition: $obsolete_file"
    grep -Eq '^owner_principal_id:[[:space:]]*system:appmesh[[:space:]]*$' "$obsolete_file" || \
        die "Refusing to remove an unrecognized application definition: $obsolete_file"
    grep -Eq '^system:[[:space:]]*true[[:space:]]*$' "$obsolete_file" || \
        die "Refusing to remove an unrecognized application definition: $obsolete_file"

    rm -f -- "$obsolete_file"
    info "Removed an obsolete bundled authentication application definition"
}

# Migrate renamed bundled app definitions in apps/ and WORK_DIR/apps/.
migrate_renamed_bundled_apps() {
    local triple
    local old_name
    local new_name
    local dir
    local old_file
    local new_file

    for triple in "auth-service:auth-service:identity" "pytask:pytask:py-task" \
        "pyrun:pyexec:py-exec" "pyexec:pyexec:py-exec"; do
        old_name="${triple#*:}"
        old_name="${old_name%%:*}"
        new_name="${triple##*:}"
        for dir in "${PROG_HOME}/apps" "${WORK_DIR}/apps"; do
            if [ "$dir" = "${PROG_HOME}/apps" ] && [ "$USER_MODE" -eq 1 ] && [ ! -w "$dir" ]; then
                continue
            fi
            old_file="${dir}/${triple%%:*}.yaml"
            new_file="${dir}/${new_name}.yaml"
            [ -e "$old_file" ] || continue
            [ ! -L "$old_file" ] || die "Refusing symbolic-link application definition: $old_file"
            [ -f "$old_file" ] || die "Renamed application definition is not a regular file: $old_file"
            grep -Eq "^name:[[:space:]]*${old_name}[[:space:]]*$" "$old_file" || \
                die "Refusing to migrate an unrecognized application definition: $old_file"
            grep -Eq '^owner_principal_id:[[:space:]]*system:appmesh[[:space:]]*$' "$old_file" || \
                die "Refusing to migrate an unrecognized application definition: $old_file"
            # Only <auth-service> carried the system flag in its bundled definition.
            if [ "$old_name" = "auth-service" ]; then
                grep -Eq '^system:[[:space:]]*true[[:space:]]*$' "$old_file" || \
                    die "Refusing to migrate an unrecognized application definition: $old_file"
            fi
            if [ -e "$new_file" ]; then
                rm -f -- "$old_file"
                info "Removed the superseded <${old_name}> application definition (${dir})"
            else
                mv -- "$old_file" "$new_file"
                info "Renamed the bundled application <${old_name}> to <${new_name}> (${dir})"
            fi
        done
    done
}

# Prints template roles that the persisted authorization lacks, space separated.
missing_template_roles() {
    local template="${PROG_HOME}/config/authorization.yaml"
    local runtime="${WORK_DIR}/config/authorization.yaml"
    [ -f "$template" ] && [ -f "$runtime" ] || return 0
    comm -23         <(awk '/^  roles:/{r=1;next} /^  [A-Za-z]/{r=0} r&&/^    [A-Za-z0-9_-]+:/{print $1}' "$template" | sort)         <(awk '/^  roles:/{r=1;next} /^  [A-Za-z]/{r=0} r&&/^    [A-Za-z0-9_-]+:/{print $1}' "$runtime" | sort) |
        tr -d ':' | tr '\n' ' '
}

# Prints "role.permission" entries the template grants to a role the persisted
# authorization lacks; an upgraded install otherwise misses new permissions until a 403.
missing_template_permissions() {
    local template="${PROG_HOME}/config/authorization.yaml"
    local runtime="${WORK_DIR}/config/authorization.yaml"
    [ -f "$template" ] && [ -f "$runtime" ] || return 0
    local extract='/^  roles:/{r=1;next} /^  [A-Za-z]/{r=0} r&&/^    [A-Za-z0-9_-]+:/{role=substr($1,1,length($1)-1);next} r&&/^      - /{print role"."substr($2,1,length($2))}'
    comm -23 <(awk "$extract" "$template" | sort) <(awk "$extract" "$runtime" | sort) | tr '\n' ' '
}

# A persisted copy in WORK_DIR/apps shadows the bundled definition at daemon
# startup; refresh system apps so an upgraded definition is not ignored.
refresh_bundled_system_apps() {
    local bundled
    local persisted
    for bundled in "${PROG_HOME}"/apps/*.yaml; do
        [ -f "$bundled" ] || continue
        grep -qE '^system:[[:space:]]*true[[:space:]]*$' "$bundled" || continue
        persisted="${WORK_DIR}/apps/$(basename "$bundled")"
        if [ -f "$persisted" ] && ! cmp -s "$bundled" "$persisted"; then
            cp -- "$bundled" "$persisted"
            info "Refreshed the bundled system application definition: $(basename "$bundled")"
        fi
    done
}

strip_env_quotes() {
    local value="$1"
    if [ "${#value}" -ge 2 ]; then
        case "$value" in
        \"*\" | \'*\') value="${value:1:${#value}-2}" ;;
        esac
    fi
    printf '%s' "$value"
}

# Persist only service/daemon configuration variables; never capture caller CLI
# tokens, API secrets, test flags, or one-shot installer switches like APPMESH_FRESH_INSTALL.
is_persisted_env_var() {
    case "$1" in
    APPMESH_AUTH_ALLOW_HTTP) return 1 ;;
    APPMESH_BaseConfig_* | APPMESH_REST_* | APPMESH_Docker_* | APPMESH_Sandbox_* | APPMESH_Labels_* | \
        APPMESH_OIDC_* | APPMESH_AuthStack_* | \
        APPMESH_AUTH_* | APPMESH_VAULT_* | APPMESH_REPLICATION_* | APPMESH_POSIX_* | \
        APPMESH_SSL_SOURCE | APPMESH_SSL_VAULT_* | \
        APPMESH_DOCKER_Enable | APPMESH_DOCKER_ORPHAN_SWEEP | APPMESH_DOCKER_IMG_PULL_TIMEOUT | \
        APPMESH_SECRET_MASTER_KEY_FILE | APPMESH_WORK_DIR | \
        APPMESH_DAEMON_EXEC_USER | APPMESH_DAEMON_EXEC_USER_GROUP | \
        APPMESH_CORE_DUMP)
        return 0
        ;;
    *) return 1 ;;
    esac
}

write_env_entry() {
    local target="$1"
    local name="$2"
    local value="$3"
    local filtered=""

    case "$name" in
    "" | [0-9]* | *[!a-zA-Z0-9_]*) die "Invalid environment variable name: $name" ;;
    esac
    case "$value" in
    *$'\n'* | *$'\r'*) die "Environment variable $name must not contain newlines" ;;
    esac

    filtered=$(mktemp "${target}.filter.XXXXXX") || die "Failed to create temporary environment file"
    chmod 600 "$filtered"
    if [ -s "$target" ]; then
        # Update in place via ENVIRON so operator comments stay intact and backslashes stay literal.
        APPMESH_ENV_VAL="$value" awk -v key="$name" '
            substr($0, 1, length(key) + 1) == key "=" {
                if (!replaced) {
                    print key "=" ENVIRON["APPMESH_ENV_VAL"]
                    replaced = 1
                }
                next
            }
            { print }
            END {
                if (!replaced) print key "=" ENVIRON["APPMESH_ENV_VAL"]
            }
        ' "$target" >"$filtered"
    else
        printf '%s=%s\n' "$name" "$value" >"$filtered"
    fi
    mv "$filtered" "$target"
}

remove_env_entry() {
    local target="$1"
    local name="$2"
    local filtered=""

    filtered=$(mktemp "${target}.filter.XXXXXX") || die "Failed to create temporary environment file"
    chmod 600 "$filtered"
    if [ -s "$target" ]; then
        awk -v key="$name" 'substr($0, 1, length(key) + 1) != key "=" { print }' "$target" >"$filtered"
    fi
    mv "$filtered" "$target"
}

read_env_entry() {
    local name="$1"
    local value=""
    value=$(awk -v key="$name" '
        {
            sub(/\r$/, "")
            line = $0
            sub(/^[ \t]+/, "", line)
            if (substr(line, 1, length(key) + 1) == key "=") {
                value = substr(line, length(key) + 2)
                found = 1
            }
        }
        END {
            if (found) print value
            else exit 1
        }
    ' "$ENV_FILE") || return 1
    strip_env_quotes "$value"
    printf '\n'
}

validate_oidc_url() {
    local name="$1"
    local value="$2"
    if [[ ! "$value" =~ ^https?://(\[[0-9A-Fa-f:.]+\]|[^/:?\#[:space:]@]+)(:[0-9]+)?(/[^?\#[:space:]]*)?$ ]]; then
        die "$name must be an absolute HTTP(S) URL without credentials, query, fragment, or whitespace"
    fi
}

normalize_tls_verify() {
    case "$1" in
    true | TRUE | True | 1) printf '%s' true ;;
    false | FALSE | False | 0) printf '%s' false ;;
    *) die "APPMESH_AUTH_TLS_VERIFY must be true or false" ;;
    esac
}

# A node that verifies against a remote authentication service must reach the
# advertised browser entry. The check uses the configured TLS posture.
verify_auth_entry_reachable() {
    local url="$1"
    local tls_verify="$2"
    local ca_path="$3"
    command -v curl >/dev/null 2>&1 || {
        error "curl is not available; skipped the authentication entry reachability check: $url"
        return 0
    }
    local curl_args=(--fail --silent --show-error --connect-timeout 5 --max-time 15 --output /dev/null)
    case "$tls_verify" in
    false | FALSE | False | 0) curl_args+=(--insecure) ;;
    esac
    if [ -n "$ca_path" ]; then
        if [ -d "$ca_path" ]; then
            curl_args+=(--capath "$ca_path")
        else
            curl_args+=(--cacert "$ca_path")
        fi
    fi
    curl "${curl_args[@]}" "$url" ||
        die "The authentication entry is not reachable: $url. Check the address and the network, then run setup again."
}

set_auth_app_status() {
    local status="$1"
    local app_name=""
    local bundled_file=""
    local app_file=""
    local app_tmp=""
    local use_work_apps=0

    if [ "$USER_MODE" -eq 1 ] && [ ! -w "${PROG_HOME}" ]; then
        use_work_apps=1
        mkdir -p "${WORK_DIR}/apps"
    fi

    for app_name in "${AUTH_APP_NAMES[@]}"; do
        bundled_file="${PROG_HOME}/apps/${app_name}.yaml"
        if [ "$use_work_apps" -eq 1 ]; then
            app_file="${WORK_DIR}/apps/${app_name}.yaml"
            if [ ! -f "$app_file" ]; then
                [ -f "$bundled_file" ] || die "Bundled authentication App definition not found: $bundled_file"
                cp -- "$bundled_file" "$app_file"
            fi
        else
            app_file="$bundled_file"
        fi
        [ -f "$app_file" ] || die "Bundled authentication App definition not found: $app_file"
        grep -q '^enabled:' "$app_file" || die "Bundled authentication App has no enabled field: $app_file"
        app_tmp=$(mktemp "${app_file}.XXXXXX") || die "Failed to create temporary App definition"
        awk -v status="$status" '/^enabled:/ { print "enabled: " status; next } { print }' "$app_file" >"$app_tmp"
        chmod 644 "$app_tmp"
        mv "$app_tmp" "$app_file"
    done
}

configure_authentication() {
    # The bundled auth runtime and System Apps ship on Linux and macOS. Other
    # platforms retain their existing externally managed issuer setup.
    case "$(uname)" in
    Linux | Darwin) ;;
    *) return 0 ;;
    esac

    local mode=""
    local issuer=""
    local access_url=""
    local browser_entry=""
    local tls_verify=""
    local ca_path=""

    mode=$(read_env_entry APPMESH_AUTH_MODE 2>/dev/null || true)
    mode=${mode:-builtin}
    case "$mode" in
    builtin | external) ;;
    *) die "APPMESH_AUTH_MODE must be builtin or external" ;;
    esac
    write_env_entry "$ENV_FILE" APPMESH_AUTH_MODE "$mode"

    # Cluster role of the bundled authentication service. setup_env_file() has
    # already persisted any explicitly passed or preserved APPMESH_AUTH_ROLE;
    # without a selection the packaged auth-stack.yaml default applies. The
    # package post-install runs this script with the administrator environment,
    # so APPMESH_AUTH_ROLE also selects the role at dpkg/rpm install time.
    local role=""
    role=$(read_env_entry APPMESH_AUTH_ROLE 2>/dev/null || true)
    if [ -n "$role" ]; then
        case "$role" in
        standalone | owner | follower) ;;
        *) die "APPMESH_AUTH_ROLE must be standalone, owner, or follower" ;;
        esac
        if [ "$mode" = "external" ]; then
            if [ "$AUTH_ROLE_EXPLICIT" -eq 1 ]; then
                die "--auth-role requires builtin mode; external mode runs no local authentication service"
            fi
            # A stale role selection from a previous builtin installation is
            # meaningless in external mode; drop it instead of failing upgrade.
            remove_env_entry "$ENV_FILE" APPMESH_AUTH_ROLE
            role=""
            info "Removed the stale authentication role selection for external mode."
        else
            info "Authentication role set to ${role}."
        fi
    fi

    issuer=$(read_env_entry APPMESH_AUTH_ISSUER 2>/dev/null || true)
    access_url=$(read_env_entry APPMESH_AUTH_ACCESS_URL 2>/dev/null || true)
    browser_entry=$(read_env_entry APPMESH_AUTH_BROWSER_ENTRY 2>/dev/null || true)
    tls_verify=$(read_env_entry APPMESH_AUTH_TLS_VERIFY 2>/dev/null || true)
    ca_path=$(read_env_entry APPMESH_AUTH_CA_PATH 2>/dev/null || true)

    if [ "$mode" = "external" ]; then
        if [ "$PREVIOUS_AUTH_MODE" != "external" ] && [ "$AUTH_ISSUER_EXPLICIT" -ne 1 ]; then
            die "Changing to external authentication requires --oidc-issuer or APPMESH_AUTH_ISSUER"
        fi
        # Do not silently carry built-in routing/TLS state into a different
        # issuer deployment. Explicit values in this invocation still win;
        # repeated external-mode setup preserves the established selection.
        if [ "$PREVIOUS_AUTH_MODE" != "external" ]; then
            [ "$AUTH_ACCESS_URL_EXPLICIT" -eq 1 ] || access_url=""
            [ "$AUTH_BROWSER_ENTRY_EXPLICIT" -eq 1 ] || browser_entry=""
            [ "$AUTH_TLS_VERIFY_EXPLICIT" -eq 1 ] || tls_verify=""
            [ "$AUTH_CA_PATH_EXPLICIT" -eq 1 ] || ca_path=""
        fi
        [ -n "$issuer" ] || die "External authentication requires --oidc-issuer or APPMESH_AUTH_ISSUER"
        access_url=${access_url:-$issuer}
        browser_entry=${browser_entry:-$issuer}
        tls_verify=$(normalize_tls_verify "${tls_verify:-true}")
        validate_oidc_url APPMESH_AUTH_ISSUER "$issuer"
        validate_oidc_url APPMESH_AUTH_ACCESS_URL "$access_url"
        validate_oidc_url APPMESH_AUTH_BROWSER_ENTRY "$browser_entry"
        if [ -n "$ca_path" ]; then
            [[ "$ca_path" = /* ]] || die "APPMESH_AUTH_CA_PATH must be an absolute path"
            [ -e "$ca_path" ] || die "APPMESH_AUTH_CA_PATH does not exist: $ca_path"
        fi
        write_env_entry "$ENV_FILE" APPMESH_AUTH_ISSUER "$issuer"
        write_env_entry "$ENV_FILE" APPMESH_AUTH_ACCESS_URL "$access_url"
        write_env_entry "$ENV_FILE" APPMESH_AUTH_BROWSER_ENTRY "$browser_entry"
        write_env_entry "$ENV_FILE" APPMESH_AUTH_TLS_VERIFY "$tls_verify"
        if [ -n "$ca_path" ]; then
            write_env_entry "$ENV_FILE" APPMESH_AUTH_CA_PATH "$ca_path"
        elif [ "$AUTH_CA_PATH_EXPLICIT" -eq 1 ] || [ "$PREVIOUS_AUTH_MODE" != "external" ]; then
            remove_env_entry "$ENV_FILE" APPMESH_AUTH_CA_PATH
        fi
        set_auth_app_status 0
        info "Authentication mode set to external. The bundled authentication service is disabled."
        # The whole configuration is persisted above, so a failed check keeps the
        # selection and a repeated setup re-runs only the check.
        verify_auth_entry_reachable "$browser_entry" "$tls_verify" "$ca_path"
    else
        # Changing from external mode discards external-only routing/TLS state
        # unless this invocation supplies a replacement. The canonical issuer is
        # retained: it may be the public URL of the newly local service behind an
        # ingress.
        if [ "$PREVIOUS_AUTH_MODE" = "external" ]; then
            if [ "$AUTH_ACCESS_URL_EXPLICIT" -eq 0 ]; then
                remove_env_entry "$ENV_FILE" APPMESH_AUTH_ACCESS_URL
                access_url=""
            fi
            if [ "$AUTH_TLS_VERIFY_EXPLICIT" -eq 0 ]; then
                remove_env_entry "$ENV_FILE" APPMESH_AUTH_TLS_VERIFY
                tls_verify=""
            fi
            if [ "$AUTH_CA_PATH_EXPLICIT" -eq 0 ]; then
                remove_env_entry "$ENV_FILE" APPMESH_AUTH_CA_PATH
                ca_path=""
            fi
        elif [ "$AUTH_CA_PATH_EXPLICIT" -eq 1 ] && [ -z "$ca_path" ]; then
            remove_env_entry "$ENV_FILE" APPMESH_AUTH_CA_PATH
        fi
        [ -z "$issuer" ] || validate_oidc_url APPMESH_AUTH_ISSUER "$issuer"
        [ -z "$access_url" ] || validate_oidc_url APPMESH_AUTH_ACCESS_URL "$access_url"
        [ -z "$browser_entry" ] || validate_oidc_url APPMESH_AUTH_BROWSER_ENTRY "$browser_entry"
        [ -z "$tls_verify" ] || normalize_tls_verify "$tls_verify" >/dev/null
        if [ "$role" = "follower" ]; then
            # A follower runs no local authentication service. It must carry the
            # owner's canonical issuer and a route to it; without an explicit
            # access route the owner issuer itself is the route.
            [ -n "$issuer" ] || die "Follower role requires --oidc-issuer or APPMESH_AUTH_ISSUER of the authentication owner"
            # The owner issuer is an internal route that a browser cannot reach;
            # only the owner's browser entry fronts the issuer path.
            [ -n "$browser_entry" ] || die "Follower role requires --oidc-browser-entry or APPMESH_AUTH_BROWSER_ENTRY of the authentication owner"
            access_url=${access_url:-$issuer}
            write_env_entry "$ENV_FILE" APPMESH_AUTH_ACCESS_URL "$access_url"
            write_env_entry "$ENV_FILE" APPMESH_AUTH_BROWSER_ENTRY "$browser_entry"
            verify_auth_entry_reachable "$browser_entry" "${tls_verify:-true}" "$ca_path"
            info "This node joins the authentication owner at ${issuer}."
        fi
        set_auth_app_status 1
        info "Authentication mode set to builtin. The bundled authentication service is enabled."
        # Without the launcher installed, the authentication App self-bootstraps instead.
        if [ -x "$AUTH_LAUNCHER" ]; then
            APPMESH_HOME="$PROG_HOME" \
                APPMESH_WORK_DIR="$WORK_DIR" \
                APPMESH_AUTH_MODE="$mode" \
                APPMESH_AUTH_ROLE="$role" \
                APPMESH_AUTH_ISSUER="${issuer:-http://127.0.0.1:6065/auth}" \
                APPMESH_AUTH_ACCESS_URL="${access_url:-http://127.0.0.1:6065/auth}" \
                APPMESH_AUTH_BROWSER_ENTRY="$browser_entry" \
                APPMESH_AUTH_TLS_VERIFY="${tls_verify:-true}" \
                APPMESH_AUTH_CA_PATH="$ca_path" \
                "$AUTH_LAUNCHER" bootstrap || die "Authentication bootstrap failed"
        fi
    fi
    chmod 600 "$ENV_FILE"
}

setup_env_file() {
    info "Setting up environment file at $ENV_FILE"
    [ -L "$ENV_FILE" ] && die "Refusing symbolic-link environment file: $ENV_FILE"

    local env_tmp=""
    local assignment=""
    local trimmed=""
    local name=""
    local value=""
    local explicit_exec_user=0
    local explicit_exec_group=0
    [ "${APPMESH_DAEMON_EXEC_USER+x}" = x ] && explicit_exec_user=1
    [ "${APPMESH_DAEMON_EXEC_USER_GROUP+x}" = x ] && explicit_exec_group=1
    env_tmp=$(mktemp "${ENV_FILE}.XXXXXX") || die "Failed to create temporary environment file"
    chmod 600 "$env_tmp"

    # Preserve service configuration and operator comments across upgrades.
    if [ "${APPMESH_FRESH_INSTALL:-}" != "Y" ] && [ -f "$ENV_FILE" ]; then
        [ -r "$ENV_FILE" ] || die "Existing environment file is not readable: $ENV_FILE"
        while IFS= read -r assignment || [ -n "$assignment" ]; do
            assignment="${assignment%$'\r'}"
            trimmed="${assignment#"${assignment%%[![:space:]]*}"}"
            case "$trimmed" in
            "" | \#*)
                printf '%s\n' "$assignment" >>"$env_tmp"
                ;;
            *=*)
                name="${trimmed%%=*}"
                value=$(strip_env_quotes "${trimmed#*=}")
                [ "$name" != "APPMESH_SECRET_MASTER_KEY" ] || \
                    die "APPMESH_SECRET_MASTER_KEY is not supported; use the owner-only master-key file"
                if [ "$name" = "APPMESH_FRESH_INSTALL" ]; then
                    continue
                fi
                write_env_entry "$env_tmp" "$name" "$value"
                ;;
            *) die "Invalid environment entry in $ENV_FILE" ;;
            esac
        done <"$ENV_FILE"
    fi

    # Set default UTF-8 locale only when not already configured by the operator.
    if ! grep -Eq '^(LANG|LC_ALL)=' "$env_tmp" 2>/dev/null; then
        local default_locale=""
        if locale -a 2>/dev/null | grep -iEq '^(en_US\.(utf8|UTF-8))$'; then
            default_locale="en_US.UTF-8"
        elif locale -a 2>/dev/null | grep -iEq '^(C\.(utf8|UTF-8))$'; then
            default_locale="C.UTF-8"
        fi
        if [ -n "$default_locale" ]; then
            write_env_entry "$env_tmp" "LANG" "$default_locale"
            write_env_entry "$env_tmp" "LC_ALL" "$default_locale"
            info "Locale set to [$default_locale]"
        else
            warn "No UTF-8 locale available; leaving LANG/LC_ALL unset"
        fi
    fi

    # Current installer values override preserved values (exported names only, immune to multiline values).
    while IFS= read -r name; do
        case "$name" in
        APPMESH_SECRET_MASTER_KEY)
            die "APPMESH_SECRET_MASTER_KEY is not supported; use the owner-only master-key file"
            ;;
        APPMESH_*)
            is_persisted_env_var "$name" || continue
            value="${!name}"
            info "Applying environment variable: $name"
            write_env_entry "$env_tmp" "$name" "$value"
            ;;
        esac
    done < <(compgen -e)

    # Default execution user setup
    if [ -n "${APPMESH_BaseConfig_DefaultExecUser:-}" ] && [ "$APPMESH_BaseConfig_DefaultExecUser" != "root" ]; then
        info "DefaultExecUser set to: $APPMESH_BaseConfig_DefaultExecUser"
    fi

    mv "$env_tmp" "$ENV_FILE"
    # setup_permissions() keeps this root-owned; the service manager reads it.
    chmod 600 "$ENV_FILE"

    # Restore the persisted service identity before regenerating definitions.
    for name in APPMESH_DAEMON_EXEC_USER APPMESH_DAEMON_EXEC_USER_GROUP; do
        if [ "$name" = "APPMESH_DAEMON_EXEC_USER_GROUP" ] && [ "$explicit_exec_user" -eq 1 ] && [ "$explicit_exec_group" -eq 0 ]; then
            # A new explicit user without a group must not inherit the old user's group.
            unset APPMESH_DAEMON_EXEC_USER_GROUP
            remove_env_entry "$ENV_FILE" "$name"
            continue
        fi
        if value=$(read_env_entry "$name"); then
            printf -v "$name" '%s' "$value"
            export "$name"
        fi
    done
}

# Print the OS user that started the privileged installation; root never matches.
detect_install_user() {
    local candidate=""
    local uid=""

    for candidate in "${SUDO_USER:-}" "${DOAS_USER:-}"; do
        if [ -n "$candidate" ] && uid=$(id -u "$candidate" 2>/dev/null) && [ "$uid" != "0" ]; then
            printf '%s' "$candidate"
            return 0
        fi
    done
    for uid in "${SUDO_UID:-}" "${PKEXEC_UID:-}"; do
        if [ -n "$uid" ] && candidate=$(id -nu "$uid" 2>/dev/null) && [ -n "$candidate" ]; then
            uid=$(id -u "$candidate" 2>/dev/null || true)
            if [ -n "$uid" ] && [ "$uid" != "0" ]; then
                printf '%s' "$candidate"
                return 0
            fi
        fi
    done
    case "$(uname)" in
    Darwin)
        candidate=$(stat -f '%Su' /dev/console 2>/dev/null || true)
        ;;
    Linux)
        # Container builds inherit the builder's loginuid; never use it there.
        if [ ! -e /.dockerenv ] && [ ! -e /run/.containerenv ] && [ -r /proc/self/loginuid ]; then
            uid=$(cat /proc/self/loginuid 2>/dev/null || true)
            case "$uid" in
            "" | 0 | 4294967295) candidate="" ;;
            *) candidate=$(id -nu "$uid" 2>/dev/null || true) ;;
            esac
        fi
        ;;
    esac
    case "$candidate" in
    "" | root | loginwindow | _mbsetupuser) return 1 ;;
    esac
    uid=$(id -u "$candidate" 2>/dev/null || true)
    [ -n "$uid" ] && [ "$uid" != "0" ] || return 1
    printf '%s' "$candidate"
}

# Native system installs select the installing user on a fresh install when none was set.
resolve_default_service_user() {
    [ "$USER_MODE" -eq 0 ] || return 0
    [ "${1:-0}" -eq 1 ] || return 0
    [ -z "${APPMESH_DAEMON_EXEC_USER:-}" ] || return 0

    local user=""
    user=$(detect_install_user) || return 0
    local group=""
    group=$(id -gn "$user" 2>/dev/null || true)

    APPMESH_DAEMON_EXEC_USER="$user"
    APPMESH_DAEMON_EXEC_USER_GROUP="${APPMESH_DAEMON_EXEC_USER_GROUP:-$group}"
    export APPMESH_DAEMON_EXEC_USER APPMESH_DAEMON_EXEC_USER_GROUP
    write_env_entry "$ENV_FILE" APPMESH_DAEMON_EXEC_USER "$APPMESH_DAEMON_EXEC_USER"
    if [ -n "$APPMESH_DAEMON_EXEC_USER_GROUP" ]; then
        write_env_entry "$ENV_FILE" APPMESH_DAEMON_EXEC_USER_GROUP "$APPMESH_DAEMON_EXEC_USER_GROUP"
    fi
    chmod 600 "$ENV_FILE"
    info "Service user set to the installing user: ${APPMESH_DAEMON_EXEC_USER}"
}

provision_secret_master_key() {
    local configured_key_file=""
    configured_key_file=$(read_env_entry APPMESH_SECRET_MASTER_KEY_FILE 2>/dev/null || true)
    if [ -n "$configured_key_file" ] && [ "$configured_key_file" != "$SECRET_MASTER_KEY_FILE" ]; then
        [[ "$configured_key_file" = /* ]] || \
            die "APPMESH_SECRET_MASTER_KEY_FILE must be an absolute path: $configured_key_file"
        [ -L "$configured_key_file" ] && \
            die "Refusing symbolic-link SecretProtector master key: $configured_key_file"
        [ -f "$configured_key_file" ] || \
            die "Configured SecretProtector master key does not exist: $configured_key_file"
        info "Using configured SecretProtector master key: $configured_key_file"
        return 0
    fi

    local secret_dir=""
    local key_tmp=""

    secret_dir=$(dirname "$SECRET_MASTER_KEY_FILE")
    [ -L "$secret_dir" ] && die "Refusing symbolic-link runtime secret directory: $secret_dir"
    install -d -m 700 "$secret_dir"

    [ -L "$SECRET_MASTER_KEY_FILE" ] && \
        die "Refusing symbolic-link SecretProtector master key: $SECRET_MASTER_KEY_FILE"
    if [ -e "$SECRET_MASTER_KEY_FILE" ]; then
        [ -f "$SECRET_MASTER_KEY_FILE" ] || \
            die "SecretProtector master key is not a regular file: $SECRET_MASTER_KEY_FILE"
        chmod 600 "$SECRET_MASTER_KEY_FILE"
        info "Preserving existing SecretProtector master key"
    else
        command -v openssl >/dev/null 2>&1 || \
            die "OpenSSL is required to provision the SecretProtector master key"
        key_tmp=$(mktemp "${SECRET_MASTER_KEY_FILE}.XXXXXX") || \
            die "Failed to create temporary SecretProtector master key"
        chmod 600 "$key_tmp"
        if ! openssl rand -base64 32 >"$key_tmp"; then
            rm -f "$key_tmp"
            die "Failed to generate SecretProtector master key"
        fi
        # A hard-link publish is atomic and does not replace a key concurrently
        # created by another setup process.
        if ln "$key_tmp" "$SECRET_MASTER_KEY_FILE" 2>/dev/null; then
            info "Provisioned SecretProtector master key"
        elif [ ! -f "$SECRET_MASTER_KEY_FILE" ] || [ -L "$SECRET_MASTER_KEY_FILE" ]; then
            rm -f "$key_tmp"
            die "Failed to atomically publish SecretProtector master key"
        fi
        rm -f "$key_tmp"
    fi
    # Let the daemon resolve the default key path from WorkDir; drop any default entry.
    remove_env_entry "$ENV_FILE" APPMESH_SECRET_MASTER_KEY_FILE
    chmod 600 "$ENV_FILE"
}

################################################################################
# Service Installation Functions
################################################################################

setup_service() {
    local init_system
    init_system=$(detect_init_system)

    case "$init_system" in
    "systemd") install_systemd_service ;;
    "launchd") install_launchd_service ;;
    *) install_initd_service ;;
    esac

    if [ "$USER_MODE" -eq 1 ]; then
        return 0
    fi

    # Install bash completion
    if [ -d "$BASH_COMPLETION_DIR" ]; then
        rm -f "$BASH_COMPLETION_PATH" && cp "${PROG_HOME}/script/bash_completion.sh" "$BASH_COMPLETION_PATH"
        info "Bash completion script installed at $BASH_COMPLETION_PATH"
    else
        error "$BASH_COMPLETION_DIR not found. Skipping bash completion installation"
    fi

    # Create appm symlink
    rm -f "$APPM_SOFTLINK" && ln -sf "${PROG_HOME}/bin/appm" "$APPM_SOFTLINK"
    info "Symlink for appm created at $APPM_SOFTLINK"
}

install_systemd_service() {
    info "Installing systemd service at $SYSTEMD_FILE"
    local service_template="${PROG_HOME}/script/appmesh.systemd.service"

    [ ! -f "$service_template" ] && {
        info "Service template not found: $service_template"
        return 1
    }

    mkdir -p "$(dirname "$SYSTEMD_FILE")"
    rm -f "$SYSTEMD_FILE" && cp "$service_template" "$SYSTEMD_FILE"
    update_appmesh_paths "$SYSTEMD_FILE"

    if [ "$USER_MODE" -eq 1 ]; then
        local escaped_env_file
        escaped_env_file=$(escape_sed_replacement "$ENV_FILE")
        # User units cannot set User=/Group= and activate under default.target.
        sed -i \
            -e '/^User=/d' \
            -e '/^Group=/d' \
            -e 's/^WantedBy=.*/WantedBy=default.target/' \
            -e "s|^EnvironmentFile=.*|EnvironmentFile=-${escaped_env_file}|" \
            "$SYSTEMD_FILE"
        chmod 644 "$SYSTEMD_FILE"
        rm -f "${SYSTEMD_FILE}.bak"
        systemctl --user daemon-reload || warn "systemctl --user daemon-reload failed; run it when a user systemd session is active"
    else
        if [ -n "${APPMESH_DAEMON_EXEC_USER:-}" ]; then
            sed -i "s/^User=.*/User=${APPMESH_DAEMON_EXEC_USER}/" "$SYSTEMD_FILE"
            info "Service user set to: ${APPMESH_DAEMON_EXEC_USER}"
        fi

        if [ -n "${APPMESH_DAEMON_EXEC_USER_GROUP:-}" ]; then
            sed -i "s/^Group=.*/Group=${APPMESH_DAEMON_EXEC_USER_GROUP}/" "$SYSTEMD_FILE"
            info "Service group set to: ${APPMESH_DAEMON_EXEC_USER_GROUP}"
        fi

        chmod 644 "$SYSTEMD_FILE"
        rm -f "${SYSTEMD_FILE}.bak"
        systemctl daemon-reload
    fi
}

install_launchd_service() {
    info "Installing launchd service at $LAUNCHD_FILE"
    local service_template="${PROG_HOME}/script/appmesh.launchd.plist"

    [ ! -f "$service_template" ] && die "Service template not found: $service_template"

    mkdir -p "$(dirname "$LAUNCHD_FILE")"
    rm -f "$LAUNCHD_FILE" && cp "$service_template" "$LAUNCHD_FILE"
    update_appmesh_paths "$LAUNCHD_FILE"

    # Point stdout/stderr logs at the resolved work directory.
    if plutil -extract StandardOutPath raw "$LAUNCHD_FILE" >/dev/null 2>&1; then
        plutil -replace StandardOutPath -string "${WORK_DIR}/appmesh.out" "$LAUNCHD_FILE"
    else
        plutil -insert StandardOutPath -string "${WORK_DIR}/appmesh.out" "$LAUNCHD_FILE"
    fi
    if plutil -extract StandardErrorPath raw "$LAUNCHD_FILE" >/dev/null 2>&1; then
        plutil -replace StandardErrorPath -string "${WORK_DIR}/appmesh.err" "$LAUNCHD_FILE"
    else
        plutil -insert StandardErrorPath -string "${WORK_DIR}/appmesh.err" "$LAUNCHD_FILE"
    fi

    # Render the env file into launchd's native dictionary without eval.
    local assignment=""
    local trimmed=""
    local name=""
    local value=""
    while IFS= read -r assignment || [ -n "$assignment" ]; do
        assignment="${assignment%$'\r'}"
        trimmed="${assignment#"${assignment%%[![:space:]]*}"}"
        case "$trimmed" in
        "" | \#*) continue ;;
        *=*)
            name="${trimmed%%=*}"
            value=$(strip_env_quotes "${trimmed#*=}")
            case "$name" in
            "" | [0-9]* | *[!a-zA-Z0-9_]*) die "Invalid environment entry in $ENV_FILE" ;;
            esac
            if plutil -extract "EnvironmentVariables.${name}" raw "$LAUNCHD_FILE" >/dev/null 2>&1; then
                plutil -replace "EnvironmentVariables.${name}" -string "$value" "$LAUNCHD_FILE"
            else
                plutil -insert "EnvironmentVariables.${name}" -string "$value" "$LAUNCHD_FILE"
            fi
            ;;
        *) die "Invalid environment entry in $ENV_FILE" ;;
        esac
    done <"$ENV_FILE"

    if [ "$USER_MODE" -eq 0 ]; then
        if [ -n "${APPMESH_DAEMON_EXEC_USER:-}" ]; then
            if plutil -extract UserName raw "$LAUNCHD_FILE" >/dev/null 2>&1; then
                plutil -replace UserName -string "$APPMESH_DAEMON_EXEC_USER" "$LAUNCHD_FILE"
            else
                plutil -insert UserName -string "$APPMESH_DAEMON_EXEC_USER" "$LAUNCHD_FILE"
            fi
            info "Service user set to: ${APPMESH_DAEMON_EXEC_USER}"
        fi

        if [ -n "${APPMESH_DAEMON_EXEC_USER_GROUP:-}" ]; then
            if plutil -extract GroupName raw "$LAUNCHD_FILE" >/dev/null 2>&1; then
                plutil -replace GroupName -string "$APPMESH_DAEMON_EXEC_USER_GROUP" "$LAUNCHD_FILE"
            else
                plutil -insert GroupName -string "$APPMESH_DAEMON_EXEC_USER_GROUP" "$LAUNCHD_FILE"
            fi
            info "Service group set to: ${APPMESH_DAEMON_EXEC_USER_GROUP}"
        fi

        chown root:wheel "$LAUNCHD_FILE"
    fi

    chmod 600 "$LAUNCHD_FILE"
    rm -f "${LAUNCHD_FILE}.bak"

    # Remove macOS quarantine attributes recursively from binaries, libraries, and SSL tools.
    xattr -dr com.apple.quarantine "${PROG_HOME}/bin" "${PROG_HOME}/lib" "${PROG_HOME}/ssl" 2>/dev/null || true
}

install_initd_service() {
    if [ "$USER_MODE" -eq 1 ]; then
        info "User mode without systemd: manage the daemon with ${PROG_HOME}/script/appmesh.initd.sh"
        return 0
    fi

    info "Installing init.d service"
    local initd_template="${PROG_HOME}/script/appmesh.initd.sh"

    [ ! -f "$initd_template" ] && die "Service template not found: $initd_template"

    rm -f "$INITD_SOFTLINK" && mkdir -p "$(dirname "$INITD_SOFTLINK")" && ln -sf "$initd_template" "$INITD_SOFTLINK"

    local os_type
    os_type=$(get_os_type)
    case "$os_type" in
    "rhel" | "centos")
        command -v chkconfig >/dev/null 2>&1 && chkconfig --add appmesh
        ;;
    "debian" | "ubuntu")
        command -v update-rc.d >/dev/null 2>&1 && update-rc.d appmesh defaults
        ;;
    esac
}

################################################################################
# Additional Setup Functions
################################################################################

setup_permissions() {
    if [ "$USER_MODE" -eq 1 ]; then
        mkdir -p "${WORK_DIR}"
        return 0
    fi

    info "Setting up permissions"
    local root_group=""
    root_group=$(id -gn 0)

    local real_home=""
    local real_work=""
    real_home=$(cd "${PROG_HOME}" && pwd -P)
    mkdir -p "${WORK_DIR}"
    real_work=$(cd "${WORK_DIR}" && pwd -P)

    local -a prune_args=()
    case "$real_work" in
    "${real_home}"/*) prune_args=(-path "${real_work}" -prune -o) ;;
    esac

    # Keep package payload root-owned while leaving WORK_DIR for runtime ownership.
    find "${real_home}" ${prune_args[@]+"${prune_args[@]}"} -type d -exec chown "root:${root_group}" {} \;
    find "${real_home}" ${prune_args[@]+"${prune_args[@]}"} \
        -path "${real_home}/ssl/*" -name "*.pem" -prune -o \
        -type f -exec chown "root:${root_group}" {} \;
    find "${real_home}" ${prune_args[@]+"${prune_args[@]}"} -type d -exec chmod go-w {} \;
    find "${real_home}" ${prune_args[@]+"${prune_args[@]}"} \
        -path "${real_home}/ssl/*" -name "*.pem" -prune -o \
        -type f -exec chmod go-w {} \;

    local cfg=""
    chmod 644 "${PROG_HOME}"/config/config.yaml "${PROG_HOME}"/config/oidc.yaml
    for cfg in auth-stack.yaml dex.yaml templates/workflow.yaml; do
        if [ -f "${PROG_HOME}/config/${cfg}" ]; then
            chmod 644 "${PROG_HOME}/config/${cfg}"
        fi
    done
    chmod 600 "${PROG_HOME}"/config/authorization.yaml
    find "${PROG_HOME}/script" -name "*.sh" -exec chmod +x {} \;

    if [ -n "${APPMESH_DAEMON_EXEC_USER:-}" ]; then
        id -u "${APPMESH_DAEMON_EXEC_USER}" >/dev/null 2>&1 || \
            die "Configured daemon user does not exist: ${APPMESH_DAEMON_EXEC_USER}"
        local daemon_group="${APPMESH_DAEMON_EXEC_USER_GROUP:-}"
        daemon_group=${daemon_group:-$(id -gn "${APPMESH_DAEMON_EXEC_USER}")}
        local runtime_owner="${APPMESH_DAEMON_EXEC_USER}:${daemon_group}"

        # Only mutable runtime state belongs to the daemon; sensitive policy stays root-owned.
        install -d -m 750 -o "${APPMESH_DAEMON_EXEC_USER}" -g "${daemon_group}" "${WORK_DIR}"
        chown -R "${runtime_owner}" "${WORK_DIR}"
        chown "root:${daemon_group}" "${PROG_HOME}/config/authorization.yaml"
        chmod 640 "${PROG_HOME}/config/authorization.yaml"
    else
        # Reclaim daemon-owned state on switch back to root; keep user workspaces and share.
        local state_dir=""
        chown "root:${root_group}" "${WORK_DIR}" 2>/dev/null || true
        for state_dir in auth config apps runtime ssl; do
            if [ -d "${WORK_DIR}/${state_dir}" ]; then
                chown -R "root:${root_group}" "${WORK_DIR}/${state_dir}"
            fi
        done
    fi
}

setup_ssl_certificates() {
    local ssl_dir="${WORK_DIR}/ssl"
    local legacy_ssl_dir="${PROG_HOME}/ssl"
    local generator="${PROG_HOME}/ssl/generate_ssl_cert.sh"

    if [ "${APPMESH_SSL_SOURCE:-file}" = "vault" ]; then
        # The Vault PKI bootstrap issued the five daemon-consumed files.
        if [ ! -f "${ssl_dir}/server.pem" ] && [ ! -f "${legacy_ssl_dir}/server.pem" ] && [ -x "${AUTH_LAUNCHER}" ]; then
            APPMESH_HOME="$PROG_HOME" APPMESH_WORK_DIR="$WORK_DIR" "${AUTH_LAUNCHER}" bootstrap ||
                die "Vault PKI TLS bootstrap failed"
        fi
        [ -f "${ssl_dir}/server.pem" ] || [ -f "${legacy_ssl_dir}/server.pem" ] ||
            die "The Vault PKI source is selected but no TLS material was issued; run ${AUTH_LAUNCHER} bootstrap"
        # The CA private key stays in Vault; drop any legacy local copy.
        rm -f "${ssl_dir}/ca-key.pem" "${legacy_ssl_dir}/ca-key.pem"
        return
    fi

    if [ "${APPMESH_FRESH_INSTALL:-}" = "Y" ] || { [ ! -f "${ssl_dir}/server.pem" ] && [ ! -f "${legacy_ssl_dir}/server.pem" ]; }; then
        info "Generating SSL certificates in ${ssl_dir}"
        if [ -f "$generator" ]; then
            mkdir -p "$ssl_dir"
            APPMESH_SSL_OUTPUT_DIR="$ssl_dir" bash "$generator"
            chmod 600 "${ssl_dir}/server-key.pem" "${ssl_dir}/client-key.pem" 2>/dev/null || true
            chmod 644 "${ssl_dir}/ca.pem" "${ssl_dir}/server.pem" "${ssl_dir}/client.pem" 2>/dev/null || true
        else
            die "SSL certificate generation script not found: $generator"
        fi
    else
        info "Preserving existing SSL certificates"
    fi
    # The CA private key is not runtime material; drop a legacy copy.
    rm -f "${ssl_dir}/ca-key.pem" "${legacy_ssl_dir}/ca-key.pem"
}

# User-facing introduction written to stdout and NEXT_STEPS_FILE without timestamps.
print_startup_instructions() {
    local init_system
    init_system=$(detect_init_system)
    local sudo_prefix=""
    local appm_cmd="appm"
    local auth_env=""

    if [ "$USER_MODE" -eq 0 ]; then
        sudo_prefix="sudo "
    else
        appm_cmd="${PROG_HOME}/bin/appm"
    fi
    if [ "$WORK_DIR" != "${PROG_HOME}/work" ]; then
        auth_env="APPMESH_WORK_DIR=${WORK_DIR} "
    fi

    {
        echo
        echo "App Mesh installed to: $PROG_HOME"
        echo "Work directory: $WORK_DIR"
        echo
        echo "Next steps:"
        echo "1. Start the service"
        if [ "$USER_MODE" -eq 1 ]; then
            case "$init_system" in
            "systemd")
                echo "  systemctl --user enable --now appmesh"
                ;;
            "launchd")
                echo "  launchctl load -w $LAUNCHD_FILE"
                ;;
            *)
                echo "  ${auth_env}${PROG_HOME}/script/appmesh.initd.sh start"
                ;;
            esac
        else
            case "$init_system" in
            "systemd")
                echo "  sudo systemctl enable --now appmesh"
                ;;
            "launchd")
                echo "  sudo launchctl load -w $LAUNCHD_FILE"
                ;;
            *)
                echo "  sudo service appmesh start"
                ;;
            esac
        fi
        echo "2. Sign in"
        if [ "$(read_env_entry APPMESH_AUTH_MODE 2>/dev/null || true)" = "builtin" ]; then
            if grep -q '^password=' "${WORK_DIR}/auth/secrets/initial-admin-credentials" 2>/dev/null; then
                echo "  ${sudo_prefix}${auth_env}${PROG_HOME}/script/appmesh-auth.sh print-initial-password"
                echo "  Optional: echo 'your-password' | ${sudo_prefix}${auth_env}${PROG_HOME}/script/appmesh-auth.sh set-initial-password, then restart appmesh"
            else
                echo "  No initial password is stored on disk. Set one before signing in:"
                echo "  echo 'your-password' | ${sudo_prefix}${auth_env}${PROG_HOME}/script/appmesh-auth.sh set-initial-password"
                echo "  then start (or restart) appmesh."
            fi
            echo "  ${auth_env}${appm_cmd} logon --device    # --username needs APPMESH_AUTH_PASSWORD_FLOW=true"
        else
            echo "  ${auth_env}${appm_cmd} logon --browser"
        fi
        # py-task is enabled by default.
        if ! python3 -c 'import appmesh' >/dev/null 2>&1; then
            echo "3. Install python3 and the appmesh SDK for the bundled py-task app"
            echo "  pip3 install appmesh"
        fi
        # llm-agent (optional) needs python >= 3.10 and the Claude Agent SDK.
        if [ -f "${PROG_HOME}/lib/llm-agent/requirements.txt" ] &&
            ! python3 -c 'import claude_agent_sdk' >/dev/null 2>&1; then
            echo "4. llm-agent needs python3 >= 3.10, then: pip3 install -r ${PROG_HOME}/lib/llm-agent/requirements.txt"
            echo "   and ANTHROPIC_API_KEY in the app's secured env before enabling it"
        fi
        # An upgraded install keeps its persisted authorization; name roles only the new template ships.
        local new_roles
        new_roles="$(missing_template_roles)"
        if [ -n "$new_roles" ]; then
            echo "New role(s) in this version (absent from the persisted authorization): $new_roles"
            echo "  adopt via the role API; definitions: ${PROG_HOME}/config/authorization.yaml"
        fi
        # Same for permissions added to roles that already exist (else 403 at use time).
        local new_permissions
        new_permissions="$(missing_template_permissions)"
        if [ -n "$new_permissions" ]; then
            echo "New permission(s) this version grants (absent from the persisted authorization): $new_permissions"
            echo "  add via the role API; definitions: ${PROG_HOME}/config/authorization.yaml"
        fi
        echo
        echo "Logs: ${WORK_DIR}/server.log"
        echo "Docs: https://app-mesh.readthedocs.io"
        if [ "$USER_MODE" -eq 1 ]; then
            case "$init_system" in
            "systemd")
                echo "Uninstall: systemctl --user disable --now appmesh; rm -f $SYSTEMD_FILE"
                ;;
            "launchd")
                echo "Uninstall: launchctl unload -w $LAUNCHD_FILE; rm -f $LAUNCHD_FILE"
                ;;
            *)
                echo "Uninstall: ${auth_env}${PROG_HOME}/script/appmesh.initd.sh stop"
                ;;
            esac
        elif command -v rpm >/dev/null 2>&1 && rpm -q appmesh >/dev/null 2>&1; then
            echo "Uninstall: sudo yum remove appmesh"
        elif command -v dpkg >/dev/null 2>&1 && dpkg -s appmesh >/dev/null 2>&1; then
            echo "Uninstall: sudo apt remove appmesh"
        elif [ "$init_system" = "launchd" ]; then
            echo "Uninstall:"
            echo "  sudo launchctl unload -w $LAUNCHD_FILE"
            echo "  sudo rm -rf $PROG_HOME $LAUNCHD_FILE /usr/local/bin/appm"
            echo "  sudo pkgutil --forget com.laoshanxi.appmesh"
        else
            echo "Uninstall: sudo service appmesh stop; sudo rm -rf $PROG_HOME"
        fi
        echo
    } | tee "$NEXT_STEPS_FILE" || warn "Failed to write $NEXT_STEPS_FILE"
    chmod 644 "$NEXT_STEPS_FILE" 2>/dev/null || true
}

################################################################################
# Main Function
################################################################################
main() {
    parse_arguments "$@"

    if [ "$USER_MODE" -eq 0 ] && [[ "$(id -u)" -ne 0 ]]; then
        die "This script must be run as root (or pass --user for a user-level service)"
    fi

    init_paths

    if [ "${APPMESH_FRESH_INSTALL:-}" != "Y" ] && [ -f "$ENV_FILE" ]; then
        PREVIOUS_AUTH_MODE=$(read_env_entry APPMESH_AUTH_MODE 2>/dev/null || true)
    fi

    # Clean
    clean_environment
    remove_obsolete_auth_app_definition
    migrate_renamed_bundled_apps
    refresh_bundled_system_apps

    # Setup
    local fresh_install=0
    if [ ! -f "$ENV_FILE" ] || [ "${APPMESH_FRESH_INSTALL:-}" = "Y" ]; then
        fresh_install=1
    fi
    setup_env_file
    resolve_default_service_user "$fresh_install"
    provision_secret_master_key
    # The file source must sign certificates before the authentication
    # bootstrap renders a non-loopback Dex TLS configuration. The Vault source
    # issues TLS inside the bootstrap itself, so it validates afterwards.
    if [ "${APPMESH_SSL_SOURCE:-file}" != "vault" ]; then
        setup_ssl_certificates
        configure_authentication
    else
        configure_authentication
        setup_ssl_certificates
    fi
    setup_service
    setup_permissions

    # Print instructions
    print_startup_instructions
}

# Execute main function
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    main "$@"
fi
