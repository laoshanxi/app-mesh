#!/usr/bin/env bash
################################################################################
## init.d service definition file
## will be used when systemd is not installed on Linux
## https://gist.github.com/mrowe/8b617a8b12a6248d48b8
################################################################################

# chkconfig: 2345 99 01
# description: App Mesh Service - controls the App Mesh daemon
#
### BEGIN INIT INFO
# Provides:          appmesh
# Required-Start:    $local_fs $remote_fs $network $syslog
# Required-Stop:     $local_fs $remote_fs $network $syslog
# Default-Start:     2 3 4 5
# Default-Stop:      0 1 6
# Short-Description: App Mesh Service
# Description:       Controls the App Mesh service
### END INIT INFO

set -e # Exit on error
set -u # Exit on undefined variables

# Environment variables with fallback defaults
export PROG_HOME="$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}" 2>/dev/null || echo "${BASH_SOURCE[0]}")")/.." && pwd -P)"
export PROG=${PROG:-"${PROG_HOME}/bin/appmesh"}

# Constants
readonly TIMEOUT_SECONDS=10                              # Start timeout (seconds)
readonly STOP_TIMEOUT_SECONDS=3                          # Graceful stop timeout (seconds)
readonly SLEEP_INTERVAL=0.2                              # Check interval (seconds)
readonly MAX_ATTEMPTS=$((TIMEOUT_SECONDS * 5))           # 5 attempts per second (1/0.2)
readonly STOP_MAX_ATTEMPTS=$((STOP_TIMEOUT_SECONDS * 5)) # Same cadence as MAX_ATTEMPTS
ENV_FILE="$PROG_HOME/appmesh.default"
if [ ! -r "$ENV_FILE" ] && [ -n "${APPMESH_WORK_DIR:-}" ] && [ -r "${APPMESH_WORK_DIR}/appmesh.default" ]; then
    ENV_FILE="${APPMESH_WORK_DIR}/appmesh.default"
fi
readonly ENV_FILE

# Exit codes as per LSB standards
readonly LSB_OK=0
readonly LSB_INVALID_ARGS=2
readonly LSB_NOT_RUNNING=3
readonly LSB_NOT_ROOT=4
readonly LSB_NOT_INSTALLED=5
readonly LSB_NOT_CONFIGURED=6
readonly LSB_NOT_RUNNING_RELOAD=7

# Source LSB functions if available
[ -r /lib/lsb/init-functions ] && . /lib/lsb/init-functions

# Parse installer KEY=VALUE entries without shell evaluation.
load_environment() {
    local assignment=""
    local trimmed=""
    local name=""
    local value=""

    [ -r "$ENV_FILE" ] || return $LSB_OK
    while IFS= read -r assignment || [ -n "$assignment" ]; do
        assignment="${assignment%$'\r'}"
        trimmed="${assignment#"${assignment%%[![:space:]]*}"}"
        case "$trimmed" in
        "" | \#*) continue ;;
        *=*)
            name="${trimmed%%=*}"
            value="${trimmed#*=}"
            case "$name" in
            "" | [0-9]* | *[!a-zA-Z0-9_]*)
                printf 'Invalid environment entry in %s\n' "$ENV_FILE" >&2
                return $LSB_NOT_CONFIGURED
                ;;
            esac
            if [ "${#value}" -ge 2 ]; then
                case "$value" in
                \"*\" | \'*\') value="${value:1:${#value}-2}" ;;
                esac
            fi
            export "$name=$value"
            ;;
        *)
            printf 'Invalid environment entry in %s\n' "$ENV_FILE" >&2
            return $LSB_NOT_CONFIGURED
            ;;
        esac
    done <"$ENV_FILE"
}

load_environment || exit $?

readonly WORK_DIR="${APPMESH_WORK_DIR:-${PROG_HOME}/work}"
readonly PIDFile="${WORK_DIR}/runtime/appmesh.pid"
export APPMESH_HOME="${PROG_HOME}"
export APPMESH_WORK_DIR="${WORK_DIR}"

log() {
    local level="$1"
    local message="$2"
    local timestamp
    timestamp=$(date -Iseconds 2>/dev/null || date '+%Y-%m-%d %H:%M:%S')

    # Map friendly names to POSIX syslog priorities (BusyBox logger rejects 'error'/'warn')
    local syslog_level
    case "$level" in
    error) syslog_level=err ;;
    warn) syslog_level=warning ;;
    *) syslog_level="$level" ;;
    esac

    if command -v logger >/dev/null 2>&1; then
        logger -t "appmesh" -p "daemon.${syslog_level}" "${message}" 2>/dev/null || true
    fi
    printf '[%s] [%s] %s\n' "${timestamp}" "${level}" "${message}" >&2
}

check_installation() {
    if [ ! -x "$PROG" ]; then
        log "error" "App Mesh executable not found or not executable: $PROG"
        return $LSB_NOT_INSTALLED
    fi
    return $LSB_OK
}

read_pid() {
    local pid
    [ -f "$PIDFile" ] || return 1
    read -r pid <"$PIDFile" || [ -n "$pid" ] || return 1
    printf '%s' "$pid"
}

# kill -0 also succeeds for a zombie: the process has exited, but a parent that
# never reaps it (PID 1 in a container) leaves the entry alive. Counting that as
# running makes a finished stop look like a failure, and the next start report
# "already running" without starting anything.
is_alive() {
    local pid=$1 stat_line rest
    kill -0 "$pid" 2>/dev/null || return 1

    # /proc is Linux-only; elsewhere keep the kill -0 answer.
    [ -r "/proc/$pid/stat" ] || return 0
    read -r stat_line <"/proc/$pid/stat" 2>/dev/null || return 0
    # Field 3 is the state, after "pid (comm)". The command name can contain
    # spaces and parentheses, so the last ") " ends it.
    rest=${stat_line##*') '}
    case ${rest:0:1} in
    Z | X) return 1 ;; # zombie / dead: exited, just not reaped yet
    esac
    return 0
}

is_running() {
    local pid
    pid=$(read_pid) || return 1
    is_alive "$pid" || return 1

    # Guard against PID reuse: if /proc is available, verify the process is appmesh
    if [ -r "/proc/$pid/comm" ]; then
        local comm
        read -r comm <"/proc/$pid/comm" 2>/dev/null || comm=""
        [ "$comm" = "appmesh" ] || return 1
    fi
    return 0
}

start_service() {
    check_installation || return $?

    if is_running; then
        log "info" "App Mesh is already running"
        return $LSB_OK
    fi

    log "info" "Starting App Mesh Service..."
    cd "${PROG_HOME}" || {
        log "error" "Failed to change to ${PROG_HOME}"
        return $LSB_NOT_CONFIGURED
    }

    # Enable core dumps. APPMESH_CORE_DUMP=0 opts out.
    [ "${APPMESH_CORE_DUMP:-1}" != "0" ] && ulimit -c unlimited 2>/dev/null || true

    if [ "$(id -u)" = "0" ] && [ -n "${APPMESH_DAEMON_EXEC_USER:-}" ]; then
        if command -v runuser >/dev/null 2>&1; then
            local -a runuser_args=(-u "$APPMESH_DAEMON_EXEC_USER")
            if [ -n "${APPMESH_DAEMON_EXEC_USER_GROUP:-}" ]; then
                runuser_args+=(-g "$APPMESH_DAEMON_EXEC_USER_GROUP")
                # runuser skips initgroups(3) when --group is given; pass the
                # user's supplementary groups so Apps keep e.g. the docker group.
                local -a user_groups=()
                local user_group=""
                read -ra user_groups <<<"$(id -Gn "$APPMESH_DAEMON_EXEC_USER" 2>/dev/null || true)"
                for user_group in "${user_groups[@]}"; do
                    runuser_args+=(-G "$user_group")
                done
            fi
            nohup runuser "${runuser_args[@]}" -- "$PROG" </dev/null >/dev/null 2>&1 &
        else
            APPMESH_INIT_PROG="$PROG" nohup su -m -s /bin/sh "$APPMESH_DAEMON_EXEC_USER" -c 'exec "$APPMESH_INIT_PROG"' </dev/null >/dev/null 2>&1 &
        fi
    else
        nohup "$PROG" </dev/null >/dev/null 2>&1 &
    fi

    # Wait for process with timeout
    local attempt=0
    sleep 1
    while ! is_running && [ $attempt -lt $MAX_ATTEMPTS ]; do
        sleep $SLEEP_INTERVAL
        attempt=$((attempt + 1))
    done

    if is_running; then
        local pid
        pid=$(read_pid)
        log "info" "App Mesh started successfully (PID: $pid)"
        return $LSB_OK
    else
        log "error" "App Mesh failed to start within $TIMEOUT_SECONDS seconds"
        return $LSB_NOT_RUNNING
    fi
}

stop_service() {
    log "info" "Stopping App Mesh Service..."

    local pid
    pid=$(read_pid) || pid=""
    if [ -z "$pid" ] || ! is_alive "$pid"; then
        log "info" "App Mesh is not running"
        rm -f "$PIDFile"
        return $LSB_OK
    fi

    kill -TERM "$pid" 2>/dev/null || true

    # Wait up to STOP_TIMEOUT_SECONDS for graceful shutdown
    local attempt=0
    while is_alive "$pid" && [ $attempt -lt $STOP_MAX_ATTEMPTS ]; do
        sleep $SLEEP_INTERVAL
        attempt=$((attempt + 1))
    done

    if is_alive "$pid"; then
        log "warn" "Graceful stop timed out after ${STOP_TIMEOUT_SECONDS}s; sending SIGKILL to PID $pid"
        kill -KILL "$pid" 2>/dev/null || true
        # Brief wait for exit; an unreaped zombie is caught by is_alive
        attempt=0
        while is_alive "$pid" && [ $attempt -lt 5 ]; do
            sleep $SLEEP_INTERVAL
            attempt=$((attempt + 1))
        done
    fi

    if is_alive "$pid"; then
        log "error" "Failed to stop App Mesh (PID: $pid)"
        return $LSB_NOT_RUNNING
    fi

    rm -f "$PIDFile"
    log "info" "App Mesh stopped"
    return $LSB_OK
}

service_status() {
    if is_running; then
        local pid
        pid=$(read_pid)
        log "info" "App Mesh is running (PID: $pid)"
        return $LSB_OK
    else
        log "info" "App Mesh is not running"
        return $LSB_NOT_RUNNING
    fi
}

case "${1:-}" in
start)
    start_service
    ;;
stop)
    stop_service
    ;;
restart | force-reload)
    stop_service
    sleep 1
    start_service
    ;;
reload)
    if is_running; then
        log "info" "Reloading configuration..."
        kill -HUP "$(read_pid)" || true
        exit $LSB_OK
    else
        log "error" "Cannot reload: App Mesh is not running"
        exit $LSB_NOT_RUNNING_RELOAD
    fi
    ;;
status)
    service_status
    ;;
*)
    echo "Usage: $0 {start|stop|restart|force-reload|reload|status}"
    exit $LSB_INVALID_ARGS
    ;;
esac

exit $?
