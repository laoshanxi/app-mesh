#!/usr/bin/env bash
# Local harness for the Python integration tests: runs a one-off daemon container
# (same image CI tests against), enrolls the first admin, mints a bearer token via
# the password grant, and exports the APPMESH_TEST_* variables the suites read.
#
# Usage:
#   run_local_integration_tests.sh start <name> [port-base]   # start daemon, write /tmp/appmesh-it-<name>.env
#   run_local_integration_tests.sh stop <name> | stop-all     # remove daemon container(s)
#   run_local_integration_tests.sh run [--name <name>] <test-file> [more-test-files...]
#
# Defaults: image laoshanxi/appmesh:latest, port-base 7000 (REST +0, TCP +2, WSS +3).
# `start` is idempotent: an existing container is reused and the token re-minted,
# which also refreshes an expired token. All ports bind to 127.0.0.1.

set -u

IMAGE="${APPMESH_IT_IMAGE:-laoshanxi/appmesh:latest}"
ENV_DIR="${APPMESH_IT_ENV_DIR:-/tmp}"

usage() { sed -n '2,12p' "$0" >&2; exit 2; }

env_file() { printf '%s/appmesh-it-%s.env' "${ENV_DIR}" "$1"; }

die() { echo "error: $*" >&2; exit 1; }

wait_ready() { # name wss_port
    local name="$1" port="$2" i=0
    while [ "${i}" -lt 120 ]; do
        if curl -sk --max-time 3 -o /dev/null "https://127.0.0.1:${port}/appmesh/auth/config"; then
            return 0
        fi
        i=$((i + 1)); sleep 1
    done
    echo "----- container log tail (daemon did not become ready) -----"
    docker logs "${name}" 2>&1 | tail -30
    die "daemon in ${name} not ready after 120s"
}

password_file() { # name
    printf '%s/appmesh-it-%s-admin-password' "${ENV_DIR}" "$1"
}

mint_token() { # name
    local name="$1" pw token
    if [ -r "$(password_file "${name}")" ]; then
        pw=$(cat "$(password_file "${name}")")
    else
        # Legacy container created before the password file was mounted.
        pw=$(docker exec "${name}" sed -n 's/^password=//p' /opt/appmesh/work/auth/secrets/initial-admin-credentials)
    fi
    [ -n "${pw}" ] || return 1
    # Enroll the first admin from inside the container; the loopback via the agent
    # port is rejected, and the CLI window check auto-enrolls a fresh daemon.
    printf '%s' "${pw}" | docker exec -i "${name}" appm \
        -H wss://127.0.0.1:6063 logon -u admin@appmesh.local --password-stdin \
        --auth-access-url http://127.0.0.1:6065/auth --auth-allow-http >/dev/null 2>&1
    # Dex binds loopback inside the container, so the grant runs there too.
    token=$(docker exec "${name}" curl -s --max-time 10 -X POST http://127.0.0.1:6065/auth/token \
        -d grant_type=password -d client_id=appmesh-cli -d username=admin@appmesh.local \
        --data-urlencode "password=${pw}" \
        -d "scope=openid profile email groups offline_access audience:server:client_id:appmesh-api" \
        | python3 -c 'import json,sys; print(json.load(sys.stdin).get("access_token",""))' 2>/dev/null) || return 1
    [ -n "${token}" ] && printf '%s' "${token}"
}

start_daemon() { # name [port-base]
    local name="$1" base="${2:-7000}"
    local rest=$((base)) tcp=$((base + 2)) wss=$((base + 3)) ca token
    if ! docker inspect "${name}" >/dev/null 2>&1; then
        local pw_file pw_dir
        pw_file="$(password_file "${name}")"
        pw_dir="$(dirname "${pw_file}")"
        if [ ! -r "${pw_file}" ]; then
            umask 077
            openssl rand -hex 24 > "${pw_file}" || die "cannot create ${pw_file}"
        fi
        docker run -d --name "${name}" --hostname appmesh-master \
            -p "127.0.0.1:${rest}:6060" -p "127.0.0.1:${tcp}:6062" \
            -p "127.0.0.1:${wss}:6063" \
            -e APPMESH_AUTH_PASSWORD_FLOW=true \
            -e APPMESH_AUTH_GUEST=on \
            "${IMAGE}" >/dev/null \
            || die "cannot start ${name} from ${IMAGE}"
        wait_ready "${name}" "${wss}"
        # Seed through docker exec so the host secret file stays mode 600 and
        # the container UID never reads a host path. Restart applies the hash.
        docker exec -i "${name}" /opt/appmesh/script/appmesh-auth.sh set-initial-password < "${pw_file}" \
            || die "cannot seed the initial administrator password in ${name}"
        docker restart "${name}" >/dev/null || die "cannot restart ${name}"
    elif [ "$(docker inspect -f '{{.State.Running}}' "${name}")" != "true" ]; then
        docker start "${name}" >/dev/null || die "cannot restart ${name}"
    fi
    wait_ready "${name}" "${wss}"
    ca="${ENV_DIR}/appmesh-it-${name}-ca.pem"
    # Two-root layout keeps TLS under the work root (/opt/appmesh/ssl in older images).
    docker exec "${name}" sh -c 'cat /opt/appmesh/work/ssl/ca.pem 2>/dev/null || cat /opt/appmesh/ssl/ca.pem' > "${ca}" \
        || die "cannot copy CA from ${name}"
    token=$(mint_token "${name}") || die "cannot mint bearer token for ${name}"
    [ -n "${token}" ] || die "password grant returned no access_token for ${name}"
    {
        echo "export APPMESH_TEST_URL=https://127.0.0.1:${rest}"
        echo "export APPMESH_TEST_TCP_PORT=${tcp}"
        echo "export APPMESH_TEST_WSS_PORT=${wss}"
        echo "export APPMESH_TEST_SSL_VERIFY=${ca}"
        echo "export APPMESH_TEST_ACCESS_TOKEN=${token}"
        echo "export APPMESH_IT_CONTAINER=${name}"
    } > "$(env_file "${name}")"
    echo "ready: source $(env_file "${name}")   # container ${name}, REST=${rest} TCP=${tcp} WSS=${wss}"
}

stop_daemon() {
    docker rm -f "$1" >/dev/null 2>&1 || true
    rm -f "$(env_file "$1")" "${ENV_DIR}/appmesh-it-$1-ca.pem" "$(password_file "$1")"
}

stop_all() {
    for f in "${ENV_DIR}"/appmesh-it-*.env; do
        [ -e "${f}" ] || return 0
        stop_daemon "$(basename "${f}" .env | sed 's/^appmesh-it-//')"
    done
}

run_tests() { # name file...
    local name="$1"
    shift
    local envf; envf="$(env_file "${name}")"
    [ -r "${envf}" ] || die "no env ${envf} — run 'start ${name}' first"
    # shellcheck disable=SC1090
    source "${envf}"
    local rc=0
    for f in "$@"; do
        [ -f "${f}" ] || die "test file not found: ${f}"
        python3 -W ignore::ResourceWarning "${f}" || { rc=$?; break; }
    done
    exit "${rc}"
}

[ $# -ge 1 ] || usage
case "$1" in
    start)     [ $# -ge 2 ] || usage; start_daemon "$2" "${3:-7000}" ;;
    stop)      [ $# -ge 2 ] || usage; stop_daemon "$2" ;;
    stop-all)  stop_all ;;
    run)       shift; NAME=appmesh-it-default
               [ "${1:-}" = "--name" ] && { NAME="$2"; shift 2; }
               [ $# -ge 1 ] || usage; run_tests "${NAME#appmesh-it-}" "$@" ;;
    *)         usage ;;
esac
