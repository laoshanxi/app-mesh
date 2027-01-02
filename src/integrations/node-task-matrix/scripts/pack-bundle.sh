#!/usr/bin/env bash
set -euo pipefail
# Packs the portable bundle node (scenarios 4 and 6): copies the App Mesh runtime
# out of the CI-published image into <dest>/appmesh, adds the python task scripts
# as <dest>/scripts, carries the curl/openssl tools the runtime shells out to as
# <dest>/tools, and writes the <dest>/start.sh launcher for a python container.
#   pack-bundle.sh [--image laoshanxi/appmesh:latest] [--dest /data] [--user admin] [--force]

IMAGE=${APPMESH_IMAGE:-laoshanxi/appmesh:latest}
DEST=/data
RUN_USER=admin
FORCE=0
while [[ $# -gt 0 ]]; do
    case "$1" in
        --image) IMAGE=$2; shift 2 ;;
        --dest) DEST=$2; shift 2 ;;
        --user) RUN_USER=$2; shift 2 ;;
        --force) FORCE=1; shift ;;
        *) echo "unexpected argument: $1" >&2; exit 2 ;;
    esac
done

APP_DIR="${DEST}/appmesh"
SCRIPTS_DIR="${DEST}/scripts"
TOOLS_DIR="${DEST}/tools"
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)

if [[ -e "${APP_DIR}" || -e "${SCRIPTS_DIR}" || -e "${TOOLS_DIR}" ]]; then
    [[ "${FORCE}" -eq 1 ]] || { echo "${APP_DIR}, ${SCRIPTS_DIR} or ${TOOLS_DIR} exists; pass --force to replace" >&2; exit 1; }
fi

CID=$(docker create "${IMAGE}")
STAGE=$(mktemp -d)
KEPT=$(mktemp -d)
DONE=0
cleanup() {
    local rc=$?
    trap - EXIT
    docker rm -f "${CID}" >/dev/null 2>&1 || true
    rm -rf "${STAGE}" || true
    # An abort before the restore leaves the node state only in KEPT; move it back.
    # mv into an existing directory nests, so a directory target must be absent.
    if [[ "${DONE}" -eq 0 ]]; then
        mkdir -p "${APP_DIR}" 2>/dev/null || true
        # The fresh runtime tree ships a work/ skeleton; only KEPT/work holds the real node state.
        if [[ -e "${KEPT}/work" ]]; then
            rm -rf "${APP_DIR}/work" || true
            mv "${KEPT}/work" "${APP_DIR}/work" || true
        fi
        if [[ -e "${KEPT}/appmesh.default" && ( ! -e "${APP_DIR}/appmesh.default" || -f "${APP_DIR}/appmesh.default" ) ]]; then
            mv "${KEPT}/appmesh.default" "${APP_DIR}/appmesh.default" || true
        fi
    fi
    # An unrestorable KEPT is the only copy of the node state; keep it for manual recovery.
    if [[ "${DONE}" -eq 1 || ( ! -e "${KEPT}/work" && ! -e "${KEPT}/appmesh.default" ) ]]; then
        rm -rf "${KEPT}" || true
    else
        echo "pack-bundle: kept unrecovered node state in ${KEPT}" >&2
    fi
    exit "${rc}"
}
trap cleanup EXIT
docker cp "${CID}:/opt/appmesh" "${STAGE}"

# --force is an upgrade: keep the node state (work dir, operator env file) across the replacement.
if [[ -e "${APP_DIR}" ]]; then
    [[ ! -e "${APP_DIR}/work" ]] || mv "${APP_DIR}/work" "${KEPT}/work"
    [[ ! -e "${APP_DIR}/appmesh.default" ]] || mv "${APP_DIR}/appmesh.default" "${KEPT}/appmesh.default"
    rm -rf "${APP_DIR:?}" "${SCRIPTS_DIR:?}" "${TOOLS_DIR:?}"
fi
mkdir -p "${DEST}" "${SCRIPTS_DIR}"
mv "${STAGE}/appmesh" "${APP_DIR}"
cp "${HERE}/../python-tasks/"*.py "${SCRIPTS_DIR}/"
# The bundled demo apps need the pip appmesh SDK, which the target container lacks;
# scenario 6 tasks come from scripts/ (same rule as the Dockerfile dropping ping/llm-agent).
rm -f "${APP_DIR}/apps/py-task.yaml" "${APP_DIR}/apps/py-exec.yaml" \
    "${APP_DIR}/bin/py_task.py" "${APP_DIR}/bin/py_exec.py"

# appmesh-auth.sh and the identity health check shell out to curl and openssl; slim
# images lack curl. Copy both with their libraries; glibc stays with the container.
mkdir -p "${TOOLS_DIR}/bin" "${TOOLS_DIR}/lib"
docker cp "${CID}:/usr/bin/curl" "${TOOLS_DIR}/bin/curl"
docker cp "${CID}:/usr/bin/openssl" "${TOOLS_DIR}/bin/openssl"
LIBS=$(docker run --rm --entrypoint sh "${IMAGE}" -c \
    "ldd /usr/bin/curl /usr/bin/openssl 2>/dev/null | awk '{print \$3}' | grep '^/' |
        grep -v -E 'ld-linux|libc\.so\.6|libm\.so|libdl\.so|libpthread\.so|librt\.so|libresolv\.so' | sort -u")
[[ -n "${LIBS}" ]] || { echo "pack-bundle: empty tool library closure" >&2; exit 1; }
# -L: the list names soname symlinks (libcurl.so.4 -> libcurl.so.4.8.0); copy the real files.
while read -r lib; do docker cp -L "${CID}:${lib}" "${TOOLS_DIR}/lib/" >/dev/null; done <<< "${LIBS}"

cat > "${APP_DIR}/appmesh.default" <<EOF
# Portable bundle node: plain HTTP on all interfaces, no client certificates.
APPMESH_REST_SSL_SSLEnabled=false
APPMESH_REST_RestListenAddress=0.0.0.0
# Anonymous variant (scenario 6) uncomments after apply-role.sh wrote the role;
# the token variant (scenario 4) keeps authentication mandatory.
#APPMESH_REST_AnonymousRoles=task-operator
EOF

cat > "${DEST}/start.sh" <<'EOF'
#!/usr/bin/env bash
# Resolves the runtime tree from the script location, so the bundle can move between mounts.
set -euo pipefail
BUNDLE_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
APP_DIR="${BUNDLE_DIR}/appmesh"
export PATH="${BUNDLE_DIR}/tools/bin:${PATH}"
for tool in python3 curl openssl; do
    command -v "${tool}" >/dev/null || { echo "start.sh: ${tool} is missing in this container" >&2; exit 1; }
done
set -a
. "${APP_DIR}/appmesh.default"
set +a
export APPMESH_WORK_DIR="${APP_DIR}/work"
export LD_LIBRARY_PATH="${BUNDLE_DIR}/tools/lib:${APP_DIR}/lib${LD_LIBRARY_PATH:+:${LD_LIBRARY_PATH}}"
exec "${APP_DIR}/bin/appmesh" --home "${APP_DIR}"
EOF
chmod 0755 "${DEST}/start.sh"

# Node state wins over the fresh defaults on an upgrade.
[[ ! -e "${KEPT}/work" ]] || { rm -rf "${APP_DIR}/work"; mv "${KEPT}/work" "${APP_DIR}/work"; }
[[ ! -e "${KEPT}/appmesh.default" ]] || mv "${KEPT}/appmesh.default" "${APP_DIR}/appmesh.default"
# The node state is in place; the EXIT trap must not move it again.
DONE=1

# Best effort: a privileged run enforces the owner; a user run (macOS validation) cannot chown.
chown -R "${RUN_USER}" "${APP_DIR}" "${SCRIPTS_DIR}" "${TOOLS_DIR}" "${DEST}/start.sh" 2>/dev/null ||
    echo "warn: could not chown to ${RUN_USER}; adjust ownership before start"

# The exec steps run inside the container, so they need the mounted path and a
# uid the container can resolve; a numeric --user is already container-ready.
if [[ "${RUN_USER}" =~ ^[0-9]+$ ]]; then
    RUN_SPEC="${RUN_USER}:${RUN_USER}"
else
    RUN_SPEC="\$(id -u ${RUN_USER}):\$(id -g ${RUN_USER})"
fi
echo "packed ${APP_DIR}, ${SCRIPTS_DIR}, ${TOOLS_DIR} and ${DEST}/start.sh from ${IMAGE} (owner ${RUN_USER}); next steps:"
echo "  docker run -d --name <node> --restart always --init -u ${RUN_SPEC} -p <host-port>:6063 -v ${DEST}:/data python:slim-trixie /data/start.sh"
echo "  printf '<password>\n' | docker exec -i -u ${RUN_SPEC} <node> /data/appmesh/script/appmesh-auth.sh set-initial-password"
echo "  docker stop <node> && sudo ${HERE}/apply-role.sh --file ${APP_DIR}/work/config/authorization.yaml task"
echo "  scenario 4 (token): docker start <node>, then issue a token (README 7.5)"
echo "  scenario 6 (anonymous): uncomment APPMESH_REST_AnonymousRoles in ${APP_DIR}/appmesh.default, then: docker start <node>"
