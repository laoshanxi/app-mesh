#!/usr/bin/env bash
set -euo pipefail
# Packs the case-6 portable node: copies the App Mesh runtime out of the
# CI-published image into <dest>/appmesh, adds the python task scripts as
# <dest>/scripts, and installs the appmesh.service systemd unit.
#   pack-case6.sh [--image laoshanxi/appmesh:latest] [--dest /data] [--user admin] [--force]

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
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)

if [[ -e "${APP_DIR}" || -e "${SCRIPTS_DIR}" ]]; then
    [[ "${FORCE}" -eq 1 ]] || { echo "${APP_DIR} or ${SCRIPTS_DIR} exists; pass --force to replace" >&2; exit 1; }
fi

CID=$(docker create "${IMAGE}")
STAGE=$(mktemp -d)
KEPT=$(mktemp -d)
trap 'docker rm -f "${CID}" >/dev/null 2>&1 || true; rm -rf "${STAGE}" "${KEPT}"' EXIT
docker cp "${CID}:/opt/appmesh" "${STAGE}"

# --force is an upgrade: keep the node state (work dir, operator env file) across the replacement.
if [[ -e "${APP_DIR}" ]]; then
    [[ ! -e "${APP_DIR}/work" ]] || mv "${APP_DIR}/work" "${KEPT}/work"
    [[ ! -e "${APP_DIR}/appmesh.default" ]] || mv "${APP_DIR}/appmesh.default" "${KEPT}/appmesh.default"
    rm -rf "${APP_DIR:?}" "${SCRIPTS_DIR:?}"
fi
mkdir -p "${DEST}" "${SCRIPTS_DIR}"
mv "${STAGE}/appmesh" "${APP_DIR}"
cp "${HERE}/../python-tasks/"*.py "${SCRIPTS_DIR}/"

cat > "${APP_DIR}/appmesh.default" <<EOF
# Case-6 portable node: plain HTTP, no client certificates.
APPMESH_REST_SSL_SSLEnabled=false
APPMESH_REST_RestListenAddress=0.0.0.0
APPMESH_WORK_DIR=${APP_DIR}/work
# The role must exist at startup: uncomment after apply-role.sh wrote task-operator, then restart.
#APPMESH_REST_AnonymousRoles=task-operator
EOF

cat > "${APP_DIR}/appmesh.service" <<EOF
[Unit]
Description=App Mesh (case-6 portable node in ${APP_DIR})
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=${RUN_USER}
EnvironmentFile=-${APP_DIR}/appmesh.default
WorkingDirectory=${APP_DIR}
ExecStart=${APP_DIR}/bin/appmesh
ExecReload=/bin/kill -HUP \$MAINPID
Restart=always
RestartSec=2
StartLimitIntervalSec=0
StartLimitBurst=0
KillMode=control-group

[Install]
WantedBy=multi-user.target
EOF

# Node state wins over the fresh defaults on an upgrade.
[[ ! -e "${KEPT}/work" ]] || { rm -rf "${APP_DIR}/work"; mv "${KEPT}/work" "${APP_DIR}/work"; }
[[ ! -e "${KEPT}/appmesh.default" ]] || mv "${KEPT}/appmesh.default" "${APP_DIR}/appmesh.default"

# Best effort: a privileged run enforces the owner; a user run (macOS validation) cannot chown.
chown -R "${RUN_USER}" "${APP_DIR}" "${SCRIPTS_DIR}" 2>/dev/null ||
    echo "warn: could not chown to ${RUN_USER}; adjust ownership before start"

if [[ -d /etc/systemd/system ]]; then
    install -m 644 "${APP_DIR}/appmesh.service" /etc/systemd/system/appmesh.service
    systemctl daemon-reload || true
else
    echo "no /etc/systemd/system here; the unit stays at ${APP_DIR}/appmesh.service"
fi

echo "packed ${APP_DIR} and ${SCRIPTS_DIR} from ${IMAGE} (user ${RUN_USER}); next steps:"
echo "  sudo systemctl enable --now appmesh"
echo "  printf '<password>\n' | sudo -u ${RUN_USER} ${APP_DIR}/script/appmesh-auth.sh set-initial-password"
echo "  sudo ${HERE}/apply-role.sh --file ${APP_DIR}/work/config/authorization.yaml task"
echo "  open APPMESH_REST_AnonymousRoles in ${APP_DIR}/appmesh.default, then: sudo systemctl restart appmesh"
