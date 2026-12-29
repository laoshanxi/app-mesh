# shellcheck shell=bash
export APPMESH_HOME="${APPMESH_HOME:-/opt/appmesh}"
export APPMESH_WORK_DIR="${APPMESH_WORK_DIR:-${APPMESH_HOME}/work}"
export APPMESH_URL="${APPMESH_URL:-https://127.0.0.1:6060}"
export APPMESH_WSS="${APPMESH_WSS:-wss://127.0.0.1:6063}"
if [ -z "${APPMESH_CA:-}" ]; then
	if [ -f "${APPMESH_WORK_DIR}/ssl/ca.pem" ]; then
		APPMESH_CA="${APPMESH_WORK_DIR}/ssl/ca.pem"
	else
		APPMESH_CA="${APPMESH_HOME}/ssl/ca.pem"
	fi
fi
export APPMESH_CA
