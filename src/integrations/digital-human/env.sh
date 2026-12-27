# shellcheck shell=bash
# 本机 App Mesh 系统服务连接（默认 /opt/appmesh，可用 APPMESH_HOME / APPMESH_WORK_DIR 覆盖）— 用法: source 本文件
# 开发期曾用的 E2E 沙箱（/private/tmp/appmesh-e2e）已退役，见 DESIGN.md。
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
if [ -z "${APPMESH_BEARER_TOKEN:-}" ]; then
	if ! APPMESH_BEARER_TOKEN="$(bash "${APPMESH_HOME}/script/appmesh-auth.sh" print-initial-password 2>/dev/null | bash "${APPMESH_HOME}/script/appmesh-auth.sh" user-token 2>/dev/null)"; then
		echo "error: 需要 export APPMESH_BEARER_TOKEN（新安装不保存明文口令且默认关闭 password grant；见 Authentication.md）" >&2
		return 1
	fi
	export APPMESH_BEARER_TOKEN
fi
