#!/usr/bin/env bash
# 数字人 team 自建部署脚本（R4）—— 为一个 team 生成并注册全套 App。
#
# 用法:
#   bash setup.sh --team demo
#   bash setup.sh --team sre --kb-dir /data/sre-kb          # 指定团队自己的知识库目录
#   bash setup.sh --team demo --no-agent                    # 只部署技能，不部署大脑
#
# 可用环境变量覆盖默认值:
#   APPMESH_URL / APPMESH_WSS / APPMESH_CA  连接与部署引导
#   APPMESH_BEARER_TOKEN          可选部署 token；未设时沿用本机 `appm logon` 会话
#   DH_TOKEN_URL / DH_CLIENT_CREDENTIAL_FILE
#                                  运行时 provider 的认证端点与客户端凭据来源
#   DH_PYTHON      建 venv 用的 Python（需 >=3.10，默认 python3.14）
set -euo pipefail

TEAM="" KB_DIR="" NO_AGENT=0
while [ $# -gt 0 ]; do
	case "$1" in
	--team) TEAM="${2:?}"; shift 2 ;;
	--kb-dir) KB_DIR="${2:?}"; shift 2 ;;
	--no-agent) NO_AGENT=1; shift ;;
	*) echo "unknown option: $1" >&2; exit 1 ;;
	esac
done
[ -n "$TEAM" ] || { grep '^#' "$0" | sed 's/^# \{0,1\}//'; exit 1; }
[[ "$TEAM" =~ ^[a-z][a-z0-9-]{0,30}$ ]] || { echo "error: team 名只允许小写字母/数字/连字符: $TEAM" >&2; exit 1; }

PKG="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$PKG/../../.." && pwd)"
LLM_DIR="$REPO_ROOT/src/apps/llm-agent"
[ -d "$LLM_DIR/llm_agent" ] || { echo "error: 找不到 llm-agent 包: $LLM_DIR" >&2; exit 1; }

RUNTIME="$PKG/runtime"
TEAM_RT="$RUNTIME/$TEAM"
KB_DIR="${KB_DIR:-$PKG/data/kb}"
[ -d "$KB_DIR" ] || { echo "error: 知识库目录不存在: $KB_DIR" >&2; exit 1; }

APPMESH_HOME="${APPMESH_HOME:-/opt/appmesh}"
APPMESH_WORK_DIR="${APPMESH_WORK_DIR:-${APPMESH_HOME}/work}"
APPMESH_URL="${APPMESH_URL:-https://127.0.0.1:6060}"
APPMESH_WSS="${APPMESH_WSS:-wss://127.0.0.1:6063}"
if [ -z "${APPMESH_CA:-}" ]; then
	if [ -f "${APPMESH_WORK_DIR}/ssl/ca.pem" ]; then
		APPMESH_CA="${APPMESH_WORK_DIR}/ssl/ca.pem"
	else
		APPMESH_CA="${APPMESH_HOME}/ssl/ca.pem"
	fi
fi
AUTH_SCRIPT="${DH_AUTH_SCRIPT:-${APPMESH_HOME}/script/appmesh-auth.sh}"
TOKEN_URL="${DH_TOKEN_URL:-http://127.0.0.1:6065}"
IM_PORT="${DH_IM_PORT:-7070}"
# IM 适配器默认只听本机回环；对外暴露必须同时配 DH_IM_TOKEN（适配器端点鉴权）
IM_BIND="${DH_IM_BIND:-127.0.0.1}"
IM_TOKEN="${DH_IM_TOKEN:-}"
TCP_API="${DH_TCP_API:-127.0.0.1:6062}"
# ---- 运行时机器身份：client_credentials ----
# 运行时凭据 = SDK ClientCredentialsProvider + 600 权限凭据文件（每次授予时重读，
# 客户端 secret 轮换免重启）。凭据来自打包的 appmesh-digital-human 机密客户端。
CLIENT_ID="appmesh-digital-human"
CLIENT_FILE="$TEAM_RT/dh-client.credentials"
mkdir -p "$TEAM_RT"
TMP_CLIENT="$(mktemp "$TEAM_RT/.dh-client.XXXXXX")" || {
	echo "error: 无法创建运行时凭据临时文件" >&2
	exit 1
}
chmod 600 "$TMP_CLIENT"
if [ -n "${DH_CLIENT_CREDENTIAL_FILE:-}" ]; then
	if ! cat "$DH_CLIENT_CREDENTIAL_FILE" > "$TMP_CLIENT"; then
		rm -f "$TMP_CLIENT"
		echo "error: 无法读取 DH_CLIENT_CREDENTIAL_FILE=$DH_CLIENT_CREDENTIAL_FILE" >&2
		exit 1
	fi
elif [ -r "${APPMESH_WORK_DIR}/auth/secrets/digital-human-client" ]; then
	cat "${APPMESH_WORK_DIR}/auth/secrets/digital-human-client" > "$TMP_CLIENT"
elif [ -r "${APPMESH_HOME}/work/auth/secrets/digital-human-client" ]; then
	cat "${APPMESH_HOME}/work/auth/secrets/digital-human-client" > "$TMP_CLIENT"
elif ! bash "$AUTH_SCRIPT" service-client-secret "$CLIENT_ID" > "$TMP_CLIENT" 2>/dev/null; then
	rm -f "$TMP_CLIENT"
	echo "error: 无法读取 $CLIENT_ID 的客户端凭据。" >&2
	echo "       请在认证服务主机执行: sudo $AUTH_SCRIPT service-client-secret $CLIENT_ID > $CLIENT_FILE && chmod 600 $CLIENT_FILE" >&2
	echo "       然后重跑本脚本，或 export DH_CLIENT_CREDENTIAL_FILE=<凭据文件路径>." >&2
	exit 1
fi
mv -f "$TMP_CLIENT" "$CLIENT_FILE"
chmod 600 "$CLIENT_FILE"
credential_value() {
	awk -F= -v wanted="$1" '$1 == wanted {sub(/^[^=]*=/, ""); print; found=1; exit} END {if (!found) exit 1}' "$CLIENT_FILE"
}
credential_client_id=$(credential_value client_id) || {
	echo "error: $CLIENT_FILE 缺少 client_id" >&2
	exit 1
}
credential_secret=$(credential_value secret) || {
	echo "error: $CLIENT_FILE 缺少 secret" >&2
	exit 1
}
[ "$credential_client_id" = "$CLIENT_ID" ] || {
	echo "error: $CLIENT_FILE 的 client_id 是 $credential_client_id，期望 $CLIENT_ID" >&2
	exit 1
}
TOKEN_ENDPOINT="${TOKEN_URL%/}"
case "$TOKEN_ENDPOINT" in
	*/auth/token) ;;
	*) TOKEN_ENDPOINT="${TOKEN_ENDPOINT}/auth/token" ;;
esac
if curl -s --max-time 10 -X POST "$TOKEN_ENDPOINT" \
	-u "$credential_client_id:$credential_secret" \
	-d 'grant_type=client_credentials' \
	-d 'scope=audience:server:client_id:appmesh-api' | grep -q access_token; then
	echo "==> 运行时凭据: 客户端 $credential_client_id（角色 digital-human）"
else
	CRED_BROKEN=1
	echo "    警告: $CLIENT_ID 的 client_credentials 探测失败 — 运行时无凭据，" >&2
	echo "    IM 适配器与技能将无法认证（启动即失败）。确认认证服务可达且 Dex 已重启加载客户端凭据。" >&2
fi
credential_secret=""

# ---- venv（claude-agent-sdk 需要 Python >= 3.10）----
VENV="$RUNTIME/venv"
if [ ! -x "$VENV/bin/python" ]; then
	echo "==> 创建 venv (${DH_PYTHON:-python3.14})"
	"${DH_PYTHON:-python3.14}" -m venv "$VENV"
fi
echo "==> 安装依赖（appmesh + claude-agent-sdk）"
"$VENV/bin/pip" install -q --disable-pip-version-check --upgrade pip
"$VENV/bin/pip" install -q --disable-pip-version-check -r "$LLM_DIR/requirements.txt" "appmesh>=3.2.15" # 3.2.15 起提供 ClientCredentialsProvider

mkdir -p "$TEAM_RT/workspace" "$TEAM_RT/apps"

render() { # render <模板> <输出>
	sed \
		-e "s|@TEAM@|$TEAM|g" \
		-e "s|@PKG@|$PKG|g" \
		-e "s|@RUNTIME@|$TEAM_RT|g" \
		-e "s|@WORKSPACE@|$TEAM_RT/workspace|g" \
		-e "s|@KB_DIR@|$KB_DIR|g" \
		-e "s|@VENV_PY@|$VENV/bin/python|g" \
		-e "s|@LLM_DIR@|$LLM_DIR|g" \
		-e "s|@TCP_API@|$TCP_API|g" \
	-e "s|@HOME@|$HOME|g" \
	-e "s|@TOKEN_URL@|$TOKEN_URL|g" \
	-e "s|@CLIENT_CREDENTIAL_FILE@|$CLIENT_FILE|g" \
		-e "s|@APPMESH_URL@|$APPMESH_URL|g" \
		-e "s|@APPMESH_CA@|$APPMESH_CA|g" \
		-e "s|@IM_PORT@|$IM_PORT|g" \
	-e "s|@IM_BIND@|$IM_BIND|g" \
	-e "s|@IM_TOKEN@|$IM_TOKEN|g" \
		"$1" > "$2"
}

# ---- 技能 App ----
for tpl in kb-search jira-query sys-info oa-approval ops-action; do
	render "$PKG/apps/$tpl.yaml" "$TEAM_RT/apps/$tpl.yaml"
	echo "==> 注册技能 App: $TEAM-$tpl"
	appm -H "$APPMESH_WSS" add -D "$TEAM_RT/apps/$tpl.yaml" -f >/dev/null
done

# ---- IM 适配器 App（P1-1 mock 模式）----
render "$PKG/apps/im-adapter.yaml" "$TEAM_RT/apps/im-adapter.yaml"
echo "==> 注册 IM 适配器: $TEAM-im-adapter (端口 $IM_PORT)"
appm -H "$APPMESH_WSS" add -D "$TEAM_RT/apps/im-adapter.yaml" -f >/dev/null

# ---- 大脑 App（复用 src/apps/llm-agent）----
if [ "$NO_AGENT" -eq 0 ]; then
	# R3: 复用本机 Claude Code 的模型配置（~/.claude/settings.json 的 env 块）；
	# 没有则渲染为空，后续可手工编辑 runtime/<team>/apps/agent.yaml 或用 -z 注入密钥。
	_val() { python3 - "$1" <<'PY'
import json, os, sys
try:
    env = json.load(open(os.path.expanduser("~/.claude/settings.json"))).get("env", {})
except Exception:
    env = {}
print(env.get(sys.argv[1], ""))
PY
	}
	sed \
		-e "s|@ANTHROPIC_BASE_URL@|$(_val ANTHROPIC_BASE_URL)|" \
		-e "s|@ANTHROPIC_HAIKU@|$(_val ANTHROPIC_DEFAULT_HAIKU_MODEL)|" \
		-e "s|@ANTHROPIC_SONNET@|$(_val ANTHROPIC_DEFAULT_SONNET_MODEL)|" \
		-e "s|@ANTHROPIC_OPUS@|$(_val ANTHROPIC_DEFAULT_OPUS_MODEL)|" \
		-e "s|@API_TIMEOUT_MS@|$(_val API_TIMEOUT_MS)|" \
		-e "s|@AUTO_COMPACT_WINDOW@|$(_val CLAUDE_CODE_AUTO_COMPACT_WINDOW)|" \
		"$PKG/apps/agent.yaml" > "$TEAM_RT/apps/agent.yaml.tmpl"
	render "$TEAM_RT/apps/agent.yaml.tmpl" "$TEAM_RT/apps/agent.yaml"
	rm -f "$TEAM_RT/apps/agent.yaml.tmpl"
	AUTH_TOKEN="$(_val ANTHROPIC_AUTH_TOKEN)"
	echo "==> 注册大脑 App: $TEAM-agent"
	if [ -n "$AUTH_TOKEN" ]; then
		appm -H "$APPMESH_WSS" add -D "$TEAM_RT/apps/agent.yaml" -z "ANTHROPIC_AUTH_TOKEN=$AUTH_TOKEN" -f >/dev/null
	else
		echo "    警告: 本机未找到 ANTHROPIC_AUTH_TOKEN（~/.claude/settings.json），大脑未配密钥"
		appm -H "$APPMESH_WSS" add -D "$TEAM_RT/apps/agent.yaml" -f >/dev/null
	fi
	# appm add -D 会把含 secret_env 的完整定义回写到 -D 文件，收紧权限防止本机泄漏
	chmod 600 "$TEAM_RT/apps/agent.yaml" 2>/dev/null || true
fi

# ---- Workflow 示例（复用 Workflow 引擎）----
render "$PKG/workflows/daily-digest.yaml" "$TEAM_RT/apps/daily-digest.yaml"
echo "==> 注册 Workflow: $TEAM-daily-digest"
appm -H "$APPMESH_WSS" workflow add -f "$TEAM_RT/apps/daily-digest.yaml" >/dev/null || \
	echo "    （workflow 注册失败可稍后手动重试，不影响技能与大脑）"

# ---- 技能清单（写进大脑 system prompt 引用的位置）----
cat > "$TEAM_RT/SKILL_CATALOG.md" <<EOF
# $TEAM 数字人技能清单

调用方式: \`bash $PKG/skill <名称> '<JSON>'\`，返回 JSON。

## kb-search — 检索知识库（制度/流程/指南，语义检索）
\`{"query": "报销 流程", "top_k": 3}\`

## jira-query — 查询工单（mock 数据）
\`{"action": "search", "assignee": "zhangsan", "status": "open"}\` 或 \`{"action": "get", "key": "OPS-101"}\`

## sys-info — 查询节点状态
\`{}\`

## oa-approval — 审批登记与确认
创建: \`{"action": "create", "title": "重启订单服务", "requester": "zhangsan", "risk": "high"}\`
确认: \`{"action": "approve", "id": "AP-xxxx", "by": "wangwu"}\`（或 reject）
查询: \`{"action": "status", "id": "AP-xxxx"}\` / 列表: \`{"action": "list", "pending_only": true}\`

## ops-action — 运维操作（高危走审批闸门）
低危直查: \`{"action": "status-check", "service": "nginx"}\`
高危重启: 先 \`{"action": "restart-service", "service": "nginx", "requester": "zhangsan"}\` 会返回 approval_required 和 approval_id；
等 oa-approval approve 之后，携带 approval_id 重试同一请求才会执行。
EOF

if [ "${CRED_BROKEN:-0}" -eq 1 ]; then
	echo "error: 运行时凭据不可用（见上方警告）— 部署未完成，IM 适配器与技能将无法认证。" >&2
	exit 1
fi
echo
echo "部署完成: team=$TEAM"
echo "  冒烟: cd $PKG && $VENV/bin/python chat.py --team $TEAM --skill sys-info '{}'"
[ "$NO_AGENT" -eq 0 ] && echo "  聊天: $VENV/bin/python chat.py --team $TEAM"
echo "  流水线: appm -H $APPMESH_WSS workflow run $TEAM-daily-digest -f"
