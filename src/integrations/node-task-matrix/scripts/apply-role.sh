#!/usr/bin/env bash
set -euo pipefail
# Binds the docker-operator or task-operator role to the built-in
# appmesh-container-agent principal.
#   apply-role.sh <container-name> docker|task [--grant perm,perm]     (container nodes)
#   apply-role.sh --file <authorization.yaml> docker|task [--grant perm,perm]   (native nodes)
USAGE="usage: apply-role.sh <container-name> docker|task [--grant perm,perm] | --file <authorization.yaml> docker|task [--grant perm,perm]"

MODE=container
TARGET=""
PROFILE=""
GRANT=""
EDITOR_ARGS=()
if [[ "${1:-}" == "--file" ]]; then
    MODE=file
    [[ $# -ge 3 ]] || { echo "${USAGE}" >&2; exit 2; }
    TARGET=$2
    PROFILE=$3
    if [[ $# -ge 5 && "${4:-}" == "--grant" ]]; then GRANT=$5; fi
else
    [[ $# -ge 2 ]] || { echo "${USAGE}" >&2; exit 2; }
    TARGET=$1
    PROFILE=$2
    if [[ $# -ge 4 && "${3:-}" == "--grant" ]]; then GRANT=$4; fi
fi
[[ "${PROFILE}" == "docker" || "${PROFILE}" == "task" ]] || {
    echo "profile must be docker or task: ${PROFILE}" >&2
    exit 1
}
EDITOR_ARGS=("${PROFILE}-operator")
if [[ -n "${GRANT}" ]]; then
    [[ "${GRANT}" =~ ^[a-z0-9-]+(,[a-z0-9-]+)*$ ]] || {
        echo "--grant expects comma-separated permission keys: ${GRANT}" >&2
        exit 1
    }
fi
[[ "${MODE}" == "file" ]] || {
    IMAGE=$(docker inspect -f '{{.Config.Image}}' "${TARGET}")
    WORK_DIR=$(docker inspect -f '{{range .Mounts}}{{if eq .Destination "/opt/appmesh/work"}}{{.Source}}{{end}}{{end}}' "${TARGET}")
    [[ -n "${IMAGE}" && -n "${WORK_DIR}" ]] || {
        echo "cannot resolve image or /opt/appmesh/work mount for ${TARGET}" >&2
        exit 1
    }
}

STOPPED=0
MANAGED=0
cleanup() {
    local rc=$?
    trap - EXIT
    if [[ "${STOPPED}" -eq 1 ]]; then
        if [[ "${MODE}" == "container" ]]; then
            docker start "${TARGET}" >/dev/null || rc=1
        else
            systemctl start appmesh >/dev/null || rc=1
        fi
    fi
    exit "${rc}"
}
trap cleanup EXIT

# File mode also serves hosts without the appmesh.service unit (local validation).
systemd_unit_present() {
    command -v systemctl >/dev/null 2>&1 &&
        systemctl list-unit-files appmesh.service --no-legend 2>/dev/null | grep -q .
}

# The policy file is rewritten by the daemon on exit, so it must be edited
# while the service is stopped.
stop_service() {
    if [[ "${MODE}" == "container" ]]; then
        docker stop "${TARGET}" >/dev/null
    elif systemd_unit_present; then
        systemctl stop appmesh >/dev/null
    else
        echo "warn: no appmesh.service unit found; the daemon may be running and overwrite this edit" >&2
        return 0
    fi
    STOPPED=1
    MANAGED=1
}

start_service() {
    if [[ "${MODE}" == "container" ]]; then
        docker start "${TARGET}" >/dev/null
    elif systemd_unit_present; then
        systemctl start appmesh >/dev/null
    fi
    STOPPED=0
}

# Reads the python editor from stdin; arguments follow the interpreter dash.
run_editor() {
    if [[ "${MODE}" == "container" ]]; then
        docker run --rm -i -u 482 -v "${WORK_DIR}:/work" --entrypoint python3 "${IMAGE}" - "$@"
    else
        python3 - "$@"
    fi
}

editor() {
    local extra=()
    if [[ -n "${GRANT}" ]]; then
        extra=("--grant" "${GRANT}")
    fi
    run_editor "${EDITOR_ARGS[@]}" "$@" ${extra[@]+"${extra[@]}"} <<'PY'
import os
import sys

role_name = sys.argv[1]
path = sys.argv[2]
check_only = "--check" in sys.argv[3:]
# Extra permissions appended to the profile, comma-separated after --grant.
extra_permissions = []
if "--grant" in sys.argv[3:]:
    index = sys.argv[3:].index("--grant")
    if index + 1 >= len(sys.argv[3:]):
        raise SystemExit("--grant needs a comma-separated permission list")
    extra_permissions = [p for p in sys.argv[3:][index + 1].split(",") if p]
try:
    with open(path, "r", encoding="utf-8") as handle:
        lines = handle.read().splitlines()
except OSError as error:
    raise SystemExit("cannot read " + path + ": " + (error.strerror or str(error)))

content_lines = [
    line for line in lines if line.strip() and not line.lstrip().startswith("#") and line.strip() not in ("---", "...")
]
if not content_lines or content_lines[0].strip() != "Authorization:":
    raise SystemExit("authorization policy has no Authorization root: " + path)
if "  principals:" not in lines:
    raise SystemExit("principals section not found in " + path)

# docker-operator manages containers and images; task-operator runs native
# commands only. No docker-image-* permission keeps a principal Docker-unscoped.
profiles = {
    "docker-operator": [
        "app-reg",
        "app-control",
        "app-delete",
        "app-run-sync",
        "app-view",
        "app-output-view",
        "docker-image-view",
        "docker-image-pull",
        "docker-image-delete",
        "host-resource-view",
    ],
    "task-operator": [
        "app-reg",
        "app-control",
        "app-delete",
        "app-run-sync",
        "app-view",
        "app-output-view",
        "host-resource-view",
    ],
}
permissions = profiles[role_name]
for item in extra_permissions:
    if item not in permissions:
        permissions.append(item)
subject = "ChdhcHBtZXNoLWNvbnRhaW5lci1hZ2VudA"

# Locate the roles section and replace or append the role.
roles_start = next((i for i, line in enumerate(lines) if line == "  roles:"), None)
if roles_start is None:
    raise SystemExit("roles section not found in " + path)
roles_end = len(lines)
for i in range(roles_start + 1, len(lines)):
    line = lines[i]
    if line and not line.startswith(" " * 4) and not line.startswith("  #"):
        roles_end = i
        break

for i in range(roles_start + 1, roles_end):
    if lines[i] == "    " + role_name + ":":
        block_end = i + 1
        while block_end < roles_end and (lines[block_end].startswith("      ") or lines[block_end].strip() == ""):
            block_end += 1
        block = ["    " + role_name + ":"] + ["      - " + item for item in permissions]
        lines[i:block_end] = block
        break
else:
    block = ["    " + role_name + ":"] + ["      - " + item for item in permissions]
    lines[roles_end:roles_end] = block

# Locate the appmesh-container-agent principal by its immutable subject and
# replace its role binding.
subject_index = None
for i, line in enumerate(lines):
    if line == "      subject: " + subject:
        subject_index = i
        break
if subject_index is None:
    raise SystemExit("appmesh-container-agent principal not found in " + path)

principal_start = subject_index
while principal_start >= 0 and not (
    lines[principal_start].startswith("    ")
    and not lines[principal_start].startswith("      ")
    and lines[principal_start].endswith(":")
):
    principal_start -= 1
if principal_start < 0:
    raise SystemExit("cannot locate principal block in " + path)
principal_end = len(lines)
for i in range(principal_start + 1, len(lines)):
    if lines[i].startswith("    ") and not lines[i].startswith("      "):
        principal_end = i
        break

replaced = False
i = principal_start + 1
while i < principal_end:
    if lines[i].startswith("      roles:"):
        block = ["      roles: [" + role_name + "]"]
        j = i + 1
        if lines[i].strip() == "roles:":
            while j < principal_end and lines[j].startswith("        "):
                j += 1
        lines[i:j] = block
        replaced = True
        break
    i += 1
if not replaced:
    lines[principal_end:principal_end] = ["      roles: [" + role_name + "]"]

if check_only:
    raise SystemExit(0)

temporary = path + ".tmp"
try:
    policy_stat = os.stat(path)
    with open(temporary, "w", encoding="utf-8") as handle:
        handle.write("\n".join(lines) + "\n")
    os.chmod(temporary, 0o600)
    # Keep the file owner (a root-run editor must not take the daemon user's policy away).
    try:
        os.chown(temporary, policy_stat.st_uid, policy_stat.st_gid)
    except OSError:
        pass
    os.replace(temporary, path)
except OSError as error:
    try:
        os.unlink(temporary)
    except OSError:
        pass
    raise SystemExit("cannot write " + path + ": " + (error.strerror or str(error)))
print(role_name + " role bound to appmesh-container-agent")
PY
}

if [[ "${MODE}" == "container" ]]; then
    POLICY=/work/config/authorization.yaml
else
    POLICY=${TARGET}
    [[ -f "${POLICY}" ]] || { echo "no such file: ${POLICY}" >&2; exit 1; }
fi

editor "${POLICY}" --check

stop_service
editor "${POLICY}"
start_service

if [[ "${MANAGED}" -eq 1 ]]; then
    if [[ "${MODE}" == "container" ]]; then
        echo "started ${TARGET}; wait for the REST listener to become ready"
    else
        echo "started appmesh; wait for the REST listener to become ready"
    fi
fi
