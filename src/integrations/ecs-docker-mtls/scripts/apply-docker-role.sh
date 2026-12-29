#!/usr/bin/env bash
set -euo pipefail
CONTAINER=${1:?usage: apply-docker-role.sh <container-name>}

IMAGE=$(docker inspect -f '{{.Config.Image}}' "${CONTAINER}")
WORK_DIR=$(docker inspect -f '{{range .Mounts}}{{if eq .Destination "/opt/appmesh/work"}}{{.Source}}{{end}}{{end}}' "${CONTAINER}")
[[ -n "${IMAGE}" && -n "${WORK_DIR}" ]] || {
    echo "cannot resolve image or /opt/appmesh/work mount for ${CONTAINER}" >&2
    exit 1
}

STOPPED=0
cleanup() {
    local rc=$?
    trap - EXIT
    if [[ "${STOPPED}" -eq 1 ]]; then
        if ! docker start "${CONTAINER}" >/dev/null; then
            echo "failed to restart ${CONTAINER}" >&2
            if [[ ${rc} -eq 0 ]]; then
                rc=1
            fi
        fi
    fi
    exit "${rc}"
}
trap cleanup EXIT

run_editor() {
    docker run --rm -i -u 482 -v "${WORK_DIR}:/work" --entrypoint python3 "${IMAGE}" - "$@" <<'PY'
import os
import sys

path = "/work/config/authorization.yaml"
check_only = "--check" in sys.argv[1:]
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

role_name = "docker-operator"
permissions = [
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
]
subject = "ChdhcHBtZXNoLWNvbnRhaW5lci1hZ2VudA"

# Locate the roles section and replace or append docker-operator.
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
# replace its role binding with docker-operator.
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
    with open(temporary, "w", encoding="utf-8") as handle:
        handle.write("\n".join(lines) + "\n")
    os.chmod(temporary, 0o600)
    os.replace(temporary, path)
except OSError as error:
    try:
        os.unlink(temporary)
    except OSError:
        pass
    raise SystemExit("cannot write " + path + ": " + (error.strerror or str(error)))
print("docker-operator role bound to appmesh-container-agent")
PY
}

run_editor --check

docker stop "${CONTAINER}" >/dev/null
STOPPED=1

run_editor

docker start "${CONTAINER}" >/dev/null
STOPPED=0
echo "started ${CONTAINER}; wait for the REST listener to become ready"
