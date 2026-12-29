#!/usr/bin/env bash
# Run exhaustive formal property checks for the workflow DAG TopoSort on the
# real Go source via a go test overlay (no repository files are modified).
set -euo pipefail

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
SKILL_DIR="$(dirname "${SCRIPT_DIR}")"
REPO_ROOT="$(CDPATH= cd -- "${SCRIPT_DIR}/../../../.." && pwd -P)"
HARNESS="${SKILL_DIR}/harness/formal_topo_test.go"
PACKAGE_DIR="${REPO_ROOT}/src/apps/workflow/internal/dag"
VIRTUAL_TEST="${PACKAGE_DIR}/zz_formal_topo_test.go"

if [[ ! -f "${HARNESS}" ]]; then
    echo "error: harness missing: ${HARNESS}" >&2
    exit 2
fi
if [[ ! -f "${PACKAGE_DIR}/dag.go" ]]; then
    echo "error: covered source missing: ${PACKAGE_DIR}/dag.go" >&2
    exit 2
fi

SYNC_COMMIT="b21edf7c9fddf97a461f7c8cb904f498617dd51e"
if git -C "${REPO_ROOT}" diff --quiet "${SYNC_COMMIT}" -- \
    src/apps/workflow/internal/dag/dag.go src/apps/workflow/internal/models/models.go 2>/dev/null; then
    echo "sync: covered files match ${SYNC_COMMIT}" >&2
else
    echo "sync: WARNING covered files differ from ${SYNC_COMMIT}; confirm the properties still describe the code before trusting a pass" >&2
fi

TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/appmesh-formal-dag.XXXXXX")"
trap 'rm -rf "${TMP_DIR}"' EXIT
OVERLAY="${TMP_DIR}/overlay.json"
python3 - "${VIRTUAL_TEST}" "${HARNESS}" "${OVERLAY}" <<'PY'
import json, sys
virtual, real, out = sys.argv[1], sys.argv[2], sys.argv[3]
with open(out, "w") as handle:
    json.dump({"Replace": {virtual: real}}, handle)
PY

cd "${REPO_ROOT}/src/apps/workflow"
go test -overlay "${OVERLAY}" -count=1 -run '^TestFormalTopoSortExhaustive$' -v ./internal/dag
