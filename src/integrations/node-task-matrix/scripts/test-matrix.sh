#!/usr/bin/env bash
# Functional and load battery for the 6 deployment scenarios, driven by the
# Java control side. usage: test-matrix.sh <control.properties> [node ...]
set -uo pipefail
CFG=${1:?usage: test-matrix.sh <control.properties> [node ...]}
shift || true
NODES=${*:-ecs1 ecs2 ecs3 ecs4 ecs5 ecs6}
JAVA_BIN=${JAVA_BIN:-java}
HERE=$(cd "$(dirname "$0")" && pwd)
CP="${HERE}/../java-control/target/classes:${HERE}/../java-control/target/lib/*"
PASS=0
FAIL=0
RUN_ID=$$

run() { "${JAVA_BIN}" -cp "${CP}" control.AppControl --config "${CFG}" "$@"; }

# Drop the SDK's per-request TLS noise from captured output before showing it.
scrub() { grep -v 'BouncyCastle\|createSSLContext' || true; }

ok() { PASS=$((PASS + 1)); echo "PASS $1"; }
bad() { FAIL=$((FAIL + 1)); echo "FAIL $1"; echo "      output: $(echo "$2" | tail -2 | tr '\n' ' ')"; }

expect_ok() {
    local name=$1 out rc
    shift
    out=$(run "$@" 2>&1)
    rc=$?
    if [ "${rc}" -eq 0 ]; then
        ok "$name"
    else
        bad "$name" "$(echo "${out}" | scrub)"
    fi
}

expect_fail() {
    local name=$1 out rc
    shift
    out=$(run "$@" 2>&1)
    rc=$?
    if [ "${rc}" -eq 0 ]; then
        bad "$name (expected rejection)" "$(echo "${out}" | scrub)"
    else
        ok "$name"
    fi
}

expect_output() {
    local name=$1 needle=$2
    shift 2
    local out
    out=$(run "$@" 2>&1 | grep -v 'BouncyCastle\|createSSLContext') || true
    if echo "${out}" | grep -q "${needle}"; then
        ok "$name"
    else
        bad "$name (missing '${needle}')" "${out}"
    fi
}

is_native() { [ "$1" = "ecs3" ] || [ "$1" = "ecs4" ] || [ "$1" = "ecs5" ] || [ "$1" = "ecs6" ]; }

# Group D names specific nodes; a single-node run skips their cases.
selected() {
    for node in ${NODES}; do
        [ "$1" = "${node}" ] && return 0
    done
    return 1
}

echo "=== A. functional lifecycle per scenario ==="
for node in ${NODES}; do
    if is_native "${node}"; then
        expect_ok     "A/${node} register-native shell"   --node "${node}" register-native "sh-${node}" "echo started-${node}; sleep 600"
        expect_ok     "A/${node} status"                  --node "${node}" status "sh-${node}"
        expect_ok     "A/${node} health"                  --node "${node}" health "sh-${node}"
        expect_output "A/${node} logs show start marker"  "started-${node}" --node "${node}" logs "sh-${node}"
        expect_ok     "A/${node} stop"                    --node "${node}" stop "sh-${node}"
        expect_ok     "A/${node} start"                   --node "${node}" start "sh-${node}"
        expect_ok     "A/${node} restart"                 --node "${node}" restart "sh-${node}"
        expect_ok     "A/${node} delete"                  --node "${node}" delete "sh-${node}"
        expect_output "A/${node} run-native python"       "42" --node "${node}" run-native "python3 -c 'print(6*7)'"
        expect_ok     "A/${node} register-native with env" --node "${node}" register-native "env-${node}" 'echo marker=$MATRIX_MARKER; sleep 300' --env "MATRIX_MARKER=env-ok"
        expect_output "A/${node} env visible in logs"     "env-ok" --node "${node}" logs "env-${node}"
        expect_ok     "A/${node} delete env app"          --node "${node}" delete "env-${node}"
        expect_ok     "A/${node} register-native interval" --node "${node}" register-native "tick-${node}" "echo tick" --interval 2
        sleep 6
        expect_output "A/${node} interval app ticked"     "tick" --node "${node}" logs "tick-${node}"
        expect_ok     "A/${node} delete interval app"     --node "${node}" delete "tick-${node}"
        expect_fail   "A/${node} docker app rejected (no Docker endpoint)" --node "${node}" register "probe-${node}" alpine:latest "sleep 60"
    else
        expect_ok     "A/${node} register container"      --node "${node}" register "app-${node}" alpine:latest "sleep 600"
        expect_ok     "A/${node} status"                  --node "${node}" status "app-${node}"
        expect_ok     "A/${node} health"                  --node "${node}" health "app-${node}"
        expect_ok     "A/${node} stop"                    --node "${node}" stop "app-${node}"
        expect_ok     "A/${node} start"                   --node "${node}" start "app-${node}"
        expect_ok     "A/${node} restart"                 --node "${node}" restart "app-${node}"
        expect_ok     "A/${node} delete"                  --node "${node}" delete "app-${node}"
        expect_output "A/${node} one-shot container run"  "ctrl-hello" --node "${node}" run alpine:latest "echo ctrl-hello" --timeout 60
        expect_fail   "A/${node} native app rejected (Docker-scoped)" --node "${node}" register-native "probe-${node}" "echo hi"
    fi
done

echo "=== B. batch load per node ==="
for node in ${NODES}; do
    if is_native "${node}"; then
        expect_ok "B/${node} batch-run 100 python one-shots" --node "${node}" batch-run --tasks 100 --concurrency 8 --type python --cleanup
        expect_ok "B/${node} register-many 30 python"        --node "${node}" register-many --count 30 --type python --seconds 300
    else
        expect_ok "B/${node} batch-run 50 container one-shots" --node "${node}" batch-run --tasks 50 --concurrency 8 --cleanup
        expect_ok "B/${node} register-many 30 containers"      --node "${node}" register-many --count 30 --seconds 300
    fi
    expect_ok "B/${node} health load-1"                  --node "${node}" health load-1
    expect_ok "B/${node} health load-30"                 --node "${node}" health load-30
    expect_ok "B/${node} restart load-1 mid-life"        --node "${node}" restart load-1
    expect_ok "B/${node} health load-1 after restart"    --node "${node}" health load-1
    expect_ok "B/${node} delete-many load"               --node "${node}" delete-many --prefix load
done

echo "=== B. mixed concurrent load on all nodes ==="
PIDS=""
for node in ${NODES}; do
    if is_native "${node}"; then
        run --node "${node}" batch-run --tasks 60 --concurrency 6 --type shell --cleanup >"/tmp/matrix-${RUN_ID}-${node}.log" 2>&1 &
    else
        run --node "${node}" batch-run --tasks 30 --concurrency 6 --cleanup >"/tmp/matrix-${RUN_ID}-${node}.log" 2>&1 &
    fi
    PIDS="${PIDS} $!"
done
MIXED_RC=0
for pid in ${PIDS}; do
    wait "${pid}" || MIXED_RC=1
done
for node in ${NODES}; do
    if grep -q 'failed=0' "/tmp/matrix-${RUN_ID}-${node}.log" && ! grep -qE 'badExit=[1-9]|badOutput=[1-9]' "/tmp/matrix-${RUN_ID}-${node}.log"; then
        ok "B/mixed ${node}"
        grep 'batch-run total' "/tmp/matrix-${RUN_ID}-${node}.log" | sed 's/^/      /'
    else
        bad "B/mixed ${node}" "$(cat "/tmp/matrix-${RUN_ID}-${node}.log")"
    fi
done
if [ "${MIXED_RC}" -eq 0 ]; then ok "B/mixed all nodes exit 0"; else bad "B/mixed all nodes exit 0" "one node batch failed"; fi

# Fleet dispatch: without --node the total splits across nodes by free memory and CPU.
# Verify the allocation table itself: the per-node tasks= shares must exist and sum to total.
FLEET_OUT=$(run batch-run --tasks 6 --concurrency 2 --type shell --cleanup 2>&1)
FLEET_RC=$?
FLEET_OUT=$(echo "${FLEET_OUT}" | scrub)
FLEET_SUM=$(echo "${FLEET_OUT}" | awk '/^  [^ ]+ free_mem_mb=/{sub(".*tasks=","");s+=$0} END{print s+0}')
FLEET_NODES=$(echo "${FLEET_OUT}" | grep -c '^  [^ ]* free_mem_mb=' || true)
if [ "${FLEET_RC}" -eq 0 ] && echo "${FLEET_OUT}" | grep -q '^dispatch batch-run: total=6 nodes=' \
    && [ "${FLEET_SUM}" -eq 6 ] && [ "${FLEET_NODES}" -ge 1 ]; then
    ok "B/fleet batch-run split by free resources (shares sum to total)"
    echo "${FLEET_OUT}" | grep '^  ' | sed 's/^/      /'
else
    bad "B/fleet batch-run split by free resources" "rc=${FLEET_RC} nodes=${FLEET_NODES} task-sum=${FLEET_SUM}; ${FLEET_OUT}"
fi

echo "=== C. permission negatives ==="
for node in ecs3 ecs4 ecs5 ecs6; do
    if is_native "${node}" && selected "${node}"; then
        expect_fail "C/${node} docker image API denied" --node "${node}" images
    fi
done
for node in ecs1 ecs2; do
    if ! is_native "${node}" && selected "${node}"; then
        expect_fail "C/${node} native register denied" --node "${node}" register-native "neg-${node}" "echo hi"
    fi
done

echo "=== D. task metadata, kill, results, cgroup guard ==="
if selected ecs3; then
    expect_ok     "D/ecs3 register-native with metadata" --node ecs3 register-native "md-ecs3" "sleep 300" --metadata '{"task_id":"MD-1","job":"matrix"}'
    expect_output "D/ecs3 metadata read back" "MD-1" --node ecs3 status md-ecs3
    expect_ok     "D/ecs3 kill (SIGKILL + remove)" --node ecs3 kill md-ecs3
    expect_fail   "D/ecs3 killed app is gone" --node ecs3 status md-ecs3
fi
if selected ecs1; then
    expect_ok     "D/ecs1 register container with metadata" --node ecs1 register "md-ecs1" alpine:latest "sleep 300" --metadata '{"task_id":"MD-2"}'
    expect_output "D/ecs1 metadata read back" "MD-2" --node ecs1 status md-ecs1
    expect_ok     "D/ecs1 kill container task" --node ecs1 kill md-ecs1
fi
if selected ecs3; then
    expect_fail   "D/ecs3 cgroup limit rejected without delegation" --node ecs3 register-native "cg-ecs3" "sleep 60" --memory-mb 64 --cpu-shares 512
    expect_ok     "D/ecs3 register task exiting 7" --node ecs3 register-native "rc-ecs3" 'echo rc-marker; exit 7' --metadata '{"task_id":"RC-7"}'
    sleep 3
    expect_output "D/ecs3 result exit code 7"     "exit=7" --node ecs3 result rc-ecs3
    expect_output "D/ecs3 result log output"      "rc-marker" --node ecs3 result rc-ecs3
    expect_ok     "D/ecs3 delete exited task" --node ecs3 delete rc-ecs3
fi
# Case-6 specifics: anonymous principal and the co-located /data/scripts tasks.
if selected ecs6; then
    expect_output "D/ecs6 anonymous principal"   "system:anonymous" --node ecs6 permissions
    expect_output "D/ecs6 bundled script one-shot" "case6-job-ok" --node ecs6 run-native "python3 /data/scripts/job.py"
    expect_ok     "D/ecs6 register bundled worker" --node ecs6 register-native "worker-ecs6" "python3 /data/scripts/worker.py"
    expect_output "D/ecs6 bundled worker logs"   "case6-worker-started" --node ecs6 logs worker-ecs6
    expect_ok     "D/ecs6 kill bundled worker"   --node ecs6 kill worker-ecs6
fi

echo "=== E. optional stress probes (NTM_STRESS=1; report-only, does not affect the exit code) ==="
PROBE_FOUND=0
if [ "${NTM_STRESS:-0}" = "1" ]; then
    first_docker=""
    first_native=""
    for node in ${NODES}; do
        if is_native "${node}"; then
            [ -z "${first_native}" ] && first_native=${node}
        else
            [ -z "${first_docker}" ] && first_docker=${node}
        fi
    done

    # D5: concurrent image pulls pin REST workers; a canary request stalls (baseline ~0.1 s).
    if [ -n "${first_docker}" ]; then
        echo "-- D5 ${first_docker}: 10 concurrent docker image pulls vs canary latency"
        for _ in 1 2 3 4 5 6 7 8 9 10; do
            run --node "${first_docker}" image-pull busybox:latest --timeout 300 >/dev/null 2>&1 &
        done
        CANARY_START=$(date +%s)
        run --node "${first_docker}" resources >/dev/null 2>&1
        CANARY_S=$(( $(date +%s) - CANARY_START ))
        wait
        run --node "${first_docker}" image-remove busybox:latest >/dev/null 2>&1 || true
        if [ "${CANARY_S}" -ge 5 ]; then
            echo "PROBE D5: REPRODUCED (canary ${CANARY_S}s under pull storm)"
            PROBE_FOUND=$((PROBE_FOUND + 1))
        else
            echo "PROBE D5: not reproduced (canary ${CANARY_S}s)"
        fi

        # O4: daemon restart during a docker one-shot run leaves the run container orphaned.
        echo "-- O4 ${first_docker}: daemon restart during a live docker one-shot run"
        run --node "${first_docker}" run alpine:latest 'sleep 90' --timeout 120 >/dev/null 2>&1 &
        O4_PID=$!
        sleep 5
        docker restart "${first_docker}" >/dev/null
        wait "${O4_PID}" || true
        sleep 2
        O4_ORPHANS=$(docker ps --format '{{.ID}} {{.Command}}' | grep 'sleep 90' || true)
        if [ -n "${O4_ORPHANS}" ]; then
            echo "PROBE O4: REPRODUCED (orphaned run container(s) after daemon restart)"
            PROBE_FOUND=$((PROBE_FOUND + 1))
        else
            echo "PROBE O4: not reproduced"
        fi
        echo "${O4_ORPHANS}" | awk 'NF{print $1}' | while read -r cid; do docker rm -f "${cid}" >/dev/null 2>&1; done
    fi

    # O5: daemon restart during a native run orphans work/workspaces/<principal>/<run>.
    if [ -n "${first_native}" ]; then
        echo "-- O5 ${first_native}: daemon restart during a live native one-shot run"
        run --node "${first_native}" run-native 'sleep 90' >/dev/null 2>&1 &
        O5_PID=$!
        sleep 5
        docker restart "${first_native}" >/dev/null
        wait "${O5_PID}" || true
        sleep 2
        O5_LEFT=$(docker exec "${first_native}" bash -c \
            "find /opt/appmesh/work/workspaces -mindepth 2 -type d 2>/dev/null | wc -l" || echo 0)
        if [ "${O5_LEFT}" -gt 0 ]; then
            echo "PROBE O5: REPRODUCED (${O5_LEFT} orphaned run workspace(s) after restart)"
            PROBE_FOUND=$((PROBE_FOUND + 1))
        else
            echo "PROBE O5: not reproduced"
        fi
    fi
    echo "stress probes: ${PROBE_FOUND} reproduced (informational)"
else
    echo "skipped (set NTM_STRESS=1 to run)"
fi

echo
echo "matrix result: PASS=${PASS} FAIL=${FAIL}"
[ "${FAIL}" -eq 0 ]
