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
        # A cold runner can still be pulling or starting the container at the first probe.
        HEALTH_OK=0
        for _ in $(seq 1 6); do
            if run --node "${node}" health "app-${node}" >/dev/null 2>&1; then HEALTH_OK=1; break; fi
            sleep 2
        done
        if [ "${HEALTH_OK}" = "1" ]; then
            ok "A/${node} health"
        else
            bad "A/${node} health" "$(run --node "${node}" health "app-${node}" 2>&1 | scrub)"
        fi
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
    # A loaded daemon can answer unhealthy on the first post-restart probe; only a
    # steady unhealthy verdict is a failure.
    LOAD1_HEALTH=0
    for _ in $(seq 1 6); do
        if run --node "${node}" health load-1 >/dev/null 2>&1; then
            LOAD1_HEALTH=1
            break
        fi
        sleep 2
    done
    if [ "${LOAD1_HEALTH}" = "1" ]; then
        ok "B/${node} health load-1 after restart"
    else
        bad "B/${node} health load-1 after restart" "$(run --node "${node}" health load-1 2>&1 | scrub)"
    fi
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
# Bundle-node specifics: the principal (token on ecs4, anonymous on ecs6) and
# the co-located /data/scripts tasks.
for node in ecs4 ecs6; do
    if selected "${node}"; then
        # The anonymous principal prints its name; the token principal shows only the role binding.
        if [ "${node}" = "ecs6" ]; then PRINCIPAL="system:anonymous"; else PRINCIPAL='"task-operator"'; fi
        expect_output "D/${node} principal"               "${PRINCIPAL}" --node "${node}" permissions
        expect_output "D/${node} bundled script one-shot" "bundle-job-ok" --node "${node}" run-native "python3 /data/scripts/job.py"
        expect_ok     "D/${node} register bundled worker" --node "${node}" register-native "worker-${node}" "python3 /data/scripts/worker.py"
        expect_output "D/${node} bundled worker logs"     "bundle-worker-started" --node "${node}" logs "worker-${node}"
        expect_ok     "D/${node} kill bundled worker"     --node "${node}" kill "worker-${node}"
    fi
done

echo "=== F. output cursor, run edge and scheduler cadence ==="
first_docker=""
first_native=""
for node in ${NODES}; do
    if is_native "${node}"; then
        [ -z "${first_native}" ] && first_native=${node}
    else
        [ -z "${first_docker}" ] && first_docker=${node}
    fi
done

# The scheduler invariant is the tick spacing, so sample the app's accumulated output instead
# of an SSE stream: a loaded runner can stall a stream after a couple of frames.
if [ -n "${first_native}" ]; then
    expect_ok "F/${first_native} register interval-1s stamp app" \
        --node "${first_native}" register-native "cad-${first_native}" 'date +%s%3N' --interval 1
    STAMPS=""
    for _ in $(seq 1 12); do
        ROUND=$(run --node "${first_native}" logs "cad-${first_native}" 2>/dev/null \
            | grep -E '^[0-9]{13}$' || true)
        STAMPS=$(printf '%s\n%s\n' "${STAMPS}" "${ROUND}" | grep -E '^[0-9]{13}$' | sort -u)
        [ "$(echo "${STAMPS}" | grep -c .)" -ge 3 ] && break
        sleep 2
    done
    TICKS=$(echo "${STAMPS}" | grep -c '[0-9]' || true)
    # The runner hosts every node's daemon and the engine on shared cores, so load defers spawn
    # slots by seconds; what must never happen is a double-fire burst or a dead interval app.
    BURST=$(echo "${STAMPS}" | awk 'NR>1{d=$1-p;if(d<900)b++}{p=$1}END{print b+0}')
    STALL=$(echo "${STAMPS}" | awk 'NR>1{d=$1-p;if(d>=10000)b++}{p=$1}END{print b+0}')
    if [ "${TICKS}" -ge 3 ] && [ "${BURST}" = "0" ] && [ "${STALL}" = "0" ]; then
        ok "F/${first_native} interval-1s app keeps ticking (${TICKS} ticks)"
    else
        bad "F/${first_native} interval-1s app keeps ticking" "ticks=${TICKS} burst=${BURST} stall=${STALL} stamps=${STAMPS}"
    fi
    expect_ok "F/${first_native} delete interval-1s app" --node "${first_native}" delete "cad-${first_native}"
fi

# A runtime docker log cursor is an ns stamp; after stop it must replay from byte 0.
if [ -n "${first_docker}" ]; then
    expect_ok "F/${first_docker} register ns-cursor app" \
        --node "${first_docker}" register "cur-${first_docker}" alpine:latest "echo nsseed; sleep 600"
    # Under load a cold alpine container can need over 1 s to emit bytes; poll, never assume.
    NSPOS=""
    for _ in $(seq 1 30); do
        NSPOS=$(run --node "${first_docker}" output-at "cur-${first_docker}" 0 65536 2>/dev/null \
            | sed -nE 's/^status=[0-9]+ position=([0-9]+) .*/\1/p')
        case "${NSPOS}" in
            [0-9]*) [ "${#NSPOS}" -ge 17 ] && break ;;
        esac
        sleep 1
    done
    case "${NSPOS}" in
        ''|*[!0-9]*) bad "F/${first_docker} runtime ns cursor recorded" "cursor=${NSPOS:-none}" ;;
        *)
            if [ "${#NSPOS}" -ge 17 ]; then
                ok "F/${first_docker} runtime ns cursor recorded"
            else
                bad "F/${first_docker} runtime ns cursor recorded" "cursor=${NSPOS}"
            fi ;;
    esac
    expect_ok "F/${first_docker} stop ns-cursor app" --node "${first_docker}" stop "cur-${first_docker}"
    expect_output "F/${first_docker} ns cursor replays byte 0 after stop" \
        "status=200 position=[0-9]\{1,12\} exit=[^ ]\{1,\} head=nsseed" \
        --node "${first_docker}" output-at "cur-${first_docker}" "${NSPOS}" 65536
    expect_ok "F/${first_docker} delete ns-cursor app" --node "${first_docker}" delete "cur-${first_docker}"
fi

# The sync waiter holds a bounded client, so a missing abandonment reply fails inside 15s.
if [ -n "${first_native}" ]; then
    ABANDON_LOG="/tmp/matrix-${RUN_ID}-abandon.log"
    run --node "${first_native}" run-raw '{"name":"abnd","command":"sleep 30","shell":true}' \
        --sync --run-timeout 60 --read-timeout 15 >"${ABANDON_LOG}" 2>&1 &
    ABANDON_PID=$!
    AB_READY=0
    for _ in $(seq 1 20); do
        if run --node "${first_native}" list 2>/dev/null | grep -q '^abnd'; then
            AB_READY=1
            break
        fi
        sleep 0.5
    done
    if [ "${AB_READY}" != "1" ]; then
        bad "F/${first_native} sync waiter answers 409 in bound" "run instance never started"
    else
        expect_ok "F/${first_native} delete mid-run sync instance" --node "${first_native}" delete-many --prefix abnd
        wait "${ABANDON_PID}" || true
        if grep -q '^status=409' "${ABANDON_LOG}"; then
            ok "F/${first_native} sync waiter answers 409 in bound"
        else
            bad "F/${first_native} sync waiter answers 409 in bound" "$(cat "${ABANDON_LOG}")"
        fi
    fi
    wait "${ABANDON_PID}" || true
fi

# Same-name PUT updates are last-writer-wins; every racer must commit.
if [ -n "${first_native}" ]; then
    expect_ok "F/${first_native} register update-race app" \
        --node "${first_native}" register-native "race-${first_native}" "echo seed; sleep 300" --no-start
    expect_ok "F/${first_native} 8 concurrent same-name updates commit" \
        --node "${first_native}" put-race "race-${first_native}" 8
    expect_output "F/${first_native} final state is one committed update" '"racer-' \
        --node "${first_native}" status "race-${first_native}"
    expect_ok "F/${first_native} delete update-race app" --node "${first_native}" delete "race-${first_native}"
fi

# A declared sub-timeout lifecycle clamps up to the timeout; the instance must not survive 2.5 days.
if [ -n "${first_native}" ]; then
    expect_fail "F/${first_native} run rejects negative lifecycle" \
        --node "${first_native}" run-raw '{"command":"echo hi","shell":true}' --run-timeout 5 --lifecycle -1
    LFC_LOG="/tmp/matrix-${RUN_ID}-lifecycle.log"
    run --node "${first_native}" run-raw '{"name":"lfc","command":"echo hi","shell":true}' \
        --sync --run-timeout 8 --lifecycle 3 >"${LFC_LOG}" 2>&1 || true
    LFC_APP=$(sed -n 's/^app=//p' "${LFC_LOG}" | head -1)
    # A non-truncated sync reply omits X-App-Name; the JSON name pins the instance name.
    [ -n "${LFC_APP}" ] || LFC_APP="lfc_1"
    if grep -q '^status=200' "${LFC_LOG}" && [ -n "${LFC_APP}" ]; then
        ok "F/${first_native} run accepts declared sub-timeout lifecycle"
    else
        bad "F/${first_native} run accepts declared sub-timeout lifecycle" "$(cat "${LFC_LOG}")"
        LFC_APP=""
    fi
    LFC_GONE=0
    if [ -n "${LFC_APP}" ]; then
        for _ in $(seq 1 24); do
            if ! run --node "${first_native}" status "${LFC_APP}" >/dev/null 2>&1; then
                LFC_GONE=1
                break
            fi
            sleep 3
        done
    fi
    if [ "${LFC_GONE}" = "1" ]; then
        ok "F/${first_native} declared lifecycle reclaims run instance"
    else
        bad "F/${first_native} declared lifecycle reclaims run instance" "instance ${LFC_APP:-none} survived the bounded poll"
    fi
fi

# Page reads stay bounded (2 MiB); a stalled cursor would re-send the first page unchanged.
if [ -n "${first_docker}" ]; then
    BIG_LOG="/tmp/matrix-${RUN_ID}-bigsync.log"
    run --node "${first_docker}" run-raw '{"name":"bigsync","docker_image":"alpine:latest","command":"seq 1 2000000"}' \
        --sync --run-timeout 120 --read-timeout 150 >"${BIG_LOG}" 2>&1 || true
    # run-raw replies print one status line; pull every asserted field out of it.
    BIG_APP=$(sed -nE 's/^status=[0-9]+ app=([^ ]+) .*/\1/p' "${BIG_LOG}" | head -1)
    case "${BIG_APP}" in
        ''|-) BIG_APP="bigsync_1" ;;
    esac
    TRUNC=$(sed -nE 's/^status=[0-9]+ .* truncated=([0-9]+) .*/\1/p' "${BIG_LOG}" | head -1)
    P1=$(sed -nE 's/^status=[0-9]+ .* position=([0-9]+) .*/\1/p' "${BIG_LOG}" | head -1)
    case "${P1}" in
        ''|*[!0-9]*) P1="" ;;
    esac
    if grep -q '^status=200' "${BIG_LOG}" && [ "${TRUNC}" = "1" ] \
        && [ -n "${BIG_APP}" ] && [ -n "${P1}" ]; then
        ok "F/${first_docker} multi-MB sync run truncates with continuation cursor"
    else
        bad "F/${first_docker} multi-MB sync run truncates with continuation cursor" "$(cat "${BIG_LOG}")"
        BIG_APP=""
        P1=""
    fi
    P2_OK=0
    if [ -n "${BIG_APP}" ] && [ -n "${P1}" ]; then
        PAGE2=$(run --node "${first_docker}" output-at "${BIG_APP}" "${P1}" 2097152 2>/dev/null || true)
        P2=$(echo "${PAGE2}" | sed -nE 's/^status=[0-9]+ position=([0-9]+) .*/\1/p' | head -1)
        HEAD1=$(sed -nE 's/^status=[0-9]+ .* head=(.*)$/\1/p' "${BIG_LOG}" | head -1 | cut -c1-4)
        HEAD2=$(echo "${PAGE2}" | sed -nE 's/^status=[0-9]+ .* head=(.*)$/\1/p' | head -1 | cut -c1-4)
        case "${P2}" in
            [0-9]*) [ "${P2}" -gt "${P1}" ] && [ -n "${HEAD2}" ] && [ "${HEAD1}" != "${HEAD2}" ] && P2_OK=1 ;;
        esac
        if [ "${P2_OK}" = "1" ]; then
            ok "F/${first_docker} sync continuation advances (${P1} -> ${P2})"
        else
            bad "F/${first_docker} sync continuation advances" "p1=${P1} p2=${P2} head1=${HEAD1} head2=${HEAD2}"
        fi
    else
        bad "F/${first_docker} sync continuation advances" "no truncated run to continue"
    fi
    expect_ok "F/${first_docker} delete big sync instance" --node "${first_docker}" delete-many --prefix bigsync
fi

# A cursor past EOF must end quickly and leave the shared backfill timer face alive.
if [ -n "${first_native}" ]; then
    expect_ok "F/${first_native} register live stale-stream app" \
        --node "${first_native}" register-native "f1-${first_native}" "echo started; sleep 25"
    expect_ok "F/${first_native} stale-cursor stream on live app ends in bound" \
        --node "${first_native}" sse-probe "f1-${first_native}" 9999999999 5
    expect_ok "F/${first_native} sync run healthy after stale stream" \
        --node "${first_native}" run-raw '{"command":"echo probe-ok","shell":true}' --sync --run-timeout 30 --read-timeout 35
    expect_ok "F/${first_native} delete live stale-stream app" --node "${first_native}" delete "f1-${first_native}"
    expect_ok "F/${first_native} register finished stale-stream app" \
        --node "${first_native}" register-native "rb4-${first_native}" "echo rb4marker"
    sleep 2
    expect_output "F/${first_native} stale-cursor stream on finished app answers 417" "status=417" \
        --node "${first_native}" sse-probe "rb4-${first_native}" 9999999999 5
    expect_ok "F/${first_native} delete finished stale-stream app" --node "${first_native}" delete "rb4-${first_native}"
fi

# Uploads ride the file API; the bind-mount work dir is the shape whose jail vetting must hold.
if [ -n "${first_docker}" ] && [ "${NTM_FILE_OPS:-0}" = "1" ]; then
    expect_ok "F/${first_docker} file upload into bind-mount work dir" \
        --node "${first_docker}" upload "/opt/appmesh/work/share/ntm-upload.txt" "matrix-upload-marker"
else
    echo "skipped file upload case (needs NTM_FILE_OPS=1 and file-upload permission on the node)"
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
        O5_WORK=$(docker exec "${first_native}" sh -c \
            '[ -d /opt/appmesh/work ] && echo /opt/appmesh/work || echo /data/appmesh/work')
        run --node "${first_native}" run-native 'sleep 90' >/dev/null 2>&1 &
        O5_PID=$!
        sleep 5
        docker restart "${first_native}" >/dev/null
        wait "${O5_PID}" || true
        sleep 2
        O5_LEFT=$(docker exec "${first_native}" sh -c \
            "find ${O5_WORK}/workspaces -mindepth 2 -type d 2>/dev/null | wc -l" || echo 0)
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
