package appmesh;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;
import java.util.logging.Level;
import java.util.logging.Logger;

import org.json.JSONObject;

/**
 * Shared event-driven implementation of {@code waitForRun} for demux-capable
 * transports (TCP/WSS): subscribes the run's STDOUT/REMOVED instance-name events
 * plus the START/EXIT base-name events, backfills output emitted before the
 * subscription took effect, deduplicates by byte offset, and waits for the process
 * to finish or the connection to drop.
 *
 * <p>Topic contract (docs/source/engine/AppManagement.md, "Lifecycle events"):
 * {@code PROCESS_START}/{@code PROCESS_EXIT} of an on-demand run instance are
 * published under its <b>base application's name</b>, while STDOUT and
 * registration-scoped events (REMOVED) keep the {@code <base>_N} instance name.
 * For an ad-hoc run the instance name is also the event name.
 *
 * <p>EXIT payload association: the EXIT payload carries {@code pid} but no process
 * identity, and the base-name topic is shared by concurrent sibling runs of the
 * same application. A wait binds its own pid from a START event whose
 * {@code process_uuid} matches the run's (START payload: {@code pid} +
 * {@code process_uuid}) and accepts only an EXIT whose {@code pid} matches that
 * binding; an unattributable EXIT never wakes the wait on its own — a worker thread
 * cross-checks it against the process-uuid-pinned output endpoint, which reports
 * {@code exit_code} only once this run's process finished.
 */
final class AsyncRunWaiter {
    private static final Logger LOGGER = Logger.getLogger(AsyncRunWaiter.class.getName());

    private AsyncRunWaiter() {
    }

    /** First-writer-wins terminal outcome: exactly one of {@code exitCode} (may be negative) or {@code failure} is set. */
    private static final class Outcome {
        final Integer exitCode;
        final Exception failure;

        Outcome(Integer exitCode, Exception failure) {
            this.exitCode = exitCode;
            this.failure = failure;
        }
    }

    /**
     * Strip the engine-generated {@code _<index>} suffix from a run instance name.
     *
     * <p>{@code Configuration::generateRunAppName} appends {@code _<index>} to the
     * base name; a base name may itself end in {@code _<digits>}, so only the last
     * group goes. Returns {@code null} when there is no trailing group.
     */
    private static String runBaseCandidate(String instanceName) {
        int idx = instanceName.lastIndexOf('_');
        if (idx <= 0) {
            return null;
        }
        String suffix = instanceName.substring(idx + 1);
        if (suffix.isEmpty()) {
            return null;
        }
        for (int i = 0; i < suffix.length(); i++) {
            if (!Character.isDigit(suffix.charAt(i))) {
                return null;
            }
        }
        return instanceName.substring(0, idx);
    }

    /**
     * Resolve the topic PROCESS_START/PROCESS_EXIT are published under for this run.
     *
     * <p>A run of an existing registration publishes its process events under the
     * base application's name; an ad-hoc run keeps the instance name. The daemon is
     * asked instead of trusting the name shape: {@code null} when the candidate has
     * no live registration behind it (or equals the instance name).
     */
    private static String resolveBaseTopic(AppMeshClient client, String instanceName) {
        String candidate = runBaseCandidate(instanceName);
        if (candidate == null || candidate.equals(instanceName)) {
            return null;
        }
        try {
            client.getApp(candidate);
            return candidate;
        } catch (Exception e) {
            return null;
        }
    }

    /**
     * Wait for an async run via event subscription.
     *
     * <p>Returns the real process exit code, or {@code null} on caller-side timeout.
     * No sentinel exit codes: throws {@link AppRemovedException} (app removed before exit),
     * {@link TransportDisconnectedException} (demuxer dropped mid-wait), or {@link IOException}
     * (EXIT event with unparseable {@code exit_code}). The forwarding host captured on the
     * run is applied per-request; shared client state is not mutated.
     */
    static Integer waitViaEvents(AppMeshClient client, AppMeshClient.AppRun run,
            AppMeshClient.OutputHandler stdoutHandler, int timeoutSeconds) throws Exception {
        if (run == null) {
            return null;
        }

        Map<String, String> forwardHeaders = client.forwardHeaders(run.getForwardingHost());

        final AtomicReference<Outcome> outcome = new AtomicReference<>();
        final AtomicBoolean disconnected = new AtomicBoolean(false);
        final AtomicLong deliveredUntil = new AtomicLong(0);
        final AtomicLong boundPid = new AtomicLong(-1);
        final CountDownLatch done = new CountDownLatch(1);
        final Object deliverLock = new Object();

        // Settle an unattributable EXIT against our process-pinned output. Runs on a
        // worker thread (one per suspicious EXIT) so the demuxer keeps dispatching;
        // the pinned process uuid makes the answer ours-only.
        Runnable probeOutput = () -> {
            try {
                AppMeshClient.AppOutput probe = client.getAppOutput(run.getAppName(), 0, 0, 0,
                        run.getProcessUuid(), 0, forwardHeaders);
                if (probe.getOutput() != null && !probe.getOutput().isEmpty()) {
                    deliverOutput(probe.getOutput(), 0, deliveredUntil, deliverLock, stdoutHandler);
                }
                if (probe.getExitCode() != null) {
                    outcome.compareAndSet(null, new Outcome(probe.getExitCode(), null));
                    done.countDown();
                }
            } catch (Exception e) {
                LOGGER.log(Level.WARNING, "Pinned output probe failed for " + run.getAppName(), e);
            }
        };

        // Event callback: routes STDOUT / START / EXIT / REMOVED / __disconnected__
        MessageDemuxer.EventCallback callback = (event) -> {
            switch (event.eventType) {
                case "STDOUT":
                    if (event.data != null) {
                        long pos = event.data.optLong("position", 0);
                        String output = event.data.optString("output", "");
                        deliverOutput(output, pos, deliveredUntil, deliverLock, stdoutHandler);
                    }
                    break;
                case "START":
                    // START payload: pid + process_uuid — bind our pid for EXIT attribution.
                    if (!run.getProcessUuid().isEmpty() && event.data != null
                            && run.getProcessUuid().equals(event.data.optString("process_uuid", ""))) {
                        long pid = event.data.optLong("pid", -1);
                        if (pid > 0) {
                            boundPid.set(pid);
                        }
                    }
                    break;
                case "EXIT":
                    long eventPid = event.data != null ? event.data.optLong("pid", -1) : -1;
                    long bound = boundPid.get();
                    if (eventPid > 0 && bound > 0 && eventPid == bound) {
                        Integer code = null;
                        if (event.data != null && event.data.has("exit_code") && !event.data.isNull("exit_code")) {
                            try {
                                code = event.data.getInt("exit_code");
                            } catch (org.json.JSONException ignored) {
                            }
                        }
                        if (code != null) {
                            outcome.compareAndSet(null, new Outcome(code, null));
                        } else {
                            // Malformed EXIT must not masquerade as app removal or a real exit code
                            outcome.compareAndSet(null, new Outcome(null, new IOException(
                                    "EXIT event for '" + run.getAppName() + "' carried an unparseable exit_code")));
                        }
                        done.countDown();
                    } else {
                        // Not attributable to this instance (no pid binding yet, or a
                        // sibling's EXIT on the shared base topic): never wake on it
                        // directly — confirm against our pinned output first.
                        Thread probeThread = new Thread(probeOutput, "appmesh-wait-probe-" + run.getAppName());
                        probeThread.setDaemon(true);
                        probeThread.start();
                    }
                    break;
                case "REMOVED":
                    outcome.compareAndSet(null, new Outcome(null, new AppRemovedException(
                            "app '" + run.getAppName() + "' was removed before its exit was observed")));
                    done.countDown();
                    break;
                case MessageDemuxer.EVENT_TYPE_DISCONNECTED:
                    disconnected.set(true);
                    outcome.compareAndSet(null, new Outcome(null, new TransportDisconnectedException(
                            "transport disconnected while waiting for '" + run.getAppName() + "' to exit")));
                    done.countDown();
                    break;
                default:
                    break;
            }
        };

        // Instance-name surface; the base-name surface is added below when the run
        // targets a registered application (best-effort: a failed base subscription
        // is logged, and a vanished base cascades a REMOVED under the instance name,
        // so the wait cannot hang silently).
        JSONObject sub = client.subscribe(run.getAppName(),
                new String[] { "STDOUT", "START", "EXIT", "REMOVED" }, callback, forwardHeaders);
        String subscriptionId = sub.optString("subscription_id", "");
        String baseSubscriptionId = "";
        String baseTopic = resolveBaseTopic(client, run.getAppName());
        if (baseTopic != null) {
            try {
                JSONObject baseSub = client.subscribe(baseTopic, new String[] { "START", "EXIT" }, callback,
                        forwardHeaders);
                baseSubscriptionId = baseSub.optString("subscription_id", "");
            } catch (Exception e) {
                LOGGER.log(Level.WARNING, "Base event subscription for '" + baseTopic + "' failed: " + e.getMessage());
            }
        }

        try {
            // Backfill bytes emitted before subscribe took effect
            try {
                AppMeshClient.AppOutput backfill = client.getAppOutput(run.getAppName(), 0, 0, 0,
                        run.getProcessUuid(), 0, forwardHeaders);
                if (backfill.getOutput() != null && !backfill.getOutput().isEmpty()) {
                    deliverOutput(backfill.getOutput(), 0, deliveredUntil, deliverLock, stdoutHandler);
                }
                if (backfill.getExitCode() != null) {
                    outcome.compareAndSet(null, new Outcome(backfill.getExitCode(), null));
                    done.countDown();
                }
            } catch (Exception e) {
                LOGGER.log(Level.WARNING, "Backfill failed for " + run.getAppName(), e);
            }

            // Wait for done signal
            if (timeoutSeconds > 0) {
                done.await(timeoutSeconds, TimeUnit.SECONDS);
            } else {
                done.await();
            }
        } finally {
            // Cleanup policy: after a disconnect the transport is dead — an unsubscribe
            // would silently reconnect and register a never-answered waiter.
            if (!disconnected.get()) {
                try {
                    if (!subscriptionId.isEmpty()) {
                        client.unsubscribe(subscriptionId, forwardHeaders);
                    }
                } catch (Exception ignored) {
                }
                try {
                    if (!baseSubscriptionId.isEmpty()) {
                        client.unsubscribe(baseSubscriptionId, forwardHeaders);
                    }
                } catch (Exception ignored) {
                }
            }
            // Best-effort delete on a real exit only; on REMOVED/disconnect the app is already gone
            Outcome finalOutcome = outcome.get();
            if (finalOutcome != null && finalOutcome.failure == null && finalOutcome.exitCode != null) {
                try {
                    client.deleteApp(run.getAppName(), forwardHeaders);
                } catch (Exception ignored) {
                }
            }
        }

        Outcome result = outcome.get();
        if (result == null) {
            return null; // caller-side timeout
        }
        if (result.failure != null) {
            throw result.failure;
        }
        return result.exitCode;
    }

    /**
     * Deliver stdout output with deduplication by byte offset.
     */
    private static void deliverOutput(String chunk, long pos, AtomicLong deliveredUntil,
            Object lock, AppMeshClient.OutputHandler stdoutHandler) {
        if (chunk == null || chunk.isEmpty()) {
            return;
        }
        byte[] chunkBytes = chunk.getBytes(StandardCharsets.UTF_8);
        synchronized (lock) {
            long current = deliveredUntil.get();
            long end = pos + chunkBytes.length;
            if (end <= current) {
                return; // already delivered
            }
            long startPos;
            String toDeliver;
            if (pos < current) {
                // Partial overlap: trim the already-delivered prefix
                int skip = (int) (current - pos);
                startPos = current;
                toDeliver = new String(chunkBytes, skip, chunkBytes.length - skip, StandardCharsets.UTF_8);
            } else {
                startPos = pos;
                toDeliver = chunk;
            }
            deliveredUntil.set(end);
            if (stdoutHandler != null && !toDeliver.isEmpty()) {
                stdoutHandler.handle(toDeliver, startPos);
            }
        }
    }
}
