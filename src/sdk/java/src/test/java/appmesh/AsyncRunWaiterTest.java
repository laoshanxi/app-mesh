package appmesh;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;

import org.json.JSONObject;
import org.junit.jupiter.api.Test;

public class AsyncRunWaiterTest {

    private static class StubClient extends AppMeshClient {
        final AtomicReference<MessageDemuxer.EventCallback> callback = new AtomicReference<>();
        volatile List<MessageDemuxer.AppEvent> injectEvents = List.of();
        volatile boolean eventsFired = false;
        volatile AppOutput probeOutput;
        volatile boolean unsubscribed = false;
        volatile int unsubscribeCalls = 0;
        volatile boolean deleted = false;

        StubClient() {
            super(new Builder().disableSSLVerify());
        }

        @Override
        JSONObject subscribe(String appName, String[] events, MessageDemuxer.EventCallback cb,
                Map<String, String> extraHeaders) {
            callback.set(cb);
            return new JSONObject().put("subscription_id", "sub-" + appName);
        }

        @Override
        AppOutput getAppOutput(String appName, long stdoutPosition, int stdoutIndex, int maxSize,
                String processUuid, int timeout, Map<String, String> extraHeaders) {
            MessageDemuxer.EventCallback cb = callback.get();
            if (cb != null && !injectEvents.isEmpty() && !eventsFired) {
                eventsFired = true;
                for (MessageDemuxer.AppEvent e : injectEvents) {
                    cb.onEvent(e);
                }
            }
            if (probeOutput != null) {
                return probeOutput;
            }
            AppMeshClient.AppOutput out = new AppMeshClient.AppOutput();
            out.httpSuccess = true;
            out.httpBody = "";
            return out;
        }

        @Override
        public JSONObject getApp(String appName) throws IOException {
            return new JSONObject().put("name", appName);
        }

        @Override
        boolean unsubscribe(String subscriptionId, Map<String, String> extraHeaders) {
            unsubscribed = true;
            unsubscribeCalls++;
            return true;
        }

        @Override
        boolean deleteApp(String appName, Map<String, String> extraHeaders) {
            deleted = true;
            return true;
        }
    }

    private static MessageDemuxer.AppEvent event(String eventType, JSONObject data) {
        MessageDemuxer.AppEvent event = new MessageDemuxer.AppEvent();
        event.subscriptionId = "sub-1";
        event.eventType = eventType;
        event.appName = "waitapp";
        event.data = data;
        return event;
    }

    private static List<MessageDemuxer.AppEvent> boundStartThenExit(int exitCode) {
        return Arrays.asList(
                event("START", new JSONObject().put("pid", 4321).put("process_uuid", "proc-1")),
                event("EXIT", new JSONObject().put("exit_code", exitCode).put("pid", 4321)));
    }

    @Test
    public void testNegativeExitCodeReturnedAsExitCode() throws Exception {
        StubClient client = new StubClient();
        client.injectEvents = boundStartThenExit(-2);

        Integer code = AsyncRunWaiter.waitViaEvents(client,
                new AppMeshClient.AppRun(client, "waitapp", "proc-1"), null, 5);

        assertEquals(Integer.valueOf(-2), code);
        assertTrue(client.deleted, "run app must be deleted after a real observed exit");
    }

    @Test
    public void testDisconnectUnblocksWait() {
        StubClient client = new StubClient();
        client.injectEvents = List.of(event(MessageDemuxer.EVENT_TYPE_DISCONNECTED, null));

        assertThrows(TransportDisconnectedException.class, () -> AsyncRunWaiter.waitViaEvents(client,
                new AppMeshClient.AppRun(client, "waitapp", "proc-1"), null, 30));
        assertFalse(client.deleted, "must not delete the run app after a disconnect");
    }

    @Test
    public void testDisconnectSkipsUnsubscribeAndDelete() {
        StubClient client = new StubClient();
        client.injectEvents = List.of(event(MessageDemuxer.EVENT_TYPE_DISCONNECTED, null));

        assertThrows(TransportDisconnectedException.class, () -> AsyncRunWaiter.waitViaEvents(client,
                new AppMeshClient.AppRun(client, "waitapp", "proc-1"), null, 30));
        assertFalse(client.unsubscribed, "must not unsubscribe after a disconnect");
        assertFalse(client.deleted, "must not delete the run app after a disconnect");
    }

    @Test
    public void testExitUnsubscribes() throws Exception {
        StubClient client = new StubClient();
        client.injectEvents = boundStartThenExit(0);

        Integer code = AsyncRunWaiter.waitViaEvents(client,
                new AppMeshClient.AppRun(client, "waitapp_1", "proc-1"), null, 5);

        assertEquals(Integer.valueOf(0), code);
        assertTrue(client.unsubscribed, "must unsubscribe after a normal exit");
        assertTrue(client.unsubscribeCalls >= 2, "both wait subscriptions must be unsubscribed");
    }

    @Test
    public void testSiblingExitDoesNotWakeWait() throws Exception {
        StubClient client = new StubClient();
        client.injectEvents = Arrays.asList(
                event("START", new JSONObject().put("pid", 9999).put("process_uuid", "sibling-1")),
                event("EXIT", new JSONObject().put("exit_code", 7).put("pid", 9999)));
        AppMeshClient.AppOutput running = new AppMeshClient.AppOutput();
        running.httpSuccess = true;
        running.httpBody = "";
        client.probeOutput = running;

        Integer code = AsyncRunWaiter.waitViaEvents(client,
                new AppMeshClient.AppRun(client, "waitapp", "proc-1"), null, 2);

        assertNull(code, "a sibling's EXIT must not complete the wait");
        assertFalse(client.deleted, "no exit observed — run app must not be deleted");
    }

    @Test
    public void testUnattributedExitSettledByPinnedOutputProbe() throws Exception {
        StubClient client = new StubClient();
        client.injectEvents = List.of(event("EXIT", new JSONObject().put("exit_code", 3).put("pid", 5555)));
        AppMeshClient.AppOutput exited = new AppMeshClient.AppOutput();
        exited.httpSuccess = true;
        exited.httpBody = "";
        exited.exitCode = 3;
        client.probeOutput = exited;

        Integer code = AsyncRunWaiter.waitViaEvents(client,
                new AppMeshClient.AppRun(client, "waitapp", "proc-1"), null, 5);

        assertEquals(Integer.valueOf(3), code, "the pinned-output probe must settle our own exit");
        assertTrue(client.deleted, "run app must be deleted after the probe-confirmed exit");
    }
}
