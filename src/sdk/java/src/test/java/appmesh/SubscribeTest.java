package appmesh;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.InetSocketAddress;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import com.sun.net.httpserver.HttpServer;

import org.json.JSONObject;
import org.junit.jupiter.api.Test;

public class SubscribeTest {


    private static class OrderingClient extends AppMeshClient {
        private final List<String> actions = new ArrayList<>();

        OrderingClient() {
            super(new AppMeshClient.Builder());
        }

        @Override
        protected void ensureDemuxer() {
            actions.add("demuxer");
        }

        @Override
        public HttpURLConnection request(String method, String path, Object body, Map<String, String> headers,
                Map<String, String> params) throws IOException {
            actions.add("request");
            String response = path.endsWith("/subscribe")
                    ? "{\"subscription_id\":\"sub-standalone\",\"app_name\":\"test\",\"events\":[\"START\"]}"
                    : "{\"name\":\"test\",\"subscription_id\":\"sub-atomic\"}";
            byte[] bytes = response.getBytes(java.nio.charset.StandardCharsets.UTF_8);
            return new HttpURLConnection(new URL("http://appmesh.test")) {
                @Override public void disconnect() {}
                @Override public boolean usingProxy() { return false; }
                @Override public void connect() {}
                @Override public int getResponseCode() { return HTTP_OK; }
                @Override public java.io.InputStream getInputStream() { return new ByteArrayInputStream(bytes); }
            };
        }
    }

    @Test
    public void testEventRequestsEnableDemuxerBeforeSend() throws IOException {
        OrderingClient addClient = new OrderingClient();
        addClient.registerApp("test", new JSONObject().put("name", "test"), "START", "EXIT");
        assertEquals(Arrays.asList("demuxer", "request"), addClient.actions);

        OrderingClient subscribeClient = new OrderingClient();
        subscribeClient.subscribe("test", new String[] { "START" }, null);
        assertEquals(Arrays.asList("demuxer", "request"), subscribeClient.actions);
    }

    @Test
    public void testPlainHttpSubscribeFailsFastWithoutRequest() throws IOException {
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        AtomicInteger requests = new AtomicInteger();
        server.createContext("/", exchange -> {
            requests.incrementAndGet();
            byte[] bytes = "{\"name\":\"test\"}".getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(HttpURLConnection.HTTP_OK, bytes.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(bytes);
            }
        });
        server.start();
        try (AppMeshClient client = new AppMeshClient.Builder()
                .baseURL("http://127.0.0.1:" + server.getAddress().getPort())
                .jwtToken("plain-token")
                .build()) {
            UnsupportedOperationException e = assertThrows(UnsupportedOperationException.class,
                    () -> client.subscribe("test", "START"));
            assertTrue(e.getMessage().contains("TCP or WebSocket transport"));
            assertEquals(0, requests.get(), "subscribe must fail before any request is sent");

            e = assertThrows(UnsupportedOperationException.class,
                    () -> client.registerApp("test", new JSONObject().put("name", "test"), "START"));
            assertTrue(e.getMessage().contains("TCP or WebSocket transport"));
            assertEquals(0, requests.get(), "registerApp(subscribeEvents) must fail before any request is sent");

            JSONObject added = client.registerApp("test", new JSONObject().put("name", "test"));
            assertEquals(1, requests.get(), "registerApp without subscribeEvents must still work over HTTP");
            assertEquals("test", added.getString("name"));
        } finally {
            server.stop(0);
        }
    }

    @Test
    public void testResponseMessageDeserialization() throws IOException {
        ResponseMessage original = new ResponseMessage();
        original.uuid = "evt-uuid-1";
        original.requestUri = MessageDemuxer.EVENT_URI;
        original.httpStatus = 200;
        original.bodyMsgType = "application/json";

        JSONObject eventBody = new JSONObject();
        eventBody.put("subscription_id", "sub-test");
        eventBody.put("event_type", "EXIT");
        eventBody.put("app_name", "myapp");
        eventBody.put("timestamp", 1714000000);
        eventBody.put("sequence", 42);
        eventBody.put("data", new JSONObject().put("exit_code", 1).put("pid", 12345));

        original.body = eventBody.toString().getBytes("UTF-8");
        original.headers = new HashMap<>();
        original.headers.put("X-Subscription-Id", "sub-test");
        original.headers.put("X-Event-Type", "EXIT");
        original.headers.put("X-App-Name", "myapp");

        byte[] serialized = original.serialize();
        assertNotNull(serialized);
        assertTrue(serialized.length > 0);

        ResponseMessage decoded = ResponseMessage.deserialize(serialized);
        assertEquals("evt-uuid-1", decoded.uuid);
        assertEquals(MessageDemuxer.EVENT_URI, decoded.requestUri);
        assertEquals(200, decoded.httpStatus);
        assertEquals("sub-test", decoded.headers.get("X-Subscription-Id"));
        assertEquals("EXIT", decoded.headers.get("X-Event-Type"));
        assertEquals("myapp", decoded.headers.get("X-App-Name"));

        String bodyStr = new String(decoded.body, "UTF-8");
        JSONObject parsedBody = new JSONObject(bodyStr);
        assertEquals("sub-test", parsedBody.getString("subscription_id"));
        assertEquals("EXIT", parsedBody.getString("event_type"));
        assertEquals("myapp", parsedBody.getString("app_name"));
        assertEquals(1, parsedBody.getJSONObject("data").getInt("exit_code"));
    }

    @Test
    public void testEventUriConstant() {
        assertEquals("/appmesh/event", MessageDemuxer.EVENT_URI);
    }

    @Test
    public void testRequestMessageForSubscribe() throws IOException {
        RequestMessage req = new RequestMessage();
        req.uuid = "req-uuid-sub";
        req.requestUri = "/appmesh/apps/myapp/subscribe";
        req.httpMethod = "POST";
        req.clientAddr = "test-client";
        req.headers = new HashMap<>();
        req.headers.put("Authorization", "Bearer test-token");
        req.query = new HashMap<>();
        req.query.put("events", "START,EXIT,STDOUT");

        byte[] serialized = req.serialize();
        assertNotNull(serialized);
        assertTrue(serialized.length > 0);
    }

    private static MessageDemuxer.MessageReader queueReader(BlockingQueue<byte[]> queue) {
        return () -> {
            byte[] data = queue.take();
            return data.length == 0 ? null : data;
        };
    }

    @Test
    public void testDemuxerRoutesResponseToPreRegisteredWaiter() throws Exception {
        BlockingQueue<byte[]> queue = new LinkedBlockingQueue<>();
        MessageDemuxer demuxer = new MessageDemuxer(queueReader(queue));
        demuxer.start();
        try {
            ResponseMessage resp = new ResponseMessage();
            resp.uuid = "req-s7";
            resp.requestUri = "/appmesh/apps/test";
            resp.httpStatus = 200;
            resp.body = "{}".getBytes("UTF-8");
            resp.headers = new HashMap<>();

            demuxer.registerPending("req-s7");
            queue.put(resp.serialize());

            ResponseMessage got = demuxer.waitForResponse("req-s7");
            assertNotNull(got, "response arriving right after send must not be dropped");
            assertEquals("req-s7", got.uuid);
            assertEquals(200, got.httpStatus);
        } finally {
            demuxer.stop();
        }
    }

    @Test
    public void testDemuxerDisconnectBroadcastUnblocksWaiters() throws Exception {
        BlockingQueue<byte[]> queue = new LinkedBlockingQueue<>();
        MessageDemuxer demuxer = new MessageDemuxer(queueReader(queue));
        demuxer.start();

        final CountDownLatch disconnected = new CountDownLatch(1);
        final AtomicReference<MessageDemuxer.AppEvent> received = new AtomicReference<>();
        demuxer.registerEventCallback("sub-s2", event -> {
            received.set(event);
            disconnected.countDown();
        });

        demuxer.registerPending("req-s2");
        final CountDownLatch waiterDone = new CountDownLatch(1);
        final AtomicReference<ResponseMessage> waiterResult = new AtomicReference<>();
        Thread waiter = new Thread(() -> {
            waiterResult.set(demuxer.waitForResponse("req-s2"));
            waiterDone.countDown();
        });
        waiter.start();

        queue.put(new byte[0]);

        assertTrue(disconnected.await(5, TimeUnit.SECONDS), "disconnect broadcast not delivered");
        assertEquals(MessageDemuxer.EVENT_TYPE_DISCONNECTED, received.get().eventType);
        assertEquals("sub-s2", received.get().subscriptionId);

        assertTrue(waiterDone.await(5, TimeUnit.SECONDS), "pending waiter not woken on disconnect");
        assertNull(waiterResult.get(), "disconnect wakes the waiter with null, never a response");
    }

    @Test
    public void testDemuxerBufferedEventsFlushInOrder() throws Exception {
        BlockingQueue<byte[]> queue = new LinkedBlockingQueue<>();
        MessageDemuxer demuxer = new MessageDemuxer(queueReader(queue));
        demuxer.start();
        try {
            java.util.List<Long> order = java.util.Collections.synchronizedList(new ArrayList<>());
            final CountDownLatch allDelivered = new CountDownLatch(3);
            queue.put(eventFrame("sub-s4", 1));
            queue.put(eventFrame("sub-s4", 2));

            demuxer.registerEventCallback("sub-s4", event -> {
                if (MessageDemuxer.EVENT_TYPE_DISCONNECTED.equals(event.eventType)) {
                    return;
                }
                order.add(event.sequence);
                allDelivered.countDown();
            });

            queue.put(eventFrame("sub-s4", 3));

            assertTrue(allDelivered.await(5, TimeUnit.SECONDS), "buffered + live events not all delivered");
            assertEquals(Arrays.asList(1L, 2L, 3L), order, "buffered events must flush in order before live ones");
        } finally {
            demuxer.stop();
        }
    }

    @Test
    public void testDemuxerDeliversEventWithoutData() throws Exception {
        BlockingQueue<byte[]> queue = new LinkedBlockingQueue<>();
        MessageDemuxer demuxer = new MessageDemuxer(queueReader(queue));
        demuxer.start();
        try {
            final CountDownLatch delivered = new CountDownLatch(1);
            final AtomicReference<MessageDemuxer.AppEvent> received = new AtomicReference<>();
            demuxer.registerEventCallback("sub-null", event -> {
                received.set(event);
                delivered.countDown();
            });

            ResponseMessage resp = new ResponseMessage();
            resp.uuid = "evt-null";
            resp.requestUri = MessageDemuxer.EVENT_URI;
            resp.httpStatus = 200;
            resp.headers = new HashMap<>();
            // The daemon dispatches APP_REMOVED with a null payload.
            resp.body = ("{\"subscription_id\":\"sub-null\",\"event_type\":\"REMOVED\","
                    + "\"app_name\":\"gone-app\",\"timestamp\":0,\"sequence\":9,\"data\":null}")
                    .getBytes(StandardCharsets.UTF_8);
            queue.put(resp.serialize());

            assertTrue(delivered.await(5, TimeUnit.SECONDS), "REMOVED event with null data not delivered");
            assertEquals("REMOVED", received.get().eventType);
            assertEquals("gone-app", received.get().appName);
            assertNull(received.get().data);
        } finally {
            demuxer.stop();
        }
    }

    private static byte[] eventFrame(String subId, long seq) throws IOException {
        ResponseMessage resp = new ResponseMessage();
        resp.uuid = "evt-" + seq;
        resp.requestUri = MessageDemuxer.EVENT_URI;
        resp.httpStatus = 200;
        resp.headers = new HashMap<>();
        resp.body = ("{\"subscription_id\":\"" + subId + "\",\"event_type\":\"START\","
                + "\"app_name\":\"fast-app\",\"timestamp\":0,\"sequence\":" + seq + ",\"data\":{\"pid\":1}}")
                .getBytes(StandardCharsets.UTF_8);
        return resp.serialize();
    }

    @Test
    public void testEventResponseHeaders() throws IOException {
        ResponseMessage resp = new ResponseMessage();
        resp.uuid = "evt-2";
        resp.requestUri = MessageDemuxer.EVENT_URI;
        resp.httpStatus = 200;
        resp.body = "{}".getBytes("UTF-8");
        resp.headers = new HashMap<>();
        resp.headers.put("X-Subscription-Id", "sub-123");
        resp.headers.put("X-Event-Type", "HEALTH");
        resp.headers.put("X-App-Name", "test-app");

        byte[] buf = resp.serialize();
        ResponseMessage decoded = ResponseMessage.deserialize(buf);

        assertEquals("sub-123", decoded.headers.get("X-Subscription-Id"));
        assertEquals("HEALTH", decoded.headers.get("X-Event-Type"));
        assertEquals("test-app", decoded.headers.get("X-App-Name"));
    }
}
