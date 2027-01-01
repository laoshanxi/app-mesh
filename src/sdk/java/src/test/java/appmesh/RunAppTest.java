package appmesh;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import org.apache.commons.lang3.tuple.Pair;
import org.json.JSONObject;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

public class RunAppTest {
    private static final int PAGE = AppMeshClient.SYNC_RUN_OUTPUT_PAGE_BYTES;
    private static final String RUN = "sync-run-instance";
    private static final String PROCESS_UUID = "proc-uuid-1";

    private HttpServer server;
    private AppMeshClient client;

    @AfterEach
    public void tearDown() {
        if (client != null) client.close();
        if (server != null) server.stop(0);
    }

    private static final class Reply {
        final int status;
        final Map<String, String> headers = new HashMap<>();
        byte[] body = new byte[0];

        Reply(int status) {
            this.status = status;
        }

        Reply header(String name, String value) {
            headers.put(name, value);
            return this;
        }

        Reply body(byte[] body) {
            this.body = body;
            return header("Content-Type", "text/plain; charset=utf-8");
        }

        Reply text(String body, Charset charset) {
            this.body = body.getBytes(charset);
            return header("Content-Type", "text/plain; charset=" + charset.name());
        }
    }

    private static final class Daemon {
        final List<String> requests = Collections.synchronizedList(new ArrayList<>());
        final List<Reply> pages = new ArrayList<>();
        void noPages() {
            this.pages.clear();
        }

        int deleteStatus = 200;
        int outputStatus = HttpURLConnection.HTTP_OK;
        String method;
        String path;
        String query;

        Reply syncRun(int exitCode, byte[] firstPage, boolean truncated) {
            Reply reply = new Reply(200).body(firstPage)
                    .header("X-Exit-Code", String.valueOf(exitCode));
            if (truncated) {
                reply.header("X-App-Name", RUN).header("X-Output-Truncated", "1")
                        .header("X-Output-Position", String.valueOf(firstPage.length));
            }
            return reply;
        }

        /** Continuation pages whose {@code X-Output-Position} continues from the sync reply; an
         *  empty final page is the end-of-output marker the client stops at. */
        void pages(byte[]... pages) {
            this.pages.clear();
            long position = 0;
            if (this.syncReply != null) {
                String base = this.syncReply.headers.get("X-Output-Position");
                if (base != null) {
                    position = Long.parseLong(base);
                }
            }
            for (byte[] page : pages) {
                position += page.length;
                this.pages.add(new Reply(200).body(page).header("X-Output-Position", String.valueOf(position)));
            }
        }

        /** Pre-built replies served in order for output requests, headers exactly as configured. */
        void rawPages(Reply... replies) {
            this.pages.clear();
            Collections.addAll(this.pages, replies);
        }

        void delete(int status) {
            this.deleteStatus = status;
        }

        Reply route(String method, String path, String query) {
            this.method = method;
            this.path = path;
            this.query = query;
            if ("POST".equals(method) && "/appmesh/apps/run".equals(path)) {
                if (splitQuery(query).contains("sync=1")) {
                    requests.add("sync-run");
                    return this.syncReply;
                }
                requests.add("async-run");
                return new Reply(200).body(("{\"name\":\"" + RUN + "\",\"process_uuid\":\"" + PROCESS_UUID + "\"}")
                        .getBytes(StandardCharsets.UTF_8));
            }
            if ("GET".equals(method) && path.startsWith("/appmesh/apps/" + RUN + "/output")) {
                requests.add("output " + query);
                if (this.outputStatus != HttpURLConnection.HTTP_OK) {
                    return new Reply(this.outputStatus).text("daemon exploded", StandardCharsets.UTF_8);
                }
                if (this.pages.isEmpty()) {
                    return new Reply(404).text("app not found", StandardCharsets.UTF_8);
                }
                int index = Math.min(outputReads++, this.pages.size() - 1);
                return this.pages.get(index);
            }
            if ("DELETE".equals(method) && path.equals("/appmesh/apps/" + RUN)) {
                requests.add("delete");
                return new Reply(this.deleteStatus).text("{}", StandardCharsets.UTF_8);
            }
            return new Reply(404).text("not found: " + method + " " + path, StandardCharsets.UTF_8);
        }

        Reply syncReply;
        int outputReads;
    }

    private static java.util.Set<String> splitQuery(String query) {
        return new java.util.HashSet<>(Arrays.asList(query.split("&")));
    }

    private static byte[] repeat(byte b, int count) {
        byte[] result = new byte[count];
        Arrays.fill(result, b);
        return result;
    }

    private AppMeshClient httpClient(final Daemon daemon) throws IOException {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", (HttpExchange exchange) -> {
            URI uri = exchange.getRequestURI();
            String query = uri.getRawQuery() == null ? "" : uri.getRawQuery();
            Reply reply = daemon.route(exchange.getRequestMethod(), uri.getPath(), query);
            byte[] buffer = new byte[4096];
            while (exchange.getRequestBody().read(buffer) != -1) {
            }
            exchange.getResponseHeaders().set("Content-Type", reply.headers.get("Content-Type"));
            for (Map.Entry<String, String> header : reply.headers.entrySet()) {
                exchange.getResponseHeaders().add(header.getKey(), header.getValue());
            }
            exchange.sendResponseHeaders(reply.status, reply.body.length == 0 ? -1 : reply.body.length);
            if (reply.body.length != 0) {
                try (OutputStream os = exchange.getResponseBody()) {
                    os.write(reply.body);
                }
            }
            exchange.close();
        });
        server.start();
        return new AppMeshClient.Builder().baseURL("http://127.0.0.1:" + server.getAddress().getPort()).build();
    }

    private AppMeshClient framedClient(final Daemon daemon, final boolean wss) {
        return wss ? wssClient(daemon) : tcpClient(daemon);
    }

    private AppMeshClient tcpClient(final Daemon daemon) {
        return new AppMeshClientTCP("127.0.0.1", 6062) {
            @Override
            public HttpURLConnection request(String method, String path, Object body, Map<String, String> headers,
                    Map<String, String> params) throws IOException {
                return framedReply(daemon, method, path, params);
            }
        };
    }

    private AppMeshClient wssClient(final Daemon daemon) {
        return new AppMeshClientWSS("127.0.0.1", 6063) {
            @Override
            public HttpURLConnection request(String method, String path, Object body, Map<String, String> headers,
                    Map<String, String> params) throws IOException {
                return framedReply(daemon, method, path, params);
            }
        };
    }

    private HttpURLConnection framedReply(Daemon daemon, String method, String path, Map<String, String> params) {
        StringBuilder query = new StringBuilder();
        if (params != null) {
            for (Map.Entry<String, String> e : params.entrySet()) {
                if (query.length() > 0) {
                    query.append('&');
                }
                query.append(e.getKey()).append('=').append(e.getValue());
            }
        }
        Reply reply = daemon.route(method, path, query.toString());
        ResponseMessage message = new ResponseMessage();
        message.httpStatus = reply.status;
        message.body = reply.body;
        message.headers.putAll(reply.headers);
        try {
            return new TransportHttpURLConnection(new URI("http://appmesh.local" + path).toURL(), message);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private static byte[] fullPage(byte fill) {
        return repeat(fill, PAGE);
    }


    @Test
    public void testUntruncatedOutputIsUnchanged() throws Exception {
        Daemon daemon = new Daemon();
        byte[] hello = "hello\n".getBytes(StandardCharsets.UTF_8);
        daemon.syncReply = daemon.syncRun(3, hello, false);
        client = httpClient(daemon);

        Pair<Integer, String> result = client.runApp(new JSONObject().put("command", "echo hello"), 60);

        assertEquals(Integer.valueOf(3), result.getLeft());
        assertEquals("hello\n", result.getValue());
        assertEquals(Collections.singletonList("sync-run"), daemon.requests);
        assertEquals(new java.util.HashSet<>(Arrays.asList("timeout=60", "sync=1")), splitQuery(daemon.query));
    }

    @Test
    public void testUntruncatedOutputWithLifecycleKeepsQuery() throws Exception {
        Daemon daemon = new Daemon();
        daemon.syncReply = daemon.syncRun(0, "x".getBytes(StandardCharsets.UTF_8), false);
        client = httpClient(daemon);

        Pair<Integer, String> result = client.runApp(new JSONObject(), 5, 30, 1024);

        assertEquals(Integer.valueOf(0), result.getLeft());
        assertEquals("x", result.getValue());
        assertEquals(new java.util.HashSet<>(Arrays.asList("timeout=5", "lifecycle=30", "sync=1")),
                splitQuery(daemon.query));
        assertEquals(Collections.singletonList("sync-run"), daemon.requests);
    }

    @Test
    public void testTruncatedFlagWithoutRunNameIsNotFollowed() throws Exception {
        Daemon daemon = new Daemon();
        daemon.syncReply = new Reply(200).text("partial", StandardCharsets.UTF_8)
                .header("X-Output-Truncated", "1").header("X-Output-Position", "7");
        client = httpClient(daemon);

        assertEquals("partial", client.runApp(new JSONObject(), 60).getValue());
        assertEquals(Collections.singletonList("sync-run"), daemon.requests);
    }

    @Test
    public void testNon2xxStatusThrowsWithStatusAndBody() throws Exception {
        Daemon daemon = new Daemon();
        daemon.syncReply = new Reply(404).text("app not found", StandardCharsets.UTF_8);
        client = httpClient(daemon);

        IOException err = assertThrows(IOException.class, () -> client.runApp(new JSONObject(), 60));
        assertTrue(err.getMessage().contains("404"), err.getMessage());
        assertTrue(err.getMessage().contains("app not found"), err.getMessage());

        Daemon tcpDaemon = new Daemon();
        tcpDaemon.syncReply = new Reply(500).text("engine failure", StandardCharsets.UTF_8);
        AppMeshClient framed = framedClient(tcpDaemon, false);
        IOException tcpErr = assertThrows(IOException.class, () -> framed.runApp(new JSONObject(), 60));
        assertTrue(tcpErr.getMessage().contains("500"), tcpErr.getMessage());
        assertTrue(tcpErr.getMessage().contains("engine failure"), tcpErr.getMessage());
    }

    @Test
    public void testUntruncatedMaxOutputBytesEnforcedByByteLength() throws Exception {
        Daemon daemon = new Daemon();
        daemon.syncReply = new Reply(200).text("café", StandardCharsets.UTF_8).header("X-Exit-Code", "0");
        client = httpClient(daemon);

        IOException err = assertThrows(IOException.class, () -> client.runApp(new JSONObject(), 60, 0, 4));
        assertTrue(err.getMessage().contains("maxOutputBytes=4"), err.getMessage());

        Pair<Integer, String> ok = client.runApp(new JSONObject(), 60, 0, 5);
        assertEquals(Integer.valueOf(0), ok.getLeft());
        assertEquals("café", ok.getValue());
    }

    @Test
    public void testReadResponseThrowsWithErrorBodyInsteadOfFileNotFound() throws Exception {
        Daemon daemon = new Daemon();
        daemon.syncReply = new Reply(404).text("missing-resource", StandardCharsets.UTF_8);
        client = httpClient(daemon);

        Map<String, String> syncQuery = new HashMap<>();
        syncQuery.put("sync", "1");
        HttpURLConnection conn = client.request("POST", "/appmesh/apps/run", new JSONObject(), null, syncQuery);
        assertEquals(404, conn.getResponseCode());
        IOException httpErr = assertThrows(IOException.class, () -> Utils.readResponse(conn));
        assertEquals(AppMeshHttpException.class, httpErr.getClass());
        assertTrue(httpErr.getMessage().contains("404"), httpErr.getMessage());
        assertTrue(httpErr.getMessage().contains("missing-resource"), httpErr.getMessage());

        HttpURLConnection framedConn = framedClient(daemon, false).request("POST", "/appmesh/apps/run", null, null, syncQuery);
        IOException framedErr = assertThrows(IOException.class, () -> Utils.readResponse(framedConn));
        assertTrue(framedErr.getMessage().contains("404"), framedErr.getMessage());
        assertTrue(framedErr.getMessage().contains("missing-resource"), framedErr.getMessage());
        IOException streamErr = assertThrows(IOException.class, framedConn::getInputStream);
        assertTrue(streamErr.getMessage().contains("404"), streamErr.getMessage());
        assertTrue(streamErr.getMessage().contains("missing-resource"), streamErr.getMessage());
    }


    @Test
    public void testPagesAreConcatenatedAndPositionFollowsDaemonHeader() throws Exception {
        Daemon daemon = new Daemon();
        daemon.syncReply = daemon.syncRun(1, fullPage((byte) 'a'), true);
        daemon.pages(fullPage((byte) 'b'), fullPage((byte) 'c'), "tail".getBytes(StandardCharsets.UTF_8),
                new byte[0]);
        client = httpClient(daemon);

        Pair<Integer, String> result = client.runApp(new JSONObject(), 60);

        char[] expected = new char[PAGE];
        Arrays.fill(expected, 'a');
        String a = new String(expected);
        Arrays.fill(expected, 'b');
        String b = new String(expected);
        Arrays.fill(expected, 'c');
        assertEquals(Integer.valueOf(1), result.getLeft());
        assertEquals(a + b + new String(expected) + "tail", result.getValue());
        assertEquals(Arrays.asList("sync-run", "output stdout_position=" + PAGE,
                "output stdout_position=" + (2 * PAGE), "output stdout_position=" + (3 * PAGE),
                "output stdout_position=" + (3 * PAGE + 4), "delete"), daemon.requests);
    }

    @Test
    public void testMultiByteCharacterSplitAcrossPagesIsDecodedOnce() throws Exception {
        byte[] first = fullPage((byte) 'a');
        first[PAGE - 1] = (byte) 0xC3;
        byte[] second = new byte[PAGE - 1];
        Arrays.fill(second, (byte) 'b');
        second[0] = (byte) 0xA9;
        Daemon daemon = new Daemon();
        daemon.syncReply = daemon.syncRun(0, first, true);
        daemon.pages(second, new byte[0]);
        client = httpClient(daemon);

        String output = client.runApp(new JSONObject(), 60).getValue();

        char[] expected = new char[PAGE];
        Arrays.fill(expected, 'a');
        String a = new String(expected);
        Arrays.fill(expected, 'b');
        String expectedOutput = a.substring(0, PAGE - 1) + "é" + new String(expected, 0, PAGE - 2);
        assertEquals(2 * PAGE - 2, output.length());
        assertEquals(expectedOutput, output);
    }

    @Test
    public void testFirstResponseCharsetIsUsed() throws Exception {
        Charset gbk = Charset.forName("GBK");
        byte[] first = "中文".getBytes(gbk);
        Daemon daemon = new Daemon();
        daemon.syncReply = new Reply(200).text("中文", gbk).header("X-Exit-Code", "2").header("X-App-Name", RUN)
                .header("X-Output-Truncated", "1").header("X-Output-Position", String.valueOf(first.length));
        daemon.pages("输出".getBytes(gbk), new byte[0]);
        client = httpClient(daemon);

        Pair<Integer, String> result = client.runApp(new JSONObject(), 60);

        assertEquals(Integer.valueOf(2), result.getLeft());
        assertEquals("中文输出", result.getValue());
    }

    @Test
    public void testExactlyOneFullPageEndsWithAnEmptyPage() throws Exception {
        byte[] page = fullPage((byte) 'z');
        Daemon daemon = new Daemon();
        daemon.syncReply = daemon.syncRun(7, page, true);
        daemon.pages(new byte[0]);
        client = httpClient(daemon);

        Pair<Integer, String> result = client.runApp(new JSONObject(), 60);

        assertEquals(Integer.valueOf(7), result.getLeft());
        assertEquals(PAGE, result.getValue().length());
        assertEquals('z', result.getValue().charAt(PAGE - 1));
        assertEquals(Arrays.asList("sync-run", "output stdout_position=" + PAGE, "delete"), daemon.requests);
    }

    @Test
    public void testDeleteFailureIsTolerated() throws Exception {
        byte[] page = fullPage((byte) 'q');
        Daemon daemon = new Daemon();
        daemon.syncReply = daemon.syncRun(0, page, true);
        daemon.pages("end".getBytes(StandardCharsets.UTF_8), new byte[0]);
        daemon.delete(500);
        client = httpClient(daemon);

        Pair<Integer, String> result = client.runApp(new JSONObject(), 60);

        assertEquals(Integer.valueOf(0), result.getLeft());
        assertEquals(PAGE + 3, result.getValue().length());
        assertEquals(Arrays.asList("sync-run", "output stdout_position=" + PAGE,
                "output stdout_position=" + (PAGE + 3), "delete"), daemon.requests);
    }


    @Test
    public void testMaxOutputExceededThrowsAndKeepsTheRun() throws Exception {
        Daemon daemon = new Daemon();
        daemon.syncReply = daemon.syncRun(0, fullPage((byte) 'a'), true);
        daemon.pages(fullPage((byte) 'b'), fullPage((byte) 'c'), new byte[0]);
        client = httpClient(daemon);

        IOException error = assertThrows(IOException.class,
                () -> client.runApp(new JSONObject(), 60, 0, PAGE + 10));

        assertTrue(error.getMessage().contains("maxOutputBytes=" + (PAGE + 10)), error.getMessage());
        assertTrue(error.getMessage().contains("'" + RUN + "'"), error.getMessage());
        assertTrue(error.getMessage().contains("600 seconds"), error.getMessage());
        assertEquals(Arrays.asList("sync-run", "output stdout_position=" + PAGE), daemon.requests);
    }

    @Test
    public void testOutputExactlyAtCeilingIsReturnedAndRunDeleted() throws Exception {
        byte[] first = fullPage((byte) 'a');
        Daemon daemon = new Daemon();
        daemon.syncReply = daemon.syncRun(0, first, true);
        daemon.pages("end".getBytes(StandardCharsets.UTF_8), new byte[0]);
        client = httpClient(daemon);

        Pair<Integer, String> result = client.runApp(new JSONObject(), 60, 0, PAGE + 3);

        assertEquals(PAGE + 3, result.getValue().length());
        assertEquals(Arrays.asList("sync-run", "output stdout_position=" + PAGE,
                "output stdout_position=" + (PAGE + 3), "delete"), daemon.requests);
    }

    @Test
    public void testFirstPageOverCeilingThrowsWithoutPaging() throws Exception {
        byte[] first = fullPage((byte) 'a');
        Daemon daemon = new Daemon();
        daemon.syncReply = daemon.syncRun(0, first, true);
        daemon.pages("end".getBytes(StandardCharsets.UTF_8));
        client = httpClient(daemon);

        IOException error = assertThrows(IOException.class,
                () -> client.runApp(new JSONObject(), 60, 0, PAGE - 1));

        assertTrue(error.getMessage().contains("maxOutputBytes=" + (PAGE - 1)), error.getMessage());
        assertEquals(Collections.singletonList("sync-run"), daemon.requests);
    }

    @Test
    public void testOutputOfOneAndAHalfPagesOverCeilingThrowsAndKeepsTheRun() throws Exception {
        byte[] first = fullPage((byte) 'a');
        byte[] shortPage = repeat((byte) 'b', PAGE / 2);
        Daemon daemon = new Daemon();
        daemon.syncReply = daemon.syncRun(0, first, true);
        daemon.pages(shortPage);
        client = httpClient(daemon);

        IOException error = assertThrows(IOException.class,
                () -> client.runApp(new JSONObject(), 60, 0, PAGE + 10));

        assertTrue(error.getMessage().contains("maxOutputBytes=" + (PAGE + 10)), error.getMessage());
        assertTrue(error.getMessage().contains("'" + RUN + "'"), error.getMessage());
        assertEquals(Arrays.asList("sync-run", "output stdout_position=" + PAGE), daemon.requests);
    }

    @Test
    public void testShortFinalPageCrossingCeilingThrowsByOneByte() throws Exception {
        byte[] first = fullPage((byte) 'a');
        byte[] shortPage = repeat((byte) 'b', 10);
        Daemon daemon = new Daemon();
        daemon.syncReply = daemon.syncRun(0, first, true);
        daemon.pages(shortPage);
        client = httpClient(daemon);

        IOException error = assertThrows(IOException.class,
                () -> client.runApp(new JSONObject(), 60, 0, PAGE + 9));

        assertTrue(error.getMessage().contains("maxOutputBytes=" + (PAGE + 9)), error.getMessage());
        assertEquals(Arrays.asList("sync-run", "output stdout_position=" + PAGE), daemon.requests);
    }

    @Test
    public void testFailingPageReadPropagatesAndKeepsTheRun() throws Exception {
        Daemon daemon = new Daemon();
        daemon.syncReply = daemon.syncRun(0, fullPage((byte) 'a'), true);
        daemon.noPages();
        client = httpClient(daemon);

        IOException error = assertThrows(IOException.class, () -> client.runApp(new JSONObject(), 60));

        assertTrue(error.getMessage().contains(RUN), error.getMessage());
        assertEquals(Arrays.asList("sync-run", "output stdout_position=" + PAGE), daemon.requests);
    }


    @Test
    public void testTcpTransportFollowsPages() throws Exception {
        assertFramedFollowsPages(false);
    }

    @Test
    public void testWssTransportFollowsPages() throws Exception {
        assertFramedFollowsPages(true);
    }

    private void assertFramedFollowsPages(boolean wss) throws Exception {
        Daemon daemon = new Daemon();
        daemon.syncReply = daemon.syncRun(4, fullPage((byte) 'a'), true);
        daemon.pages("tail".getBytes(StandardCharsets.UTF_8), new byte[0]);
        client = framedClient(daemon, wss);

        Pair<Integer, String> result = client.runApp(new JSONObject(), 60, 0);

        assertEquals(Integer.valueOf(4), result.getLeft());
        assertEquals(PAGE + 4, result.getValue().length());
        assertEquals(Arrays.asList("sync-run", "output stdout_position=" + PAGE,
                "output stdout_position=" + (PAGE + 4), "delete"), daemon.requests);
    }

    @Test
    public void testMissingPositionHeaderFallsBackToPageLength() throws Exception {
        Daemon daemon = new Daemon();
        daemon.syncReply = daemon.syncRun(0, fullPage((byte) 'a'), true);
        daemon.rawPages(
                // continuation page without X-Output-Position: the client falls back to byte arithmetic
                new Reply(200).body("tail".getBytes(StandardCharsets.UTF_8)),
                new Reply(200).body(new byte[0]).header("X-Output-Position", String.valueOf(PAGE + 4)));
        client = httpClient(daemon);

        Pair<Integer, String> result = client.runApp(new JSONObject(), 60);

        assertEquals(Integer.valueOf(0), result.getLeft());
        assertEquals(PAGE + 4, result.getValue().length());
        assertEquals(Arrays.asList("sync-run", "output stdout_position=" + PAGE,
                "output stdout_position=" + (PAGE + 4), "delete"), daemon.requests);
    }

    @Test
    public void testWaitForRunDrainsOutputAfterExitBeforeDeleting() throws Exception {
        Daemon daemon = new Daemon();
        daemon.rawPages(
                new Reply(200).text("partial output", StandardCharsets.UTF_8)
                        .header("X-Output-Position", "14"),
                new Reply(200).body(new byte[0]).header("X-Output-Position", "14").header("X-Exit-Code", "0"));
        client = httpClient(daemon);

        AppMeshClient.AppRun run = client.runAppNowait(new JSONObject(), 60, 0);
        StringBuilder out = new StringBuilder();
        Integer code = client.waitForRun(run, (data, position) -> out.append(data), 20);

        assertEquals(Integer.valueOf(0), code);
        assertEquals("partial output", out.toString());
        List<String> positions = outputPositions(daemon);
        assertEquals(Arrays.asList("0", "14"), positions);
        assertEquals("delete", daemon.requests.get(daemon.requests.size() - 1));
    }

    @Test
    public void testWaitForRunThrowsOnErrorInsteadOfSilentNull() throws Exception {
        Daemon daemon = new Daemon();
        daemon.outputStatus = 503;
        client = httpClient(daemon);

        AppMeshClient.AppRun run = client.runAppNowait(new JSONObject(), 60, 0);
        StringBuilder out = new StringBuilder();
        AppMeshHttpException error = assertThrows(AppMeshHttpException.class,
                () -> client.waitForRun(run, (data, position) -> out.append(data), 20));

        assertTrue(error.getMessage().contains("503"), error.getMessage());
        assertTrue(error.getMessage().contains("daemon exploded"), error.getMessage());
        assertEquals("", out.toString());
        assertEquals(2, daemon.requests.size());
        assertEquals("async-run", daemon.requests.get(0));
        assertTrue(daemon.requests.get(1).startsWith("output "), daemon.requests.get(1));
    }

    @Test
    public void testAsyncRunLifecycleQueryOnlyWhenPositive() throws Exception {
        Daemon daemon = new Daemon();
        client = httpClient(daemon);

        client.runAppNowait(new JSONObject(), 60, 0);
        assertEquals(Collections.singleton("timeout=60"), splitQuery(daemon.query));

        client.runAppNowait(new JSONObject(), 60, 30);
        assertEquals(new java.util.HashSet<>(Arrays.asList("timeout=60", "lifecycle=30")), splitQuery(daemon.query));
    }

    /** The {@code stdout_position} values of the recorded output requests, in request order. */
    private static List<String> outputPositions(Daemon daemon) {
        List<String> positions = new ArrayList<>();
        for (String request : daemon.requests) {
            if (!request.startsWith("output ")) {
                continue;
            }
            for (String part : request.substring("output ".length()).split("&")) {
                if (part.startsWith("stdout_position=")) {
                    positions.add(part.substring("stdout_position=".length()));
                }
            }
        }
        return positions;
    }
}
