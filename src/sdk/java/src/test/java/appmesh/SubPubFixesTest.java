package appmesh;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.File;
import java.io.IOException;
import java.math.BigInteger;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Date;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSocket;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.json.JSONObject;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.msgpack.jackson.dataformat.MessagePackFactory;

public class SubPubFixesTest {

    private static java.io.InputStream body(String text) {
        return new ByteArrayInputStream(text.getBytes(StandardCharsets.UTF_8));
    }

    private static HttpURLConnection fakeConnection(int status) throws IOException {
        return fakeConnection(status, null);
    }

    private static HttpURLConnection fakeConnection(int status, String wwwAuthenticate) throws IOException {
        return new HttpURLConnection(new URL("http://appmesh.test")) {
            @Override public void disconnect() {}
            @Override public boolean usingProxy() { return false; }
            @Override public void connect() {}
            @Override public int getResponseCode() { return status; }
            @Override public java.io.InputStream getInputStream() { return body(""); }
            @Override public String getHeaderField(String name) {
                return "WWW-Authenticate".equalsIgnoreCase(name) ? wwwAuthenticate : null;
            }
        };
    }

    private static SSLContext createSelfSignedServerContext() throws Exception {
        KeyPairGenerator gen = KeyPairGenerator.getInstance("RSA");
        gen.initialize(2048);
        KeyPair kp = gen.generateKeyPair();
        long now = System.currentTimeMillis();
        X500Name subject = new X500Name("CN=127.0.0.1");
        ContentSigner signer = new JcaContentSignerBuilder("SHA256WithRSA").build(kp.getPrivate());
        X509Certificate cert = new JcaX509CertificateConverter().getCertificate(
                new JcaX509v3CertificateBuilder(subject, BigInteger.ONE, new Date(now - 60_000L),
                        new Date(now + 86_400_000L), subject, kp.getPublic()).build(signer));
        KeyStore ks = KeyStore.getInstance("PKCS12");
        ks.load(null, null);
        ks.setKeyEntry("server", kp.getPrivate(), new char[0], new X509Certificate[] { cert });
        KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(ks, new char[0]);
        SSLContext ctx = SSLContext.getInstance("TLS");
        ctx.init(kmf.getKeyManagers(), null, null);
        return ctx;
    }

    private static byte[] readTcpFrame(DataInputStream in) throws IOException {
        int magic = in.readInt();
        if (magic != TCPTransport.TCP_MESSAGE_MAGIC) {
            throw new IOException("bad magic: " + magic);
        }
        int len = in.readInt();
        if (len == 0) {
            return new byte[0];
        }
        byte[] buf = new byte[len];
        in.readFully(buf);
        return buf;
    }

    private static void writeTcpFrame(DataOutputStream out, byte[] payload) throws IOException {
        out.writeInt(TCPTransport.TCP_MESSAGE_MAGIC);
        out.writeInt(payload.length);
        if (payload.length > 0) {
            out.write(payload);
        }
        out.flush();
    }

    @Test
    public void testFileTransferSucceedsWhileDemuxerActive(@TempDir Path tmpDir) throws Exception {
        SSLContext serverCtx = createSelfSignedServerContext();
        ObjectMapper msgpack = new ObjectMapper(new MessagePackFactory());
        byte[] downloadPayload = "java-ephemeral-download-bytes".getBytes(StandardCharsets.UTF_8);
        byte[] uploadPayload = "java-ephemeral-upload-bytes".getBytes(StandardCharsets.UTF_8);
        AtomicInteger conns = new AtomicInteger();
        AtomicReference<byte[]> uploaded = new AtomicReference<>();
        CountDownLatch uploadDone = new CountDownLatch(1);
        List<Map<String, String>> seenHeaders = Collections.synchronizedList(new ArrayList<>());

        try (SSLServerSocket server = (SSLServerSocket) serverCtx.getServerSocketFactory().createServerSocket(0)) {
            Thread acceptThread = new Thread(() -> {
                while (!server.isClosed()) {
                    try {
                        SSLSocket sock = (SSLSocket) server.accept();
                        conns.incrementAndGet();
                        Thread t = new Thread(() -> {
                            try (SSLSocket s = sock) {
                                DataInputStream in = new DataInputStream(s.getInputStream());
                                DataOutputStream out = new DataOutputStream(s.getOutputStream());
                                while (!s.isClosed()) {
                                    byte[] frame = readTcpFrame(in);
                                    if (frame.length == 0) {
                                        break;
                                    }
                                    RequestMessage req = msgpack.readValue(frame, RequestMessage.class);
                                    seenHeaders.add(req.headers);
                                    ResponseMessage resp = new ResponseMessage();
                                    resp.uuid = req.uuid;
                                    resp.requestUri = req.requestUri;
                                    resp.httpStatus = HttpURLConnection.HTTP_OK;
                                    if ("/appmesh/files".equals(req.requestUri)
                                            && "GET".equals(req.httpMethod)) {
                                        resp.headers.put(AppMeshClient.X_RECV_FILE_SOCKET_HEADER, "true");
                                        writeTcpFrame(out, resp.serialize());
                                        writeTcpFrame(out, downloadPayload);
                                        writeTcpFrame(out, new byte[0]);
                                        return;
                                    } else if ("/appmesh/files".equals(req.requestUri)
                                            && "POST".equals(req.httpMethod)) {
                                        resp.headers.put(AppMeshClient.X_SEND_FILE_SOCKET_HEADER, "true");
                                        writeTcpFrame(out, resp.serialize());
                                        ByteArrayOutputStream rec = new ByteArrayOutputStream();
                                        while (true) {
                                            byte[] chunk = readTcpFrame(in);
                                            if (chunk.length == 0) {
                                                break;
                                            }
                                            rec.write(chunk);
                                        }
                                        uploaded.set(rec.toByteArray());
                                        uploadDone.countDown();
                                        return;
                                    }
                                }
                            } catch (IOException ignored) {
                            }
                        });
                        t.setDaemon(true);
                        t.start();
                    } catch (IOException e) {
                        break;
                    }
                }
            });
            acceptThread.setDaemon(true);
            acceptThread.start();

            try (AppMeshClientTCP client = new AppMeshClientTCP.Builder()
                    .host("127.0.0.1")
                    .port(server.getLocalPort())
                    .disableSSLVerify()
                    .jwtToken("ephemeral-java-tok")
                    .build()) {
                client.setForwardTo("10.0.0.2:6062");
                client.enableDemuxer();
                assertTrue(client.getDemuxer().isRunning());

                Path dst = tmpDir.resolve("dl.bin");
                assertTrue(client.downloadFile("/remote/file", dst.toString(), false));
                assertArrayEquals(downloadPayload, Files.readAllBytes(dst));

                Path src = tmpDir.resolve("ul.bin");
                Files.write(src, uploadPayload);
                assertTrue(client.uploadFile(src.toFile(), "/remote/up", false));
                assertTrue(uploadDone.await(5, TimeUnit.SECONDS));
                assertArrayEquals(uploadPayload, uploaded.get());

                assertEquals(2, seenHeaders.size());
                for (Map<String, String> h : seenHeaders) {
                    assertEquals("Bearer ephemeral-java-tok", h.get(AppMeshClient.AUTHORIZATION_HEADER));
                    assertEquals("10.0.0.2:6062", h.get(AppMeshClient.X_TARGET_HOST_HEADER));
                }
                assertTrue(client.getDemuxer().isRunning());
                assertEquals(3, conns.get());
            }
        }
    }


    private static class ScriptedTCPClient extends AppMeshClientTCP {
        final List<String> tokens = new ArrayList<>();
        final List<Integer> statuses = new ArrayList<>();
        // WWW-Authenticate value returned on the first (401) response, or null for none.
        String challenge401;
        int calls;

        ScriptedTCPClient() {
            super("127.0.0.1", 6062);
        }

        @Override
        protected HttpURLConnection doRequest(String method, String path, Object bodyObj,
                Map<String, String> headers, Map<String, String> params, String tokenOverride) {
            calls++;
            tokens.add(tokenOverride);
            int status = statuses.size() >= calls ? statuses.get(calls - 1) : 200;
            try {
                return fakeConnection(status, calls == 1 ? challenge401 : null);
            } catch (IOException e) {
                throw new RuntimeException(e);
            }
        }
    }

    private static final class FakeRefreshProvider implements TokenProvider {
        String token;
        int refreshCount;

        FakeRefreshProvider(String token) {
            this.token = token;
        }

        @Override
        public String getAccessToken() {
            return token;
        }

        @Override
        public boolean canRefresh() {
            return true;
        }

        @Override
        public String refreshAccessToken(String rejectedToken) {
            refreshCount++;
            token = "fresh-token";
            return token;
        }
    }

    @Test
    public void testTCP401TriggersSingleRefreshAndReplay() throws IOException {
        ScriptedTCPClient client = new ScriptedTCPClient();
        FakeRefreshProvider provider = new FakeRefreshProvider("stale-token");
        client.setTokenProvider(provider);
        client.statuses.add(HttpURLConnection.HTTP_UNAUTHORIZED);
        client.statuses.add(HttpURLConnection.HTTP_OK);

        HttpURLConnection conn = client.request("GET", "/appmesh/apps/test", null, null, null);
        assertEquals(HttpURLConnection.HTTP_OK, conn.getResponseCode());
        assertEquals(2, client.calls, "the 401 must replay exactly once");
        assertEquals(1, provider.refreshCount);
        assertEquals("stale-token", client.tokens.get(0));
        assertEquals("fresh-token", client.tokens.get(1), "the replay must carry the refreshed bearer");
    }

    @Test
    public void testTCPSecond401Fails() {
        ScriptedTCPClient client = new ScriptedTCPClient();
        client.setTokenProvider(new FakeRefreshProvider("stale-token"));
        client.statuses.add(HttpURLConnection.HTTP_UNAUTHORIZED);
        client.statuses.add(HttpURLConnection.HTTP_UNAUTHORIZED);

        IOException e = assertThrows(IOException.class,
                () -> client.request("GET", "/appmesh/apps/test", null, null, null));
        assertTrue(e.getMessage().contains("failed to replace a rejected access token"));
    }

    @Test
    public void testTCPCallerManagedAuthDisablesRetry() throws IOException {
        ScriptedTCPClient client = new ScriptedTCPClient();
        client.setTokenProvider(new FakeRefreshProvider("stale-token"));
        client.statuses.add(HttpURLConnection.HTTP_UNAUTHORIZED);

        Map<String, String> headers = new HashMap<>();
        headers.put("Authorization", "Bearer caller-token");
        HttpURLConnection conn = client.request("GET", "/appmesh/apps/test", null, headers, null);
        assertEquals(HttpURLConnection.HTTP_UNAUTHORIZED, conn.getResponseCode());
        assertEquals(1, client.calls, "an explicit Authorization header must disable the retry");
    }

    @Test
    public void testTCPSigned401WithoutChallengeDoesNotRefresh() throws IOException {
        ScriptedTCPClient client = new ScriptedTCPClient();
        FakeRefreshProvider provider = new FakeRefreshProvider("stale-token");
        client.setTokenProvider(provider);
        client.setRequestSignature("key-id", "secret");
        client.statuses.add(HttpURLConnection.HTTP_UNAUTHORIZED);

        HttpURLConnection conn = client.request("GET", "/appmesh/apps/test", null, null, null);
        assertEquals(HttpURLConnection.HTTP_UNAUTHORIZED, conn.getResponseCode());
        assertEquals(1, client.calls, "a signature failure must not replay");
        assertEquals(0, provider.refreshCount, "no refresh without an invalid_token challenge");
    }

    @Test
    public void testTCPSigned401WithChallengeRefreshes() throws IOException {
        ScriptedTCPClient client = new ScriptedTCPClient();
        FakeRefreshProvider provider = new FakeRefreshProvider("stale-token");
        client.setTokenProvider(provider);
        client.setRequestSignature("key-id", "secret");
        client.challenge401 = "Bearer realm=\"appmesh\", error=\"invalid_token\"";
        client.statuses.add(HttpURLConnection.HTTP_UNAUTHORIZED);
        client.statuses.add(HttpURLConnection.HTTP_OK);

        HttpURLConnection conn = client.request("GET", "/appmesh/apps/test", null, null, null);
        assertEquals(HttpURLConnection.HTTP_OK, conn.getResponseCode());
        assertEquals(1, provider.refreshCount, "a bearer-pinned 401 still refreshes once");
        assertEquals("fresh-token", client.tokens.get(1));
    }


    private static class ScriptedWSSClient extends AppMeshClientWSS {
        final List<String> tokens = new ArrayList<>();
        // WWW-Authenticate value returned on the first (401) response, or null for none.
        String challenge401;
        int calls;

        ScriptedWSSClient() {
            super("127.0.0.1", 6063);
        }

        @Override
        protected HttpURLConnection doRequest(String method, String path, Object bodyObj,
                Map<String, String> headers, Map<String, String> params, String tokenOverride) {
            calls++;
            tokens.add(tokenOverride);
            int status = calls == 1 ? HttpURLConnection.HTTP_UNAUTHORIZED : HttpURLConnection.HTTP_OK;
            try {
                return fakeConnection(status, calls == 1 ? challenge401 : null);
            } catch (IOException e) {
                throw new RuntimeException(e);
            }
        }
    }

    @Test
    public void testWSS401TriggersSingleRefreshAndReplay() throws IOException {
        ScriptedWSSClient client = new ScriptedWSSClient();
        FakeRefreshProvider provider = new FakeRefreshProvider("stale-token");
        client.setTokenProvider(provider);

        HttpURLConnection conn = client.request("GET", "/appmesh/apps/test", null, null, null);
        assertEquals(HttpURLConnection.HTTP_OK, conn.getResponseCode());
        assertEquals(2, client.calls);
        assertEquals(1, provider.refreshCount);
        assertEquals("fresh-token", client.tokens.get(1));
    }

    @Test
    public void testWSSSigned401WithoutChallengeDoesNotRefresh() throws IOException {
        ScriptedWSSClient client = new ScriptedWSSClient();
        FakeRefreshProvider provider = new FakeRefreshProvider("stale-token");
        client.setTokenProvider(provider);
        client.setRequestSignature("key-id", "secret");

        HttpURLConnection conn = client.request("GET", "/appmesh/apps/test", null, null, null);
        assertEquals(HttpURLConnection.HTTP_UNAUTHORIZED, conn.getResponseCode());
        assertEquals(1, client.calls, "a signature failure must not replay");
        assertEquals(0, provider.refreshCount, "no refresh without an invalid_token challenge");
    }

    @Test
    public void testWSSSigned401WithChallengeRefreshes() throws IOException {
        ScriptedWSSClient client = new ScriptedWSSClient();
        FakeRefreshProvider provider = new FakeRefreshProvider("stale-token");
        client.setTokenProvider(provider);
        client.setRequestSignature("key-id", "secret");
        client.challenge401 = "Bearer realm=\"appmesh\", error=\"invalid_token\"";

        HttpURLConnection conn = client.request("GET", "/appmesh/apps/test", null, null, null);
        assertEquals(HttpURLConnection.HTTP_OK, conn.getResponseCode());
        assertEquals(2, client.calls);
        assertEquals(1, provider.refreshCount, "a bearer-pinned 401 still refreshes once");
        assertEquals("fresh-token", client.tokens.get(1));
    }


    @Test
    public void testWSSPerRequestForwardCarriesBearer() {
        Map<String, String> common = new HashMap<>();
        common.put("Authorization", "Bearer tok");
        Map<String, String> extra = new HashMap<>();
        extra.put("X-Target-Host", "10.0.0.2:6062");

        Map<String, String> merged = AppMeshClientWSS.assembleRequestHeaders(common, extra, "Bearer tok");
        assertEquals("Bearer tok", merged.get("Authorization"),
                "a per-request X-Target-Host must receive the bearer");
        assertEquals("10.0.0.2:6062", merged.get("X-Target-Host"));
    }

    @Test
    public void testWSSClientWideForwardCarriesBearer() {
        Map<String, String> common = new HashMap<>();
        common.put("Authorization", "Bearer tok");
        common.put("X-Target-Host", "10.0.0.2:6062");

        Map<String, String> merged = AppMeshClientWSS.assembleRequestHeaders(common, null, "Bearer tok");
        assertEquals("Bearer tok", merged.get("Authorization"));
    }

    @Test
    public void testWSSNonForwardedStripsBearer() {
        Map<String, String> common = new HashMap<>();
        common.put("Authorization", "Bearer tok");

        Map<String, String> merged = AppMeshClientWSS.assembleRequestHeaders(common, null, "Bearer tok");
        assertNull(merged.get("Authorization"), "the gateway session authenticates; no per-request bearer");
    }

    @Test
    public void testWSSExplicitCallerAuthWins() {
        Map<String, String> common = new HashMap<>();
        common.put("Authorization", "Bearer tok");
        Map<String, String> extra = new HashMap<>();
        extra.put("X-Target-Host", "10.0.0.2:6062");
        extra.put("Authorization", "Bearer caller");

        Map<String, String> merged = AppMeshClientWSS.assembleRequestHeaders(common, extra, "Bearer tok");
        assertEquals("Bearer caller", merged.get("Authorization"),
                "an explicit per-request Authorization must not be clobbered");
    }


    private static String liveBearer() {
        String bearer = System.getenv("APPMESH_BEARER_TOKEN");
        org.junit.jupiter.api.Assumptions.assumeTrue(bearer != null && !bearer.isEmpty(),
                "APPMESH_BEARER_TOKEN is required for live integration tests");
        return bearer;
    }

    private static AppMeshClientTCP liveTCPClient() {
        return new AppMeshClientTCP.Builder().host("127.0.0.1").port(6062)
                .disableSSLVerify().jwtToken(liveBearer()).build();
    }

    @Test
    public void testLiveTCPWaitStreams() throws Exception {
        try (AppMeshClientTCP client = liveTCPClient()) {
            JSONObject app = new JSONObject()
                    .put("name", "live-java-wait-" + System.nanoTime() % 1000000)
                    .put("command", "echo live-java-line-1; echo live-java-line-2")
                    .put("shell", true);
            AppMeshClient.AppRun run = client.runAppNowait(app, 10, 0);
            StringBuilder out = new StringBuilder();
            Integer code = client.waitForRun(run, (data, position) -> out.append(data), 20);
            assertEquals(Integer.valueOf(0), code);
            assertTrue(out.toString().contains("live-java-line-1"), "stdout not streamed: " + out);
            assertTrue(out.toString().contains("live-java-line-2"), "stdout not streamed: " + out);
        }
    }

    @Test
    public void testLiveTCPFileTransferGuard() throws Exception {
        try (AppMeshClientTCP client = liveTCPClient()) {
            org.json.JSONObject sub = client.subscribe("*", "START");
            String subId = sub.getString("subscription_id");

            assertTrue(client.uploadFile(new File("/etc/hosts"), "/opt/appmesh/work/share/e2e-java-seed", true));
            assertTrue(client.downloadFile("/opt/appmesh/work/share/e2e-java-seed", "/tmp/e2e-java-while-sub", false));

            client.unsubscribe(subId);
            assertTrue(client.downloadFile("/opt/appmesh/work/share/e2e-java-seed", "/tmp/e2e-java-after-unsub", false));
        }
    }

    @Test
    public void testLiveWSSWaitStreams() throws Exception {
        AppMeshClientWSS client = new AppMeshClientWSS.Builder().host("127.0.0.1").port(6063)
                .disableSSLVerify().jwtToken(liveBearer()).build();
        try {
            org.json.JSONObject app = new JSONObject()
                    .put("name", "live-java-wss-" + System.nanoTime() % 1000000)
                    .put("command", "echo wss-java-line")
                    .put("shell", true);
            AppMeshClient.AppRun run = client.runAppNowait(app, 10, 0);
            StringBuilder out = new StringBuilder();
            Integer code = client.waitForRun(run, (data, position) -> out.append(data), 20);
            assertEquals(Integer.valueOf(0), code);
            assertTrue(out.toString().contains("wss-java-line"), "stdout not streamed: " + out);
        } finally {
            client.close();
        }
    }

    private static final class LiveStaleFreshProvider implements TokenProvider {
        final String valid;
        int refreshCount;

        LiveStaleFreshProvider(String valid) {
            this.valid = valid;
        }

        @Override
        public String getAccessToken() {
            return refreshCount == 0 ? "definitely-stale-token" : valid;
        }

        @Override
        public boolean canRefresh() {
            return true;
        }

        @Override
        public String refreshAccessToken(String rejectedToken) {
            refreshCount++;
            return valid;
        }
    }

    @Test
    public void testLiveTCP401RefreshRetry() throws Exception {
        AppMeshClientTCP client = new AppMeshClientTCP.Builder().host("127.0.0.1").port(6062)
                .disableSSLVerify().build();
        LiveStaleFreshProvider provider = new LiveStaleFreshProvider(liveBearer());
        client.setTokenProvider(provider);
        try {
            org.json.JSONArray apps = client.listApps();
            assertTrue(apps.length() > 0, "the replay with the refreshed token must succeed");
            assertEquals(1, provider.refreshCount, "exactly one refresh must happen");
        } finally {
            client.close();
        }
    }
}
