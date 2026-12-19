package appmesh;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.File;
import java.io.IOException;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.InetSocketAddress;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import org.json.JSONArray;
import org.json.JSONObject;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/** Daemon-free coverage for namespace headers and tenancy/security endpoints. */
public class AppMeshClientTenancyTest {
    private static final class SentRequest {
        String method;
        String path;
        String query;
        Map<String, String> headers = new HashMap<>();
        String body;
    }

    private HttpServer server;
    private AppMeshClient client;
    private final List<SentRequest> requests = new ArrayList<>();

    @BeforeEach
    public void setup() throws IOException {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            SentRequest sent = new SentRequest();
            sent.method = exchange.getRequestMethod();
            sent.path = exchange.getRequestURI().getRawPath();
            sent.query = exchange.getRequestURI().getRawQuery();
            exchange.getRequestHeaders().forEach((key, values) -> {
                if (!values.isEmpty()) sent.headers.put(key.toLowerCase(), values.get(0));
            });
            sent.body = new String(Utils.readAllBytes(exchange.getRequestBody()), StandardCharsets.UTF_8);
            requests.add(sent);
            if (sent.path.endsWith("/missing")) {
                respond(exchange, 404, "{\"message\":\"missing\"}");
                return;
            }
            boolean isList = "GET".equals(sent.method) && (
                    sent.path.equals("/appmesh/namespaces")
                            || sent.path.endsWith("/roles")
                            || sent.path.endsWith("/bindings")
                            || sent.path.equals("/appmesh/security/groups"));
            respond(exchange, 200, isList ? "[]" : "{\"ok\":true}");
        });
        server.start();
        client = new AppMeshClient.Builder()
                .baseURL("http://127.0.0.1:" + server.getAddress().getPort())
                .build();
    }

    @AfterEach
    public void tearDown() {
        if (client != null) client.close();
        if (server != null) server.stop(0);
    }

    private static void respond(HttpExchange exchange, int status, String body) throws IOException {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "application/json");
        exchange.sendResponseHeaders(status, bytes.length);
        try (OutputStream output = exchange.getResponseBody()) {
            output.write(bytes);
        }
    }

    private String baseURL() {
        return "http://127.0.0.1:" + server.getAddress().getPort();
    }

    @Test
    public void namespaceHeaderAttachedOnlyWhenConfigured() throws IOException {
        client.listNamespaces();
        assertNull(requests.get(0).headers.get("x-appmesh-namespace"));

        AppMeshClient scoped = new AppMeshClient.Builder()
                .baseURL(baseURL())
                .namespace("team-a")
                .build();
        try {
            scoped.listNamespaces();
            assertEquals("team-a", requests.get(1).headers.get("x-appmesh-namespace"));

            scoped.setNamespace("team-b");
            java.net.HttpURLConnection direct = scoped.request("GET", "/appmesh/namespaces", null,
                    java.util.Collections.singletonMap("X-AppMesh-Namespace", "team-c"), null);
            assertEquals(200, direct.getResponseCode());
            direct.disconnect();
            assertEquals("team-c", requests.get(2).headers.get("x-appmesh-namespace"));
        } finally {
            scoped.close();
        }
    }

    @Test
    public void namespaceRoleBindingGroupPolicyPathsAndPayloads() throws IOException {
        requests.clear();
        client.listNamespaces();
        client.createNamespace("team-a", new JSONObject().put("description", "Team A"));
        client.getNamespace("team-a");
        client.listNamespaceRoles("team-a");
        client.putNamespaceRole("team-a", "deployer", new JSONObject().put("rules", new JSONArray()));
        client.listNamespaceBindings("team-a");
        JSONObject binding = new JSONObject()
                .put("effect", "allow")
                .put("role", "app-operator")
                .put("subjects", new JSONArray()
                        .put(new JSONObject().put("kind", "group").put("name", "team-a")));
        client.putNamespaceBinding("team-a", "b-1", binding);
        client.effectiveNamespaceBindings("team-a", "group:team-a", "apps");
        client.putGroup("team-a", new JSONObject().put("name", "team-a")
                .put("members", new JSONArray().put("p1")));
        client.listGroups();
        client.exportPolicy();
        client.applyPolicy(new JSONArray().put(new JSONObject().put("kind", "Namespace")), true);
        client.deleteNamespace("team-a");
        client.deleteNamespace("team-a", true);
        client.effectiveNamespaceBindings("team-a", "group:team-a", null);
        client.effectiveNamespaceBindings("team-a", "group:team-a");

        assertRequest(0, "GET", "/appmesh/namespaces", null, null);
        assertRequest(1, "POST", "/appmesh/namespaces", null,
                new JSONObject().put("description", "Team A").put("name", "team-a"));
        assertRequest(2, "GET", "/appmesh/namespaces/team-a", null, null);
        assertRequest(3, "GET", "/appmesh/namespaces/team-a/roles", null, null);
        assertRequest(4, "PUT", "/appmesh/namespaces/team-a/roles/deployer", null,
                new JSONObject().put("rules", new JSONArray()));
        assertRequest(5, "GET", "/appmesh/namespaces/team-a/bindings", null, null);
        assertRequest(6, "PUT", "/appmesh/namespaces/team-a/bindings/b-1", null, binding);
        SentRequest effective = requests.get(7);
        assertEquals("GET", effective.method);
        assertEquals("/appmesh/namespaces/team-a/bindings/effective", effective.path);
        assertTrue(effective.query.contains("subject=group%3Ateam-a"));
        assertTrue(effective.query.contains("resource=apps"));
        assertRequest(8, "PUT", "/appmesh/security/groups/team-a", null,
                new JSONObject().put("name", "team-a").put("members", new JSONArray().put("p1")));
        assertRequest(9, "GET", "/appmesh/security/groups", null, null);
        assertRequest(10, "GET", "/appmesh/security/policy", null, null);
        assertRequest(11, "POST", "/appmesh/security/policy/apply", null,
                new JSONObject().put("documents", new JSONArray().put(new JSONObject().put("kind", "Namespace")))
                        .put("dry_run", true));
        assertRequest(12, "DELETE", "/appmesh/namespaces/team-a", null, null);
        assertNull(requests.get(12).query);
        assertRequest(13, "DELETE", "/appmesh/namespaces/team-a", "force=true", null);
        assertRequest(14, "GET", "/appmesh/namespaces/team-a/bindings/effective",
                "subject=group%3Ateam-a", null);
        assertRequest(15, "GET", "/appmesh/namespaces/team-a/bindings/effective",
                "subject=group%3Ateam-a", null);
    }

    @Test
    public void deleteReturnsFalseOnNotFound() throws IOException {
        assertFalse(client.deleteNamespace("missing"));
        assertFalse(client.deleteNamespaceRole("team-a", "missing"));
        assertFalse(client.deleteNamespaceBinding("team-a", "missing"));
        assertFalse(client.deleteGroup("missing"));
        assertTrue(client.deleteNamespace("team-a"));
        assertTrue(client.deleteNamespaceRole("team-a", "deployer"));
        assertTrue(client.deleteNamespaceBinding("team-a", "b-1"));
        assertTrue(client.deleteGroup("team-a"));
    }

    @Test
    public void createNamespaceRejectsMismatchedMetadataName() {
        IllegalArgumentException error = assertThrows(IllegalArgumentException.class,
                () -> client.createNamespace("team-a", new JSONObject().put("name", "team-b")));
        assertTrue(error.getMessage().contains("metadata.name must match namespace"));
        assertThrows(IllegalArgumentException.class,
                () -> client.createNamespace("team-a", new JSONObject().put("name", 1)));
    }

    @Test
    public void tcpAndWssBuildersCarryNamespace() {
        AppMeshClientTCP tcp = new AppMeshClientTCP.Builder().host("127.0.0.1").port(6062)
                .namespace("team-a").build();
        try {
            assertEquals("team-a", tcp.getCommonHeaders().get("X-AppMesh-Namespace"));
        } finally {
            tcp.close();
        }
        AppMeshClientWSS wss = new AppMeshClientWSS.Builder().host("127.0.0.1").port(6063)
                .namespace("team-b").build();
        try {
            assertEquals("team-b", wss.getCommonHeaders().get("X-AppMesh-Namespace"));
        } finally {
            wss.close();
        }
    }

    @Test
    public void framedExplicitNamespaceHeadersOverrideDefaultsCaseInsensitively() throws IOException {
        AppMeshClientTCP tcp = new AppMeshClientTCP.Builder().host("127.0.0.1").port(6062)
                .namespace("team-a").build();
        try {
            RequestMessage frame = tcp.buildRequestMessage("GET", "/appmesh/apps", null,
                    java.util.Collections.singletonMap("x-appmesh-namespace", "team-b"), null, null);
            assertEquals("team-b", frame.headers.get("x-appmesh-namespace"));
            assertEquals(1L, frame.headers.keySet().stream()
                    .filter(key -> key.equalsIgnoreCase(AppMeshClient.X_NAMESPACE_HEADER)).count());
        } finally {
            tcp.close();
        }

        Map<String, String> common = new HashMap<>();
        common.put(AppMeshClient.X_NAMESPACE_HEADER, "team-a");
        Map<String, String> assembled = AppMeshClientWSS.assembleRequestHeaders(common,
                java.util.Collections.singletonMap("X-aPpMeSh-NaMeSpAcE", "team-c"), null);
        assertEquals("team-c", assembled.get("X-aPpMeSh-NaMeSpAcE"));
        assertEquals(1L, assembled.keySet().stream()
                .filter(key -> key.equalsIgnoreCase(AppMeshClient.X_NAMESPACE_HEADER)).count());
    }

    @Test
    public void wssFileDataChannelsCarryNamespace() throws Exception {
        requests.clear();
        File source = File.createTempFile("appmesh-wss-upload", ".txt");
        File destination = File.createTempFile("appmesh-wss-download", ".txt");
        Files.write(source.toPath(), "payload".getBytes(StandardCharsets.UTF_8));
        AppMeshClient.Builder base = new AppMeshClient.Builder()
                .baseURL(baseURL())
                .jwtToken("token")
                .namespace("team-a");
        AppMeshClientWSS wss = new AppMeshClientWSS(base, "127.0.0.1", server.getAddress().getPort()) {
            @Override
            public HttpURLConnection request(String method, String path, Object body, Map<String, String> headers,
                    Map<String, String> params) throws IOException {
                return new HttpURLConnection(new URL(AppMeshClientTenancyTest.this.baseURL())) {
                    @Override
                    public int getResponseCode() {
                        return 200;
                    }

                    @Override
                    public void disconnect() {
                    }

                    @Override
                    public boolean usingProxy() {
                        return false;
                    }

                    @Override
                    public void connect() {
                    }
                };
            }
        };
        try {
            assertTrue(wss.uploadFile(source, "remote.txt", false));
            assertTrue(wss.downloadFile("remote.txt", destination.getAbsolutePath(), false));
            assertEquals(2, requests.size());
            assertEquals("/appmesh/files/ws", requests.get(0).path);
            assertEquals("/appmesh/files/ws", requests.get(1).path);
            assertEquals("team-a", requests.get(0).headers.get("x-appmesh-namespace"));
            assertEquals("team-a", requests.get(1).headers.get("x-appmesh-namespace"));
        } finally {
            wss.close();
            Files.deleteIfExists(source.toPath());
            Files.deleteIfExists(destination.toPath());
        }
    }

    @Test
    public void emptyLabelValueIsSentAsEmptyQueryParameter() throws IOException {
        assertTrue(client.updateLabel("empty", ""));
        SentRequest sent = requests.get(requests.size() - 1);
        assertEquals("PUT", sent.method);
        assertEquals("/appmesh/labels/empty", sent.path);
        assertEquals("value=", sent.query);
    }

    private void assertRequest(int index, String method, String path, String query, JSONObject body) {
        SentRequest sent = requests.get(index);
        assertEquals(method, sent.method, "method at " + index);
        assertEquals(path, sent.path, "path at " + index);
        if (query != null) assertEquals(query, sent.query, "query at " + index);
        if (body != null) {
            assertEquals(new JSONObject(sent.body).toMap(), body.toMap(), "body at " + index);
        }
    }
}
