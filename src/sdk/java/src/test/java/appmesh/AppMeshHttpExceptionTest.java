package appmesh;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import org.json.JSONObject;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * HTTP failures must carry their status code and use one message shape.
 *
 * <p>Intent: a Java caller can distinguish 401/403/404 programmatically instead of
 * parsing method-specific messages, and the 404-as-false existence semantics of the
 * delete APIs stay unchanged.
 */
public class AppMeshHttpExceptionTest {
    private HttpServer server;
    private AppMeshClient client;

    @BeforeEach
    public void setup() throws IOException {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/appmesh/apps/", AppMeshHttpExceptionTest::handle);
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

    @Test
    public void forbiddenRegisterCarriesStatusMethodAndBody() {
        AppMeshHttpException error = assertThrows(AppMeshHttpException.class,
                () -> client.registerApp("denied", new JSONObject().put("command", "true")));

        assertEquals(403, error.getStatusCode());
        assertEquals("PUT", error.getMethod());
        assertEquals("PUT /appmesh/apps/denied", error.getAction());
        assertEquals("forbidden: register", error.getResponseBody());
        assertConsistentMessage("PUT /appmesh/apps/denied", 403, "forbidden: register", error);
    }

    @Test
    public void unknownAppCarriesStatusMethodAndBody() {
        AppMeshHttpException error = assertThrows(AppMeshHttpException.class, () -> client.getApp("unknown"));

        assertEquals(404, error.getStatusCode());
        assertEquals("GET", error.getMethod());
        assertEquals("GET /appmesh/apps/unknown", error.getAction());
        assertEquals("app not found", error.getResponseBody());
        assertConsistentMessage("GET /appmesh/apps/unknown", 404, "app not found", error);
    }

    @Test
    public void ensureOkPathCarriesTheActionName() {
        AppMeshHttpException error = assertThrows(AppMeshHttpException.class, () -> client.enableApp("denied"));

        assertEquals(403, error.getStatusCode());
        assertEquals("enableApp", error.getAction());
        assertConsistentMessage("enableApp", 403, "forbidden: enable", error);
    }

    @Test
    public void deleteStillMapsNotFoundToFalse() throws IOException {
        assertFalse(client.deleteApp("unknown"));
    }

    private static void assertConsistentMessage(String action, int status, String body, AppMeshHttpException error) {
        assertEquals(action + " failed with status " + status + ": " + body, error.getMessage());
    }

    private static void handle(HttpExchange exchange) throws IOException {
        String path = exchange.getRequestURI().getPath();
        String method = exchange.getRequestMethod();
        if ("/appmesh/apps/denied".equals(path) && "PUT".equals(method)) {
            respond(exchange, 403, "forbidden: register");
        } else if ("/appmesh/apps/denied/enable".equals(path) && "POST".equals(method)) {
            respond(exchange, 403, "forbidden: enable");
        } else if ("/appmesh/apps/unknown".equals(path)) {
            respond(exchange, 404, "app not found");
        } else {
            respond(exchange, 200, "{}");
        }
    }

    private static void respond(HttpExchange exchange, int status, String body) throws IOException {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "application/json");
        exchange.sendResponseHeaders(status, bytes.length);
        try (OutputStream output = exchange.getResponseBody()) {
            output.write(bytes);
        }
    }
}
