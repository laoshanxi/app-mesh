package appmesh;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.concurrent.atomic.AtomicReference;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * The JDK silently resends a request with identical headers (same {@code X-Nonce}, rejected as a
 * replay) on a stale pooled connection, so every SDK request sends {@code Connection: close}.
 */
public class HttpKeepAliveTest {

    private HttpServer server;

    @AfterEach
    public void tearDown() {
        if (server != null) {
            server.stop(0);
        }
    }

    private HttpServer startServer(AtomicReference<String> observedConnection) throws IOException {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", (HttpExchange exchange) -> {
            String connection = exchange.getRequestHeaders().getFirst("Connection");
            if (connection != null) {
                observedConnection.set(connection);
            }
            byte[] reply = "ok".getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().set("Content-Type", "text/plain");
            exchange.sendResponseHeaders(200, reply.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(reply);
            }
        });
        server.start();
        return server;
    }

    private AppMeshClient newClient(HttpServer httpServer) {
        return new AppMeshClient.Builder()
                .baseURL("http://127.0.0.1:" + httpServer.getAddress().getPort())
                .build();
    }

    @Test
    public void restRequestsDeclareConnectionClose() throws Exception {
        AtomicReference<String> observed = new AtomicReference<>("");
        HttpServer httpServer = startServer(observed);
        AppMeshClient client = newClient(httpServer);
        try {
            HttpURLConnection post = client.request("POST", "/appmesh/apps/run",
                    "{\"command\":\"true\"}", null, null);
            assertEquals(200, post.getResponseCode());
            assertEquals("close", observed.get(),
                    "the batch-run POST must not ride a keep-alive connection");
            post.disconnect();

            HttpURLConnection get = client.request("GET", "/appmesh/apps", null, null, null);
            assertEquals(200, get.getResponseCode());
            assertEquals("close", observed.get(),
                    "GETs carry X-Nonce too, so they must not ride a keep-alive connection");
            get.disconnect();
        } finally {
            client.close();
        }
    }

    @Test
    public void sseOpenDeclaresConnectionClose() throws Exception {
        AtomicReference<String> observed = new AtomicReference<>("");
        HttpServer httpServer = startServer(observed);
        AppMeshClient client = newClient(httpServer);
        try {
            HttpURLConnection stream = client.sseRequest("GET", "/appmesh/apps/demo/output/stream",
                    null, null);
            assertEquals(200, stream.getResponseCode());
            assertEquals("close", observed.get(),
                    "the SSE open request must not ride a keep-alive connection");
            stream.disconnect();
        } finally {
            client.close();
        }
    }

    @Test
    public void uploadDeclaresConnectionClose(@TempDir Path tempDir) throws Exception {
        AtomicReference<String> observed = new AtomicReference<>("");
        HttpServer httpServer = startServer(observed);
        AppMeshClient client = newClient(httpServer);
        try {
            Path local = tempDir.resolve("probe.txt");
            Files.write(local, "payload".getBytes(StandardCharsets.UTF_8));
            assertTrue(client.uploadFile(local.toFile(), "/probe.txt", false));
            assertEquals("close", observed.get(),
                    "the upload connection must never be pooled for a later request to reuse");
        } finally {
            client.close();
        }
    }
}
