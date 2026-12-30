package appmesh;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.BufferedReader;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.HashMap;
import java.util.Locale;
import java.util.concurrent.atomic.AtomicReference;
import org.java_websocket.exceptions.LimitExceededException;
import org.junit.jupiter.api.Test;
import org.msgpack.jackson.dataformat.MessagePackFactory;

public class PlainTransportTest {

    private static byte[] readTcpFrame(DataInputStream in) throws IOException {
        int magic = in.readInt();
        if (magic != TCPTransport.TCP_MESSAGE_MAGIC) {
            throw new IOException("bad magic: " + magic);
        }
        int len = in.readInt();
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
    public void testTCPTransportPlaintextDialsWithoutTLS() throws Exception {
        byte[] payload = "plain-tcp-ping".getBytes(StandardCharsets.UTF_8);
        AtomicReference<Throwable> serverError = new AtomicReference<>();
        try (ServerSocket server = new ServerSocket(0, 50, InetAddress.getByName("127.0.0.1"))) {
            server.setSoTimeout(5000);
            Thread t = new Thread(() -> {
                try (Socket socket = server.accept()) {
                    DataInputStream in = new DataInputStream(socket.getInputStream());
                    DataOutputStream out = new DataOutputStream(socket.getOutputStream());
                    byte[] frame = readTcpFrame(in);
                    writeTcpFrame(out, frame);
                } catch (Throwable e) {
                    serverError.set(e);
                }
            });
            t.setDaemon(true);
            t.start();

            try (TCPTransport transport = new TCPTransport("127.0.0.1", server.getLocalPort(), null, true)) {
                assertEquals("tcp://127.0.0.1:" + server.getLocalPort(), transport.toString());
                transport.connect();
                transport.sendMessage(payload);
                assertArrayEquals(payload, transport.receiveMessage());
            }
            t.join(5000);
            assertFalse(t.isAlive(), "plaintext echo server did not finish");
            assertNull(serverError.get(), "plaintext echo server failed: " + serverError.get());
        }
    }

    @Test
    public void testTCPTransportTLSRemainsDefault() throws Exception {
        AtomicReference<Throwable> serverError = new AtomicReference<>();
        try (ServerSocket server = new ServerSocket(0, 50, InetAddress.getByName("127.0.0.1"))) {
            server.setSoTimeout(5000);
            Thread t = new Thread(() -> {
                try (Socket socket = server.accept()) {
                    socket.getOutputStream().write("not tls\n".getBytes(StandardCharsets.US_ASCII));
                    socket.getOutputStream().flush();
                } catch (Throwable e) {
                    serverError.set(e);
                }
            });
            t.setDaemon(true);
            t.start();

            try (TCPTransport transport = new TCPTransport("127.0.0.1", server.getLocalPort(), null)) {
                assertEquals("tcps://127.0.0.1:" + server.getLocalPort(), transport.toString());
                assertThrows(IOException.class, transport::connect,
                        "default TCP transport must refuse a plaintext server");
            }
            t.join(5000);
            assertFalse(t.isAlive(), "TLS rejection server did not finish");
            assertNull(serverError.get(), "TLS rejection server failed: " + serverError.get());
        }
    }

    @Test
    public void testTCPClientPlaintextRequestAndSchemes() throws Exception {
        ObjectMapper msgpack = new ObjectMapper(new MessagePackFactory());
        AtomicReference<Throwable> serverError = new AtomicReference<>();
        AtomicReference<String> requestUri = new AtomicReference<>();
        try (ServerSocket server = new ServerSocket(0, 50, InetAddress.getByName("127.0.0.1"))) {
            server.setSoTimeout(5000);
            Thread t = new Thread(() -> {
                try (Socket socket = server.accept()) {
                    DataInputStream in = new DataInputStream(socket.getInputStream());
                    DataOutputStream out = new DataOutputStream(socket.getOutputStream());
                    RequestMessage req = msgpack.readValue(readTcpFrame(in), RequestMessage.class);
                    requestUri.set(req.requestUri);
                    ResponseMessage resp = new ResponseMessage();
                    resp.uuid = req.uuid;
                    resp.requestUri = req.requestUri;
                    resp.httpStatus = HttpURLConnection.HTTP_OK;
                    resp.headers = new HashMap<>();
                    resp.headers.put("Content-Type", "application/json");
                    resp.body = "{}".getBytes(StandardCharsets.UTF_8);
                    writeTcpFrame(out, resp.serialize());
                } catch (Throwable e) {
                    serverError.set(e);
                }
            });
            t.setDaemon(true);
            t.start();

            try (AppMeshClientTCP client = new AppMeshClientTCP.Builder()
                    .host("127.0.0.1")
                    .port(server.getLocalPort())
                    .restPort(7063)
                    .agentPort(7060)
                    .plainTransport(true)
                    .jwtToken("plain-token")
                    .build()) {
                assertEquals("http://127.0.0.1:" + server.getLocalPort(), client.getBaseURL());
                assertEquals("http://127.0.0.1:7063", client.directRequestBaseURL());
                assertEquals("http://127.0.0.1:7063", client.sseRequestBaseURL());
                client.setForwardTo("target.example");
                assertEquals("http://127.0.0.1:7060", client.sseRequestBaseURL());
                client.setForwardTo(null);
                assertNull(client.getSSLSocketFactory(), "plaintext must not build a TLS socket factory");
                HttpURLConnection conn = client.request("GET", "/appmesh/config", null, null, null);
                assertEquals(HttpURLConnection.HTTP_OK, conn.getResponseCode());
            }
            t.join(5000);
            assertFalse(t.isAlive(), "plaintext request server did not finish");
            assertNull(serverError.get(), "plaintext request server failed: " + serverError.get());
            assertEquals("/appmesh/config", requestUri.get());
        }
    }

    @Test
    public void testPlainTransportBuilderSchemesAndTLSDefault() throws IOException {
        try (AppMeshClientTCP plainTcp = new AppMeshClientTCP.Builder()
                .host("node.example").port(6062).restPort(7063).agentPort(7060)
                .plainTransport(true).disableSSLVerify().jwtToken("tok").build()) {
            assertEquals("http://node.example:6062", plainTcp.getBaseURL());
            assertEquals("http://node.example:7063", plainTcp.directRequestBaseURL());
            assertEquals("http://node.example:7063", plainTcp.sseRequestBaseURL());
            assertNull(plainTcp.getSSLSocketFactory(), "plaintext must skip SSL context creation");
            plainTcp.setForwardTo("target.example");
            assertEquals("http://node.example:7060", plainTcp.sseRequestBaseURL());
        }
        try (AppMeshClientTCP tlsTcp = new AppMeshClientTCP.Builder()
                .host("node.example").port(6062).disableSSLVerify().jwtToken("tok").build()) {
            assertEquals("https://node.example:6062", tlsTcp.getBaseURL());
            assertEquals("https://node.example:6063", tlsTcp.directRequestBaseURL());
            assertNotNull(tlsTcp.getSSLSocketFactory(), "TLS remains the default");
        }
        try (AppMeshClientWSS plainWss = new AppMeshClientWSS.Builder()
                .host("node.example").port(6063).agentPort(7060)
                .plainTransport(true).disableSSLVerify().jwtToken("tok").build()) {
            assertEquals("http://node.example:6063", plainWss.getBaseURL());
            assertEquals("http://node.example:6063", plainWss.directRequestBaseURL());
            assertEquals("http://node.example:6063", plainWss.sseRequestBaseURL());
            assertNull(plainWss.getSSLSocketFactory(), "plaintext must skip SSL context creation");
            plainWss.setForwardTo("target.example");
            assertEquals("http://node.example:7060", plainWss.sseRequestBaseURL());
        }
        try (AppMeshClientWSS tlsWss = new AppMeshClientWSS.Builder()
                .host("node.example").port(6063).agentPort(7060)
                .disableSSLVerify().jwtToken("tok").build()) {
            assertEquals("https://node.example:6063", tlsWss.getBaseURL());
            assertEquals("https://node.example:6063", tlsWss.directRequestBaseURL());
            assertEquals("https://node.example:6063", tlsWss.sseRequestBaseURL());
            tlsWss.setForwardTo("target.example");
            assertEquals("https://node.example:7060", tlsWss.sseRequestBaseURL());
            assertNotNull(tlsWss.getSSLSocketFactory(), "TLS remains the default");
        }
    }

    @Test
    public void testWSSTransportPlaintextDialsWithoutTLS() throws Exception {
        AtomicReference<Throwable> serverError = new AtomicReference<>();
        try (ServerSocket server = new ServerSocket(0, 50, InetAddress.getByName("127.0.0.1"))) {
            server.setSoTimeout(5000);
            Thread t = new Thread(() -> {
                try (Socket socket = server.accept()) {
                    BufferedReader reader = new BufferedReader(
                            new InputStreamReader(socket.getInputStream(), StandardCharsets.US_ASCII));
                    String key = null;
                    String line;
                    while ((line = reader.readLine()) != null && !line.isEmpty()) {
                        if (line.toLowerCase(Locale.ROOT).startsWith("sec-websocket-key:")) {
                            key = line.substring(line.indexOf(':') + 1).trim();
                        }
                    }
                    if (key == null) {
                        throw new IOException("missing Sec-WebSocket-Key");
                    }
                    String accept = Base64.getEncoder().encodeToString(MessageDigest.getInstance("SHA-1").digest(
                            (key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11")
                                    .getBytes(StandardCharsets.US_ASCII)));
                    String response = "HTTP/1.1 101 Switching Protocols\r\n"
                            + "Upgrade: websocket\r\n"
                            + "Connection: Upgrade\r\n"
                            + "Sec-WebSocket-Accept: " + accept + "\r\n"
                            + "Sec-WebSocket-Protocol: appmesh-ws\r\n\r\n";
                    OutputStream out = socket.getOutputStream();
                    out.write(response.getBytes(StandardCharsets.US_ASCII));
                    out.flush();
                    socket.setSoTimeout(5000);
                    java.io.InputStream in = socket.getInputStream();
                    if (in.read() == 0x88) {
                        int second = in.read();
                        int length = second & 0x7f;
                        if (length == 126) {
                            length = (in.read() << 8) | in.read();
                        }
                        for (int i = 0; i < length + 4; i++) {
                            if (in.read() == -1) {
                                break;
                            }
                        }
                        out.write(new byte[] {(byte) 0x88, 0x00});
                        out.flush();
                    }
                } catch (Throwable e) {
                    serverError.set(e);
                }
            });
            t.setDaemon(true);
            t.start();

            try (WSSTransport transport = new WSSTransport("127.0.0.1", server.getLocalPort(), null, true)) {
                assertEquals("ws://127.0.0.1:" + server.getLocalPort(), transport.toString());
                transport.connect();
                assertTrue(transport.connected());
            }
            t.join(5000);
            assertFalse(t.isAlive(), "plaintext WebSocket server did not finish");
            assertNull(serverError.get(), "plaintext WebSocket server failed: " + serverError.get());
        }
    }

    @Test
    public void testWSSTransportTLSRemainsDefault() {
        try (WSSTransport transport = new WSSTransport("node.example", 6063)) {
            assertEquals("wss://node.example:6063", transport.toString());
        }
    }

    @Test
    public void testWSSReceiveLimitWiredToMaxBlockSize() {
        assertEquals(160 * 1024 * 1024, WSSTransport.WSS_MAX_BLOCK_SIZE);
        try (WSSTransport transport = new WSSTransport("node.example", 6063)) {
            assertEquals(WSSTransport.WSS_MAX_BLOCK_SIZE, transport.getDraft().getMaxFrameSize(),
                    "the receive cap must arm the library's per-frame limit");
        }
    }

    @Test
    public void testWSSOversizedFrameHeaderRejectedWithoutBuffering() {
        try (WSSTransport transport = new WSSTransport("node.example", 6063)) {
            // Server-frame header (FIN + binary, 64-bit length) declaring an over-limit payload
            ByteBuffer header = ByteBuffer.allocate(10);
            header.put((byte) 0x82).put((byte) 0x7F).putLong((long) WSSTransport.WSS_MAX_BLOCK_SIZE + 1);
            header.flip();
            assertThrows(LimitExceededException.class, () -> transport.getDraft().translateFrame(header));
        }
    }
}
