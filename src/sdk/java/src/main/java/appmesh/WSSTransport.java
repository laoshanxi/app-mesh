package appmesh;

import java.io.IOException;
import java.net.URI;
import java.nio.ByteBuffer;
import java.util.Collections;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import javax.net.ssl.SSLSocketFactory;

import org.java_websocket.client.WebSocketClient;
import org.java_websocket.drafts.Draft_6455;
import org.java_websocket.enums.ReadyState;
import org.java_websocket.extensions.IExtension;
import org.java_websocket.handshake.ServerHandshake;
import org.java_websocket.protocols.IProtocol;
import org.java_websocket.protocols.Protocol;

/**
 * WebSocket Secure (WSS) transport layer with TLS support, or plaintext
 * WebSocket (ws://) when plaintext transport is opted in.
 * This implementation uses blocking-style operations with configurable
 * timeouts.
 */
public class WSSTransport implements AutoCloseable {

    /** Maximum message size: 100 MB */
    public static final int WSS_MAX_BLOCK_SIZE = 100 * 1024 * 1024;
    /** Default connect timeout in seconds */
    public static final int WSS_CONNECT_TIMEOUT = 30;

    private final String host;
    private final int port;
    private final SSLSocketFactory sslSocketFactory;
    private final boolean plainTransport;
    private final Draft_6455 draft;

    private volatile WebSocketClient client;
    private final ArrayBlockingQueue<byte[]> recvQueue = new ArrayBlockingQueue<>(1024);
    private final AtomicReference<Exception> lastError = new AtomicReference<>();

    private int connectTimeout = WSS_CONNECT_TIMEOUT;
    // null = follow connectTimeout (legacy coupling kept for backward compatibility)
    private Integer connectionLostTimeout;
    private volatile String authorization;

    public WSSTransport setAuthorization(String authorization) {
        this.authorization = authorization;
        return this;
    }

    public WSSTransport(String host, int port) {
        this(host, port, null, false);
    }

    public WSSTransport(String host, int port, SSLSocketFactory sslSocketFactory) {
        this(host, port, sslSocketFactory, false);
    }

    /**
     * Create a WebSocket transport, optionally dialing plaintext ws:// instead of wss://.
     *
     * @param host server host
     * @param port server port
     * @param sslSocketFactory TLS socket factory (ignored when {@code plainTransport} is true)
     * @param plainTransport true to dial plaintext WebSocket
     */
    public WSSTransport(String host, int port, SSLSocketFactory sslSocketFactory, boolean plainTransport) {
        this.host = host;
        this.port = port;
        this.sslSocketFactory = sslSocketFactory;
        this.plainTransport = plainTransport;
        this.draft = new Draft_6455(
                Collections.<IExtension>emptyList(),
                Collections.<IProtocol>singletonList(new Protocol("appmesh-ws")));
    }

    /**
     * Set the blocking-connect timeout in seconds.
     *
     * <p>When no connection-lost timeout was set explicitly via
     * {@link #setConnectionLostTimeout(int)}, this value is also used as the
     * connection-lost (ping/pong) interval for backward compatibility.
     */
    public WSSTransport setConnectTimeout(int seconds) {
        this.connectTimeout = seconds;
        return this;
    }

    /**
     * Set the WebSocket connection-lost (ping/pong keepalive) interval in seconds.
     * When unset, the connect timeout is used.
     */
    public WSSTransport setConnectionLostTimeout(int seconds) {
        this.connectionLostTimeout = seconds;
        return this;
    }

    public synchronized void connect() throws Exception {
        if (connected()) {
            return;
        }

        // Clear any previous state
        recvQueue.clear();
        lastError.set(null);

        URI uri = new URI(toString() + "/");
        Map<String, String> upgradeHeaders = new HashMap<>();
        if (authorization != null && !authorization.isEmpty()) {
            upgradeHeaders.put("Authorization", authorization);
        }
        client = new WebSocketClient(uri, draft, upgradeHeaders, connectTimeout * 1000) {
            @Override
            public void onOpen(ServerHandshake handshake) {
                // Connection established successfully
            }

            @Override
            public void onMessage(String message) {
                // Text frame - convert to UTF-8 bytes
                if (message != null) {
                    recvQueue.offer(message.getBytes(java.nio.charset.StandardCharsets.UTF_8));
                }
            }

            @Override
            public void onMessage(ByteBuffer bytes) {
                // Binary frame
                if (bytes != null && bytes.hasRemaining()) {
                    byte[] data = new byte[bytes.remaining()];
                    bytes.get(data);
                    recvQueue.offer(data);
                } else {
                    // Empty message - EOF signal
                    recvQueue.offer(new byte[0]);
                }
            }

            @Override
            public void onClose(int code, String reason, boolean remote) {
                // Signal EOF to any waiting receivers
                recvQueue.offer(new byte[0]);
            }

            @Override
            public void onError(Exception ex) {
                lastError.set(ex);
                // Signal error to any waiting receivers
                recvQueue.offer(new byte[0]);
            }
        };

        // Configure SSL only for TLS transport
        if (!plainTransport && sslSocketFactory != null) {
            client.setSocketFactory(sslSocketFactory);
        }

        // Connection-lost (ping/pong) interval: dedicated knob when set, else legacy
        // coupling to the connect timeout.
        client.setConnectionLostTimeout(connectionLostTimeout != null ? connectionLostTimeout : connectTimeout);

        // Blocking connect with timeout
        boolean success = client.connectBlocking(connectTimeout, TimeUnit.SECONDS);
        if (!success) {
            client = null;
            throw new IOException("Failed to connect to " + host + ":" + port + " within " + connectTimeout + "s");
        }

    }

    @Override
    public synchronized void close() {
        if (client != null) {
            try {
                client.closeBlocking();
            } catch (Exception ignored) {
                // Suppress all exceptions during close
            } finally {
                client = null;
            }
        }
        recvQueue.clear();
    }

    public boolean connected() {
        WebSocketClient c = client;
        return c != null && c.getReadyState() == ReadyState.OPEN;
    }

    public void sendMessage(byte[] data) throws IOException {
        if (!connected())
            throw new IOException("Not connected");

        byte[] messageData = (data != null) ? data : new byte[0];
        client.send(messageData);
    }

    /**
     * Receive a message, blocking indefinitely until data arrives.
     *
     * @return received bytes (an empty array is a genuine empty message)
     * @throws InterruptedException if the thread is interrupted
     * @throws IOException          if the connection was closed or hit a transport error
     */
    public byte[] receiveMessage() throws InterruptedException, IOException {
        return checkEofSentinel(recvQueue.take());
    }

    /**
     * Receive a message with a timeout.
     *
     * @param timeoutSeconds maximum seconds to wait
     * @return received bytes (an empty array is a genuine empty message)
     * @throws InterruptedException if the thread is interrupted
     * @throws IOException          if the receive times out, the connection was closed
     *                              or a transport error occurred
     */
    public byte[] receiveMessage(int timeoutSeconds) throws InterruptedException, IOException {
        byte[] data = recvQueue.poll(timeoutSeconds, TimeUnit.SECONDS);
        if (data == null) {
            throw new IOException("WebSocket receive timed out after " + timeoutSeconds + " seconds");
        }
        return checkEofSentinel(data);
    }

    /**
     * onClose/onError enqueue an empty frame to wake receivers; when the client is no
     * longer OPEN that sentinel means EOF or error — surface the real cause instead of
     * returning an ambiguous empty array.
     */
    private byte[] checkEofSentinel(byte[] data) throws IOException {
        if (data.length == 0 && !connected()) {
            Exception cause = lastError.getAndSet(null);
            if (cause != null) {
                throw new IOException("WebSocket transport error: " + cause.getMessage(), cause);
            }
            throw new IOException("Connection closed by peer");
        }
        return data;
    }

    /**
     * Return the WebSocket URI representation (ws:// for plaintext, wss:// for TLS).
     */
    @Override
    public String toString() {
        return (plainTransport ? "ws://" : "wss://") + host + ":" + port;
    }

    /**
     * Get the host.
     */
    public String getHost() {
        return host;
    }

    /**
     * Get the port.
     */
    public int getPort() {
        return port;
    }
}
