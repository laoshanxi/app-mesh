package appmesh;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;



/**
 * Client SDK for interacting with the App Mesh service over WebSocket Secure
 * (plaintext WebSocket when opted in).
 */
public class AppMeshClientWSS extends AppMeshClient {
    private static final int WSS_BLOCK_SIZE = 64 * 1024;
    private static final String HTTP_USER_AGENT_WSS = "appmesh/java/wss";
    private static final int FILE_TRANSFER_TIMEOUT = 120000; // 120 seconds
    /** Agent REST listener port; a forwarded SSE side channel relays through it. */
    private static final int DEFAULT_AGENT_PORT = 6060;

    private final String host;
    private final int agentPort;
    private final WSSTransport wssTransport;
    private volatile MessageDemuxer demuxer;

    /** Create a WSS transport client with default TLS verification behavior. */
    public AppMeshClientWSS(String host, int port) {
        this(host, port, false, null, null, null);
    }

    /**
     * Create a WSS transport client that reuses the standard App Mesh client API.
     *
     * <p>Control requests go over WebSocket, while file transfers use a REST side channel
     * authorized by the WSS control response. The SSL settings configure both the base
     * client (REST side channel) and the WSS transport, so one configuration is authoritative.
     */
    public AppMeshClientWSS(String host, int port, boolean disableSSLVerification,
            String caCertPath, String clientCertPath, String clientKeyPath) {
        this(configureSSL(new AppMeshClient.Builder().baseURL("https://" + host + ":" + port),
                disableSSLVerification, caCertPath, clientCertPath, clientKeyPath), host, port);
    }

    /**
     * Create a WSS transport client from a fully configured base builder. The builder's SSL
     * settings are reused for the WSS transport (library default trust when none configured).
     */
    protected AppMeshClientWSS(AppMeshClient.Builder builder, String host, int port) {
        this(builder, host, port, DEFAULT_AGENT_PORT);
    }

    /**
     * Create a WSS transport client with an explicit agent REST listener port
     * ({@code agentPort}) for the SSE side channel of forwarded streams.
     */
    protected AppMeshClientWSS(AppMeshClient.Builder builder, String host, int port, int agentPort) {
        super(builder);
        Objects.requireNonNull(host, "host cannot be null");
        this.host = host;
        this.agentPort = agentPort;
        this.wssTransport = new WSSTransport(host, port, getSSLSocketFactory(), isPlainTransport());
    }

    /**
     * Builder for fluent configuration of {@link AppMeshClientWSS}.
     */
    public static class Builder {
        private final AppMeshClient.Builder base = new AppMeshClient.Builder();
        private String host = "127.0.0.1";
        private int port = 6063;
        private int agentPort = DEFAULT_AGENT_PORT;
        private int connectTimeout = WSSTransport.WSS_CONNECT_TIMEOUT;
        private Integer connectionLostTimeout;
        private boolean plainTransport = false;

        public Builder() {
        }

        public Builder host(String host) {
            this.host = host;
            return this;
        }

        public Builder port(int port) {
            this.port = port;
            return this;
        }

        /**
         * Agent REST listener port a forwarded SSE side channel dials instead of the
         * engine listener (which refuses X-Target-Host on stream routes). Defaults to 6060.
         */
        public Builder agentPort(int agentPort) {
            this.agentPort = agentPort;
            return this;
        }

        /**
         * Dial plaintext WebSocket ({@code ws://}) and use {@code http://} side channels instead
         * of TLS (daemon {@code REST.SSL.SSLEnabled=false} with TLS terminated upstream).
         * Defaults to false (TLS).
         */
        public Builder plainTransport(boolean plainTransport) {
            this.plainTransport = plainTransport;
            return this;
        }

        /** Disable SSL verification (insecure — development only). */
        public Builder disableSSLVerify() {
            base.disableSSLVerify();
            return this;
        }

        public Builder caCert(String caCertPath) {
            base.caCert(caCertPath);
            return this;
        }

        public Builder clientCert(String clientCertPath, String clientKeyPath) {
            base.clientCert(clientCertPath, clientKeyPath);
            return this;
        }

        /** Password for encrypted private key. */
        public Builder keyPassword(char[] password) {
            base.keyPassword(password);
            return this;
        }

        /** Initialize with an existing JWT token (no server verification). */
        public Builder jwtToken(String jwtToken) {
            base.jwtToken(jwtToken);
            return this;
        }

        /** Attach a provider that supplies and refreshes access tokens (takes precedence over jwtToken). */
        public Builder tokenProvider(TokenProvider tokenProvider) {
            base.tokenProvider(tokenProvider);
            return this;
        }

        /** Enable HMAC request signing (opt-in) with an API key pair, same contract as the HTTP builder. */
        public Builder requestSignature(String keyId, String secret) {
            base.requestSignature(keyId, secret);
            return this;
        }

        /** Default namespace sent as {@code X-AppMesh-Namespace} on requests. */
        public Builder namespace(String namespace) {
            base.namespace(namespace);
            return this;
        }

        /** Connection timeout in milliseconds for side-channel requests. */
        public Builder connectTimeoutMs(int ms) {
            base.connectTimeoutMs(ms);
            return this;
        }

        /** Read timeout in milliseconds for side-channel requests. */
        public Builder readTimeoutMs(int ms) {
            base.readTimeoutMs(ms);
            return this;
        }

        /** WebSocket blocking-connect timeout in seconds. */
        public Builder connectTimeout(int seconds) {
            this.connectTimeout = seconds;
            return this;
        }

        /** WebSocket connection-lost (ping/pong keepalive) interval in seconds. */
        public Builder connectionLostTimeout(int seconds) {
            this.connectionLostTimeout = seconds;
            return this;
        }

        public AppMeshClientWSS build() {
            Objects.requireNonNull(host, "host cannot be null");
            base.plainTransport(plainTransport);
            base.baseURL((plainTransport ? "http" : "https") + "://" + host + ":" + port);
            AppMeshClientWSS client = new AppMeshClientWSS(base, host, port, agentPort);
            client.wssTransport.setConnectTimeout(connectTimeout);
            if (connectionLostTimeout != null) {
                client.wssTransport.setConnectionLostTimeout(connectionLostTimeout);
            }
            return client;
        }
    }

    /** A forwarded side channel dials the agent REST listener ({@code Builder.agentPort});
     * the engine listener behind the WSS port refuses those streams. */
    @Override
    protected String sseRequestBaseURL() {
        String target = getForwardTo();
        if (target != null && !target.isEmpty()) {
            return (isPlainTransport() ? "http" : "https") + "://" + host + ":" + agentPort;
        }
        return directRequestBaseURL();
    }

    /** Send a request over WSS transport and expose it as an {@link HttpURLConnection}-like object. */
    @Override
    public HttpURLConnection request(String method, String path, Object body, Map<String, String> headers,
            Map<String, String> params) throws IOException {
        // Same 401 refresh-retry contract as the HTTP transport: when a refresh-capable
        // provider is attached and the caller did not set an explicit Authorization
        // header, one provider refresh and one replay (mirroring the Python SDK).
        TokenProvider provider = callerManagesAuth(headers) ? null : getTokenProvider();
        String sentToken = provider == null ? null : provider.getAccessToken();
        HttpURLConnection connection = doRequest(method, path, body, headers, params, sentToken);
        if (provider == null || !provider.canRefresh()
                || connection.getResponseCode() != HttpURLConnection.HTTP_UNAUTHORIZED) {
            return connection;
        }
        String newToken = provider.refreshAccessToken(sentToken);
        if (newToken == null || newToken.trim().isEmpty()) {
            throw new IOException("TokenProvider returned an invalid access token");
        }
        connection = doRequest(method, path, body, headers, params, newToken);
        if (connection.getResponseCode() == HttpURLConnection.HTTP_UNAUTHORIZED) {
            throw new IOException("TokenProvider failed to replace a rejected access token: HTTP 401");
        }
        return connection;
    }

    protected HttpURLConnection doRequest(String method, String path, Object body, Map<String, String> headers,
            Map<String, String> params, String tokenOverride) throws IOException {
        try {
            Map<String, String> commonHeaders = super.getCommonHeaders();
            String authorization = commonHeaders.get(AUTHORIZATION_HEADER);
            if (tokenOverride != null) {
                authorization = BEARER_PREFIX + tokenOverride;
                commonHeaders = new HashMap<>(commonHeaders);
                commonHeaders.put(AUTHORIZATION_HEADER, authorization);
            }
            wssTransport.setAuthorization(authorization);
            if (!wssTransport.connected()) {
                wssTransport.connect();
            }

            RequestMessage req = new RequestMessage();
            req.uuid = UUID.randomUUID().toString();
            req.httpMethod = method;
            req.requestUri = path;
            req.clientAddr = "wss-client";
            req.headers = new HashMap<>();

            // Add user agent
            req.headers.put("User-Agent", HTTP_USER_AGENT_WSS);

            // Common headers, custom headers, and WSS auth semantics for forwarded hops.
            req.headers.putAll(assembleRequestHeaders(commonHeaders, headers, authorization));

            // Add query parameters
            if (params != null) {
                req.query = new HashMap<>(params);
            }

            // Prepare body
            if (body != null) {
                req.body = convertToBytes(body);
            }

            // Request signature (opt-in): attaches after header assembly so the gateway's
            // bearer handling cannot strip it; signs the frame exactly as serialized.
            applyRequestSignature(req.headers, req.httpMethod, req.requestUri, req.query, req.body);

            // Send request
            byte[] data = req.serialize();

            ResponseMessage resp;
            if (demuxer != null && demuxer.isRunning()) {
                // Demuxer is active: register before send to avoid race
                demuxer.registerPending(req.uuid);
                try {
                    // Re-check after register: racing stop()'s pending.clear() would leave the latch never counted down
                    if (!demuxer.isRunning()) {
                        throw new TransportDisconnectedException("connection lost before request was sent");
                    }
                    wssTransport.sendMessage(data);
                    // No wait cap: null means the demuxer stopped (disconnect), not a slow request
                    resp = demuxer.waitForResponse(req.uuid);
                    if (resp == null) {
                        throw new TransportDisconnectedException("connection lost while waiting for response");
                    }
                } finally {
                    demuxer.unregisterPending(req.uuid);
                }
            } else {
                // Legacy synchronous mode: hold one lock across send+receive so
                // concurrent callers cannot interleave and read each other's response.
                synchronized (wssTransport) {
                    wssTransport.sendMessage(data);
                    while (true) {
                        byte[] respBuf = wssTransport.receiveMessage();
                        if (respBuf == null || respBuf.length == 0) {
                            wssTransport.close();
                            throw new IOException("WebSocket connection broken");
                        }
                        resp = ResponseMessage.deserialize(respBuf);
                        // Skip server-push event frames (no demuxer to route them)
                        if (MessageDemuxer.EVENT_URI.equals(resp.requestUri)) {
                            continue;
                        }
                        break;
                    }
                }
                if (!req.uuid.equals(resp.uuid)) {
                    throw new IOException("Response UUID mismatch: expected " + req.uuid + ", got " + resp.uuid);
                }
            }

            // Create simulated HTTP connection
            URL fakeUrl = new java.net.URI(isPlainTransport() ? "http" : "https", null, wssTransport.getHost(),
                    wssTransport.getPort(), path, null, null).toURL();
            return new TransportHttpURLConnection(fakeUrl, resp);

        } catch (IOException e) {
            throw e;
        } catch (Exception e) {
            throw new IOException("WSS transport error: " + e.getMessage(), e);
        }
    }

    /**
     * Assemble WSS request headers. The gateway authenticates the WSS session, so the
     * bearer is stripped from non-forwarded requests; a forwarded request is a new hop,
     * so the target must also receive and validate the current bearer — whether
     * forwarding comes from the client-wide setting or a per-request
     * {@code X-Target-Host} header (which overrides the client-wide target).
     */
    // Visible for tests in the same package.
    static Map<String, String> assembleRequestHeaders(Map<String, String> commonHeaders,
            Map<String, String> extraHeaders, String authorization) {
        Map<String, String> out = new HashMap<>();
        if (commonHeaders != null) {
            out.putAll(commonHeaders);
        }
        out.remove(AUTHORIZATION_HEADER);
        if (extraHeaders != null) {
            mergeRequestHeaders(out, extraHeaders);
        }
        if (out.containsKey(X_TARGET_HOST_HEADER)
                && !out.containsKey(AUTHORIZATION_HEADER)
                && authorization != null && !authorization.isEmpty()) {
            out.put(AUTHORIZATION_HEADER, authorization);
        }
        return out;
    }

    /**
     * Download a file through WSS control messages plus a REST data side channel.
     *
     * <p>When {@code applyFileAttributes} is true, returned POSIX metadata is applied locally on a
     * best-effort basis.
     */
    @Override
    public boolean downloadFile(String remoteFile, String localFile, boolean applyFileAttributes) throws IOException {
        // Step 1: Request download via WSS to get Auth token
        Map<String, String> header = new HashMap<>();
        header.put(X_FILE_PATH_HEADER, encodeURIComponent(remoteFile));
        HttpURLConnection initResp = request("GET", "/appmesh/files", null, header, null);
        if (initResp.getResponseCode() != HttpURLConnection.HTTP_OK) {
            throw new IOException("Download init failed: " + initResp.getResponseCode() + " "
                    + Utils.readErrorResponse(initResp));
        }

        Map<String, String> commonHeaders = super.getCommonHeaders();
        String authToken = commonHeaders.get(AUTHORIZATION_HEADER);
        if (authToken == null || authToken.isEmpty()) {
            throw new IOException("File transfer requires a bearer token");
        }

        // Step 2: Perform the HTTP(S) GET for the file stream
        URL url = new URL(getBaseURL() + "/appmesh/files/ws");
        HttpURLConnection conn = createSecureConnection(url);
        conn.setRequestMethod("GET");
        conn.setRequestProperty(X_FILE_PATH_HEADER, encodeURIComponent(remoteFile));
        conn.setRequestProperty(AUTHORIZATION_HEADER, authToken);
        conn.setRequestProperty(RequestSigner.NONCE_HEADER, UUID.randomUUID().toString());
        String namespace = commonHeaders.get(X_NAMESPACE_HEADER);
        if (namespace != null) {
            conn.setRequestProperty(X_NAMESPACE_HEADER, namespace);
        }
        // The data side channel is a separate hop: it carries the forwarding header too.
        String targetHost = commonHeaders.get(X_TARGET_HOST_HEADER);
        if (targetHost != null) {
            conn.setRequestProperty(X_TARGET_HOST_HEADER, targetHost);
        }
        conn.setConnectTimeout(FILE_TRANSFER_TIMEOUT);
        conn.setReadTimeout(FILE_TRANSFER_TIMEOUT);
        // Streamed file download: sign the empty-string body hash (documented exemption).
        applyRequestSignature(conn, "GET", "/appmesh/files/ws");

        int responseCode = conn.getResponseCode();
        // Any 2xx is success: the WebSocket file endpoint answers 201 Created on upload,
        // while the REST path answers 200. The other SDKs accept the whole range.
        if (responseCode < HttpURLConnection.HTTP_OK || responseCode >= HttpURLConnection.HTTP_MULT_CHOICE) {
            String errorMsg = readErrorStream(conn);
            throw new IOException("File download failed: " + responseCode + " " + errorMsg);
        }

        // Write file in chunks
        File localPath = new File(localFile);
        try (InputStream in = conn.getInputStream();
                OutputStream out = new FileOutputStream(localPath)) {
            byte[] buffer = new byte[WSS_BLOCK_SIZE];
            int bytesRead;
            while ((bytesRead = in.read(buffer)) != -1) {
                out.write(buffer, 0, bytesRead);
            }
        }

        // Apply file attributes if requested
        if (applyFileAttributes) {
            Utils.applyFileAttributes(localFile, conn);
        }

        return true;
    }

    /**
     * Download a file through WSS control messages plus a REST data side channel. Uses the remote
     * file's name as the local file name.
     */
    @Override
    public boolean downloadFile(String remoteFile, boolean applyFileAttributes) throws IOException {
        return downloadFile(remoteFile, new File(remoteFile).getName(), applyFileAttributes);
    }

    @Override
    public boolean uploadFile(File localFile, String remoteFile, boolean applyFileAttributes) throws IOException {
        return uploadFile(localFile, remoteFile, applyFileAttributes, false);
    }

    /**
     * Upload a file through WSS control messages plus a REST data side channel.
     *
     * <p>When {@code applyFileAttributes} is true, local file metadata is sent so the server can
     * recreate permissions and ownership when supported. When {@code overwrite} is true, an
     * existing remote file is replaced; the default keeps the server's 409 refusal.
     */
    @Override
    public boolean uploadFile(File localFile, String remoteFile, boolean applyFileAttributes,
            boolean overwrite) throws IOException {
        File file = localFile;

        if (!file.exists()) {
            throw new IOException("Local file not found: " + file.getAbsolutePath());
        }

        // Step 1: Request upload via WSS to get Auth token
        Map<String, String> wssHeader = new HashMap<>();
        wssHeader.put(X_FILE_PATH_HEADER, encodeURIComponent(remoteFile));
        if (overwrite) {
            wssHeader.put(X_FILE_OVERWRITE_HEADER, "true");
        }
        HttpURLConnection initResp = request("POST", "/appmesh/files", null, wssHeader, null);
        if (initResp.getResponseCode() != HttpURLConnection.HTTP_OK) {
            throw new IOException("Upload init failed: " + initResp.getResponseCode() + " "
                    + Utils.readErrorResponse(initResp));
        }

        Map<String, String> commonHeaders = super.getCommonHeaders();
        String authToken = commonHeaders.get(AUTHORIZATION_HEADER);
        if (authToken == null || authToken.isEmpty()) {
            throw new IOException("File transfer requires a bearer token");
        }

        // Step 2: Perform the HTTP(S) POST for the file stream
        URL url = new URL(getBaseURL() + "/appmesh/files/ws");
        HttpURLConnection conn = createSecureConnection(url);
        conn.setDoOutput(true);
        conn.setRequestMethod("POST");
        conn.setRequestProperty(AUTHORIZATION_HEADER, authToken);
        conn.setRequestProperty(RequestSigner.NONCE_HEADER, UUID.randomUUID().toString());
        conn.setRequestProperty(X_FILE_PATH_HEADER, encodeURIComponent(remoteFile));
        conn.setRequestProperty("Content-Type", "application/octet-stream");
        if (overwrite) {
            conn.setRequestProperty(X_FILE_OVERWRITE_HEADER, "true");
        }
        String namespace = commonHeaders.get(X_NAMESPACE_HEADER);
        if (namespace != null) {
            conn.setRequestProperty(X_NAMESPACE_HEADER, namespace);
        }
        // The data side channel is a separate hop: it carries the forwarding header too.
        String targetHost = commonHeaders.get(X_TARGET_HOST_HEADER);
        if (targetHost != null) {
            conn.setRequestProperty(X_TARGET_HOST_HEADER, targetHost);
        }
        conn.setRequestProperty("Content-Length", String.valueOf(file.length()));
        conn.setConnectTimeout(FILE_TRANSFER_TIMEOUT);
        conn.setReadTimeout(FILE_TRANSFER_TIMEOUT);

        // Disable chunked transfer for better compatibility
        conn.setFixedLengthStreamingMode(file.length());
        // Streamed file upload: sign the empty-string body hash (documented exemption).
        applyRequestSignature(conn, "POST", "/appmesh/files/ws");

        // Add file attributes if requested
        if (applyFileAttributes) {
            Map<String, String> headers = Utils.getFileAttributes(file);
            for (Map.Entry<String, String> entry : headers.entrySet()) {
                conn.setRequestProperty(entry.getKey(), entry.getValue());
            }
        }

        // Stream file content
        try (InputStream fis = new FileInputStream(file);
                OutputStream os = conn.getOutputStream()) {
            byte[] buffer = new byte[WSS_BLOCK_SIZE];
            int bytesRead;
            while ((bytesRead = fis.read(buffer)) != -1) {
                os.write(buffer, 0, bytesRead);
            }
            os.flush();
        }

        int responseCode = conn.getResponseCode();
        // Any 2xx is success: the WebSocket file endpoint answers 201 Created on upload,
        // while the REST path answers 200. The other SDKs accept the whole range.
        if (responseCode < HttpURLConnection.HTTP_OK || responseCode >= HttpURLConnection.HTTP_MULT_CHOICE) {
            String errorMsg = readErrorStream(conn);
            throw new IOException("File upload failed: " + responseCode + " " + errorMsg);
        }

        return true;
    }

    /**
     * Upload a file through WSS. Uses the local file's name as the remote file name.
     */
    @Override
    public boolean uploadFile(File localFile, boolean applyFileAttributes) throws IOException {
        return uploadFile(localFile, localFile.getName(), applyFileAttributes);
    }

    /**
     * Enable the message demuxer for concurrent request-response and event routing.
     * Creates and starts the demuxer if not already running.
     */
    public synchronized void enableDemuxer() {
        try {
            ensureDemuxer();
        } catch (IOException e) {
            throw new IllegalStateException("Failed to enable WSS demuxer", e);
        }
    }

    @Override
    protected synchronized void ensureDemuxer() throws IOException {
        if (demuxer != null && demuxer.isRunning()) {
            return;
        }
        wssTransport.setAuthorization(super.getCommonHeaders().get(AUTHORIZATION_HEADER));
        if (!wssTransport.connected()) {
            try {
                wssTransport.connect();
            } catch (Exception e) {
                throw new IOException("Failed to connect WSS transport for event demuxer", e);
            }
        }
        demuxer = new MessageDemuxer(() -> wssTransport.receiveMessage());
        demuxer.start();
    }

    /**
     * Return the message demuxer instance, or null if not enabled.
     */
    public MessageDemuxer getDemuxer() {
        return demuxer;
    }

    @Override
    protected MessageDemuxer demuxerOrNull() {
        return getDemuxer();
    }

    /**
     * Subscribe-based override for WSS transport.
     *
     * <p>Instead of polling, subscribes to STDOUT/EXIT/REMOVED events, backfills
     * output emitted before subscribe took effect, deduplicates by byte offset,
     * and waits for the process to finish or the connection to drop.
     *
     * <p>Returns the real process exit code, or {@code null} on caller-side timeout;
     * throws {@link AppRemovedException} (app removed before EXIT) or
     * {@link TransportDisconnectedException} (demuxer disconnected) instead of sentinel codes.
     */
    @Override
    public Integer waitForRun(AppRun run, OutputHandler stdoutHandler, int timeoutSeconds) throws Exception {
        return AsyncRunWaiter.waitViaEvents(this, run, stdoutHandler, timeoutSeconds);
    }

    @Override
    public void close() {
        if (demuxer != null) {
            demuxer.stop();
            demuxer = null;
        }
        try {
            wssTransport.close();
        } catch (Exception ignored) {
            // Suppress exceptions during close
        }
        super.close();
    }

    /**
     * Create a REST connection reusing the base client's SSL configuration.
     */
    private HttpURLConnection createSecureConnection(URL url) throws IOException {
        HttpURLConnection conn = (HttpURLConnection) url.openConnection();
        applySSL(conn);
        return conn;
    }

    /**
     * Convert body to bytes.
     */
    private byte[] convertToBytes(Object body) {
        if (body == null) {
            return new byte[0];
        }
        if (body instanceof byte[]) {
            return (byte[]) body;
        }
        if (body instanceof String) {
            return ((String) body).getBytes(StandardCharsets.UTF_8);
        }
        // For maps, lists, etc., convert to JSON string
        return body.toString().getBytes(StandardCharsets.UTF_8);
    }

    /**
     * Read error stream content for better error messages.
     */
    private String readErrorStream(HttpURLConnection conn) {
        try (InputStream errorStream = conn.getErrorStream()) {
            if (errorStream == null) {
                return "";
            }
            byte[] bytes = Utils.readAllBytes(errorStream);
            return new String(bytes, StandardCharsets.UTF_8);
        } catch (Exception e) {
            return "";
        }
    }

}
