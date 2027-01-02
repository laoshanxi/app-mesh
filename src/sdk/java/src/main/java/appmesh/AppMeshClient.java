package appmesh;

import java.io.ByteArrayOutputStream;
import java.io.Closeable;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.UnsupportedEncodingException;
import java.net.HttpURLConnection;
import java.net.URL;
import java.net.URLEncoder;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Function;
import java.util.logging.Level;
import java.util.logging.Logger;

import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLSocketFactory;

import org.apache.commons.lang3.tuple.Pair;
import org.json.JSONArray;
import org.json.JSONObject;

/**
 * App Mesh client for interacting with App Mesh REST Service.
 *
 * <p>Supports HTTP, TCP and WSS transports through subclasses.
 * Use {@link Builder} for convenient construction with custom SSL and timeout settings.
 */
public class AppMeshClient implements Closeable {
    private static final Logger LOGGER = Logger.getLogger(AppMeshClient.class.getName());

    static final String AUTHORIZATION_HEADER = "Authorization";
    static final String BEARER_PREFIX = "Bearer ";
    static final String X_TARGET_HOST_HEADER = "X-Target-Host";
    static final String X_FILE_PATH_HEADER = "X-File-Path";
    static final String X_FILE_OVERWRITE_HEADER = "X-File-Overwrite";
    static final String X_EXIT_CODE_HEADER = "X-Exit-Code";
    static final String X_OUTPUT_POSITION_HEADER = "X-Output-Position";
    static final String X_OUTPUT_TRUNCATED_HEADER = "X-Output-Truncated";
    static final String X_APP_NAME_HEADER = "X-App-Name";
    static final String X_INPUT_CLOSE_HEADER = "X-Input-Close";
    static final String X_SEND_FILE_SOCKET_HEADER = "X-Send-File-Socket";
    static final String X_RECV_FILE_SOCKET_HEADER = "X-Recv-File-Socket";
    static final String X_NAMESPACE_HEADER = "X-AppMesh-Namespace";
    private static final String HTTP_USER_AGENT_HEADER_NAME = "User-Agent";
    private static final String HTTP_USER_AGENT = "appmesh/java";
    private static final String CONTENT_TYPE_HEADER = "Content-Type";
    private static final String ACCEPT_HEADER = "Accept";
    private static final String JSON_CONTENT_TYPE = "application/json";

    /** Maximum size of one sync-run output page, in bytes (visible for tests). */
    static final int SYNC_RUN_OUTPUT_PAGE_BYTES = 5 * 1024 * 1024;
    /** Seconds a truncated sync-run instance stays readable before the daemon removes it. */
    static final int SYNC_RUN_TRUNCATED_RETENTION_SECONDS = 600;

    private static final int DEFAULT_CONNECT_TIMEOUT_MS = 30_000;
    private static final int DEFAULT_READ_TIMEOUT_MS = 300_000;

    private final String baseURL;
    private final AtomicReference<TokenProvider> tokenProvider = new AtomicReference<>(null);
    private volatile String forwardTo;
    private volatile String namespace;
    private volatile RequestSigner requestSigner;

    // Per-instance SSL (avoids modifying JVM global defaults)
    private final SSLSocketFactory sslSocketFactory;
    private final boolean disableHostnameVerification;
    private final boolean plainTransport;

    private final int connectTimeoutMs;
    private final int readTimeoutMs;

    /**
     * Internal constructor used by Builder and subclasses.
     */
    protected AppMeshClient(Builder builder) {
        this.baseURL = Objects.requireNonNull(builder.baseURL, "Base URL cannot be null");
        this.connectTimeoutMs = builder.connectTimeoutMs;
        this.readTimeoutMs = builder.readTimeoutMs;
        this.disableHostnameVerification = builder.disableSSLVerification;
        this.plainTransport = builder.plainTransport;
        setNamespace(builder.namespace);

        if (builder.tokenProvider != null) {
            this.tokenProvider.set(builder.tokenProvider);
        } else if (builder.jwtToken != null && !builder.jwtToken.trim().isEmpty()) {
            this.tokenProvider.set(new StaticAccessTokenProvider(builder.jwtToken));
        }
        if (builder.requestSignature != null) {
            this.requestSigner = builder.requestSignature;
        }

        // A plain-http base URL carries no TLS material, so the global APPMESH_CA
        // default must not be demanded from it.
        boolean tlsTransport = !builder.plainTransport && builder.baseURL.startsWith("https://");
        String caCertPath = builder.caCertFilePath;
        if (tlsTransport) {
            if (!builder.caCertExplicitlySet && !builder.disableSSLVerification) {
                boolean isWindows = System.getProperty("os.name", "").toLowerCase(Locale.ROOT).contains("win");
                caCertPath = resolveDefaultCA(System::getenv, isWindows);
            } else if (builder.caCertExplicitlySet && !builder.disableSSLVerification && caCertPath != null
                    && !caCertPath.isEmpty() && !isReadableFile(caCertPath)) {
                throw new IllegalArgumentException("CA certificate file not found or unreadable: " + caCertPath);
            }
        }
        SSLSocketFactory factory = null;
        if (tlsTransport
                && (caCertPath != null || builder.clientCertFilePath != null || builder.disableSSLVerification)) {
            try {
                javax.net.ssl.SSLContext sc = Utils.createSSLContext(
                        caCertPath, builder.clientCertFilePath,
                        builder.clientCertKeyFilePath, builder.keyPassword,
                        builder.disableSSLVerification);
                factory = sc.getSocketFactory();
            } catch (Exception e) {
                LOGGER.log(Level.SEVERE, "Failed to create SSL context", e);
                throw new RuntimeException("Failed to initialize AppMeshClient SSL", e);
            }
        }
        this.sslSocketFactory = factory;
    }

    /** A readable regular file; a directory must never masquerade as a CA bundle. */
    static boolean isReadableFile(String path) {
        File file = new File(path);
        return file.isFile() && file.canRead();
    }

    /** Dynamically resolves the default CA path; throws IllegalArgumentException if APPMESH_CA is unreadable. */
    static String resolveDefaultCA(Function<String, String> getenv, boolean isWindows) {
        String envCA = getenv.apply("APPMESH_CA");
        if (envCA != null) {
            envCA = envCA.trim();
            if (!envCA.isEmpty()) {
                if (!isReadableFile(envCA)) {
                    throw new IllegalArgumentException("CA certificate file not found or unreadable: " + envCA);
                }
                return envCA;
            }
        }

        List<File> candidates = new ArrayList<>();
        String workDir = getenv.apply("APPMESH_WORK_DIR");
        if (workDir != null && !workDir.trim().isEmpty()) {
            candidates.add(new File(new File(workDir.trim(), "ssl"), "ca.pem"));
        }
        String homeDir = getenv.apply("APPMESH_HOME");
        if (homeDir != null && !homeDir.trim().isEmpty()) {
            File home = new File(homeDir.trim());
            candidates.add(new File(new File(new File(home, "work"), "ssl"), "ca.pem"));
            candidates.add(new File(new File(home, "ssl"), "ca.pem"));
        }
        if (isWindows) {
            candidates.add(new File("c:/local/appmesh/work/ssl/ca.pem"));
            candidates.add(new File("c:/local/appmesh/ssl/ca.pem"));
        } else {
            candidates.add(new File("/opt/appmesh/work/ssl/ca.pem"));
            candidates.add(new File("/opt/appmesh/ssl/ca.pem"));
        }

        for (File f : candidates) {
            if (f.exists() && f.isFile()) {
                return f.getPath();
            }
        }
        return null;
    }

    /** Applies the shared SSL options (CA, client certificate pair, verify switch) to a builder. */
    protected static Builder configureSSL(Builder base, boolean disableSSLVerification,
            String caCertPath, String clientCertPath, String clientKeyPath) {
        if (caCertPath != null) {
            base.caCert(caCertPath);
        }
        if (clientCertPath != null || clientKeyPath != null) {
            base.clientCert(clientCertPath, clientKeyPath);
        }
        if (disableSSLVerification) {
            base.disableSSLVerify();
        }
        return base;
    }

    /** Builder for {@link AppMeshClient}. */
    public static class Builder {
        private String baseURL = "https://127.0.0.1:6060";
        private String caCertFilePath;
        private String clientCertFilePath;
        private String clientCertKeyFilePath;
        private char[] keyPassword;
        private String jwtToken;
        private String namespace;
        private TokenProvider tokenProvider;
        private RequestSigner requestSignature;
        private boolean disableSSLVerification = false;
        private boolean plainTransport = false;
        private int connectTimeoutMs = DEFAULT_CONNECT_TIMEOUT_MS;
        private int readTimeoutMs = DEFAULT_READ_TIMEOUT_MS;
        private boolean sslPathsExplicitlySet = false;
        private boolean caCertExplicitlySet = false;

        public Builder() {
        }

        /** AppMesh service base URL (default: {@code https://127.0.0.1:6060}). */
        public Builder baseURL(String baseURL) {
            this.baseURL = baseURL;
            return this;
        }

        /**
         * Path to a CA certificate bundle for server verification (overrides auto-detected default).
         * An explicit missing/unreadable path fails {@link #build()}; null/empty means system default trust.
         */
        public Builder caCert(String caCertFilePath) {
            this.caCertFilePath = caCertFilePath;
            this.sslPathsExplicitlySet = true;
            this.caCertExplicitlySet = true;
            return this;
        }

        /** Client certificate and key paths for mutual TLS (overrides auto-detected defaults). */
        public Builder clientCert(String clientCertFilePath, String clientCertKeyFilePath) {
            this.clientCertFilePath = clientCertFilePath;
            this.clientCertKeyFilePath = clientCertKeyFilePath;
            this.sslPathsExplicitlySet = true;
            return this;
        }

        /** Password for encrypted private key (default: none). */
        public Builder keyPassword(char[] password) {
            this.keyPassword = password;
            return this;
        }

        /** Disable SSL verification (insecure — development only). Clears any auto-detected certificate paths. */
        public Builder disableSSLVerify() {
            this.disableSSLVerification = true;
            if (!sslPathsExplicitlySet) {
                this.caCertFilePath = null;
                this.clientCertFilePath = null;
                this.clientCertKeyFilePath = null;
            }
            return this;
        }

        /** Use an existing JWT access token as-is; it is never validated or refreshed. */
        public Builder jwtToken(String jwtToken) {
            this.jwtToken = jwtToken;
            return this;
        }

        /**
         * Attach a provider that supplies and refreshes access tokens. Takes precedence
         * over {@link #jwtToken(String)}. Refresh credentials remain provider-private.
         */
        public Builder tokenProvider(TokenProvider tokenProvider) {
            this.tokenProvider = tokenProvider;
            return this;
        }

        /**
         * Default namespace sent as {@code X-AppMesh-Namespace} on requests.
         * Null or empty leaves the header off (server default {@code default}).
         */
        public Builder namespace(String namespace) {
            this.namespace = namespace;
            return this;
        }

        /**
         * Enable HMAC request signing (opt-in) with a per-principal API key
         * ({@code POST /appmesh/security/apikeys}). Each request then carries the
         * {@code X-Request-Key}, {@code X-Timestamp}, {@code X-Nonce} and
         * {@code X-Signature} headers. The secret is never logged.
         */
        public Builder requestSignature(String keyId, String secret) {
            this.requestSignature = new RequestSigner(keyId, secret);
            return this;
        }

        /** Connection timeout in milliseconds (default: 30000). */
        public Builder connectTimeoutMs(int ms) {
            this.connectTimeoutMs = ms;
            return this;
        }

        /** Read timeout in milliseconds (default: 300000 = 5 min). */
        public Builder readTimeoutMs(int ms) {
            this.readTimeoutMs = ms;
            return this;
        }

        /** Internal: switch framed-transport clients to plaintext without TLS. */
        Builder plainTransport(boolean plainTransport) {
            this.plainTransport = plainTransport;
            return this;
        }

        public AppMeshClient build() {
            return new AppMeshClient(this);
        }
    }

    /** Receives an output chunk and its byte position in the output stream. */
    @FunctionalInterface
    public interface OutputHandler {
        void handle(String data, long position);
    }

    public static final OutputHandler PRINT_OUTPUT_HANDLER = (data, position) -> System.out.print(data);

    /** Application output container for {@link #getAppOutput}. */
    public static class AppOutput {
        boolean httpSuccess;
        int httpStatus;
        String httpBody;
        Long outputPosition;
        Integer exitCode;

        /** Whether the server answered the output query with HTTP 200. */
        public boolean isSuccess() {
            return httpSuccess;
        }

        /** HTTP status code of the output query response. */
        public int getHttpStatus() {
            return httpStatus;
        }

        /** The output chunk (or error body when {@link #isSuccess()} is false). */
        public String getOutput() {
            return httpBody;
        }

        /** Next output read cursor, or null when the server did not report one. */
        public Long getOutputPosition() {
            return outputPosition;
        }

        /** Process exit code, or null while the process is still running. */
        public Integer getExitCode() {
            return exitCode;
        }
    }

    /** Represents an asynchronous run on the server. */
    public static class AppRun {
        private final String appName;
        private final String procUid;
        private final AppMeshClient clientRef;
        private final String forwardingHost;

        public AppRun(AppMeshClient client, String appName, String processId) {
            this.appName = appName;
            this.procUid = processId;
            this.clientRef = client;
            this.forwardingHost = client.forwardTo;
        }

        public String getAppName() {
            return appName;
        }

        /** The process UUID assigned by the server for this run. */
        public String getProcessUuid() {
            return procUid;
        }

        public AppMeshClient getClient() {
            return clientRef;
        }

        public String getForwardingHost() {
            return forwardingHost;
        }

        /** Wait for this run to finish, streaming stdout to the handler. See {@link AppMeshClient#waitForRun}. */
        public Integer wait(OutputHandler stdoutHandler, int timeoutSeconds) throws Exception {
            return clientRef.waitForRun(this, stdoutHandler, timeoutSeconds);
        }
    }

    /**
     * Set the forwarding host (X-Target-Host) applied to all subsequent requests.
     *
     * <p>Thread-safety note: this mutates shared client state — every in-flight and future
     * request on this client instance is affected. {@link AppRun#wait} temporarily overrides
     * and restores it, so do not share one client between threads that rely on different
     * forwarding hosts concurrently.
     */
    public void setForwardTo(String host) {
        this.forwardTo = host;
    }

    /**
     * Set the default namespace sent as {@code X-AppMesh-Namespace} on subsequent requests.
     * Null or empty removes the header.
     */
    public void setNamespace(String namespace) {
        this.namespace = namespace == null || namespace.isEmpty() ? null : namespace;
    }

    @Override
    public void close() {
        this.tokenProvider.set(null);
    }

    // -------- Bearer authentication --------

    /** Attach a provider that supplies and auto-refreshes the Bearer token. */
    public void setTokenProvider(TokenProvider provider) {
        this.tokenProvider.set(Objects.requireNonNull(provider, "tokenProvider cannot be null"));
    }

    /** Return the provider currently attached to this client, or null. */
    public TokenProvider getTokenProvider() {
        return this.tokenProvider.get();
    }

    /** Attach a caller-owned, non-refreshing access token. */
    public void setBearerToken(String token) {
        String value = token == null ? null : token.trim();
        if (value == null || value.isEmpty()) {
            this.tokenProvider.set(null);
        } else {
            this.tokenProvider.set(new StaticAccessTokenProvider(value));
        }
    }

    /** Remove the locally attached bearer token; no server call is made. */
    public void clearBearerToken() {
        this.tokenProvider.set(null);
    }

    /** Return the current in-memory access token, or null. */
    public String getToken() {
        TokenProvider provider = this.tokenProvider.get();
        return provider == null ? null : provider.getAccessToken();
    }

    // -------- Request signature (opt-in hardening) --------

    /**
     * Enable HMAC request signing on every subsequent request (opt-in) with a
     * per-principal API key ({@code POST /appmesh/security/apikeys}). Adds the
     * {@code X-Request-Key}, {@code X-Timestamp}, {@code X-Nonce} and
     * {@code X-Signature} headers on HTTP, TCP and WSS transports. The signature is an
     * integrity layer on top of the bearer, not a replacement for it. The secret is
     * kept in memory only and never logged.
     */
    public void setRequestSignature(String keyId, String secret) {
        this.requestSigner = new RequestSigner(keyId, secret);
    }

    /** Disable request signing; subsequent requests carry no signature headers. */
    public void clearRequestSignature() {
        this.requestSigner = null;
    }

    /** Whether {@link #setRequestSignature} is currently active on this client. */
    public boolean isRequestSignatureEnabled() {
        return this.requestSigner != null;
    }

    /** The attached signer, or null when signing is disabled. */
    protected RequestSigner getRequestSigner() {
        return this.requestSigner;
    }

    /**
     * Attach the four signature headers to a framed (TCP/WSS) request: the query map
     * carries decoded values and the body is the exact frame body (empty for the
     * streamed file endpoints, which sign the empty-string hash).
     */
    protected void applyRequestSignature(Map<String, String> headers, String method, String path,
            Map<String, String> query, byte[] body) {
        RequestSigner signer = this.requestSigner;
        if (signer == null) {
            return;
        }
        signer.attach(headers, method, path, RequestSigner.canonicalQuery(query), body);
    }

    /**
     * Attach the four signature headers to a raw connection with no query and no body.
     * Used by the streamed file endpoints: the file content is not bound into the signature.
     */
    protected void applyRequestSignature(HttpURLConnection connection, String method, String path) {
        RequestSigner signer = this.requestSigner;
        if (signer == null) {
            return;
        }
        Map<String, String> headers = new HashMap<>();
        signer.attach(headers, method, path, "", null);
        headers.forEach(connection::setRequestProperty);
    }

    // -------- SSE side channel --------

    /**
     * Base URL for direct HTTPS requests (the SSE side channel): the plain HTTP transport
     * serves them on the service URL; the framed TCP transport overrides to the REST listener.
     */
    protected String directRequestBaseURL() {
        return this.baseURL;
    }

    /** Base URL the SSE side channel dials; framed transports switch to the agent
     * REST listener for a forwarded stream (the service listener refuses it). */
    protected String sseRequestBaseURL() {
        return directRequestBaseURL();
    }

    /** The client-wide forward target (X-Target-Host), or null when forwarding is off. */
    protected String getForwardTo() {
        return this.forwardTo;
    }

    /**
     * Transport hook: open an SSE stream and return the connected HttpURLConnection
     * (HTTP 200, InputStream still streaming). SSE frames cannot ride a framed
     * (TCP/WSS) transport, so this always dials the REST listener over HTTP(S).
     */
    protected HttpURLConnection sseRequest(String method, String path, Object body, Map<String, String> params)
            throws IOException {
        TokenProvider provider = this.tokenProvider.get();
        String sentToken = provider == null ? null : provider.getAccessToken();
        HttpURLConnection connection = openSseConnection(method, path, body, params, sentToken);
        if (provider != null && provider.canRefresh() && isReplayable(body)
                && connection.getResponseCode() == HttpURLConnection.HTTP_UNAUTHORIZED
                && shouldRetryUnauthorized(isRequestSignatureEnabled(), connection)) {
            String newToken = provider.refreshAccessToken(sentToken);
            connection.disconnect();
            if (newToken == null || newToken.trim().isEmpty()) {
                throw new IOException("TokenProvider returned an invalid access token");
            }
            connection = openSseConnection(method, path, body, params, newToken);
        }
        int status = connection.getResponseCode();
        if (status != HttpURLConnection.HTTP_OK) {
            String error = Utils.readErrorResponse(connection);
            connection.disconnect();
            throw new AppMeshHttpException("stream request", method, status, error, streamForwardingHint(status));
        }
        return connection;
    }

    /** Forwarding hint for a failed stream, or null when none applies: 400 = the server
     * refuses X-Target-Host on stream routes; 404/405 = the target port has no stream routes. */
    private String streamForwardingHint(int status) {
        String target = this.forwardTo;
        if (target == null || target.isEmpty()) {
            return null;
        }
        if (status == HttpURLConnection.HTTP_BAD_REQUEST) {
            return "streaming through node forwarding (forwardTo=" + target
                    + ") needs the agent REST listener (default port 6060) as the base URL: "
                    + sseRequestBaseURL() + " does not relay forwarded streams";
        }
        if (status == HttpURLConnection.HTTP_NOT_FOUND || status == 405 /* HTTP_METHOD_NOT_ALLOWED, Java 20+ */) {
            return "the forward target '" + target + "' names a listener without stream routes:"
                    + " use a bare host (the target's agent resolves its REST port) or the target's agent REST port 6060";
        }
        return null;
    }

    /** Open one direct HTTPS SSE connection attempt with the given bearer token (null for none). */
    private HttpURLConnection openSseConnection(String method, String path, Object body, Map<String, String> params,
            String token) throws IOException {
        StringBuilder urlBuilder = new StringBuilder(sseRequestBaseURL()).append(path);
        String encodedQuery = encodeQuery(params);
        if (encodedQuery != null) {
            urlBuilder.append('?').append(encodedQuery);
        }

        HttpURLConnection connection = (HttpURLConnection) Utils.toUrl(urlBuilder.toString()).openConnection();
        connection.setRequestMethod(method.toUpperCase());
        connection.setConnectTimeout(connectTimeoutMs);
        connection.setReadTimeout(readTimeoutMs);
        applySSL(connection);

        Map<String, String> headers = commonHeaders(token);
        if (headers.keySet().stream().noneMatch(k -> k.equalsIgnoreCase(RequestSigner.NONCE_HEADER))) {
            headers.put(RequestSigner.NONCE_HEADER, UUID.randomUUID().toString());
        }

        byte[] bodyBytes = null;
        if (body instanceof byte[]) {
            bodyBytes = (byte[]) body;
            connection.setRequestProperty(CONTENT_TYPE_HEADER, "application/octet-stream");
        } else if (body != null) {
            bodyBytes = (body instanceof JSONObject ? body.toString() : String.valueOf(body))
                    .getBytes(StandardCharsets.UTF_8);
            connection.setRequestProperty(CONTENT_TYPE_HEADER, "text/plain; charset=utf-8");
        }

        applyRequestSignature(headers, method.toUpperCase(), path, params, null);
        headers.forEach(connection::setRequestProperty);
        // Same as openRequest: no keep-alive reuse (stale-connection same-nonce silent resend).
        connection.setRequestProperty("Connection", "close");

        if (bodyBytes != null) {
            connection.setDoOutput(true);
            try (OutputStream os = connection.getOutputStream()) {
                os.write(bodyBytes);
                os.flush();
            }
        }
        return connection;
    }

    /** Return the server's public OAuth/OIDC configuration. */
    public JSONObject getAuthConfig() throws IOException {
        return new JSONObject(Utils.readResponse(request("GET", "/appmesh/auth/config", null, null, null)));
    }

    /** Return the verified principal represented by the current bearer. */
    public JSONObject getCurrentPrincipal() throws IOException {
        return new JSONObject(Utils.readResponse(request("GET", "/appmesh/principals/self", null, null, null)));
    }

    // -------- Labels / Tags --------

    /** List all server labels. */
    public Map<String, String> listLabels() throws IOException {
        HttpURLConnection conn = request("GET", "/appmesh/labels", null, null, null);
        String responseContent = Utils.readResponse(conn);
        JSONObject jsonResponse = new JSONObject(responseContent);
        Map<String, String> labels = new HashMap<>();
        for (String key : jsonResponse.keySet()) {
            labels.put(key, jsonResponse.getString(key));
        }
        return labels;
    }

    /** Create or update a label. Throws IOException on failure. */
    public boolean updateLabel(String key, String value) throws IOException {
        Map<String, String> params = new HashMap<>();
        params.put("value", value);
        HttpURLConnection conn = request("PUT", "/appmesh/labels/" + encodeURIComponent(key), null, null, params);
        return ensureOk("updateLabel", conn);
    }


    /** Delete a label. Returns false when the label does not exist; throws IOException on other failures. */
    public boolean deleteLabel(String key) throws IOException {
        HttpURLConnection conn = request("DELETE", "/appmesh/labels/" + encodeURIComponent(key), null, null, null);
        return ensureOkOrNotFound("deleteLabel", conn);
    }


    // -------- Application Management --------

    /** List all applications. */
    public JSONArray listApps() throws IOException {
        HttpURLConnection conn = request("GET", "/appmesh/apps", null, null, null);
        return new JSONArray(Utils.readResponse(conn));
    }

    /** Get one application by name. */
    public JSONObject getApp(String appName) throws IOException {
        HttpURLConnection conn = request("GET", "/appmesh/apps/" + encodeURIComponent(appName), null, null, null);
        return new JSONObject(Utils.readResponse(conn));
    }

    /**
     * Check application health.
     *
     * @return {@code true} when healthy, {@code false} only for the daemon's unhealthy verdict
     * @throws IOException on auth/missing-app/server errors (non-200) or network failure
     */
    public boolean checkAppHealth(String appName) throws IOException {
        HttpURLConnection conn = request("GET", "/appmesh/apps/" + encodeURIComponent(appName) + "/health", null, null,
                null);
        ensureOk("checkAppHealth", conn);
        return "0".equals(Utils.readResponse(conn).trim());
    }

    /** Enable an application. Throws IOException on failure. */
    public boolean enableApp(String appName) throws IOException {
        HttpURLConnection conn = request("POST", "/appmesh/apps/" + encodeURIComponent(appName) + "/enable", null, null,
                null);
        return ensureOk("enableApp", conn);
    }

    /** Disable an application. Throws IOException on failure. */
    public boolean disableApp(String appName) throws IOException {
        HttpURLConnection conn = request("POST", "/appmesh/apps/" + encodeURIComponent(appName) + "/disable", null, null,
                null);
        return ensureOk("disableApp", conn);
    }

    /** Delete an application. Returns false when the app does not exist; throws IOException on other failures. */
    public boolean deleteApp(String appName) throws IOException {
        return deleteApp(appName, null);
    }

    /** Internal variant with per-request header overrides (e.g. {@code X-Target-Host} forwarding). */
    boolean deleteApp(String appName, Map<String, String> extraHeaders) throws IOException {
        HttpURLConnection conn = request("DELETE", "/appmesh/apps/" + encodeURIComponent(appName), null, extraHeaders,
                null);
        return ensureOkOrNotFound("deleteApp", conn);
    }

    /**
     * Register or update an application.
     * <p>Docker applications: set {@code docker_image} (container Cmd comes from {@code command});
     * common wiring is first-class — {@code docker_ports} (docker run -p spelling
     * {@code "[hostIp:]hostPort:containerPort[/protocol]"}), {@code docker_volumes} (docker run -v
     * spelling) and {@code docker_network} (host/bridge/none/name); {@code metadata}
     * carries a full Docker create request body.
     * Registry credentials for image pulls go in {@code secret_env} as
     * {@code APP_DOCKER_REGISTRY_SERVER/USER/PASSWORD}.
     * <p>{@code stdin}: {@code "none"} (default) uses /dev/null or the {@code metadata} launch
     * file; {@code "pipe"} keeps the daemon-side write end open so {@link #sendInput} can drive
     * the process turn by turn. Not combinable with {@code metadata}; unsupported for containers.
     *
     * @param appName application name; for a Docker app it must start with a letter or digit
     * @param appJson application definition
     * @return the registered application view
     */
    public JSONObject registerApp(String appName, JSONObject appJson) throws IOException {
        return registerApp(appName, appJson, (String[]) null);
    }

    /**
     * Register or update an application, optionally subscribing to events atomically.
     *
     * <p>When {@code subscribeEvents} is non-null, a subscription is created before the app starts,
     * ensuring no events are missed. The response includes {@code subscription_id} when active.
     * Requires TCP or WebSocket transport; throws UnsupportedOperationException over HTTP.
     *
     * @param subscribeEvents event types: "START", "EXIT", "STDOUT", "ALL", etc.
     */
    public JSONObject registerApp(String appName, JSONObject appJson, String... subscribeEvents) throws IOException {
        Map<String, String> query = null;
        if (subscribeEvents != null && subscribeEvents.length > 0) {
            ensureDemuxer();
            query = new HashMap<>();
            query.put("subscribe_events", String.join(",", subscribeEvents));
        }
        HttpURLConnection conn = request("PUT", "/appmesh/apps/" + encodeURIComponent(appName), appJson, null, query);
        return new JSONObject(Utils.readResponse(conn));
    }

    /**
     * Subscribe to real-time events for a specific app (or all apps if appName is "*" or null).
     * Requires TCP or WebSocket transport; throws UnsupportedOperationException over HTTP.
     *
     * @param appName application name, or null/"*" for all apps
     * @param events  event types to subscribe, e.g. "START", "EXIT", "STDOUT"
     * @return JSON with subscription_id, app_name, events
     */
    public JSONObject subscribe(String appName, String... events) throws IOException {
        return subscribe(appName, events, null);
    }

    /**
     * Subscribe to real-time events with a callback for event delivery.
     *
     * @param appName  application name, or null/"*" for all apps
     * @param events   event types to subscribe, e.g. "START", "EXIT", "STDOUT"
     * @param callback event callback, or null
     * @return JSON with subscription_id, app_name, events
     */
    public JSONObject subscribe(String appName, String[] events, MessageDemuxer.EventCallback callback)
            throws IOException {
        return subscribe(appName, events, callback, null);
    }

    /** Internal variant with per-request header overrides (e.g. {@code X-Target-Host} forwarding). */
    JSONObject subscribe(String appName, String[] events, MessageDemuxer.EventCallback callback,
            Map<String, String> extraHeaders) throws IOException {
        ensureDemuxer();

        String path = "/appmesh/apps/subscribe";
        if (appName != null && !appName.isEmpty() && !"*".equals(appName)) {
            path = "/appmesh/apps/" + encodeURIComponent(appName) + "/subscribe";
        }
        Map<String, String> query = null;
        if (events != null && events.length > 0) {
            query = new HashMap<>();
            query.put("events", String.join(",", events));
        }
        HttpURLConnection conn = request("POST", path, null, extraHeaders, query);
        JSONObject result = new JSONObject(Utils.readResponse(conn));

        if (callback != null && result.has("subscription_id")) {
            String subscriptionId = result.getString("subscription_id");
            MessageDemuxer demuxer = demuxerOrNull();
            if (demuxer != null) {
                demuxer.registerEventCallback(subscriptionId, callback);
            }
        }

        return result;
    }

    /**
     * Unsubscribe from events by subscription ID. Idempotent: the daemon drops a
     * subscription itself when its app is removed.
     *
     * @param subscriptionId the subscription ID returned by {@link #subscribe}
     * @return true if the server removed it, false if it was already gone (HTTP 404)
     * @throws IOException on network failure or any other non-2xx server response
     */
    public boolean unsubscribe(String subscriptionId) throws IOException {
        return unsubscribe(subscriptionId, null);
    }

    /** Internal variant with per-request header overrides (e.g. {@code X-Target-Host} forwarding). */
    boolean unsubscribe(String subscriptionId, Map<String, String> extraHeaders) throws IOException {
        Map<String, String> query = new HashMap<>();
        query.put("subscription_id", subscriptionId);
        HttpURLConnection conn = request("DELETE", "/appmesh/apps/subscribe", null, extraHeaders, query);
        boolean existed = ensureOkOrNotFound("unsubscribe", conn);
        MessageDemuxer demuxer = demuxerOrNull();
        if (demuxer != null) {
            demuxer.unregisterEventCallback(subscriptionId);
        }
        return existed;
    }

    // -------- Application Output & Execution --------

    /**
     * Get incremental stdout/stderr output for a running or completed process.
     *
     * <p>{@code outputPosition} is the next cursor to read from, {@code exitCode} is populated once
     * the process has finished, and {@code timeout} lets the server long-poll for new output.
     * {@code maxSize} is the read buffer cap in bytes (wire query {@code stdout_maxsize}).
     */
    public AppOutput getAppOutput(String appName, long stdoutPosition, int stdoutIndex, int maxSize,
            String processUuid, int timeout) throws IOException {
        return getAppOutput(appName, stdoutPosition, stdoutIndex, maxSize, processUuid, timeout, null);
    }

    /** Internal variant with per-request header overrides (e.g. {@code X-Target-Host} forwarding). */
    AppOutput getAppOutput(String appName, long stdoutPosition, int stdoutIndex, int maxSize,
            String processUuid, int timeout, Map<String, String> extraHeaders) throws IOException {
        Map<String, String> query = new HashMap<>();
        query.put("stdout_position", String.valueOf(stdoutPosition));
        query.put("stdout_index", String.valueOf(stdoutIndex));
        query.put("stdout_maxsize", String.valueOf(maxSize));
        query.put("process_uuid", processUuid);
        query.put("timeout", String.valueOf(timeout));
        HttpURLConnection conn = request("GET", "/appmesh/apps/" + encodeURIComponent(appName) + "/output", null,
                extraHeaders, query);
        AppOutput response = new AppOutput();
        response.httpStatus = conn.getResponseCode();
        response.httpSuccess = response.httpStatus == HttpURLConnection.HTTP_OK;
        response.httpBody = Utils.readResponseSafe(conn);

        String exitCodeStr = conn.getHeaderField(X_EXIT_CODE_HEADER);
        if (exitCodeStr != null && !exitCodeStr.isEmpty()) {
            try {
                response.exitCode = Integer.parseInt(exitCodeStr);
            } catch (NumberFormatException e) {
                LOGGER.log(Level.WARNING, "Failed to parse exit code: " + exitCodeStr, e);
            }
        }

        String outputPositionStr = conn.getHeaderField(X_OUTPUT_POSITION_HEADER);
        if (outputPositionStr != null && !outputPositionStr.isEmpty()) {
            try {
                response.outputPosition = Long.parseLong(outputPositionStr);
            } catch (NumberFormatException e) {
                LOGGER.log(Level.WARNING, "Failed to parse output position: " + outputPositionStr, e);
            }
        }
        return response;
    }

    /**
     * Run an application synchronously (blocking).
     *
     * @param appJson   application JSON definition
     * @param maxTime   maximum execution time in seconds
     * @param lifecycle application lifecycle time (0 = server default)
     * @return (exitCode, stdout) pair
     */
    public Pair<Integer, String> runApp(JSONObject appJson, int maxTime, int lifecycle)
            throws Exception {
        return runApp(appJson, maxTime, lifecycle, 0);
    }

    /**
     * Run an application synchronously (overload without lifecycle).
     */
    public Pair<Integer, String> runApp(JSONObject appJson, int maxTime) throws Exception {
        return runApp(appJson, maxTime, 0, 0);
    }

    /**
     * Run an application synchronously (blocking), with a ceiling on the returned output.
     *
     * <p>The daemon answers with a single output page (5 MiB). When the output fills that page,
     * the remaining pages are read from the run's output endpoint and concatenated, so the
     * returned stdout is complete regardless of size. The temporary run instance is removed
     * once everything has been read.
     *
     * @param appJson        application JSON definition
     * @param maxTime        maximum execution time in seconds
     * @param lifecycle      application lifecycle time (0 = server default)
     * @param maxOutputBytes maximum size of the returned stdout in bytes, 0 or negative for no
     *                        limit. When the output exceeds it, an {@link IOException} is thrown
     *                        instead of returning a truncated result; the run instance is then
     *                        left on the server for a 600 second retention so the rest of the
     *                        output can still be read.
     * @return (exitCode, stdout) pair
     */
    public Pair<Integer, String> runApp(JSONObject appJson, int maxTime, int lifecycle, long maxOutputBytes)
            throws Exception {
        Map<String, String> query = new HashMap<>();
        query.put("timeout", String.valueOf(maxTime));
        query.put("sync", "1");
        if (lifecycle > 0) {
            query.put("lifecycle", String.valueOf(lifecycle));
        }
        HttpURLConnection conn = request("POST", "/appmesh/apps/run", appJson, null, query);
        int status = conn.getResponseCode();
        if (status < HttpURLConnection.HTTP_OK || status >= HttpURLConnection.HTTP_MULT_CHOICE) {
            throw new AppMeshHttpException("Sync run", conn.getRequestMethod(), status,
                    Utils.readErrorResponse(conn));
        }
        String exitCodeHeader = conn.getHeaderField(X_EXIT_CODE_HEADER);
        Integer exitCode = null;
        if (exitCodeHeader != null && !exitCodeHeader.isEmpty()) {
            try {
                exitCode = Integer.parseInt(exitCodeHeader);
            } catch (NumberFormatException e) {
                LOGGER.log(Level.WARNING, "Failed to parse exit code header", e);
            }
        }
        String runName = conn.getHeaderField(X_APP_NAME_HEADER);
        if (runName != null && !runName.isEmpty()
                && "1".equals(conn.getHeaderField(X_OUTPUT_TRUNCATED_HEADER))) {
            return Pair.of(exitCode, readTruncatedRunOutput(conn, runName, maxOutputBytes));
        }
        byte[] body = Utils.readResponseBytes(conn);
        if (maxOutputBytes > 0 && body.length > maxOutputBytes) {
            throw new IOException("Sync run output exceeds maxOutputBytes=" + maxOutputBytes
                    + " (" + body.length + " bytes)");
        }
        return Pair.of(exitCode, new String(body, responseCharset(conn)));
    }

    /**
     * Read the output pages that follow a full sync-run reply page, then drop the run instance.
     *
     * <p>The cursor follows the {@code X-Output-Position} header per page; only an empty page
     * ends the run — a short page can be a legal UTF-8 boundary fallback.
     *
     * <p>Exactly {@code maxOutputBytes} bytes is accepted.
     *
     * @throws IOException when the output exceeds {@code maxOutputBytes} (the run instance is kept)
     *                     or a page cannot be read
     */
    private String readTruncatedRunOutput(HttpURLConnection first, String runName, long maxOutputBytes)
            throws IOException {
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        byte[] firstPage = Utils.readResponseBytes(first);
        output.write(firstPage, 0, firstPage.length);

        String positionHeader = first.getHeaderField(X_OUTPUT_POSITION_HEADER);
        long position;
        try {
            position = Long.parseLong(positionHeader);
        } catch (NumberFormatException e) {
            throw new IOException("Sync run '" + runName + "' returned an invalid X-Output-Position: "
                    + positionHeader, e);
        }

        boolean complete = false;
        try {
            checkSyncRunOutputCeiling(output.size(), maxOutputBytes, runName);
            while (true) {
                Map<String, String> query = new HashMap<>();
                query.put("stdout_position", String.valueOf(position));
                HttpURLConnection pageConn = request("GET", "/appmesh/apps/" + encodeURIComponent(runName) + "/output",
                        null, null, query);
                if (pageConn.getResponseCode() != HttpURLConnection.HTTP_OK) {
                    throw new AppMeshHttpException("Reading sync run '" + runName + "' output",
                            pageConn.getRequestMethod(), pageConn.getResponseCode(), Utils.readErrorResponse(pageConn));
                }
                byte[] page = Utils.readResponseBytes(pageConn);
                output.write(page, 0, page.length);
                position = nextOutputPosition(pageConn, position, page.length);
                checkSyncRunOutputCeiling(output.size(), maxOutputBytes, runName);
                if (page.length == 0) {
                    // Empty body with an unchanged position header is the end-of-output marker;
                    // a short page can be a legal UTF-8 boundary fallback and is not EOF.
                    complete = true;
                    break;
                }
            }
        } finally {
            if (complete) {
                try {
                    deleteApp(runName);
                } catch (Exception e) {
                    LOGGER.log(Level.WARNING, "Failed to remove sync run application '" + runName + "'", e);
                }
            }
        }
        return new String(output.toByteArray(), responseCharset(first));
    }

    /** Advances the cursor from {@code X-Output-Position} (authoritative for docker apps); falls
     *  back to position + pageLength with a warning when the header is missing or invalid. */
    private static long nextOutputPosition(HttpURLConnection conn, long position, int pageLength) {
        String header = conn.getHeaderField(X_OUTPUT_POSITION_HEADER);
        if (header != null && !header.isEmpty()) {
            try {
                return Long.parseLong(header);
            } catch (NumberFormatException e) {
                LOGGER.log(Level.WARNING, "Invalid X-Output-Position '" + header + "', advancing by page length "
                        + pageLength, e);
            }
        } else {
            LOGGER.log(Level.WARNING, "Missing X-Output-Position header, advancing by page length " + pageLength);
        }
        return position + pageLength;
    }

    /**
     * Throw when the sync-run output collected so far is over the ceiling ({@code maxOutputBytes}
     * of 0 or less means no limit; exactly the ceiling is accepted).
     */
    private static void checkSyncRunOutputCeiling(int collectedBytes, long maxOutputBytes, String runName)
            throws IOException {
        if (maxOutputBytes > 0 && collectedBytes > maxOutputBytes) {
            throw new IOException("Sync run output exceeds maxOutputBytes=" + maxOutputBytes
                    + "; the remaining output stays readable on application '" + runName + "' for "
                    + SYNC_RUN_TRUNCATED_RETENTION_SECONDS + " seconds");
        }
    }

    /** Charset declared by the response {@code Content-Type}, UTF-8 when absent or unknown. */
    private static Charset responseCharset(HttpURLConnection conn) {
        String contentType = conn.getContentType();
        if (contentType != null) {
            for (String part : contentType.split(";")) {
                String parameter = part.trim();
                if (parameter.regionMatches(true, 0, "charset=", 0, "charset=".length())) {
                    try {
                        return Charset.forName(parameter.substring("charset=".length()).replace("\"", ""));
                    } catch (IllegalArgumentException ignored) {
                    }
                }
            }
        }
        return StandardCharsets.UTF_8;
    }

    /**
     * Run an application asynchronously (non-blocking).
     *
     * @param appJson          application JSON definition
     * @param maxTimeSeconds   maximum execution time in seconds
     * @param lifecycleSeconds lifecycle seconds; ≤0 omits the query parameter (server default
     *                         exit-grace retention); smaller than {@code maxTimeSeconds} is
     *                         clamped up by the daemon.
     * @return an {@link AppRun} handle to track the execution
     */
    public AppRun runAppNowait(JSONObject appJson, long maxTimeSeconds, long lifecycleSeconds) throws Exception {
        return runAppNowaitImpl(appJson, maxTimeSeconds, lifecycleSeconds);
    }

    /**
     * Run an application asynchronously (non-blocking).
     *
     * @param appJson   application JSON definition
     * @param maxTime   maximum execution time as an ISO 8601 duration, e.g. {@code "PT1H"}
     * @param lifecycle lifecycle as an ISO 8601 duration; ≤0 omits the query parameter (server
     *                  default retention); smaller than {@code maxTime} is clamped up by the daemon.
     * @return an {@link AppRun} handle to track the execution
     */
    public AppRun runAppNowait(JSONObject appJson, String maxTime, String lifecycle) throws Exception {
        return runAppNowaitImpl(appJson, Utils.toSeconds(maxTime), Utils.toSeconds(lifecycle));
    }

    private AppRun runAppNowaitImpl(JSONObject appJson, long maxTimeSeconds, long lifecycleSeconds) throws Exception {
        Map<String, String> query = new HashMap<>();
        query.put("timeout", String.valueOf(maxTimeSeconds));
        if (lifecycleSeconds > 0) {
            query.put("lifecycle", String.valueOf(lifecycleSeconds));
        }
        HttpURLConnection conn = request("POST", "/appmesh/apps/run", appJson, null, query);
        if (conn.getResponseCode() != HttpURLConnection.HTTP_OK) {
            throw new AppMeshHttpException("Async run", conn.getRequestMethod(), conn.getResponseCode(),
                    Utils.readErrorResponse(conn));
        }
        JSONObject jsonResponse = new JSONObject(Utils.readResponse(conn));
        return new AppRun(this, jsonResponse.getString("name"), jsonResponse.getString("process_uuid"));
    }

    /**
     * Wait for an async run to complete, optionally streaming stdout locally.
     *
     * <p>Polling continues past the exit code until the daemon's empty end-of-output page, then
     * the temporary run app is deleted and the exit code returned.
     *
     * <p>A failed output query throws {@link AppMeshHttpException} with the HTTP status and error
     * body; it is never fed to the handler. Two concurrent waits on one run throw each other.
     *
     * <p>The forwarding host captured on the {@link AppRun} is applied per-request without mutating
     * the shared {@link #setForwardTo} state.
     */
    public Integer waitForRun(AppRun run, OutputHandler stdoutHandler, int timeoutSeconds) throws Exception {
        if (run == null) {
            return null;
        }
        Map<String, String> forwardHeaders = forwardHeaders(run.getForwardingHost());
        long lastOutputPosition = 0;
        LocalDateTime start = LocalDateTime.now();
        int interval = 1;
        while (!run.getProcessUuid().isEmpty()) {
            AppOutput appOut = this.getAppOutput(run.getAppName(), lastOutputPosition, 0, 10240,
                    run.getProcessUuid(), interval, forwardHeaders);
            if (!appOut.isSuccess()) {
                throw new AppMeshHttpException("Reading run output", "GET", appOut.getHttpStatus(),
                        appOut.getOutput());
            }
            String chunk = appOut.getOutput();
            if (chunk != null && !chunk.isEmpty() && stdoutHandler != null) {
                stdoutHandler.handle(chunk, lastOutputPosition);
            }
            if (appOut.getOutputPosition() != null) {
                lastOutputPosition = appOut.getOutputPosition();
            }
            boolean drained = chunk == null || chunk.isEmpty();
            if (appOut.getExitCode() != null && drained) {
                // Exit code seen and the daemon has no more output: the run is fully drained.
                this.deleteApp(run.getAppName(), forwardHeaders);
                return appOut.getExitCode();
            }
            if (timeoutSeconds > 0
                    && java.time.Duration.between(start, LocalDateTime.now()).getSeconds() > timeoutSeconds) {
                break;
            }
        }
        return null;
    }

    // -------- Task Management --------

    /** Send a task payload to a running application and wait for its response body. */
    public String runTask(String appName, String payload, int timeout) throws IOException {
        if (timeout <= 0) {
            timeout = 300;
        }
        Map<String, String> query = new HashMap<>();
        query.put("timeout", String.valueOf(timeout));

        HttpURLConnection conn = request("POST", "/appmesh/apps/" + encodeURIComponent(appName) + "/task", payload, null,
                query);

        if (conn.getResponseCode() != HttpURLConnection.HTTP_OK) {
            throw new AppMeshHttpException("runTask", conn.getRequestMethod(), conn.getResponseCode(),
                    Utils.readErrorResponse(conn));
        }
        return Utils.readResponse(conn);
    }

    /** Cancel a running task. Throws IOException on failure. */
    public boolean cancelTask(String appName) throws IOException {
        HttpURLConnection conn = request("DELETE", "/appmesh/apps/" + encodeURIComponent(appName) + "/task", null, null,
                null);
        return ensureOk("cancelTask", conn);
    }

    // -------- Streaming (server-sent events) --------

    /**
     * Stream an application's stdout incrementally over server-sent events.
     *
     * <p>Replays from {@code stdoutPosition}, then (with {@code follow=true}) streams new
     * output until exit, removal or the overall {@code timeoutSeconds}. The server
     * de-duplicates the replay/live boundary.
     *
     * @param appName        name of the target application
     * @param stdoutPosition byte cursor to start from (0 replays from the beginning)
     * @param processUuid    pin the stream to one run; empty follows the current run
     * @param follow         {@code false} replays to the current end of output and stops
     * @param timeoutSeconds overall stream lifetime cap in seconds (server-side)
     * @return the stream; iterate {@link SseStream#nextChunk()} and read {@link SseStream#getEnd()}
     * @throws IOException the stream request failed; terminal error/timeout ends throw
     *                     from {@link SseStream#nextChunk()} instead
     */
    public SseStream followOutput(String appName, long stdoutPosition, String processUuid, boolean follow,
            int timeoutSeconds) throws IOException {
        Map<String, String> params = new HashMap<>();
        params.put("stdout_position", String.valueOf(stdoutPosition));
        params.put("follow", follow ? "true" : "false");
        params.put("timeout", String.valueOf(timeoutSeconds));
        if (processUuid != null && !processUuid.isEmpty()) {
            params.put("process_uuid", processUuid);
        }
        HttpURLConnection conn = sseRequest("GET",
                "/appmesh/apps/" + encodeURIComponent(appName) + "/output/stream", null, params);
        return new SseStream(conn, "stdout", "output", null, null);
    }

    /** Follow the current run's output from the beginning (see {@link #followOutput(String, long, String, boolean, int)}). */
    public SseStream followOutput(String appName) throws IOException {
        return followOutput(appName, 0, "", true, 3600);
    }

    /**
     * Streaming task RPC: send an invocation and receive incremental results as they arrive.
     *
     * <p>The {@link #runTask} counterpart for continuous-output services (LLM agents): the
     * worker pushes partial results ({@code sendTaskPartial}) before its final reply, which
     * lands in {@link StreamEnd#getResult()}.
     *
     * @param appName        name of the target application
     * @param payload        payload to deliver to the application (same contract as runTask)
     * @param timeoutSeconds maximum seconds for the whole call (server-side)
     * @return the stream; the final reply is {@link StreamEnd#getResult()} after iteration
     * @throws IOException the stream request failed; terminal error/timeout ends throw
     *                     from {@link SseStream#nextChunk()} instead
     */
    public SseStream runTaskStream(String appName, String payload, int timeoutSeconds) throws IOException {
        Map<String, String> params = null;
        if (timeoutSeconds > 0) {
            params = new HashMap<>();
            params.put("timeout", String.valueOf(timeoutSeconds));
        }
        HttpURLConnection conn = sseRequest("POST",
                "/appmesh/apps/" + encodeURIComponent(appName) + "/task/stream", payload, params);
        return new SseStream(conn, "partial", "data", "final", "result");
    }

    /** Streaming task RPC with the default 300 second timeout (see {@link #runTaskStream(String, String, int)}). */
    public SseStream runTaskStream(String appName, String payload) throws IOException {
        return runTaskStream(appName, payload, 300);
    }

    /**
     * Run a one-shot application remotely and stream its stdout incrementally.
     *
     * <p>Equivalent to {@link #runAppNowait(JSONObject, long, long)} + {@link #followOutput}
     * + {@link #deleteApp}: stdout chunks are delivered as produced. The temporary application
     * is always deleted when the stream ends or is closed.
     *
     * @param appJson            application JSON definition (same contract as runAppNowait)
     * @param maxTimeSeconds     maximum runtime for the remote process
     * @param lifecycleSeconds   retention window for the temporary run app
     * @return the stream; the run's exit code is {@link StreamEnd#getExitCode()} after iteration
     * @throws Exception the async run failed; terminal error/timeout ends throw
     *                     from {@link SseStream#nextChunk()} instead
     */
    public SseStream runAppStream(JSONObject appJson, long maxTimeSeconds, long lifecycleSeconds) throws Exception {
        AppRun run = runAppNowait(appJson, maxTimeSeconds, lifecycleSeconds);
        SseStream stream = followOutput(run.getAppName(), 0, run.getProcessUuid(), true,
                (int) Math.min(Math.max(maxTimeSeconds, lifecycleSeconds), Integer.MAX_VALUE));
        stream.onCompletion(() -> {
            try {
                deleteApp(run.getAppName(), forwardHeaders(run.getForwardingHost()));
            } catch (Exception ignored) {
            }
        });
        return stream;
    }

    /** Run a one-shot application with ISO 8601 durations (see {@link #runAppStream(JSONObject, long, long)}). */
    public SseStream runAppStream(JSONObject appJson, String maxTime, String lifecycle) throws Exception {
        return runAppStream(appJson, Utils.toSeconds(maxTime), Utils.toSeconds(lifecycle));
    }

    /**
     * Inject bytes into the stdin of a running application.
     *
     * <p>The application must be registered with {@code "stdin": "pipe"}; the daemon holds the
     * write end open, making the process conversational while
     * {@link #followOutput(String, long, String, boolean, int)} reads its output. A full pipe
     * answers 412 with the bytes already written — retry with the remainder.
     *
     * @param appName     name of the target application
     * @param data        raw bytes to write to the process stdin
     * @param close       also close the pipe write end so the process reads EOF
     * @param processUuid restrict the write to this run; empty targets the current run
     * @return number of bytes written
     * @throws IOException the write failed (412: pipe full, 409: no running process)
     */
    public long sendInput(String appName, byte[] data, boolean close, String processUuid) throws IOException {
        Map<String, String> headers = null;
        if (close) {
            headers = new HashMap<>();
            headers.put(X_INPUT_CLOSE_HEADER, "true");
        }
        Map<String, String> params = null;
        if (processUuid != null && !processUuid.isEmpty()) {
            params = new HashMap<>();
            params.put("process_uuid", processUuid);
        }
        HttpURLConnection conn = request("POST", "/appmesh/apps/" + encodeURIComponent(appName) + "/input", data,
                headers, params);
        if (conn.getResponseCode() != HttpURLConnection.HTTP_OK) {
            throw new AppMeshHttpException("sendInput", conn.getRequestMethod(), conn.getResponseCode(),
                    Utils.readErrorResponse(conn));
        }
        return new JSONObject(Utils.readResponse(conn)).optLong("bytes_written", 0);
    }

    /** Write UTF-8 text to the current run's stdin (see {@link #sendInput(String, byte[], boolean, String)}). */
    public long sendInput(String appName, String data) throws IOException {
        return sendInput(appName, data.getBytes(StandardCharsets.UTF_8), false, "");
    }

    // -------- File Transfer --------

    /**
     * Download a remote file to local disk.
     *
     * <p>{@code applyFileAttributes} applies the returned POSIX metadata
     * (permissions, ownership, timestamps) best-effort.
     */
    public boolean downloadFile(String filePath, String localFile, boolean applyFileAttributes) throws IOException {
        Map<String, String> headers = new HashMap<>(commonHeaders());
        headers.put(X_FILE_PATH_HEADER, encodeURIComponent(filePath));

        HttpURLConnection conn = request("GET", "/appmesh/files", null, headers, null);
        // A JSON reply without Content-Disposition is a legacy placeholder, not file content.
        String contentType = conn.getContentType() == null ? "" : conn.getContentType().toLowerCase();
        if (conn.getResponseCode() == HttpURLConnection.HTTP_OK && contentType.contains("json")
                && conn.getHeaderField("Content-Disposition") == null) {
            conn.disconnect();
            throw new IOException("File download is not supported by this server surface (legacy reply without content)");
        }
        if (conn.getResponseCode() != HttpURLConnection.HTTP_OK) {
            throw new AppMeshHttpException("downloadFile", conn.getRequestMethod(), conn.getResponseCode(),
                    Utils.readErrorResponse(conn));
        }
        try (InputStream inputStream = conn.getInputStream();
                OutputStream outputStream = new FileOutputStream(localFile)) {
            byte[] buffer = new byte[4096];
            int bytesRead;
            while ((bytesRead = inputStream.read(buffer)) != -1) {
                outputStream.write(buffer, 0, bytesRead);
            }
        }
        if (applyFileAttributes) {
            Utils.applyFileAttributes(localFile, conn);
        }
        return true;
    }

    /**
     * Download a remote file to local disk. Uses the remote file's name as the local file name.
     */
    public boolean downloadFile(String remoteFile, boolean applyFileAttributes) throws IOException {
        return downloadFile(remoteFile, new File(remoteFile).getName(), applyFileAttributes);
    }

    /**
     * Upload a local file to the remote server.
     *
     * <p>When {@code preservePermissions} is true, local file metadata is sent in headers so the
     * server can recreate permissions and ownership when supported.
     */
    public boolean uploadFile(String localFilePath, String remoteFile, boolean preservePermissions)
            throws IOException {
        return uploadFile(new File(localFilePath), remoteFile, preservePermissions);
    }

    /**
     * Upload a local file to the remote server.
     *
     * <p>When {@code preservePermissions} is true, local file metadata is sent in headers so the
     * server can recreate permissions and ownership when supported. When {@code overwrite} is
     * true, an existing remote file is replaced; the default keeps the server's 409 refusal.
     */
    public boolean uploadFile(String localFilePath, String remoteFile, boolean preservePermissions,
            boolean overwrite) throws IOException {
        return uploadFile(new File(localFilePath), remoteFile, preservePermissions, overwrite);
    }

    /**
     * Upload a local file to the remote server. Uses the local file's name as the remote file name.
     */
    public boolean uploadFile(String localFilePath, boolean preservePermissions) throws IOException {
        return uploadFile(localFilePath, new File(localFilePath).getName(), preservePermissions);
    }

    /**
     * Upload a local file to the remote server.
     *
     * <p>When {@code preservePermissions} is true, local file metadata is sent in headers so the
     * server can recreate permissions and ownership when supported.
     */
    public boolean uploadFile(File localFile, String remoteFile, boolean preservePermissions) throws IOException {
        return uploadFile(localFile, remoteFile, preservePermissions, false);
    }

    /**
     * Upload a local file to the remote server.
     *
     * <p>When {@code preservePermissions} is true, local file metadata is sent in headers so the
     * server can recreate permissions and ownership when supported. When {@code overwrite} is
     * true, an existing remote file is replaced; the default keeps the server's 409 refusal.
     */
    public boolean uploadFile(File localFile, String remoteFile, boolean preservePermissions,
            boolean overwrite) throws IOException {
        Map<String, String> headers = new HashMap<>(commonHeaders());
        headers.put(X_FILE_PATH_HEADER, encodeURIComponent(remoteFile));
        if (overwrite) {
            headers.put(X_FILE_OVERWRITE_HEADER, "true");
        }

        File file = localFile;
        if (!file.exists()) {
            throw new IOException("File not found: " + file.getAbsolutePath());
        }

        if (preservePermissions) {
            headers.putAll(Utils.getFileAttributes(file));
        }
        headers.put(CONTENT_TYPE_HEADER, "application/octet-stream");

        URL url = Utils.toUrl(this.baseURL + "/appmesh/files");
        HttpURLConnection connection = (HttpURLConnection) url.openConnection();
        applySSL(connection);
        connection.setDoOutput(true);
        connection.setRequestMethod("POST");
        connection.setFixedLengthStreamingMode(file.length());
        connection.setConnectTimeout(connectTimeoutMs);
        connection.setReadTimeout(readTimeoutMs);
        commonHeaders().forEach(connection::setRequestProperty);
        headers.forEach(connection::setRequestProperty);
        applyRequestSignature(connection, "POST", "/appmesh/files");
        // Same as openRequest: this connection must never be pooled for a later request to reuse.
        connection.setRequestProperty("Connection", "close");

        try (InputStream fis = new FileInputStream(file);
                OutputStream os = connection.getOutputStream()) {
            byte[] buffer = new byte[4096];
            int bytesRead;
            while ((bytesRead = fis.read(buffer)) != -1) {
                os.write(buffer, 0, bytesRead);
            }
            os.flush();
        }

        int responseCode = connection.getResponseCode();
        String replyType = connection.getContentType() == null ? "" : connection.getContentType().toLowerCase();
        if (responseCode >= HttpURLConnection.HTTP_OK && responseCode < HttpURLConnection.HTTP_MULT_CHOICE) {
            if (responseCode == HttpURLConnection.HTTP_OK && replyType.contains("json")
                    && Utils.readResponseSafe(connection).contains("\"message\"")) {
                connection.disconnect();
                throw new IOException("File upload is not supported by this server surface (legacy reply without storage)");
            }
            connection.disconnect();
            return true;
        }
        String responseBody = Utils.readErrorResponse(connection);
        connection.disconnect();
        LOGGER.severe("HTTP error code: " + responseCode);
        throw new AppMeshHttpException("uploadFile", connection.getRequestMethod(), responseCode, responseBody);
    }

    /**
     * Upload a local file to the remote server. Uses the local file's name as the remote file name.
     */
    public boolean uploadFile(File localFile, boolean preservePermissions) throws IOException {
        return uploadFile(localFile, localFile.getName(), preservePermissions);
    }

    // -------- System & Configuration --------

    /** Get host resource report (CPU, memory, disk). */
    public JSONObject getHostResources() throws IOException {
        HttpURLConnection conn = request("GET", "/appmesh/resources", null, null, null);
        return new JSONObject(Utils.readResponse(conn));
    }

    /** Get App Mesh configuration. */
    public JSONObject getConfig() throws IOException {
        HttpURLConnection conn = request("GET", "/appmesh/config", null, null, null);
        return new JSONObject(Utils.readResponse(conn));
    }

    /** Update configuration (supports partial update). */
    public JSONObject setConfig(JSONObject config) throws IOException {
        HttpURLConnection conn = request("PUT", "/appmesh/config", config, null, null);
        return new JSONObject(Utils.readResponse(conn));
    }

    /** Update log level (DEBUG/INFO/NOTICE/WARN/ERROR). */
    public String setLogLevel(String level) throws IOException {
        JSONObject config = new JSONObject().put("BaseConfig", new JSONObject().put("LogLevel", level));
        HttpURLConnection conn = request("PUT", "/appmesh/config", config, null, null);
        JSONObject cfg = new JSONObject(Utils.readResponse(conn));
        return cfg.getJSONObject("BaseConfig").getString("LogLevel");
    }

    /** Get Prometheus metrics text. */
    public String getMetrics() throws IOException {
        HttpURLConnection conn = request("GET", "/appmesh/metrics", null, null, null);
        return Utils.readResponse(conn);
    }

    // -------- Principal authorization --------

    /** List server-side authorization overlays keyed by immutable principal ID. */
    public JSONObject listPrincipals() throws IOException {
        return new JSONObject(Utils.readResponse(request("GET", "/appmesh/principals", null, null, null)));
    }

    /** Update a server-side authorization overlay; this never changes IdP account data. */
    public boolean updatePrincipal(String principalId, JSONObject policy) throws IOException {
        HttpURLConnection conn =
                request("PATCH", "/appmesh/principals/" + encodeURIComponent(principalId), policy, null, null);
        return ensureOk("updatePrincipal", conn);
    }

    /** Delete only the server-side authorization overlay for a principal. */
    public boolean deletePrincipal(String principalId) throws IOException {
        HttpURLConnection conn =
                request("DELETE", "/appmesh/principals/" + encodeURIComponent(principalId), null, null, null);
        int status = conn.getResponseCode();
        if (status == HttpURLConnection.HTTP_NO_CONTENT || status == HttpURLConnection.HTTP_OK) return true;
        if (status == HttpURLConnection.HTTP_NOT_FOUND) return false;
        throw new AppMeshHttpException("deletePrincipal", conn.getRequestMethod(), status,
                Utils.readErrorResponse(conn));
    }

    // -------- Permissions & Roles --------

    /** List all available permissions. */
    public Set<String> listPermissions() throws IOException {
        HttpURLConnection conn = request("GET", "/appmesh/permissions", null, null, null);
        JSONArray jsonArray = new JSONArray(Utils.readResponse(conn));
        Set<String> permissions = new HashSet<>();
        for (int i = 0; i < jsonArray.length(); i++) {
            permissions.add(jsonArray.getString(i));
        }
        return permissions;
    }

    /** List effective permissions for the current verified principal. */
    public Set<String> getEffectivePermissions() throws IOException {
        HttpURLConnection conn = request("GET", "/appmesh/principals/self/permissions", null, null, null);
        JSONArray jsonArray = new JSONArray(Utils.readResponse(conn));
        Set<String> permissions = new HashSet<>();
        for (int i = 0; i < jsonArray.length(); i++) {
            permissions.add(jsonArray.getString(i));
        }
        return permissions;
    }

    /** List all roles and their permissions. */
    public JSONObject listRoles() throws IOException {
        HttpURLConnection conn = request("GET", "/appmesh/roles", null, null, null);
        return new JSONObject(Utils.readResponse(conn));
    }

    /** Update permissions for a role. Throws IOException on failure. */
    public boolean updateRole(String roleName, JSONObject rolePermissionJson) throws IOException {
        HttpURLConnection conn = request("PUT", "/appmesh/roles/" + encodeURIComponent(roleName), rolePermissionJson,
                null, null);
        return ensureOk("updateRole", conn);
    }

    /** Delete a role. Returns false when the role does not exist; throws IOException on other failures. */
    public boolean deleteRole(String roleName) throws IOException {
        HttpURLConnection conn = request("DELETE", "/appmesh/roles/" + encodeURIComponent(roleName), null, null, null);
        return ensureOkOrNotFound("deleteRole", conn);
    }

    // -------- Namespaces and policy --------

    private String namespacePath(String namespace, String... segments) {
        if (namespace == null || namespace.trim().isEmpty()) {
            throw new IllegalArgumentException("namespace is required");
        }
        StringBuilder path = new StringBuilder("/appmesh/namespaces/").append(encodeURIComponent(namespace));
        for (String segment : segments) {
            if (segment == null || segment.trim().isEmpty()) {
                throw new IllegalArgumentException("resource name is required");
            }
            path.append('/').append(encodeURIComponent(segment));
        }
        return path.toString();
    }

    private JSONObject readJsonObject(String action, HttpURLConnection conn) throws IOException {
        int status = conn.getResponseCode();
        if (status < HttpURLConnection.HTTP_OK || status >= HttpURLConnection.HTTP_MULT_CHOICE) {
            throw new AppMeshHttpException(action, conn.getRequestMethod(), status, Utils.readErrorResponse(conn));
        }
        String body = Utils.readResponse(conn);
        return body == null || body.trim().isEmpty() ? new JSONObject() : new JSONObject(body);
    }

    private JSONArray readJsonArray(String action, HttpURLConnection conn) throws IOException {
        int status = conn.getResponseCode();
        if (status < HttpURLConnection.HTTP_OK || status >= HttpURLConnection.HTTP_MULT_CHOICE) {
            throw new AppMeshHttpException(action, conn.getRequestMethod(), status, Utils.readErrorResponse(conn));
        }
        String body = Utils.readResponse(conn);
        return body == null || body.trim().isEmpty() ? new JSONArray() : new JSONArray(body);
    }

    private boolean deleteTenantResource(String action, String path) throws IOException {
        return deleteTenantResource(action, path, null);
    }

    private boolean deleteTenantResource(String action, String path, Map<String, String> params)
            throws IOException {
        HttpURLConnection conn = request("DELETE", path, null, null, params);
        int status = conn.getResponseCode();
        if (status >= HttpURLConnection.HTTP_OK && status < HttpURLConnection.HTTP_MULT_CHOICE) {
            return true;
        }
        if (status == HttpURLConnection.HTTP_NOT_FOUND) {
            return false;
        }
        throw new AppMeshHttpException(action, conn.getRequestMethod(), status, Utils.readErrorResponse(conn));
    }

    /** List namespaces. */
    public JSONArray listNamespaces() throws IOException {
        HttpURLConnection conn = request("GET", "/appmesh/namespaces", null, null, null);
        return readJsonArray("listNamespaces", conn);
    }

    /** Create a namespace; metadata supplies optional description/labels. */
    public JSONObject createNamespace(String namespace, JSONObject metadata) throws IOException {
        if (namespace == null || namespace.trim().isEmpty()) {
            throw new IllegalArgumentException("namespace is required");
        }
        JSONObject body = new JSONObject();
        if (metadata != null) {
            for (String key : metadata.keySet()) {
                body.put(key, metadata.get(key));
            }
        }
        Object provided = body.opt("name");
        if (provided != null && !JSONObject.NULL.equals(provided)
                && (!(provided instanceof String) || !namespace.equals(provided))) {
            throw new IllegalArgumentException("metadata.name must match namespace");
        }
        body.put("name", namespace);
        HttpURLConnection conn = request("POST", "/appmesh/namespaces", body, null, null);
        return readJsonObject("createNamespace", conn);
    }

    /** Create a namespace without extra metadata. */
    public JSONObject createNamespace(String namespace) throws IOException {
        return createNamespace(namespace, null);
    }

    /** Get one namespace. */
    public JSONObject getNamespace(String namespace) throws IOException {
        HttpURLConnection conn = request("GET", namespacePath(namespace), null, null, null);
        return readJsonObject("getNamespace", conn);
    }

    /** Delete a namespace. Returns false when it does not exist. */
    public boolean deleteNamespace(String namespace) throws IOException {
        return deleteNamespace(namespace, false);
    }

    /** Delete a namespace; force also deletes its applications and bindings. Returns false when it does not exist. */
    public boolean deleteNamespace(String namespace, boolean force) throws IOException {
        Map<String, String> params = null;
        if (force) {
            params = new HashMap<>();
            params.put("force", "true");
        }
        return deleteTenantResource("deleteNamespace", namespacePath(namespace), params);
    }

    /** List roles in a namespace. */
    public JSONArray listNamespaceRoles(String namespace) throws IOException {
        HttpURLConnection conn = request("GET", namespacePath(namespace, "roles"), null, null, null);
        return readJsonArray("listNamespaceRoles", conn);
    }

    /** Get one namespace role. */
    public JSONObject getNamespaceRole(String namespace, String roleName) throws IOException {
        HttpURLConnection conn = request("GET", namespacePath(namespace, "roles", roleName), null, null, null);
        return readJsonObject("getNamespaceRole", conn);
    }

    /** Create or update a namespace role. */
    public JSONObject putNamespaceRole(String namespace, String roleName, JSONObject role) throws IOException {
        HttpURLConnection conn =
                request("PUT", namespacePath(namespace, "roles", roleName), role, null, null);
        return readJsonObject("putNamespaceRole", conn);
    }

    /** Delete a namespace role. Returns false when it does not exist. */
    public boolean deleteNamespaceRole(String namespace, String roleName) throws IOException {
        return deleteTenantResource("deleteNamespaceRole", namespacePath(namespace, "roles", roleName));
    }

    /** List bindings in a namespace. */
    public JSONArray listNamespaceBindings(String namespace) throws IOException {
        HttpURLConnection conn = request("GET", namespacePath(namespace, "bindings"), null, null, null);
        return readJsonArray("listBindings", conn);
    }

    /** Get one namespace binding. */
    public JSONObject getNamespaceBinding(String namespace, String bindingId) throws IOException {
        HttpURLConnection conn = request("GET", namespacePath(namespace, "bindings", bindingId), null, null, null);
        return readJsonObject("getNamespaceBinding", conn);
    }

    /** Create or update a namespace binding. */
    public JSONObject putNamespaceBinding(String namespace, String bindingId, JSONObject binding) throws IOException {
        HttpURLConnection conn =
                request("PUT", namespacePath(namespace, "bindings", bindingId), binding, null, null);
        return readJsonObject("putNamespaceBinding", conn);
    }

    /** Delete a namespace binding. Returns false when it does not exist. */
    public boolean deleteNamespaceBinding(String namespace, String bindingId) throws IOException {
        return deleteTenantResource("deleteNamespaceBinding", namespacePath(namespace, "bindings", bindingId));
    }

    /** Explain effective permissions for a subject in a namespace. */
    public JSONObject effectiveNamespaceBindings(String namespace, String subject) throws IOException {
        return effectiveNamespaceBindings(namespace, subject, null);
    }

    /** Explain effective permissions for a subject, optionally narrowed to a resource. */
    public JSONObject effectiveNamespaceBindings(String namespace, String subject, String resource) throws IOException {
        Map<String, String> params = new HashMap<>();
        params.put("subject", subject);
        if (resource != null && !resource.trim().isEmpty()) {
            params.put("resource", resource);
        }
        HttpURLConnection conn =
                request("GET", namespacePath(namespace, "bindings", "effective"), null, null, params);
        return readJsonObject("effectiveNamespaceBindings", conn);
    }

    /** List security groups. */
    public JSONArray listGroups() throws IOException {
        HttpURLConnection conn = request("GET", "/appmesh/security/groups", null, null, null);
        return readJsonArray("listGroups", conn);
    }

    /** Get one security group. */
    public JSONObject getGroup(String groupName) throws IOException {
        if (groupName == null || groupName.trim().isEmpty()) {
            throw new IllegalArgumentException("group name is required");
        }
        HttpURLConnection conn =
                request("GET", "/appmesh/security/groups/" + encodeURIComponent(groupName), null, null, null);
        return readJsonObject("getGroup", conn);
    }

    /** Create or update a security group (body carries members). */
    public JSONObject putGroup(String groupName, JSONObject group) throws IOException {
        if (groupName == null || groupName.trim().isEmpty()) {
            throw new IllegalArgumentException("group name is required");
        }
        HttpURLConnection conn =
                request("PUT", "/appmesh/security/groups/" + encodeURIComponent(groupName), group, null, null);
        return readJsonObject("putGroup", conn);
    }

    /** Delete a security group. Returns false when it does not exist. */
    public boolean deleteGroup(String groupName) throws IOException {
        if (groupName == null || groupName.trim().isEmpty()) {
            throw new IllegalArgumentException("group name is required");
        }
        return deleteTenantResource("deleteGroup",
                "/appmesh/security/groups/" + encodeURIComponent(groupName));
    }

    /** Export the current policy document set. */
    public JSONObject exportPolicy() throws IOException {
        HttpURLConnection conn = request("GET", "/appmesh/security/policy", null, null, null);
        return readJsonObject("exportPolicy", conn);
    }

    /** Apply declarative policy documents, optionally as a dry run. */
    public JSONObject applyPolicy(JSONArray documents, boolean dryRun) throws IOException {
        JSONObject body = new JSONObject()
                .put("documents", documents == null ? new JSONArray() : documents)
                .put("dry_run", dryRun);
        HttpURLConnection conn = request("POST", "/appmesh/security/policy/apply", body, null, null);
        return readJsonObject("applyPolicy", conn);
    }

    /** Apply declarative policy documents. */
    public JSONObject applyPolicy(JSONArray documents) throws IOException {
        return applyPolicy(documents, false);
    }

    // -------- Internal Helpers --------

    /**
     * Transport hook: return the message demuxer when the transport supports one, otherwise null.
     * Overridden by demux-capable transports (TCP/WSS).
     */
    protected MessageDemuxer demuxerOrNull() {
        return null;
    }

    /**
     * Transport hook: ensure the message demuxer is running.
     * Plain HTTP has no event demuxing, so subscribing fails fast.
     */
    protected void ensureDemuxer() throws IOException {
        throw new UnsupportedOperationException("subscribe requires TCP or WebSocket transport");
    }

    /** Ensure the response is HTTP 200, otherwise throw an exception carrying status and error body. */
    private boolean ensureOk(String action, HttpURLConnection conn) throws IOException {
        int status = conn.getResponseCode();
        if (status != HttpURLConnection.HTTP_OK) {
            throw new AppMeshHttpException(action, conn.getRequestMethod(), status, Utils.readErrorResponse(conn));
        }
        return true;
    }

    /** Like {@link #ensureOk} but maps HTTP 404 to false (not-found existence semantics for delete APIs). */
    private boolean ensureOkOrNotFound(String action, HttpURLConnection conn) throws IOException {
        int status = conn.getResponseCode();
        if (status == HttpURLConnection.HTTP_OK) {
            return true;
        }
        if (status == HttpURLConnection.HTTP_NOT_FOUND) {
            return false;
        }
        throw new AppMeshHttpException(action, conn.getRequestMethod(), status, Utils.readErrorResponse(conn));
    }

    private Map<String, String> commonHeaders() {
        TokenProvider provider = this.tokenProvider.get();
        return commonHeaders(provider == null ? null : provider.getAccessToken());
    }

    private Map<String, String> commonHeaders(String token) {
        Map<String, String> headers = new HashMap<>();
        headers.put(HTTP_USER_AGENT_HEADER_NAME, HTTP_USER_AGENT);
        if (token != null && !token.isEmpty()) {
            headers.put(AUTHORIZATION_HEADER, BEARER_PREFIX + token);
            headers.put(RequestSigner.NONCE_HEADER, UUID.randomUUID().toString());
        }
        if (this.forwardTo != null && !this.forwardTo.isEmpty()) {
            headers.put(X_TARGET_HOST_HEADER, this.forwardTo);
        }
        if (this.namespace != null && !this.namespace.isEmpty()) {
            headers.put(X_NAMESPACE_HEADER, this.namespace);
        }
        return headers;
    }

    static void mergeRequestHeaders(Map<String, String> target, Map<String, String> overrides) {
        for (Map.Entry<String, String> entry : overrides.entrySet()) {
            target.keySet().removeIf(key -> key.equalsIgnoreCase(entry.getKey()));
            target.put(entry.getKey(), entry.getValue());
        }
    }

    /**
     * Build a per-request {@code X-Target-Host} header map for the given forwarding host,
     * or null when no forwarding is requested. Explicit request headers override
     * {@link #commonHeaders()}, so this wins over the client-wide forward setting.
     * The host is sent as given: a bare host is resolved to the server's own service
     * port, since the client-side port may be a host-side mapping absent on the target.
     */
    Map<String, String> forwardHeaders(String forwardingHost) {
        if (forwardingHost == null || forwardingHost.isEmpty()) {
            return null;
        }
        Map<String, String> headers = new HashMap<>();
        headers.put(X_TARGET_HOST_HEADER, forwardingHost);
        return headers;
    }

    /** Accessor for subclasses to reuse common headers. */
    protected Map<String, String> getCommonHeaders() {
        return commonHeaders();
    }

    /** Accessor for subclasses to get the base URL. */
    protected String getBaseURL() {
        return this.baseURL;
    }

    /**
     * Accessor for subclasses to reuse the client-level SSL socket factory
     * (null when no SSL configuration was supplied or auto-detected).
     */
    protected SSLSocketFactory getSSLSocketFactory() {
        return this.sslSocketFactory;
    }

    /** Whether this client uses plaintext framed transport without TLS. */
    protected boolean isPlainTransport() {
        return this.plainTransport;
    }

    /** Apply per-instance SSL configuration to a connection (if configured). */
    protected void applySSL(HttpURLConnection connection) {
        if (connection instanceof HttpsURLConnection && sslSocketFactory != null) {
            HttpsURLConnection httpsConn = (HttpsURLConnection) connection;
            httpsConn.setSSLSocketFactory(sslSocketFactory);
            if (disableHostnameVerification) {
                httpsConn.setHostnameVerifier((hostname, session) -> true);
            }
        }
    }

    protected String encodeURIComponent(String value) {
        if (value == null) {
            return null;
        }
        try {
            String encoded = URLEncoder.encode(value, StandardCharsets.UTF_8.name());
            return encoded.replace("+", "%20")
                    .replace("%21", "!")
                    .replace("%27", "'")
                    .replace("%28", "(")
                    .replace("%29", ")")
                    .replace("%7E", "~")
                    .replace("%2A", "*");
        } catch (UnsupportedEncodingException e) {
            throw new RuntimeException("UTF-8 encoding not supported", e);
        }
    }

    /**
     * Core HTTP request helper. Builds URL, attaches headers and body, applies SSL
     * and timeout settings, and returns the {@link HttpURLConnection}.
     *
     * <p>When the attached {@link TokenProvider} can refresh and the request body is
     * replayable (null, {@link String}, {@code byte[]}, or {@link JSONObject}), a single
     * HTTP 401 triggers one {@link TokenProvider#refreshAccessToken(String)} and one retry
     * with the new token — for a signed request only when the 401 carries an
     * {@code invalid_token} challenge. A second 401 throws an {@link IOException}.
     */
    public HttpURLConnection request(String method, String path, Object body, Map<String, String> headers,
            Map<String, String> params) throws IOException {
        TokenProvider provider = callerManagesAuth(headers) ? null : this.tokenProvider.get();
        String sentToken = provider == null ? null : provider.getAccessToken();

        HttpURLConnection connection = openRequest(method, path, body, headers, params, sentToken);
        if (provider == null || !provider.canRefresh() || !isReplayable(body)
                || connection.getResponseCode() != HttpURLConnection.HTTP_UNAUTHORIZED
                || !shouldRetryUnauthorized(isRequestSignatureEnabled(), connection)) {
            return connection;
        }

        String newToken = provider.refreshAccessToken(sentToken);
        if (newToken != null && newToken.trim().isEmpty()) {
            connection.disconnect();
            throw new IOException("TokenProvider returned an invalid access token");
        }
        connection.disconnect();
        connection = openRequest(method, path, body, headers, params, newToken);
        if (connection.getResponseCode() == HttpURLConnection.HTTP_UNAUTHORIZED) {
            throw new AppMeshHttpException("Token refresh", method, HttpURLConnection.HTTP_UNAUTHORIZED,
                    Utils.readErrorResponse(connection), "TokenProvider failed to replace a rejected access token");
        }
        return connection;
    }

    /** Whether the caller supplied its own Authorization header, disabling provider-managed auth. */
    protected static boolean callerManagesAuth(Map<String, String> headers) {
        if (headers == null) {
            return false;
        }
        for (String key : headers.keySet()) {
            if (key != null && AUTHORIZATION_HEADER.equalsIgnoreCase(key)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Whether a 401 justifies spending the provider's single-use refresh: an unsigned
     * request's 401 is a bearer problem, but a signed request rejected without an
     * {@code invalid_token} WWW-Authenticate challenge is a signature failure —
     * refreshing there burns the session without fixing the request.
     */
    protected static boolean shouldRetryUnauthorized(boolean signed, HttpURLConnection connection) {
        if (!signed) {
            return true;
        }
        String challenge = connection.getHeaderField("WWW-Authenticate");
        return challenge != null && challenge.contains("invalid_token");
    }

    /** Streaming bodies cannot be assumed replayable after a 401 response. */
    private static boolean isReplayable(Object body) {
        return body == null || body instanceof String || body instanceof byte[] || body instanceof JSONObject;
    }

    /** Open and send one HTTP request attempt with the given bearer token (null for none). */
    private HttpURLConnection openRequest(String method, String path, Object body, Map<String, String> headers,
            Map<String, String> params, String token) throws IOException {
        StringBuilder urlBuilder = new StringBuilder(directRequestBaseURL()).append(path);

        String encodedQuery = encodeQuery(params);
        if (encodedQuery != null) {
            urlBuilder.append('?').append(encodedQuery);
        }

        URL url = Utils.toUrl(urlBuilder.toString());
        HttpURLConnection connection = (HttpURLConnection) url.openConnection();
        connection.setRequestMethod(method.toUpperCase());
        connection.setConnectTimeout(connectTimeoutMs);
        connection.setReadTimeout(readTimeoutMs);

        applySSL(connection);

        Map<String, String> allHeaders = new HashMap<>(commonHeaders(token));
        if (headers != null) {
            allHeaders.putAll(headers);
        }
        if (allHeaders.keySet().stream().noneMatch(k -> k.equalsIgnoreCase(RequestSigner.NONCE_HEADER))) {
            allHeaders.put(RequestSigner.NONCE_HEADER, UUID.randomUUID().toString());
        }

        byte[] bodyBytes = null;
        if ("POST".equalsIgnoreCase(method) || "PUT".equalsIgnoreCase(method) || "PATCH".equalsIgnoreCase(method)) {
            if (body instanceof byte[]) {
                bodyBytes = (byte[]) body;
                if (!allHeaders.containsKey(CONTENT_TYPE_HEADER)) {
                    connection.setRequestProperty(CONTENT_TYPE_HEADER, "application/octet-stream");
                }
            } else if (body != null) {
                String bodyString;
                if (body instanceof JSONObject) {
                    bodyString = body.toString();
                    connection.setRequestProperty(CONTENT_TYPE_HEADER, JSON_CONTENT_TYPE);
                    connection.setRequestProperty(ACCEPT_HEADER, JSON_CONTENT_TYPE);
                } else if (body instanceof String) {
                    bodyString = (String) body;
                    if (!allHeaders.containsKey(CONTENT_TYPE_HEADER)) {
                        connection.setRequestProperty(CONTENT_TYPE_HEADER, "text/plain; charset=utf-8");
                    }
                } else {
                    bodyString = body.toString();
                }
                bodyBytes = bodyString.getBytes(StandardCharsets.UTF_8);
            }
        }

        RequestSigner signer = this.requestSigner;
        if (signer != null) {
            signer.attach(allHeaders, method.toUpperCase(), url.getPath(),
                    encodedQuery == null ? "" : RequestSigner.canonicalQueryFromEncoded(encodedQuery), bodyBytes);
        }

        allHeaders.forEach(connection::setRequestProperty);
        // A reused stale connection makes the JDK silently resend the request with identical
        // headers (same X-Nonce -> daemon 409 replay); sun.net.http.retryPost is frozen at class init.
        connection.setRequestProperty("Connection", "close");

        if (bodyBytes != null) {
            connection.setDoOutput(true);
            try (OutputStream os = connection.getOutputStream()) {
                os.write(bodyBytes);
                os.flush();
            }
        }

        return connection;
    }

    /** URL-encode a query map into wire form ({@code k=v&k2=v2}), or null when empty. */
    private static String encodeQuery(Map<String, ?> params) {
        if (params == null || params.isEmpty()) {
            return null;
        }
        StringBuilder queryBuilder = new StringBuilder();
        for (Map.Entry<String, ?> e : params.entrySet()) {
            if (e.getValue() == null) {
                continue;
            }
            String value = String.valueOf(e.getValue());
            try {
                queryBuilder.append(URLEncoder.encode(e.getKey(), StandardCharsets.UTF_8.name()))
                        .append('=')
                        .append(URLEncoder.encode(value, StandardCharsets.UTF_8.name()))
                        .append('&');
            } catch (UnsupportedEncodingException ex) {
                throw new RuntimeException("Error encoding URL parameters", ex);
            }
        }
        if (queryBuilder.length() == 0) {
            return null;
        }
        queryBuilder.setLength(queryBuilder.length() - 1);
        return queryBuilder.toString();
    }
}
