package control;

import appmesh.TokenProvider;
import appmesh.Utils;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLContext;
import org.json.JSONObject;

/**
 * Exchanges the packaged machine client credential with the OIDC
 * client_credentials grant over mTLS and re-mints the short-lived token
 * before expiry or after a 401. The credential file is re-read on every grant.
 */
final class ClientCredentialsTokenProvider implements TokenProvider {
    private static final long MIN_MARGIN_MS = 30_000L;

    private final String tokenUrl;
    private final String clientId;
    private final String secretFile;
    private final SSLContext sslContext;

    private String accessToken;
    private long expiresAtMs;
    private long refreshMarginMs = MIN_MARGIN_MS;

    ClientCredentialsTokenProvider(String tokenUrl, String clientId, String secretFile, SSLContext sslContext) {
        if (tokenUrl == null || !tokenUrl.startsWith("https://")) {
            throw new IllegalArgumentException("token URL must use https: " + tokenUrl);
        }
        this.tokenUrl = tokenUrl;
        this.clientId = clientId;
        this.secretFile = secretFile;
        this.sslContext = sslContext;
    }

    @Override
    public synchronized String getAccessToken() {
        if (accessToken == null || System.currentTimeMillis() >= expiresAtMs - refreshMarginMs) {
            try {
                return fetchLocked();
            } catch (IOException e) {
                if (accessToken == null) {
                    throw new IllegalStateException("Token request failed: " + e.getMessage(), e);
                }
            }
        }
        return accessToken;
    }

    @Override
    public synchronized boolean canRefresh() {
        return true;
    }

    @Override
    public synchronized String refreshAccessToken(String rejectedToken) throws IOException {
        if (rejectedToken != null && accessToken != null && !accessToken.equals(rejectedToken)) {
            return accessToken;
        }
        return fetchLocked();
    }

    @Override
    public synchronized void clear() {
        accessToken = null;
        expiresAtMs = 0;
    }

    private String fetchLocked() throws IOException {
        String secret = new String(Files.readAllBytes(Paths.get(secretFile)), StandardCharsets.UTF_8).trim();
        for (String line : secret.split("\\r?\\n")) {
            if (line.startsWith("secret=")) {
                secret = line.substring("secret=".length()).trim();
                break;
            }
        }
        if (secret.isEmpty()) {
            throw new IOException("empty client secret");
        }
        String form = "grant_type=client_credentials"
                + "&client_id=" + URLEncoder.encode(clientId, StandardCharsets.UTF_8.name())
                + "&client_secret=" + URLEncoder.encode(secret, StandardCharsets.UTF_8.name())
                + "&scope=" + URLEncoder.encode("audience:server:client_id:appmesh-api", StandardCharsets.UTF_8.name());

        HttpURLConnection conn = (HttpURLConnection) new URL(tokenUrl).openConnection();
        if (!(conn instanceof HttpsURLConnection)) {
            throw new IOException("token URL must use HTTPS");
        }
        ((HttpsURLConnection) conn).setSSLSocketFactory(sslContext.getSocketFactory());
        conn.setRequestMethod("POST");
        conn.setConnectTimeout(10_000);
        conn.setReadTimeout(15_000);
        conn.setDoOutput(true);
        conn.setRequestProperty("Content-Type", "application/x-www-form-urlencoded");
        conn.setRequestProperty("Accept", "application/json");
        byte[] body = form.getBytes(StandardCharsets.UTF_8);
        conn.setFixedLengthStreamingMode(body.length);
        try (OutputStream os = conn.getOutputStream()) {
            os.write(body);
        }
        int status = conn.getResponseCode();
        String response = readBody(status >= 200 && status < 300 ? conn.getInputStream() : conn.getErrorStream());
        if (status != 200) {
            throw new IOException("token endpoint returned HTTP " + status + ": " + truncate(response));
        }
        JSONObject json = new JSONObject(response);
        String token = json.optString("access_token", "");
        if (token.isEmpty()) {
            throw new IOException("token response has no access_token");
        }
        long expiresIn = json.optLong("expires_in", 0);
        accessToken = token;
        if (expiresIn > 0) {
            expiresAtMs = System.currentTimeMillis() + expiresIn * 1000L;
            refreshMarginMs = Math.max(MIN_MARGIN_MS, expiresIn * 100L);
        } else {
            expiresAtMs = System.currentTimeMillis();
            refreshMarginMs = MIN_MARGIN_MS;
        }
        return accessToken;
    }

    private static String readBody(InputStream input) throws IOException {
        if (input == null) {
            return "";
        }
        try (InputStream in = input; ByteArrayOutputStream out = new ByteArrayOutputStream()) {
            byte[] buffer = new byte[4096];
            int read;
            while ((read = in.read(buffer)) >= 0) {
                out.write(buffer, 0, read);
            }
            return new String(out.toByteArray(), StandardCharsets.UTF_8);
        }
    }

    private static String truncate(String text) {
        return text.length() <= 300 ? text : text.substring(0, 300) + "...";
    }
}
