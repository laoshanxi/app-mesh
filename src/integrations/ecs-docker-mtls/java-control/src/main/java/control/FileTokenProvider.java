package control;

import appmesh.TokenProvider;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;

/** Reads a pre-issued bearer token from a file and reloads it on 401 or replacement. */
final class FileTokenProvider implements TokenProvider {
    private final String tokenFile;

    FileTokenProvider(String tokenFile) {
        this.tokenFile = tokenFile;
    }

    @Override
    public String getAccessToken() {
        try {
            return readToken();
        } catch (IOException e) {
            throw new IllegalStateException("Cannot read token file: " + e.getMessage(), e);
        }
    }

    @Override
    public boolean canRefresh() {
        return true;
    }

    @Override
    public String refreshAccessToken(String rejectedToken) throws IOException {
        return readToken();
    }

    private String readToken() throws IOException {
        String token = new String(Files.readAllBytes(Paths.get(tokenFile)), StandardCharsets.UTF_8).trim();
        if (token.isEmpty()) {
            throw new IOException("token file is empty: " + tokenFile);
        }
        return token;
    }
}
