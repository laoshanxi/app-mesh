package appmesh;

import java.io.IOException;

/**
 * Thrown when App Mesh rejects an HTTP request with an error status.
 *
 * <p>Carries the HTTP status code, request method, operation name, and response body,
 * so a caller can react to 401/403/404 without parsing the message. Extends
 * {@link IOException} so existing catch blocks keep working.
 */
public class AppMeshHttpException extends IOException {
    private static final long serialVersionUID = 1L;

    private final String action;
    private final String method;
    private final int statusCode;
    private final String responseBody;

    /** Create an exception with the status, request method, operation, and response body. */
    public AppMeshHttpException(String action, String method, int statusCode, String responseBody) {
        this(action, method, statusCode, responseBody, null);
    }

    /** Create an exception with an extra detail appended to the message. */
    public AppMeshHttpException(String action, String method, int statusCode, String responseBody, String detail) {
        super(buildMessage(action, statusCode, responseBody, detail));
        this.action = action;
        this.method = method;
        this.statusCode = statusCode;
        this.responseBody = responseBody == null ? "" : responseBody;
    }

    /** HTTP status code of the failed response. */
    public int getStatusCode() {
        return statusCode;
    }

    /** HTTP method of the failed request. */
    public String getMethod() {
        return method;
    }

    /** Operation that failed, for example {@code enableApp} or {@code GET /appmesh/apps/x}. */
    public String getAction() {
        return action;
    }

    /** Response body, or an empty string when the server sent none. */
    public String getResponseBody() {
        return responseBody;
    }

    private static String buildMessage(String action, int statusCode, String responseBody, String detail) {
        StringBuilder message = new StringBuilder(action == null || action.isEmpty() ? "HTTP request" : action);
        message.append(" failed with status ").append(statusCode);
        if (responseBody != null && !responseBody.isEmpty()) {
            message.append(": ").append(responseBody);
        }
        if (detail != null && !detail.isEmpty()) {
            message.append("; ").append(detail);
        }
        return message.toString();
    }
}
