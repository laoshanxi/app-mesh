package control;

import appmesh.AppMeshClient;
import appmesh.AppMeshHttpException;
import appmesh.TokenProvider;
import appmesh.Utils;
import java.io.ByteArrayOutputStream;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.TreeSet;
import javax.net.ssl.SSLContext;
import org.apache.commons.lang3.tuple.Pair;
import org.json.JSONArray;
import org.json.JSONObject;

/** Java control plane for Docker containers and images on mTLS-protected App Mesh nodes. */
public final class AppControl {
    private static final String IMAGES = "/appmesh/docker/images";

    private static final class Node {
        final String name;
        final String url;
        final String clientId;
        final String secretFile;
        final String tokenFile;

        Node(String name, String url, String clientId, String secretFile, String tokenFile) {
            this.name = name;
            this.url = url;
            this.clientId = clientId;
            this.secretFile = secretFile;
            this.tokenFile = tokenFile;
        }
    }

    private static final class Response {
        final int status;
        final String body;
        final Map<String, String> headers;

        Response(int status, String body, Map<String, String> headers) {
            this.status = status;
            this.body = body;
            this.headers = headers;
        }

        boolean ok() {
            return status >= 200 && status < 300;
        }
    }

    private AppControl() {}

    public static void main(String[] args) {
        try {
            System.exit(run(args));
        } catch (Exception e) {
            System.err.println("ERROR: " + e.getMessage());
            System.exit(1);
        }
    }

    private static int run(String[] args) throws Exception {
        String configPath = null;
        String onlyNode = null;
        List<String> positional = new ArrayList<>();
        for (int i = 0; i < args.length; i++) {
            if ("--config".equals(args[i])) {
                if (i + 1 >= args.length) {
                    throw new IllegalArgumentException("missing value for --config");
                }
                configPath = args[++i];
            } else if ("--node".equals(args[i])) {
                if (i + 1 >= args.length) {
                    throw new IllegalArgumentException("missing value for --node");
                }
                onlyNode = args[++i];
            } else {
                positional.add(args[i]);
            }
        }
        if (configPath == null || positional.isEmpty()) {
            usage();
            return 2;
        }
        Properties props = new Properties();
        try (InputStream in = new FileInputStream(configPath)) {
            props.load(in);
        }
        String ca = required(props, "tls.ca");
        String cert = required(props, "tls.cert");
        String key = required(props, "tls.key");

        TreeSet<String> nodeNames = new TreeSet<>();
        for (String property : props.stringPropertyNames()) {
            if (property.startsWith("node.") && property.endsWith(".url")) {
                nodeNames.add(property.substring("node.".length(), property.length() - ".url".length()));
            }
        }
        if (nodeNames.isEmpty()) {
            throw new IllegalArgumentException("no node.<name>.url entries in config");
        }
        List<Node> nodes = new ArrayList<>();
        for (String name : nodeNames) {
            nodes.add(new Node(name, props.getProperty("node." + name + ".url"),
                    props.getProperty("node." + name + ".client_id"),
                    props.getProperty("node." + name + ".secret_file"),
                    props.getProperty("node." + name + ".token_file")));
        }

        SSLContext ssl = Utils.createSSLContext(ca, cert, key, false);
        String action = positional.get(0);
        String[] rest = positional.subList(1, positional.size()).toArray(new String[0]);
        int readTimeoutMs = Integer.parseInt(props.getProperty("http.read_timeout_ms", "3700000"));
        if (onlyNode != null) {
            final String selected = onlyNode;
            boolean known = false;
            for (Node node : nodes) {
                known |= node.name.equals(selected);
            }
            if (!known) {
                throw new IllegalArgumentException("unknown node: " + selected);
            }
            nodes.removeIf(node -> !node.name.equals(selected));
        }

        boolean failed = false;
        for (Node node : nodes) {
            AppMeshClient client = null;
            try {
                System.out.println("== " + node.name + " (" + node.url + ") ==");
                TokenProvider provider = tokenProvider(node, ssl);
                client = new AppMeshClient.Builder()
                        .baseURL(node.url)
                        .caCert(ca)
                        .clientCert(cert, key)
                        .tokenProvider(provider)
                        .connectTimeoutMs(10_000)
                        .readTimeoutMs(readTimeoutMs)
                        .build();
                execute(client, action, rest);
            } catch (Exception e) {
                failed = true;
                System.err.println("[" + node.name + "] " + e.getMessage());
            } finally {
                if (client != null) {
                    client.close();
                }
            }
        }
        return failed ? 1 : 0;
    }

    private static TokenProvider tokenProvider(Node node, SSLContext ssl) {
        if (node.tokenFile != null && !node.tokenFile.isEmpty()) {
            return new FileTokenProvider(node.tokenFile);
        }
        if (node.clientId == null || node.clientId.trim().isEmpty()) {
            throw new IllegalArgumentException(
                    "missing config property: node." + node.name + ".client_id (or token_file)");
        }
        if (node.secretFile == null || node.secretFile.trim().isEmpty()) {
            throw new IllegalArgumentException("missing config property: node." + node.name + ".secret_file");
        }
        String tokenUrl = node.url.replaceAll("/+$", "") + "/auth/token";
        return new ClientCredentialsTokenProvider(tokenUrl, node.clientId.trim(), node.secretFile.trim(), ssl);
    }

    private static void hostResources(AppMeshClient client) throws Exception {
        JSONObject res = client.getHostResources();
        long total = res.optLong("mem_total_bytes", 0);
        long available = res.optLong("mem_available_bytes", 0);
        long current = res.optLong("mem_current_bytes", 0);
        double usedPct = total > 0 ? 100.0 * (total - available) / total : 0.0;
        long cores = res.optLong("cpu_effective_processors", res.optLong("cpu_cores", 0));
        JSONObject load = res.optJSONObject("load");
        double l1 = load == null ? 0.0 : load.optDouble("1min", 0.0);
        double l5 = load == null ? 0.0 : load.optDouble("5min", 0.0);
        double l15 = load == null ? 0.0 : load.optDouble("15min", 0.0);
        double loadPerCore = cores > 0 ? l1 / cores : 0.0;
        System.out.printf(java.util.Locale.ROOT,
                "host=%s cpu_cores=%d effective_cpus=%d load_1m=%.2f load_5m=%.2f load_15m=%.2f load_1m_per_cpu=%.2f "
                        + "mem_total_mb=%d mem_available_mb=%d mem_current_mb=%d mem_used_pct=%.1f%n",
                res.optString("host_name", "?"), res.optLong("cpu_cores", 0), cores, l1, l5, l15, loadPerCore,
                total / (1024 * 1024), available / (1024 * 1024), current / (1024 * 1024), usedPct);
    }

    private static void execute(AppMeshClient client, String action, String[] args) throws Exception {
        switch (action) {
            case "permissions":
                System.out.println(client.getCurrentPrincipal().toString(2));
                break;
            case "resources":
                hostResources(client);
                break;
            case "list": {
                requireExactArgs(args, 0, "list");
                JSONArray apps = client.listApps();
                int shown = 0;
                for (int i = 0; i < apps.length(); i++) {
                    JSONObject app = apps.getJSONObject(i);
                    String image = app.optString("docker_image", "");
                    if (image.isEmpty()) {
                        continue;
                    }
                    shown++;
                    System.out.println(app.optString("name") + "\timage=" + image
                            + "\tenabled=" + app.opt("enabled") + "\thealth=" + app.opt("health")
                            + "\tcontainer=" + app.optString("container_id", "")
                            + "\tstarts=" + app.opt("starts"));
                }
                if (shown == 0) {
                    System.out.println("(no containers)");
                }
                break;
            }
            case "status":
                requireExactArgs(args, 1, "status <app>");
                System.out.println(client.getApp(args[0]).toString(2));
                break;
            case "health":
                requireExactArgs(args, 1, "health <app>");
                if (!client.checkAppHealth(args[0])) {
                    throw new IOException("unhealthy: application " + args[0]);
                }
                System.out.println("healthy");
                break;
            case "register":
                register(client, args, false);
                break;
            case "update":
                register(client, args, true);
                break;
            case "start":
                requireExactArgs(args, 1, "start <app>");
                client.enableApp(args[0]);
                System.out.println("started " + args[0]);
                break;
            case "stop":
                requireExactArgs(args, 1, "stop <app>");
                client.disableApp(args[0]);
                System.out.println("stopped " + args[0]);
                break;
            case "restart":
                requireExactArgs(args, 1, "restart <app>");
                client.disableApp(args[0]);
                client.enableApp(args[0]);
                System.out.println("restarted " + args[0]);
                break;
            case "delete":
                requireExactArgs(args, 1, "delete <app>");
                if (!client.deleteApp(args[0])) {
                    throw new IOException("application not found: " + args[0]);
                }
                System.out.println("deleted " + args[0]);
                break;
            case "logs":
                logs(client, args);
                break;
            case "run":
                runOnce(client, args);
                break;
            case "images":
                images(client);
                break;
            case "image-inspect":
                requireExactArgs(args, 1, "image-inspect <ref>");
                System.out.println(okJson(client, "GET", IMAGES + "/inspect", null, mapOf("ref", args[0])).toString(2));
                break;
            case "image-pull":
                imagePull(client, args);
                break;
            case "image-remove":
                imageRemove(client, args);
                break;
            default:
                usage();
                throw new IllegalArgumentException("unknown action: " + action);
        }
    }

    private static void register(AppMeshClient client, String[] args, boolean update) throws Exception {
        if (args.length < 3) {
            throw new IllegalArgumentException((update ? "update" : "register") + " <app> <image> <command> [options]");
        }
        JSONObject app = new JSONObject();
        app.put("name", args[0]);
        app.put("docker_image", args[1]);
        app.put("command", args[2]);
        JSONArray ports = new JSONArray();
        JSONArray volumes = new JSONArray();
        JSONObject env = new JSONObject();
        JSONObject secretEnv = new JSONObject();
        JSONObject metadata = new JSONObject();
        JSONObject hostConfig = new JSONObject();
        String network = null;
        String healthCmd = null;
        String description = null;
        boolean noStart = false;
        boolean keepalive = false;
        for (int i = 3; i < args.length; i++) {
            switch (args[i]) {
                case "--port":
                    ports.put(requireValue(args, ++i, "--port"));
                    break;
                case "--volume":
                    volumes.put(requireValue(args, ++i, "--volume"));
                    break;
                case "--network":
                    network = requireValue(args, ++i, "--network");
                    break;
                case "--env":
                    putKeyValue(env, requireValue(args, ++i, "--env"), "--env");
                    break;
                case "--secret-env":
                    putKeyValue(secretEnv, requireValue(args, ++i, "--secret-env"), "--secret-env");
                    break;
                case "--registry-server":
                    secretEnv.put("APP_DOCKER_REGISTRY_SERVER", requireValue(args, ++i, "--registry-server"));
                    break;
                case "--registry-user":
                    secretEnv.put("APP_DOCKER_REGISTRY_USER", requireValue(args, ++i, "--registry-user"));
                    break;
                case "--registry-password-file":
                    secretEnv.put("APP_DOCKER_REGISTRY_PASSWORD",
                            readSecretFile(requireValue(args, ++i, "--registry-password-file")));
                    break;
                case "--health-cmd":
                    healthCmd = requireValue(args, ++i, "--health-cmd");
                    break;
                case "--description":
                    description = requireValue(args, ++i, "--description");
                    break;
                case "--memory-mb":
                    hostConfig.put("Memory",
                            parsePositiveLong(requireValue(args, ++i, "--memory-mb"), "--memory-mb") * 1024L * 1024L);
                    break;
                case "--cpus":
                    hostConfig.put("NanoCpus",
                            Math.round(parsePositiveDouble(requireValue(args, ++i, "--cpus"), "--cpus") * 1_000_000_000d));
                    break;
                case "--no-start":
                    noStart = true;
                    break;
                case "--restart":
                case "--keepalive":
                    String policy = "--restart".equals(args[i]) ? requireValue(args, ++i, "--restart") : "always";
                    if ("always".equalsIgnoreCase(policy)) {
                        keepalive = true;
                    } else if (!"no".equalsIgnoreCase(policy)) {
                        throw new IllegalArgumentException("--restart accepts always or no");
                    }
                    break;
                default:
                    throw new IllegalArgumentException("unknown register option: " + args[i]);
            }
        }
        if (!ports.isEmpty()) {
            app.put("docker_ports", ports);
        }
        if (!volumes.isEmpty()) {
            app.put("docker_volumes", volumes);
        }
        if (network != null) {
            app.put("docker_network", network);
        }
        if (!env.isEmpty()) {
            app.put("env", env);
        }
        boolean anyRegistry = false;
        boolean allRegistry = true;
        for (String key : new String[] {"APP_DOCKER_REGISTRY_SERVER", "APP_DOCKER_REGISTRY_USER",
                "APP_DOCKER_REGISTRY_PASSWORD"}) {
            if (secretEnv.optString(key, "").isEmpty()) {
                allRegistry = false;
            } else {
                anyRegistry = true;
            }
        }
        if (anyRegistry && !allRegistry) {
            throw new IllegalArgumentException(
                    "--registry-server, --registry-user, and --registry-password-file must be given together");
        }
        if (!secretEnv.isEmpty()) {
            app.put("secret_env", secretEnv);
        }
        if (healthCmd != null) {
            app.put("health_check_cmd", healthCmd);
        }
        if (description != null) {
            app.put("description", description);
        }
        if (noStart) {
            app.put("enabled", false);
        }
        if (keepalive) {
            JSONObject behavior = new JSONObject();
            behavior.put("exit", "keepalive");
            app.put("behavior", behavior);
        }
        if (!hostConfig.isEmpty()) {
            metadata.put("HostConfig", hostConfig);
            app.put("metadata", metadata);
        }
        if (update) {
            try {
                client.getApp(args[0]);
            } catch (AppMeshHttpException e) {
                if (e.getStatusCode() == 404) {
                    throw new IOException("application not found: " + args[0], e);
                }
                throw e;
            }
        }
        JSONObject result = client.registerApp(args[0], app);
        System.out.println("registered " + args[0] + ": " + result.toString());
    }

    private static void putKeyValue(JSONObject target, String entry, String option) {
        int index = entry.indexOf('=');
        if (index <= 0) {
            throw new IllegalArgumentException(option + " expects KEY=VALUE: " + entry);
        }
        target.put(entry.substring(0, index), entry.substring(index + 1));
    }

    private static void logs(AppMeshClient client, String[] args) throws Exception {
        if (args.length < 1) {
            throw new IllegalArgumentException("logs <app> [--follow [seconds]]");
        }
        String appName = args[0];
        if (args.length == 1) {
            AppMeshClient.AppOutput output = client.getAppOutput(appName, 0, 0, 4 * 1024 * 1024, "", 0);
            if (!output.isSuccess()) {
                throw new IOException("output query failed: " + output.getOutput());
            }
            System.out.print(output.getOutput());
            return;
        }
        if (!"--follow".equals(args[1])) {
            throw new IllegalArgumentException("unknown logs option: " + args[1]);
        }
        if (args.length > 3) {
            throw new IllegalArgumentException("usage: logs <app> [--follow [seconds]]");
        }
        int timeout = args.length == 3 ? parsePositiveInt(args[2], "--follow") : 30;
        try (appmesh.SseStream stream = client.followOutput(appName, 0, "", true, timeout)) {
            String chunk;
            while ((chunk = stream.nextChunk()) != null) {
                System.out.print(chunk);
                System.out.flush();
            }
        } catch (java.net.SocketTimeoutException e) {
        }
    }

    private static void runOnce(AppMeshClient client, String[] args) throws Exception {
        if (args.length < 2) {
            throw new IllegalArgumentException("run <image> <command> [--timeout seconds]");
        }
        int timeout = 120;
        for (int i = 2; i < args.length; i++) {
            if (!"--timeout".equals(args[i])) {
                throw new IllegalArgumentException("unknown run option: " + args[i]);
            }
            timeout = parsePositiveInt(requireValue(args, ++i, "--timeout"), "--timeout");
        }
        JSONObject app = new JSONObject();
        app.put("docker_image", args[0]);
        app.put("command", args[1]);
        try {
            Pair<Integer, String> result = client.runApp(app, timeout);
            System.out.println("exit=" + result.getKey());
            System.out.print(result.getValue());
        } catch (AppMeshHttpException e) {
            throw new IOException("run rejected: HTTP " + e.getStatusCode() + " " + e.getResponseBody(), e);
        }
    }

    private static void images(AppMeshClient client) throws Exception {
        JSONArray images = new JSONArray(okText(http(client, "GET", IMAGES, null, null)));
        if (images.isEmpty()) {
            System.out.println("(no images)");
        }
        for (int i = 0; i < images.length(); i++) {
            JSONObject image = images.getJSONObject(i);
            System.out.println(image.optString("id") + "\t" + image.opt("repoTags")
                    + "\tsize=" + image.optLong("size") + "\tcreated=" + image.optLong("created"));
        }
    }

    private static void imagePull(AppMeshClient client, String[] args) throws Exception {
        if (args.length < 1) {
            throw new IllegalArgumentException("image-pull <ref> [--registry server --username user "
                    + "--password-file path|--password-env VAR] [--timeout seconds]");
        }
        JSONObject body = new JSONObject();
        body.put("image", args[0]);
        String server = "";
        String username = "";
        String password = "";
        int timeout = 300;
        for (int i = 1; i < args.length; i++) {
            switch (args[i]) {
                case "--registry":
                    server = requireValue(args, ++i, "--registry");
                    break;
                case "--username":
                    username = requireValue(args, ++i, "--username");
                    break;
                case "--password-file":
                    password = readSecretFile(requireValue(args, ++i, "--password-file"));
                    break;
                case "--password-env":
                    String variable = requireValue(args, ++i, "--password-env");
                    String value = System.getenv(variable);
                    if (value == null || value.isEmpty()) {
                        throw new IllegalArgumentException("environment variable is empty: " + variable);
                    }
                    password = value;
                    break;
                case "--timeout":
                    timeout = parsePositiveInt(requireValue(args, ++i, "--timeout"), "--timeout");
                    break;
                default:
                    throw new IllegalArgumentException("unknown image-pull option: " + args[i]);
            }
        }
        if (!server.isEmpty() || !username.isEmpty() || !password.isEmpty()) {
            if (server.isEmpty() || username.isEmpty() || password.isEmpty()) {
                throw new IllegalArgumentException(
                        "--registry, --username, and a password source must be given together");
            }
            JSONObject registry = new JSONObject();
            registry.put("server", server);
            registry.put("username", username);
            registry.put("password", password);
            body.put("registry", registry);
        }
        body.put("timeout_seconds", timeout);
        JSONObject result = okJson(client, "POST", IMAGES + "/pull", body, null);
        System.out.println("pulled " + args[0] + ": " + result.toString());
    }

    private static void imageRemove(AppMeshClient client, String[] args) throws Exception {
        if (args.length < 1 || args.length > 2 || (args.length == 2 && !"--force".equals(args[1]))) {
            throw new IllegalArgumentException("image-remove <ref> [--force]");
        }
        Map<String, String> query = mapOf("ref", args[0]);
        if (args.length == 2) {
            query.put("force", "true");
        }
        JSONObject result = okJson(client, "DELETE", IMAGES, null, query);
        System.out.println("removed " + args[0] + ": " + result.toString());
    }

    private static Map<String, String> mapOf(String key, String value) {
        Map<String, String> map = new HashMap<>();
        map.put(key, value);
        return map;
    }

    private static String readSecretFile(String path) throws IOException {
        final String value;
        try {
            value = new String(Files.readAllBytes(Paths.get(path)), StandardCharsets.UTF_8).trim();
        } catch (IOException e) {
            String detail = e.getMessage();
            String message = "cannot read secret file " + path;
            if (detail != null && !detail.isEmpty() && !detail.equals(path)) {
                message += ": " + detail;
            }
            throw new IOException(message, e);
        }
        if (value.isEmpty()) {
            throw new IOException("secret file is empty: " + path);
        }
        return value;
    }

    private static Response http(AppMeshClient client, String method, String path, Object body,
            Map<String, String> params) throws IOException {
        HttpURLConnection conn = client.request(method, path, body, null, params);
        int status = conn.getResponseCode();
        byte[] bytes = readBody(status >= 200 && status < 300 ? conn.getInputStream() : conn.getErrorStream());
        Map<String, String> headers = new HashMap<>();
        for (Map.Entry<String, List<String>> entry : conn.getHeaderFields().entrySet()) {
            if (entry.getKey() != null && entry.getValue() != null && !entry.getValue().isEmpty()) {
                headers.put(entry.getKey().toLowerCase(), entry.getValue().get(0));
            }
        }
        return new Response(status, new String(bytes, StandardCharsets.UTF_8), headers);
    }

    private static String okText(Response response) throws IOException {
        if (!response.ok()) {
            throw new IOException("HTTP " + response.status + ": " + response.body);
        }
        return response.body;
    }

    private static JSONObject okJson(AppMeshClient client, String method, String path, Object body,
            Map<String, String> params) throws IOException {
        return new JSONObject(okText(http(client, method, path, body, params)));
    }

    private static byte[] readBody(InputStream input) throws IOException {
        if (input == null) {
            return new byte[0];
        }
        try (InputStream in = input; ByteArrayOutputStream out = new ByteArrayOutputStream()) {
            byte[] buffer = new byte[4096];
            int read;
            while ((read = in.read(buffer)) >= 0) {
                out.write(buffer, 0, read);
            }
            return out.toByteArray();
        }
    }

    private static String requireValue(String[] args, int index, String option) {
        if (index >= args.length) {
            throw new IllegalArgumentException("missing value for " + option);
        }
        return args[index];
    }

    private static int parsePositiveInt(String value, String option) {
        final int parsed;
        try {
            parsed = Integer.parseInt(value);
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException(option + " expects a positive integer: " + value);
        }
        if (parsed <= 0) {
            throw new IllegalArgumentException(option + " must be greater than 0: " + value);
        }
        return parsed;
    }

    private static long parsePositiveLong(String value, String option) {
        final long parsed;
        try {
            parsed = Long.parseLong(value);
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException(option + " expects a positive integer: " + value);
        }
        if (parsed <= 0) {
            throw new IllegalArgumentException(option + " must be greater than 0: " + value);
        }
        return parsed;
    }

    private static double parsePositiveDouble(String value, String option) {
        final double parsed;
        try {
            parsed = Double.parseDouble(value);
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException(option + " expects a positive number: " + value);
        }
        if (!Double.isFinite(parsed) || parsed <= 0) {
            throw new IllegalArgumentException(option + " must be greater than 0: " + value);
        }
        return parsed;
    }

    private static void requireExactArgs(String[] args, int count, String message) {
        if (args.length != count) {
            throw new IllegalArgumentException("usage: " + message);
        }
    }

    private static String required(Properties props, String key) {
        String value = props.getProperty(key);
        if (value == null || value.trim().isEmpty()) {
            throw new IllegalArgumentException("missing config property: " + key);
        }
        return value.trim();
    }

    private static void usage() {
        System.err.println("usage: AppControl --config control.properties [--node <name>] "
                + "{permissions|resources|list|status <app>|health <app>|register <app> <image> <command> [options]"
                + "|start <app>|stop <app>|restart <app>|delete <app>|logs <app> [--follow [seconds]]"
                + "|run <image> <command> [--timeout seconds]"
                + "|images|image-inspect <ref>|image-pull <ref> [options]|image-remove <ref> [--force]}");
        System.err.println("register options: --port P --volume V --network N --env KEY=VALUE --secret-env KEY=VALUE"
                + " --health-cmd CMD --description TEXT --memory-mb MB --cpus N --restart always|no --no-start"
                + " --registry-server S --registry-user U --registry-password-file F");
    }
}
