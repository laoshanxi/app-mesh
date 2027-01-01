package control;

import appmesh.AppMeshClient;
import appmesh.AppMeshClientWSS;
import appmesh.AppMeshHttpException;
import appmesh.MessageDemuxer;
import appmesh.TokenProvider;
import appmesh.Utils;
import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.net.HttpURLConnection;
import java.net.SocketTimeoutException;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Properties;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import javax.net.ssl.SSLContext;
import org.apache.commons.lang3.tuple.Pair;
import org.json.JSONArray;
import org.json.JSONObject;

/**
 * Java control plane for App Mesh nodes: Docker container and image management
 * on mTLS/TLS nodes, native command tasks on mTLS/plain nodes.
 */
public final class AppControl {
    private static final String IMAGES = "/appmesh/docker/images";
    private static final String PYTHON_IMAGE = "python:3.12-alpine";
    private static final Set<String> ACTIONS = Set.of("permissions", "resources", "list", "status", "health",
            "register", "update", "register-native", "update-native", "start", "stop", "restart", "delete", "kill",
            "logs", "result", "run", "run-native", "delete-many", "images", "image-inspect", "image-pull",
            "image-remove", "batch-run", "register-many",
            "output-at", "sse-probe", "sse-collect", "put-race", "run-raw", "upload", "monitor");

    private static final class Node {
        final String name;
        final String url;
        final String clientId;
        final String secretFile;
        final String tokenFile;
        final String ca;
        final String cert;
        final String key;
        final boolean nativeMode;
        final boolean anonymous;
        final Integer wsPort;

        Node(String name, String url, String clientId, String secretFile, String tokenFile,
                String ca, String cert, String key, boolean nativeMode, boolean anonymous, Integer wsPort) {
            this.name = name;
            this.url = url;
            this.clientId = clientId;
            this.secretFile = secretFile;
            this.tokenFile = tokenFile;
            this.ca = ca;
            this.cert = cert;
            this.key = key;
            this.nativeMode = nativeMode;
            this.anonymous = anonymous;
            this.wsPort = wsPort;
        }

        boolean secure() {
            return url.startsWith("https://");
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

    private static final class BatchStats {
        final AtomicInteger succeeded = new AtomicInteger();
        final AtomicInteger badExit = new AtomicInteger();
        final AtomicInteger badOutput = new AtomicInteger();
        final AtomicInteger failed = new AtomicInteger();
        final ConcurrentLinkedQueue<Long> latenciesMs = new ConcurrentLinkedQueue<>();
        final ConcurrentLinkedQueue<String> errors = new ConcurrentLinkedQueue<>();

        void recordError(String message) {
            failed.incrementAndGet();
            if (errors.size() < 5) {
                errors.add(message);
            }
        }
    }

    private static final class NodeCapacity {
        final Node node;
        final TokenProvider provider;
        final AppMeshClient client;
        final long freeMemMb;
        final double cpuHeadroom;
        final double score;
        int share;

        NodeCapacity(Node node, TokenProvider provider, AppMeshClient client, long freeMemMb,
                double cpuHeadroom) {
            this.node = node;
            this.provider = provider;
            this.client = client;
            this.freeMemMb = freeMemMb;
            this.cpuHeadroom = cpuHeadroom;
            this.score = freeMemMb * cpuHeadroom;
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
        String defaultCa = props.getProperty("tls.ca");
        String defaultCert = props.getProperty("tls.cert");
        String defaultKey = props.getProperty("tls.key");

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
            String url = required(props, "node." + name + ".url");
            if (!url.startsWith("https://") && !url.startsWith("http://")) {
                throw new IllegalArgumentException("node." + name + ".url must use https:// or http://: " + url);
            }
            String mode = props.getProperty("node." + name + ".mode", "docker").trim();
            if (!"docker".equals(mode) && !"native".equals(mode)) {
                throw new IllegalArgumentException("node." + name + ".mode accepts docker or native: " + mode);
            }
            // Per-node override; an explicitly empty value opts out of the global
            // certificate (one-way TLS needs the CA only).
            String ca = override(props, "node." + name + ".ca", defaultCa);
            String cert = override(props, "node." + name + ".cert", defaultCert);
            String key = override(props, "node." + name + ".key", defaultKey);
            if (url.startsWith("https://") && isBlank(ca)) {
                throw new IllegalArgumentException(
                        "node." + name + " uses https and needs tls.ca or node." + name + ".ca");
            }
            if ((cert == null) != (key == null)) {
                throw new IllegalArgumentException("node." + name + ": tls cert and key must be given together");
            }
            String wsPortText = props.getProperty("node." + name + ".ws_port");
            Integer wsPort = null;
            if (!isBlank(wsPortText)) {
                wsPort = parsePositiveInt(wsPortText.trim(), "node." + name + ".ws_port");
            }
            nodes.add(new Node(name, url, props.getProperty("node." + name + ".client_id"),
                    props.getProperty("node." + name + ".secret_file"),
                    props.getProperty("node." + name + ".token_file"), ca, cert, key,
                    "native".equals(mode),
                    Boolean.parseBoolean(props.getProperty("node." + name + ".anonymous", "false").trim()),
                    wsPort));
        }

        String action = positional.get(0);
        if (!ACTIONS.contains(action)) {
            usage();
            return 2;
        }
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

        if ("batch-run".equals(action) || "register-many".equals(action)) {
            return fleetDispatch(nodes, readTimeoutMs, action, rest);
        }

        boolean failed = false;
        for (Node node : nodes) {
            List<AppMeshClient> extraClients = new ArrayList<>();
            AppMeshClient client = null;
            try {
                System.out.println("== " + node.name + " (" + node.url + ", mode="
                        + (node.nativeMode ? "native" : "docker") + ") ==");
                TokenProvider provider = tokenProvider(node);
                client = buildClient(node, provider, readTimeoutMs);
                execute(client, node, provider, readTimeoutMs, extraClients, action, rest);
            } catch (Exception e) {
                failed = true;
                System.err.println("[" + node.name + "] " + e.getMessage());
            } finally {
                if (client != null) {
                    client.close();
                }
                for (AppMeshClient extra : extraClients) {
                    extra.close();
                }
            }
        }
        return failed ? 1 : 0;
    }

    private static AppMeshClient buildClient(Node node, TokenProvider provider, int readTimeoutMs)
            throws Exception {
        AppMeshClient.Builder builder = new AppMeshClient.Builder()
                .baseURL(node.url)
                .tokenProvider(provider)
                .connectTimeoutMs(10_000)
                .readTimeoutMs(readTimeoutMs);
        // TLS wiring only for https nodes: an inherited global tls.ca must not
        // reach plain-http builds (the SDK rejects unreadable CA files).
        if (node.secure()) {
            if (node.ca != null) {
                builder.caCert(node.ca);
            }
            if (node.cert != null) {
                builder.clientCert(node.cert, node.key);
            }
        }
        return builder.build();
    }

    private static TokenProvider tokenProvider(Node node) throws Exception {
        if (node.anonymous) {
            if (!isBlank(node.tokenFile) || !isBlank(node.clientId) || !isBlank(node.secretFile)) {
                throw new IllegalArgumentException("node." + node.name + ".anonymous=true conflicts with"
                        + " node." + node.name + ".token_file/.client_id/.secret_file;"
                        + " anonymous nodes must not configure credentials");
            }
            // Anonymous node: requests carry no Authorization header and the
            // engine maps them to its REST.AnonymousRoles principal.
            return null;
        }
        if (node.tokenFile != null && !node.tokenFile.isEmpty()) {
            return new FileTokenProvider(node.tokenFile);
        }
        if (!node.secure()) {
            throw new IllegalArgumentException("node." + node.name
                    + ": client_credentials needs https; use token_file for plain HTTP");
        }
        if (node.clientId == null || node.clientId.trim().isEmpty()) {
            throw new IllegalArgumentException("missing config property: node." + node.name
                    + ".client_id (or token_file, or anonymous=true)");
        }
        if (node.secretFile == null || node.secretFile.trim().isEmpty()) {
            throw new IllegalArgumentException("missing config property: node." + node.name + ".secret_file");
        }
        String tokenUrl = node.url.replaceAll("/+$", "") + "/auth/token";
        SSLContext ssl = Utils.createSSLContext(node.ca, node.cert, node.key, false);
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
        System.out.printf(Locale.ROOT,
                "host=%s cpu_cores=%d effective_cpus=%d load_1m=%.2f load_5m=%.2f load_15m=%.2f load_1m_per_cpu=%.2f "
                        + "mem_total_mb=%d mem_available_mb=%d mem_current_mb=%d mem_used_pct=%.1f%n",
                res.optString("host_name", "?"), res.optLong("cpu_cores", 0), cores, l1, l5, l15, loadPerCore,
                total / (1024 * 1024), available / (1024 * 1024), current / (1024 * 1024), usedPct);
    }

    private static void execute(AppMeshClient client, Node node, TokenProvider provider, int readTimeoutMs,
            List<AppMeshClient> extraClients, String action, String[] args) throws Exception {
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
                    String meta = app.isNull("metadata") ? "" : String.valueOf(app.opt("metadata"));
                    if (meta.length() > 60) {
                        meta = meta.substring(0, 57) + "...";
                    }
                    shown++;
                    System.out.println(app.optString("name") + "\timage=" + (image.isEmpty() ? "-" : image)
                            + "\tenabled=" + app.opt("enabled") + "\thealth=" + app.opt("health")
                            + "\tcontainer=" + app.optString("container_id", "")
                            + "\tstarts=" + app.opt("starts")
                            + "\tmeta=" + (meta.isEmpty() ? "-" : meta));
                }
                if (shown == 0) {
                    System.out.println("(no applications)");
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
            case "register-native":
                registerNative(client, args, false);
                break;
            case "update-native":
                registerNative(client, args, true);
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
            case "kill":
                requireExactArgs(args, 1, "kill <app>");
                if (!client.deleteApp(args[0])) {
                    throw new IOException("application not found: " + args[0]);
                }
                System.out.println("killed " + args[0]
                        + " (native: SIGKILL immediately; docker: graceful stop then remove)");
                break;
            case "logs":
                logs(client, args);
                break;
            case "result":
                requireExactArgs(args, 1, "result <app>");
                result(client, args[0]);
                break;
            case "run":
                runOnce(client, args);
                break;
            case "run-native":
                runNativeOnce(client, args);
                break;
            case "delete-many":
                deleteMany(client, args);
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
            case "output-at":
                outputAt(client, args);
                break;
            case "sse-probe":
                sseProbe(node, provider, extraClients, args);
                break;
            case "sse-collect":
                sseCollect(node, provider, extraClients, args);
                break;
            case "put-race":
                putRace(node, provider, readTimeoutMs, extraClients, args);
                break;
            case "run-raw":
                runRaw(client, node, provider, extraClients, args);
                break;
            case "monitor":
                monitor(node, provider, args);
                break;
            case "upload":
                upload(client, args);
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
        String metadataJson = null;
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
                case "--metadata":
                    metadataJson = requireValue(args, ++i, "--metadata");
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
        applyMetadata(app, metadataJson);
        if (!hostConfig.isEmpty()) {
            JSONObject target = app.optJSONObject("metadata");
            if (target == null) {
                target = metadata;
                app.put("metadata", metadata);
            }
            JSONObject existing = target.optJSONObject("HostConfig");
            if (existing != null) {
                // Flag-derived limits win over --metadata for the keys they set.
                for (String key : hostConfig.keySet()) {
                    existing.put(key, hostConfig.get(key));
                }
            } else {
                target.put("HostConfig", hostConfig);
            }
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

    private static void registerNative(AppMeshClient client, String[] args, boolean update) throws Exception {
        if (args.length < 2) {
            throw new IllegalArgumentException((update ? "update-native" : "register-native")
                    + " <app> <command> [options]");
        }
        JSONObject app = new JSONObject();
        app.put("name", args[0]);
        app.put("command", args[1]);
        app.put("shell", true);
        JSONObject env = new JSONObject();
        JSONObject secretEnv = new JSONObject();
        JSONObject resourceLimit = new JSONObject();
        String healthCmd = null;
        String description = null;
        String metadataJson = null;
        Integer interval = null;
        boolean noStart = false;
        boolean keepalive = false;
        for (int i = 2; i < args.length; i++) {
            switch (args[i]) {
                case "--env":
                    putKeyValue(env, requireValue(args, ++i, "--env"), "--env");
                    break;
                case "--secret-env":
                    putKeyValue(secretEnv, requireValue(args, ++i, "--secret-env"), "--secret-env");
                    break;
                case "--health-cmd":
                    healthCmd = requireValue(args, ++i, "--health-cmd");
                    break;
                case "--description":
                    description = requireValue(args, ++i, "--description");
                    break;
                case "--metadata":
                    metadataJson = requireValue(args, ++i, "--metadata");
                    break;
                case "--interval":
                    interval = parsePositiveInt(requireValue(args, ++i, "--interval"), "--interval");
                    break;
                case "--memory-mb":
                    resourceLimit.put("memory_mb",
                            parsePositiveLong(requireValue(args, ++i, "--memory-mb"), "--memory-mb"));
                    break;
                case "--cpu-shares":
                    resourceLimit.put("cpu_shares",
                            parsePositiveInt(requireValue(args, ++i, "--cpu-shares"), "--cpu-shares"));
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
                    throw new IllegalArgumentException("unknown register-native option: " + args[i]);
            }
        }
        if (!env.isEmpty()) {
            app.put("env", env);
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
        if (interval != null) {
            app.put("interval", interval);
        }
        applyMetadata(app, metadataJson);
        if (!resourceLimit.isEmpty()) {
            // Native cgroup limits; the daemon rejects them without delegation. The top-level
            // key stays set even when --metadata carries a resource_limit; flag keys win in both.
            JSONObject target = app.optJSONObject("metadata");
            JSONObject existing = target == null ? null : target.optJSONObject("resource_limit");
            if (existing != null) {
                for (String key : resourceLimit.keySet()) {
                    existing.put(key, resourceLimit.get(key));
                }
            }
            app.put("resource_limit", resourceLimit);
        }
        if (noStart) {
            app.put("enabled", false);
        }
        if (keepalive) {
            JSONObject behavior = new JSONObject();
            behavior.put("exit", "keepalive");
            app.put("behavior", behavior);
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
        System.out.println("registered-native " + args[0] + ": " + result.toString());
    }

    private static void putKeyValue(JSONObject target, String entry, String option) {
        int index = entry.indexOf('=');
        if (index <= 0) {
            throw new IllegalArgumentException(option + " expects KEY=VALUE: " + entry);
        }
        target.put(entry.substring(0, index), entry.substring(index + 1));
    }

    /**
     * Merges client JSON into app.metadata; for native apps the daemon also feeds it to stdin.
     * Callers overlay their flag-derived limit keys afterwards, so those win over metadata.
     */
    private static void applyMetadata(JSONObject app, String metadataJson) {
        if (metadataJson == null) {
            return;
        }
        JSONObject extra;
        try {
            extra = new JSONObject(metadataJson);
        } catch (org.json.JSONException e) {
            throw new IllegalArgumentException("--metadata expects a JSON object: " + metadataJson);
        }
        mergeMetadata(app, extra);
    }

    private static void mergeMetadata(JSONObject app, JSONObject extra) {
        if (extra.isEmpty()) {
            return;
        }
        JSONObject target = app.optJSONObject("metadata");
        if (target == null) {
            target = new JSONObject();
            app.put("metadata", target);
        }
        for (String key : extra.keySet()) {
            target.put(key, extra.get(key));
        }
    }

    private static void attachTaskMetadata(JSONObject app, String taskName, String type, Node node) {
        JSONObject meta = new JSONObject();
        meta.put("task", taskName);
        meta.put("type", type);
        meta.put("mode", node.nativeMode ? "native" : "docker");
        meta.put("control", "java");
        mergeMetadata(app, meta);
    }

    // ---- task results -------------------------------------------------------

    /** One output page per request; the daemon clamps stdout_maxsize at 5 MiB. */
    private static final int OUTPUT_PAGE_BYTES = 4 * 1024 * 1024;

    /**
     * Pages an application's whole output, following X-Output-Position until it stops advancing
     * or a page comes back empty; a short page is not EOF (UTF-8 boundary fallback).
     */
    private static Pair<Integer, String> readAllOutput(AppMeshClient client, String appName) throws Exception {
        StringBuilder output = new StringBuilder();
        long position = 0;
        Integer exitCode = null;
        while (true) {
            AppMeshClient.AppOutput page = client.getAppOutput(appName, position, 0, OUTPUT_PAGE_BYTES, "", 0);
            if (!page.isSuccess()) {
                throw new IOException("output query failed: " + page.getOutput());
            }
            if (exitCode == null) {
                exitCode = page.getExitCode();
            }
            String chunk = page.getOutput();
            output.append(chunk);
            Long next = page.getOutputPosition();
            if (next == null || next <= position || chunk.isEmpty()) {
                break;
            }
            position = next;
        }
        return Pair.of(exitCode, output.toString());
    }

    /** Prints the task exit code together with the collected log output. */
    private static void result(AppMeshClient client, String appName) throws Exception {
        Pair<Integer, String> output = readAllOutput(client, appName);
        System.out.println("exit=" + (output.getKey() == null ? "running" : output.getKey()));
        System.out.print(output.getValue());
    }

    /** Pulls the collected output to the current end; callers re-read when they need fresh output. */
    private static void logs(AppMeshClient client, String[] args) throws Exception {
        requireExactArgs(args, 1, "logs <app>");
        System.out.print(readAllOutput(client, args[0]).getValue());
    }

    private static void runOnce(AppMeshClient client, String[] args) throws Exception {
        if (args.length < 2) {
            throw new IllegalArgumentException("run <image> <command> [--timeout seconds] [--metadata json]");
        }
        int timeout = 120;
        String metadataJson = null;
        for (int i = 2; i < args.length; i++) {
            switch (args[i]) {
                case "--timeout":
                    timeout = parsePositiveInt(requireValue(args, ++i, "--timeout"), "--timeout");
                    break;
                case "--metadata":
                    metadataJson = requireValue(args, ++i, "--metadata");
                    break;
                default:
                    throw new IllegalArgumentException("unknown run option: " + args[i]);
            }
        }
        JSONObject app = new JSONObject();
        app.put("docker_image", args[0]);
        app.put("command", args[1]);
        applyMetadata(app, metadataJson);
        runAppAndPrint(client, app, timeout, "run");
    }

    private static void runNativeOnce(AppMeshClient client, String[] args) throws Exception {
        if (args.length < 1) {
            throw new IllegalArgumentException("run-native <command> [--timeout seconds] [--metadata json]");
        }
        int timeout = 120;
        String metadataJson = null;
        for (int i = 1; i < args.length; i++) {
            switch (args[i]) {
                case "--timeout":
                    timeout = parsePositiveInt(requireValue(args, ++i, "--timeout"), "--timeout");
                    break;
                case "--metadata":
                    metadataJson = requireValue(args, ++i, "--metadata");
                    break;
                default:
                    throw new IllegalArgumentException("unknown run-native option: " + args[i]);
            }
        }
        JSONObject app = new JSONObject();
        app.put("command", args[0]);
        app.put("shell", true);
        applyMetadata(app, metadataJson);
        runAppAndPrint(client, app, timeout, "run-native");
    }

    private static void runAppAndPrint(AppMeshClient client, JSONObject app, int timeout, String action)
            throws Exception {
        try {
            Pair<Integer, String> result = client.runApp(app, timeout);
            System.out.println("exit=" + result.getKey());
            System.out.print(result.getValue());
        } catch (AppMeshHttpException e) {
            throw new IOException(action + " rejected: HTTP " + e.getStatusCode() + " " + e.getResponseBody(), e);
        }
    }

    // ---- batch task load -------------------------------------------------

    private static String oneShotCommand(String type, String marker) {
        if ("python".equals(type)) {
            return "python3 -c \"print('" + marker + "')\"";
        }
        return "echo " + marker;
    }

    private static String longRunCommand(String type, int seconds) {
        if ("python".equals(type)) {
            return "python3 -c \"import time; time.sleep(" + seconds + ")\"";
        }
        return "sleep " + seconds;
    }

    private static void ensureImagePresent(AppMeshClient client, String ref) throws Exception {
        JSONArray images = new JSONArray(okText(http(client, "GET", IMAGES, null, null)));
        for (int i = 0; i < images.length(); i++) {
            JSONArray tags = images.getJSONObject(i).optJSONArray("repoTags");
            if (tags != null) {
                for (int j = 0; j < tags.length(); j++) {
                    if (ref.equals(tags.optString(j))) {
                        return;
                    }
                }
            }
        }
        System.out.println("image not present locally, pulling " + ref);
        JSONObject body = new JSONObject();
        body.put("image", ref);
        body.put("timeout_seconds", 300);
        okJson(client, "POST", IMAGES + "/pull", body, null);
    }

    /**
     * Splits a batch total across all nodes by live free resources: each node is
     * scored free_mem_mb x cpu_headroom and receives its proportional share.
     */
    private static int fleetDispatch(List<Node> nodes, int readTimeoutMs, String action, String[] args)
            throws Exception {
        int defaultCount = "register-many".equals(action) ? 10 : 20;
        int requested = defaultCount;
        List<String> rest = new ArrayList<>();
        for (int i = 0; i < args.length; i++) {
            if ("--tasks".equals(args[i]) || "--count".equals(args[i])) {
                String flag = args[i];
                requested = parsePositiveInt(requireValue(args, ++i, flag), flag);
            } else {
                rest.add(args[i]);
            }
        }
        String[] passThrough = rest.toArray(new String[0]);
        // Batch pool threads append their per-thread client to this list.
        List<AppMeshClient> clients = new CopyOnWriteArrayList<>();
        List<NodeCapacity> capacities = new ArrayList<>();
        boolean failed = false;
        try {
            for (Node node : nodes) {
                try {
                    TokenProvider provider = tokenProvider(node);
                    AppMeshClient client = buildClient(node, provider, readTimeoutMs);
                    clients.add(client);
                    capacities.add(probeNode(node, client, provider));
                } catch (Exception e) {
                    // An unreachable node is excluded, not fatal: the rest carry the total.
                    System.err.println("[" + node.name + "] resource probe failed, node excluded: "
                            + e.getMessage());
                }
            }
            if (capacities.isEmpty()) {
                throw new IOException("no node answered the resource probe");
            }
            allocateShares(action, capacities, requested);
            for (NodeCapacity capacity : capacities) {
                System.out.println("== " + capacity.node.name + " (" + capacity.node.url + ", mode="
                        + (capacity.node.nativeMode ? "native" : "docker") + ") ==");
                if (capacity.share == 0) {
                    System.out.println("(no tasks allocated)");
                    continue;
                }
                try {
                    if ("register-many".equals(action)) {
                        registerMany(capacity.client, capacity.node, capacity.provider, readTimeoutMs,
                                clients, capacity.share, passThrough);
                    } else {
                        batchRun(capacity.client, capacity.node, capacity.provider, readTimeoutMs,
                                clients, capacity.share, passThrough);
                    }
                } catch (Exception e) {
                    failed = true;
                    System.err.println("[" + capacity.node.name + "] " + e.getMessage());
                }
            }
        } finally {
            for (AppMeshClient client : clients) {
                client.close();
            }
        }
        return failed ? 1 : 0;
    }

    private static NodeCapacity probeNode(Node node, AppMeshClient client, TokenProvider provider)
            throws IOException {
        JSONObject res = client.getHostResources();
        long freeMemMb = res.optLong("mem_available_bytes", 0) / (1024L * 1024L);
        double cpus = res.optLong("cpu_effective_processors", res.optLong("cpu_cores", 0));
        JSONObject load = res.optJSONObject("load");
        double load1 = load == null ? 0.0 : load.optDouble("1min", 0.0);
        return new NodeCapacity(node, provider, client, freeMemMb, Math.max(0.0, cpus - load1));
    }

    /**
     * Largest-remainder split in proportion to each score; an all-saturated
     * fleet (every score 0) falls back to an even split.
     */
    private static void allocateShares(String action, List<NodeCapacity> capacities, int total) {
        double sum = 0;
        for (NodeCapacity capacity : capacities) {
            sum += capacity.score;
        }
        final double scoreSum = sum;
        if (scoreSum <= 0) {
            int base = total / capacities.size();
            int extra = total % capacities.size();
            for (int i = 0; i < capacities.size(); i++) {
                capacities.get(i).share = base + (i < extra ? 1 : 0);
            }
        } else {
            int assigned = 0;
            for (NodeCapacity capacity : capacities) {
                capacity.share = (int) Math.floor(total * capacity.score / scoreSum);
                assigned += capacity.share;
            }
            List<NodeCapacity> byRemainder = new ArrayList<>(capacities);
            byRemainder.sort(Comparator.comparingDouble(
                    (NodeCapacity c) -> total * c.score / scoreSum - c.share).reversed());
            for (int i = 0; i < total - assigned; i++) {
                byRemainder.get(i).share++;
            }
        }
        System.out.printf(Locale.ROOT,
                "dispatch %s: total=%d nodes=%d (split by free memory x cpu headroom)%n",
                action, total, capacities.size());
        for (NodeCapacity capacity : capacities) {
            System.out.printf(Locale.ROOT, "  %s free_mem_mb=%d cpu_headroom=%.2f score=%.0f tasks=%d%n",
                    capacity.node.name, capacity.freeMemMb, capacity.cpuHeadroom, capacity.score,
                    capacity.share);
        }
    }

    private static void batchRun(AppMeshClient client, Node node, TokenProvider provider, int readTimeoutMs,
            List<AppMeshClient> extraClients, int tasks, String[] args) throws Exception {
        int concurrency = 4;
        int timeout = 120;
        String type = "shell";
        String image = "alpine:latest";
        String prefix = "batch";
        boolean cleanup = false;
        for (int i = 0; i < args.length; i++) {
            switch (args[i]) {
                case "--concurrency":
                    concurrency = parsePositiveInt(requireValue(args, ++i, "--concurrency"), "--concurrency");
                    break;
                case "--type":
                    type = requireValue(args, ++i, "--type");
                    if (!"shell".equals(type) && !"python".equals(type)) {
                        throw new IllegalArgumentException("--type accepts shell or python");
                    }
                    break;
                case "--image":
                    if (node.nativeMode) {
                        throw new IllegalArgumentException("--image applies to docker-mode nodes only");
                    }
                    image = requireValue(args, ++i, "--image");
                    break;
                case "--timeout":
                    timeout = parsePositiveInt(requireValue(args, ++i, "--timeout"), "--timeout");
                    break;
                case "--prefix":
                    prefix = requireValue(args, ++i, "--prefix");
                    break;
                case "--cleanup":
                    cleanup = true;
                    break;
                default:
                    throw new IllegalArgumentException("unknown batch-run option: " + args[i]);
            }
        }
        if (concurrency > 64) {
            concurrency = 64;
        }
        if (!node.nativeMode) {
            if ("python".equals(type) && "alpine:latest".equals(image)) {
                image = PYTHON_IMAGE;
            }
            ensureImagePresent(client, image);
        }

        final String taskType = type;
        final String taskImage = image;
        final int taskTimeout = timeout;
        final boolean doCleanup = cleanup;
        // One client per pool thread; AppMeshClient is not shared across threads.
        final ThreadLocal<AppMeshClient> localClient = new ThreadLocal<>();
        BatchStats stats = new BatchStats();
        long startedAt = System.nanoTime();
        ExecutorService pool = Executors.newFixedThreadPool(concurrency);
        for (int i = 1; i <= tasks; i++) {
            final int index = i;
            final String marker = prefix + "-" + index;
            pool.submit(() -> {
                AppMeshClient worker = localClient.get();
                if (worker == null) {
                    try {
                        worker = buildClient(node, provider, readTimeoutMs);
                        extraClients.add(worker);
                        localClient.set(worker);
                    } catch (Exception e) {
                        stats.recordError("client build failed: " + e.getMessage());
                        return;
                    }
                }
                JSONObject app = new JSONObject();
                app.put("name", marker);
                app.put("command", oneShotCommand(taskType, marker));
                if (node.nativeMode) {
                    app.put("shell", true);
                } else {
                    app.put("docker_image", taskImage);
                }
                attachTaskMetadata(app, marker, taskType, node);
                long t0 = System.nanoTime();
                boolean created = false;
                try {
                    Pair<Integer, String> result = worker.runApp(app, taskTimeout);
                    created = true;
                    stats.latenciesMs.add((System.nanoTime() - t0) / 1_000_000L);
                    if (result.getKey() != 0) {
                        stats.badExit.incrementAndGet();
                        stats.recordError(marker + ": exit=" + result.getKey());
                    } else if (!result.getValue().contains(marker)) {
                        stats.badOutput.incrementAndGet();
                        stats.recordError(marker + ": output missing marker");
                    } else {
                        stats.succeeded.incrementAndGet();
                    }
                } catch (Exception e) {
                    stats.recordError(marker + ": " + e.getMessage());
                }
                if (doCleanup && created) {
                    // Delete only what this run created: a name that refused the run is not ours.
                    // One-shot runs keep the App record and the stopped container
                    // until the App is deleted.
                    try {
                        worker.deleteApp(marker);
                    } catch (Exception e) {
                        stats.recordError(marker + ": cleanup failed: " + e.getMessage());
                    }
                }
            });
        }
        pool.shutdown();
        if (!pool.awaitTermination((long) tasks * taskTimeout + 60L, TimeUnit.SECONDS)) {
            pool.shutdownNow();
            throw new IOException("batch-run timed out");
        }
        reportStats("batch-run", tasks, concurrency, startedAt, stats);
        if (stats.failed.get() > 0) {
            throw new IOException("batch-run failed " + stats.failed.get() + "/" + tasks + " tasks");
        }
    }

    private static void registerMany(AppMeshClient client, Node node, TokenProvider provider, int readTimeoutMs,
            List<AppMeshClient> extraClients, int count, String[] args) throws Exception {
        int concurrency = 4;
        int seconds = 600;
        String type = "shell";
        String image = "alpine:latest";
        String prefix = "load";
        for (int i = 0; i < args.length; i++) {
            switch (args[i]) {
                case "--concurrency":
                    concurrency = parsePositiveInt(requireValue(args, ++i, "--concurrency"), "--concurrency");
                    break;
                case "--seconds":
                    seconds = parsePositiveInt(requireValue(args, ++i, "--seconds"), "--seconds");
                    break;
                case "--type":
                    type = requireValue(args, ++i, "--type");
                    if (!"shell".equals(type) && !"python".equals(type)) {
                        throw new IllegalArgumentException("--type accepts shell or python");
                    }
                    break;
                case "--image":
                    if (node.nativeMode) {
                        throw new IllegalArgumentException("--image applies to docker-mode nodes only");
                    }
                    image = requireValue(args, ++i, "--image");
                    break;
                case "--prefix":
                    prefix = requireValue(args, ++i, "--prefix");
                    break;
                default:
                    throw new IllegalArgumentException("unknown register-many option: " + args[i]);
            }
        }
        if (concurrency > 64) {
            concurrency = 64;
        }
        if (!node.nativeMode) {
            if ("python".equals(type) && "alpine:latest".equals(image)) {
                image = PYTHON_IMAGE;
            }
            ensureImagePresent(client, image);
        }

        final String taskType = type;
        final String taskImage = image;
        final int runSeconds = seconds;
        // One client per pool thread; AppMeshClient is not shared across threads.
        final ThreadLocal<AppMeshClient> localClient = new ThreadLocal<>();
        BatchStats stats = new BatchStats();
        long startedAt = System.nanoTime();
        ExecutorService pool = Executors.newFixedThreadPool(concurrency);
        for (int i = 1; i <= count; i++) {
            final int index = i;
            final String appName = prefix + "-" + index;
            pool.submit(() -> {
                AppMeshClient worker = localClient.get();
                if (worker == null) {
                    try {
                        worker = buildClient(node, provider, readTimeoutMs);
                        extraClients.add(worker);
                        localClient.set(worker);
                    } catch (Exception e) {
                        stats.recordError("client build failed: " + e.getMessage());
                        return;
                    }
                }
                JSONObject app = new JSONObject();
                app.put("name", appName);
                app.put("command", longRunCommand(taskType, runSeconds));
                if (node.nativeMode) {
                    app.put("shell", true);
                } else {
                    app.put("docker_image", taskImage);
                }
                attachTaskMetadata(app, appName, taskType, node);
                long t0 = System.nanoTime();
                try {
                    if (!appMissing(worker, appName)) {
                        stats.recordError(appName + ": application already exists, not modified");
                        return;
                    }
                    worker.registerApp(appName, app);
                    stats.latenciesMs.add((System.nanoTime() - t0) / 1_000_000L);
                    stats.succeeded.incrementAndGet();
                } catch (Exception e) {
                    stats.recordError(appName + ": " + e.getMessage());
                }
            });
        }
        pool.shutdown();
        if (!pool.awaitTermination((long) count * readTimeoutMs / 1000L / concurrency + 60L, TimeUnit.SECONDS)) {
            pool.shutdownNow();
            throw new IOException("register-many timed out");
        }
        reportStats("register-many", count, concurrency, startedAt, stats);
        if (stats.failed.get() > 0) {
            throw new IOException("register-many failed " + stats.failed.get() + "/" + count + " tasks");
        }
    }

    /** True when no application exists under this name; probe failures other than 404 propagate. */
    private static boolean appMissing(AppMeshClient client, String appName) throws IOException {
        try {
            client.getApp(appName);
            return false;
        } catch (AppMeshHttpException e) {
            if (e.getStatusCode() == 404) {
                return true;
            }
            throw e;
        }
    }

    private static void deleteMany(AppMeshClient client, String[] args) throws Exception {
        String prefix = null;
        int limit = 0;
        for (int i = 0; i < args.length; i++) {
            switch (args[i]) {
                case "--prefix":
                    prefix = requireValue(args, ++i, "--prefix");
                    break;
                case "--limit":
                    limit = parsePositiveInt(requireValue(args, ++i, "--limit"), "--limit");
                    break;
                default:
                    throw new IllegalArgumentException("unknown delete-many option: " + args[i]);
            }
        }
        if (prefix == null || prefix.isEmpty()) {
            throw new IllegalArgumentException("delete-many --prefix p [--limit n]");
        }
        JSONArray apps = client.listApps();
        int deleted = 0;
        int missing = 0;
        long startedAt = System.nanoTime();
        for (int i = 0; i < apps.length(); i++) {
            String name = apps.getJSONObject(i).optString("name");
            if (!name.startsWith(prefix)) {
                continue;
            }
            if (limit > 0 && deleted >= limit) {
                break;
            }
            try {
                if (client.deleteApp(name)) {
                    deleted++;
                } else {
                    // HTTP 404: the app vanished between listing and deletion.
                    missing++;
                }
            } catch (AppMeshHttpException e) {
                if (e.getStatusCode() == HttpURLConnection.HTTP_NOT_FOUND
                        || e.getStatusCode() == HttpURLConnection.HTTP_CONFLICT) {
                    // 404 raced with another deleter; 409 means the daemon is still reaping it.
                    missing++;
                    continue;
                }
                throw e;
            }
        }
        System.out.printf(Locale.ROOT, "delete-many prefix=%s deleted=%d missing=%d elapsed_ms=%d%n",
                prefix, deleted, missing, (System.nanoTime() - startedAt) / 1_000_000L);
    }

    private static void reportStats(String action, int total, int concurrency, long startedAt, BatchStats stats) {
        long elapsedMs = (System.nanoTime() - startedAt) / 1_000_000L;
        long min = Long.MAX_VALUE;
        long max = 0;
        double sum = 0;
        int samples = 0;
        for (Long ms : stats.latenciesMs) {
            min = Math.min(min, ms);
            max = Math.max(max, ms);
            sum += ms;
            samples++;
        }
        double throughput = elapsedMs > 0 ? 1000.0 * total / elapsedMs : 0;
        System.out.printf(Locale.ROOT,
                "%s total=%d concurrency=%d ok=%d badExit=%d badOutput=%d failed=%d "
                        + "elapsed_ms=%d tasks_per_s=%.1f latency_ms[min=%d avg=%.0f max=%d]%n",
                action, total, concurrency, stats.succeeded.get(), stats.badExit.get(),
                stats.badOutput.get(), stats.failed.get(), elapsedMs, throughput,
                samples > 0 ? min : 0, samples > 0 ? sum / samples : 0, samples > 0 ? max : 0);
        for (String error : stats.errors) {
            System.out.println("  error: " + error);
        }
    }

    // ---- image management -------------------------------------------------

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

    // ---- edge probes (explicit cursors, raw run query, bounded streams) ----

    private static final Pattern SSE_OUTPUT_FIELD = Pattern.compile("\"output\":\"((?:\\\\.|[^\"\\\\])*)\"");

    /** Node client with a per-call read bound; registered in extraClients for closing. */
    private static AppMeshClient boundedClient(Node node, TokenProvider provider, int readTimeoutMs,
            List<AppMeshClient> extraClients) throws Exception {
        AppMeshClient bounded = buildClient(node, provider, readTimeoutMs);
        extraClients.add(bounded);
        return bounded;
    }

    /** First 200 chars of a body with line breaks flattened, for single-line assertions. */
    private static String headMark(String body) {
        if (body == null) {
            return "";
        }
        String flat = body.replace('\r', ';').replace('\n', ';');
        return flat.length() > 200 ? flat.substring(0, 200) : flat;
    }

    private static String appPath(String app) throws IOException {
        return "/appmesh/apps/" + URLEncoder.encode(app, StandardCharsets.UTF_8);
    }

    /** One output read at an explicit cursor: prints status, daemon cursor and body head. */
    private static void outputAt(AppMeshClient client, String[] args) throws IOException {
        if (args.length < 2 || args.length > 3) {
            throw new IllegalArgumentException("output-at <app> <position> [max-bytes]");
        }
        Map<String, String> query = new HashMap<>();
        query.put("stdout_position", args[1]);
        query.put("stdout_index", "0");
        query.put("stdout_maxsize", args.length == 3 ? args[2] : "65536");
        query.put("timeout", "0");
        HttpURLConnection conn = client.request("GET", appPath(args[0]) + "/output", null, null, query);
        int status = conn.getResponseCode();
        String position = conn.getHeaderField("X-Output-Position");
        String exitCode = conn.getHeaderField("X-Exit-Code");
        String body = new String(readBody(status >= 200 && status < 300
                ? conn.getInputStream() : conn.getErrorStream()), StandardCharsets.UTF_8);
        System.out.println("status=" + status
                + " position=" + (position == null ? "-" : position)
                + " exit=" + (exitCode == null ? "-" : exitCode)
                + " head=" + headMark(body));
        if (status < 200 || status >= 300) {
            throw new IOException("output query answered HTTP " + status);
        }
    }

    /** Opens the SSE output stream at an explicit cursor on a bounded client. */
    private static HttpURLConnection openSse(AppMeshClient bounded, String app, long position) throws IOException {
        Map<String, String> query = mapOf("stdout_position", String.valueOf(position));
        return bounded.request("GET", appPath(app) + "/output/stream", null, null, query);
    }

    /**
     * Bounded SSE probe: an immediate rejection (417), an error frame with close and a plain
     * close all end within the bound; only a stream that is still open without an end fails.
     */
    private static void sseProbe(Node node, TokenProvider provider, List<AppMeshClient> extraClients,
            String[] args) throws Exception {
        if (args.length != 3) {
            throw new IllegalArgumentException("sse-probe <app> <position> <max-seconds>");
        }
        int boundSeconds = parsePositiveInt(args[2], "max-seconds");
        AppMeshClient bounded = boundedClient(node, provider, boundSeconds * 1000 + 2000, extraClients);
        long start = System.nanoTime();
        int status = 0;
        boolean ended = false;
        boolean closedWithoutReply = false;
        int frames = 0;
        try {
            HttpURLConnection conn = openSse(bounded, args[0], Long.parseLong(args[1]));
            status = conn.getResponseCode();
            if (status == HttpURLConnection.HTTP_OK) {
                StringBuilder seen = new StringBuilder();
                try (BufferedReader reader = new BufferedReader(
                        new InputStreamReader(conn.getInputStream(), StandardCharsets.UTF_8))) {
                    char[] buffer = new char[4096];
                    while (seen.length() < 1_000_000) {
                        int read = reader.read(buffer);
                        if (read < 0) {
                            ended = true;
                            break;
                        }
                        seen.append(buffer, 0, read);
                        if ((System.nanoTime() - start) / 1_000_000L > boundSeconds * 1000L) {
                            break;
                        }
                    }
                } catch (SocketTimeoutException e) {
                    // Quiet past the bound with no frame and no close: the stream wedged.
                    ended = false;
                } catch (IOException e) {
                    // The connection closed without an explicit end frame: a bounded end.
                    ended = true;
                }
                frames = countDataFrames(seen);
            }
        } catch (SocketTimeoutException e) {
            status = 0;
        } catch (IOException e) {
            // The connection closed before any reply: a bounded end, not a hang.
            closedWithoutReply = true;
        }
        long elapsedMs = (System.nanoTime() - start) / 1_000_000L;
        boolean terminated = ended || closedWithoutReply || (status != 0 && status != HttpURLConnection.HTTP_OK);
        System.out.println("status=" + (status == 0 ? "no-reply" : status) + " frames=" + frames
                + " ended=" + (ended ? 1 : 0) + " closed=" + (closedWithoutReply ? 1 : 0)
                + " elapsed_ms=" + elapsedMs);
        if (!terminated) {
            throw new IOException("SSE stream stayed open past the " + boundSeconds + "s bound");
        }
    }

    /** Streams SSE stdout frames for a fixed window and prints each frame's output text lines. */
    private static void sseCollect(Node node, TokenProvider provider, List<AppMeshClient> extraClients,
            String[] args) throws Exception {
        if (args.length != 2) {
            throw new IllegalArgumentException("sse-collect <app> <seconds>");
        }
        int windowSeconds = parsePositiveInt(args[1], "seconds");
        AppMeshClient bounded = boundedClient(node, provider, windowSeconds * 1000 + 2000, extraClients);
        HttpURLConnection conn = openSse(bounded, args[0], 0);
        int status = conn.getResponseCode();
        if (status != HttpURLConnection.HTTP_OK) {
            throw new IOException("stream attach answered HTTP " + status);
        }
        long deadline = System.nanoTime() + windowSeconds * 1_000_000_000L;
        StringBuilder seen = new StringBuilder();
        try (BufferedReader reader = new BufferedReader(
                new InputStreamReader(conn.getInputStream(), StandardCharsets.UTF_8))) {
            char[] buffer = new char[4096];
            while (System.nanoTime() < deadline && seen.length() < 1_000_000) {
                int read = reader.read(buffer);
                if (read < 0) {
                    break;
                }
                seen.append(buffer, 0, read);
            }
        } catch (IOException e) {
            // Quiet window or an ended stream: keep what arrived.
        }
        for (String line : seen.toString().split("\n")) {
            if (!line.startsWith("data: ")) {
                continue;
            }
            Matcher matcher = SSE_OUTPUT_FIELD.matcher(line.substring(6));
            while (matcher.find()) {
                for (String textLine : unescapeJson(matcher.group(1)).split("\n")) {
                    if (!textLine.isEmpty()) {
                        System.out.println(textLine);
                    }
                }
            }
        }
    }

    private static int countDataFrames(CharSequence sseText) {
        int count = 0;
        for (String line : sseText.toString().split("\n")) {
            if (line.startsWith("data: ")) {
                count++;
            }
        }
        return count;
    }

    private static String unescapeJson(String escaped) {
        return escaped.replace("\\\\", "\u0000")
                .replace("\\n", "\n")
                .replace("\\t", "\t")
                .replace("\\\"", "\"")
                .replace("\u0000", "\\");
    }

    /** count concurrent same-name PUT updates; every request must commit (last writer wins). */
    private static void putRace(Node node, TokenProvider provider, int readTimeoutMs,
            List<AppMeshClient> extraClients, String[] args) throws Exception {
        if (args.length != 2) {
            throw new IllegalArgumentException("put-race <app> <count>");
        }
        String app = args[0];
        int count = parsePositiveInt(args[1], "count");
        ExecutorService pool = Executors.newFixedThreadPool(count);
        CountDownLatch ready = new CountDownLatch(count);
        CountDownLatch go = new CountDownLatch(1);
        AtomicInteger committed = new AtomicInteger();
        AtomicInteger conflict = new AtomicInteger();
        AtomicInteger failed = new AtomicInteger();
        for (int i = 0; i < count; i++) {
            final int racer = i;
            pool.submit(() -> {
                try {
                    AppMeshClient racerClient = buildClient(node, provider, readTimeoutMs);
                    extraClients.add(racerClient);
                    JSONObject def = new JSONObject();
                    def.put("name", app);
                    def.put("command", "echo racer-" + racer + "; sleep 300");
                    def.put("shell", true);
                    def.put("enabled", false);
                    def.put("description", "racer-" + racer);
                    ready.countDown();
                    go.await();
                    HttpURLConnection conn = racerClient.request("PUT", appPath(app), def, null, null);
                    int status = conn.getResponseCode();
                    if (status == HttpURLConnection.HTTP_OK) {
                        committed.incrementAndGet();
                    } else if (status == HttpURLConnection.HTTP_CONFLICT) {
                        conflict.incrementAndGet();
                    } else {
                        failed.incrementAndGet();
                    }
                } catch (Exception e) {
                    failed.incrementAndGet();
                }
                return null;
            });
        }
        ready.await(30, TimeUnit.SECONDS);
        go.countDown();
        pool.shutdown();
        pool.awaitTermination(120, TimeUnit.SECONDS);
        System.out.println("ok=" + committed + " conflict=" + conflict + " other=" + failed);
        if (committed.get() != count || conflict.get() != 0) {
            throw new IOException("same-name update race dropped updates: ok=" + committed
                    + " conflict=" + conflict);
        }
    }

    /**
     * Raw POST /appmesh/apps/run with an explicit query: pins the run lifecycle contract
     * (negative lifecycle rejected, declared retention honored) and the sync-run reply headers.
     */
    private static void runRaw(AppMeshClient client, Node node, TokenProvider provider,
            List<AppMeshClient> extraClients, String[] args) throws Exception {
        if (args.length < 1) {
            throw new IllegalArgumentException("run-raw '<app json>' [--run-timeout s] [--lifecycle s]"
                    + " [--sync] [--read-timeout s]");
        }
        JSONObject def = new JSONObject(args[0]);
        int runTimeout = 60;
        boolean sync = false;
        boolean lifecycleDeclared = false;
        long lifecycle = 0;
        int boundSeconds = 0;
        for (int i = 1; i < args.length; i++) {
            switch (args[i]) {
                case "--run-timeout":
                    runTimeout = parsePositiveInt(requireValue(args, ++i, "--run-timeout"), "--run-timeout");
                    break;
                case "--lifecycle":
                    lifecycleDeclared = true;
                    lifecycle = Long.parseLong(requireValue(args, ++i, "--lifecycle"));
                    break;
                case "--sync":
                    sync = true;
                    break;
                case "--read-timeout":
                    boundSeconds = parsePositiveInt(requireValue(args, ++i, "--read-timeout"), "--read-timeout");
                    break;
                default:
                    throw new IllegalArgumentException("unknown run-raw option: " + args[i]);
            }
        }
        Map<String, String> query = new HashMap<>();
        query.put("timeout", String.valueOf(runTimeout));
        if (sync) {
            query.put("sync", "1");
        }
        if (lifecycleDeclared) {
            query.put("lifecycle", String.valueOf(lifecycle));
        }
        AppMeshClient call = boundSeconds > 0
                ? boundedClient(node, provider, boundSeconds * 1000, extraClients)
                : client;
        long start = System.nanoTime();
        int status;
        String body;
        String appName;
        String truncated;
        String position;
        try {
            HttpURLConnection conn = call.request("POST", "/appmesh/apps/run", def, null, query);
            status = conn.getResponseCode();
            appName = conn.getHeaderField("X-App-Name");
            truncated = conn.getHeaderField("X-Output-Truncated");
            position = conn.getHeaderField("X-Output-Position");
            body = new String(readBody(status >= 200 && status < 300
                    ? conn.getInputStream() : conn.getErrorStream()), StandardCharsets.UTF_8);
        } catch (SocketTimeoutException e) {
            System.out.println("status=timeout elapsed_ms=" + (System.nanoTime() - start) / 1_000_000L);
            throw new IOException("run reply did not arrive within " + boundSeconds + "s");
        }
        System.out.println("status=" + status
                + " app=" + (appName == null ? "-" : appName)
                + " truncated=" + (truncated == null ? "0" : truncated)
                + " position=" + (position == null ? "-" : position)
                + " head=" + headMark(body));
        if (status < 200 || status >= 300) {
            throw new IOException("run answered HTTP " + status + ": " + headMark(body));
        }
    }

    // ---- WebSocket exit monitor (example) ------------------------------------

    /** Example exit monitor: prints app events from the daemon WebSocket and reconciles exits missed during a connection loss. */
    private static void monitor(Node node, TokenProvider provider, String[] args) throws Exception {
        if (args.length < 1) {
            throw new IllegalArgumentException("monitor <app|*> [--seconds s] [--events A,B] [--until APP:TYPE]");
        }
        String appName = args[0];
        int seconds = 120;
        String events = "START,EXIT,STATUS,REMOVED";
        String until = null;
        for (int i = 1; i < args.length; i++) {
            switch (args[i]) {
                case "--seconds":
                    seconds = parsePositiveInt(requireValue(args, ++i, "--seconds"), "--seconds");
                    break;
                case "--events":
                    events = requireValue(args, ++i, "--events");
                    break;
                case "--until":
                    until = requireValue(args, ++i, "--until");
                    break;
                default:
                    throw new IllegalArgumentException("unknown monitor option: " + args[i]);
            }
        }
        final String untilApp;
        final String untilType;
        if (until != null) {
            int split = until.indexOf(':');
            if (split <= 0 || split == until.length() - 1) {
                throw new IllegalArgumentException("--until expects APP:TYPE, got: " + until);
            }
            untilApp = until.substring(0, split);
            untilType = until.substring(split + 1);
        } else {
            untilApp = null;
            untilType = null;
        }
        final String[] eventList = events.split(",");
        long deadline = System.currentTimeMillis() + seconds * 1000L;
        int reconnects = 0;
        boolean offlineAnnounced = false;
        AtomicInteger received = new AtomicInteger();
        CountDownLatch untilHit = new CountDownLatch(1);
        // Last-known liveness per observed app; the post-reconnect reconcile diffs this against the node.
        Map<String, Boolean> alive = new ConcurrentHashMap<>();
        boolean subscribedOnce = false;
        while (System.currentTimeMillis() < deadline && untilHit.getCount() > 0) {
            AppMeshClientWSS wss = buildWssClient(node, provider);
            AtomicBoolean disconnected = new AtomicBoolean();
            try {
                wss.subscribe(appName, eventList, event -> {
                    if (MessageDemuxer.EVENT_TYPE_DISCONNECTED.equals(event.eventType)) {
                        disconnected.set(true);
                        return;
                    }
                    received.incrementAndGet();
                    System.out.println("monitor " + node.name + " " + describeEvent(event));
                    if ("START".equals(event.eventType)) {
                        alive.put(event.appName, Boolean.TRUE);
                    } else if ("EXIT".equals(event.eventType) || "REMOVED".equals(event.eventType)) {
                        alive.put(event.appName, Boolean.FALSE);
                    }
                    if (untilType != null && untilType.equals(event.eventType)
                            && ("*".equals(untilApp) || untilApp.equals(event.appName))) {
                        untilHit.countDown();
                    }
                });
                subscribedOnce = true;
                offlineAnnounced = false;
                if (reconnects == 0) {
                    System.out.println("monitor " + node.name + " subscribed app=" + appName + " events=" + events);
                } else {
                    System.out.println("monitor " + node.name + " NODE RECOVERED");
                    reconcile(wss, node, alive);
                }
                while (System.currentTimeMillis() < deadline && untilHit.getCount() > 0) {
                    if (untilHit.await(1, TimeUnit.SECONDS)) {
                        break;
                    }
                    if (disconnected.get() && !offlineAnnounced) {
                        offlineAnnounced = true;
                        reconnects++;
                        System.out.println("monitor " + node.name + " NODE OFFLINE");
                        break;
                    }
                }
            } catch (Exception e) {
                if (e instanceof AppMeshHttpException
                        && ((AppMeshHttpException) e).getStatusCode() >= 400
                        && ((AppMeshHttpException) e).getStatusCode() < 500) {
                    // A 4xx answer is deterministic: fail fast, do not retry.
                    throw e;
                }
                if (subscribedOnce && !offlineAnnounced) {
                    offlineAnnounced = true;
                    reconnects++;
                    System.out.println("monitor " + node.name + " NODE OFFLINE (" + e.getMessage() + ")");
                }
                // Failed initial connects and reconnect attempts retry silently until the deadline.
            } finally {
                wss.close();
            }
            if (untilHit.getCount() == 0 || System.currentTimeMillis() >= deadline) {
                break;
            }
            Thread.sleep(1000);
        }
        if (!subscribedOnce) {
            throw new IOException("monitor never established a connection to "
                    + urlHost(node.url) + ":" + wsPort(node));
        }
        System.out.println("monitor " + node.name + " summary events=" + received.get()
                + " reconnects=" + reconnects);
        if (until != null && untilHit.getCount() > 0) {
            throw new IOException("expected event not received: " + until);
        }
    }

    /** Reports observed-live apps after a reconnect: exited meanwhile (return_code) or gone entirely. */
    private static void reconcile(AppMeshClient client, Node node, Map<String, Boolean> alive) throws IOException {
        for (Map.Entry<String, Boolean> entry : new TreeMap<>(alive).entrySet()) {
            if (!Boolean.TRUE.equals(entry.getValue())) {
                continue;
            }
            String name = entry.getKey();
            try {
                JSONObject app = client.getApp(name);
                if (app.has("return_code")) {
                    System.out.println("monitor " + node.name + " " + name
                            + " EXIT code=" + app.get("return_code") + " (reconciled)");
                } else {
                    System.out.println("monitor " + node.name + " " + name + " INTACT");
                }
            } catch (AppMeshHttpException e) {
                if (e.getStatusCode() == 404) {
                    System.out.println("monitor " + node.name + " " + name + " GONE (offline period)");
                } else {
                    throw e;
                }
            }
        }
    }

    /** One line per server event: EXIT carries the code when the daemon could take one. */
    private static String describeEvent(MessageDemuxer.AppEvent event) {
        StringBuilder line = new StringBuilder(event.appName).append(' ').append(event.eventType);
        if (event.data != null) {
            if ("EXIT".equals(event.eventType)) {
                line.append(event.data.has("exit_code") ? " code=" + event.data.get("exit_code") : " code=unknown");
            } else if ("START".equals(event.eventType)) {
                line.append(" pid=").append(event.data.optLong("pid", -1L));
            } else if ("STATUS".equals(event.eventType)) {
                line.append(" enabled=").append(event.data.optBoolean("enabled"));
            }
        }
        return line.append(" seq=").append(event.sequence).toString();
    }

    /** The WebSocket port: node.ws_port when set (TLS nodes publish the daemon port separately), else the REST port. */
    private static int wsPort(Node node) {
        return node.wsPort != null ? node.wsPort : urlPort(node.url);
    }

    private static AppMeshClientWSS buildWssClient(Node node, TokenProvider provider) {
        AppMeshClientWSS.Builder builder = new AppMeshClientWSS.Builder()
                .host(urlHost(node.url))
                .port(wsPort(node))
                .agentPort(urlPort(node.url))
                .plainTransport(!node.secure())
                .tokenProvider(provider)
                .connectTimeoutMs(10_000)
                // 5s keepalive pings: a frozen node is detected in ~15s instead of ~60s.
                .connectionLostTimeout(5);
        if (node.ca != null) {
            builder.caCert(node.ca);
        }
        if (node.cert != null) {
            builder.clientCert(node.cert, node.key);
        }
        return builder.build();
    }

    private static String urlHost(String url) {
        try {
            return new java.net.URI(url).getHost();
        } catch (java.net.URISyntaxException e) {
            throw new IllegalArgumentException("invalid url: " + url);
        }
    }

    private static int urlPort(String url) {
        try {
            java.net.URI uri = new java.net.URI(url);
            if (uri.getPort() > 0) {
                return uri.getPort();
            }
            return "http".equals(uri.getScheme()) ? 80 : 443;
        } catch (java.net.URISyntaxException e) {
            throw new IllegalArgumentException("invalid url: " + url);
        }
    }

    /** Direct bearer upload into the daemon file jail; a bind-mount work dir exercises inode vetting. */
    private static void upload(AppMeshClient client, String[] args) throws IOException {
        if (args.length != 2) {
            throw new IllegalArgumentException("upload <absolute-path> <content>");
        }
        Map<String, String> headers = new HashMap<>();
        headers.put("X-File-Path", URLEncoder.encode(args[0], StandardCharsets.UTF_8));
        headers.put("X-File-Overwrite", "true");
        HttpURLConnection conn = client.request("POST", "/appmesh/files",
                args[1].getBytes(StandardCharsets.UTF_8), headers, null);
        int status = conn.getResponseCode();
        String body = new String(readBody(status >= 200 && status < 300
                ? conn.getInputStream() : conn.getErrorStream()), StandardCharsets.UTF_8);
        System.out.println("status=" + status + " reply=" + headMark(body));
        if (status < 200 || status >= 300) {
            throw new IOException("upload answered HTTP " + status + ": " + headMark(body));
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

    private static String override(Properties props, String key, String fallback) {
        String raw = props.getProperty(key);
        if (raw != null) {
            return raw.trim().isEmpty() ? null : raw.trim();
        }
        return fallback;
    }

    private static boolean isBlank(String value) {
        return value == null || value.trim().isEmpty();
    }

    private static void usage() {
        System.err.println("usage: AppControl --config control.properties [--node <name>] "
                + "{permissions|resources|list|status <app>|health <app>"
                + "|register|update <app> <image> <command> [options]|register-native|update-native <app> <command> [options]"
                + "|start <app>|stop <app>|restart <app>|delete <app>|kill <app>"
                + "|logs <app>|result <app>"
                + "|run <image> <command> [--timeout s] [--metadata json]"
                + "|run-native <command> [--timeout s] [--metadata json]"
                + "|batch-run [--tasks n] [--concurrency n] [--type shell|python] [--image ref] [--timeout s] [--cleanup]"
                + "|register-many --count n [--type shell|python] [--prefix p] [--seconds s]"
                + "|delete-many --prefix p [--limit n]"
                + "|images|image-inspect <ref>|image-pull <ref> [options]|image-remove <ref> [--force]"
                + "|output-at <app> <position> [max-bytes]"
                + "|sse-probe <app> <position> <max-seconds>|sse-collect <app> <seconds>"
                + "|put-race <app> <count>"
                + "|run-raw '<app json>' [--run-timeout s] [--lifecycle s] [--sync] [--read-timeout s]"
                + "|monitor <app|*> [--seconds s] [--events A,B] [--until APP:TYPE]"
                + "|upload <absolute-path> <content>}");
        System.err.println("node config: node.<name>.url node.<name>.mode=docker|native"
                + " node.<name>.token_file node.<name>.ca/.cert/.key (per-node TLS; plain http needs none)"
                + " node.<name>.client_id/.secret_file (client_credentials)"
                + " node.<name>.ws_port (daemon WebSocket port for monitor)");
        System.err.println("register options: --port P --volume V --network N --env KEY=VALUE --secret-env KEY=VALUE"
                + " --health-cmd CMD --description TEXT --metadata json --memory-mb MB --cpus N"
                + " --restart always|no --no-start --registry-server S --registry-user U --registry-password-file F");
        System.err.println("register-native/update-native options: --env --secret-env --health-cmd --description --metadata json"
                + " --interval seconds --memory-mb MB (cgroup) --cpu-shares N (cgroup) --restart always|no --no-start");
        System.err.println("batch-run/register-many: --tasks/--count is the total across all nodes, "
                + "split by each node's free memory and CPU before every dispatch.");
        System.err.println("monitor: prints app events (EXIT carries code=N; code=unknown means the daemon"
                + " could not take one); NODE OFFLINE/RECOVERED bracket a connection loss with a REST reconcile.");
        System.err.println("kill: DELETE the App; native processes get SIGKILL immediately, docker stops gracefully.");
    }
}
