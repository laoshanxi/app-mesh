# App Mesh Java SDK

Group and artifact ID: `io.github.laoshanxi:appmesh`.

## Install from Maven Central

No repository or credential setup is needed.

```xml
<dependency>
    <groupId>io.github.laoshanxi</groupId>
    <artifactId>appmesh</artifactId>
    <version>3.2.13</version>
</dependency>
```

## Install from GitHub Packages

GitHub Packages is the private channel; Maven must send a GitHub token.

1. Create a classic personal access token with the `read:packages` scope.
2. Put this block in `~/.m2/settings.xml`:

```xml
<settings>
    <servers>
        <server>
            <id>github</id>
            <username>YOUR_GITHUB_USERNAME</username>
            <password>YOUR_GITHUB_TOKEN</password>
        </server>
    </servers>
    <profiles>
        <profile>
            <id>github</id>
            <repositories>
                <repository>
                    <id>github</id>
                    <url>https://maven.pkg.github.com/laoshanxi/app-mesh</url>
                    <releases>
                        <enabled>true</enabled>
                    </releases>
                    <snapshots>
                        <enabled>false</enabled>
                    </snapshots>
                </repository>
            </repositories>
        </profile>
    </profiles>
    <activeProfiles>
        <activeProfile>github</activeProfile>
    </activeProfiles>
</settings>
```

The repository `id` and the server `id` must both be `github`.

3. Add the dependency to your `pom.xml`:

```xml
<dependency>
    <groupId>io.github.laoshanxi</groupId>
    <artifactId>appmesh</artifactId>
    <version>3.2.13</version>
</dependency>
```

## Build from source

```shell
git clone https://github.com/laoshanxi/app-mesh.git
cd app-mesh/src/sdk/java
mvn package
```

## Usage

The client verifies the Engine's TLS certificate. On a self-signed deployment point the builder at the Engine's `ca.pem` with `.caCert("</path>/ca.pem")`.

```java
import appmesh.AppMeshClient;

AppMeshClient client = new AppMeshClient.Builder()
        .baseURL("https://127.0.0.1:6060")
        .build();
client.setBearerToken(System.getenv("APPMESH_BEARER_TOKEN"));

JSONObject app = new JSONObject().put("command", "echo hello from App Mesh");
Pair<Integer, String> result = client.runApp(app, 60);
System.out.println(result.getValue());
```

`runApp(app, maxTime, lifecycle)` adds the lifecycle in seconds (0 = server default). The daemon answers a sync run one 5 MiB output page at a time; the client reads the following pages itself, so the returned stdout is complete whatever its size. HTTP, TCP and WebSocket clients behave the same.

`runApp(app, maxTime, lifecycle, maxOutputBytes)` caps the returned output. When the output is larger, the call throws an `IOException` that names the run instance instead of returning a truncated result, and that instance stays readable on the server for 600 seconds.

```java
try {
    Pair<Integer, String> result = client.runApp(app, 60, 0, 16L * 1024 * 1024);
} catch (java.io.IOException e) {
    // output larger than 16 MiB: the remaining output is still on the named run instance
}
```

`AppMeshClientTCP` and `AppMeshClientWSS` speak the TCP (port 6062) and WebSocket (port 6063) transports. See the `appmesh` package javadoc for the full API.

When the daemon runs with `REST.SSL.SSLEnabled=false` (TLS terminated upstream), opt in to plaintext on the framed transports with `.plainTransport(true)`:

```java
AppMeshClientTCP tcp = new AppMeshClientTCP.Builder()
        .host("127.0.0.1").port(6062)
        .plainTransport(true)
        .build();

AppMeshClientWSS wss = new AppMeshClientWSS.Builder()
        .host("127.0.0.1").port(6063)
        .plainTransport(true)
        .build();
```

This dials plaintext TCP/WebSocket (`ws://`) and uses `http://` side channels instead of TLS; TLS remains the default.
