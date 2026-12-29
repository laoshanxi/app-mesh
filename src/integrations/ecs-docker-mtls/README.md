# Containerized App Mesh Deployment on 2 ECS Nodes (mTLS + Administrator-Local Token + Docker Container/Image Management)

## 1. Requirements

- Deploy App Mesh in containers on 2 ECS nodes.
- The control side (Java) accesses both ECS nodes through mTLS to manage Docker containers and images.
- The control side uses a Token for access. The Token must not be an administrator Token. It must use a dedicated restricted identity that has only the required API permissions.
- The administrator sets the Token lifetime (for example, 30 days or 1 month). The administrator can destroy, get, and replace the Token.
- Container management reuses the existing App Mesh App management capability. Add image management (pull, list, inspect, delete) and support private Docker registries.
- Minimize exposed ports and permissions. Administrator commands run only on the local node and do not use the HTTP API.
- Keep the Engine generic. Do not add a node-level "Docker only" switch or an abstract permission.

## 2. Design

### 2.1 Topology

```text
             Control side (Java + mTLS client certificate + restricted Token)
              │                                   │
   https://ecs1:6060 (mTLS)              https://ecs2:6060 (mTLS)
              │                                   │
     ┌────────▼────────┐                 ┌────────▼────────┐
     │ ECS1 container   │                 │ ECS2 container   │
     │ App Mesh :6060   │                 │ App Mesh :6060   │
     │   └─ agent       │                 │   └─ agent       │
     │ daemon :6062/6063│                 │ daemon :6062/6063│
     │  (not published  │                 │  (not published  │
     │   in container)  │                 │   in container)  │
     │ mount docker.sock│                 │ mount docker.sock│
     └─────────────────┘                 └─────────────────┘
```

- Each ECS node is a standalone node and has its own built-in authentication service (Dex listens on loopback only and is not exposed).
- Both nodes and the control side share one CA certificate set. mTLS is a transport check. The Engine still validates the Bearer Token on each request.
- The Engine architecture does not change: the App Mesh App model continues to manage the container lifecycle (register, enable, disable, restart, delete, logs, health check, and one-shot run). Add REST routes for Docker image management.

### 2.2 Port Minimization

| Port | Component | Published | Notes |
|---|---|---|---|
| 6060 | Go agent HTTPS REST | **Only published port** | The only entry for the Java control side: TLS + mTLS + Bearer |
| 6062 | daemon TCP API | No | Internal agent forwarding; reachable in the container |
| 6063 | daemon HTTPS/WSS | No | Internal agent forwarding; reachable in the container |
| 6061 | Prometheus | No | Off by default (0) |
| 6065/6066 | Dex issuer/telemetry | No | Loopback only |
| 6067/6068 | Dex admin API / dexuser UI | No | `APPMESH_AUTH_ADMIN_UI` is not enabled |
| 443 / 6070 | UI / MCP | Not started | Not deployed |

The security group allows only the fixed control-side IP address to access port `6060/tcp` on both ECS nodes.

### 2.3 Certificates and mTLS

- Use `scripts/gen-certs.sh` to generate one shared CA set:
  - Each node gets `work/ssl/{ca.pem,server.pem,server-key.pem,client.pem,client-key.pem}`.
  - The control side gets `control/{ca.pem,client.pem,client-key.pem}`.
  - Keep `ca-key.pem` offline. Do not put it on any node.
- The server certificate SAN on each node must contain the ECS IP address or DNS name that the control side uses. The generator adds only the SANs given with `--node`; add `127.0.0.1,localhost` explicitly for local loopback validation.
- Nodes start with `VerifyClient=true` and `VerifyServer=true`. All listeners require a client certificate.
- Private keys have mode 0600. Certificates have mode 0644. The owner in the container is UID 482. Certificates are startup configuration. Restart the container after a certificate rotation.

### 2.4 Identity, Token, and Least Privilege

**Dedicated non-administrator identity**: Use the built-in service principal `appmesh-container-agent` (a stable principal derived from `client_id`, not an administrator). The deployment script creates the dedicated role `docker-operator` and binds the principal to it. The role contains only these REST route permissions:

| Permission | API / Purpose |
|---|---|
| `app-reg` | `PUT /appmesh/apps/{name}` to register or update Docker applications |
| `app-control` | `POST /appmesh/apps/{name}/enable` and `/disable` to start or stop containers |
| `app-delete` | `DELETE /appmesh/apps/{name}` to delete containers |
| `app-run-sync` | One-shot synchronous container run |
| `app-view` / `app-output-view` | View applications and logs (including SSE follow) |
| `docker-image-view` | `GET /appmesh/docker/images`, `GET /appmesh/docker/images/inspect` |
| `docker-image-pull` | `POST /appmesh/docker/images/pull` |
| `docker-image-delete` | `DELETE /appmesh/docker/images` |
| `host-resource-view` | `GET /appmesh/resources` (CPU, memory, load; used to select a node) |

The role does not include `app-manage-all`, `app-view-all`, `file-*`, `config-*`, `principal-*`, `role-*`, `policy-set`, `host-forward`, `workflow-admin`, `label-*`, `namespace-set`, or other administrative permissions. The role manages only Docker applications that it registers (owner model).

**Administrator-local Token commands (new code)**:

```bash
# Run as the administrator inside the ECS container (also works on a native install)
docker exec ecs1 /opt/appmesh/script/appmesh-auth.sh \
  access-token issue appmesh-container-agent 30d monthly-token
docker exec ecs1 /opt/appmesh/script/appmesh-auth.sh access-token list
docker exec ecs1 /opt/appmesh/script/appmesh-auth.sh access-token replace <token-id> 12h
docker exec ecs1 /opt/appmesh/script/appmesh-auth.sh access-token revoke <token-id>
# Do the same on ecs2 with its container name (set by NODE_NAME)
```

- Lifetime format: `s/m/h/d/w/mo/y`, for example `30d`, `1mo` (30 days), or `1y`. The maximum is 3650 days.
- `issue` prints the Token to stdout once (format `ampt_<token_id>_<secret>`). It prints `token_id`, principal, and expiry time to stderr.
- Storage: `<WorkDir>/auth/tokens/<token_id>.token` (mode 0600, owner UID 482). The file contains only the SHA-256 hash, principal, label, creation time, and expiry time. It does not contain the plaintext Token.
- Validation: The Engine checks `Authorization: Bearer ampt_...` on each request. It checks that the file exists, the hash matches, the Token is not expired, and the principal is active. Then it applies the existing RBAC permissions of that principal. This path does not use Dex and does not depend on an admin Token.
- The command issues Tokens only for non-administrator principals. The script rejects admin/first-admin roles (default `appmesh-admin`), the `appmesh-maintenance` role, disabled or tombstoned principals, and `system:appmesh`. The daemon also rejects an `ampt_` Token when its principal holds administrative or control-plane permissions such as `app-manage-all`, `config-set`, `host-forward`, `file-download`, `file-upload`, `file-delete`, `principal-set`, `principal-delete`, `role-set`, `role-delete`, `policy-set`, `namespace-set`, `workflow-admin`, `workflow-secret`, `app-run-task`, `label-set`, or `label-delete`. External authentication mode does not accept this Token type. You can issue Tokens only on the built-in owner (a follower cannot issue Tokens; do not copy Token files to a follower).
- `revoke` deletes the file and the Token stops working immediately. `replace` creates a new Token and deletes the old Token. `list` does not show the secret.
- The Token is bound to `appmesh-container-agent`, so its permissions are the 10 permissions of `docker-operator`, not administrator permissions.
- The Java control side can use `node.<name>.token_file` to read an administrator-issued Token. It reads the file again if the file changes or if a request returns 401. The `client_id`/`secret_file` `client_credentials` method remains as an alternative for 30-minute Tokens.
- The command resolves `<WorkDir>` from `APPMESH_WORK_DIR`, `APPMESH_BaseConfig_WorkingDirectory`, or `BaseConfig.WorkingDirectory` in `config.yaml`, in that order, as the daemon does. The default is `<InstallDir>/work`.

### 2.5 Container and Image Management

- **Container management reuses App management**: Register a Docker container as an App (with `docker_image` set). Use the existing `/appmesh/apps*` APIs for the lifecycle. Every non-system container application gets its own `sandbox_workdir` under `<WorkDir>/workspaces/<principal>/<application>/`. `Docker.HostSecurityPolicy=enforce` (default) rejects privileged mode, host or shared namespaces, device rules, unsafe security options, any `CapAdd`, publish-all-ports, and host path bind mounts that resolve outside that workspace (named volumes and tmpfs stay allowed). Relative bind sources such as `./data:/data` resolve inside the workspace.
- **New image management APIs**:
  - `GET /appmesh/docker/images`: List local images (`id/repoTags/size/created`).
  - `GET /appmesh/docker/images/inspect?ref=<image>`: Inspect one image.
  - `POST /appmesh/docker/images/pull`: `{"image":"repo:tag","timeout_seconds":300,"registry":{"server":"...","username":"...","password":"..."}}`. Credentials apply to this pull only. The daemon does not send them to the container, log them, or write them to disk.
  - `DELETE /appmesh/docker/images?ref=<image>&force=1`: Remove an image.
- **Private Docker registries**:
  - Explicit pull: `image-pull <ref> --registry <server> --username <user> --password-file <file>`. The password does not appear in the command line history or logs.
  - Automatic pull on start: `register ... --registry-server <server> --registry-user <user> --registry-password-file <file>` writes the credentials to `secret_env` settings `APP_DOCKER_REGISTRY_SERVER/USER/PASSWORD`. The agent uses them only to pull the image.
- **Docker-only boundary**: By agreement, the Engine stays generic. There is no abstract `docker-only` permission and no node-level switch. The Engine enforces a logical constraint instead: a principal that has any `docker-image-*` permission and does not have `app-manage-all` is Docker-scoped. A Docker-scoped principal can register, update, run, and start only applications with `docker_image`. A native command application returns 403 Forbidden. This rule does not change `appmesh-admin`, workflow-runner, or container-agent roles. The current security measures are in 2.6.

### 2.6 Container and Host Hardening

- The container image runs with UID/GID `482` by default, `cap_drop: ALL`, and `no-new-privileges: true`.
- The administrator password comes from a read-only secret file mount (`APPMESH_ADMIN_PASSWORD_FILE`).
- Only port 6060 is published. The security group limits the source IP address.
- `Docker.HostSecurityPolicy: enforce` (default) rejects high-risk settings such as `--network host` and confines host path bind mounts to the container application's `sandbox_workdir`.
- The control-side certificate has mode 0644. Private keys, Token files, and machine credentials have mode 0600.

## 3. Deployment Steps

### 3.1 Prerequisites

- 2 ECS nodes (Linux) with Docker and the `docker compose` plugin.
- Control side: JDK 11+ and Maven.
- Operations machine: `openssl` and `bash`.
- ECS security group: only the control-side IP address can access `6060/tcp` on both nodes.

### 3.2 Generate Certificates

```bash
cd src/integrations/ecs-docker-mtls
./scripts/gen-certs.sh \
  --out ./certs \
  --node ecs1=10.0.0.11,ecs1.internal \
  --node ecs2=10.0.0.12,ecs2.internal \
  --control control
```

- Replace `10.0.0.11/10.0.0.12` with the IP address or DNS name that the control side uses to access each ECS node. For public access, include the public address.
- Distribution:
  - `certs/nodes/ecs1/*` → ECS1 `<deployment dir>/work/ssl/`
  - `certs/nodes/ecs2/*` → ECS2 `<deployment dir>/work/ssl/`
  - `certs/control/*` → control side `/opt/appmesh-control/certs/`
- Keep `ca-key.pem` offline and remove it from the deployment machine.

### 3.3 Build Linux Binaries in the ubuntu22 Build Image (run once on the operations machine, at the repository root)

By agreement, do not rebuild the App Mesh image. Use `laoshanxi/appmesh:build_ubuntu22` to build the daemon and agent binaries, then replace the files in the container:

```bash
cd <repository root>
docker run --rm -v $(pwd):/src -w /src laoshanxi/appmesh:build_ubuntu22 \
  sh -c 'cmake -B build_linux -G Ninja -DOPENSSL_ROOT_DIR=/usr/local/ssl \
    -DCMAKE_BUILD_TYPE=Release -DAPPMESH_NO_TESTS=1 && \
    cmake --build build_linux --target appmesh agent --parallel "$(nproc)"'
# Outputs:
#   build_linux/src/daemon/appmesh
#   build_linux/src/agent/agent
# Updated script:
#   src/apps/identity/appmesh-auth.sh
```

Copy `appmesh`, `agent`, and `appmesh-auth.sh` to `/opt/appmesh-docker/bin/` on each ECS node and run `chmod 0755`. Compose mounts these three files read-only over the matching paths in the image (`LD_LIBRARY_PATH=/opt/appmesh/lib` uses the libraries in the image).

### 3.4 Deploy ECS Nodes (run on each ECS node)

```bash
sudo mkdir -p /opt/appmesh-docker/{bin,work/ssl,secrets}
sudo cp -r src/integrations/ecs-docker-mtls/{docker-compose.yml,scripts} /opt/appmesh-docker/
sudo cp build_linux/src/daemon/appmesh /opt/appmesh-docker/bin/appmesh
sudo cp build_linux/src/agent/agent /opt/appmesh-docker/bin/agent
sudo cp src/apps/identity/appmesh-auth.sh /opt/appmesh-docker/bin/appmesh-auth.sh
sudo chmod 755 /opt/appmesh-docker/bin/*
sudo cp certs/nodes/ecs1/* /opt/appmesh-docker/work/ssl/
sudo chmod 644 /opt/appmesh-docker/work/ssl/ca.pem /opt/appmesh-docker/work/ssl/server.pem /opt/appmesh-docker/work/ssl/client.pem
sudo chmod 600 /opt/appmesh-docker/work/ssl/*-key.pem
printf 'replace-with-a-strong-admin-password\n' | sudo tee /opt/appmesh-docker/secrets/admin-password >/dev/null
sudo chmod 600 /opt/appmesh-docker/secrets/admin-password
sudo chown -R 482:482 /opt/appmesh-docker/work /opt/appmesh-docker/secrets
cd /opt/appmesh-docker
sudo tee .env >/dev/null <<EOF
NODE_NAME=ecs1
APPMESH_IMAGE=laoshanxi/appmesh:latest
LISTEN_BIND=0.0.0.0
PUBLIC_PORT=6060
DOCKER_GID=$(stat -c '%g' /var/run/docker.sock)
EOF
sudo docker compose up -d
sudo docker logs --tail 30 ecs1
```

- For the second ECS node, use `NODE_NAME=ecs2` and `certs/nodes/ecs2/`.
- The log shows `Docker agent channel verified`. `docker port ecs1` shows only `6060/tcp`.

### 3.5 Bind the docker-operator Role (run once on each ECS node)

```bash
cd /opt/appmesh-docker
sudo ./scripts/apply-docker-role.sh ecs1
```

The script stops the container, edits `work/config/authorization.yaml` while the service is stopped, adds the `docker-operator` role, binds the `appmesh-container-agent` principal to it, and starts the container. The daemon rewrites the policy file on exit, so you must edit the file while the service is stopped. The script is idempotent.

### 3.6 Administrator Signs In on the ECS Node and Issues a Token

Run this as the administrator on the local ECS node (or over SSH from the control side). Stdout contains only the Token. Stderr contains `token_id/principal/expires_at`:

```bash
# On ECS1:
sudo docker exec ecs1 /opt/appmesh/script/appmesh-auth.sh \
  access-token issue appmesh-container-agent 1mo ecs1-control \
  > /tmp/ecs1.token
sudo chmod 600 /tmp/ecs1.token
# Copy /tmp/ecs1.token to the control side /opt/appmesh-control/tokens/ecs1.token
# (owner: the user that runs Java, mode 0600)

# List, revoke, or replace (on ECS1):
sudo docker exec ecs1 /opt/appmesh/script/appmesh-auth.sh access-token list
sudo docker exec ecs1 /opt/appmesh/script/appmesh-auth.sh access-token replace <token-id> 1mo
sudo docker exec ecs1 /opt/appmesh/script/appmesh-auth.sh access-token revoke <token-id>
```

Do the same on ECS2 to create `ecs2.token`. The command issues Tokens only for non-administrator service principals such as `appmesh-container-agent`. It rejects `appmesh-automation`, admin/first-admin roles, disabled principals, and system principals.

### 3.7 Control-Side Configuration and Build

Create the directories on the control side and copy the certificates and Tokens. Use the normal user that runs Java, not root:

```bash
mkdir -p /opt/appmesh-control/{certs,tokens,secrets}
# Copy certs/control/{ca.pem,client.pem,client-key.pem} from the operations machine to /opt/appmesh-control/certs/
chmod 644 /opt/appmesh-control/certs/ca.pem /opt/appmesh-control/certs/client.pem
chmod 600 /opt/appmesh-control/certs/client-key.pem
# Write the Tokens issued by the ECS administrators to tokens/ecs1.token and tokens/ecs2.token
chmod 600 /opt/appmesh-control/tokens/*.token
```

`/opt/appmesh-control/control.properties`:

```properties
tls.ca=/opt/appmesh-control/certs/ca.pem
tls.cert=/opt/appmesh-control/certs/client.pem
tls.key=/opt/appmesh-control/certs/client-key.pem
node.ecs1.url=https://10.0.0.11:6060
node.ecs1.token_file=/opt/appmesh-control/tokens/ecs1.token
node.ecs2.url=https://10.0.0.12:6060
node.ecs2.token_file=/opt/appmesh-control/tokens/ecs2.token
http.read_timeout_ms=3700000

# Alternative: use a 30-minute client_credentials Token instead of the administrator-issued Token
# node.ecs1.client_id=appmesh-container-agent
# node.ecs1.secret_file=/opt/appmesh-control/secrets/ecs1-container-agent-client
```

Build:

```bash
cd src/integrations/ecs-docker-mtls/java-control
# If this repository SDK 3.2.10 is not published, install the local SDK first:
(cd ../../../sdk/java && mvn -q -DskipTests install)
mvn -q package dependency:copy-dependencies -DincludeScope=runtime -DoutputDirectory=target/lib
```

## 4. Java Control-Side Usage

```bash
JAVA=/path/to/jdk/bin/java
CP="target/classes:target/lib/*"
CFG=/opt/appmesh-control/control.properties
$JAVA -cp "$CP" control.AppControl --config $CFG <action> ...
```

Each operation runs on both configured nodes in order. On failure, it prints `[node name] error` and returns a non-zero exit code.

### 4.1 Permission Check

| Command | Description |
|---|---|
| `permissions` | Show the current Token's principal, roles, and effective permissions (should be the 10 permissions of `docker-operator`, including `host-resource-view`) |
| `resources` | Show CPU load and memory for each ECS node: `cpu_cores`, `effective_cpus`, `load_1m/5m/15m`, `mem_total_mb`, `mem_available_mb`, `mem_used_pct` |

All commands accept `--node <name>` to run on one node only (for example, after checking `resources`), such as:

```bash
$JAVA -cp "$CP" control.AppControl --config $CFG resources
$JAVA -cp "$CP" control.AppControl --config $CFG --node ecs1 register app1 nginx:1.27 "nginx -g 'daemon off;'"
```

### 4.2 Container Management (reuses the App API)

| Task | Command |
|---|---|
| List containers | `list` |
| Details | `status <app>` |
| Health check | `health <app>` |
| Register/update (start by default) | `register web nginx:1.27 "nginx -g 'daemon off;'" --port 8080:80` |
| Register without start | `register app img "cmd" --no-start` (`enabled=false`) |
| Update definition | `update <app> <image> <command> [options]` |
| Start / stop / restart | `start <app>` / `stop <app>` / `restart <app>` |
| Delete | `delete <app>` |
| Logs | `logs <app>`; follow `logs <app> --follow 30` (SSE stream) |
| One-shot run | `run alpine:latest "sh -c 'echo hello'" --timeout 60` (image must exist locally) |

Common `register` options:

- `--port [ip:]hostPort:containerPort[/proto]` (repeatable)
- `--volume ./data:/container:rw` (repeatable; `./path` resolves inside the application `sandbox_workdir`, an absolute path must resolve inside it, and a plain name is a Docker named volume)
- `--network bridge|host|none|<name>` (`host` and other high-risk modes are rejected by `HostSecurityPolicy`)
- `--env KEY=VALUE`, `--secret-env KEY=VALUE` (`secret_env` is stored encrypted and not shown in responses)
- `--health-cmd "CMD"`, `--description TEXT`
- `--memory-mb N`, `--cpus N` (write to Docker `HostConfig.Memory/NanoCpus`)
- `--restart always|no` (`always` maps to App Mesh `behavior.exit=keepalive`)
- `--registry-server S --registry-user U --registry-password-file F` (credentials for automatic pull from a private registry, saved in `secret_env`)

### 4.3 Image Management (new API)

| Task | Command |
|---|---|
| List local images | `images` |
| Inspect an image | `image-inspect alpine:latest` |
| Pull a public image | `image-pull alpine:latest` |
| Pull a private image | `image-pull registry.example.com/team/app:1.2 --registry registry.example.com --username deployer --password-file /opt/appmesh-control/secrets/registry-password` |
| Remove an image | `image-remove alpine:latest [--force]` |

The pull result returns `ok`, `alreadyPresent`, and `progress`. A failure returns 502 with an error message. You can also give the password with `--password-env VAR` in an environment variable. It does not appear in the command line.

## 5. Operations

- **Token rotation**: `access-token replace <token-id> <ttl>` creates a new Token and deletes the old Token (it uses a lock and rolls back the new file if deleting the old file fails). If the command is interrupted, use `list` to check for a remaining Token and use `revoke` to remove it. Write the new Token to the control-side `token_file`. The Java side reads the file again after a 401 or a file change. The old Token stops working immediately.
- **Token revocation**: `access-token revoke <token-id>` deletes the hash file. The next request returns 401. `access-token list` shows the state and expiry time of all Tokens and does not show secrets.
- **Token expiry**: The Engine checks `expires_at` on each request. An expired Token returns 401. The file stays until a revoke or cleanup.
- **Client credential rotation** (alternative `client_credentials` mode only): Change `secret=` in `work/auth/secrets/container-agent-client`, restart the node, and update the control-side `secret_file` and Token.
- **Certificate rotation**: Replace the five files in `work/ssl` (owner 482, private keys 0600) and restart the container. Replace the control-side certificates too.
- **Private registry password rotation**: Update the application `secret_env` (register again) or the control-side `--password-file`.

## 6. Local Validation Record

Validation environment: macOS + Docker Desktop; 2 App Mesh containers (ecs1:16060 and ecs2:16061 map to container port 6060); base image `laoshanxi/appmesh:latest`; read-only mounts of the `appmesh` and `agent` binaries built in the ubuntu22 image and of `appmesh-auth.sh`; shared CA; `VerifyClient=true`; host Docker socket mounted.

Verified results:

1. **mTLS**: Access to port 6060 without a client certificate fails (HTTP 000). Access with the control-side certificate succeeds. Access without a Token returns 401.
2. **Ports**: `docker port` shows only `6060/tcp`. Ports 6062/6063/6065 and others are not published.
3. **Dedicated identity and permissions**: `apply-docker-role.sh` creates `docker-operator` and binds `appmesh-container-agent`. The Token `permissions` contain 10 entries (6 `app-*` + 3 `docker-image-*` + `host-resource-view`), `roles=["docker-operator"]`, and it is not an administrator. Access to `/appmesh/config`, `/appmesh/principals`, `/appmesh/roles`, `PUT /appmesh/roles/...`, `/appmesh/files`, and `/appmesh/cluster/nodes` all return 403.
4. **Administrator Token commands**:
   - `access-token issue appmesh-container-agent 1mo` creates `ampt_<id>_<secret>`. Stderr shows `token_id/principal/expires_at` (1 month later). The file contains only the hash (0600).
   - A 2-second Token returns 200 immediately. After 3 seconds it returns 401 (`access token is invalid or expired`).
   - After `replace`, the old Token returns 401 and the new Token returns 200. After `revoke`, the Token returns 401 immediately. `list` shows the state and does not show the secret.
   - Granting an administrative permission such as `config-set` to the bound role makes the existing `ampt_` Token return 401.
5. **Container management (reuses the App API)**: `register --no-start --env ...`, `list`, `start`, `health`, `status`, `logs`, `run` (one-shot), `stop`, `restart`, and `delete` all succeed on both nodes. `HostSecurityPolicy=enforce` rejects `--network host`, host binds outside `sandbox_workdir` such as `--volume /etc:/hostetc:ro`, and `metadata.HostConfig.CapAdd` entries; relative `./data:/data` workspace binds and named volumes are accepted.
6. **Image management**: `images`, `image-inspect alpine:latest`, `image-pull` (pulls `hello-world`), and `image-remove` all succeed.
7. **Private registry**: A local `registry:2` with htpasswd on `127.0.0.1:15000` hosts a private image. A pull with a wrong password returns 502/401 Unauthorized. A pull with the correct password succeeds. `register --registry-server/--registry-user/--registry-password-file` pulls and starts the container. Checks of the container log, the application definition, and `server.log` find no plaintext password (0 hits).
8. **Host resources**: `resources` returns `host/cpu_cores/effective_cpus/load_1m/5m/15m/mem_total_mb/mem_available_mb/mem_used_pct` for both nodes. The two local nodes share the Docker Desktop host, so the values are equal. In production, each ECS node is independent.
9. **Workflow client certificate**: The earlier validation run observed the system App `workflow` restarting under `VerifyClient=true` because it did not present a client certificate. The workflow engine now presents `<WorkDir>/ssl/client.pem` and `client-key.pem`; Go unit tests cover the mutual TLS handshake.
10. **SSE Token revocation**: An open `logs --follow` SSE stream opened with a 60-second `ampt_` Token closes after the Token is revoked (measured 12 seconds, the next heartbeat).

The Docker-scoped native application rejection and the `config.yaml` `WorkingDirectory` resolution were verified in a later run. Unit tests cover the Docker host security policy and workspace bind resolution; local validation covers the SSE heartbeat re-check.

## 7. Known Limitations

- Local access Tokens work only on transports that send a Bearer Token on each request, such as HTTP and TCP. A WSS session fixes the principal at the handshake, so the handshake rejects `ampt_` Tokens. This prevents a revoked or expired Token from continuing on an old connection. HTTP SSE streams re-check the Bearer Token on each heartbeat (15 seconds) and close when the Token is revoked or expires.
- In the local validation, both nodes share one Docker Desktop Docker engine. In production, each ECS node has its own Docker engine.
- Tokens are node-local. Each independent node issues and revokes its own Tokens. The control side configures one Token file per node.
