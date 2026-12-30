# Node Task Matrix: App Mesh Multi-Scenario Deployment and Control

Five App Mesh nodes run five deployment scenarios. One Java control side drives all of them: task lifecycle, task metadata, kill control, resource limits, image management, batch load, and WebSocket events with gateway-cut recovery.

## 1. Scenario Matrix

| Scenario | Node | Deployment | Task type | Transport | Identity |
|---|---|---|---|---|---|
| 1 | ecs1 | Container, Docker socket mounted | Docker container, one container per task | mTLS | `ampt_` token, `docker-operator` |
| 2 | ecs2 | Container, Docker socket mounted | Docker container, one container per task | One-way TLS | `ampt_` token, `docker-operator` |
| 3 | ecs3 | Native (systemd) | Native command (shell, python) | mTLS | `ampt_` token, `task-operator` |
| 4 | ecs4 | Native (systemd) | Native command (shell, python) | Plain HTTP behind an enterprise gateway | `ampt_` token, `task-operator` |
| 5 | ecs5 | Native (systemd) | Native command (shell, python) | One-way TLS; events over WSS through a gateway proxy | `client_credentials` token, `task-operator` |

Design rules:

- Each task is one App. The control side registers, identifies, and kills tasks through the App model.
- Every request carries a Bearer token. The engine never disables authentication. A node without TLS (scenario 4) still requires a token; the transport security belongs to the gateway in front of it.
- The engine stays generic. There is no node-level "Docker only" switch. A node without a Docker endpoint rejects Docker applications at registration time.
- Native nodes never mount the Docker socket and have no Docker group.

## 2. Topology

```text
            Control side (Java, per-node TLS + per-node token)
             │          │          │          │          │
   https://ecs1    https://ecs2   https://ecs3  http://ecs4   https://ecs5
        mTLS          TLS            mTLS        plain(gw)      TLS
             │          │          │          │          │
    ┌────────▼───┐ ┌────▼─────┐ ┌──▼───────┐ ┌─▼──────┐ ┌─▼──────────┐
    │ ecs1 ctr   │ │ ecs2 ctr │ │ ecs3 nat │ │ecs4 nat│ │ ecs5 native│
    │ docker.sock│ │docker.sock│ │ no Docker│ │no Dock │ │ no Docker  │
    │ :6060      │ │ :6060    │ │ :6060    │ │ :6060  │ │ :6060      │
    └────────────┘ └──────────┘ └──────────┘ └────────┘ └─┬──────────┘
                                                          │ gateway (TCP proxy)
                                                    wss://ecs5:6063 → daemon :6063
```

- Scenario 1, 2 nodes manage Docker containers through the mounted Docker socket.
- Scenario 3, 4, 5 nodes run native applications as child processes of the daemon.
- Scenario 5 publishes the daemon WebSocket listener (6063) only through the gateway proxy service (`docker-compose.ws.yml`). The Go agent on 6060 does not forward WebSocket upgrades, so WSS clients must reach 6063 directly or through the gateway.
- Every node is standalone with its own built-in authentication service (Dex, loopback only).

## 3. Ports

| Port | Component | Published | Notes |
|---|---|---|---|
| 6060 | Go agent HTTPS REST | **Only published port** (all nodes) | Entry for the control side: TLS + Bearer |
| 6063 | daemon WSS | Scenario 5 only, through the gateway | Event subscriptions; the agent does not proxy WebSocket |
| 6062 | daemon TCP API | No | Internal agent forwarding |
| 6061 | Prometheus | No | Off by default (0) |
| 6065-6068 | Dex listeners | No | Loopback only |
| 443 / 6070 | UI / MCP | Not started | Not deployed |

The security group allows only the control-side IP (or the gateway) to reach the published ports.

## 4. TLS Modes

The compose files expose the TLS mode through `.env`:

| Scenario | `SSL_ENABLED` | `VERIFY_CLIENT` | Certificates in `work/ssl` |
|---|---|---|---|
| 1, 3 (mTLS) | true (default) | true (default) | ca/server/client, five files |
| 2, 5 (TLS) | true (default) | **false** | Server side only; the control side needs only the CA |
| 4 (plain) | **false** | ignored | None. The daemon ignores all certificate paths and serves plaintext |

```bash
./scripts/gen-certs.sh --out ./certs \
  --node ecs1=10.0.0.11,ecs1.internal \
  --node ecs2=10.0.0.12 \
  --node ecs3=10.0.0.13 \
  --node ecs5=10.0.0.15 \
  --control control
```

- The server certificate SAN must contain the address the control side uses. Add `127.0.0.1,localhost` for local validation.
- Scenario 4 needs no certificate.
- Keep `ca-key.pem` offline. Private keys are mode 0600, certificates 0644.

## 5. Identity and Least Privilege

Both operator roles bind the built-in service principal `appmesh-container-agent` (stable, never an administrator). The bound role decides what the token can do.

**`docker-operator`** (scenario 1, 2) - 10 permissions:

| Permission | Purpose |
|---|---|
| `app-reg` | `PUT /appmesh/apps/{name}` register or update Docker applications |
| `app-control` | `enable` / `disable` to start or stop containers |
| `app-delete` | `DELETE /appmesh/apps/{name}` to remove containers |
| `app-run-sync` | One-shot synchronous container run |
| `app-view` / `app-output-view` | View applications and logs (including SSE follow) |
| `docker-image-view` / `docker-image-pull` / `docker-image-delete` | Image list, pull, remove |
| `host-resource-view` | `GET /appmesh/resources` |

**`task-operator`** (scenario 3, 4, 5) - 7 permissions: `app-reg`, `app-control`, `app-delete`, `app-run-sync`, `app-view`, `app-output-view`, `host-resource-view`. No `docker-image-*` permission keeps the principal outside the Docker scope, so it registers native command applications. Event subscription follows the owner model: the principal may subscribe to applications it registered.

Neither role holds any administrative permission. Each role manages only the applications it registers (owner model).

**Scope enforcement, both directions**:

- A Docker-scoped principal (any `docker-image-*` without `app-manage-all`) can register only `docker_image` applications. A native application returns 403.
- A node without a Docker endpoint rejects a `docker_image` application with HTTP 400 (`no Docker endpoint on this node`).

**Tokens**:

| Scenario | Token type | Lifetime |
|---|---|---|
| 1-4 | Administrator-issued local token `ampt_<id>_<secret>` | Set by the administrator (for example 30d) |
| 5 | Dex `client_credentials` JWT | 30 minutes, auto-renewed by the control side |

WSS handshakes reject `ampt_` tokens (the session fixes the principal at the handshake), so the WSS node uses the machine credential flow. Token commands on the node:

```bash
# Container node:  docker exec ecs1 /opt/appmesh/script/appmesh-auth.sh ...
# Native node:     sudo /opt/appmesh/script/appmesh-auth.sh ...
appmesh-auth.sh access-token issue appmesh-container-agent 1mo ecs1-control   # prints the token once
appmesh-auth.sh access-token list
appmesh-auth.sh access-token replace <token-id> 12h                            # rotate
appmesh-auth.sh access-token revoke <token-id>                                 # immediate 401
appmesh-auth.sh service-client-secret appmesh-container-agent                  # machine credential for WSS
```

`<token-id>` is the hex id from `issue` stderr (or the second field of `ampt_<id>_<secret>`), not the label. Tokens are node-local and stored as SHA-256 hashes (`<WorkDir>/auth/tokens/`, mode 0600).

## 6. Task Model

### 6.1 Task Correlation Metadata

Every task carries a `metadata` JSON object. The control side attaches it at registration (`--metadata '{"task_id":"T-1001","job":"..."}'`; batch actions attach `task/type/mode/control` automatically) and reads it back with `status` or `list`.

- The daemon persists `metadata` with the application and returns it to every principal that may view the application. The body limit is 4 MiB.
- For native applications the daemon also feeds `metadata` to the process as stdin. Treat it as non-secret and do not combine it with `stdin: pipe` (the daemon rejects that combination).
- For Docker applications `metadata` doubles as the container definition (`HostConfig` lives there); the task fields coexist with it.

### 6.2 Task Results and Termination

The control side retrieves a task result (exit code plus log output) through four channels:

| Channel | Exit code | Log output |
|---|---|---|
| One-shot run (`run`, `run-native`) | Return value of the synchronous call | Return value of the synchronous call |
| Registered task, self-exited | `result <app>` (`X-Exit-Code` on the output query) | `result <app>` / `logs <app>` |
| Registered task, `stop` | WSS EXIT event payload `exit_code` (the REST output endpoint reports no code after stop) | `logs <app>` (output files stay) |
| Registered task, `kill` | Not retrievable; the App is removed and a follow-up 404 confirms the kill | Removed with the App |

Termination actions:

| Action | Native process | Docker container |
|---|---|---|
| `kill <app>` (= DELETE) | Immediate SIGKILL to the process group; the App is removed | Graceful stop (default 10s grace), then the container is removed |
| `stop <app>` (= disable) | SIGKILL; the App definition stays | Graceful stop; the App stays |

- DELETE removes the application and its subscriptions. An event watcher does not receive the EXIT event for a killed task. To terminate while keeping the exit evidence, subscribe first, then `stop` (the EXIT event carries `exit_code=9` for a native SIGKILL), then `delete`.
- A self-exited task keeps its App record, so `result` works at any later time (`register-native job "..." ; sleep; result job` returns `exit=N` plus output). A task that exits 0 through `behavior.exit=keepalive` or an interval schedule restarts; only Continuous single-run tasks keep their final code queryable this way.
- Kill and stop report forced termination as exit code 9 (`FORCED_TERMINATION_EXIT_CODE`).

### 6.3 Native Task Execution

- A task is a `command` string with `shell: true`. The daemon writes a shell script (`cd <workdir>; <command>`) and runs it as a child process.
- Every application owns a `sandbox_workdir` under `<WorkDir>/workspaces/<principal_hash>/<application>/`.
- `--env` and `--secret-env` set the environment; `--secret-env` is stored encrypted.
- `--interval seconds` re-runs the command periodically; the App stays the single task definition.
- `health_check_cmd` runs as a process on the node. A native task without a health command is healthy while it runs.

### 6.4 Resource Limits (cgroups)

`register-native --memory-mb N --cpu-shares N` writes `resource_limit.{memory_mb, cpu_shares}`. The daemon enforces the limits with cgroup v1 or v2:

- Enforcement needs cgroup delegation on the host (v2 delegated root, initialized at daemon startup). Without delegation the daemon rejects the registration with HTTP 400 (`resource_limit requires cgroup delegation ...`). Containers without a delegated cgroup hierarchy therefore verify the guard, not the enforcement.
- A native process that exceeds `memory_mb` is OOM-killed by the kernel (SIGKILL, reported as signal 9). `cpu_shares` is a relative weight (2-262144).
- Docker applications use `--memory-mb` / `--cpus` instead; they map to `HostConfig.Memory` and `HostConfig.NanoCpus` in the container definition.

### 6.5 Container and Image Management (scenario 1, 2)

- Container management reuses the App model. `Docker.HostSecurityPolicy=enforce` (default) rejects privileged mode, host or shared namespaces, unsafe security options, `CapAdd`, publish-all-ports, and host path bind mounts outside the application `sandbox_workdir`.
- Image APIs: `GET /appmesh/docker/images`, `GET /appmesh/docker/images/inspect?ref=`, `POST /appmesh/docker/images/pull` (credentials apply to this pull only), `DELETE /appmesh/docker/images?ref=`.
- Private registries: explicit pull with `--registry/--username/--password-file`, or automatic pull on start through the `secret_env` keys `APP_DOCKER_REGISTRY_SERVER/USER/PASSWORD`.

## 7. Deployment

### 7.1 Prerequisites

- ecs1, ecs2: Linux with Docker and the compose plugin.
- ecs3-ecs5: Linux with systemd (native install). A container without the Docker socket can stand in for local validation.
- Control side: JDK 11+ and Maven.

### 7.2 Container Nodes (ecs1, ecs2)

```bash
sudo mkdir -p /opt/appmesh-docker/{work/ssl,secrets}
sudo cp -r src/integrations/node-task-matrix/{docker-compose.yml,scripts} /opt/appmesh-docker/
sudo cp certs/nodes/ecs1/* /opt/appmesh-docker/work/ssl/
sudo chmod 644 /opt/appmesh-docker/work/ssl/{ca,server,client}.pem
sudo chmod 600 /opt/appmesh-docker/work/ssl/*-key.pem
printf 'strong-admin-password\n' | sudo tee /opt/appmesh-docker/secrets/admin-password >/dev/null
sudo chown -R 482:482 /opt/appmesh-docker/work /opt/appmesh-docker/secrets
cd /opt/appmesh-docker
sudo tee .env >/dev/null <<EOF
NODE_NAME=ecs1
COMPOSE_PROJECT_NAME=ecs1
APPMESH_IMAGE=laoshanxi/appmesh:latest
LISTEN_BIND=0.0.0.0
PUBLIC_PORT=6060
DOCKER_GID=$(stat -c '%g' /var/run/docker.sock)
EOF
sudo docker compose up -d
```

Scenario 2 adds `VERIFY_CLIENT=false` in `.env`.

### 7.3 Native Nodes (ecs3-ecs5)

Production (package install):

```bash
sudo dpkg -i appmesh_<version>_amd64.deb

# ecs3 (mTLS): install the certificate set and require client certificates.
sudo cp certs/nodes/ecs3/* /opt/appmesh/work/ssl/
sudo chmod 600 /opt/appmesh/work/ssl/*-key.pem
sudo tee /opt/appmesh/appmesh.default >/dev/null <<'EOF'
APPMESH_REST_SSL_SSLEnabled=true
APPMESH_REST_SSL_VerifyClient=true
APPMESH_REST_RestListenAddress=0.0.0.0
APPMESH_ADMIN_PASSWORD_FILE=/opt/appmesh/secrets/admin-password
EOF

# ecs5 (TLS + WSS): VerifyClient=false. Publish 6063 only through the gateway
# (firewall the daemon port; the gateway owns the access path).

# ecs4 (plain): SSL off, no certificates.
sudo tee /opt/appmesh/appmesh.default >/dev/null <<'EOF'
APPMESH_REST_SSL_SSLEnabled=false
APPMESH_REST_RestListenAddress=0.0.0.0
APPMESH_ADMIN_PASSWORD_FILE=/opt/appmesh/secrets/admin-password
EOF

printf 'strong-admin-password\n' | sudo tee /opt/appmesh/secrets/admin-password >/dev/null
sudo chmod 600 /opt/appmesh/secrets/admin-password
sudo systemctl enable --now appmesh
```

Local validation stand-in: copy `docker-compose.native.yml` as `docker-compose.yml`, set `NODE_NAME` and `PUBLIC_PORT`, and run `docker compose up -d`. For scenario 5, add the overlay and publish the WSS port through the gateway:

```bash
docker compose -f docker-compose.yml -f docker-compose.ws.yml up -d   # WS_PUBLIC_PORT in .env
```

`docker-compose.ws.yml` runs a gateway service (a minimal TCP forwarder from the same App Mesh image). Restarting the gateway container simulates a gateway flash cut.

### 7.4 Bind the Operator Role (once per node)

```bash
sudo ./scripts/apply-role.sh ecs1 docker                 # container nodes
sudo ./scripts/apply-role.sh ecs3 task                   # container stand-in nodes
sudo ./scripts/apply-role.sh --file /opt/appmesh/work/config/authorization.yaml task   # native installs
```

The script stops the service, edits `<WorkDir>/config/authorization.yaml`, writes the role, binds `appmesh-container-agent`, and starts the service (the daemon rewrites the policy on exit, so the edit happens while stopped). It is idempotent and ignores YAML document markers.

### 7.5 Issue Credentials per Node

```bash
# Scenario 1-4 (ampt_ token; run as administrator on the node):
docker exec ecs1 /opt/appmesh/script/appmesh-auth.sh \
  access-token issue appmesh-container-agent 1mo ecs1-control > /tmp/ecs1.token

# Scenario 5 (machine credential for client_credentials):
docker exec ecs5 /opt/appmesh/script/appmesh-auth.sh \
  service-client-secret appmesh-container-agent > /opt/appmesh-control/secrets/ecs5-client.secret
```

Copy each artifact to the control side (owner: the Java user, mode 0600).

### 7.6 Control-Side Configuration and Build

See `java-control/control.properties.example`. Key points:

- `tls.*` are defaults for every https node; `node.<name>.ca/.cert/.key` override them; an explicitly empty value opts out of the client certificate (scenarios 2, 5).
- `node.<name>.mode=native` makes the batch actions generate native command payloads.
- `node.<name>.ws_port` enables the WSS `watch` action (scenario 5).
- Scenario 4 uses `http://` without certificates; `client_credentials` requires https, so plain nodes must use `token_file`.

```bash
cd src/integrations/node-task-matrix/java-control
(cd ../../../sdk/java && mvn -q -DskipTests install)   # once, if SDK 3.2.10 is not published
mvn -q package dependency:copy-dependencies -DincludeScope=runtime -DoutputDirectory=target/lib
```

## 8. Java Control-Side Usage

```bash
JAVA=/path/to/jdk/bin/java
CP="target/classes:target/lib/*"
CFG=/opt/appmesh-control/control.properties
$JAVA -cp "$CP" control.AppControl --config $CFG [--node <name>] <action> ...
```

Every action runs on all configured nodes unless `--node` selects one. A failure prints `[node] error` and returns a non-zero exit code.

### 8.1 Inspection

| Command | Description |
|---|---|
| `permissions` | Token principal, roles, effective permissions |
| `resources` | CPU load and memory per node |
| `list` | Applications with image, state, and metadata column |

### 8.2 Container Tasks (scenario 1, 2)

| Task | Command |
|---|---|
| Register/update | `register web nginx:1.27 "nginx -g 'daemon off;'" --port 8080:80` |
| Lifecycle | `start/stop/restart/delete/kill <app>` |
| Logs | `logs <app>`; follow: `logs <app> --follow 30` (SSE) |
| One-shot | `run alpine:latest "sh -c 'echo hello'" --timeout 60 --metadata '{"task_id":"..."}'` |

Options include `--port --volume --network --env --secret-env --health-cmd --description --metadata --memory-mb --cpus --restart --no-start --registry-*`.

### 8.3 Native Tasks (scenario 3-5)

| Task | Command |
|---|---|
| Register | `register-native worker "python3 -u job.py" --metadata '{"task_id":"T-1"}'` |
| Environment | `register-native probe 'echo marker=$M; sleep 300' --env M=ok` |
| Periodic | `register-native tick "echo tick" --interval 2` |
| cgroup limits | `register-native job "..." --memory-mb 512 --cpu-shares 1024` |
| Kill | `kill <app>` |
| Task result | `result <app>` (exit code plus log output; exit code needs the task to self-exit) |
| One-shot | `run-native "python3 -c 'print(6*7)'" --timeout 60` |

### 8.4 Batch Load (all scenarios)

| Task | Command |
|---|---|
| One-shot burst | `batch-run --tasks 100 --concurrency 8 --type python --cleanup` |
| Long-running fleet | `register-many --count 30 --seconds 300` |
| Delete fleet | `delete-many --prefix load` |

- Docker nodes run one container per task (`--image`, default `alpine:latest`; `--type python` defaults to `python:3.12-alpine`; the image is pulled on demand).
- Native nodes run `echo <marker>` or `python3 -c "print('<marker>')"` per task.
- Every task is named `<prefix>-<n>` and carries metadata (`task/type/mode/control`).
- `batch-run` verifies exit code 0 and the output marker, then prints `ok/badExit/badOutput/failed`, throughput, and latency min/avg/max. `--cleanup` deletes each task App right after verification.

### 8.5 WebSocket Events (scenario 5)

| Task | Command |
|---|---|
| Subscribe and watch | `watch <app> --seconds 30 --events START,EXIT --until EXIT` |

`watch` connects through the gateway to the daemon WSS listener, subscribes, prints each event (`type= app= seq= ts=` plus `exit_code=` for EXIT), reconnects after a connection loss (the SDK reports a `__disconnected__` marker; a REST probe would miss a WSS-only cut), and exits 0 once the `--until` event arrives. The EXIT payload `exit_code` is the only exit-code channel for a stopped task (see 6.2).

### 8.6 Image Management (scenario 1, 2)

`images`, `image-inspect <ref>`, `image-pull <ref> [--registry server --username u --password-file f]`, `image-remove <ref> [--force]`.

## 9. Test Matrix

`scripts/test-matrix.sh <control.properties> [node ...]` prints one PASS/FAIL line per case:

- **A. Functional lifecycle** per scenario: register/register-native, status, health, logs marker check, stop/start/restart, delete, one-shot runs, environment propagation, periodic `--interval` task, and the scope negatives (native app on a Docker node returns 403; Docker app on a native node returns 400).
- **B. Batch load**: 50 container one-shots per Docker node and 100 python one-shots per native node (concurrency 8, `--cleanup`), `register-many` 30 per node with health checks and a mid-life restart, `delete-many`, and a mixed concurrent burst on all five nodes.
- **C. Permission negatives**: native-node tokens call `GET /appmesh/docker/images` and receive 403; the Docker-node token cannot register native applications.
- **D. Metadata, kill, results, cgroup, WSS**: metadata round-trip on native and Docker nodes, kill removes the task, `result` returns the exit code (7) and the log output of a self-exited task, the cgroup guard rejects limits without delegation (400), and the WSS flash-cut case: subscribe, restart the gateway, reconnect, receive EXIT with `exit_code=9` after `stop`.

Transport negatives (curl, local ports):

```bash
# mTLS without client certificate: handshake failure (HTTP 000)
curl -s -o /dev/null -w '%{http_code}\n' --cacert ca.pem https://127.0.0.1:16060/appmesh/apps
# Valid TLS without token: 401
curl -s -o /dev/null -w '%{http_code}\n' --cacert ca.pem https://127.0.0.1:16060/appmesh/apps
# Plain node: http answers 401, https fails
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:16063/appmesh/apps
# WSS handshake: Dex token 101, ampt_ token 401
curl -s -o /dev/null -w '%{http_code}\n' --cacert ca.pem -H "Authorization: Bearer <jwt>" \
  -H 'Connection: Upgrade' -H 'Upgrade: websocket' -H 'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==' \
  -H 'Sec-WebSocket-Version: 13' -H 'Sec-WebSocket-Protocol: appmesh-ws' https://127.0.0.1:16065/
```

## 10. Operations

- **Token rotation/revocation**: `access-token replace/revoke <token-id>`. The control side re-reads `token_file` after a 401 or a file change. Machine credentials rotate by changing the secret and updating `secret_file`.
- **Certificate rotation** (scenario 1-3, 5): replace `work/ssl` (private keys 0600), restart the node, replace the control-side certificates.
- **Transport change**: adjust `.env` (`VERIFY_CLIENT`, `SSL_ENABLED`) or `/opt/appmesh/appmesh.default` and restart.
- **One-shot run residue**: a run keeps its App record and container for 60 seconds after exit (`RUN_INSTANCE_EXIT_GRACE_SECONDS`) so the client can fetch the output; then it removes itself. Under sustained high-rate load use `batch-run --cleanup`.

## 11. Local Validation Record

Environment: macOS + Docker Desktop; five App Mesh containers stand in for the five nodes (REST 16060-16064; WSS gateway 16065). Base image `laoshanxi/appmesh:latest`; one shared CA; one 12h `ampt_` token per node 1-4; machine credential on node 5.

1. **Transport per scenario**: mTLS rejects a client without certificate (000); one-way TLS needs the CA only; the plain node answers http (401 without token) and rejects https (000); SSL-disabled startup with an empty `work/ssl` succeeds. The WSS handshake through the gateway returns 101 with a Dex token and 401 with an `ampt_` token.
2. **Identity**: nodes 1-2 show `docker-operator` (10 permissions); nodes 3-5 show `task-operator` (7). No token is an administrator.
3. **Scope enforcement**: native registration on a Docker node returns 403; Docker registration on a native node returns 400. Neither leaves residue.
4. **Metadata**: `--metadata '{"task_id":"T-1001"}'` is returned by `status` and shown by `list` on native and Docker nodes; batch tasks carry `task/type/mode/control`.
5. **Kill**: `kill` on a sleeping native task removes it (SIGKILL path); the following `status` returns 404. A watcher sees the EXIT event after `stop`, not after `kill` (delete removes subscriptions).
6. **cgroup**: `--memory-mb 64 --cpu-shares 512` on a container node returns 400 `resource_limit requires cgroup delegation ...` (expected without delegation).
7. **WSS flash cut**: subscribe, `docker restart ecs5-gateway`, the client reports the `__disconnected__` marker, reconnects, resubscribes, and receives the EXIT event after `stop` (`reconnects=1`, exit 0).
8. **Batch load** (concurrency 8): ecs1 50 container one-shots at 10.4 tasks/s (avg 727 ms); ecs2 50 at 7.6/s; ecs3 100 python one-shots at 60.5/s (avg 114 ms); ecs4 100 at 98.3/s. `register-many` 30 python applications on ecs3 completes in 590 ms; `delete-many` removes 30 in 332 ms. A mixed burst on all nodes reports `failed=0`. Container task latency is dominated by `docker create/start/rm`.
9. **Tokens**: revoke turns 200 into 401 immediately on mTLS and plain nodes; after `replace`, the old token returns 401 and the new one 200.
10. **Matrix**: `scripts/test-matrix.sh` on the five-node set reports `PASS=121 FAIL=0` (2026-12-30 run; groups A-D, D asserts the metadata round-trips, kill removal, cgroup guard, and the WSS flash-cut). The `result` exit-code cases and the `exit_code=9` flash-cut assertion were additionally exercised live against nodes 3 and 5. Earlier four-node runs reported `PASS=87 FAIL=0`.
11. **Anonymous WSS note**: the validated image (built 2026-12-29) accepts a WSS upgrade without an Authorization header. Main fixed this in commit `1239fa23` (2026-12-30, "Require authenticated WSS upgrades"); the fix reaches this matrix when the image is rebuilt. Track the negative case after the next image release.

## 12. Design Boundaries

- **No unauthenticated node**: the engine requires a Bearer token on every transport and offers no switch to disable authentication. A "no auth, no TLS, direct access" node is not expressible. The closest supported posture is scenario 4: TLS and exposure handled by an upstream gateway while the daemon still enforces tokens. (Decision: this case is dropped from the matrix.)
- Local tokens (`ampt_`) work only on per-request transports (HTTP, TCP). A WSS session fixes the principal at the handshake, so WSS requires a Dex token (hence scenario 5 uses `client_credentials`).
- The Go agent does not proxy WebSocket upgrades; WSS needs the daemon port 6063 published (through the gateway).
- In local validation all nodes share one Docker Desktop host, so `resources` reports identical values.
- Cgroup enforcement requires host delegation; containers without a delegated hierarchy verify the 400 guard only.
- Tokens are node-local; each node issues and revokes its own tokens.
