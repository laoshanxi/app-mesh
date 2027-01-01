# Node Task Matrix: App Mesh Multi-Scenario Deployment and Control

Six App Mesh nodes run six deployment scenarios. One Java control side drives all of them: task lifecycle, task metadata, kill control, resource limits, image management, and batch load.

## 1. Scenario Matrix

| Scenario | Node | Deployment | Task type | Transport | Identity |
|---|---|---|---|---|---|
| 1 | ecs1 | Container, Docker socket mounted | Docker container, one container per task | mTLS | `ampt_` token, `docker-operator` |
| 2 | ecs2 | Container, Docker socket mounted | Docker container, one container per task | One-way TLS | `ampt_` token, `docker-operator` |
| 3 | ecs3 | Native (systemd) | Native command (shell, python) | mTLS | `ampt_` token, `task-operator` |
| 4 | ecs4 | Native (systemd) | Native command (shell, python) | Plain HTTP behind an enterprise gateway | `ampt_` token, `task-operator` |
| 5 | ecs5 | Native (systemd) | Native command (shell, python) | One-way TLS | `client_credentials` token, `task-operator` |
| 6 | ecs6 | Portable bundle in `/data` in a python container, non-root | Native command (python scripts in `/data/scripts`) | Plain HTTP, no authentication | anonymous `system:anonymous`, `task-operator` |

Design rules:

- Each task is one App. The control side registers, identifies, and kills tasks through the App model.
- Every request carries a Bearer token. A node without TLS (scenario 4) still requires a token; the transport security belongs to the gateway in front of it. Two exceptions exist: the anonymous variant of scenario 5, and scenario 6 (section 5). Both map headerless requests to a role-bearing principal instead of issuing credentials.
- The engine stays generic. There is no node-level "Docker only" switch. A node without a Docker endpoint rejects Docker applications at registration time.
- Native nodes never mount the Docker socket and have no Docker group.
- Scenario 6 ships the runtime and the task scripts as one self-owned directory tree that runs in a container with python3. The daemon and every task run as the same non-root user; a `start.sh` script starts the daemon, no package or service install.

## 2. Topology

```text
         Control side (Java, per-node TLS + per-node token or anonymous)
            │             │             │             │             │             │
      https://ecs1  https://ecs2  https://ecs3   http://ecs4  https://ecs5  http://ecs6
          mTLS           TLS          mTLS        plain(gw)        TLS         plain(anon)
            │             │             │             │             │             │
      ┌─────▼─────┐ ┌─────▼─────┐ ┌─────▼─────┐ ┌─────▼─────┐ ┌─────▼─────┐ ┌─────▼─────┐
      │ ecs1 ctr  │ │ ecs2 ctr  │ │ ecs3 nat  │ │ ecs4 nat  │ │ ecs5 nat  │ │ ecs6 ctr  │
      │docker.sock│ │docker.sock│ │ no Docker │ │ no Docker │ │ no Docker │ │ no Docker │
      │ :6060     │ │ :6060     │ │ :6060     │ │ :6060     │ │ :6060     │ │ /data:6063│
      └───────────┘ └───────────┘ └───────────┘ └───────────┘ └───────────┘ └───────────┘
```

- Scenario 1, 2 nodes manage Docker containers through the mounted Docker socket.
- Scenario 3, 4, 5, 6 nodes run native applications as child processes of the daemon.
- Scenario 6 runs the portable bundle in a python3 container as a non-root user; its headerless requests act as the anonymous principal.
- Every node is standalone with its own built-in authentication service (Dex, loopback only).

## 3. Ports

| Port | Component | Published | Notes |
|---|---|---|---|
| 6060 | Go agent HTTPS REST | **Only published port** (ecs1-ecs5) | Entry for the control side: TLS + Bearer |
| 6062 | daemon TCP API | No | Internal agent forwarding |
| 6063 | daemon WebSocket + REST (plaintext) | **Only published port** (ecs6) | Serves both REST and event subscriptions (`monitor`, section 8.7) |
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
| 4, 6 (plain) | **false** | ignored | None. The daemon ignores all certificate paths and serves plaintext |

```bash
./scripts/gen-certs.sh --out ./certs \
  --node ecs1=10.0.0.11,ecs1.internal \
  --node ecs2=10.0.0.12 \
  --node ecs3=10.0.0.13 \
  --node ecs5=10.0.0.15 \
  --control control
```

- The server certificate SAN must contain the address the control side uses. Add `127.0.0.1,localhost` for local validation.
- Scenarios 4 and 6 need no certificate.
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
| `app-view` / `app-output-view` | View applications and logs |
| `docker-image-view` / `docker-image-pull` / `docker-image-delete` | Image list, pull, remove |
| `host-resource-view` | `GET /appmesh/resources` |

**`task-operator`** (scenario 3, 4, 5, 6) - 7 permissions: `app-reg`, `app-control`, `app-delete`, `app-run-sync`, `app-view`, `app-output-view`, `host-resource-view`. No `docker-image-*` permission keeps the principal outside the Docker scope, so it registers native command applications.

Neither role holds any administrative permission. Each role manages only the applications it registers (owner model).

**Scope enforcement, both directions**:

- A Docker-scoped principal (any `docker-image-*` without `app-manage-all`) can register only `docker_image` applications. A native application returns 403.
- A node without a Docker endpoint rejects a `docker_image` application with HTTP 400 (`no Docker endpoint on this node`).

**Tokens**:

| Scenario | Token type | Lifetime |
|---|---|---|
| 1-4 | Administrator-issued local token `ampt_<id>_<secret>` | Set by the administrator (for example 30d) |
| 5 | Dex `client_credentials` JWT | 30 minutes, auto-renewed by the control side |
| 6 | None. Headerless requests act as `system:anonymous` | n/a |

Scenario 5 uses the machine credential flow instead of a long-lived token: the control side exchanges the client credential for a short-lived JWT and renews it before expiry. Token commands on the node:

```bash
# Container node:  docker exec ecs1 /opt/appmesh/script/appmesh-auth.sh ...
# Native node:     sudo /opt/appmesh/script/appmesh-auth.sh ...
appmesh-auth.sh access-token issue appmesh-container-agent 1mo ecs1-control   # prints the token once
appmesh-auth.sh access-token list
appmesh-auth.sh access-token replace <token-id> 12h                            # rotate
appmesh-auth.sh access-token revoke <token-id>                                 # immediate 401
appmesh-auth.sh service-client-secret appmesh-container-agent                  # machine credential for scenario 5
```

`<token-id>` is the hex id from `issue` stderr (or the second field of `ampt_<id>_<secret>`), not the label. Tokens are node-local and stored as SHA-256 hashes (`<WorkDir>/auth/tokens/`, mode 0600).

**Anonymous access (scenario 5 option, scenario 6 default)**: `ANONYMOUS_ROLES=task-operator` (compose `.env`; `APPMESH_REST_AnonymousRoles` in `appmesh.default` on native nodes; engine key `REST.AnonymousRoles`) maps requests without an `Authorization` header to the built-in principal `system:anonymous`, which holds exactly that role. The role must already exist in `authorization.yaml` when the node starts with the option (`apply-role.sh`). The control side then needs no credential: set `node.<name>.anonymous=true` and omit `token_file` and `client_id`. REST calls and one-shot runs work headerless; a request with an invalid bearer still returns 401. Enable this only on a trusted network: every host that reaches the listener holds the role.

## 6. Task Model

### 6.1 Task Correlation Metadata

Every task carries a `metadata` JSON object. The control side attaches it at registration (`--metadata '{"task_id":"T-1001","job":"..."}'`; batch actions attach `task/type/mode/control` automatically) and reads it back with `status` or `list`.

- The daemon persists `metadata` with the application and returns it to every principal that may view the application. The body limit is 4 MiB. The control side passes the metadata JSON as a command argument, so the shell argument limit applies first.
- For native applications the daemon also feeds `metadata` to the process as stdin. Treat it as non-secret and do not combine it with `stdin: pipe` (the daemon rejects that combination).
- For Docker applications `metadata` doubles as the container definition (`HostConfig` lives there); the task fields coexist with it.

### 6.2 Task Results and Termination

The control side retrieves a task result (exit code plus log output) through four channels:

| Channel | Exit code | Log output |
|---|---|---|
| One-shot run (`run`, `run-native`) | Return value of the synchronous call | Return value of the synchronous call |
| Registered task, self-exited | `result <app>` (`X-Exit-Code` on the output query) | `result <app>` / `logs <app>` |
| Registered task, `stop` | Not retrievable (the REST output endpoint reports no code after stop) | `logs <app>` (output files stay) |
| Registered task, `kill` | Not retrievable; the App is removed and a follow-up 404 confirms the kill | Removed with the App |

Read a result when you need it: `result` and `logs` pull the output endpoint on demand. Held output streams and event subscriptions cost the engine per-chunk forwarding, so this integration holds none; every read returns the full collected output.

Termination actions:

| Action | Native process | Docker container |
|---|---|---|
| `kill <app>` (= DELETE) | Immediate SIGKILL to the process group; the App is removed | Graceful stop (default 10s grace), then the container is removed |
| `stop <app>` (= disable) | SIGKILL; the App definition stays | Graceful stop; the App stays |

- DELETE removes the application immediately; a follow-up 404 confirms the kill.
- A self-exited task keeps its App record, so `result` works at any later time (`register-native job "..." ; sleep; result job` returns `exit=N` plus output). A task that exits 0 through `behavior.exit=keepalive` or an interval schedule restarts; only Continuous single-run tasks keep their final code queryable this way.

### 6.3 Native Task Execution

- A task is a `command` string with `shell: true`. The daemon writes a shell script (`set -e; cd <workdir>; <command>`) and runs it as a child process. The first failing command stops the task with that command's exit code.
- When the sandbox is active, every application owns a `sandbox_workdir` under `<WorkDir>/workspaces/<principal_hash>/<application>/`. On a root daemon without a non-root execution user the sandbox is off, and the task runs in the application workdir.
- `--env` and `--secret-env` set the environment; `--secret-env` is stored encrypted.
- `--interval seconds` re-runs the command periodically; the App stays the single task definition.
- `health_check_cmd` runs as a process on the node. A native task without a health command is healthy while it runs.
- Scenario 6 runs every task as the daemon user (for example `admin`): user switching needs root, and without root the daemon cannot set up the cgroup delegation of 6.4.
- Scenario 6 keeps its task scripts next to the runtime: `/data/appmesh` holds the runtime tree, `/data/scripts` holds the scripts. Tasks reference them by absolute path (`python3 /data/scripts/job.py`).

### 6.4 Resource Limits (cgroups)

`register-native --memory-mb N --cpu-shares N` writes `resource_limit.{memory_mb, cpu_shares}`. The daemon enforces the limits with cgroup v1 or v2:

- Enforcement needs cgroup delegation on the host (v2 delegated root, initialized at daemon startup). Without delegation the daemon rejects the registration with HTTP 400 (`resource_limit requires cgroup delegation ...`). Containers without a delegated cgroup hierarchy therefore verify the guard, not the enforcement.
- A native process that exceeds `memory_mb` is OOM-killed by the kernel (SIGKILL, reported as signal 9). `cpu_shares` is a relative weight (2-262144).
- The memory limit also disables swap for the task (`memory.swap.max` = 0 on cgroup v2), so swap cannot carry the process past `memory_mb`. Set `memory_virt_mb` for a swap budget: it sets `memory.swap.max` to `memory_virt_mb` - `memory_mb`.
- Docker applications use `--memory-mb` / `--cpus` instead; they map to `HostConfig.Memory` and `HostConfig.NanoCpus` in the container definition.

### 6.5 Container and Image Management (scenario 1, 2)

- Container management reuses the App model. `Docker.HostSecurityPolicy=enforce` (default) rejects privileged mode, host or shared namespaces, unsafe security options, `CapAdd`, publish-all-ports, and host path bind mounts outside the application `sandbox_workdir`.
- Image APIs: `GET /appmesh/docker/images`, `GET /appmesh/docker/images/inspect?ref=`, `POST /appmesh/docker/images/pull` (credentials apply to this pull only), `DELETE /appmesh/docker/images?ref=`. A synchronous pull holds one REST worker for its whole duration; at most three pulls run at once and further pulls answer 429.
- A pull with `"wait": false` starts in the background and answers 202 at once. `GET /appmesh/docker/images/pull?ref=` then reports `pulling`, `completed`, or `failed` for that image.
- Private registries: explicit pull with `--registry/--username/--password-file`, or automatic pull on start through the `secret_env` keys `APP_DOCKER_REGISTRY_SERVER/USER/PASSWORD`.
- A daemon restart does not stop a running docker container. On start, a registered App re-binds to its still-running container when the ownership labels and image match. A one-shot `run` has no App record; after a restart the daemon cannot report its result or output and the container keeps running. At startup the daemon sweeps this node's labeled containers whose App no longer exists and logs each one to `server.log`. Set `APPMESH_DOCKER_ORPHAN_SWEEP=delete` to remove these containers at the sweep; any other value (or no value) keeps the sweep log-only.

## 7. Deployment

### 7.1 Prerequisites

- ecs1, ecs2: Linux with Docker and the compose plugin.
- ecs3-ecs5: Linux with systemd (native install).
- ecs6: Linux with Docker; the pack step copies the runtime out of the image into a non-root-owned directory.
- ecs6 host: create the daemon user before packing (`useradd -r admin`), and install python3 for the apply-role editor; the task scripts use the container's python3.
- A container without the Docker socket can stand in for local validation.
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
EOF

# ecs5 (TLS): VerifyClient=false.

# ecs4 (plain): SSL off, no certificates.
sudo tee /opt/appmesh/appmesh.default >/dev/null <<'EOF'
APPMESH_REST_SSL_SSLEnabled=false
APPMESH_REST_RestListenAddress=0.0.0.0
EOF

sudo systemctl enable --now appmesh
# APPMESH_ADMIN_PASSWORD_FILE belongs to the container entrypoint only; native
# installs seed the administrator credential through appmesh-auth.sh.
printf 'strong-admin-password\n' | sudo /opt/appmesh/script/appmesh-auth.sh set-initial-password
sudo systemctl restart appmesh
```

Local validation stand-in: copy `docker-compose.native.yml` as `docker-compose.yml`, set `NODE_NAME` and `PUBLIC_PORT`, and run `docker compose up -d`.

### 7.4 Bind the Operator Role (once per node)

```bash
sudo ./scripts/apply-role.sh ecs1 docker                 # container nodes
sudo ./scripts/apply-role.sh ecs3 task                   # container stand-in nodes
sudo ./scripts/apply-role.sh --file /opt/appmesh/work/config/authorization.yaml task   # native installs
```

The script stops the service, edits `<WorkDir>/config/authorization.yaml`, writes the role, binds `appmesh-container-agent`, and starts the service (the daemon rewrites the policy on exit, so the edit happens while stopped). It is idempotent and ignores YAML document markers. `--grant perm,perm` appends extra permission keys to the profile, for example `apply-role.sh ecs1 docker --grant file-upload`.

### 7.5 Issue Credentials per Node

```bash
# Scenario 1-4 (ampt_ token; run as administrator on the node):
docker exec ecs1 /opt/appmesh/script/appmesh-auth.sh \
  access-token issue appmesh-container-agent 1mo ecs1-control > /tmp/ecs1.token

# Scenario 5 (machine credential for client_credentials):
docker exec ecs5 /opt/appmesh/script/appmesh-auth.sh \
  service-client-secret appmesh-container-agent > /opt/appmesh-control/secrets/ecs5-client.secret
```

Copy each artifact to the control side (owner: the Java user, mode 0600). An anonymous scenario 5 node skips this step and section 7.4 stays required: the anonymous principal holds the role that `apply-role.sh` defines.

### 7.6 Control-Side Configuration and Build

See `java-control/control.properties.example`. Key points:

- `tls.*` are defaults for every https node; `node.<name>.ca/.cert/.key` override them; an explicitly empty value opts out of the client certificate (scenarios 2, 5).
- `node.<name>.mode=native` makes the batch actions generate native command payloads.
- Scenario 4 uses `http://` without certificates; `client_credentials` requires https, so plain nodes must use `token_file`.
- Scenario 6 uses `http://` with `node.<name>.anonymous=true` and no credential.

```bash
cd src/integrations/node-task-matrix/java-control
mvn -q package dependency:copy-dependencies -DincludeScope=runtime -DoutputDirectory=target/lib
```

### 7.7 Portable Bundle Node (ecs6)

Scenario 6 copies the runtime out of the CI-published App Mesh image into a self-owned directory tree instead of installing a package. The runtime lives in `/data/appmesh`, the task scripts in `/data/scripts`, and a container with python3 runs the daemon through `/data/start.sh` as a non-root user. Pull the image, copy the `scripts` and `python-tasks` directories to the node, then:

```bash
sudo ./scripts/pack-case6.sh --dest /data --user admin
docker run -d --name ecs6 --restart always --init -u "$(id -u admin):$(id -g admin)" \
    -p 16065:6063 -v /data:/data python:slim-trixie /data/start.sh   # first boot creates work/
printf 'strong-admin-password\n' | docker exec -i -u "$(id -u admin):$(id -g admin)" ecs6 \
    /data/appmesh/script/appmesh-auth.sh set-initial-password
docker stop ecs6
sudo ./scripts/apply-role.sh --file /data/appmesh/work/config/authorization.yaml task
sudo -u admin sed -i 's/^#APPMESH_REST_AnonymousRoles=/APPMESH_REST_AnonymousRoles=/' /data/appmesh/appmesh.default
docker start ecs6                                        # anonymous access goes live here
```

- `pack-case6.sh` copies `/opt/appmesh` out of the image with `docker create` + `docker cp` (`--image`, default `laoshanxi/appmesh:latest`; pull the version you want first), writes `appmesh.default` (plain HTTP, anonymous switch off), writes the `start.sh` launcher, drops the demo apps that need the pip SDK, and chowns the tree to that user.
- The container only needs python3. `appmesh-auth.sh` and the identity health check shell out to curl and openssl, so the pack step copies both and their libraries out of the image into `tools/` (slim images ship openssl but not curl; glibc stays with the container). `start.sh` puts `tools/bin` on `PATH`, locates the runtime tree from its own path, sources `appmesh.default`, points the work dir and `LD_LIBRARY_PATH` into the bundle, and execs the daemon in the foreground; `--restart always` and `--init` replace a service manager and an init. Tasks inherit `LD_LIBRARY_PATH`, so container python uses the bundled OpenSSL 3.x instead of its own.
- The anonymous role must exist before the daemon starts with `APPMESH_REST_AnonymousRoles`; the commented switch in `appmesh.default` keeps that ordering explicit. The daemon rewrites the policy file on exit, so `apply-role.sh --file` runs while the container is stopped.
- Non-root removes two capabilities: the daemon cannot set up the cgroup delegation of 6.4 (limits answer 400), and tasks always run as the daemon user.
- The control side starts the co-located scripts by absolute path: `register-native job "python3 /data/scripts/job.py"` (8.3).
- Local validation stand-in: run `scripts/pack-case6.sh --dest ./bundle --user <uid>`, then `docker compose -f docker-compose.case6.yml up -d` with `NODE_NAME=ecs6`, `PUBLIC_PORT=16065`, and `CASE6_UID/CASE6_GID` set to the bundle owner. After the first boot run `docker compose -f docker-compose.case6.yml stop`, then `apply-role.sh --file ./bundle/appmesh/work/config/authorization.yaml task`, then set `ANONYMOUS_ROLES=task-operator` and run `docker compose -f docker-compose.case6.yml up -d` again.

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
| Logs | `logs <app>` (one pull read; re-read for fresh output) |
| One-shot | `run alpine:latest "sh -c 'echo hello'" --timeout 60 --metadata '{"task_id":"..."}'` |

Options include `--port --volume --network --env --secret-env --health-cmd --description --metadata --memory-mb --cpus --restart --no-start --registry-*`.

### 8.3 Native Tasks (scenario 3-6)

| Task | Command |
|---|---|
| Register | `register-native worker "python3 -u job.py" --metadata '{"task_id":"T-1"}'` |
| Environment | `register-native probe 'echo marker=$M; sleep 300' --env M=ok` |
| Periodic | `register-native tick "echo tick" --interval 2` |
| Bundled script (scenario 6) | `register-native job "python3 /data/scripts/job.py"` |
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

- `--tasks` and `--count` set the total across all nodes in scope, not the count per node. `--node` scopes the fleet to one node, and that node receives the full count.
- Every dispatch measures each node before it sends tasks. The control side calls `GET /appmesh/resources` (permission `host-resource-view`) and computes `free_mem_mb` from `mem_available_bytes`, and `cpu_headroom` as `cpu_effective_processors − load.1min`, clamped at 0. The node score is `free_mem_mb × cpu_headroom`.
- The total is split across nodes in proportion to the score, largest remainder first:

```text
dispatch batch-run: total=100 nodes=2 (split by free memory x cpu headroom)
  ecs1 free_mem_mb=7580 cpu_headroom=1.62 score=12280 tasks=70
  ecs3 free_mem_mb=6100 cpu_headroom=0.85 score=5185 tasks=30
```

- A node with score 0 receives no task. When every node is saturated, the split is even. A probe failure excludes the node and the total splits across the rest; the action fails only when no node answers or a dispatch on an allocated node fails.
- Docker nodes run one container per task (`--image`, default `alpine:latest`; `--type python` defaults to `python:3.12-alpine`; the image is pulled on demand).
- Native nodes run `echo <marker>` or `python3 -c "print('<marker>')"` per task.
- Every task is named `<prefix>-<n>` and carries metadata (`task/type/mode/control`).
- `batch-run` verifies exit code 0 and the output marker, then prints `ok/badExit/badOutput/failed`, throughput, and latency min/avg/max. `--cleanup` deletes each task App right after verification.

### 8.5 Image Management (scenario 1, 2)

`images`, `image-inspect <ref>`, `image-pull <ref> [--registry server --username u --password-file f]`, `image-remove <ref> [--force]`.

### 8.6 Edge Probes

These actions drive one request with explicit cursors, raw run queries, or bounded streams. The test matrix uses them in section 9 (group F).

| Task | Command |
|---|---|
| Read output at an explicit cursor | `output-at <app> <position> [max-bytes]` |
| Bounded SSE probe (reject, error frame, close, or timeout) | `sse-probe <app> <position> <max-seconds>` |
| Collect SSE stdout frames for a window | `sse-collect <app> <seconds>` |
| Concurrent same-name `PUT` updates | `put-race <app> <count>` |
| Raw run request with an explicit query | `run-raw '<app json>' [--run-timeout s] [--lifecycle s] [--sync] [--read-timeout s]` |
| File upload | `upload <absolute-path> <content>` |

`output-at` prints one line with the HTTP status, the daemon `X-Output-Position` cursor, the exit code, and the output head. `sse-probe` ends in bounds when the daemon rejects the cursor, ends the stream with an error frame, or closes it; only a stream that stays open fails. `run-raw` prints the status, the `X-App-Name`, `X-Output-Truncated`, and `X-Output-Position` headers, and the body head.

### 8.7 Exit Monitor (example)

`monitor` is the exit-monitoring example. It subscribes to app events over the daemon WebSocket (`node.<name>.ws_port`) and prints every transition. Use `logs` or `result` at any time to pull output; the monitor does not duplicate that.

| Task | Command |
|---|---|
| Watch one app until it exits | `monitor worker-ecs6 --until worker-ecs6:EXIT` |
| Watch all apps on the node | `monitor '*'` |
| Fixed sample window | `monitor '*' --seconds 30` |
| Custom event set | `monitor '*' --events START,EXIT,STDOUT` |

- Event lines print `monitor <node> <app> <TYPE> [detail] seq=N`. `EXIT` carries `code=N` when the daemon could take one; `code=unknown` means the process died without a retrievable code. `START` carries the pid. `STATUS` carries `enabled`.
- A connection loss prints `NODE OFFLINE` once and retries until the deadline. After a successful re-subscribe it prints `NODE RECOVERED` and reconciles over REST: an observed-live app that exited during the outage prints `EXIT code=N (reconciled)`, a registration that vanished prints `GONE (offline period)`, a survivor prints `INTACT`.
- A deterministic 4xx answer fails fast; only connection losses reconnect.
- `kill` deletes the app together with its subscription.
- The WebSocket port defaults to the REST port, which fits plain daemon-direct nodes such as ecs6 (one plaintext port serves both). Set `node.<name>.ws_port` only when the node publishes the daemon WebSocket on a different port; TLS nodes must publish the daemon WebSocket port because the agent does not forward WebSocket upgrades.

## 9. Test Matrix

`scripts/test-matrix.sh <control.properties> [node ...]` prints one PASS/FAIL line per case:

- **A. Functional lifecycle** per scenario: register/register-native, status, health, logs marker check, stop/start/restart, delete, one-shot runs, environment propagation, periodic `--interval` task, and the scope negatives (native app on a Docker node returns 403; Docker app on a native node returns 400).
- **B. Batch load**: 50 container one-shots per Docker node and 100 python one-shots per native node (concurrency 8, `--cleanup`), `register-many` 30 per node with health checks and a mid-life restart, `delete-many`, a mixed concurrent burst on all six nodes, and a fleet dispatch case: one `batch-run` without `--node` splits the total across nodes by free resources (verifies the `dispatch` allocation table).
- **C. Permission negatives**: native-node tokens call `GET /appmesh/docker/images` and receive 403; the Docker-node token cannot register native applications.
- **D. Metadata, kill, results, cgroup**: metadata round-trip on native and Docker nodes, kill removes the task, `result` returns the exit code (7) and the log output of a self-exited task, and the cgroup guard rejects limits without delegation (400).
- **F. Output cursor, run edge, and scheduler cadence**: on the first native and the first Docker node in scope:
  - An `interval=1` app stamps each tick in milliseconds; the case samples the ticks over a 5 s SSE window and requires 3 or more ticks with every gap inside 0.9-1.9 s.
  - A running Docker app records its runtime ns log cursor, then `stop` switches the backend; a read with the old cursor answers 200 and replays from byte 0.
  - A `DELETE` on a running sync run answers the blocked waiter with 409 inside a bounded client wait (never a false timeout).
  - Eight concurrent `PUT` updates of one app name all answer 200 (last writer wins, no false 409), and the final state is exactly one committed update.
  - A run with a negative `lifecycle` answers 400; a declared `lifecycle` below the timeout is accepted and the run instance is removed after exit inside a bounded poll.
  - A sync run with multi-MB output (`seq 1 2000000`) truncates the first page; the continuation read at the reply cursor advances and returns different content in a 2 MiB page.
  - An SSE stream with a `stdout_position` past the file size ends quickly on a live app, a sync run stays healthy afterwards, and a finished app answers 417 at once.
  - With `NTM_FILE_OPS=1`, a file upload into the bind-mount work dir succeeds. The workflow grants `file-upload` on ecs1 and drives ecs1 with client credentials, because local access tokens cannot carry that permission.
- **Scenario 6 specifics on ecs6**: `permissions` reports the `system:anonymous` principal, and the `/data/scripts` tasks run as bundled scripts (one-shot marker, long-running worker, kill).

Transport negatives (curl, local ports):

```bash
# mTLS without client certificate: handshake failure (HTTP 000)
curl -s -o /dev/null -w '%{http_code}\n' --cacert ca.pem https://127.0.0.1:16060/appmesh/apps
# Valid TLS without token: 401
curl -s -o /dev/null -w '%{http_code}\n' --cacert ca.pem https://127.0.0.1:16060/appmesh/apps
# Plain node: http answers 401, https fails
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:16063/appmesh/apps
# ecs6 plain anonymous: headerless lists applications (200), an invalid bearer answers 401
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:16065/appmesh/apps
curl -s -o /dev/null -w '%{http_code}\n' -H 'Authorization: Bearer ampt_bogus' http://127.0.0.1:16065/appmesh/apps
```

## 10. Operations

- **Token rotation/revocation**: `access-token replace/revoke <token-id>`. The control side re-reads `token_file` after a 401 or a file change. Machine credentials rotate by changing the secret and updating `secret_file`.
- **Certificate rotation** (scenario 1-3, 5): replace `work/ssl` (private keys 0600), restart the node, replace the control-side certificates.
- **Scenario 6**: holds no certificates and no tokens, so rotation does not apply. A version upgrade pulls the new image, re-runs `pack-case6.sh --force`, and restarts the container; `work/` and `appmesh.default` keep their state. Stop the ecs6 container before you run `pack-case6.sh --force`; the daemon has no executable path during the swap window.
- **Transport change**: adjust `.env` (`VERIFY_CLIENT`, `SSL_ENABLED`) or `/opt/appmesh/appmesh.default` and restart.
- **One-shot run residue**: a run keeps its App record and container for 60 seconds after exit (`RUN_INSTANCE_EXIT_GRACE_SECONDS`) so the client can fetch the output; then it removes itself. Under sustained high-rate load use `batch-run --cleanup`.