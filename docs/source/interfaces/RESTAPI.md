# REST API

## Source of truth

The normative API description is `src/daemon/rest/openapi.yaml`
([browse interactively](https://petstore.swagger.io/?url=https://raw.githubusercontent.com/laoshanxi/app-mesh/main/src/daemon/rest/openapi.yaml)).
App Mesh is an OAuth protected resource: except for discovery/readiness
endpoints, requests use an OAuth access token in the
`Authorization: Bearer` header.

## Discovery and authentication

| Method | URI | Purpose |
|---|---|---|
| GET | `/.well-known/oauth-protected-resource` | RFC 9728 resource metadata |
| GET | `/appmesh/auth/config` | Public issuer, audience, client, and flow hints; advertises `"refresh_token": false` when refresh tokens are disabled |
| GET | `/oauth/callback` | Static OAuth callback relay page |
| POST | `/appmesh/auth/enroll-first-admin` | Enroll the first built-in App Mesh administrator |
| GET | `/appmesh/logo.svg` | Branding logo for the authentication-service login page |
| GET | `/appmesh/favicon.png` | Branding favicon for the authentication-service login page |

## Principals, roles, and permissions

| Method | URI | Purpose |
|---|---|---|
| GET | `/appmesh/principals/self` | Current verified principal and App Mesh authorization |
| GET | `/appmesh/principals/self/permissions` | Current principal effective permissions |
| GET | `/appmesh/principals` | List App Mesh authorization principals |
| PATCH | `/appmesh/principals/{principal_id}` | Update an App Mesh principal policy; on a tombstoned principal an explicit `"status": "active"` revives it (an update without `status` is rejected) |
| DELETE | `/appmesh/principals/{principal_id}` | Delete an App Mesh authorization principal |
| GET | `/appmesh/roles` | List App Mesh roles |
| PUT | `/appmesh/roles/{role}` | Create or replace a role |
| DELETE | `/appmesh/roles/{role}` | Delete an unused role |
| GET | `/appmesh/permissions` | List available permission identifiers |
| POST | `/appmesh/security/apikeys` | Issue a request-signing API key for the caller; an administrator may pass `{"principal": "<id>"}` in the body to issue for another principal. The response contains the secret exactly once |
| GET | `/appmesh/security/apikeys` | List the caller's request-signing API keys; `?all=1` lists all keys and needs the `principal-list` permission. Secrets are never returned |
| DELETE | `/appmesh/security/apikeys/{key_id}` | Revoke a request-signing API key. The key owner or the `principal-set` permission may revoke |

`X-Target-Host` forwarding (cluster requests, `-F <node>` in the CLI) requires the `host-forward` permission on the authenticated principal; both the Engine and the Go agent reject a forward without it with 403. The packaged `appmesh-admin` role carries it, viewer/guest roles do not.

A principal policy accepts `sandbox: {"mode": "off" | "write" | "strict"}`: the
file system sandbox of the applications that Principal owns. An empty mode removes
the override. See [Application sandbox](../engine/Sandbox.md).

## Applications

| Method | URI | Purpose |
|---|---|---|
| GET | `/appmesh/apps` | List visible applications |
| GET | `/appmesh/apps/{name}` | Get an application |
| PUT | `/appmesh/apps/{name}` | Register or update a non-system application |
| DELETE | `/appmesh/apps/{name}` | Delete a non-system application |
| POST | `/appmesh/apps/{name}/enable` | Enable a non-system application |
| POST | `/appmesh/apps/{name}/disable` | Disable a non-system application |
| GET | `/appmesh/apps/{name}/output` | Read application output |
| GET | `/appmesh/apps/{name}/output/stream` | Stream application output over server-sent events |
| GET | `/appmesh/apps/{name}/health` | Get application health |

### Application field notes

- `permission` — share bits `<other><group>` (1 deny, 2 read, 3 write; `0` = everyone full access). When the field is omitted the application is registered **owner-only** (`11`); pass `0` explicitly to open it to every principal. On-demand run instances are always **owner-only** (`11`).
- `stdout_backup_count` — output files kept per application across restarts (default `0`: each start replaces the previous run's output). An application that starts again after an exit — `restart`, `keepalive`, or a recurring schedule — keeps at least one earlier output. Ignored (with a warning) for Docker applications: their output is fetched from the container, not rotated files.
- `daily_limitation.daily_start` / `daily_end` — seconds since UTC midnight (integers).
- `sandbox_mode` / `sandbox_workdir` — read-only runtime fields. `sandbox_mode` is the file system sandbox of a native application's current or next run (`off`, `write`, `strict`); a native definition that sets `working_dir` is rejected with `400` while the sandbox mode of its owner is not `off`. `sandbox_workdir` is the private workspace under `work/workspaces`; it is present for a non-off native sandbox and for every non-system container application, whose host bind mounts must resolve inside it.
- Run metrics echoed by `GET` (`memory` bytes, `cpu`, `pid`, `starts`, `return_code`, …) are read-only: they are accepted on `PUT` and ignored, never stored as limits. Limits go through `resource_limit` fields (`memory_mb`, `cpu_shares`, …).
- An application whose `end_time` is in the past, or whose `interval` is not a positive duration, is rejected with `400`.

Applications use `owner_principal_id`; REST input cannot create
`system: true` applications or choose an arbitrary process user.

`PUT /appmesh/apps/{name}` takes the application name from the request body.
The body `name` is required and must equal the `{name}` in the URI: a missing
body name is rejected with 400 ("application name is required in the request
body"), a mismatch with 400 ("application name in the URL and the request
body must match"). Time fields such as `start_time` and `end_time` are
epoch seconds; other formats are rejected.

`GET /appmesh/apps/{name}/output` recognizes a fixed set of query parameters:
`stdout_position` (byte offset the page starts at; pass the previous reply's
`X-Output-Position` to continue a truncated page), `stdout_index` (history
slot of a past run, `0` targets the current output; a negative or non-integer
value is rejected with 400), `stdout_maxsize` (page size cap, up to 5 MiB),
and `process_uuid` (read the output of that run instead of the current
process), plus the `html` / `json` body-format flags and `timeout` (hold the
request open until the run completes). Any other query parameter is silently
ignored — except the common typo `position`, which is rejected with 400; use
`stdout_position`.

### Docker applications

Set `docker_image` to run the application as a container instead of a host
process. The container Cmd comes from `command`; the container name is
`appmesh-<application name>` (the application name must therefore start with
a letter or digit, per Docker container name rules) and every container is
labeled `appmesh.managed=true` and `appmesh.app=<application name>`: cleanup
only ever deletes containers carrying those labels, never a foreign container
that merely shares a name.

Common wiring is a first-class field, using the `docker run` spelling:

| Field | Meaning |
|---|---|
| `docker_ports` | Array of `[hostIp:]hostPort:containerPort[/protocol]`, compiled into `HostConfig.PortBindings` |
| `docker_volumes` | Array of bind strings (`/host:/container:rw`), compiled into `HostConfig.Binds` |
| `docker_network` | `host`, `bridge`, `none` or a network name, compiled into `HostConfig.NetworkMode` |

The agent's container service is the only Docker backend: the built-in agent
embeds the official Docker Go client, and the daemon drives it over a
PSK-signed loopback channel (no docker CLI involved). Common flags belong in
the first-class fields above, everything else in `metadata`.

`metadata` remains the full-power channel: it is merged into the Docker
create request body, so any Docker field (including `User`, `Entrypoint`,
`Labels`, `HostConfig`) can be set directly. Merge order: daemon-forced keys
(`AutoRemove=false`, `RestartPolicy=no`, the ownership labels) > application
fields (`Cmd`, `Image`, `Env`, `WorkingDir`, resource limits, the first-class
wiring above) > `metadata`. The container `User` follows the principal-bound
`execution_user` unless `metadata.User` overrides it.

Lifecycle semantics — pulls, graceful stop, exit codes, health, output cursors, on-demand runs, and the node-level Docker toggles — are specified in [Docker Applications](../engine/Docker.md) and [Application Management](../engine/AppManagement.md).

## Run and tasks

| Method | URI | Purpose |
|---|---|---|
| POST | `/appmesh/apps/run` | Run a command; add the query `sync=1` to block until exit |
| POST | `/appmesh/apps/{name}/task` | Send a task request to a managed application |
| GET | `/appmesh/apps/{name}/task` | Fetch the next task payload for a managed application process |
| PUT | `/appmesh/apps/{name}/task` | Return the task result from a managed application process |
| DELETE | `/appmesh/apps/{name}/task` | Cancel the pending task request for a managed application |
| POST | `/appmesh/apps/{name}/task/stream` | Send a task request and stream partial results (SSE) |
| POST | `/appmesh/apps/{name}/task/partial` | Push an incremental task result (worker RPC) |
| POST | `/appmesh/apps/{name}/input` | Inject bytes into the stdin of a pipe-stdin application |

Without `sync=1` the run call returns `process_uuid` at once. With
`sync=1` the call waits for exit and returns the exit code and the
output. See [Task Run](../engine/TaskRun.md) for both modes.

The streaming routes answer `text/event-stream` frames (partials, final
result, terminal status). The engine serves them natively (default
wss/https 6063), and the agent REST listener (6060) relays them, including
through node forwarding (`X-Target-Host`). See
[Streaming.md](Streaming.md)
for the event contract, the stdin pipe mode, and the SDK generator APIs.

The built-in LLM agent is driven through these task routes: `POST .../task` with
a `session_send` / `session_close` / `session_clear` JSON payload, `POST .../task/stream` for its
live partials. The payload and the reply envelope are documented in the
[llm-agent README](https://github.com/laoshanxi/app-mesh/blob/main/src/apps/llm-agent/README.md#wire-protocol-run_task-payload).

The run semantics — `process_uuid` tracking, the 5 MiB sync output page with
`X-Output-Truncated` / `X-Output-Position` / `X-App-Name`, the 10-minute
retention, and client-disconnect cleanup — are specified in
[Task Run](../engine/TaskRun.md).

## Event subscription

| Method | URI | Purpose |
|---|---|---|
| POST | `/appmesh/apps/{name}/subscribe` | Subscribe to events from one application |
| DELETE | `/appmesh/apps/{name}/subscribe` | Remove an event subscription |
| POST | `/appmesh/apps/subscribe` | Subscribe to events from all applications |
| DELETE | `/appmesh/apps/subscribe` | Remove an event subscription |

## Files, labels, and configuration

| Method | URI | Purpose |
|---|---|---|
| GET | `/appmesh/files` | Download a file |
| POST | `/appmesh/files` | Upload a file |
| DELETE | `/appmesh/files` | Delete a file (guarded by the dedicated file-delete permission) |
| GET | `/appmesh/labels` | List host labels |
| PUT | `/appmesh/labels/{label}` | Set a host label |
| DELETE | `/appmesh/labels/{label}` | Delete a host label |
| GET | `/appmesh/config` | Get runtime configuration |
| PUT | `/appmesh/config` | Update runtime configuration |

`PUT /appmesh/labels/{label}` takes the label value from the `value` query
parameter only: a JSON body is ignored, and a request without `?value=` is
rejected with 400 ("query value required").

### File transfer notes

- `X-File-Path` must be absolute; `X-File-Mode` is the **decimal** file mode (for example `493` for `0755`), matching the `st_mode` convention used by the SDKs. An upload carrying a value outside `0..511` (for example the octal digits `"755"`) is rejected with `400` before any byte lands; the SDKs always send the masked `st_mode` bits, so they never trip this.
- Uploads never overwrite by default: an existing destination returns `409`. Send `X-File-Overwrite: true` to replace it (the new content is published atomically).
- `DELETE /appmesh/files` removes one regular file named by `X-File-Path` under its own `file-delete` permission (independent of `file-upload`); a missing file or a directory answers `404` ("file not found").
- The daemon's own installation tree (for example `/opt/appmesh`) and the work directory outside `share/` and `workspaces/` are refused on both directions regardless of `REST.FileAllowedBaseDir`; symbolic links into them are resolved before the check. The `share/` and `workspaces/` subtrees of the work directory are the only exchangeable exception.
- An unset `REST.FileAllowedBaseDir` (the packaged default) jails transfers to the daemon's work directory tree (`BaseConfig.WorkingDirectory`, `/opt/appmesh/work` by default). Combined with the installation-tree exclusion above, the exchangeable default is the `work/share` and `work/workspaces` area. Set the option to an absolute path to allow transfers in another tree; every absolute path outside the jail is refused for download, upload, and delete.
- Pseudo filesystems (`/proc`, `/sys`, `/dev`) are refused on every transfer: their files stat as regular size-0 files and would otherwise download as empty `200` bodies.
- The work directory layout behind these rules is specified in [WorkDir.md](../deploy/WorkDir.md).

## Resources and metrics

| Method | URI | Purpose |
|---|---|---|
| GET | `/appmesh/resources` | Get host resources |
| GET | `/appmesh/metrics` | Get Prometheus metrics |
| GET | `/metrics` | Get Prometheus metrics |

The host resource document carries a `sandbox` object: `enabled` (`Sandbox.Enable`), `mode` (the node default), `supported` (the kernel provides Landlock) and `abi` (the Landlock ABI version, `0` when unsupported).

## Response headers

- CORS is opt-in: the Engine sends `Access-Control-Allow-Origin` only by echoing a request `Origin` listed in `REST.CorsAllowOrigins`. With the default empty list no CORS headers are sent at all (the UI is a same-origin proxy and needs none).
- Every REST response carries `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'`. The API serves JSON/files, never active content, so the policy has no functional side effects. The `GET /oauth/callback` HTML page is the one exception: it pins an inline-script hash via `script-src`.

## Out of scope

There are no Engine endpoints for username/password login, token renewal,
logout/blacklist, TOTP, directory users, password changes, groups, or upstream
identity-provider administration. Those operations belong to the
authentication service or its operator-managed upstream identity provider.

## Related

- [Authentication](../security/Authentication.md) — OAuth flows and a worked Python SDK example
- [Event subscription](EventSubscription.md)
- [Build App Mesh](../development/Build.md) — build guidance and integrations
