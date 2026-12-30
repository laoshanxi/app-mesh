# Built-in authentication: passwords and tokens

This document answers common operational questions about passwords and tokens in
the built-in authentication mode (`APPMESH_AUTH_MODE=builtin`, see
[ADR 0009](https://github.com/laoshanxi/app-mesh/blob/main/docs/adr/0009-authentication-service.md)). In `external` mode passwords
belong to the external identity provider and this document does not apply.

See [Security](Security.md) for the trust model, [CLI](../interfaces/CLI.md) for sign-in
commands, [Install](../deploy/Install.md) for deployment procedures, and
[Cluster Authentication](../engine/Cluster.md) for the multi-node
owner/follower design.

## Questions at a glance

| I want to ... | Do this | Details |
| --- | --- | --- |
| Sign in for the first time | Set a password with `set-initial-password` (or `APPMESH_ADMIN_PASSWORD_FILE` in a container), then sign in | [First sign-in](#first-sign-in) |
| Choose my own administrator password | Pipe it to `set-initial-password`, then restart | [Choosing your own password](#choosing-your-own-administrator-password) |
| Set the password when a container starts | Mount a secret file and set `APPMESH_ADMIN_PASSWORD_FILE` | [Container first start](#container-first-start) |
| Replace a leaked or lost password | `rotate-initial-password` (prints the new password once), then restart | [Rotating and forgetting](#rotating-recovering-and-forgetting) |
| Get a token for CI or an SDK | `automation-token` or a machine client (`container-agent`, `digital-human`) with `client_credentials` | [Getting a token](#getting-a-token-for-sdk-and-ci) |
| Manage users, clients, and sessions | Enable the administration UI with `APPMESH_AUTH_ADMIN_UI=on`, then open `http://127.0.0.1:6068` over a local SSH tunnel | [Administration UI](#administration-ui) |
| Add another user | `add-user` with the password on standard input | [Adding a user](#adding-a-user) |
| Delete a user | `delete-user` with the address | [Deleting a user](#deleting-a-user) |
| Use a machine identity from the Python SDK | Use built-in `ClientCredentialsProvider` with a client credential file or client id and secret | [Machine identity from the Python SDK](#using-a-machine-identity-from-the-python-sdk) |
| Turn off refresh tokens (short sessions) | `refresh_token: false` in `oidc.yaml` | [Disabling refresh tokens](#disabling-refresh-tokens) |
| Manage users on Windows | Static admin/guest only; dynamic users need an external IdP | [Windows user management](#windows-user-management) |

All examples use the packaged helper `appmesh-auth.sh` (`appmesh-auth.ps1` on
Windows shares the day-to-day actions; `tls-renew` and the replication-token
actions are Linux-only) and the Linux install root `/opt/appmesh`.

## First sign-in

No initial password is stored on disk. Bootstrap writes only the administrator
password hash. Set a known password on the authentication owner host before
first sign-in, or mount `APPMESH_ADMIN_PASSWORD_FILE` in a container:

```shell
echo 'your-password' | sudo /opt/appmesh/script/appmesh-auth.sh set-initial-password
# For a fresh native install, start the service after this command.
appm logon --device    # or --browser
```

`rotate-initial-password` generates a random password, prints it one time to
standard output, and stores only its hash. `print-initial-password` remains for
upgraded installations that still have a legacy plaintext `password=` line; a
new installation has no plaintext to print.

Bootstrap state lives in `work/auth/secrets/`. Every file is mode `600`, owned
by the directory owner, and single-linked. The `appmesh-auth.sh` launcher
validates all three properties on each use. The daemon applies its own
owner-only regular-file check to the `secret-master-key` file at startup.

| File | Content |
| --- | --- |
| `initial-admin-credentials` | Administrator `username` / `email` / `user_id` / `password_hash` |
| `initial-viewer-credentials` | Optional read-only viewer (`guest@appmesh.local`), same format. Created only when `APPMESH_AUTH_GUEST=on` |
| `automation-client` | Secret of the `appmesh-automation` confidential client |
| `container-agent-client` | Secret of the `appmesh-container-agent` confidential client |
| `digital-human-client` | Secret of the `appmesh-digital-human` confidential client |
| `secret-master-key` | Encryption key for protected environment values. Include it in every backup of the work directory. |

The authentication service reads only `password_hash=`. The files do not
separate applications from the daemon when they share an OS user. The container
runs the daemon and its native applications as UID 482, and a non-root native
daemon runs applications as its own user; an application in that node can read
`work/auth` and `work/ssl`. Treat such a node as one trust domain. Use a root
daemon with a non-root `DefaultExecUser` and per-Principal `execution_user`, or
an external identity and secret service, when untrusted applications share a
node. The bootstrap plaintext password and the CA private key are not kept on
disk.

## Choosing your own administrator password

### `set-initial-password` (recommended)

Pipe the new password to the helper, then restart App Mesh. The password comes
from standard input — never from an argument or environment variable — and the
helper applies the same hashing, file-permission, and validation path as
bootstrap and rotation.

```shell
# Linux package
echo 'your-password' | sudo /opt/appmesh/script/appmesh-auth.sh set-initial-password
sudo systemctl restart appmesh

# Windows package (elevated PowerShell)
'your-password' | & 'C:\local\appmesh\script\appmesh-auth.ps1' set-initial-password
Restart-Service AppMeshService

# Container already running (docker exec uses the container user, so file
# ownership is correct)
echo 'your-password' | docker exec -i appmesh /opt/appmesh/script/appmesh-auth.sh set-initial-password
docker restart appmesh
```

Rules:

- The password is a single line, at most 72 bytes (the bcrypt input limit).
- A restart is required: the Dex configuration is re-rendered from the
  credential file at every startup, so the old password stays valid until the
  restart. Editing `work/auth/dex/dex.yaml` directly never works — it is
  overwritten.
- The helper stores only the password hash. It does not write the plaintext
  password to disk.

### Container first start

For a declarative container deployment, mount the password as a file and point
`APPMESH_ADMIN_PASSWORD_FILE` at it. The variable carries a **path**, not the
password itself, so the secret stays out of `docker inspect` and compose files.
This matches the Docker secrets pattern:

```shell
docker run -d --name appmesh \
  -v appmesh-work:/opt/appmesh/work \
  -v /path/to/admin-password:/run/secrets/admin-password:ro \
  -e APPMESH_ADMIN_PASSWORD_FILE=/run/secrets/admin-password \
  -p 6060:6060 \
  laoshanxi/appmesh:latest
```

The entrypoint applies the file only while no administrator credential exists —
the first boot. Later `set-initial-password` and `rotate-initial-password`
changes survive container restarts even when the variable stays set. Without
this variable the container starts with an unrecoverable random password; run
`set-initial-password` with `docker exec` and restart the container to choose
one. In `external` authentication mode the variable is ignored.

An equivalent pre-seed alternative runs the helper against the volume before
the first start; bootstrap then keeps the credential instead of generating a
random one:

```shell
echo 'your-password' | docker run --rm -i --user 482:482 \
  -v appmesh-work:/opt/appmesh/work \
  --entrypoint /opt/appmesh/script/appmesh-auth.sh laoshanxi/appmesh:latest set-initial-password
```

### Editing the credential file directly (advanced)

Manual editing is what the helper does internally. If you do it by hand, all
four constraints apply; violating any of them makes the daemon refuse to start:

| Constraint | Value |
| --- | --- |
| bcrypt format | `^\$2[aby]\$10\$[./A-Za-z0-9]{53}$` — the cost must be **10** (Python `bcrypt` defaults to 12 and fails validation). Use `/opt/appmesh/bin/passhash`. |
| Plaintext length | ≤ 72 bytes |
| File metadata | mode `600`, owner identical to the directory owner, exactly one hard link. In the container the owner is uid/gid **482**. |
| Identity fields | `username` / `email` / `user_id` must match the [constants](#identities-and-clients) verbatim. |

Write through a temporary file in the same directory and `mv` it into place to
preserve ownership.

## Rotating, recovering, and forgetting

| Command | Semantics |
| --- | --- |
| `rotate-initial-password` | Generates a new random password, prints it one time to standard output, and stores only its hash. **Until the restart the old password still works and the new one does not;** after the restart they switch. This is the only recovery path for a lost password. |
| `forget-initial-password` | Removes a legacy plaintext `password=` line from an upgraded installation. The hash is unchanged, so the existing password keeps working; `print-initial-password` stops working. |

Two points are easy to get backwards:

- `forget` does **not** change the password. It only removes legacy plaintext.
  Use `rotate` (or `set-initial-password`) to change it.
- The stored hash is not a credential. Using it as a password returns `401`.

## Administration UI

App Mesh has no user directory. The authentication service owns identities; App
Mesh stores only the authorization record of a verified subject. The bundled
administration UI — the `dexuser` System App, served by `bin/dexuser` — manages
the authentication-service objects: users, OAuth clients, and sessions.
It does not manage App Mesh authorization records. Set those through
`add-user` or the REST API.

The administration UI and its Dex administrative gRPC listener are off by
default. Set `APPMESH_AUTH_ADMIN_UI=on` in the service environment and restart
to enable them. When enabled, the UI listens on loopback only
(`http://127.0.0.1:6068`) and the gRPC API listens on `127.0.0.1:6067`
(`APPMESH_AUTH_GRPC_LISTEN`). The launcher rejects non-loopback listen values.
The administration pages require a session or a bearer token that holds the
`principal-set` permission. The packaged web UI does not proxy the admin UI;
its **Security > Users** page shows the SSH port-forward instructions.
`add-user` and `delete-user` also call this loopback service, so the
administration UI must be enabled for them too. The web page shows how to
reach the UI through an SSH tunnel without a proxy.

Key facts:

- Users are created under **Passwords → Create a password** and can sign in
  immediately. The packaged `admin@appmesh.local` and optional `guest@appmesh.local`
  identities are static and cannot be changed here.
- A user created in the UI has no App Mesh role. Use
  [`add-user`](#adding-a-user) to create and bind in one step, or set the role
  through the REST API: `PATCH /appmesh/principals/<principal-id>` with
  `{"roles": ["appmesh-viewer"]}`.
- The UI's demonstration pages (Flows, Token tools) use an unregistered
  `example-app` OAuth client; only the administration pages are supported.
- `APPMESH_AUTH_ADMIN_LISTEN` changes the UI listener; `APPMESH_AUTH_GRPC_LISTEN`
  changes the gRPC listener. Keep both on loopback: the UI admits every
  principal that holds `principal-set`, and the automation client (see
  [Security](Security.md#administration-interfaces)).

### Enabling the administration UI

The administration UI and the Dex gRPC listener are off by default.
`APPMESH_AUTH_ADMIN_UI=off` (or an unset value) keeps them off: the launcher's
`admin-ui` action stays idle, the `dexuser` App stays up but serves nothing,
and the rendered Dex configuration omits the gRPC listener.

Set `APPMESH_AUTH_ADMIN_UI=on` in the service environment (`appmesh.default` on
Linux and macOS, the service environment on Windows, or the container
environment) and restart to enable both listeners. On Linux and macOS, setup
and package installation persist an exported `APPMESH_AUTH_ADMIN_UI` into
`appmesh.default`, so the value survives service restarts.

The `dexuser` App is a **system** App: a disabled UI cannot be enabled through
the application REST API, so no remote caller can turn it on. Enabling requires
local access to the service environment.

`add-user` and `delete-user` go through this UI, so they need it enabled.

## Adding a user

`add-user` creates the identity (through the administration UI, which must be
enabled with `APPMESH_AUTH_ADMIN_UI=on` and running) and binds its
authorization role in one step:

```shell
printf '%s' 'Alice-Pw-2026' | sudo /opt/appmesh/script/appmesh-auth.sh add-user alice@corp.local appmesh-viewer
```

The administration UI is the only management transport; there is no direct
gRPC path. When the UI is disabled (the default, see
[Enabling the administration UI](#enabling-the-administration-ui)) the command
fails with a reachability error — that coupling is deliberate, so a disabled
UI disables user management with it.

The password comes from standard input so it never appears in `ps` or CI logs.
The command prints the Principal ID to standard output; the role argument
defaults to `appmesh-viewer` and must exist in the authorization policy.

The command rejects the static `admin@appmesh.local` / `guest@appmesh.local`
identities and requires built-in mode on the authentication owner. A running
Engine adopts the new binding on the user's first request — no restart is
needed. If the user has already authenticated before the binding was written,
the Engine holds a role-less record for that Principal; apply the role through
the REST API in that case — the command prints the exact
`PATCH /appmesh/principals/<principal-id>` request when the Engine is running.

## Deleting a user

```shell
sudo /opt/appmesh/script/appmesh-auth.sh delete-user alice@corp.local
```

Removes the identity and its role binding. The command prints the `user_id` and
the Principal ID when it can recover them from the administration UI. When it
cannot, it reports that no Principal record was removed. The user can no longer
sign in. A running Engine keeps its in-memory copy of the Principal: remove it
through the REST API (`DELETE /appmesh/principals/<principal-id>`) or restart,
otherwise the next Engine policy save writes the binding back.

Unlike the REST API's DELETE, which keeps an auditable tombstone
(`status: tombstoned`), this launcher hard-deletes the Principal block from the
on-disk policy — the right tool for a full cleanup.

## Windows user management

The Windows authentication-service build is CGO-free; its SQLite storage runs
through the pure-Go `modernc.org/sqlite` driver. Identities created with
`add-user`, refresh tokens, and consent survive restarts exactly as on Linux —
the database lives in `work\auth\dex\dex.db` under the App Mesh root, and the
`add-user` / `delete-user` commands work as documented above.

## Disabling refresh tokens

Deployments that want short-lived sessions can turn off refresh tokens in
built-in mode:

```yaml
# config/oidc.yaml
OIDC:
  refresh_token: false
```

or with `APPMESH_AUTH_REFRESH_TOKEN=false`. The setting takes effect in two
places:

- The Engine advertises `"refresh_token": false` in `/appmesh/auth/config`, so
  the CLI stops requesting `offline_access` and the Python/Rust `OAuthClient`
  drop the scope as well. Older daemons omit the key; clients treat it as
  enabled.
- `appmesh-auth.sh` / `appmesh-auth.ps1` render the Dex `grantTypes` without
  `"refresh_token"`, so no refresh tokens are issued or usable.

Sessions then end at access-token expiry (30 minutes): the CLI reports
"The sign-in session ... expired and cannot be renewed. Run 'appm logon'
again." instead of attempting a refresh.
A built-in SDK refresh-token provider pointed at this issuer gets its grant
rejected (`invalid_grant`) and clears its state.
Caller-owned `TokenProvider` implementations are unaffected — their refresh
credentials never come from this issuer. In `external` mode the identity
provider owns the token policy and this setting has no effect.

The companion `refresh_token_max_lifetime` (env
`APPMESH_AUTH_REFRESH_TOKEN_MAX_LIFETIME`, format `<number>s|m|h`, default
`168h`) caps how long a refresh chain can live even while refresh tokens stay
enabled: it renders as Dex `expiry.refreshTokens.absoluteLifetime`, and
rotation does not extend it — after the cap the user must sign in again.

## Getting a token for SDK and CI

The `appm` CLI reads the access token from `APPMESH_BEARER_TOKEN` itself. The
SDK libraries do not: pass the token to the client, for example
`AppMeshClient(bearer_token=...)`, or supply a `TokenProvider` — the provider
contract (get access token / `can_refresh` / one refresh after a 401 /
`clear`) exists in every SDK, Go, Java, and JavaScript included, so the
Python patterns below apply analogously elsewhere. Every SDK also ships a
built-in refresh-token provider fed from a
[token set](#token-set--access--refresh-token-long-running-sdk-processes).
Pick one of three sources depending on the identity you need.

### Machine identities (`client_credentials`)

Built-in mode ships three confidential clients. Each one has a stable service
Principal bound to a packaged role; its secret is generated once under
`work/auth/secrets/` (mode 0600) and is never stored in the Dex runtime file
in plaintext elsewhere:

| Client ID | Role | Secret file | Use |
| --- | --- | --- | --- |
| `appmesh-automation` | `appmesh-maintenance` | `automation-client` | CI and unattended maintenance jobs |
| `appmesh-container-agent` | `appmesh-agent` | `container-agent-client` | Container and Kubernetes agent |
| `appmesh-digital-human` | `digital-human` | `digital-human-client` | Digital-human runtime |

On the authentication owner host, `automation-token` exchanges the automation
client secret for an access token:

```shell
export APPMESH_BEARER_TOKEN=$(sudo /opt/appmesh/script/appmesh-auth.sh automation-token)
```

`service-client-token <client-id>` exchanges the named client secret the same
way (for example `service-client-token appmesh-digital-human`).

- The principal carries the `appmesh-maintenance` role (5 permissions; see
  [Roles](#roles)). Application registration and `run_task` return `403`.
- Available only on the built-in authentication **owner** node.
- Access tokens live 30 minutes. The `client_credentials` grant has no refresh
  token; the SDK `ClientCredentialsProvider` re-mints before expiry and after
  a 401.
- The packaged Prometheus stack runs with metrics authentication off on its
  trusted Docker network and needs no token; a deployment with
  `MetricsRequireAuth=true` supplies and refreshes its own automation token.

Print a client credential for mounting or configuration with
`service-client-secret`:

```shell
sudo /opt/appmesh/script/appmesh-auth.sh service-client-secret appmesh-container-agent
# client_id=appmesh-container-agent
# secret=<64 hex characters>
```

The command prints the persisted credential file (`client_id=` and `secret=`
lines). Pass the file to the SDK provider, or mount it at the documented path
for the container agent. Tokens requested by a confidential client use the
colon-separated audience scope `audience:server:client_id:appmesh-api`; writing
`...client_id=appmesh-api` returns `400 invalid_request: Unrecognized
scope(s)`.

### Token set — access + refresh token (long-running SDK processes)

The Python and Rust `OAuthClient` browser and device flows return a token set
(access token, refresh token, and expiry) when the issuer issues refresh
tokens. Feed the set to the built-in refresh-token provider of your SDK. Each
one implements the same `TokenProvider` contract, so the Engine client code
path is unchanged:

```python
from appmesh import AppMeshClient, OAuthClient

tokens = oauth.complete_authorization_callback(...)  # or wait_for_device_authorization()
provider = OAuthClient.from_token_set(
    token_url="https://host:6060/auth/token",  # no discovery; refresh-only instance
    client_id="appmesh-cli",
    access_token=tokens["access_token"],
    refresh_token=tokens["refresh_token"],
    expires_in=tokens["expires_in"],
    appmesh_client=client,
    ssl_verify=False,  # for test environments only
)
c = AppMeshClient(base_url="https://host:6060", token_provider=provider)
```

| Language | Constructor |
| --- | --- |
| Python | `OAuthClient.from_token_set(token_url=..., client_id="appmesh-cli", access_token=..., refresh_token=..., expires_in=..., appmesh_client=..., ssl_verify=...)` |
| Rust | `OAuthClient::from_token_set(token_url, access_token, refresh_token, TokenSetProviderOptions{ client_id, expires_in, allow_plain_http })` — `TokenSetProviderOptions` is exported from the `appmesh` crate root |
| Go | `NewRefreshTokenProvider(RefreshTokenConfig{TokenURL, ClientID, AccessToken, RefreshToken, ExpiresIn, HTTPClient})` |
| Java | `new appmesh.RefreshTokenProvider(tokenUrl, accessToken, refreshToken, expiresInSeconds)`; an overload adds `clientId` |
| JavaScript | `new RefreshTokenProvider({ tokenUrl, clientId, accessToken, refreshToken, expiresIn, httpClient })`, exported from the package entry alongside `StaticAccessTokenProvider` |

Shared provider behavior (identical across SDKs):

- The token endpoint URL must be HTTPS; plain HTTP is accepted only on
  loopback (`127.0.0.1` / `localhost` / `::1`). Rust additionally offers an
  `allow_plain_http` opt-in.
- The provider refreshes proactively within `max(30s, 10% of lifetime)` of
  expiry; when `expires_in` is unknown (`0`/`None`), it refreshes only after
  a 401.
- The refresh grant posts `grant_type=refresh_token&refresh_token=...&client_id=...`
  to the token endpoint; the stored refresh token is replaced only when the
  response carries a new one — Dex with `reuseInterval: 30s` reuses the current
  token within the window without rotating, so an absent or unchanged token
  keeps the old one valid.
- Racing refreshes coalesce: `refresh_access_token(rejected_token)` returns
  the current token without a grant when the rejected token is no longer the
  stored one.
- `invalid_grant` clears both tokens (`can_refresh` → false); transient or
  network errors keep the state.
- Tokens are held in memory only — the SDK never persists them (the CLI's
  `0600` session file remains the persistence story); `clear()` wipes both.
- The 168h `refresh_token_max_lifetime` absolute cap still applies: after it,
  the user must sign in again.

Use a user token set when the SDK process must act under a user identity and
that user's roles. Use a machine client (`client_credentials`) for unattended
machine identities: it needs no user interaction and re-mints every 30 minutes.

### Sign-in capabilities by entry point

| Entry point | Client credentials | PKCE / device | Refresh |
| --- | --- | --- | --- |
| `appmesh-auth.sh automation-token` | ✅ | — | — |
| `appmesh-auth.sh service-client-secret` | Prints a machine client credential | — | — |
| CLI `appm logon` | — | ✅ automatic, or `--device` / `--browser` | ✅ (session file) |
| Python SDK `ClientCredentialsProvider` | ✅ | — | Re-mints the access token |
| Python / Rust SDK `OAuthClient` | — | ✅ | ✅ built-in refresh-token provider (`from_token_set`) or custom `TokenProvider` |
| Go / Java / JS SDK | — | — | ✅ built-in `RefreshTokenProvider` or custom `TokenProvider`; static bearer setters still available (Go `SetToken`, Java `setBearerToken`, JS `setBearerToken`) |

Without flags, the CLI selects the method from the advertised flows and the
local display: browser authorization on a desktop computer, and device
authorization on a headless computer.

The CLI never prints tokens: `appm loginfo` shows the principal and the expiry
only. Use a machine client (`automation-token` or `service-client-secret` with
the SDK provider) when you need a raw unattended token. With
`APPMESH_BEARER_TOKEN` set, the CLI uses the token as-is until it expires — no
session file, no refresh. `appm loginfo` then works without a stored session
and reports the principal and expiry from that token.

## Locally issued access tokens (admin command)

An administrator with local access to the node can issue, list, revoke, and
replace App Mesh access tokens with an explicit lifetime. The command runs on
the node; it does not use an HTTP API or an administrator token:

```shell
sudo /opt/appmesh/script/appmesh-auth.sh access-token issue appmesh-container-agent 30d nightly
# stdout: ampt_<token_id>_<secret> (printed once); stderr: token_id, principal, expires_at
sudo /opt/appmesh/script/appmesh-auth.sh access-token list
sudo /opt/appmesh/script/appmesh-auth.sh access-token replace <token-id> 12h
sudo /opt/appmesh/script/appmesh-auth.sh access-token revoke <token-id>
```

- `<duration>` uses `s`, `m`, `h`, `d`, `w`, `mo` (30 days), or `y` (365 days),
  for example `30m`, `12h`, `30d`, or `1mo`. The maximum is 3650 days.
- `<principal>` is a built-in client ID (`appmesh-container-agent`,
  `appmesh-automation`, `appmesh-digital-human`) or an explicit `oidc:<sha256>`
  principal ID present in the authorization policy. The system principal is
  rejected. The token carries only that principal's roles and permissions.
- Tokens are stored under `<WorkDir>/auth/tokens/<token_id>.token` as a
  mode-0600 file containing the SHA-256 hash, principal, label, creation time,
  and expiry time. The plaintext token is never stored.
- The Engine accepts `Authorization: Bearer ampt_...` on per-request transports
  (HTTP and TCP) and validates the file, hash, expiry, and principal status on
  each request. WebSocket sessions pin the principal at upgrade, so WSS rejects
  `ampt_` tokens at the upgrade step; use HTTP or TCP. HTTP SSE streams
  re-check the bearer token on each heartbeat (15 seconds) and close when the
  token is revoked or expires.
- Revoking deletes the file; the token stops working on its next request.
  Replacing creates a new token and removes the old one; the command uses a lock
  and rolls back the new file when deleting the old file fails.
- Issuance is limited to non-administrator principals in built-in owner mode.
  The command rejects administrators, inactive principals, and the packaged
  maintenance role; the Engine also rejects a local token whose principal
  holds administrative permissions (`app-manage-all`, `config-set`,
  `host-forward`, `file-download`, `file-upload`, `file-delete`,
  `principal-set`, `principal-delete`, `role-set`, `role-delete`,
  `policy-set`, `namespace-set`, `workflow-admin`, `workflow-secret`,
  `app-run-task`, `label-set`, or `label-delete`). External mode does not
  accept local access tokens, and the command runs only on the built-in
  authentication owner (a follower never issues them; do not copy token files
  to followers).
- The command resolves `<WorkDir>` from `APPMESH_WORK_DIR`,
  `APPMESH_BaseConfig_WorkingDirectory`, or `BaseConfig.WorkingDirectory` in
  `config.yaml`, in that order, as the daemon does. The default is
  `<InstallDir>/work`.
- In containers, run the command with `docker exec <container> ...`.

## Using a machine identity from the Python SDK

`AppMeshClient` accepts a `bearer_token`, a `token_provider`, or a static
header. For unattended machine identities, use the built-in
`ClientCredentialsProvider`: it mints an access token with the
`client_credentials` grant on first use, re-mints shortly before expiry (the
access token lives only 30 minutes), and re-authenticates once after an Engine
401. With `credential_file` it reads the launcher's `client_id=` / `secret=`
file on every grant, so a secret rotation takes effect without a process
restart:

```python
from appmesh import AppMeshClient, ClientCredentialsProvider

provider = ClientCredentialsProvider(
    token_url="https://host:6060/auth/token",  # HTTPS, or plain HTTP on loopback only
    credential_file="/etc/appmesh/agent-client",  # or client_id=... + client_secret=...
    ssl_verify=False,  # for test environments only
)
c = AppMeshClient(base_url="https://host:6060",
                  token_provider=provider,
                  ssl_verify=False)
print(c.get_current_principal()["roles"])  # ['appmesh-agent']
```

A rejected client credential (`invalid_client` / `unauthorized_client`)
permanently disables the provider; network and transient errors keep the token
state, so the next call retries. The client secret never crosses into the
Engine client — only access tokens do.

Other SDKs take the token directly — Go `client.SetToken(...)`, Rust
`client.set_token(...)`, Java `setBearerToken(...)`, JavaScript
`client.setBearerToken(...)`, C++ `setBearerToken(...)` — or accept a
caller-implemented `TokenProvider` (Go `Option.TokenProvider`, Java
`Builder.tokenProvider(...)`, JavaScript `setTokenProvider(...)`, C++
`ClientConfig.tokenProvider`) following the same contract as the Python
example above.

## Reference

### Request signatures and replay protection

An access token authenticates the caller. Request replay rejection is on by default (`REST.RequestReplayProtection: enforce`); the packaged SDKs send a fresh `X-Nonce` on each HTTP request and use the frame UUID on TCP/WSS. A deployment that terminates TLS at a proxy also enables `REST.RequestSignature` after it issues a signing API key. See the Security guide, section "Request replay protection and signatures".

The order matters: with `REST.RequestSignature: enforce` every authenticated route, including `POST /appmesh/security/apikeys`, requires a valid signature. A fresh deployment that enforces from the first boot cannot issue a key over the API, and a principal that revokes its last key cannot issue itself a new one.

Recovery when no valid key remains:

1. On the daemon host, set `REST.RequestSignature: audit` (or `off`) in the effective configuration and reload with SIGHUP — mode changes apply without a restart.
2. Issue a new key with `POST /appmesh/security/apikeys` using a bearer token.
3. Set the mode back to `enforce` and reload again.

A principal without any key can also be re-keyed by an administrator who still holds a valid key: the issue endpoint accepts `{"principal": "<id>"}` with the `principal-set` permission.

### Identities and clients

| Item | Value |
| --- | --- |
| Administrator | `admin@appmesh.local` / username `admin` / user ID `2d1c8c38-3898-4c89-a78b-3caa42f203c1` |
| Read-only viewer (optional, `APPMESH_AUTH_GUEST=on`) | `guest@appmesh.local` / username `guest` / user ID `93ad39b4-eb6f-4945-97a1-3366451867fb` |
| Machine clients | `appmesh-automation`, `appmesh-container-agent`, `appmesh-digital-human` (confidential; each principal is derived from the client ID and stays stable across secret regeneration) |

OAuth clients defined in `src/apps/identity/dex.yaml`:

| Client ID | Type | Purpose |
| --- | --- | --- |
| `appmesh-api` | public | Audience target |
| `appmesh-cli` | public | CLI and native clients (RFC 8252) |
| `appmesh-web` | public | Browser authorization code + PKCE |
| `appmesh-mcp-user` | public | MCP clients (Dex has no dynamic registration); PKCE S256 is mandatory — third-party MCP clients follow the MCP spec's authorization code + PKCE flow; a client that cannot reach the issuer can present a service-client token instead |
| `appmesh-automation` | confidential | `client_credentials` for CI and unattended jobs |
| `appmesh-container-agent` | confidential | `client_credentials` for the container and Kubernetes agent |
| `appmesh-digital-human` | confidential | `client_credentials` for the digital-human integration |

### Lifetimes

| Item | Value |
| --- | --- |
| Access token | 30 minutes (JWT `exp - iat` = 1800 seconds; the grant response reports `expires_in: 1799`) |
| Signing keys | 6 hours |
| Refresh token | Reuses current token within `reuseInterval: 30s` without rotating; after the window tokens rotate and the superseded token stays valid only within the grace window; idle expiry `validIfNotUsedFor: 168h`; absolute cap `absoluteLifetime: 168h` (configurable via `oidc.yaml` `refresh_token_max_lifetime`) — rotation does not extend it |

Every SDK ships a built-in refresh-token provider fed from a
[token set](#token-set--access--refresh-token-long-running-sdk-processes), and
all SDKs also support refresh through a caller-implemented `TokenProvider`
(see [Sign-in capabilities by entry point](#sign-in-capabilities-by-entry-point));
only the full OAuth clients (PKCE / device grants) remain Python- and
Rust-only. When refresh tokens are disabled
([Disabling refresh tokens](#disabling-refresh-tokens)), long-running
processes must re-authenticate after the access token expires.

### Roles

| Role | Permissions |
| --- | --- |
| `appmesh-admin` | All 35 permissions, including `app-reg`, `app-run-task`, `file-delete`, `host-forward`, `principal-set`, `role-set`, `namespace-set`, `policy-set`, `workflow-admin` |
| `appmesh-maintenance` | `app-control`, `app-manage-all`, `app-view-all`, `config-view`, `host-resource-view` |
| `appmesh-workflow-runner` | `app-delete`, `app-output-view`, `app-reg`, `app-run-async`, `app-run-task`, `app-subscribe`, `app-view`, `host-forward`, `label-view`; bound to workflow step applications |
| `appmesh-agent` | `app-delete`, `app-output-view`, `app-run-async`, `app-view`; bound to `appmesh-container-agent` |
| `digital-human` | `app-run-task`, `app-view`, `app-output-view`; bound to `appmesh-digital-human` |
| `appmesh-viewer` | `app-view`, `app-output-view`, `config-view`, `host-resource-view`, `label-view`, `role-view` |

`GET /appmesh/permissions` returns the full permission list. The packaged role assignments are in `src/daemon/security/authorization.yaml`.

`app-view` lists and reads the applications the share bits allow: those owned by the caller and those shared with other users. `app-view-all` sees every application regardless of ownership and implies `app-view`; grant it to monitoring or maintenance identities that need cluster-wide visibility.

Requests without a credential get the roles configured in `REST.AnonymousRoles` (see [Anonymous access](Security.md#anonymous-access) in the Security guide).

### Ports

[Ports.md](../deploy/Ports.md) is the port specification. The identity listeners are:

| Port | Owner | Purpose |
| --- | --- | --- |
| 6065 | authentication service | Issuer and token endpoint |
| 6066 | authentication service | Telemetry (`/healthz`) |
| 6067 | authentication service | Administrative gRPC API, mutual TLS, loopback only; off by default, enabled with `APPMESH_AUTH_ADMIN_UI=on` |
| 6068 | administration UI | `dexuser` System App web UI, loopback only; off by default, enabled with `APPMESH_AUTH_ADMIN_UI=on` |

Clients reach the issuer through the agent on 6060, which proxies the issuer path.

One caveat of that proxy: `GET /auth/` — the root of the issuer path — answers
a bare `404 page not found`. The bundled authentication service has no handler
on its root, so opening `https://<host>/auth` in a browser (which
301-redirects to `/auth/`) lands on that 404. This is expected and does not
affect sign-in: the OIDC flow uses the real endpoints under the issuer path
(`/auth/auth?...`, `/auth/token`, `/auth/.well-known/openid-configuration`,
…), never the root.
