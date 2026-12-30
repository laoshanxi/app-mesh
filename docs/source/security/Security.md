# Security

App Mesh is an OAuth 2.0 protected resource. It trusts one OpenID Connect issuer. It keeps authentication separate from App Mesh authorization.

This document defines security behavior. Use [CLI](../interfaces/CLI.md) for sign-in commands. Use [Deployment](../deploy/Install.md) for installation procedures. Use [Authentication](Authentication.md) for password and token operations in the built-in mode. Use [Cluster Authentication](../engine/Cluster.md) for the multi-node owner/follower design. Use [ADR 0009](https://github.com/laoshanxi/app-mesh/blob/main/docs/adr/0009-authentication-service.md) for the authentication-service implementation decision.

## Trust boundaries

| Component | Responsibility | Excluded responsibility |
| --- | --- | --- |
| Authentication service | Authenticate identities. Issue signed access tokens. Operate OAuth and OpenID Connect flows. | App Mesh permissions and process execution. |
| Engine | Validate access tokens. Resolve principals. Enforce roles, ownership, and execution policy. | Passwords, MFA, users, and token issuance. |
| Agent | Route authentication paths. Forward the caller bearer without a change. | Token exchange, token storage, and token issuance. |
| MCP server | Validate a bearer at the MCP boundary. Forward the same bearer to the Engine. | App Mesh authorization decisions and token issuance. |
| SDK | Attach a caller-owned bearer. Python and Rust can also manage an OAuth token lifecycle. | Engine-owned login or token signing. |

An external identity provider can connect to the authentication service. The Engine and SDK do not depend on that upstream provider.

## Issuer and access URL

The issuer and access URL have different purposes.

- The `issuer` is the identity in the token `iss` claim. All cluster nodes must use the same value.
- The `access_url` is the route that one process uses to reach the same authentication service.

The access URL can use a private route. This route must resolve to the same issuer. Discovery must publish the canonical issuer.

Use HTTPS for a remote access URL. Keep TLS verification enabled. Supply a CA file when the service uses a private CA.

## Token validation

The Engine accepts an RFC 6750 `Authorization: Bearer` value. The Engine performs these checks:

1. It reads OpenID Connect discovery from the configured access URL.
2. It compares the discovered issuer with the configured issuer.
3. It accepts only configured asymmetric signature algorithms. The default is RS256.
4. It selects a signing key by `kid`.
5. It verifies the signature, issuer, audience, expiry, and not-before values.
6. It derives a principal ID from the immutable issuer and subject.
7. It loads the current App Mesh authorization data for that principal.

Every token must contain the `appmesh-api` audience. A display name, email address, group, or token role does not grant an App Mesh permission.

Refresh tokens stay between the client and the authentication service. The Engine never sees one. The built-in service issues refresh tokens only for flows that request `offline_access`, and only while `refresh_token` is enabled in `oidc.yaml` (`APPMESH_AUTH_REFRESH_TOKEN`). `refresh_token_max_lifetime` (`APPMESH_AUTH_REFRESH_TOKEN_MAX_LIFETIME`, default 168h) caps the whole refresh chain, not one rotation. `/appmesh/auth/config` advertises `"refresh_token": false` when the feature is disabled; an older daemon omits the key, which means enabled.

The built-in service keeps one refresh-token chain for each account, connector, and client ID. A new sign-in with the same account and the same client ID replaces the earlier chain. The earlier session then fails its next refresh with `invalid_grant`; the CLI removes that session and asks for `appm logon` again. Each surface uses its own client ID so that one sign-in does not end another: the CLI uses `appmesh-cli`, the web UI uses `appmesh-web` for both the browser flow and the password form, and MCP clients use `appmesh-mcp-user`. Two CLI sign-ins with the same account on two hosts do replace each other. A script must not request `offline_access` with the CLI client ID. Use the `appmesh-automation` client, or an SDK password provider, which re-authenticates without a refresh token.

The Engine caches discovery data and signing keys for a limited time. An unknown key ID can cause one controlled refresh. A bounded negative cache limits repeated refresh attempts. The Engine does not fall back to local token signing or a second issuer.

## Transport behavior

- REST validates the bearer on each protected request.
- TCP carries the bearer in each request envelope. The Engine validates it for each request.
- WSS accepts the handshake without a bearer and validates it when the first frame arrives. The Engine pins the principal to that connection.

A direct WSS frame does not need to repeat the bearer. A forwarded WSS frame must contain the same bearer. The gateway rejects a frame that resolves to a different principal. The target validates the bearer again.

Reconnect after a token refresh. A WSS frame cannot change the pinned principal.

File upload and download endpoints validate the bearer before file access. They also enforce the required file permission.

TLS listeners can require a client certificate (`REST.SSL.VerifyClient`). Mutual TLS is a transport-level check. It does not replace the bearer token: the Engine still validates the bearer on each request, and a target Engine validates a forwarded bearer again. A client certificate does not create a principal or grant a permission. See [TLS and certificates](TLS.md#mutual-tls-mtls).

The CLI remembers a remote endpoint with its transport settings, so later
commands need no `-H`, `--ca-cert`, or `--no-verify`. See
[TLS and certificates](TLS.md) for the listener configuration and the client
matrix.

## Deployment behind a TLS-terminating gateway

Enterprise networks usually centralize TLS at an edge layer: a load balancer,
API gateway, or service-mesh sidecar terminates TLS and forwards plaintext HTTP
to the services behind it. App Mesh supports this shape explicitly.

Set `REST.SSL.SSLEnabled: false` (default `true`). Every listener — the
REST/WebSocket port and the TCP frame port — then accepts plaintext, and the
certificate paths and `VerifyClient` under `SSL` are ignored. The configuration is an explicit
operator choice: a missing certificate file never silently degrades a TLS
deployment to plaintext.

Requirements for this shape:

- The listeners must stay bound to a trusted network segment (a private
  interface, a container overlay network, or a pod network). The gateway owns
  the public surface and the certificate lifecycle.
- The gateway must pass the `Authorization` header, the WebSocket upgrade, and
  the `X-Nonce` replay-protection header through unchanged. When request
  signatures are enabled, it must also pass `X-Request-Key`, `X-Timestamp` and
  `X-Signature`. Session affinity is not required: every request carries its
  own bearer.
- The framed TCP port is a custom protocol, not HTTP. A typical HTTP gateway
  does not forward it; reach it directly on the trusted network (each SDK has
  an explicit plaintext transport option), or front it with a plain TCP proxy.
- Apply one transport mode across the cluster. A follower pulls authorization
  state from the owner over the same listener shape; a plaintext owner cannot
  serve TLS followers (and vice versa). Forwarding follows the same mode: a
  plaintext node forwards plaintext. SDK forward targets given as a bare host
  default to TLS — name the scheme explicitly (`http://host`) on a plaintext
  cluster.

Clients:

- To the gateway, clients keep using `https://` and `wss://` — nothing changes
  for them; TLS ends at the gateway.
- Direct connections to a plaintext daemon are opt-in per client: the CLI uses
  a `ws://` or `http://` `-H` endpoint (the transport mode is remembered with
  the endpoint at logon, like a CA), the Python SDK passes
  `plain_transport=True` to the TCP and WSS clients, the Rust SDK builder uses
  `.plain_transport(true)`, the Go SDK dials `TCPConnection.ConnectPlain` or a
  `ws://` URL, the Java SDK builders use `.plainTransport(true)`, and the
  JavaScript SDK sets `plainTransport: true` on `AppMeshClientTCP`. Every SDK
  keeps TLS as the default.

With transport protection moved upstream, enable the request signature layer
(`REST.RequestSignature: enforce`) so tampering on the trusted segment is still
detected: the HMAC signature covers the method, path, query, body hash,
timestamp, and nonce of every request (see "Request replay protection and
signatures").

## Principal and authorization model

The principal ID is stable for one issuer and subject. The Engine does not use a username as an ownership key.

`authorization.yaml` contains:

- principal status;
- role definitions;
- role bindings;
- optional operating-system execution mappings;
- the first-administrator role;
- the durable first-administrator enrollment state;
- API request-signing keys (key id, owner principal, creation time, secret). Secrets are encrypted at rest with the node's secret master key; older files with cleartext secrets still load and are re-saved encrypted.

It does not contain a password, refresh token, MFA seed, or directory group.

An application stores `owner_principal_id`. A response can also contain `owner_display_name`. The display name is for output only. It does not affect authorization.

The Engine refuses to delete a principal that owns an application. A deleted principal becomes a role-free tombstone. This rule prevents automatic provisioning from creating a new owner with the same identity.

## Application file system sandbox

The [application sandbox](../engine/Sandbox.md) confines the file access of native application processes with Linux Landlock. The sandbox is enabled by default in mode `write`. The node default degrades to `off` where Landlock is unavailable or a root daemon has no non-root execution user; an explicit Principal mode fails closed. An application definition has no sandbox field: the node (`Sandbox.Enable`, `Sandbox.Mode`) and the Principal (`sandbox.mode`) define the mode, and an application cannot weaken it. [Sandbox.md](../engine/Sandbox.md) is the single specification of the modes, the workspace, the requirements, and the limits.

## First administrator

The built-in installation creates one packaged administrator identity. This identity has no App Mesh role before enrollment.

The CLI can assign the first administrator role after a successful normal sign-in. The Engine accepts the assignment only when all conditions are true:

- the verified subject is the packaged administrator subject;
- the request uses a direct loopback connection;
- the node is the built-in standalone node or authentication owner;
- the durable enrollment state is open;
- the assignment has not succeeded before.

The Engine does not use the username, email address, display name, group, or token role for this decision. A forwarded request cannot complete enrollment. A direct remote request cannot complete enrollment.

The operation writes the role binding and closes the enrollment state in one atomic change. A later role removal does not reopen enrollment.

Enrollment guidance for operators:

- Run the enrollment from the daemon host, with the packaged administrator signed in, as the first action after installation.
- The enrollment window closes after the first success, after the installation of a pre-existing first-administrator binding, or when the node becomes an authentication replica.
- Keep the packaged administrator credential in the secrets file protected. The file is the bootstrap credential. Limit file access to the installation user.
- If the packaged credential is exposed, treat it as compromised: replace the credential with `set-initial-password` or `rotate-initial-password` before the node serves remote clients.

## Built-in credentials

The built-in profile creates one administrator. The optional read-only viewer is enabled only when `APPMESH_AUTH_GUEST=on` is set. Setup stores only the password hash in the authentication-service runtime configuration; it does not keep the initial password in plaintext on disk. Set a known password with `set-initial-password` (or mount it through `APPMESH_ADMIN_PASSWORD_FILE` in a container) before first sign-in. `rotate-initial-password` prints a generated password one time.

The launcher does not put a password in a command argument or environment variable. It does not write a password to a log.

Use an external authentication deployment when you need user lifecycle management, MFA, password reset, or directory policy.

## Administration interfaces

The `dexuser` administration UI and its Dex administrative gRPC API are off by default. Set `APPMESH_AUTH_ADMIN_UI=on` in the service environment and restart to enable them; a disabled UI starts neither listener. When enabled, the UI listens on `127.0.0.1:6068` and the launcher rejects a non-loopback listen value. Its administration pages require a session or an access token that holds the App Mesh permission `principal-set`. The server asks the Engine for the permission of the caller's token. A token without the permission gets 403. If the Engine cannot answer, the request gets 503. The packaged automation client is exempt because the daemon's own user scripts use it. The packaged web gateway does not proxy this UI. See [ADR 0015](https://github.com/laoshanxi/app-mesh/blob/main/docs/adr/0015-dexuser-principal-set.md).

The loopback binding is still required. The administrative gRPC API behind the UI has a wider exposure model:

- The gRPC listener (`127.0.0.1:6067`, rendered only when the UI is enabled) is protected only by mutual TLS. A caller who can read the mTLS client certificate and key (`ssl/client.pem` and `ssl/client-key.pem` under the work directory) can invoke the gRPC administration API directly, without the UI.
- A local process that can reach the UI and holds an access token with `principal-set` can reach the same administrative operations, so the UI grants no privilege beyond that token.

Three rules follow from this model:

1. The launcher accepts only a loopback listener (`APPMESH_AUTH_ADMIN_LISTEN` and `APPMESH_AUTH_GRPC_LISTEN`) and fails on a non-loopback value. Do not add a reverse proxy in front of it. A proxy would expose user and client management to every principal that holds `principal-set`, and to the automation client.
2. Keep `APPMESH_AUTH_ADMIN_UI` unset or `off` (the default) unless an operator needs the UI. The `dexuser` App is a system App, so a disabled UI cannot be enabled through the application API. See [Authentication](Authentication.md#enabling-the-administration-ui).
3. `add-user` needs the UI: set `APPMESH_AUTH_ADMIN_UI=on` in the service environment, restart, add the user, then set it back to `off` and restart. Access the UI with an SSH port-forward to `127.0.0.1:6068`. The web UI **Security > Users** page shows these instructions and does not proxy the UI.

## Secret protection

The package creates a 256-bit master key for application and workflow `secret_env` values. The Engine uses AES-256-GCM. The key file must be a regular owner-only file.

Back up the master key with application state. App Mesh cannot recover encrypted values without this key.

## Shared authentication service

A cluster uses one logical issuer. Each Engine validates tokens locally. Each Engine also uses the shared App Mesh authorization data.

A follower does not create built-in credentials. It does not run a second authentication-service writer. It trusts the same issuer as the owner.

Set up the owner and join followers with the `setup.sh --auth-role owner|follower` actions described in [Deployment](../deploy/Install.md#cluster-authentication-service); the role also applies at package installation time through `APPMESH_AUTH_ROLE`. The packaged `identity` App stays enabled on a follower. It runs inert: it stays healthy, it starts no Dex process, and it writes no authentication state.

Authorization data is node-local: the principal and role APIs write the node that serves the request, and a forwarded change affects only the target node. [Cluster](../engine/Cluster.md#authorization-data-consistency) specifies the two ways to keep nodes consistent — engine replication with the owner as single writer, or manual distribution.

The built-in database supports one active authentication owner. Use this failover sequence:

1. Stop or fence the old owner.
2. Restore or mount the persisted authentication state on the new owner.
3. Set the new node role to `owner`.
4. Update private access routes.
5. Start the new owner.
6. Verify discovery, signing keys, sign-in, and authorization.

Do not run two active owners against copied or shared writable database state. Use an external service with replicated storage when you need active-active availability.

## Direct and forwarded requests

A direct client gets authentication configuration from the selected Engine. It gets a token from the configured authentication service. The selected Engine validates that token.

A forwarded client sends discovery through the gateway to the target Engine. It then gets a token directly from the shared authentication service. The gateway forwards the bearer without a change. The target Engine validates the token and applies its authorization data.

Forwarded session reuse is safe only when each target advertises the same issuer, client ID, and audience. The CLI checks these values before it uses a stored session.

The gateway validates the bearer before it resolves or connects to the target. The target validates the same bearer again. The gateway does not forward a managed-process proof. It marks the request as forwarded so that the target can reject direct-only operations.

Anonymous forwarding is limited to these discovery requests:

- `GET /.well-known/oauth-protected-resource`;
- `GET /appmesh/auth/config`.

The [anonymous access](#anonymous-access) mode does not extend this list. A
forwarded request outside these paths still requires a bearer.

HTTP, TCP, and WSS can forward normal request methods. HTTP supports one response for each request. Forwarded subscriptions require TCP or WSS because events need a persistent connection.

## Internal proofs

Some local operations use a narrow internal proof. Examples include a workflow capability, a per-spawn pre-shared key with per-request HMAC for managed system processes (Agent and Workflow), a managed-process key for the task RPC, and optional mTLS.

An internal proof does not create a principal. It does not replace a user bearer. Each proof has a limited operation and transport scope.

## Request replay protection and signatures

Two independent hardening layers can be enabled per deployment. Both accept `off`, `audit`, or `enforce`:

- `REST.RequestReplayProtection` rejects a repeated request nonce. It defaults to `enforce`.
- `REST.RequestSignature` requires a valid HMAC request signature. It defaults to `off` so a fresh deployment can issue its first API key. Enable `enforce` when TLS terminates at an untrusted proxy.

`REST.RequestReplayWindowSeconds` (10 to 3600, default 300) bounds both layers. It defines how long a nonce is remembered and how far an `X-Timestamp` value may drift from the daemon clock (the signature and replay checks add a fixed 30-second grace on top of the window). Reload the daemon configuration (SIGHUP) to change a mode without a restart.

Replay protection works without client changes on TCP and WSS transports. Each framed request already carries a unique `uuid`, and the daemon uses it as the nonce. HTTP clients send the nonce in the `X-Nonce` header. The packaged SDKs send a fresh `X-Nonce` on every authenticated HTTP request; a custom HTTP client must send it when replay protection is in `enforce` mode. An authenticated HTTP request without a nonce is rejected with `401`. A repeated nonce is rejected with `409`.

### API keys

A request signature is produced with a per-principal API key. Manage keys through the REST API:

| Endpoint | Purpose |
| --- | --- |
| `POST /appmesh/security/apikeys` | Issue a key for the caller. An administrator may pass `{"principal": "<id>"}` and issue for another principal. |
| `GET /appmesh/security/apikeys` | List the caller's keys. `?all=1` lists every key and needs the `principal-list` permission. |
| `DELETE /appmesh/security/apikeys/{key_id}` | Revoke a key. The owner or the `principal-set` permission may revoke. |

The response of `POST /appmesh/security/apikeys` contains the secret exactly once. Store it at the client. The daemon stores the key in the authorization file with mode `0600` on POSIX and an owner-only ACL on Windows; the secret is encrypted at rest. Cluster replication copies API keys to follower nodes with the rest of the policy — the replication snapshot carries the secrets so followers can verify signatures, so keep the replication listener on TLS. A principal may hold at most 10 keys. A principal that is disabled or deleted stops its keys from verifying; deleting a principal removes its keys.

A key belongs to one principal for issuing and revocation, but the signature does not bind the key to the bearer on the wire: any valid key can sign a request that authenticates with any bearer. Enforce mode adds integrity, not a second authentication factor — it does not contain a stolen bearer token.

### Signature format

A signature is an integrity layer on top of bearer authentication. It does not replace the bearer token. Authorization is still decided by the bearer.

The client sends four headers on each request:

| Header | Content |
| --- | --- |
| `X-Request-Key` | The API key id, for example `ak-3f9c2a81b0d4`. |
| `X-Timestamp` | Unix time in seconds. |
| `X-Nonce` | A random value, unique per request. |
| `X-Signature` | Hex HMAC-SHA256 over the string to sign. |

Build the string to sign with this exact form:

```
METHOD + "\n" + path + "\n" + sortedQuery + "\n" + sha256hex(body) + "\n" + timestamp + "\n" + nonce
```

- `path` is the request path without the query. Use the path exactly as sent. Do not percent-decode it.
- `sortedQuery` joins the query parameters as `key=value` pairs with `&`. Sort the pairs by key, then by value. Use the decoded parameter values. An empty query is an empty string.
- `sha256hex(body)` is the lowercase hex SHA-256 of the request body. A request without a body hashes the empty string.
- The five file routes (`GET`, `POST`, and `DELETE` on `/appmesh/files`, plus the two `/appmesh/files/ws` data-channel variants) sign the empty string in place of the body hash, and the signed path is the file route without the trailing `/ws`. The `/ws` suffix selects the transfer channel; it is not part of the signed resource. This exemption is documented: the signature binds the method, path, query, timestamp, and nonce, but not the file content.

TCP and WSS clients carry the four headers in the request header map. The framed message `uuid` may serve as the nonce.

The daemon compares signatures in constant time. A request that fails verification is rejected with `401` in `enforce` mode and logged in `audit` mode.

### Scope and limits

- The nonce cache is node-local. Each node rejects a nonce it has already served. Forwarded write requests reach the owner node, so the effective protection covers the write path.
- Requests that carry no credential are exempt. Public routes stay reachable for browsers and probes.
- Internal workflow capabilities are exempt. They are loopback-only and time-bound.
- The signed surface is the canonical string only: method, path, query, body hash, timestamp, nonce. Request headers are not signed — `X-File-Path`, `X-File-Overwrite`, the file mode, user, and group headers, and `X-Target-Host` can be rewritten by a TLS-terminating proxy without breaking the signature. Signatures protect the request line and body, not header-based routing decisions.
- `sortedQuery` joins decoded `key=value` pairs with `&` and does not re-encode, so two distinct raw query strings can share one canonical form (`a=1%26b%3D2` and `a=1&b=2` both canonicalize to `a=1&b=2`). Query consumers in this API are switches and filters; treat the query layer as replay-safe but not tamper-proof against a rewriting proxy.
- A deployment that terminates TLS at a proxy should enable `RequestSignature` in `enforce` mode. The signature then survives the proxy hop.

## Anonymous access

Anonymous access serves clients that send no `Authorization` header. The
intended use is a trusted intranet. The mode is off by default. App Mesh then
requires a valid bearer on every protected request.

### Configuration

`REST.AnonymousRoles` in `config.yaml` controls the mode. The value is a list
of role names:

```yaml
# config.yaml
REST:
  AnonymousRoles: ["appmesh-admin"]
```

- An empty list (the default) keeps authentication mandatory.
- A non-empty list enables the mode. `["appmesh-admin"]` opens the whole API
  to the intranet. `["appmesh-viewer"]` limits anonymous callers to
  view-only permissions.
- The environment variable `APPMESH_REST_AnonymousRoles` overrides the list
  with a comma-separated value, for example `appmesh-viewer`. The override
  works only when `config.yaml` already defines `AnonymousRoles` as an array
  key (`AnonymousRoles: []`).

The setting is startup-only. SIGHUP and a configuration `PUT` do not reload
the key. Restart the daemon after a change.

### Request decision

The Engine applies these rules:

1. A request without an `Authorization` header authenticates as the anonymous
   principal `system:anonymous`. The principal holds the configured roles.
2. A request with an invalid or expired bearer gets `401`. The Engine does not
   fall back to the anonymous principal.
3. A request with a valid bearer authenticates as the principal of that
   token.

RBAC works as usual for the anonymous principal. Roles resolve to
permissions, namespace rules apply, and resource-level decisions are
unchanged. A deployment can therefore serve clients with tokens and clients
without tokens at the same time.

### Transports

- The Engine decides each HTTP (6060) and TCP (6062) request separately.
- The Engine decides a WSS (6063) connection at the WebSocket upgrade. The
  connection keeps one identity for its lifetime.
- A forwarded request still requires a bearer. The `host-forward` gateway
  path is unchanged.
- A local `ampt_` token is still rejected on WSS.

### The anonymous principal

The configuration seeds the `system:anonymous` principal of kind `System` at
startup. The REST API cannot update or delete this principal. The REST API
cannot issue an API key for it. The configuration is the only source of truth;
a later boot re-seeds the principal from `REST.AnonymousRoles`.

### Startup behavior and side effects

- The Engine skips the startup readiness gate for OpenID Connect discovery and
  signing keys. The authentication service can be absent at startup. The
  Engine fetches discovery data and signing keys when the first token arrives.
- The startup log prints a WARNING banner. The wording is stronger when a
  listener binds a non-loopback address.
- `GET /appmesh/auth/config` adds the boolean field `anonymous_access` to its
  public response. See [Public authentication
  endpoints](#public-authentication-endpoints).
- `REST.MetricsRequireAuth` is independent of this mode. Metrics
  authentication behaves as before.

Anyone who can reach a listener acts with the configured roles. Do not enable
anonymous access on an untrusted network. Limit the mode to a trusted
intranet. Prefer a read-only role over an administrator role.

## Public authentication endpoints

| Endpoint | Purpose |
| --- | --- |
| `GET /.well-known/oauth-protected-resource` | Return resource metadata. |
| `GET /appmesh/auth/config` | Return public issuer, audience, client, scopes, and flow hints. |
| `GET /appmesh/principals/self` | Return the verified principal and effective authorization. |
| `GET /appmesh/principals/self/permissions` | Return effective permission IDs. |

The first-administrator endpoint is a restricted authorization operation. It is not a login endpoint.
