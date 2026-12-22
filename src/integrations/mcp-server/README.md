# App Mesh MCP server

The MCP server exposes App Mesh operations over **stateless Streamable HTTP** (MCP spec
2026-07-28). It is an OAuth 2.1 protected resource.

> This is the full-featured server (5 dispatch tools covering 31 operations, remote clients
> over HTTP). For a STDIO bridge launched as a subprocess by a local LLM runtime, see
> [`../mcp-bridge`](../mcp-bridge/README.md).

The MCP server validates the caller access token. It forwards the same token to the Engine. The Engine validates the token again and makes the App Mesh authorization decision.

The MCP server does not receive a password. It does not issue or exchange a token.

## 2026-07-28 spec alignment

- **Stateless Streamable HTTP**: no session state is kept between requests; each request
  gets a plain JSON response.
- **`server/discover`**: clients can probe capabilities and the server instructions before
  the initialize handshake.
- **Cache hints**: `tools/list` and `server/discover` results carry `ttlMs`/`cacheScope`
  hints (private scope; TTL from `APPMESH_MCP_CACHE_TTL`, default 60 seconds). File
  resource reads override the hint with a zero TTL. The 2026-07-28 caching model
  (SEP-2549) does not cover `tools/call` results (`CallToolResult` is not a
  `CacheableResult` in mcp 2.4), so read-only list actions — `manage_app`
  `list_apps`, `manage_security` `list_principals`/`list_roles`/`list_permissions`,
  `manage_host` `list_labels` — carry the hint in the result `_meta` under
  `io.modelcontextprotocol/cache` instead, the convention hint-aware clients read.
  Mutations and file payloads never carry a hint.
- **Progressive discovery**: instead of one tool per daemon operation, the server exposes
  five dispatch tools selected by an `action` enum, so default sessions do not pay the
  token cost of the whole tool surface. All results are `structuredContent`;
  `transfer_file` also declares an explicit `outputSchema` (the other tools use the
  generic object schema fastmcp derives from their return type).

| Tool | Actions |
| --- | --- |
| `manage_app` | `list_apps`, `get_app`, `add_app`, `delete_app`, `enable_app`, `disable_app`, `check_app_health`, `get_app_output`, `run_app_sync`, `run_app_async` |
| `run_task` | `send`, `cancel` |
| `transfer_file` | `download`, `upload_url` |
| `manage_security` | `get_current_principal`, `list_principals`, `update_principal`, `delete_principal`, `list_permissions`, `get_effective_permissions`, `list_roles`, `update_role`, `delete_role` |
| `manage_host` | `get_host_resources`, `get_metrics`, `get_config`, `set_config`, `set_log_level`, `list_labels`, `update_label`, `delete_label` |

## Install

```shell
python3 -m pip install -r requirements.txt
```

Or use the published image `laoshanxi/appmesh:mcp`. It contains the server
and its Python dependencies. The compose cluster uses this image
(see `script/docker/docker-compose.yaml`).

## Configure

Set these values:

```shell
export APPMESH_URL=https://127.0.0.1:6060
export APPMESH_CA=/opt/appmesh/work/ssl/ca.pem
export APPMESH_AUTH_ISSUER=https://appmesh.example.com/auth
export APPMESH_AUTH_ACCESS_URL=http://127.0.0.1:6065/auth
export APPMESH_AUTH_AUDIENCE=appmesh-api
export APPMESH_MCP_PUBLIC_URL=https://appmesh.example.com:6070
```

| Variable | Default | Purpose |
| --- | --- | --- |
| `APPMESH_URL` | `https://127.0.0.1:6060` | Engine REST URL. |
| `APPMESH_DAEMON_PUBLIC_URL` | `APPMESH_URL` value | Daemon URL advertised by `transfer_file` action `upload_url`. Set it when the client reaches the daemon through a different address. |
| `APPMESH_CA` | unset | CA file or directory for Engine TLS. |
| `APPMESH_SSL_VERIFY` | `true` | Engine TLS verification when no CA path is set. |
| `APPMESH_AUTH_ISSUER` | required | Canonical issuer in the token `iss` claim. |
| `APPMESH_AUTH_ACCESS_URL` | required | Route for discovery and signing keys. |
| `APPMESH_AUTH_CA_PATH` | unset | CA file or directory for the authentication route. |
| `APPMESH_AUTH_TLS_VERIFY` | `true` | TLS verification when no authentication CA path is set. |
| `APPMESH_AUTH_AUDIENCE` | `appmesh-api` | Required resource audience. |
| `APPMESH_MCP_HOST` | `0.0.0.0` | Listener address. |
| `APPMESH_MCP_PORT` | `6070` | Listener port. |
| `APPMESH_MCP_PUBLIC_URL` | derived | Public MCP base URL in metadata. |
| `APPMESH_MCP_TLS_CERT` | unset | MCP HTTPS certificate. |
| `APPMESH_MCP_TLS_KEY` | unset | MCP HTTPS private key. |
| `APPMESH_MCP_CACHE_TTL` | `60` | Client-side cache TTL (seconds) for `tools/list`/`server/discover` hints and the per-call `_meta` hint on read-only list tool actions; `0` disables the hints. |

The issuer and access URL must refer to the same authentication service. Discovery must publish the configured issuer.

## Run

```shell
python3 appmesh_server.py
```

To run the server as an App Mesh application, update `appmesh_mcp_app.yaml` and register it:

```shell
appm add --stdin appmesh_mcp_app.yaml
```

## Client registration

Use a pre-registered public OAuth client. Configure its redirect URI for your MCP client. The built-in deployment includes the `appmesh-mcp-user` public client. The Dex deployment enforces PKCE S256 (`oauth2.pkce.enforce`): an MCP client that follows the MCP spec's authorization code + PKCE flow works unchanged; plain authorization-code requests are rejected.

The MCP server publishes protected-resource metadata at:

```text
/.well-known/oauth-protected-resource/mcp
```

## Node selection

The application and file tools accept an optional `target_host` argument. Pass the node's full
hostname (the compose hostname, for example `appmesh_slave1`) to forward the call to that node; the
server sends it as the Engine's `X-Target-Host` header, the same semantics as REST forwarding. Omit
the argument to target the node the server is configured with (`APPMESH_URL`). A client that can set
HTTP headers may instead send `X-Target-Host` on the MCP request; the tool argument wins when both
are present.

## File transfer

- **Download**: `transfer_file` action `download` returns an MCP resource link
  (`appmesh://files/...`). The client reads it back through the resources interface; the
  bytes stream from the daemon through the MCP server to the client, never entering the
  LLM context, with no size limit in the tool result.
- **Upload**: `transfer_file` action `upload_url` asks the daemon for a signed
  one-time upload ticket (`POST /appmesh/files/upload-url`) and returns the
  redeem URL (`POST /appmesh/files/redeem`) plus the headers to send verbatim.
  The `X-File-Upload-Ticket` header replaces the bearer credential on that one
  upload: the ticket is bound to the path and overwrite flag, expires at the
  returned `expires_at`, and is consumed atomically — a failed upload burns it,
  so the client calls `upload_url` again to retry. When `target_host` is set,
  the returned headers include `X-Target-Host` so the upload reaches the node
  that issued the ticket.

Pass an absolute path to the file tools, for example `/opt/appmesh/work/share/example.txt`. A
relative path such as `share/example.txt` is not accepted and the Engine replies with HTTP 403. By
default the Engine serves files only under `/opt/appmesh/work/share` or `/opt/appmesh/work/workspaces`
(a configured `FileAllowedBaseDir` replaces the default jail). These paths are on the daemon host,
not on the MCP client. Verify TLS against the Engine CA when connecting to the upload endpoint.

## Tasks

`run_task` action `send` returns the response of the application in `result`. A JSON response
(for example an llm-agent `session_send` reply) is returned as an object so the model reads
`data.answer` or `code` directly; any other payload stays a raw string. See the
[llm-agent README](../../apps/llm-agent/README.md) for the request and reply format.

## Authorization

The Engine uses the authenticated principal for ownership and RBAC. Register the MCP application with a principal that has only the required permissions.

See [SDK Behavioral Contract](../../../docs/source/interfaces/SDKContract.md) for bearer behavior. See [Security](../../../docs/source/security/Security.md) for trust boundaries.
