# App Mesh MCP server

The MCP server exposes App Mesh operations over Streamable HTTP. It is an OAuth 2.1 protected resource.

> This is the full-featured server (31 tools, remote clients over HTTP). For a STDIO
> bridge launched as a subprocess by a local LLM runtime, see [`../mcp-bridge`](../mcp-bridge/README.md).

The MCP server validates the caller access token. It forwards the same token to the Engine. The Engine validates the token again and makes the App Mesh authorization decision.

The MCP server does not receive a password. It does not issue or exchange a token.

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
| `APPMESH_DAEMON_PUBLIC_URL` | `APPMESH_URL` value | Daemon URL for the file tools. The returned curl commands run on the client machine. Set it when the client reaches the daemon through a different address. |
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

File tools return a `curl` command. The MCP server does not read file bytes. The client transfers bytes directly to or from the Engine.

Set `APPMESH_TOKEN` to an App Mesh access token before you run a returned command. The command
includes `-k` because the Engine normally presents a self-signed or private-CA certificate; replace
it with `--cacert` when the client machine trusts the Engine CA.

Pass an absolute path to the file tools, for example `/opt/appmesh/work/share/example.txt`. A
relative path such as `share/example.txt` is not accepted and the Engine replies with HTTP 403. By
default the Engine serves files only under `/opt/appmesh/work/share` or
`/opt/appmesh/work/workspaces` (a configured `FileAllowedBaseDir` replaces the default jail). These
paths are on the daemon host, not on the MCP client.

## Tasks

`run_task` returns the response string of the application. For an llm-agent `session_send` request, it returns the parsed JSON reply, so the model reads `data.answer` or `code` directly. See the [llm-agent README](../../apps/llm-agent/README.md) for the request and reply format.

## Authorization

The Engine uses the authenticated principal for ownership and RBAC. Register the MCP application with a principal that has only the required permissions.

See [SDK Behavioral Contract](../../../docs/source/interfaces/SDKContract.md) for bearer behavior. See [Security](../../../docs/source/security/Security.md) for trust boundaries.
