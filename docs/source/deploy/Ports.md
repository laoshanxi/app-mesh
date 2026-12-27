# Port Specification

This document is the single specification for the App Mesh product listening ports. The UI, compose files, CI workflows and SDK default values must agree with it.

## 1. Allocation rules

- All listening ports are in one continuous range: `6060-6079`. No port is below 6060.
- The REST entry keeps its published port, 6060.
- Port numbers increase as exposure decreases: entry, engine transports, identity, integrations.
- Each component owns a fixed slot. A gap separates the groups.
- `0` disables a listener.
- A parallel deployment shifts all ports by `+1000` (`60xx` to `70xx`). Multiple instances on one host share one `InstallDir`, and each instance gets its own `WorkDir` and its own port set:

  ```shell
  APPMESH_REST_RestListenPort=7060 APPMESH_REST_TcpApiPort=7062     APPMESH_REST_WebSocketPort=7063     /opt/appmesh/bin/appmesh --work-dir /var/lib/appmesh-a
  ```

  A shifted identity stack moves with the engine: set the issuer env set alongside, or
  discovery dials the shipped 6065 (another stack's identity) and issuer checks fail.

  ```shell
  APPMESH_AUTH_ISSUER=http://127.0.0.1:7065/auth   APPMESH_AUTH_ACCESS_URL=http://127.0.0.1:7065/auth
  APPMESH_AUTH_LISTEN=127.0.0.1:7065               APPMESH_AUTH_TELEMETRY_LISTEN=127.0.0.1:7066
  APPMESH_AUTH_GRPC_LISTEN=127.0.0.1:7067          APPMESH_AUTH_ADMIN_LISTEN=127.0.0.1:7068
  ```

  Point a client at one instance with the shifted port, for example
  `APPMESH_WORK_DIR=/var/lib/appmesh-a appm -H wss://127.0.0.1:7063 view`.

This specification applies to product listening ports only. Ports used only for local debugging or testing (for example the UI development server `9528` and the IM mock `7070`) are out of scope.

## 2. Listening ports

| Port | Process | Protocol | Default bind | Purpose |
|---|---|---|---|---|
| 6060 | Go agent | HTTPS | `127.0.0.1` | Single REST entry; proxies to 6062 and 6063 |
| 6061 | Go agent | HTTP | `127.0.0.1` | Prometheus metrics export; disabled (`0`) by default |
| 6062 | daemon | TCP (msgpack) | `RestListenAddress` | Engine TCP API; TCP transport, event subscriptions and workers for the SDKs |
| 6063 | daemon | HTTPS, WSS | `RestListenAddress` | Engine-native REST and WebSocket; WSS transport for the CLI and the SDKs |
| 6064 | reserved | — | — | Next engine transport |
| 6065 | identity | HTTP/HTTPS | `127.0.0.1` | OIDC issuer and token endpoint (`/auth`); loopback is HTTP, a non-loopback listener is TLS |
| 6066 | identity | HTTP | `127.0.0.1` | Health check (`/healthz`) |
| 6067 | identity | gRPC | `127.0.0.1` | Dex gRPC; off by default, enabled with `APPMESH_AUTH_ADMIN_UI=on` |
| 6068 | dexuser | HTTP | `127.0.0.1` | User administration UI; off by default, enabled with `APPMESH_AUTH_ADMIN_UI=on` |
| 6069 | reserved | — | — | Next identity listener |
| 6070 | mcp-server | HTTP, HTTPS | `0.0.0.0` | MCP Streamable HTTP |
| 443 | UI (nginx) | HTTPS | `0.0.0.0` | Production entry |

The UI forwards to fixed targets: `/appmesh/` to 6060, `/auth/` to 6065 and `/openapi.yaml` to 6060. It never forwards `/dexuser/`.

Configuration keys: `REST.RestListenPort` (6060), `REST.TcpApiPort` (6062), `REST.WebSocketPort` (6063) and `REST.PrometheusExporterListenPort` (6061).

## 3. Client default ports

| Client | HTTP | TCP | WSS |
|---|---|---|---|
| CLI `appm` | — | — | 6063 |
| Go, Python, Rust, Java and JavaScript SDKs | 6060 | 6062 | 6063 |

The SSE side channel of a TCP client always uses 6063. When ports are shifted, all clients must pass the port explicitly; the bundled workflow engine is the one exception — it resolves the daemon's `TcpApiPort` automatically.

## 4. Security baseline

- 6060, 6061, 6065 and 6066 bind to `127.0.0.1` by default.
- 6067 and 6068 are off by default. When `APPMESH_AUTH_ADMIN_UI=on` enables them, both bind to `127.0.0.1`; the launcher rejects a non-loopback listen value.
- Publish only 443, 6060, 6062, 6063 and 6070 externally. The compose stacks also publish 6065, on `127.0.0.1` only, for local testing.
- When 6061 is enabled, the metrics endpoints require a token, unless `REST.MetricsRequireAuth` is `false`.
