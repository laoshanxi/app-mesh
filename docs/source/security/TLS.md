# TLS and certificates

App Mesh uses TLS on every listener by default. Plaintext is an explicit choice
for a trusted network behind a TLS-terminating gateway.

## Listener configuration

The `REST.SSL` section of `config.yaml` controls the daemon listeners. The Go
agent reads the same file and the same environment overrides. A relative
certificate path resolves under `<WorkDir>` first (for example, `<WorkDir>/ssl/server.pem`).
If the file does not exist there, App Mesh falls back to `<InstallDir>` (for example,
`<InstallDir>/ssl/server.pem`).

| Key | Packaged default | Description |
| --- | --- | --- |
| `SSLEnabled` | `true` | `false` makes every listener accept plaintext and ignores the certificate paths and `VerifyClient`. An absent key keeps TLS on. |
| `SSLCaPath` | `ssl/ca.pem` | CA bundle used to verify peers. The value can be a file or a directory of PEM files. The daemon concatenates the PEM files in the directory into a hashed `tls-ca-bundle-*.pem` file under `<WorkDir>/runtime/` for OpenSSL. |
| `SSLCertificateFile` | `ssl/server.pem` | Server certificate chain. |
| `SSLCertificateKeyFile` | `ssl/server-key.pem` | Server private key. |
| `SSLClientCertificateFile` | `ssl/client.pem` | Client certificate presented to peers. |
| `SSLClientCertificateKeyFile` | `ssl/client-key.pem` | Client private key. |
| `VerifyClient` | `false` | `true` requires a valid client certificate on incoming TLS connections (mTLS). It requires `SSLCaPath` and applies to all listeners of the node. |
| `VerifyServer` | `true` | `true` verifies the peer certificate on outgoing connections. The packaged CA signs the generated server certificate, so the default works for a self-signed installation. `false` accepts invalid certificates and logs a startup warning; use it only for tests. |

Override a key with `APPMESH_REST_SSL_<Key>`, for example
`APPMESH_REST_SSL_VerifyServer=true`. `SSLEnabled` must stay a bare YAML
boolean: a quoted `"false"` is a string, and the daemon rejects the
configuration at startup instead of guessing the listener mode.

Listeners: `6060` is the Go agent entry (same `REST.SSL` settings; the daemon
does not bind this port), `6062` serves the TCP frame API over TLS, and `6063`
serves HTTPS REST and WSS. A missing or unreadable certificate stops a TLS
listener; App Mesh never degrades it to plaintext.

The listeners read the certificate and key files at startup. The following
settings are startup-only: `SSLEnabled`, `SSLCertificateFile`,
`SSLCertificateKeyFile`, `SSLCaPath`, and `VerifyClient`. A SIGHUP reload does
not reload certificate contents or these settings; the daemon ignores a change
and logs a startup-only warning. `PUT /appmesh/config` rejects a change to
these settings. To rotate certificates or change these settings, replace the
files and restart the node. `VerifyServer` and the client certificate paths
(`SSLClientCertificateFile`, `SSLClientCertificateKeyFile`) are read when an
outbound connection is created.

The authentication service is outside `REST.SSL`: the issuer listens over plain
HTTP on loopback `6065` and health on `6066`. A non-loopback issuer listener
(`APPMESH_AUTH_LISTEN`) uses TLS with the node server certificate; the launcher
rejects a non-loopback listener without TLS material. The administration UI and its listeners
are off by default; when `APPMESH_AUTH_ADMIN_UI=on` enables them, the Dex gRPC
administration listener listens on `6067` on loopback with mutual TLS, and the
`dexuser` administration UI listens on `6068` on loopback. The launcher rejects
non-loopback listen values, and the web gateway never proxies the UI. See
[Authentication](Authentication.md).

## Certificates

`APPMESH_SSL_SOURCE` selects the certificate source: `file` (default) gives
each node a self-signed set; `vault` signs every node's leaves from one cluster
CA in the Vault PKI engine. A plaintext deployment uses no certificate
material, and the container entry point skips certificate preparation in that
mode.

With the file source, the installation generates certificates into `<WorkDir>/ssl`
when neither `<WorkDir>/ssl/server.pem` nor `<InstallDir>/ssl/server.pem` exists.
The container entry point stops when the five runtime files are incomplete. The
generator `script/ssl/generate_ssl_cert.sh` (`.ps1` on Windows) uses ECDSA
prime256v1, leaves valid for 825 days (the Apple TLS limit), CA valid for 10
years. The server certificate covers `localhost`, `127.0.0.1`, the host name,
and the local IP addresses. Add peer names with `APPMESH_SSL_EXTRA_SAN`;
reuse an existing CA with `APPMESH_SSL_CA_CERT` and `APPMESH_SSL_CA_KEY`.

| File | Use |
| --- | --- |
| `ca.pem` | CA certificate. |
| `server.pem`, `server-key.pem` | Server certificate and key. |
| `client.pem`, `client-key.pem` | Client certificate and key for mTLS. |

The generator removes `ca-key.pem` after it signs the leaf certificates. Keep
a CA private key off runtime nodes; use Vault PKI or an external CA for new
issuance. An upgraded installation removes a legacy `ca-key.pem` on setup or
container start.

Early releases shipped a factory-default server private key, and the repository
history still contains it. If a node still uses that key, rotate it: generate a
new set with `script/ssl/generate_ssl_cert.sh`, or use the Vault PKI source, and
restart the node.

### Vault PKI source

With `APPMESH_SSL_SOURCE=vault`, `appmesh-auth.sh bootstrap` requests the five
daemon files: `ca.pem`, `server.pem`, `server-key.pem`, `client.pem`, and
`client-key.pem`. There is no `ca-key.pem`: the CA private key stays in Vault.
Set the source in the installer environment, so the bootstrap issues the files
before the installer checks them.

| Setting | Default | Use |
| --- | --- | --- |
| `APPMESH_SSL_VAULT_ADDR` | The replication Vault address | Vault API address. |
| `APPMESH_SSL_VAULT_TOKEN_FILE` | The replication token file | One line for a service token, two lines for an AppRole pair. |
| `APPMESH_SSL_VAULT_PKI_ROLE` | `appmesh-node` | Issuing role. |

The role issues leaves with the same name coverage as the file source;
`generate_ssl_cert.sh --san-list` prints that list for an external issuer. The
compose overlay `script/docker/docker-compose.vault.yaml` selects this source
for every node. The bootstrap is idempotent by trust: material that does not
chain to the current Vault CA is re-issued. Renew with
`appmesh-auth.sh tls-renew`, then restart the node, because the daemon loads
certificates only at start. A Vault outage fails closed.

Vault drops DNS names with underscores: use a hyphenated peer name in
`APPMESH_SSL_EXTRA_SAN` and in the issuer URL. The root certificate must carry
a subject; the packaged sidecar sets `common_name="AppMesh Root CA"`. Both
sources write `ca.pem` to `<WorkDir>/ssl`, so the client default trust does not
change with the source.

## Mutual TLS (mTLS)

`REST.SSL.VerifyClient: true` makes every TLS listener of a node require a
client certificate signed by `SSLCaPath` (the Go agent listener and both engine
listeners). The setting is startup-only and node-wide; there is no per-listener
policy. To change it, update the configuration and restart the node.

mTLS is a transport-level check only. App Mesh authentication and authorization
still use the OpenID Connect bearer token. The Engine validates the bearer on
every request, and a target Engine validates a forwarded bearer again. A client
certificate does not create a principal and does not grant a permission.

For cluster trust, use one cluster CA that signs every node's server and client
leaves (Vault PKI or the file source with a shared CA). Keep `VerifyServer=true`
on every node. A self-signed node gives itself its own CA and cannot verify peer
nodes; the base compose file sets `VerifyServer=false` for tests only.

Which components present a client certificate:

| Component | Client certificate |
| --- | --- |
| External clients (CLI, five SDKs) | Explicit option or flag, as the table under [Client settings](#client-settings) shows. |
| Node-to-node forwarding (agent delegate, engine forwarding) | `REST.SSL.SSLClientCertificateFile` and `SSLClientCertificateKeyFile` from the node configuration. |
| Daemon local calls (Docker agent REST, authorization replication from the owner) | The node configuration client certificate pair. |
| Workflow engine (local worker App) | `<workDir>/ssl/client.pem` and `client-key.pem`, then `<root>/ssl/`. |

Limits:

- Listener certificates, keys, `SSLCaPath`, and `VerifyClient` are startup-only.
  App Mesh does not check CRLs or OCSP.
- `VerifyClient` is one node-level setting. All callers to that node must
  present a client certificate, including local components that do not support
  one. The bundled UI, the MCP server, locally hosted worker Apps (`py-task`,
  `llm-agent`), OIDC discovery/JWKS fetches, Vault requests, and
  `appmesh-auth.sh` do not present a client certificate. Do not enable
  `VerifyClient` on nodes that serve those callers. There is no client
  certificate environment fallback; the workflow engine discovers the node
  certificate pair under `<workDir>/ssl` or `<root>/ssl`.
- Outgoing node connections use one node client identity for every target.
  Multi-CA or multi-trust-domain clusters need a CA trust bundle on servers and
  a per-target certificate, gateway, or cross-trust design.

## Client settings

A client verifies the server certificate by default. No interface disables
verification implicitly. Each interface gives an explicit way to pin a CA, to
disable verification, or to select plaintext.

| Interface | Verify peer | Pin a CA | Client certificate (mTLS) | Plaintext |
| --- | --- | --- | --- | --- |
| CLI | Local Engine configuration; `--no-verify` for any endpoint | `--ca-cert PATH` | `--client-cert PATH` and `--client-key PATH` for any endpoint; local Engine configuration when no flags are given | `-H ws://host:6063` or `-H http://host:6063` |
| Python SDK | `ssl_verify=None` (auto), `True`, `False` | `ssl_verify="<path>"` | `ssl_client_cert` | `plain_transport=True` (framed); a REST base URL can use `http://` |
| Rust SDK | Default; `danger_accept_invalid_certs(true)` | `ssl_ca_cert(path)` | `ssl_client_auth(cert, key)` | `plain_transport(true)` |
| Go SDK | Default; `Option{InsecureSkipVerify: true}` | `Option{SSLTrustedCA: &path}` | `Option{SSLClientCertificateFile, SSLClientCertificateKeyFile}` | `TCPConnection.ConnectPlain`, `ws://` URL |
| Java SDK | Default; `Builder.disableSSLVerify()` | `Builder.caCert(path)` | `Builder.clientCert(cert, key)` | `Builder.plainTransport(true)` on the TCP and WSS builders; a REST base URL can use `http://` |
| JavaScript SDK | `sslConfig.rejectUnauthorized`; `sslConfig: false` disables | `sslConfig.ca` | `sslConfig.cert`, `sslConfig.key` | `plainTransport: true` in the `AppMeshClientTCP` options, or the third `TCPTransport` argument; a REST base URL can use `http://` |

When no explicit CA path is passed, the five SDKs discover the default CA bundle in this order:

1. `APPMESH_CA` environment variable.
2. `$APPMESH_WORK_DIR/ssl/ca.pem`.
3. `<InstallDir>/work/ssl/ca.pem`, then `<InstallDir>/ssl/ca.pem` (from `--home` or `APPMESH_HOME`).
4. Platform defaults: `/opt/appmesh/work/ssl/ca.pem`, then `/opt/appmesh/ssl/ca.pem` on Linux and macOS (`C:\local\appmesh\work\ssl\ca.pem`, then `C:\local\appmesh\ssl\ca.pem` on Windows).
5. The operating system trust store when none of those files exist.

A configured CA path that does not exist is a hard error. An empty or
whitespace-only CA path means that no custom CA is set: the Python, Rust, and Go
SDKs apply the default discovery order and keep verification on. To disable
certificate verification, use the explicit insecure option
(`ssl_verify=False`, `danger_accept_invalid_certs(true)`,
`Option{InsecureSkipVerify: true}`).

The CLI does not resolve `APPMESH_CA` itself. When the CLI has no explicit CA
(`--ca-cert`, a remembered endpoint CA, or the local Engine configuration), the
Rust SDK applies `APPMESH_CA` and the default discovery order. For a local
Engine the CLI resolves the CA from its `config.yaml`; when that is absent, it
checks `<WorkDir>/ssl/ca.pem` and then `<InstallDir>/ssl/ca.pem`.

### CLI endpoint memory

The CLI records the endpoint it last reached with the transport settings that
reached it: TLS or plaintext, the CA path, and whether the server certificate
is verified. A later command reuses those settings.

- The local Engine address comes from its `config.yaml`; the
  `APPMESH_REST_WebSocketPort` and `APPMESH_REST_RestListenAddress`
  environment variables override it the same way they override the daemon.
  `--no-verify` or `--ca-cert` applies to that command only.
- A remote endpoint never inherits the local Engine's verification setting or
  client key material.
- `--ca-cert` is stored as an absolute path. A relative path works for the
  current command. A symlink stays unresolved, so a certificate rotation behind
  the link keeps working.
- `--no-verify` is an explicit insecure choice and conflicts with `--ca-cert`.
- `--client-cert` and `--client-key` apply to that command only. They are not
  stored in the endpoint memory.
- A plaintext endpoint (`ws://` or `http://`) is remembered with its scheme.
- A configuration file from an older CLI is upgraded on the first read. If a
  remembered CA path is relative or missing, the CLI discards the remembered
  endpoint, prints one warning, and falls back to the local Engine. A file from
  a newer CLI is used as-is.

Cluster trust patterns — one CA per target client, a shared CA directory, or a
Vault-issued cluster — and their tested procedures are in
[Cluster](../engine/Cluster.md#cluster-tls-trust).

## Plaintext deployments

Set `REST.SSL.SSLEnabled: false` only when a trusted gateway terminates TLS:
every listener accepts plaintext and the certificate paths are ignored. Keep
the listeners on the trusted network segment, and enable request signatures.
See [Security](Security.md#deployment-behind-a-tls-terminating-gateway).

### What crosses the wire readable

With TLS off, everything a request carries is readable — and changeable — by
anyone who can reach the listener: bearer tokens and cookie sessions in
headers, HMAC request signatures (the signature proves who sent the request,
not secrecy: the signed body stays cleartext), uploaded and downloaded file
content, and command I/O. Terminate TLS at the trusted gateway before any
untrusted network; the listeners themselves must stay on the trusted segment.

### Internal consumers of the plaintext setting

- The daemon's Docker API backend reaches the agent through the shared REST
  listener and selects its scheme from the effective SSL configuration
  (`http://` when `SSLEnabled=false`), so Docker calls follow the listener
  mode automatically.
- The workflow engine dials the Engine with the same rule: the
  `APPMESH_ENGINE_TRANSPORT` environment variable decides first (`plain` or
  `tls`), then the `SSLEnabled` value of the daemon's effective configuration
  file (`work/config/config.yaml` shadows the packaged `config/config.yaml`),
  and TLS when neither says plaintext.
- The CLI infers the local endpoint scheme (`ws://` vs `wss://`) from the same
  chain: the `APPMESH_REST_SSL_SSLEnabled` override, then the effective
  `config.yaml` `SSLEnabled`. An explicit `-H ws://…` or `-H http://…` always
  wins for any endpoint.
- The container entry point decides whether to prepare certificate material
  with the same resolution: the `APPMESH_REST_SSL_SSLEnabled` override, then
  `work/config/config.yaml` over the packaged `config/config.yaml`, then TLS.
- The `/swagger/` redirect selects the OpenAPI URL scheme (`http://` when
  `SSLEnabled=false`) from the effective SSL configuration, so the document
  URL resolves against the plaintext listener as well.
