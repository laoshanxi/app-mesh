[![language.badge]][language.url] [![release.badge]][release.url] [![docker.badge]][docker.url]

# App Mesh Web GUI

**One web console to manage, run, and monitor every App Mesh node.**

The GUI lives in this monorepo as `ui/`. CI publishes it as the Docker image `laoshanxi/appmesh-ui`. See the [main README](../README.md) for the platform itself.

<div align=center><img src="https://github.com/laoshanxi/picture/raw/master/appmesh/web-diagram.svg" alt="App Mesh Web GUI architecture" align=center /></div>

## 🧭 Concepts

The GUI exposes the two platform pillars — **Hosting** and **Computing** — plus the platform services around them.

### 🎛 Hosting

Register and control apps from the browser.

- **Application management** — register, enable, stop, and delete apps; edit commands, environment, resource limits, and OS user
- **Scheduling** — view and edit cron expressions, intervals, and time windows
- **Monitoring** — live output tail, health state, exit codes, memory and CPU per app

### 🧮 Computing

Submit work and follow it.

- **Remote execution** — run a command or script on any node; stream output
- **Task message** — send data to a warm running app; read the result
- **Workflow** — register YAML pipelines, trigger runs, inspect each step
- **AI** — chat with a hosted LLM agent; schedule agent jobs

### 🛡 Platform

Administer the cluster.

- **Security** — manage principals, roles, and permissions
- **Hosts** — node inventory and per-node resource metrics
- **Files** — upload, download, and browse files on any node
- **Observability** — built-in Prometheus dashboard; hot config view

## ⚡ Quick Start

Start the UI against a daemon on this host:

```shell
docker run -d --restart=always --name=appmesh-ui -p 443:443 \
  --add-host=host.docker.internal:host-gateway \
  -e APP_MESH_API_URL=https://host.docker.internal:6060 \
  -e APP_MESH_AUTH_URL=http://host.docker.internal:6065 \
  -e APP_MESH_ADMIN_UI_URL=http://host.docker.internal:6068 \
  laoshanxi/appmesh-ui
```

Then open `https://<host>/`. The container self-signs a certificate on startup (see [TLS Certificate](#tls-certificate)), so the first visit shows a browser warning.

When the daemon runs directly on the host OS, host network mode is simpler:

```shell
docker run -d --restart=always --name=appmesh-ui --net=host \
  -e VUE_APP_TITLE=`hostname` \
  laoshanxi/appmesh-ui
```

## 🔧 Configuration

### Environment Variables

| Variable            | Description                                                                                                        | Default                 |
| ------------------- | ------------------------------------------------------------------------------------------------------------------ | ----------------------- |
| `APP_MESH_API_URL`  | App Mesh API service URL (must be `https://`; the container rejects other schemes at startup)                       | `https://127.0.0.1:6060` |
| `APP_MESH_AUTH_URL` | OIDC (Dex) issuer URL proxied under `/auth/`                                                                       | `http://127.0.0.1:6065`  |
| `VUE_APP_TITLE`     | Web site title                                                                                                     | `App Mesh`               |
| `APP_MESH_TLS_SAN`  | Extra certificate SANs (comma separated DNS names/IPs) for the startup self-signed certificate                      | _(empty)_                |
| `APP_MESH_TLS_REGEN`| `1` regenerates the certificate on every container start even if one persists                                      | `0`                      |
| `PROXY_SSL_VERIFY`  | Verify the API upstream TLS certificate (`on` requires `APP_MESH_API_CA`)                                          | `off`                    |
| `APP_MESH_API_CA`   | CA bundle file (mount it in) that signs the API upstream certificate, used when `PROXY_SSL_VERIFY=on`              | _(empty)_                |
| `UI_PUBLIC_HOST`    | Public hostname whose `Host` header the http→https bounce (nginx 497) may echo back with its port; unset = loopback hosts only | `unset.invalid`  |

`APP_MESH_API_URL` must be an `https://` URL. The container refuses to start with any other scheme; there is no plain-HTTP fallback.

When the UI is published on a non-443 port (e.g. `-p 8443:443`) or the plain HTTP → HTTPS bounce must land on a public hostname, set `UI_PUBLIC_HOST` (`hostname[:port]`; an IP is also valid; escape regex metacharacters, e.g. `ui\.example\.com`). Hosts outside this whitelist still fall back to `$host` in the 497 bounce — that fallback is by design.

### TLS Certificate

The image ships no TLS key. On startup the container self-signs a throwaway certificate (`SAN=localhost,127.0.0.1` plus `APP_MESH_TLS_SAN`), so every deployment gets its own key — the same model as the appmesh daemon. To serve a trusted certificate instead, mount both halves; a mounted certificate always wins. Note the container runs nginx unprivileged (uid 101), so mounted key files must be readable by uid 101 (`chmod o+r` on the host key):

```shell
  -v /opt/appmesh/ssl/server.pem:/etc/nginx/conf.d/server.crt:ro \
  -v /opt/appmesh/ssl/server-key.pem:/etc/nginx/conf.d/server.key:ro \
```

### Upstream TLS Verification

`PROXY_SSL_VERIFY=off` (default) accepts the daemon's self-signed certificate but also lets an attacker on the container network impersonate the API upstream and steal bearer tokens. For a CA-signed upstream, enable verification:

```shell
  -e PROXY_SSL_VERIFY=on \
  -e APP_MESH_API_CA=/certs/ca.pem \
  -v /path/to/ca.pem:/certs/ca.pem:ro \
```

## 🧑‍💻 Development

```bash
# Install dependencies
npm install

# Start development server (proxies to a local daemon)
npm run dev

# Preview production build
npm run preview

# Lint code; append -- --fix to auto-fix
npm run lint
```

CI builds and publishes the image (`release-image-ui.yml`); do not build images locally.

## 🖼 Interface Preview

### Login

<img src="https://github.com/laoshanxi/picture/blob/master/appmesh/ui/login.png?raw=true" />

### Applications

<img src="https://github.com/laoshanxi/picture/blob/master/appmesh/ui/applications.png?raw=true" />
<img src="https://github.com/laoshanxi/picture/blob/master/appmesh/ui/app-detail.png?raw=true" />

### Compute

<img src="https://github.com/laoshanxi/picture/blob/master/appmesh/ui/run-shell.png?raw=true" />
<img src="https://github.com/laoshanxi/picture/blob/master/appmesh/ui/run-task.png?raw=true" />

### AI & Workflow

<img src="https://github.com/laoshanxi/picture/blob/master/appmesh/ui/workflow.png?raw=true" />
<img src="https://github.com/laoshanxi/picture/blob/master/appmesh/ui/agent-chat.png?raw=true" />

### Host & File Management

<img src="https://github.com/laoshanxi/picture/blob/master/appmesh/ui/host.png?raw=true" />
<img src="https://github.com/laoshanxi/picture/blob/master/appmesh/ui/files.png?raw=true" />

### Security

<img src="https://github.com/laoshanxi/picture/blob/master/appmesh/ui/security-principals.png?raw=true" />
<img src="https://github.com/laoshanxi/picture/blob/master/appmesh/ui/security-roles.png?raw=true" />

### Monitoring & Configuration

<img src="https://github.com/laoshanxi/picture/blob/master/appmesh/ui/prometheus.png?raw=true" />
<img src="https://github.com/laoshanxi/picture/blob/master/appmesh/ui/config.png?raw=true" />

## 📚 Documentation

- [App Mesh documentation](https://app-mesh.readthedocs.io/) — platform, security, and SDK guides
- [Installation Guide](https://app-mesh.readthedocs.io/en/latest/deploy/Install.html) — daemon setup and cluster initialization

## License

Licensed under the [MIT License](LICENSE).

[language.url]: https://vuejs.org/
[language.badge]: https://img.shields.io/badge/language-Vue%203-blue.svg
[release.url]: https://github.com/laoshanxi/app-mesh/releases
[release.badge]: https://img.shields.io/github/v/release/laoshanxi/app-mesh.svg
[docker.url]: https://hub.docker.com/repository/docker/laoshanxi/appmesh-ui
[docker.badge]: https://img.shields.io/docker/pulls/laoshanxi/appmesh-ui.svg
