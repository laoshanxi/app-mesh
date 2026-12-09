# Secure REST file server

App Mesh provide file download/upload REST APIs, also those APIs are protected by OAuth 2.0 bearer-token authentication.

## Solution

Use below API to manage file:

| Method | URI                    | Body/Headers                                                             | Desc                                                  |
| ------ | ---------------------- | ------------------------------------------------------------------------ | ----------------------------------------------------- |
| GET    | /appmesh/files         | Header: <br> X-File-Path=/opt/remote/filename                            | Download a file from REST server and grant permission |
| POST   | /appmesh/files         | Header: <br> X-File-Path=/opt/remote/filename <br> Body: <br> file steam | Upload a file to REST server and grant permission     |

- The simple way is use [Python SDK](https://app-mesh.readthedocs.io/en/latest/api/appmesh.html#module-appmesh.client_http)
- Use appmesh cli is also fine: `appm put -l <local-file> -r /data/<remote-file>`

### Nginx can be used to be file download server

`nginx.conf`

```text
user  root;
worker_processes  1;

error_log  /var/log/nginx/error.log warn;
pid        /var/run/nginx.pid;

events {
    worker_connections  1024;
}

http {
    include           /etc/nginx/mime.types;
    default_type      application/octet-stream;
    log_format  main  '$remote_addr - $remote_user [$time_local] "$request" '
                      '$status $body_bytes_sent "$http_referer" '
                      '"$http_user_agent" "$http_x_forwarded_for"';

    access_log        /var/log/nginx/access.log  main;
    sendfile          on;
    #tcp_nopush       on;
    keepalive_timeout 65;
    #gzip             on;
    include           /etc/nginx/conf.d/*.conf;
}
```

`default.conf`

```text
server {
    listen 443 ssl;
    server_name localhost;

    ssl_certificate                /etc/nginx/conf.d/server.pem;
    ssl_certificate_key            /etc/nginx/conf.d/server-key.pem;
    ssl_protocols                  TLSv1.2;
    ssl_prefer_server_ciphers      on;
    ssl_session_timeout            5m;
    ssl_ciphers                    ECDHE-RSA-AES128-GCM-SHA256:ECDHE:ECDH:AES:HIGH:!NULL:!aNULL:!MD5:!ADH:!RC4;
    underscores_in_headers         on;

    charset utf-8;
    root /data;
    location / {
        autoindex on;
        autoindex_exact_size off;
        autoindex_localtime on;
    }
}
```

App Mesh used as a secure file upload server which share storage with Nginx.
Use `docker compose up -d` to start appmesh and nginx service.

`compose.yml`:

```yaml
services:
  appmesh_upload_svc:
    image: laoshanxi/appmesh:latest
    hostname: appmesh.hostname.com
    restart: always
    user: "482:482"
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    volumes:
      - ./data/:/data/
      - ./ca.pem:/opt/appmesh/work/ssl/ca.pem
      - ./ca-key.pem:/opt/appmesh/work/ssl/ca-key.pem
      - ./server.pem:/opt/appmesh/work/ssl/server.pem
      - ./server-key.pem:/opt/appmesh/work/ssl/server-key.pem
      - ./client.pem:/opt/appmesh/work/ssl/client.pem
      - ./client-key.pem:/opt/appmesh/work/ssl/client-key.pem
    ports:
      - "6060:6060"
    environment:
      # The file transfer jail defaults to the daemon work directory tree;
      # widen it to the shared /data so uploads land where nginx serves.
      - APPMESH_REST_FileAllowedBaseDir=/data

  nginx_download_svc:
    image: nginx:stable-alpine
    restart: always
    ports:
      - "8443:443"
    volumes:
      - ./data/:/data/
      - ./server-key.pem:/etc/nginx/conf.d/server-key.pem
      - ./server.pem:/etc/nginx/conf.d/server.pem
      - ./nginx.conf:/etc/nginx/nginx.conf
      - ./default.conf:/etc/nginx/conf.d/default.conf
```

Before startup, make `./data` writable by UID/GID `482:482` and ensure every
file mounted into `/opt/appmesh/work/ssl` is readable by UID 482.

Supply the TLS state as a complete set. The image keeps the generator in
`/opt/appmesh/ssl`, and the daemon generates a self-signed set into
`/opt/appmesh/work/ssl` on the first start when no host mount supplies one.
Mounting individual files into `/opt/appmesh/work/ssl` works; mounting a host
directory over `/opt/appmesh/ssl` hides the generator script and startup fails
with `TLS generator is unavailable`. A partial mount makes the container refuse
to start with `TLS state is incomplete`. The server certificate must cover the names clients
dial: `127.0.0.1` on the published ports and the container hostname
`appmesh.hostname.com` for in-network CLI access. Generate the set with
`script/ssl/generate_ssl_cert.sh` and `APPMESH_SSL_EXTRA_SAN=appmesh.hostname.com`.

File transfers validate the target path against a jail that resolves symlinks.
Docker Desktop hosts (macOS/Windows) present bind mounts through virtiofs, so
uploads into `./data` are refused there; use a Linux Docker host for the upload
flow.

View file server from URL `https://127.0.0.1:8443/`
