# Build powerful monitor system with Grafana/Prometheus/Loki

App Mesh can manage all app applications running on Linux and provide build-in Prometheus exporter the metrics can be used to monitor hosted application detail running behavior. Loki can be used to collect all applications and App Mesh logs.

Grafana can be used as Prometheus and Loki web portal, with those components, we can build a runtime metrics and log aggregate system with a flexible GUI.
<div align=center><img src="https://github.com/laoshanxi/app-mesh/raw/main/docs/source/diagram.svg" width=600 align=center /></div>

## Deploy all component by docker compose

### Install Docker Compose

Docker Compose v2 ships as the `docker compose` CLI plugin. Install the `docker-compose-plugin` package or Docker Desktop.

```shell
sudo apt-get install docker-compose-plugin
```

### Clone App Mesh source files

```shell
git clone --depth=1 https://github.com/laoshanxi/app-mesh.git
cd app-mesh
```

### Deploy all in one YAML

```shell
cd app-mesh/script/docker
docker compose -f docker-compose-all-in-one.yaml up -d
```

Then you can access App Mesh UI (<https://localhost/>). Sign in with the user `admin@appmesh.local`. No plaintext password is stored on disk; choose one before the first sign-in and restart the node:

```shell
printf '%s\n' 'your-password' | docker compose -f docker-compose-all-in-one.yaml \
  exec -T appmesh_node /opt/appmesh/script/appmesh-auth.sh set-initial-password
docker compose -f docker-compose-all-in-one.yaml restart appmesh_node
```

On a fresh stack, the first sign-in claims the administrator role. Enrollment accepts a loopback client only, so do it once from the node container. The demo stack enables the password grant for this step:

```shell
docker compose -f docker-compose-all-in-one.yaml exec -T appmesh_node sh -c \
  'printf "%s\n" "your-password" \
   | /opt/appmesh/bin/appm -H wss://127.0.0.1:6063 logon --username admin@appmesh.local --password-stdin --auth-allow-http'
```

<img src="https://raw.githubusercontent.com/laoshanxi/picture/master/appmesh/1.png" />

Monitor system: Grafana, Prometheus, Node Exporter, promtail, Alert Manager

<img src="https://prometheus.io/assets/architecture.png" />

## Login Grafana

Open target host <http://localhost:3000/>

<img src="https://raw.githubusercontent.com/laoshanxi/picture/master/wiki/01.png" />

Input initial password admin/admin and change a new password for Grafana

<img src="https://raw.githubusercontent.com/laoshanxi/picture/master/wiki/02.png" />

Add Prometheus Data Source with address <http://prometheus:9090/> (the Prometheus service name on the Docker network)

<img src="https://raw.githubusercontent.com/laoshanxi/picture/master/wiki/03.png" />

In Grafana Explorer page, you can query App Mesh metrics

<img src="https://raw.githubusercontent.com/laoshanxi/picture/master/wiki/04.png" />

Add Loki Data Source with default address(<http://loki:3100/>)

<img src="https://raw.githubusercontent.com/laoshanxi/picture/master/wiki/05.png" />

In Grafana Exploere page, you can query all app stdout of App Mesh managed applications and App Mesh logs

<img src="https://raw.githubusercontent.com/laoshanxi/picture/master/wiki/06.png" />

## Prometheus UI (alertmanager)

Open Prometheus WEB portal at <http://localhost:9090/>

<img src="https://raw.githubusercontent.com/laoshanxi/picture/master/wiki/prometheus01.png" />

Query metrics: appmesh_application_process_resident_memory_bytes

<img src="https://raw.githubusercontent.com/laoshanxi/picture/master/wiki/prometheus02.png" />

Stop node exporter to trigger alertmanager, you will get bellow email. First set your real SMTP account in `prom_alertmanager.yml` (`smtp_smarthost`, `smtp_from`, `smtp_auth_username`, `smtp_auth_password`, `to`); the packaged values are placeholders:

```shell
docker compose -f docker-compose-all-in-one.yaml stop node_exporter
```

<img src="https://raw.githubusercontent.com/laoshanxi/picture/master/wiki/email.png" />

### Clean docker compose started containers

```shell
cd app-mesh/script/docker
docker compose -f docker-compose-all-in-one.yaml down
```
