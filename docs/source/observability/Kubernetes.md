# Kubernetes Integration

This document specifies the two Kubernetes integrations of App Mesh: running host-OS native commands from Kubernetes Jobs, and provisioning local persistent volumes through a Service Broker.

## 1. Run host-OS commands from Kubernetes Jobs

Kubernetes manages container applications only. The `laoshanxi/appmesh:container_agent` image (built from [`Dockerfile.container_agent`](https://github.com/laoshanxi/app-mesh/tree/main/docker/Dockerfile.container_agent)) closes that gap: the container forwards its start command to the App Mesh daemon on the host, App Mesh runs it as a native host process, and the container's lifecycle follows the native application.

Each Job container registers two App Mesh applications through the REST API: one starts the container command on the host, the other cleans the App Mesh applications up when the container exits. App Mesh must run on the host OS first ([Installation](../deploy/Install.md#linux-installation)); a [demo video](https://asciinema.org/a/685tfnMjbnxjTB1sKbqs5Qv99) shows the full loop.

A quick test without Kubernetes:

```shell
sudo python3 -m pip install appmesh docker --break-system-packages
export APPMESH_BEARER_TOKEN="<access token>"
docker run --net=host --cidfile=/tmp/container.id -v /tmp/container.id:/tmp/container.id \
  -e APPMESH_BEARER_TOKEN laoshanxi/appmesh:container_agent docker ps
```

### 1.1 Authentication

Each host runs its own App Mesh with its own built-in authentication, so a Job submitter does not need a user password. Two options:

| Option | How | Lifetime |
| --- | --- | --- |
| Static bearer | `APPMESH_BEARER_TOKEN` environment variable | 30 minutes — short jobs only |
| Node-local machine credential (recommended) | A `hostPath`-mounted client credential file; the agent container exchanges it with the `client_credentials` grant at startup and re-mints on expiry; the host-side cleanup monitor re-authenticates the same way | Unattended, any container lifetime |

The packaged `appmesh-container-agent` confidential client carries the built-in `appmesh-agent` role (`app-run-async`, `app-output-view`, `app-delete`, `app-view`). The agent runs applications through `POST /appmesh/apps/run`, which needs `app-run-async` — not `app-reg`. One-time setup on each node prints the client credential into a host file that the daemon execution user can read:

```shell
sudo /opt/appmesh/script/appmesh-auth.sh service-client-secret appmesh-container-agent \
  | sudo tee /etc/appmesh/agent-client >/dev/null
sudo chown <daemon-execution-user> /etc/appmesh/agent-client
sudo chmod 600 /etc/appmesh/agent-client
```

The `appmesh-maintenance` role of the automation client cannot run applications and fails with 403 here. See [Authentication](../security/Authentication.md) for the role and permission model.

The agent container reads these environment variables:

| Variable | Default | Purpose |
| --- | --- | --- |
| `APPMESH_BEARER_TOKEN` | — | Static token; disables the machine credential |
| `APPMESH_AGENT_CLIENT_FILE` | `/run/appmesh/agent-client` | Client credential file path inside the container |
| `APPMESH_AGENT_TOKEN_URL` | `https://127.0.0.1:6060/auth/token` | Token endpoint of the node-local agent |
| `APPMESH_AGENT_HOST_CLIENT_FILE` | `/etc/appmesh/agent-client` | Client credential file path on the host, used by the cleanup monitor |

Security notes:

- The agent exchanges the client credential with the `client_credentials` grant. The file contains `client_id=` and `secret=` lines; rotate the secret by updating the file on the node and restarting the container agent.
- The client secret never appears in the Job manifest or in an environment variable, so it cannot leak through `kubectl describe pod`, `docker inspect`, or CI logs.
- Restrict with RBAC and PodSecurity who can create pods with this `hostPath` + `hostNetwork` combination: such a pod can run commands on the node — that is the purpose of this image.

### 1.2 Job example

Run `docker ps` on the host OS through a Job (the command runs on the host, so the image needs no docker installed):

```yaml
apiVersion: batch/v1
kind: Job
metadata:
  name: myjob
spec:
  template:
    spec:
      containers:
      - name: native-cmd-test
        image: laoshanxi/appmesh:container_agent
        args: ["docker ps"]
        volumeMounts:
        - name: agent-cred
          mountPath: /run/appmesh/agent-client
          subPath: agent-client
          readOnly: true
      volumes:
      - name: agent-cred
        hostPath:
          path: /etc/appmesh/agent-client
          type: File
      restartPolicy: Never
      hostNetwork: true
```

```shell
$ kubectl apply -f myjob.yml && kubectl get pods
NAME          READY   STATUS      RESTARTS   AGE
myjob-vtc8h   0/1     Completed   0          8s
$ kubectl logs myjob-vtc8h     # the host's `docker ps` output
```

## 2. Local persistent volumes through a Service Broker

Database applications that depend on I/O performance get poor results on shared storage such as GlusterFS or Ceph. Kubernetes local PV storage classes exist, but Kubernetes does not dynamically provision persistent volumes for them. With App Mesh remote command execution, a Service Broker can create real local PVs for containers:

<div align=center><img src="https://raw.githubusercontent.com/laoshanxi/picture/master/wiki/localpv.png" /></div>

1. The Service Broker accepts an instance-create request with the requested resources.
2. The broker schedules a dummy YAML with the request requirements (plus a local-PV node label).
3. When Kubernetes finishes scheduling the dummy YAML, the broker creates the corresponding local PV remotely through App Mesh.
4. The broker creates the real application YAMLs with a `DaemonSet`, so the new container is scheduled to the local-PV node.
5. The broker deletes the dummy YAML.
6. When the broker instance is destroyed, it cleans the remote PV accordingly.

Applications on Kubernetes follow the [Open Service Broker API](https://github.com/openservicebrokerapi/servicebroker) in this design; each application kind implements its own broker, and the launch process is handled inside the broker.

## 3. Related

- [REST API](../interfaces/RESTAPI.md) — the application and run endpoints the agent container drives
- [Authentication](../security/Authentication.md) — roles, permissions, and machine clients
- [Deploy](../deploy/Install.md) — host installation
