# Using client_credentials

Use `client_credentials` for machine identities that run unattended. The client
exchanges its `client_id` and `secret` at the authentication service for a
30-minute access token. No user, password, or refresh token is involved.

## The three packaged machine clients

| Client | Role | Main permissions | Intended use |
| --- | --- | --- | --- |
| `appmesh-automation` | `appmesh-maintenance` | `app-control`, `app-manage-all`, `app-view-all`, `config-view`, `host-resource-view` | CI, monitoring, and maintenance scripts |
| `appmesh-container-agent` | `appmesh-agent` | `app-run-async`, `app-output-view`, `app-delete`, `app-view` | Container and Kubernetes agent |
| `appmesh-digital-human` | `digital-human` | `app-run-task`, `app-view`, `app-output-view` | Digital-human runtime |

The authentication owner creates the credential files on the first start under
`work/auth/secrets/`. Each file has mode 0600:

```text
automation-client
container-agent-client
digital-human-client
```

The file format is:

```text
client_id=appmesh-digital-human
secret=<64 hexadecimal characters>
```

## 1. Get a token on the host

On the authentication owner node, run:

```bash
# Any machine client
TOKEN=$(sudo /opt/appmesh/script/appmesh-auth.sh service-client-token appmesh-digital-human)

# Shortcut for the automation client
TOKEN=$(sudo /opt/appmesh/script/appmesh-auth.sh automation-token)

export APPMESH_BEARER_TOKEN="$TOKEN"
appm ls
```

To give a credential file to another process or container, run:

```bash
sudo /opt/appmesh/script/appmesh-auth.sh service-client-secret appmesh-container-agent
```

To read a credential file, run:

```bash
sudo /opt/appmesh/script/appmesh-auth.sh service-client-secret appmesh-digital-human
```

You can also call the token endpoint directly:

```bash
curl -s -u "appmesh-container-agent:<secret>" -X POST \
  http://127.0.0.1:6065/auth/token \
  -d grant_type=client_credentials \
  -d 'scope=audience:server:client_id:appmesh-api'
```

- To use the agent proxy on port 6060, call `https://<host>:6060/auth/token`.
- The scope must contain the colons: `audience:server:client_id:appmesh-api`.
- `client_credentials` does not support `offline_access` or refresh tokens.

## 2. Python SDK (recommended)

For a long-running process, do not renew `APPMESH_BEARER_TOKEN` manually. Use
`ClientCredentialsProvider`:

```python
from appmesh import AppMeshClient, ClientCredentialsProvider

provider = ClientCredentialsProvider(
    token_url="https://127.0.0.1:6060/auth/token",  # or http://127.0.0.1:6065/auth/token
    credential_file="/opt/appmesh/work/auth/secrets/digital-human-client",
    ssl_verify=False,  # use for self-signed or test environments; use a CA path or True in production
)

client = AppMeshClient(
    base_url="https://127.0.0.1:6060",
    token_provider=provider,
    ssl_verify=False,
)
print(client.get_current_principal()["roles"])
```

You can also supply the values directly:

```python
ClientCredentialsProvider(
    token_url="https://host:6060/auth/token",
    client_id="appmesh-digital-human",
    client_secret="<secret>",
)
```

The provider:

- mints a token on the first call;
- mints a new token before expiry, within `max(30s, 10%)` of the lifetime;
- mints a new token one time after an Engine 401 response;
- reads `credential_file` again on each grant, so a replaced secret file takes
  effect without a process restart.

Other SDKs do not have a built-in provider. Pass the token as a bearer token
(Go `SetToken`, Java `setBearerToken`, JS `setBearerToken`, Rust `set_token`),
or implement a `TokenProvider` that requests a new token from the token
endpoint.

## 3. Container and Kubernetes agent

On the host, export the container agent credential:

```bash
sudo /opt/appmesh/script/appmesh-auth.sh service-client-secret appmesh-container-agent \
  | sudo tee /etc/appmesh/agent-client >/dev/null
sudo chown <daemon-execution-user> /etc/appmesh/agent-client
sudo chmod 600 /etc/appmesh/agent-client
```

Mount the file into the container in the Kubernetes Job:

```yaml
env:
- name: APPMESH_AGENT_HOST_CLIENT_FILE
  value: /etc/appmesh/agent-client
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
```

- The container reads `/run/appmesh/agent-client` by default. Set
  `APPMESH_AGENT_CLIENT_FILE` to change the path.
- The host cleanup monitor reads `/etc/appmesh/agent-client` by default. Set
  `APPMESH_AGENT_HOST_CLIENT_FILE` to change the path. `appmesh_agent.py`
  forwards this value from the container to the host monitor.
- Short jobs (less than 30 minutes) can use `APPMESH_BEARER_TOKEN` instead.

## 4. Digital-human

`setup.sh --team <name>` copies the credential to:

```text
runtime/<team>/dh-client.credentials
```

It adds these variables to the rendered applications:

```text
DH_TOKEN_URL=...
DH_CLIENT_CREDENTIAL_FILE=.../runtime/<team>/dh-client.credentials
```

At runtime, `dh_client.make_client()` creates `ClientCredentialsProvider`
automatically. You do not need to create a `dh-bot` user or run `add-user`.
When you call `chat.py` or `skill` manually, the client finds the conventional
path automatically. You can also set the path explicitly:

```bash
export DH_CLIENT_CREDENTIAL_FILE=/path/to/dh-client.credentials
```

## 5. Credential rotation and roles

There is no separate rotate command. To rotate a secret:

1. Generate a new secret:
   ```bash
   openssl rand -hex 32
   ```
2. Change the `secret=` line in `work/auth/secrets/<client>-client`. Keep the
   `client_id=` line unchanged.
3. Restart the authentication service or the node. This renders the Dex
   runtime configuration again.
4. For the container agent or digital-human, copy the new credential file to
   `/etc/appmesh/agent-client` or `runtime/<team>/dh-client.credentials`. The
   provider reads the file again on each grant.

To change roles, edit the `roles` list of the Principal in
`authorization.yaml` or through the REST API. The current token stays valid
until it expires. New requests use the new roles after the Engine reloads the
policy.

## 6. When not to use it

- For human users, use the `appm logon` browser or device flow.
- For SDK processes that need a user identity and a refresh token, use the
  `OAuthClient` browser or device flow.
- `client_credentials` is for service and machine identities only. It does not
  create a user session, does not issue a refresh token, and does not use MFA.
