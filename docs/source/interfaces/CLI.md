# App Mesh CLI

Use `appm` to manage an App Mesh Engine. Run `appm logon` before you use a protected command.

## Sign-in methods

The CLI supports three sign-in methods. Without flags, `appm logon` picks one from the flows the Engine advertises and the local display: browser authorization on a desktop computer, device authorization on a headless computer, and the built-in password method when no other flow is available.

| Method | Command | Use |
| --- | --- | --- |
| Browser authorization | `appm logon` or `appm logon --browser` | Default on a desktop computer. The CLI opens the system browser. |
| Device authorization | `appm logon` or `appm logon --device` | Default on a headless computer. Complete the approval on a second device. |
| Built-in password | `appm logon --password` | Use this method for the packaged administrator or viewer. The CLI reads the password from the terminal, or from standard input with `--password-stdin`. |

Built-in password login is an explicit choice: pass `--password`, `--username`, or `--password-stdin` to select it. It also requires the deployment to enable the password grant (`password_flow: true` or `APPMESH_AUTH_PASSWORD_FLOW=true`); the default is off. You can supply the non-secret username with `--username`. The CLI reads the password from the terminal prompt without echoing it. Add `--password-stdin` to read the password from standard input instead. Use this option in a pipeline that has no terminal.

```bash
appm logon --username admin@appmesh.local
appm loginfo
appm ls
appm logoff

# Sign in without a terminal (Docker or CI)
printf '%s\n' 'your-password' | appm logon --username admin@appmesh.local --password-stdin
```

Use `--auth-access-url` only when the client needs a different network route to the same authentication service. You can also set `APPMESH_AUTH_ACCESS_URL`.

```bash
appm logon --auth-access-url https://auth-route.example.com/auth
```

Use `--auth-allow-http` to allow a plain-HTTP authentication service on a non-loopback host. Use it on trusted networks only. You can also set `APPMESH_AUTH_ALLOW_HTTP`; the value `0`, `false`, or `no` disables it. `--login-timeout` sets the maximum wait for the browser callback. The default is 300 seconds.

The CLI gets the issuer, audience, client ID, scopes, and supported flows from the selected Engine. The CLI sends only the access token to the Engine. It does not send the password or refresh token to the Engine.

## First administrator

A new built-in installation has no active administrator role. Complete one sign-in on the authentication owner host:

```bash
appm logon --device
# With the optional password grant enabled: appm logon --username admin@appmesh.local
```

This command assigns the first administrator role when all security checks pass. The assignment is automatic and can occur only once.

Do not use `--forward-to` for this one-time assignment. A direct remote connection also cannot complete the assignment. After the local assignment succeeds, normal remote and forwarded sign-in work. The enrollment conditions and the credential files are specified in [Authentication](../security/Authentication.md#first-sign-in).

## Remote sign-in

Use `-H` to sign in to an Engine directly:

```bash
appm -H wss://node-a.example.com:6063 logon
appm -H wss://node-a.example.com:6063 ls
```

The session belongs to the selected Engine endpoint. The CLI verifies the authentication configuration before it reuses the session.

## TLS and plaintext endpoints

By default the CLI connects to the local Engine over WSS with the certificate
settings from its `config.yaml`. For a remote Engine, trust its CA with
`--ca-cert` or skip verification with `--no-verify` (insecure); use a `ws://` or
`http://` `-H` URL for a plaintext Engine. Remote transport settings are
remembered at logon, so later commands need no flags. See
[TLS and certificates](../security/TLS.md) for the full configuration and client matrix.

## Forwarded sign-in

Use `-F` when one Engine forwards requests to another Engine:

```bash
appm -H wss://gateway.example.com:6063 -F node-b.example.com logon
appm -H wss://gateway.example.com:6063 -F node-b.example.com ls
```

Sign-in discovery reads the gateway-side configuration; a forwarded request requires a bearer that the login does not have yet. The client gets its token directly from the shared authentication service. The gateway validates the token before it connects to the target. The target Engine validates the token again.

The CLI uses the WebSocket transport only. SDK clients can also use HTTP and TCP for forwarded commands. A forwarded event subscription requires TCP or WSS.

The local session belongs to the gateway endpoint. You can use that session with another forwarded target only when the target advertises the same issuer, client ID, and audience. Include `-F` on each command that must run on the target. The CLI does not save a forwarding target as a default.

## Session storage

The CLI stores the token set in an owner-only local file. The session key includes the Engine endpoint, issuer, client ID, and audience. The CLI removes a session when the selected Engine advertises an incompatible authentication configuration.

If authentication discovery fails while the stored access token is still valid, the CLI prints a warning and uses the stored token as-is until it expires, without refreshing. An expired token still requires `appm logon`.

`appm logoff` tries to revoke the tokens when the authentication service supports revocation. It always removes the local session. A failed revocation request exits with a non-zero status. Use `--local-only` to skip the network request.

`appm loginfo` shows the Engine endpoint, principal, display name, and token expiry. It does not show provider details or tokens.

For scripts and CI, set the `APPMESH_BEARER_TOKEN` environment variable. The CLI uses this token as-is until it expires. There is no refresh token and no local session. Run `appm logon` for interactive use.

### State directory

By default the CLI keeps its configuration in the operating system configuration directory and its OAuth sessions in the operating system data directory. A non-empty `APPMESH_CLI_HOME` replaces both as the CLI state root:

- Configuration file: `$APPMESH_CLI_HOME/AppMesh/.appmesh.config`
- OAuth sessions: `$APPMESH_CLI_HOME/AppMesh/oauth`

On Linux the application directory is `appmesh` in lower case.

The override isolates operators that share one operating system account. Sessions in the operating system directories are not visible under an override, so run `appm logon` once for each state root. The state root must be writable by your user.

### Targeting a local installation

When you connect to a local Engine in a custom directory or multi-instance setup, select the target directories with these options:

- `--home <PATH>` or `APPMESH_HOME` selects the local `InstallDir`.
- `APPMESH_WORK_DIR` selects the local `WorkDir` (default `<InstallDir>/work`).

`appm` reads `config.yaml` and the default CA certificate from the selected `WorkDir` and `InstallDir`. `APPMESH_CLI_HOME` changes only CLI user state and never changes the target Engine directories.

## Commands

```text
App Mesh CLI

Usage: appm [OPTIONS] <COMMAND>

Commands:
  logon     Sign in (browser, device, or password login, chosen automatically)
  logoff    Revoke tokens when supported and clear the local session
  loginfo   Show the current sign-in session and Engine principal
  add       Register a new application
  rm        Remove an application
  view      List applications
  enable    Enable applications
  disable   Disable applications
  restart   Restart applications (disable then enable)
  run       Run a command or application
  task      Send a task payload to a running application and print its response
  chat      Chat interactively with an llm-agent worker template
  exec      Execute a single remote command
  shell     Interactive remote shell
  get       Download a remote file
  put       Upload a local file
  rmfile    Remove a remote file
  label     Manage host labels
  log       Set log level
  config    View server configuration
  resource  Show host resources
  metric    Show Prometheus metrics
  namespace Manage namespaces
  auth      Manage namespace authorization (roles, bindings, decisions)
  group     Manage security groups
  apply     Apply a declarative policy file
  workflow  Manage workflows
  help      Print this message or the help of the given subcommand(s)

Options:
  -H, --host-url <HOST_URL>      Server host URL (default: last used, or wss://127.0.0.1:6063; ws:// when the local daemon runs plaintext)
  -F, --forward-to <FORWARD_TO>  Forward request to target host
      --home <PATH>              Local App Mesh installation directory (env: APPMESH_HOME; separate from APPMESH_CLI_HOME)
      --ca-cert <PATH>           CA bundle (PEM) trusted for the Engine's TLS certificate; applies to any endpoint, including an explicit remote -H, and is remembered at logon
      --client-cert <PATH>       Client certificate (PEM) for mutual TLS; applies to any endpoint, including an explicit remote -H; requires --client-key and is not remembered
      --client-key <PATH>        Client private key (PEM) for mutual TLS; applies to any endpoint, including an explicit remote -H; requires --client-cert and is not remembered
      --no-verify                Skip Engine TLS certificate verification (insecure; remembered at logon)
      --api-key <KEY_ID>         API key id for HMAC request signing (env: APPMESH_API_KEY); requires --api-secret
      --api-secret <SECRET>      API key secret for HMAC request signing (env: APPMESH_API_SECRET); never stored. Use `-` to read one line from stdin and keep the secret out of argv; with `logon --password-stdin` the secret line comes first, the password second
  -n, --namespace <NS>           Namespace for namespaced commands and legacy app requests (default: server default). For application dependencies, use `add --depends-on`; -n is the namespace option
  -v, --verbose                  Enable debug logging
  -h, --help                     Print help
  -V, --version                  Print version
```

Aliases are available for `ls` or `list`, `reg`, `remove` or `unreg`, `logout`, and `wf`. Within workflows, `ls` is an alias of `list` and `remove` is an alias of `rm`. The `namespace`, `auth`, and `group` commands also accept `list` as an alias of `ls`.

## Chat

Use `appm chat` to hold a multi-turn conversation with an llm-agent worker. The command
starts one worker run instance from a worker template App for the session and closes it
when you exit:

```bash
appm chat -a llm-agent-worker-template
appm chat -a llm-agent-worker-template "Reply with exactly: OK"
appm chat -a llm-agent-worker-template --max-hours 2 -e LLMAGENT_WORKSPACE_DIR=/srv/chat
```

At start, the command prints the session, the worker, and the model that the worker's env
selects. The chat role needs `app-run-async`, `app-run-task`, and `app-view`. The session id and
`LLMAGENT_SESSION_MAX_HOURS` are set by the command. In the interactive prompt, `/help`,
`/clear`, `/new`, `/compact`, `/status`, `/exit`, and `/quit` control the session;
`/clear` removes the conversation context and keeps the worker. The template, isolation
rules, and lifecycle are described in
[Multi-tenant LLM chat from the CLI](../success/llm_agent_chat_cli.md).

## Workflows

```bash
appm workflow add -f pipeline.yaml            # register a workflow from YAML
appm workflow list                            # list registered workflows
appm workflow get pipeline                    # show one definition
appm workflow inputs pipeline                 # show input parameters
appm workflow rm pipeline                     # remove a workflow

appm workflow run pipeline -e env=prod -f     # trigger a run and follow output
appm workflow runs pipeline                   # list run history
appm workflow detail -w pipeline <run-id>     # per-job and per-step status
appm workflow logs -w pipeline <run-id>       # view the run flow log
appm workflow output -w pipeline <run-id> -j build -s compile   # view one step stdout
appm workflow cancel -w pipeline <run-id>     # cancel a running workflow
appm workflow rerun -w pipeline <run-id>      # re-run with the same inputs
```

## Common operations

```bash
appm add --app ping --cmd 'ping example.com'
appm view --app ping --show-output
appm disable --app ping
appm enable --app ping
appm restart --app ping
appm rm --app ping

appm run --cmd 'uname -a' --shell
appm exec -- uname -a
appm shell

appm get --remote /opt/appmesh/work/share/server.log --local ./server.log
appm put --local ./input.txt --remote /opt/appmesh/work/share/input.txt
appm put --local ./input.txt --remote /opt/appmesh/work/share/input.txt --overwrite
appm rmfile --remote /opt/appmesh/work/share/input.txt
appm resource
appm metric
```

`get` and `put` transfer the file content only. Add `--apply-permissions` to apply the remote POSIX permissions and ownership on download, or to send the local permissions and ownership on upload. `put` refuses an existing remote file with `409`; add `--overwrite` to replace it. `rmfile` removes one remote file.

File transfers work only inside the file jail. With the packaged defaults the exchangeable area is `/opt/appmesh/work/share` (plus the reserved `work/workspaces`); every path outside it answers `403 File path is not allowed`. The full jail rules, including how `REST.FileAllowedBaseDir` widens the area, are in [REST API](RESTAPI.md#files-labels-and-configuration).

## Docker applications

Use `-I/--docker-image` to register a container application. The `command` then becomes the container command. The `--docker-port`, `--docker-volume`, and `--docker-network` options require `--docker-image`.

```bash
appm add -a myweb -I nginx:1.27 -c "nginx -g 'daemon off;'" \
  --docker-port 8080:80 --docker-volume /data:/data --docker-network bridge --cpu-cores 0.5
appm view -a myweb
appm view -a myweb -o -f
appm restart -a myweb
appm run -I alpine:latest -c "sh -c 'echo hi; exit 3'"
```

`--cpu-cores` sets the fractional CPU core limit. Container applications map it to Docker NanoCPUs. Use `-z` for encrypted registry credentials: `APP_DOCKER_REGISTRY_SERVER`, `APP_DOCKER_REGISTRY_USER`, and `APP_DOCKER_REGISTRY_PASSWORD`.

An on-demand Docker run starts a container from an image that already exists on the node. It does not pull the image. When `--app` names an existing application, the run copies that application and does not accept Docker options. For container fields and lifecycle behavior, see [Docker Applications](../engine/Docker.md).

## Namespaces and tenancy

Use the global `-n/--namespace` option to select the namespace for namespaced commands and legacy application requests. Without `-n`, the CLI uses `default`.

```bash
appm namespace ls
appm namespace create team-a
appm auth ls bindings -n team-a
appm group ls
appm apply -f policy.yaml --dry-run
```

Earlier CLI versions used `-n` as the short form of `--depends-on` on `appm add`. The `-n` option is now the global namespace option. Use `--depends-on <APP_NAME>` for application dependencies.

`appm apply` accepts multi-document YAML or JSON, a document list, and the wrapper object from the policy export (`{"revision": N, "documents": [...]}`).

See [Multi-tenancy](../security/MultiTenancy.md) for the command examples and access rules.

See [Deployment](../deploy/Install.md) for installation procedures. See [Security](../security/Security.md) for the security model. See [SDK Behavioral Contract](SDKContract.md) for SDK behavior.
