# OS Execution User Design

## Overview

App Mesh separates authenticated identity from operating-system process identity:

- A **Principal** is the immutable App Mesh identity derived from a validated access token. Roles and
  permissions decide what it may do.
- An **execution user** is the Linux/macOS account under which a native child process runs.
  It does not authenticate the Principal or grant App Mesh permissions.

The optional `execution_user` policy belongs to the Principal overlay in
`authorization.yaml`. It is not stored in the authentication service or an upstream identity provider.

```text
access token -> (issuer, subject) -> Principal ID -> execution_user -> native child UID/GID
```

When a Principal registers or runs an application through REST, the Engine derives
`owner_principal_id` from the validated bearer, ignores a caller-supplied execution user,
and copies the Principal's configured `execution_user` into the application definition.
This prevents a caller from selecting a more privileged OS account.

Changing a Principal mapping affects newly registered/run applications. Update or
re-register existing persistent applications when their materialized execution user must
change.

## Which Mode Should I Use?

| Scenario | Recommended mode | Reason |
|----------|------------------|--------|
| Docker container | non-root (default) | one fixed UID/GID and the smallest host privilege surface |
| Single server or CI runner | non-root | application-level OS-user switching is unnecessary |
| Shared multi-tenant host | root, only when required | allows approved Principals to map to isolated OS accounts |
| Strict native process isolation | root, with explicit mappings | each approved Principal can receive a distinct non-root OS account |

## Non-Root Mode (Recommended)

A fresh native Linux or macOS installation does not create an OS account. The service uses
the OS user that starts the installation. On Linux, setup reads the `sudo` caller
(`SUDO_USER` or `SUDO_UID`), the `doas` caller (`DOAS_USER`), the `pkexec` caller
(`PKEXEC_UID`), or the login session user (`/proc/self/loginuid`, not in containers). On
macOS, when the package installer does not pass the caller, setup reads the console user.
When no such user exists, for example a direct root login or a container image build, the
daemon runs as root. An upgrade keeps the existing service user.

Native managed applications run as the daemon user. Per-Principal switching is unavailable
when the daemon is not root.

To use a dedicated account, create it and select it at installation:

```bash
groupadd -r appmesh && useradd -m -r -g appmesh appmesh
sudo APPMESH_DAEMON_EXEC_USER=appmesh APPMESH_DAEMON_EXEC_USER_GROUP=appmesh dpkg -i appmesh.deb
# or: sudo APPMESH_DAEMON_EXEC_USER=appmesh APPMESH_DAEMON_EXEC_USER_GROUP=appmesh rpm -ivh appmesh.rpm
```

The macOS package installer does not pass the shell environment to its scripts. After
the installation, run the setup script again with the selected user:

```bash
sudo APPMESH_DAEMON_EXEC_USER="$(id -un)" \
     APPMESH_DAEMON_EXEC_USER_GROUP="$(id -gn)" \
     /opt/appmesh/script/setup.sh
```

For a user-level service without root, run the setup script as the installing user from a
program tree that this user can read, for example an extracted package:

```bash
<install-root>/script/setup.sh --user
```

When the program directory is not writable, setup writes runtime state to
`${XDG_DATA_HOME:-$HOME/.local/share}/appmesh/work`.

The Docker image runs as UID/GID `482:482` and sets
`APPMESH_BaseConfig_DisableExecUser=true`. A `docker_image` application follows its
image's own `USER` declaration.

## Root Mode

A root daemon may switch native child processes to approved non-root OS accounts. Enable
switching and set a safe global fallback in `config.yaml`:

```yaml
BaseConfig:
  DefaultExecUser: "appmesh"
  DisableExecUser: false
```

The installation environment can set the fallback with
`APPMESH_BaseConfig_DefaultExecUser=appmesh`.

Configure the Principal-to-OS-user policy in `authorization.yaml`. Principal IDs are stable
bindings to the issuer and subject; display names are not authorization keys.

```yaml
Authorization:
  principals:
    "<stable-principal-id>":
      kind: user
      issuer: "https://auth.example.com/oidc"
      subject: "directory-subject-id"
      status: active
      execution_user: "www-data"
      roles: ["deployer"]
```

Do not put passwords, OAuth client secrets, or access tokens in this file.

## Resolution and Enforcement

For REST-created applications, the effective native user is resolved as follows:

1. Validate the bearer and resolve its immutable Principal.
2. Materialize the Principal overlay's `execution_user` on the application, if configured.
3. Otherwise use `BaseConfig.DefaultExecUser` for a non-System application, when switching is enabled.
4. Otherwise inherit the daemon process user. System Apps keep the daemon process user unless
   their own definition sets `execution_user`.

Packaged System Apps are trusted installation artifacts owned by `system:appmesh`; remote
callers cannot create them. Any explicit execution-user setting in such an artifact is part
of the operator-controlled package policy, not user input.

## When Can an Application Select an Execution User?

A managed application can run as a selected OS user only when all these conditions are true:

- The host is Linux or macOS. Windows does not switch users.
- The daemon runs as root (UID 0). A non-root daemon ignores `execution_user` and
  `BaseConfig.DefaultExecUser`.
- `BaseConfig.DisableExecUser` is `false`.
- The user comes from operator-controlled policy, not from a REST application body:
  - For a normal application, the daemon operator sets the owner Principal's
    `execution_user` in `authorization.yaml`, or an administrator with `principal-set`
    updates the Principal policy. The daemon removes any `execution_user` from a REST
    request body and copies the owner Principal value into the application.
  - For a packaged System App (`system: true`, owner `system:appmesh`), the packaged
    definition file can set `execution_user`. System Apps do not use
    `BaseConfig.DefaultExecUser`.
  - A definition file that the operator places in `<WorkDir>/apps` is trusted local
    state. It can also set `execution_user`; this is not REST input.
- The selected OS account exists. An account name that resolves to UID 0 is rejected;
  the literal `root` is refused for REST-materialized definitions instead of keeping the
  daemon identity (operator-provisioned definition files are unaffected). The start fails
  for an unknown user.

`BaseConfig.DefaultExecUser` is a node fallback for non-System applications whose owner
Principal sets no `execution_user`. It does not let an application select a user.

When user switching is unavailable (Windows, a non-root daemon, or `DisableExecUser=true`),
`execution_user` and `DefaultExecUser` are ignored and the native application runs as the
daemon user. An on-demand run uses the calling Principal's `execution_user`, not the stored
value of the template application. For a Docker application, the resolved `execution_user`
maps to the container `User` field unless `metadata.User` overrides it; see
[Docker](../engine/Docker.md).

## Installation and Container Behavior

- A fresh system install writes the service user/group into the native service definition
  and persists the install environment in `appmesh.default` at the install root, or in the
  work directory when user mode (`setup.sh --user`) cannot write there. The service user
  is the explicit `APPMESH_DAEMON_EXEC_USER` selection or the installing OS user. An
  upgrade keeps the persisted service user.
- User mode (`setup.sh --user`) uses `${XDG_DATA_HOME:-$HOME/.local/share}/appmesh/work`
  when the program directory is not writable and `APPMESH_WORK_DIR` is not set.
- A system install with no selected or persisted service user leaves `User=` and `Group=`
  empty and runs the daemon as root.
- The Docker entrypoint verifies writable runtime paths, then replaces itself with the
  daemon. Bind-mounted runtime directories must be writable by the selected container UID.
- Docker configuration comes from process environment; it does not load
  `appmesh.default`.
- An explicit `--user 0:0` runs the container daemon as root, but user switching still
  requires `DisableExecUser=false` and the necessary container capabilities.

## Sandbox and Execution User

The [application sandbox](../engine/Sandbox.md) confines a native process to its workspace with Linux Landlock. It complements the execution user; it does not replace it. [Sandbox.md](../engine/Sandbox.md) specifies the policy, the requirements, and the limits. This section lists what the sandbox changes for the execution user.

- The sandbox requires a non-root process user. A root daemon must map the Principal to a non-root `execution_user` or set `BaseConfig.DefaultExecUser`. Otherwise the application does not start.
- The sandbox always sets `no_new_privs`. Setuid binaries and file capabilities gain no privilege inside the sandbox.
- A root daemon keeps `session_login` in mode `write`; mode `strict` refuses it. A non-root daemon refuses every `session_login` user switch: `sudo` cannot elevate under `no_new_privs`.
- Each sandboxed application gets a workspace that is owned by the execution user. The sandbox sets `HOME` to that workspace, not to the execution user's home directory.
- `health_check_cmd` of a sandboxed application runs as the execution user, not as the daemon user.

## Security Constraints

- A non-root account name that resolves to UID 0 is rejected for child-user switching.
  The literal `root` keeps the daemon identity.
- The image-default UID/GID 482 inherits ownership of native managed processes when
  switching is disabled.
- Ownership remains `owner_principal_id`; an OS account name is never a resource owner or
  authorization identity.

## Configuration Reference

| Key | Location | Default | Purpose |
|-----|----------|---------|---------|
| `APPMESH_DAEMON_EXEC_USER` | install environment | installing OS user | OS user for the daemon service |
| `APPMESH_DAEMON_EXEC_USER_GROUP` | install environment | primary group of that user | OS group for the daemon service |
| `BaseConfig.DefaultExecUser` | `config.yaml` | `""` | fallback native child user |
| `BaseConfig.DisableExecUser` | `config.yaml` | `false` | disable native child-user switching |
| `execution_user` | Principal in `authorization.yaml` | `""` | native child user materialized for that Principal's applications |
| `Sandbox.Enable` | `config.yaml` | `true` | master switch of the application file system sandbox |
| `Sandbox.Mode` | `config.yaml` | `write` | node default sandbox mode: `off`, `write`, or `strict` |
| `sandbox.mode` | Principal in `authorization.yaml` | unset | sandbox mode of that Principal's applications; replaces the node default |
