# App Mesh deployment

App Mesh supports native packages and containers. The default package includes an authentication service. You do not need an external identity system for the first start. Native packages run the daemon as the OS user that starts the installation (root when none can be identified) and create no OS account.

Use [CLI](../interfaces/CLI.md) for all sign-in methods and forwarding commands. Use [Security](../security/Security.md) for the security model.

## Container installation

Run this command:

```shell
docker run -d -p 6060:6060 --restart=always --name appmesh \
  -v appmesh-work:/opt/appmesh/work \
  laoshanxi/appmesh:latest
```

The image runs as UID and GID `482`. A bind-mounted work directory must be writable by this identity. A named volume needs no additional permission setup.

The container writes only the administrator password hash; it does not keep a plaintext password. Set the first password by mounting a secret file and pointing `APPMESH_ADMIN_PASSWORD_FILE` at the path. The variable carries a path, not the password, so the secret stays out of `docker inspect`:

```shell
docker run -d -p 6060:6060 --restart=always --name appmesh \
  -v appmesh-work:/opt/appmesh/work \
  -v /path/to/admin-password:/run/secrets/admin-password:ro \
  -e APPMESH_ADMIN_PASSWORD_FILE=/run/secrets/admin-password \
  laoshanxi/appmesh:latest
```

The file applies only on the first boot. See [Authentication](../security/Authentication.md) for password and token operations.

Persist `/opt/appmesh/work`. Back up this directory as one unit. It contains authentication state, authorization data, application definitions, and the master key for secured environment values. The directory layout is specified in [WorkDir.md](WorkDir.md).

Mount `/var/run/docker.sock` only when App Mesh must manage Docker applications. Docker operations (including image pulls) go through the Docker Engine API via the built-in agent, so the daemon needs no docker CLI — only the socket. Grant the minimum required group access. The mounted socket is consumed only by the Go agent's Docker SDK service; do not mount it in the UI or other containers, and treat the node container as one trust domain because native apps share its UID.

## Linux installation

### RPM

```shell
sudo rpm --import gpg_public.key
sudo yum install appmesh_3.0.1_gcc_11_glibc_2.35_x86_64.rpm
sudo systemctl enable --now appmesh
```

The RPM is signed. Use `zypper` instead of `yum` on SUSE.

### DEB

```shell
sudo -E apt install ./appmesh_3.0.1_gcc_11_glibc_2.35_x86_64.deb
sudo systemctl enable --now appmesh
```

The DEB is not signed. Verification is optional:

```shell
gpg --import gpg_public.key
gpg --verify SHA256SUMS.asc SHA256SUMS
sha256sum -c --ignore-missing SHA256SUMS
```

## macOS installation

Open the downloaded `appmesh_*_macos_*.pkg` in the Finder and follow the Installer wizard. Or run these commands in a terminal:

```shell
cd ~/Downloads
pkg="$(ls -t appmesh_*_macos_*.pkg | head -n 1)"
xattr -d com.apple.quarantine "$pkg" 2>/dev/null || true
sudo installer -pkg "$pkg" -target /
sudo launchctl load -w /Library/LaunchDaemons/com.laoshanxi.appmesh.plist
```

Set the administrator password and sign in (the password grant must be enabled for password login; the default is off):

```shell
echo 'your-password' | sudo /opt/appmesh/script/appmesh-auth.sh set-initial-password
sudo launchctl kickstart -k system/com.laoshanxi.appmesh 2>/dev/null || true
appm logon --device
```

Next steps: `/opt/appmesh/NEXT_STEPS.txt`.

## Windows installation

Run `appmesh_<version>_windows_x64.exe`. The default directory is `C:\local\appmesh`. The installer registers `AppMeshService`.

Next steps: `C:\local\appmesh\NEXT_STEPS.txt`.

Use `/S` for a silent installation. Use Add or Remove Programs to uninstall App Mesh. Use `Uninstall.exe /PURGE` only when you also want to remove local CLI session data.

## Deploy to another directory

The default installation uses two directories. The read-only program files live
in `/opt/appmesh` (`InstallDir`). The writable runtime state lives in
`/opt/appmesh/work` (`WorkDir`). You can move each root:

- **RPM**: relocate the program files:
  ```shell
  sudo rpm -ivh --relocate /opt/appmesh=/srv/appmesh appmesh_*.rpm
  ```
- **Windows**: set the directory with `/D=` as the last argument, without quotes:
  ```powershell
  appmesh_3.0.1_windows_x64.exe /S /D=D:\appmesh
  ```
- **DEB**: DEB packages support no relocation. Extract the package into the
  target directory instead of installing it, then run `script/setup.sh` there.
  `apt` cannot upgrade or remove an extracted tree; remove it by hand.
- **Runtime state**: set `APPMESH_WORK_DIR` or pass `--work-dir` to keep the
  state outside the program directory. This also runs several instances on one
  host; see [Ports](Ports.md#1-allocation-rules) for the port-shift rule.

The daemon resolves `WorkDir` in this order: `--work-dir`, `APPMESH_WORK_DIR`,
`BaseConfig.WorkingDirectory` in `config.yaml` (a change needs a restart), then
the default `<InstallDir>/work`. It resolves `InstallDir` as `--home`, then the
executable location when its layout looks like an installation root, then
`APPMESH_HOME`. The full rules are in
[WorkDir](WorkDir.md#1-layout-rules).

Without root privileges, run `script/setup.sh --user` to install a user-level
service:

- Linux writes `~/.config/systemd/user/appmesh.service`; start it with
  `systemctl --user enable --now appmesh`.
- macOS writes `~/Library/LaunchAgents/com.laoshanxi.appmesh.plist`; load it
  with `launchctl load -w`.
- Setup skips the root ownership changes and the `/usr/local/bin/appm`
  symlink. When the program directory is not writable, setup writes
  `appmesh.default` and `NEXT_STEPS.txt` into `APPMESH_WORK_DIR` instead. If
  `APPMESH_WORK_DIR` is not set, setup uses
  `${XDG_DATA_HOME:-$HOME/.local/share}/appmesh/work` and persists it in
  `appmesh.default`.
- Setup rejects an `APPMESH_WORK_DIR` of `/` or a system root directory.
- A fresh system installation runs the daemon as the OS user that starts the installation:
  the `sudo` caller on Linux and the console user on a macOS GUI installation. When setup
  cannot find such a user, for example a direct root login or a container image build,
  the daemon runs as root. Setup does not create an OS account, and an upgrade keeps the
  existing service user. To select a different account, create the account and pass
  `APPMESH_DAEMON_EXEC_USER=<user>` and `APPMESH_DAEMON_EXEC_USER_GROUP=<group>` to the
  package command, or rerun `setup.sh` with these values after a macOS package
  installation. See [OS execution user](../security/OSUser.md).

## Verify the installation

```shell
appm -V
```

On Linux, also check the service:

```shell
sudo systemctl status appmesh
```

## First sign-in

The first start creates one packaged administrator identity, `admin@appmesh.local`. It stores only the password hash; no plaintext password is kept on disk. The optional read-only viewer `guest@appmesh.local` is created only when `APPMESH_AUTH_GUEST=on`.

Set a password on the authentication owner host before first sign-in:

```shell
echo 'your-password' | sudo /opt/appmesh/script/appmesh-auth.sh set-initial-password
sudo systemctl start appmesh
appm logon --device    # or --browser; --username needs password_flow: true
```

For a container, mount a password file and set `APPMESH_ADMIN_PASSWORD_FILE` as shown in "Container installation". The CLI assigns the first administrator role when the one-time checks pass. After the assignment, remote and forwarded sign-in work.

Choosing your own password, rotating, and recovery are specified in [Authentication](../security/Authentication.md#choosing-your-own-administrator-password), together with container examples, token procedures, and troubleshooting.

## Cluster authentication service

A cluster runs the bundled authentication service on one node and joins the
other nodes to it. The owner runs Dex and holds the identity state. A follower
runs no authentication service, creates no built-in credentials, and verifies
tokens against the owner's issuer.

Set the owner node:

```shell
sudo /opt/appmesh/script/setup.sh \
  --auth-mode builtin \
  --auth-role owner \
  --oidc-issuer https://owner.example.com:6060/auth
```

Join a follower node. The issuer must be the same string on every node;
`--oidc-access-url` defaults to the issuer. A follower also needs
`--oidc-browser-entry`, because the owner issuer is an internal route that a
browser cannot reach:

```shell
sudo /opt/appmesh/script/setup.sh \
  --auth-mode builtin \
  --auth-role follower \
  --oidc-issuer https://owner.example.com:6060/auth \
  --oidc-browser-entry https://owner.example.com
```

`--auth-role` accepts `standalone` (packaged default), `owner`, and
`follower`. A follower without an issuer or a browser entry is a setup error. A
role selection from a previous builtin installation is removed automatically
when you switch to external mode.

Package installation runs the same setup with the administrator environment.
A node can therefore join during `dpkg`/`rpm` installation:

```shell
sudo APPMESH_AUTH_ROLE=follower \
     APPMESH_AUTH_ISSUER=https://owner.example.com:6060/auth \
     APPMESH_AUTH_BROWSER_ENTRY=https://owner.example.com \
     dpkg -i appmesh_*.deb
```

See [Security](../security/Security.md) for the forwarding authentication model and the
authorization-data consistency rule. A worked multi-node example is
`script/docker/docker-compose.yaml`.

The compose cluster runs the issuer over plain HTTP on its protected
network. Do the first sign-in inside the master container over the loopback
WSS listener. Then copy the authorization data of the owner to every
follower. The `appmesh_ui` service serves the web UI on port 443. See
[Cluster](../engine/Cluster.md) for the exact commands
and the UI entry. The compose cluster is a test environment. It leaves the user
administration UI disabled and uses the password grant only for its documented
test sign-in. Package and production deployments keep the administration UI
disabled (the default) and do not proxy it; see
[Security](../security/Security.md#administration-interfaces).

## External authentication service

Use external mode when an operator manages the OpenID Connect issuer.

```shell
sudo /opt/appmesh/script/setup.sh \
  --auth-mode external \
  --oidc-issuer https://auth.example.com/oidc
```

Use these options when required:

- `--oidc-access-url` sets a private discovery and signing-key route.
- `--oidc-tls-verify` enables or disables TLS verification.
- `--oidc-ca-path` sets a private CA file or directory.
- `--clear-oidc-ca` removes the configured private CA path.

External mode does not create built-in identities. Provision the first principal and role binding in `work/config/authorization.yaml` before you use protected operations.

On Windows, use:

```powershell
powershell -ExecutionPolicy Bypass -File C:\local\appmesh\script\setup.ps1 `
  -Issuer https://auth.example.com/oidc
```

The Windows script also accepts `-AccessUrl`, `-BrowserEntry`, `-TlsVerify`, `-CaPath`, `-ClearCa`, and `-NoRestart`.

## Configuration

The package installs read-only defaults in `/opt/appmesh/config`. Put operator overrides in `/opt/appmesh/work/config`.

See [TLS and certificates](../security/TLS.md) for the `REST.SSL` listener settings, the
certificate sources, and the client matrix.

The main files are:

- `config.yaml` for Engine and transport settings;
- `oidc.yaml` for issuer and access-route settings;
- `authorization.yaml` for principals, roles, and bindings;
- `auth-stack.yaml` for built-in service ownership and ports.

The application file system sandbox is enabled by default in mode `write` and
needs a Linux kernel with Landlock (5.13 or later). See
[Application sandbox](../engine/Sandbox.md).

Use these environment variables for non-interactive setup and path overrides:

```text
APPMESH_HOME
APPMESH_WORK_DIR
APPMESH_AUTH_MODE
APPMESH_AUTH_ROLE
APPMESH_AUTH_ISSUER
APPMESH_AUTH_ACCESS_URL
APPMESH_AUTH_BROWSER_ENTRY
APPMESH_AUTH_TLS_VERIFY
APPMESH_AUTH_CA_PATH
```

The setup interface does not accept a user password or client secret.

## Upgrade and reset

An ordinary upgrade preserves `work/auth`. Existing sessions remain usable while their tokens and issuer state remain valid.

Set `APPMESH_FRESH_INSTALL=Y` only when you want new runtime state. This action
removes the application definitions and the operator configuration. It keeps
`work/auth`, so the existing sessions stay valid. Back up the work directory
before you use it.

## Uninstall

### Linux

```shell
sudo systemctl disable --now appmesh
sudo yum remove appmesh
```

Use `apt remove appmesh` on a DEB system. Use `apt purge appmesh` only when you also want to remove package configuration.

### macOS

```shell
sudo launchctl unload -w /Library/LaunchDaemons/com.laoshanxi.appmesh.plist
sudo rm -rf /opt/appmesh /Library/LaunchDaemons/com.laoshanxi.appmesh.plist /usr/local/bin/appm
sudo pkgutil --forget com.laoshanxi.appmesh
```

Remove `/opt/appmesh` only when you do not need its persisted state; a relocated `APPMESH_WORK_DIR` keeps the state outside it. To keep the state, delete only the plist and the symlink.

A relocated or extracted installation keeps its `WorkDir` after the program
files are removed. Stop and delete a user-level service with
`systemctl --user disable --now appmesh` or
`launchctl unload -w ~/Library/LaunchAgents/com.laoshanxi.appmesh.plist`, then
delete the unit or the agent file.

### Container

```shell
docker stop appmesh
docker rm appmesh
```

Delete the volume only when you do not need the persisted state.
