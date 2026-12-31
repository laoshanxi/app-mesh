# Work Directory Specification

This document is the single specification for the App Mesh work directory layout and for the life time of every file below it. The daemon, the file API, the Go agent, installers and the other documentation must agree with it.

## 1. Layout rules

- `InstallDir` holds read-only binaries, libraries, scripts, and packaged templates. App Mesh resolves `InstallDir` from `--home <path>`, the executable location, or `APPMESH_HOME` (default `/opt/appmesh`, or `C:\local\appmesh` on Windows).
- `WorkDir` holds all writable runtime state. Set `WorkDir` with `--work-dir <path>` or `APPMESH_WORK_DIR`; `BaseConfig.WorkingDirectory` in `config.yaml` also sets it and needs a daemon restart to change. The default is `<InstallDir>/work`. One `InstallDir` can serve several `WorkDir` values as independent instances. A relative `WorkDir` value resolves against `InstallDir`.
- The daemon resolves `InstallDir` as `--home <path>`, then the executable location when its layout looks like an installation root, then `APPMESH_HOME`. `setup.sh` records `APPMESH_WORK_DIR` in the `appmesh.default` environment file and restores it on later runs. Setup rejects an `APPMESH_WORK_DIR` of `/` or a system root directory.
- Directories are split by responsibility: daemon-private state, shared exchange, per-Principal workspaces.
- `runtime/` holds daemon-private state only. Applications reach their stdout, stdin and shell scripts through file descriptors, never by path.
- `share/` is the only cross-application data area and the default application working directory.
- `workspaces/` holds the private workspaces of sandboxed and container applications. [Sandbox.md](../engine/Sandbox.md) specifies the policy; this document specifies the layout.
- Execution users must be able to traverse the work directory and `runtime/`. The daemon re-applies the traverse bits at startup.

A typical deployment shows the two trees side by side:

```text
<InstallDir>/                 read-only after installation
├── bin/                      appmesh, agent, appm, workflow, dex, ...
├── lib/                      bundled shared libraries
├── config/                   packaged default configuration
├── apps/                     bundled application definitions (seed source)
├── script/                   setup, service units, auth launcher
├── ssl/                      certificate generator (and Vault tooling)
└── work/  = default WorkDir  writable
    ├── server.log            daemon log
    ├── appmesh.out|.err      launchd service streams (macOS only)
    ├── config/               operator overrides
    ├── apps/                 runtime application definitions
    ├── auth/                 authentication state
    ├── ssl/                  runtime certificates
    ├── runtime/              pid, stdout, stdin, shell, uploads, snapshot
    ├── share/                shared exchange area
    ├── workspaces/           per-Principal sandbox workspaces
    └── workflow/             workflow run history
```

The daemon writes only inside `WorkDir` (plus the launchd streams above and a short-lived process-proof shared memory file in the platform temporary directory, `/tmp` on macOS and `/dev/shm` on Linux). It never writes into the rest of `InstallDir`.

## 2. Directories

| Path | Mode | Purpose | File API |
|---|---|---|---|
| `server.log` | 0644 | Daemon log (rotating) | Refused |
| `appmesh.out` / `appmesh.err` | 0644 | Service standard streams; launchd installs only | Refused |
| `config/` | 0700 | Configuration overrides, keys | Refused |
| `apps/` | 0700 | Application YAML definitions | Refused |
| `apps/.seeded` | 0600 | Marker for one-time bundled application seeding | Refused |
| `auth/` | 0700 | Authentication and authorization state | Refused |
| `auth/tokens/` | 0700 | Locally issued access tokens (hashed, 0600 files) | Refused |
| `ssl/` | 0700 | Generated or issued TLS certificates and private keys | Refused |
| `runtime/` | 0711 | Daemon-private state root; daemon working directory; holds the process-proof shared memory file on Windows | Refused |
| `runtime/appmesh.pid` | 0644 | Daemon process ID file | Refused |
| `runtime/stdout/` | 0700 | Application output files | Refused |
| `runtime/stdin/` | 0700 | Transient stdin files | Refused |
| `runtime/shell/` | 0711 | Generated shell scripts | Refused |
| `runtime/uploads/` | 0700 | HTTP upload cache | Refused |
| `runtime/.snapshot` | 0600 | High-availability snapshot | Refused |
| `workspaces/` | 0711 | Per-Principal sandbox workspaces | Allowed |
| `workspaces/<principal>/` | 0711 | Workspaces of one Principal | Allowed |
| `workspaces/<principal>/<application>/` | 0700, execution user | Working directory, `TMPDIR` and `HOME` of a sandboxed application; bind workspace of a container application | Allowed |
| `share/` | 1777 sticky | Shared exchange area; default application working directory | Allowed |
| `workflow/` | 0755 | Run history of the workflow engine; per-run files are 0600/0700 | Refused |

Every directory is owned by the daemon user, except the application workspace, which is owned by its execution user. Modes are POSIX; Windows installs keep the default access rules.

## 3. Where an application runs

- An application without `working_dir` runs in `share/`.
- An application with `working_dir` runs in that directory. A sandboxed application must not set `working_dir`.
- A sandboxed application runs in its workspace, with `TMPDIR=<workspace>/tmp` and `HOME=<workspace>`.
- A container application has a workspace too; its host bind mount sources must resolve inside that workspace. Its container working directory comes from `working_dir` or the image.
- An application inherits the environment of the daemon process, plus its `env` entries.
- An on-demand run of an existing application uses the workspace named after the base application. An anonymous on-demand run gets a temporary workspace.
- The daemon process runs with `runtime/` as its working directory.
- The Go agent stages file transfers under `share/` and also runs there.

## 4. Life time

### 4.1 Files of an application

| Artifact | Path | Created | Removed |
|---|---|---|---|
| Definition | `apps/<application>.yaml` | Registration or update of a persistent application; bundled applications are seeded here by the first daemon start from `InstallDir/apps` | When the application is deleted; a seeded definition stays absent after deletion |
| Output | `runtime/stdout/appmesh.<application>.out`, with `.1` … `.N` and `.bak` | Every start | When the application is deleted |
| Shell script | `runtime/shell/appmesh.<application>.<id>.sh` | Start of a `shell` or `session_login` application | When the application stops using the script, or at daemon start |
| Launch stdin | `runtime/stdin/appmesh.<run>.stdin` | Start of an application with `metadata` | When the run ends, or at daemon start |
| Workspace | `workspaces/<principal>/<application>/` | First sandboxed or container start | See [Sandbox.md](../engine/Sandbox.md#3-workspace) |

- On-demand run applications are not persistent. Their files follow the same rules and are removed when the run application is removed.
- Output files survive a daemon restart. `stdout_backup_count` sets how many earlier outputs are kept.
- Re-registering an application with the same name replaces the definition and keeps the output files and the workspace.
- A container application writes its output to the same output files.
- The daemon never removes a file in `share/`. An application that writes into `share/` leaves its files there after it is deleted.

### 4.2 Directories without application data

| Path | Life time |
|---|---|
| `config/` | Managed by the operator. The daemon adds its runtime policy files and removes nothing. |
| `apps/.seeded` | Created once after the daemon seeds default bundled applications. Keeps intentionally deleted apps absent across restarts. |
| `auth/` | Managed by the authentication bootstrap. The daemon removes nothing. |
| `ssl/` | Holds generated or issued TLS certificates and keys. The daemon generates a self-signed set here on first start when missing, or the Vault PKI bootstrap issues it. Preserved across upgrades. A legacy `InstallDir/ssl` certificate set keeps working when this directory is absent. |
| `runtime/appmesh.pid` | Written by the daemon at startup and removed on clean shutdown. |
| `runtime/uploads/` | Holds a file only for the duration of one upload request. The HTTP framework keeps an empty `tmp/` directory tree below it. |
| `runtime/.snapshot` | Rewritten by the daemon on every scheduler pass. |
| `share/` | Holds user data. The daemon removes nothing. |
| `workspaces/` | Follows the workspace rules in [Sandbox.md](../engine/Sandbox.md#3-workspace). |
| `workflow/` | Run history of the workflow engine. Removed when the workflow is deleted through the workflow API. |
| `server.log` | The daemon log. |

Delete a workflow through the workflow API. Deleting its definition application `workflow-<name>` through the application API keeps the run history under `workflow/`.

## 5. File transfer exchange

- With the packaged defaults, only `work/share` and the caller's own `work/workspaces/<principal>/` directory are exchangeable; every other path under the work directory is refused.
- An external `REST.FileAllowedBaseDir` jail keeps its behavior: the whole external tree is exchangeable, the work directory is not.
- `share/` is world-writable with the sticky bit: every execution user can create files, and each user can delete only their own files. Do not store secrets in it.
