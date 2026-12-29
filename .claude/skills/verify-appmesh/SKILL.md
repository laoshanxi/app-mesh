---
name: verify-appmesh
description: Drive an isolated App Mesh daemon (staged build in build/package_root) through its CLI and agent REST entry, capture evidence, and clean up. Use when verifying App Mesh behavior end to end on this machine.
---

# Verify App Mesh

App Mesh is a daemon with a REST/WebSocket API, a CLI (`appm`), and bundled system apps. The primary user surfaces are the CLI over WSS and the agent HTTPS entry on port 7060. This skill runs a disposable daemon from `build/package_root` on alternate ports with a temporary work directory so it does not touch an installed daemon on ports 606x.

The maintained feature map is [`features/README.md`](features/README.md). Read it before driving a feature.

## Launch

Run from the repository root. The helper is `.claude/skills/verify-appmesh/scripts/control-appmesh`.

If `build/package_root` is missing or stale, rebuild the staged package first (verification scaffolding only builds the existing tree):

```bash
cmake --build build --parallel && cmake --install build
```

Start a fresh instance with a unique run id and base port (ports `base`, `base+2`, `base+3`, and `base+5`..`base+8` must be free; default base port `7060`):

```bash
export PATH="$PWD/.claude/skills/verify-appmesh/scripts:$PATH"
control-appmesh launch --run-id run1 --base-port 7060
```

The launch command creates an empty disposable work directory under `/tmp/appmesh-verify-run1/work`, provisions TLS certificates, starts Dex, the daemon, the agent, and seeded apps, and returns when the agent serves the auth configuration for this run's issuer. It is ready when `launch` exits `0`; a failed launch prints the `server.log` tail and cleans up its processes.

Load the run environment into the current shell. It exports `APPMESH_VERIFY_RUN_ID`, `APPMESH_VERIFY_HOME`, `APPMESH_VERIFY_WORK`, `APPMESH_VERIFY_CA`, `APPMESH_VERIFY_REST`, `APPMESH_VERIFY_WSS`, `APPMESH_VERIFY_ISSUER`, `APPMESH_VERIFY_EVIDENCE`, `APPMESH_BEARER_TOKEN`, and puts `$APPMESH_VERIFY_HOME/bin` first on `PATH`:

```bash
eval "$(control-appmesh env --run-id run1)"
```

Two instances can run side by side with different `--run-id` values and non-overlapping `--base-port` values. Never drive an instance this run did not launch.

## Doctor

Run this read-only check first whenever anything looks off. It verifies the daemon process and staged binary, ownership of the run's ports, the CA file, public auth configuration, token minting, unauthenticated rejection, authenticated app listing, and engine/CLI version equality:

```bash
control-appmesh doctor --run-id run1
```

Require the final line `doctor: OK`. A `FAIL` line names the broken check and the command exits non-zero.

## Drive

1. Load the run environment with `eval "$(control-appmesh env --run-id run1)"`.
2. Choose the feature file in [`features/`](features/) for the user-facing behavior you need to prove.
3. Run its exact commands with the CLI over WSS and/or the agent HTTPS entry:

```bash
appm -H "$APPMESH_VERIFY_WSS" --ca-cert "$APPMESH_VERIFY_CA" view
curl -sS --cacert "$APPMESH_VERIFY_CA" "$APPMESH_VERIFY_REST/appmesh/auth/config"
```

The agent entry is `$APPMESH_VERIFY_REST` (port `base`). The daemon's direct listener on port `base+3` requires `X-Nonce` on bearer requests; use the agent entry for plain REST.

## Evidence

Write proof artifacts under `$APPMESH_VERIFY_EVIDENCE/<feature>/`; the directory is created by `control-appmesh env` and survives cleanup. For a new feature directory:

```bash
mkdir -p "$APPMESH_VERIFY_EVIDENCE/<feature>"
```

Proof standards:

- Exercise the real user path through the staged CLI or the agent HTTPS entry, not internal test endpoints.
- Capture the action and the resulting state, not only the final screen.
- For CLI proof, save stdout, stderr, and the exit code (`echo "exit=$?" > path.exit`).
- For HTTP proof, save status code, response headers, and body; never save the bearer token or the `Authorization` header value.
- For mutations, capture a read-only second view of the changed state.
- Verify side effects alongside visible output.
- If a path is unreachable, report the attempted command and unmet precondition; do not substitute a different path.

## Cleanup

Stop the instance and remove its disposable work directory. Cleanup keeps the evidence directory under `build/verify-appmesh/artifacts/<run-id>`:

```bash
control-appmesh stop --run-id run1
```

The helper sends `SIGTERM` to the daemon it started, waits for managed children and listeners on the run's ports to exit, kills only leftover tracked processes if needed, verifies the assigned ports are free, and then removes `/tmp/appmesh-verify-run1`. It never kills processes by name. If a recipe fails midway, run cleanup before retrying so ports and work state do not leak. After cleanup, confirm the evidence files still exist in `$APPMESH_VERIFY_EVIDENCE`.

## Helpers

All helpers live in `.claude/skills/verify-appmesh/scripts/` and are executable:

- `control-appmesh launch --run-id <id> [--base-port <port>]` — starts an isolated run.
- `control-appmesh doctor --run-id <id>` — read-only readiness check.
- `control-appmesh env --run-id <id>` — prints shell exports for the run, including a freshly minted bearer token.
- `control-appmesh token --run-id <id>` — prints only the bearer token.
- `control-appmesh evidence --run-id <id> [feature]` — creates and prints an evidence directory.
- `control-appmesh stop --run-id <id>` — stops the run and removes disposable state.

The bearer token belongs to the packaged `appmesh-automation` service client with the `appmesh-maintenance` role: it can view/control apps, read configuration, read host resources, and scrape metrics, but it cannot register applications or enroll the first administrator. Those first-admin and app-registration flows need browser/device logon and are outside these automated recipes.
