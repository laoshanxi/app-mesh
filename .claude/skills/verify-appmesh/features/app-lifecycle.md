# Application inventory and lifecycle control

Application lifecycle control lets an operator list managed applications, disable a running application, and enable it again, with the resulting state visible through a second read-only view.

## Sub-features

- `apps-list` lists seeded applications with enabled, health, and PID columns.
- `apps-view-json` returns stable structured fields for one application.
- `apps-disable` stops a selected application and records it as disabled with no PID.
- `apps-enable` starts the application again and records it as enabled and healthy with a PID.

## How to get to it (user POV)

- Run `appm view` to see the application inventory.
- Run `appm view -a ping -j` to inspect one application as JSON.
- Run `appm disable -a ping` to stop the `ping` application.
- Run `appm enable -a ping` to start the `ping` application again.

## Driving it with control-appmesh

Preconditions:

- The run is launched, the environment is loaded, and `control-appmesh doctor --run-id run1` passes.
- The seeded `ping` application is enabled, healthy, and has a PID.
- Evidence directory exists: `mkdir -p "$APPMESH_VERIFY_EVIDENCE/lifecycle"`.

- **List applications.** Run `appm -H "$APPMESH_VERIFY_WSS" --ca-cert "$APPMESH_VERIFY_CA" view > "$APPMESH_VERIFY_EVIDENCE/lifecycle/view-before.txt" 2>&1; echo "exit=$?" > "$APPMESH_VERIFY_EVIDENCE/lifecycle/view-before.exit"`. Exit is `0` and the row for `ping` shows `Yes` under `ENABLED` and `OK` under `HEALTH`.
- **Read structured state.** Run `appm -H "$APPMESH_VERIFY_WSS" --ca-cert "$APPMESH_VERIFY_CA" view -a ping -j > "$APPMESH_VERIFY_EVIDENCE/lifecycle/before.json" 2> "$APPMESH_VERIFY_EVIDENCE/lifecycle/before.err"; echo "exit=$?" > "$APPMESH_VERIFY_EVIDENCE/lifecycle/before.exit"`. Exit is `0`, stderr is empty, and the JSON entry has `enabled: true`, `health: 0`, and an integer `pid`.
- **Disable the application.** Run `appm -H "$APPMESH_VERIFY_WSS" --ca-cert "$APPMESH_VERIFY_CA" disable -a ping > "$APPMESH_VERIFY_EVIDENCE/lifecycle/disable.out" 2>&1; echo "exit=$?" > "$APPMESH_VERIFY_EVIDENCE/lifecycle/disable.exit"`. Exit is `0`.
- **Observe disabled state.** Poll `appm -H "$APPMESH_VERIFY_WSS" --ca-cert "$APPMESH_VERIFY_CA" view -a ping -j` until the entry has `enabled: false` and no `pid`, within 15 seconds. Save the observed view: `appm -H "$APPMESH_VERIFY_WSS" --ca-cert "$APPMESH_VERIFY_CA" view -a ping -j > "$APPMESH_VERIFY_EVIDENCE/lifecycle/after-disable.json" 2> "$APPMESH_VERIFY_EVIDENCE/lifecycle/after-disable.err"; echo "exit=$?" > "$APPMESH_VERIFY_EVIDENCE/lifecycle/after-disable.exit"`.
- **Enable the application.** Run `appm -H "$APPMESH_VERIFY_WSS" --ca-cert "$APPMESH_VERIFY_CA" enable -a ping > "$APPMESH_VERIFY_EVIDENCE/lifecycle/enable.out" 2>&1; echo "exit=$?" > "$APPMESH_VERIFY_EVIDENCE/lifecycle/enable.exit"`. Exit is `0`.
- **Observe restored state.** Poll `appm -H "$APPMESH_VERIFY_WSS" --ca-cert "$APPMESH_VERIFY_CA" view -a ping -j` until the entry has `enabled: true`, `health: 0`, and an integer `pid`, within 15 seconds. Save the final view to `$APPMESH_VERIFY_EVIDENCE/lifecycle/after-enable.json` the same way.
- **Proof.** The before and after JSON views show `ping` changing from enabled with a PID to disabled without a PID and back to enabled and healthy, and the new PID differs from the original PID.

## Gotchas

- `disable` and `enable` take the application name through `-a`; a positional name fails argument parsing.
- `view -a ping -j` still returns a JSON list; read the first object, do not assume an object at the top level.
- The scheduler reconciles application state on an interval, so poll for the state change instead of reading immediately.
- Only toggle `ping`. Disabling `identity`, `agent`, or `workflow` breaks the verification instance.
- The automation bearer has maintenance permissions and cannot register or delete applications; `app-reg` is out of scope for this map.
- `py-task` may show `RETURN 1` and restart when the Python SDK is not importable for the daemon's `python3`; this is unrelated to lifecycle verification.
