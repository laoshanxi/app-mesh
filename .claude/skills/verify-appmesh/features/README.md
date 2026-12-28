# App Mesh verification map

This directory is the maintained source for verifying the user-facing behavior of App Mesh. Read the index before driving the app, then use the matching feature file as the recipe.

## Baseline preconditions

- Run every command from the repository root.
- Put the helper on `PATH`: `export PATH="$PWD/.claude/skills/verify-appmesh/scripts:$PATH"`.
- Use the staged package in `build/package_root`. If it is missing or stale, rebuild it: `cmake --build build --parallel && cmake --install build`.
- Start an isolated disposable instance: `control-appmesh launch --run-id run1 --base-port 7060`. Use a unique run id and base port for parallel runs; the run owns ports `base`, `base+2`, `base+3`, and `base+5` through `base+8`.
- Load the run environment: `eval "$(control-appmesh env --run-id run1)"`. This exports `APPMESH_VERIFY_*`, a minted `APPMESH_BEARER_TOKEN`, and puts the staged `bin/` directory first on `PATH`.
- Run `control-appmesh doctor --run-id run1` and require `doctor: OK`.
- Never drive the installed daemon on ports 606x, and never drive an instance that this verification run did not launch.

## Driving conventions

- Start every recipe from the baseline state unless its preconditions say otherwise.
- Use the staged CLI: `appm -H "$APPMESH_VERIFY_WSS" --ca-cert "$APPMESH_VERIFY_CA" <command>`.
- Use the agent REST entry: `curl -sS --cacert "$APPMESH_VERIFY_CA" "$APPMESH_VERIFY_REST/appmesh/..."`.
- Pass the bearer through `Authorization: Bearer $APPMESH_BEARER_TOKEN`.
- Treat every command as literal. Keep quoted names and flags unchanged.
- Write proof artifacts under `$APPMESH_VERIFY_EVIDENCE/<feature>/`. Never write the bearer token into an artifact.
- Record `exit=` lines in a separate `.exit` file so JSON artifacts stay parseable.

## Proof and skip reporting

- Exercise the real user path through the staged CLI or the agent HTTPS entry, not internal test endpoints.
- Capture the action and the resulting state, not only the final state.
- Mutation proof includes a read-only second view of the changed value.
- CLI proof includes the command, stdout, stderr, and exit code.
- HTTP proof includes status code, response headers, and response body, with the bearer redacted.
- Report an unreachable path with the attempted command and the unmet precondition.
- Do not report a skipped entry point as verified through a different path.

## Feature entry contract

Each feature file starts with an H1 title and one paragraph describing the user-visible behavior. It then uses exactly four H2 sections in this order.

1. `Sub-features` lists short IDs with one line for each behavior.
2. `How to get to it (user POV)` lists every user entry point.
3. `Driving it with control-appmesh` starts with `Preconditions:` and uses labeled bullets that pair each user action with an exact command and observable result.
4. `Gotchas` lists traps that can waste or invalidate a verification run.

Keep implementation details out of the map. Name only user paths, stable handles, required state, commands, and observable proof.

## Features

- [Application inventory and lifecycle control](./app-lifecycle.md) covers listing apps, disabling, enabling, and observing state through the CLI.
- [Host resources and server configuration](./host-inspection.md) covers host resource data, effective server configuration, and version consistency.
- [REST authentication and access control](./rest-auth.md) covers public auth discovery, bearer enforcement, and authenticated application reads.
- [Prometheus metrics and scrape protection](./metrics.md) covers metric output, scrape authentication, and counter movement.
