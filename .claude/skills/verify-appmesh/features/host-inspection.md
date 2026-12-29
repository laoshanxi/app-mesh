# Host resources and server configuration

Host inspection lets an operator read the node resource snapshot, the effective daemon configuration, and verify that the running engine reports the same build as the staged CLI.

## Sub-features

- `resource-view` returns host resource data with engine version and collector status.
- `config-view` returns the effective server configuration after environment overrides.
- `version-match` confirms the engine version matches the staged CLI version.

## How to get to it (user POV)

- Run `appm resource` to read host resources.
- Run `appm config` to read the effective configuration.
- Run `appm -V` to read the local staged CLI version.

## Driving it with control-appmesh

Preconditions:

- The run is launched, the environment is loaded, and `control-appmesh doctor --run-id run1` passes.
- Evidence directory exists: `mkdir -p "$APPMESH_VERIFY_EVIDENCE/inspection"`.

- **Read host resources.** Run `appm -H "$APPMESH_VERIFY_WSS" --ca-cert "$APPMESH_VERIFY_CA" resource > "$APPMESH_VERIFY_EVIDENCE/inspection/resource.json" 2> "$APPMESH_VERIFY_EVIDENCE/inspection/resource.err"; echo "exit=$?" > "$APPMESH_VERIFY_EVIDENCE/inspection/resource.exit"`. Exit is `0`, stderr is empty, and the JSON object has a non-empty `appmesh_version` and hostname, `cpu_cores` greater than zero, and an empty `collector_errors` list.
- **Read effective configuration.** Run `appm -H "$APPMESH_VERIFY_WSS" --ca-cert "$APPMESH_VERIFY_CA" config > "$APPMESH_VERIFY_EVIDENCE/inspection/config.json" 2> "$APPMESH_VERIFY_EVIDENCE/inspection/config.err"; echo "exit=$?" > "$APPMESH_VERIFY_EVIDENCE/inspection/config.exit"`. Exit is `0`, `BaseConfig.WorkingDirectory` equals `$APPMESH_VERIFY_WORK`, and `REST.RestListenPort`, `REST.TcpApiPort`, and `REST.WebSocketPort` match the run's base port, base port plus 2, and base port plus 3.
- **Confirm version consistency.** Run `appm -V > "$APPMESH_VERIFY_EVIDENCE/inspection/appm-version.txt" 2>&1; echo "exit=$?" > "$APPMESH_VERIFY_EVIDENCE/inspection/appm-version.exit"`. Exit is `0` and the version token in stdout equals `appmesh_version` from `resource.json`.
- **Proof.** Save `appm resource` and `appm config` output plus their exit and stderr files under `inspection/`; the configuration values prove the instance uses the disposable work directory and alternate ports.

## Gotchas

- `appm config` reports the effective configuration after environment overrides; do not compare it with the shipped defaults such as port 6060.
- `appm resource` output is host-specific and large; parse it with `python3 -c` instead of matching raw text.
- `appm` on `PATH` must resolve to the staged binary; the environment command puts `$APPMESH_VERIFY_HOME/bin` first.
- Never write the bearer token into an artifact.
