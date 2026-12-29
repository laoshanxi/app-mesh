# Prometheus metrics and scrape protection

Observability lets an operator read Prometheus metrics through the CLI or an authenticated HTTP scrape, rejects anonymous scrapes, and increments the per-route request counter after real API traffic.

## Sub-features

- `metrics-cli` prints Prometheus text through `appm metric`.
- `metrics-auth-required` rejects an anonymous scrape with `401`.
- `metrics-authenticated-scrape` returns Prometheus text with a valid bearer.
- `metrics-counter-moves` shows the `/appmesh/apps` `200` request counter increasing after an authenticated read.

## How to get to it (user POV)

- Run `appm metric` in a terminal.
- Scrape `GET /appmesh/metrics` anonymously or with an `Authorization: Bearer` header.

## Driving it with control-appmesh

Preconditions:

- The run is launched, the environment is loaded, and `control-appmesh doctor --run-id run1` passes.
- `APPMESH_BEARER_TOKEN` holds the minted automation bearer.
- Evidence directory exists: `mkdir -p "$APPMESH_VERIFY_EVIDENCE/metrics"`.

- **Read metrics through the CLI.** Run `appm -H "$APPMESH_VERIFY_WSS" --ca-cert "$APPMESH_VERIFY_CA" metric > "$APPMESH_VERIFY_EVIDENCE/metrics/cli.prom" 2> "$APPMESH_VERIFY_EVIDENCE/metrics/cli.err"; echo "exit=$?" > "$APPMESH_VERIFY_EVIDENCE/metrics/cli.exit"`. Exit is `0`, stdout contains `# TYPE appmesh_http_requests_total counter`, and stderr is empty.
- **Capture the baseline counter.** Run `curl -sS --cacert "$APPMESH_VERIFY_CA" -H "Authorization: Bearer $APPMESH_BEARER_TOKEN" -o "$APPMESH_VERIFY_EVIDENCE/metrics/before.prom" -w '%{http_code}\n' "$APPMESH_VERIFY_REST/appmesh/metrics" > "$APPMESH_VERIFY_EVIDENCE/metrics/before.status"`. Status is `200` and the file contains `appmesh_http_requests_total`.
- **Reject anonymous scrape.** Run `curl -sS --cacert "$APPMESH_VERIFY_CA" -D "$APPMESH_VERIFY_EVIDENCE/metrics/anon.headers" -o "$APPMESH_VERIFY_EVIDENCE/metrics/anon.json" -w '%{http_code}\n' "$APPMESH_VERIFY_REST/appmesh/metrics" > "$APPMESH_VERIFY_EVIDENCE/metrics/anon.status"`. Status is `401`.
- **Generate real API traffic.** Run `curl -sS --cacert "$APPMESH_VERIFY_CA" -H "Authorization: Bearer $APPMESH_BEARER_TOKEN" -o "$APPMESH_VERIFY_EVIDENCE/metrics/apps.json" -w '%{http_code}\n' "$APPMESH_VERIFY_REST/appmesh/apps" > "$APPMESH_VERIFY_EVIDENCE/metrics/apps.status"`. Status is `200`.
- **Capture the counter after traffic.** Run `curl -sS --cacert "$APPMESH_VERIFY_CA" -H "Authorization: Bearer $APPMESH_BEARER_TOKEN" -o "$APPMESH_VERIFY_EVIDENCE/metrics/after.prom" -w '%{http_code}\n' "$APPMESH_VERIFY_REST/appmesh/metrics" > "$APPMESH_VERIFY_EVIDENCE/metrics/after.status"`. Status is `200`.
- **Proof.** For the sample `appmesh_http_requests_total` with labels `route="/appmesh/apps"` and `status_code="200"`, the value in `after.prom` is greater than the value in `before.prom`. Compare the labeled sample with `python3 -c` and save the comparison output under `metrics/`.

## Gotchas

- Compare the specific labeled sample, not the sum of all HTTP requests; doctor checks and other traffic also change counters.
- `MetricsRequireAuth` is true by default; an anonymous scrape returning `401` is correct, not a broken instance.
- The `host` label is host-specific; match only the `route` and `status_code` labels.
- The automation bearer needs `config-view`, which it has; do not disable metrics authentication to make a scrape work.
- Never write the bearer token into an artifact.
