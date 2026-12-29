# REST authentication and access control

REST access control lets a client discover the authentication configuration without a token, rejects protected routes without a valid bearer, and allows an authenticated maintenance client to read the application list.

## Sub-features

- `auth-config-public` returns the public OIDC discovery data and first-admin enrollment state.
- `api-requires-bearer` rejects protected routes with missing or malformed bearer credentials.
- `api-allows-maintenance-bearer` returns the application list for a valid maintenance bearer.
- `tls-verified` accepts the run's CA certificate without disabling verification.

## How to get to it (user POV)

- Request `GET /appmesh/auth/config` from the agent HTTPS entry without credentials.
- Request `GET /appmesh/apps` without credentials or with an invalid bearer.
- Request `GET /appmesh/apps` with a valid `Authorization: Bearer` header.

## Driving it with control-appmesh

Preconditions:

- The run is launched, the environment is loaded, and `control-appmesh doctor --run-id run1` passes.
- `APPMESH_BEARER_TOKEN` holds the minted automation bearer.
- Evidence directory exists: `mkdir -p "$APPMESH_VERIFY_EVIDENCE/rest-auth"`.

- **Read public auth configuration.** Run `curl -sS --cacert "$APPMESH_VERIFY_CA" -D "$APPMESH_VERIFY_EVIDENCE/rest-auth/auth-config.headers" -o "$APPMESH_VERIFY_EVIDENCE/rest-auth/auth-config.json" -w '%{http_code}\n' "$APPMESH_VERIFY_REST/appmesh/auth/config" > "$APPMESH_VERIFY_EVIDENCE/rest-auth/auth-config.status"`. Status is `200`, `issuer` equals `$APPMESH_VERIFY_ISSUER`, `audience` is `appmesh-api`, `flows` includes `device_code`, and `first_admin_enrollment.available` is `true` on a fresh run.
- **Reject unauthenticated application read.** Run `curl -sS --cacert "$APPMESH_VERIFY_CA" -D "$APPMESH_VERIFY_EVIDENCE/rest-auth/apps-noauth.headers" -o "$APPMESH_VERIFY_EVIDENCE/rest-auth/apps-noauth.json" -w '%{http_code}\n' "$APPMESH_VERIFY_REST/appmesh/apps" > "$APPMESH_VERIFY_EVIDENCE/rest-auth/apps-noauth.status"`. Status is `401` and the body is not an application list.
- **Reject malformed bearer.** Run `curl -sS --cacert "$APPMESH_VERIFY_CA" -H "Authorization: Bearer not-a-valid-token" -D "$APPMESH_VERIFY_EVIDENCE/rest-auth/apps-badbearer.headers" -o "$APPMESH_VERIFY_EVIDENCE/rest-auth/apps-badbearer.json" -w '%{http_code}\n' "$APPMESH_VERIFY_REST/appmesh/apps" > "$APPMESH_VERIFY_EVIDENCE/rest-auth/apps-badbearer.status"`. Status is `401` and the body is not an application list.
- **Allow authenticated application read.** Run `curl -sS --cacert "$APPMESH_VERIFY_CA" -H "Authorization: Bearer $APPMESH_BEARER_TOKEN" -D "$APPMESH_VERIFY_EVIDENCE/rest-auth/apps-auth.headers" -o "$APPMESH_VERIFY_EVIDENCE/rest-auth/apps-auth.json" -w '%{http_code}\n' "$APPMESH_VERIFY_REST/appmesh/apps" > "$APPMESH_VERIFY_EVIDENCE/rest-auth/apps-auth.status"`. Status is `200` and the JSON list contains an object with `name: "ping"`.
- **Proof.** Compare status files `401`, `401`, `200` and the response bodies; headers prove the response came over TLS verified with the run's CA. The request headers are never saved, so the bearer does not land in artifacts.

## Gotchas

- Use the agent HTTPS entry `$APPMESH_VERIFY_REST` (port 7060). The daemon's direct listener on port 7063 rejects bearer-only requests without `X-Nonce` with `401 request nonce required`.
- `first_admin_enrollment.available` is true on a fresh disposable run because no interactive `appm logon` has enrolled the first administrator. The automation bearer is intentionally not the first administrator and cannot enroll it.
- The automation bearer maps to `appmesh-maintenance`; it can read apps and configuration but cannot register applications.
- Always pass `--cacert "$APPMESH_VERIFY_CA"`; do not use `-k` as proof.
- Never write `APPMESH_BEARER_TOKEN` or the `Authorization` header value into an artifact.
