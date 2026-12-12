# ADR 0015: Require principal-set for the Dex administration UI

- Status: Accepted
- Date: 2026-12-12
- Related: ADR 0009 (authentication service)

## Context

`dexuser` is the packaged Dex administration UI. Its cookie-or-bearer gate verified only the issuer, audience and expiry of a token. Any account of the deployment could exchange its access token for an administration session and read or change Dex clients, users and sessions. The web UI hid the Users menu without `principal-set`, but the server did not enforce it. The Security guide recorded this as an accepted risk that relied on the loopback binding.

The Engine already reports the caller's effective permissions at `GET /appmesh/principals/self/permissions`. The server can make the same decision as every other `principal-set` route.

## Decision

1. `POST /dexuser/session` and every bearer used directly at `/admin` or `DELETE /session` must hold the Engine permission `principal-set`.
2. `dexuser` asks the local Engine over TLS (`APP_MESH_DEXUSER_ENGINE_URL`, default `https://127.0.0.1:6063`) with the caller's bearer.
3. The check fails closed. A missing permission is 403. An unset URL, a transport error, a 5xx or an unreadable response is 503. A verified token proves identity, not authority.
4. A verified token whose signed `azp` equals the packaged automation client (`APP_MESH_DEXUSER_AUTOMATION_CLIENT`, default `appmesh-automation`) is admitted without the Engine call. The daemon's own `add-user` and `delete-user` scripts use that client, and the `appmesh-maintenance` role intentionally has no `principal-set`. An explicitly empty value disables the exemption.
5. Session cookies are not checked per request. A session is minted only after the check and lives until its TTL.
6. The launchers pass the authentication stack's root CA, so the Engine TLS is verified with the same CA that signs it.

## Consequences

- A read-only account cannot obtain an administration session, even when it can reach the loopback UI.
- The administration UI depends on the local Engine listener. A custom `REST.WebSocketPort` requires `APP_MESH_DEXUSER_ENGINE_URL`.
- A session that was minted while the permission was present survives a later revocation until its TTL, like any session.
- The loopback binding is still required, but it is no longer the only control. This supersedes the accepted-risk wording in `docs/source/security/Security.md`.
