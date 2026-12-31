# Multi-tenancy and access control

App Mesh uses namespaces, roles, and role bindings to isolate tenants and authorize applications. This document defines the model, the decision rules, and the cluster behavior. See [Security](Security.md) for authentication and the general security model. See [CLI](../interfaces/CLI.md) for sign-in commands.

The model builds on the existing identity and cluster shape: one OpenID Connect issuer with immutable principal IDs, one daemon per node, and policy data replicated from a single writer and evaluated locally on each node. The default deployment uses no external policy service. The web UI adds a namespace selector and management views for namespaces and access bindings.

## Concepts

| Concept | Scope | Definition |
| --- | --- | --- |
| Namespace | Cluster | A tenant boundary. It owns applications. |
| Role | Cluster | A named set of rules. A rule has resource types and actions. |
| RoleBinding | Namespace or cluster | A grant or denial. It binds subjects to a role or an inline rule. |
| Subject | Cluster | A principal, a group, or a service principal. |
| Group | Cluster | A set of principal IDs. An administrator maintains the members. |
| App | Namespace | An application definition in one namespace. In this release, application names are globally unique across namespaces: creating the same name in another namespace returns a generic `409` (`application name is already in use`). The full identity is `namespace/name`. |

A namespace name is a DNS label. Use lower-case letters, digits, and hyphens. The first and last character must be a letter or a digit. The maximum length is 63 characters.

App Mesh has two built-in namespaces:

- `default` is the default namespace. An upgrade moves existing applications into it. A legacy request without a namespace uses it. Existing owner, share-bit, and administrator decisions stay unchanged when no binding exists. The system-application routing exception is described in [Upgrade notes](#upgrade-notes).
- `system` is a reserved built-in namespace for the platform applications (Agent, Workflow, and `dexuser`). The platform applications live in the `system` namespace. Normal application APIs do not list or modify them; an administrator with the required permissions can manage them. The API cannot create or delete built-in namespaces. The daemon places an application in `system` from its system flag, and a non-system application cannot register in `system`. Reads in `system` require `app-manage-all`; writes and deletes require `policy-set` or `namespace-set`.

The CLI uses the global `-n/--namespace` option. Without `-n`, the target is `default`. Each SDK client accepts a `namespace` option; without it, requests use `default`.

Delete a namespace only when it has no applications and no bindings. The daemon returns `409` when the namespace is not empty. `force=true` requires both `namespace-set` and `policy-set` and deletes the namespace with its applications and bindings. If the namespace metadata write fails, the daemon attempts to restore the removed application definitions and returns a neutral `500`.

## Actions and resource types

| Resource type | Action | Meaning |
| --- | --- | --- |
| `apps` | `view` | View an application definition, status, list, or health. |
| | `output` | Read stdout and stderr output. |
| | `subscribe` | Subscribe to output and events. |
| | `run` | Create a run instance from an application template. |
| | `task` | Send a task, a streaming task, or a task cleanup request. |
| | `control` | Enable, disable, start, stop, or write stdin. |
| | `edit` | Register, change, or replace a definition. |
| | `delete` | Delete an application. |

A workflow definition is an application. The `apps` actions cover it.

`apps` is the only resource type in this release. The engine denies a rule that names an unknown resource type; a future resource type uses the same engine and validation rules. Secret management is out of scope: the legacy `secret_env` mechanism is unchanged and there is no `secrets` resource type. Workflow controller lookups and wildcard subscriptions across all namespaces keep the previous compatibility behavior for the `default` namespace and for administrators in this release; full namespace-scoped workflow control is a later change.

The legacy `permission` share bits are deprecated. They apply only to applications in the `default` namespace. The legacy group bits were never enforced. `other=1` grants no action. `other=2` grants `view`, `output`, and `subscribe` — `run` is an execution, not a read, and is never implied by a read share bit; grant it explicitly (for the packaged task applications `py-exec`/`py-task`, use the built-in `task-runner` role: `appm auth grant --role task-runner --principal <principal>`). `other=3` grants all `apps` actions. `permission=0` grants all `apps` actions to all authenticated principals. The share-bit compatibility paths, including `permission=0` and ownerless applications, never authorize the anonymous principal `system:anonymous`: it acts only through its bound roles and explicit bindings. App Mesh ignores share bits for applications in other namespaces. Use a binding instead.

## Built-in roles

| Role | Rules |
| --- | --- |
| `namespace-admin` | All `apps` actions. It can manage allow bindings in its namespace. |
| `app-editor` | All `apps` actions. |
| `app-operator` | `apps`: `view`, `output`, `subscribe`, `run`, `task`, `control`. |
| `app-viewer` | `apps`: `view`, `output`, `subscribe`. |
| `task-runner` | `apps`: `view`, `output`, `subscribe`, `run`, `task`, restricted to the packaged task applications `py-exec` and `py-task`. The explicit, revocable replacement for the removed legacy "read share implies run" behavior: `appm auth grant --role task-runner --principal <principal>`. |

The built-in roles cannot be deleted. A binding can use a built-in role. An administrator can create a custom role with a set of `resources` and `actions`. The daemon validates the values against the actions table.

A role definition is cluster-wide. All nodes use the same definition for a role name. A binding selects the namespace and the subjects where the role applies.

## Decision order and deny rules

The Engine has one authorization entry point. REST, TCP, WSS, list filtering, and workflows use the same decision engine.

The engine applies these rules in order:

1. A principal that does not exist, is disabled, or is tombstoned gets `deny` with reason `principal_inactive`.
2. An internal capability gets only its declared narrow scope. It does not get a broad bypass.
3. An administrator bypass applies:
   - `app-manage-all` allows all `apps` actions.
   - `app-view-all` allows the read actions `view`, `output`, and `subscribe`.
   - This release does not write audit records for these bypasses.
4. A matching `deny` binding in the cluster scope or the resource namespace gives `deny` with reason `explicit_deny`.
5. Legacy global `app-reg` and direct-run permissions are compatibility allow candidates only after explicit deny evaluation, and only for a new resource in `default`.
6. The application owner gets all `apps` actions on that application with reason `owner`.
7. A matching `allow` binding gives `allow` with reason `explicit_allow`. The engine expands the principal groups and matches the role or inline rule against the resource type, action, and `resourceNames`.
8. The legacy share bits apply only to an application in the `default` namespace. They give `allow` with reason `legacy_share`.
9. All other checks give `deny` with reason `default_deny`.

These rules apply to all bindings:

- Multiple `allow` bindings combine. The subject gets the union of the actions.
- One matching `deny` binding rejects the request. A deny binding overrides an owner rule and every allow binding.
- Only a holder of `policy-set` can create a deny binding. A `namespace-admin` can create and delete allow bindings only in its namespace. A namespace-admin binding restricted by `resourceNames` grants application access only and cannot manage policy.
- Binding IDs are global across namespaces: one ID identifies one binding for the whole cluster.
- A binding matches a role name or an inline rule. It cannot use both.
- A binding rule supports all resources of a type or an exact `resourceNames` list. It does not accept regular expressions or path wildcards.
- A subject must exist and be active. A role must exist. The actions and resources must use valid values.
- The engine checks the principal and its groups when it compiles a policy snapshot. The compiled snapshot is cached by policy revision and generation and is rebuilt on every committed change, including a restored snapshot. It does not cache one decision across requests.
- A malformed runtime tenancy file is a fatal startup error: the daemon refuses to boot rather than running with a partial tenant policy. An invalid replicated snapshot is rejected before either policy section changes. Authorization decisions fail closed if no valid policy can be loaded.

The API returns `403` when the caller has no permission. The API returns `404` for an unknown resource. A list endpoint filters unreadable resources without an error. Resource names and definitions in another namespace are not returned. Because application names currently have a global uniqueness constraint, a create collision still reveals that the requested name is unavailable; the `409` response deliberately omits the conflicting namespace and resource details.

TCP/WSS subscriptions and output-follow SSE re-authorize every delivery against the concrete namespace, application name, owner, principal status, groups, and current bindings. Wildcard creation is not a standing allow: named denies and later policy changes filter existing connections, and an application-removal event uses the owner/share snapshot captured before deletion. `subscribe_events` on application update requires `apps:subscribe` in addition to `apps:edit`.

The effective permissions endpoint returns `allow`, `reason`, `revision`, and `effective_actions`. The revision increases on each policy change.

## Permissions and administration

| Permission | Purpose |
| --- | --- |
| `namespace-set` | Create and delete namespaces. List and get namespaces require `policy-view`. |
| `policy-view` | View namespace metadata, role definitions, bindings, and groups. Read the effective permission explanation (or your own subject). Export the policy. |
| `policy-set` | Manage roles, cross-namespace bindings, deny bindings, groups, and declarative policy apply. |
| `app-manage-all` | Existing administrator bypass for all `apps` actions. |
| `app-view-all` | Existing administrator bypass for `apps` actions `view`, `output`, and `subscribe`. |

The existing administrator roles and global RBAC permissions remain. A `namespace-admin` can manage allow bindings in its namespace. Only an administrator with `policy-set` can create a deny binding or a binding that applies across namespaces.

A namespace binding alone authorizes an application operation; the global route-level RBAC permissions are not a precondition for application routes. The packaged `appmesh-admin` role holds `namespace-set`, `policy-view`, and `policy-set`.

A token group or role claim does not grant an App Mesh permission. An administrator must map an identity-provider group to a local group. The first release maps groups with the Group API and a script. It does not convert token claims into authorization.

## REST examples

Use the canonical namespace paths for new clients. The legacy `/appmesh/apps/{name}` paths use the `default` namespace. To select another namespace on a legacy path, send `X-AppMesh-Namespace: <ns>`. You can also send `?namespace=<ns>`. If both are present, the header takes precedence and the values must match; a mismatch returns `400`.

```bash
# Create a namespace (requires namespace-set)
curl -H "Authorization: Bearer $TOKEN" -H "X-Nonce: $(openssl rand -hex 16)" -X POST \
  https://127.0.0.1:6060/appmesh/namespaces \
  -d '{"name":"team-a","description":"Team A"}'

# List applications in a namespace
curl -H "Authorization: Bearer $TOKEN" -H "X-Nonce: $(openssl rand -hex 16)" \
  https://127.0.0.1:6060/appmesh/namespaces/team-a/apps

# Use the legacy path with a namespace header
curl -H "Authorization: Bearer $TOKEN" -H "X-Nonce: $(openssl rand -hex 16)" \
  -H "X-AppMesh-Namespace: team-a" \
  https://127.0.0.1:6060/appmesh/apps

# Register an application in a namespace
curl -H "Authorization: Bearer $TOKEN" -H "X-Nonce: $(openssl rand -hex 16)" -X PUT \
  https://127.0.0.1:6060/appmesh/namespaces/team-a/apps/orders-api \
  -d '{"name":"orders-api","command":"/usr/local/bin/orders-api"}'

# Create an allow binding
curl -H "Authorization: Bearer $TOKEN" -H "X-Nonce: $(openssl rand -hex 16)" -X PUT \
  https://127.0.0.1:6060/appmesh/namespaces/team-a/bindings/b-team-a-operator \
  -d '{"id":"b-team-a-operator","namespace":"team-a","effect":"allow","role":"app-operator","subjects":[{"kind":"group","name":"team-a"}]}'

# Explain effective permissions
curl -H "Authorization: Bearer $TOKEN" -H "X-Nonce: $(openssl rand -hex 16)" \
  'https://127.0.0.1:6060/appmesh/namespaces/team-a/bindings/effective?subject=<principal-id>&resource=apps/orders-api'

# Export the policy and apply a policy document set
curl -H "Authorization: Bearer $TOKEN" -H "X-Nonce: $(openssl rand -hex 16)" \
  https://127.0.0.1:6060/appmesh/security/policy
curl -H "Authorization: Bearer $TOKEN" -H "X-Nonce: $(openssl rand -hex 16)" -X POST \
  https://127.0.0.1:6060/appmesh/security/policy/apply \
  -d '{"documents":[...],"dry_run":true}'
```

The other REST paths are:

- `GET /appmesh/namespaces`, `GET /appmesh/namespaces/{ns}`, `DELETE /appmesh/namespaces/{ns}`
- `GET /appmesh/namespaces/{ns}/apps`, `GET /appmesh/namespaces/{ns}/apps/{name}`, `PUT /appmesh/namespaces/{ns}/apps/{name}`, `DELETE /appmesh/namespaces/{ns}/apps/{name}`
- `GET /appmesh/namespaces/{ns}/roles`, `GET /appmesh/namespaces/{ns}/roles/{name}`, `PUT /appmesh/namespaces/{ns}/roles/{name}`, `DELETE /appmesh/namespaces/{ns}/roles/{name}`
- `GET /appmesh/namespaces/{ns}/bindings`, `GET /appmesh/namespaces/{ns}/bindings/{id}`, `PUT /appmesh/namespaces/{ns}/bindings/{id}`, `DELETE /appmesh/namespaces/{ns}/bindings/{id}`
- `GET /appmesh/security/groups`, `GET /appmesh/security/groups/{name}`, `PUT /appmesh/security/groups/{name}`, `DELETE /appmesh/security/groups/{name}`

## CLI examples

`-n/--namespace` selects the namespace. Without `-n`, the CLI uses `default`. The option is global and can appear before or after subcommands, with one compatibility exception for `add`/`reg`: before `add`, `-n` selects the namespace; after `add`, legacy `-n` adds an application dependency. Use `--namespace <NS>` after `add` to select its namespace unambiguously.

The long `--depends-on <APP_NAME>` option also adds dependencies and can be repeated. These forms preserve old scripts while making mixed namespace/dependency commands explicit:

```bash
appm -n team-a add -a orders-api -c run -n db
appm add --namespace team-a -a orders-api -c run --depends-on db
```

```bash
appm namespace ls
appm namespace create team-a
appm namespace describe team-a
appm namespace delete team-a

appm view -n team-a
appm view -n team-a -a orders-api
appm auth ls roles -n team-a
appm auth ls bindings -n team-a
appm auth get bindings b-team-a-operator -n team-a
appm auth get roles app-operator -n team-a

appm auth grant --role app-operator --group team-a -n team-a
appm auth bind --role app-viewer --principal <id> -n team-a
appm auth deny --action delete --resource apps --principal <id> -n team-a
appm auth can --action run --app orders-api -n team-a
appm auth effective --subject <id> -n team-a

appm group ls
appm group create team-a
appm group add-member team-a <id>
appm group remove-member team-a <id>

appm apply -f policy.yaml --dry-run
appm apply -f policy.yaml

appm add --namespace team-a -a orders-api -c /usr/local/bin/orders-api
appm add --namespace team-a -a orders-worker -c run -n orders-api
appm view -n team-a
appm run -n team-a -a orders-api
```

`appm apply` is idempotent. It supports `--dry-run` and a change summary. It accepts multi-document YAML, JSON, or the policy export wrapper object. If one document fails validation, App Mesh applies no document.

## SDK examples

Each SDK client accepts a `namespace` parameter. The default is `default`. The existing method signatures stay compatible.

```python
from appmesh import AppMeshClientWSS

client = AppMeshClientWSS(..., namespace="team-a")
apps = client.list_apps()
```

The Agent proxy forwards the bearer token, the path, and the `X-AppMesh-Namespace` header. The MCP server forwards the bearer token and the path; it does not forward namespace headers in this release. The target node makes the authorization decision locally.

## Declarative policy

Use multi-document YAML for GitOps workflows. The field names follow Kubernetes RBAC. The API version is `appmesh.io/v1`.

```yaml
apiVersion: appmesh.io/v1
kind: Namespace
metadata:
  name: team-a
---
apiVersion: appmesh.io/v1
kind: Role
metadata:
  name: deployer
rules:
  - resources: [apps]
    actions: [view, edit, run, control]
---
apiVersion: appmesh.io/v1
kind: Group
metadata:
  name: team-a
members:
  - oidc:example-principal
---
apiVersion: appmesh.io/v1
kind: RoleBinding
metadata:
  name: team-a-deployer
  namespace: team-a
roleRef:
  name: deployer
  effect: allow
subjects:
  - kind: group
    name: team-a
```

The apply endpoint accepts `Namespace`, `Role`, `Group`, and `RoleBinding` documents. Groups are committed before bindings in the same atomic revision. A group still referenced by a binding cannot be deleted.

The export endpoint returns a wrapper object with `revision` and `documents`, including Group definitions and members. The apply endpoint accepts the wrapper unchanged or the document list. `revision` is optimistic-concurrency metadata: it must match the single validation snapshot and is checked again at commit, with `409` on a stale revision. You can put the exported file in version control. An administrator or a CI service principal applies the file. That principal needs `policy-set`.

## Cluster replication and revocation delay

The owner node is the single writer for namespaces, roles, bindings, and groups. A follower rejects a write and points to the owner. The owner stores the tenancy policy in `work/config/tenancy.yaml` with an atomic, owner-only write; the file holds the namespaces, roles, bindings, groups, and a revision.

`AuthReplicator` sends authorization and tenancy in one versioned snapshot. Version 2 declares the `authorization+tenancy-atomic-v2` capability, `owner_revision`, and a SHA-256 `content_hash`; followers reject unsupported versions, missing capabilities, and hash/revision mismatches. Both sections are parsed before either live store changes. A write-ahead transaction journal covers process failure between the two cache replacements, and an Authorization persistence error rolls back Tenancy and fails the pull. Identical content is a no-op. Different content at an equal or older revision is a conflict, never a silent local `revision+1`. After a snapshot commits, the compiled policy cache is invalid. The follower caches the synced tenancy policy in `work/config/replica-tenancy.yaml`.

A replication follower performs its first pull before restoring applications. Until that pull succeeds, custom-namespace workloads stay quarantined; built-in `default` and `system` workloads are unaffected. Each replicated commit removes local applications whose namespace disappeared or whose namespace UID changed after delete/recreate. This covers online deletion, restart, and same-name recreation.

Each node makes its own authorization decision. It does not call the owner for each request. A forwarded request keeps the namespace header and is checked on the target node with the caller bearer.

On a healthy cluster with a reachable owner and valid replication credentials, a revocation reaches a follower after at most one successful replication interval. The default interval is 30 seconds. A login that presents an unknown principal requests an immediate pull. Failed pulls retry and are logged; the interval is not a delivery guarantee during an owner, network, Vault, validation, or persistence outage. Established TCP/WSS/SSE delivery is nevertheless re-authorized on every event using the latest local policy. Writes to namespaces, roles, bindings, and groups on a follower are rejected and point to the owner.

For a manual cluster, copy both `authorization.yaml` and `tenancy.yaml` from the same owner state with the existing synchronization procedure. The built-in `default` and `system` namespaces need no file. The packaged compose cluster configures replication, so both policies converge without file copies.

A namespace deletion removes applications on the node that serves the request only. In a manual cluster, delete the applications on each follower or use replication. A follower quarantines an application whose namespace no longer exists the next time it loads the application. System applications stay node-local in the `system` namespace.

## Isolation boundary

Namespace access control is a logical boundary. It does not isolate processes at the operating-system level.

Physical isolation comes from the principal `execution_user` (UID and GID on Linux and macOS) and the Landlock sandbox. Processes that run as the same execution user are not isolated from each other. They can read the same files and memory. When tenants do not trust each other, give them different `execution_user` values or separate nodes. The sandbox does not change this trust boundary.

A running process is not stopped when the operator removes a binding. The change applies to the next authorization check or start.
