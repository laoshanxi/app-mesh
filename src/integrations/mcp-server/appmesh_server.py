"""
App Mesh MCP Server
===================

Exposes App Mesh daemon operations as MCP tools over **Streamable HTTP** in
**stateless mode** (no session state; `server/discover` capability probing and
cache hints are emitted per the 2026-07-28 spec), so MCP clients (Claude, etc.)
can manage applications remotely.

Authentication is delegated to the configured authentication service. This process is an
OAuth resource server. It validates the access token and forwards the same token
to the daemon, so it never receives a password and never issues another token.

Progressive discovery: instead of one tool per daemon operation, the server
exposes five domain-dispatch tools (``manage_app``, ``run_task``,
``transfer_file``, ``manage_security``, ``manage_host``) selected by an
``action`` enum, so default sessions do not pay the token cost of the whole
tool surface. File downloads are returned as MCP resource links; clients read
them back through the ``appmesh://files/...`` resource, which streams the bytes
from the daemon.

Designed to run **as an App Mesh App** (see ``appmesh_mcp_app.yaml``) so it can be
enabled / disabled / removed at any time, independently of the daemon.

Transport: Streamable HTTP, stateless. Run with::

    APPMESH_MCP_PORT=6070 python3 appmesh_server.py

Environment:
    APPMESH_URL        App Mesh REST base URL the server talks to (default https://127.0.0.1:6060)
    APPMESH_CA         CA file/dir for verifying the daemon (optional)
    APPMESH_SSL_VERIFY set "false" to disable daemon TLS verification (dev only)
    APPMESH_MCP_HOST   bind host (default 0.0.0.0)
    APPMESH_MCP_PORT   bind port (default 6070)
    APPMESH_MCP_PUBLIC_URL  public base URL used in OAuth metadata (default https://<host>:<port>)
    APPMESH_MCP_TLS_CERT / APPMESH_MCP_TLS_KEY  enable HTTPS for the MCP endpoint
    APPMESH_MCP_CACHE_TTL   client-side cache TTL in seconds: server-level hints on
                            tools/list, server/discover and resource results, plus
                            per-call hints on read-only list tool results
                            (default 60, 0 disables hints)
    APPMESH_DAEMON_PUBLIC_URL  daemon URL advertised to clients by transfer_file
                               (default APPMESH_URL)
    APPMESH_AUTH_ISSUER      canonical issuer embedded in tokens (required)
    APPMESH_AUTH_ACCESS_URL  network route to the authentication service (required)
    APPMESH_AUTH_CA_PATH     CA file/dir for independent TLS verification (optional)
    APPMESH_AUTH_TLS_VERIFY  set "false" to disable TLS verification (development only)
    APPMESH_AUTH_AUDIENCE    App Mesh resource audience (default appmesh-api)
"""

# pylint: disable=line-too-long,broad-exception-caught,too-many-arguments,too-many-locals,too-many-branches,too-many-return-statements,protected-access

import functools
import json
import logging
import os
import re
import tempfile
from pathlib import Path
from typing import Literal, Optional, Union
from urllib.parse import quote, unquote

from fastmcp import FastMCP
from fastmcp.dependencies import CurrentAccessToken
from fastmcp.exceptions import ToolError
from fastmcp.resources import ResourceResult, ResourceSecurity
from fastmcp.server.auth import AccessToken
from fastmcp.server.dependencies import get_http_headers
from fastmcp.server.middleware import Middleware
from fastmcp.tools import ToolResult
from mcp.types import ResourceLink

from appmesh import App, AppMeshAuthError, AppMeshClient, AppMeshRequestError

from auth import absolute_base_url, appmesh_url, make_appmesh_client, make_auth_provider, resolve_tls_path

logging.basicConfig(level=logging.INFO, format="%(asctime)s - %(name)s - %(levelname)s - %(message)s")
logger = logging.getLogger("AppMesh-MCP")

_INSTRUCTIONS = """\
App Mesh daemon control plane. Drive it through five dispatch tools; pass the
operation name in the `action` argument and only the arguments that action
documents:

- manage_app: list_apps, get_app, add_app, delete_app, enable_app,
  disable_app, check_app_health, get_app_output, run_app_sync, run_app_async.
  App arguments: app_name, app (definition dict), command, max_time,
  stdout_position, stdout_index, max_size, process_uuid, timeout.
- run_task: send (data payload string, timeout), cancel.
- transfer_file: download (returns an MCP resource link; read it back via the
  resources interface to stream the bytes) and upload_url (returns the daemon's
  signed one-time upload ticket for an out-of-band POST of the raw bytes).
  File arguments: remote_file (absolute path inside the daemon file jail),
  overwrite, target_host.
- manage_security: get_current_principal, list_principals, update_principal,
  delete_principal, list_permissions, get_effective_permissions, list_roles,
  update_role, delete_role.
- manage_host: get_host_resources, get_metrics, get_config, set_config,
  set_log_level, list_labels, update_label, delete_label.

Most tools accept target_host (the node's full hostname) to forward the call to
that node; omit it for the local node. All results are structuredContent.
"""


# --------------------------------------------------------------------------- #
# Server + OAuth wiring
# --------------------------------------------------------------------------- #
def _public_url() -> str:
    explicit = os.environ.get("APPMESH_MCP_PUBLIC_URL")
    if explicit:
        return explicit.rstrip("/")
    host = os.environ.get("APPMESH_MCP_HOST", "0.0.0.0")
    if host == "0.0.0.0":
        host = "127.0.0.1"
    port = os.environ.get("APPMESH_MCP_PORT", "6070")
    scheme = "https" if os.environ.get("APPMESH_MCP_TLS_CERT") else "http"
    return f"{scheme}://{host}:{port}"


def _cache_ttl() -> int:
    """Client-side cache TTL (seconds) for tools/list and server/discover hints."""
    raw = os.environ.get("APPMESH_MCP_CACHE_TTL", "60")
    try:
        return max(0, int(raw))
    except ValueError as exc:
        raise RuntimeError("APPMESH_MCP_CACHE_TTL must be an integer number of seconds") from exc


_INTERNAL_URL_RE = re.compile(r"\s+for url:\s+\S+?(?=: |\s|$)")
_CONN_POOL_RE = re.compile(r"HTTPS?ConnectionPool\([^)]*\):\s*")


def _sanitize_error(exc: Exception) -> str:
    return _CONN_POOL_RE.sub("", _INTERNAL_URL_RE.sub("", str(exc)))


def _cache_kwargs() -> dict:
    """Server-level cache hints (ttlMs/cacheScope) per the 2026-07-28 spec.

    The SDK applies them to the cacheable wire methods (tools/list, the
    resource list/read methods, and server/discover); tokens are caller-bound,
    so the scope is always private. File resource reads override the TTL with 0.
    """
    ttl = _cache_ttl()
    return {"cache_ttl": ttl, "cache_scope": "private"} if ttl else {}


auth_provider = make_auth_provider(base_url=_public_url())
mcp = FastMCP("AppMesh", auth=auth_provider, instructions=_INSTRUCTIONS, **_cache_kwargs())


# --------------------------------------------------------------------------- #
# Per-`tools/call` cache hints
# --------------------------------------------------------------------------- #
# The 2026-07-28 caching model (SEP-2549) covers only server/discover, the
# list methods and resources/read; `CallToolResult` is not a `CacheableResult`
# in mcp 2.4, so tool results cannot carry first-class ttlMs/cacheScope
# fields. Until the spec/SDK grows that, the server stamps the convention used
# in the ecosystem: `_meta["io.modelcontextprotocol/cache"]` with
# {"ttlMs", "cacheScope"} on the read-only list actions below. Clients that do
# not understand the key ignore it; hint-aware clients can cache the result
# for the advertised TTL.
CACHE_HINT_META_KEY = "io.modelcontextprotocol/cache"

# Read-only list actions whose complete results may carry a cache hint.
# Mutations, run/output actions and file transfers never get one.
_CACHEABLE_LIST_ACTIONS = {
    "manage_app": {"list_apps"},
    "manage_security": {"list_principals", "list_roles", "list_permissions"},
    "manage_host": {"list_labels"},
}


def _tool_cache_hint(tool_name: str, arguments: Optional[dict]) -> Optional[dict]:
    """Cache-hint value for a `tools/call` result, or None when the result
    must not carry one."""
    ttl = _cache_ttl()
    if not ttl:
        return None
    actions = _CACHEABLE_LIST_ACTIONS.get(tool_name)
    if actions is None or (arguments or {}).get("action") not in actions:
        return None
    # Results are caller-bound (the bearer token selects the visible set), so
    # the scope is always private.
    return {"ttlMs": ttl * 1000, "cacheScope": "private"}


class _CacheHintMiddleware(Middleware):
    """Stamps the per-call cache hint on complete, successful list results."""

    async def on_call_tool(self, context, call_next):
        result = await call_next(context)
        hint = _tool_cache_hint(context.message.name, context.message.arguments)
        # Plain ToolResults only: raw/proxied results and multi-round-trip legs
        # (InputRequiredToolResult) are ToolResult subclasses and stay
        # untouched, as do error results.
        if hint is None or result.is_error or type(result) is not ToolResult:
            return result
        meta = dict(result.meta or {})
        meta.setdefault(CACHE_HINT_META_KEY, hint)
        result.meta = meta
        return result


mcp.add_middleware(_CacheHintMiddleware())


# Convert expected SDK/validation errors into ToolError inside the tool so
# FastMCP returns clean client errors without logging full tracebacks.
def _tool(*args, **kwargs):
    def decorator(fn):
        @functools.wraps(fn)
        def wrapped(*f_args, **f_kwargs):
            try:
                return fn(*f_args, **f_kwargs)
            except (AppMeshAuthError, AppMeshRequestError, ValueError) as exc:
                raise ToolError(_sanitize_error(exc)) from exc
        return mcp.tool(*args, **kwargs)(wrapped)
    return decorator


def _target_host(explicit: str = "") -> Optional[str]:
    """Resolve the forward target: the tool argument wins over the request's X-Target-Host header."""
    raw = explicit or (get_http_headers() or {}).get("x-target-host") or ""
    if not raw:
        return None
    if any(ch in raw for ch in ("\x00", "\r", "\n")):
        raise ValueError("target host must not contain NUL, CR, or LF characters")
    host = raw.strip()
    return host or None


def _client(token: AccessToken, target_host: str = "") -> AppMeshClient:
    """Build an App Mesh client bound to the caller's access token."""
    client = make_appmesh_client(bearer_token=token.token)
    host = _target_host(target_host)
    if host:
        client.forward_to = host
    return client


_TARGET_HOST_DOC = ("Pass 'target_host' with the node's full hostname (the compose hostname, e.g. "
                    "'appmesh_slave1') to forward this call to that node via X-Target-Host; "
                    "omit it for the local node.")


# --------------------------------------------------------------------------- #
# Application management
# --------------------------------------------------------------------------- #
@_tool(description="Manage App Mesh applications via 'action': "
                      "list_apps; get_app (app_name); add_app (app definition dict); "
                      "delete_app / enable_app / disable_app / check_app_health (app_name); "
                      "get_app_output (app_name, stdout_position, stdout_index, max_size, process_uuid, timeout) "
                      "reads incremental stdout/stderr and returns output text, next cursor, and exit_code when finished; "
                      "run_app_sync (command shell string or app dict, max_time) blocks until completion and returns "
                      "exit_code and stdout; run_app_async (command or app) returns app_name and process_uuid to poll "
                      "with get_app_output. Empty values are omitted from application data. " + _TARGET_HOST_DOC)
def manage_app(
    action: Literal[
        "list_apps", "get_app", "add_app", "delete_app", "enable_app", "disable_app",
        "check_app_health", "get_app_output", "run_app_sync", "run_app_async",
    ],
    app_name: str = "",
    app: Optional[dict] = None,
    command: Optional[str] = None,
    max_time: int = 0,
    stdout_position: int = 0,
    stdout_index: int = 0,
    max_size: int = 10240,
    process_uuid: str = "",
    timeout: int = 0,
    target_host: str = "",
    token: AccessToken = CurrentAccessToken(),
) -> dict:
    client = _client(token, target_host)
    if action == "list_apps":
        return {"apps": [a.to_dict() for a in client.list_apps()]}
    if action == "get_app":
        return client.get_app(app_name).to_dict()
    if action == "add_app":
        if not app:
            raise ValueError("add_app requires 'app'")
        return client.register_app(App(app)).to_dict()
    if action == "delete_app":
        if not client.delete_app(app_name):
            raise ToolError(f"HTTP 404: Application '{app_name}' not found")
        return {"success": True}
    if action == "enable_app":
        client.enable_app(app_name)
        return {"success": True}
    if action == "disable_app":
        client.disable_app(app_name)
        return {"success": True}
    if action == "check_app_health":
        return {"healthy": client.check_app_health(app_name)}
    if action == "get_app_output":
        out = client.get_app_output(app_name, stdout_position, stdout_index, max_size, process_uuid, timeout)
        if out.status_code >= 400:
            detail = (out.output or "").strip()[:300]
            raise ToolError(f"HTTP {int(out.status_code)}: {detail}" if detail else f"HTTP {int(out.status_code)}")
        return {"status_code": out.status_code, "output": out.output,
                "output_position": out.output_position, "exit_code": out.exit_code}
    if action in ("run_app_sync", "run_app_async"):
        if not command and not app:
            raise ValueError("provide either 'command' or 'app'")
        if action == "run_app_sync":
            target = command if command else App(app)
            kwargs = {"max_time": max_time} if max_time else {}
            exit_code, output = client.run_app(target, **kwargs)
            return {"exit_code": exit_code, "output": output}
        definition = App({"command": command, "shell": True}) if command else App(app)
        run = client.run_app_nowait(definition)
        return {"app_name": run.app_name, "process_uuid": run.process_uuid}
    raise ValueError(f"unknown action: {action}")


# --------------------------------------------------------------------------- #
# Tasks (long-running app messaging)
# --------------------------------------------------------------------------- #
def _task_result(result: str):
    """A task result that is JSON is returned as an object, so every app reply
    rides the same structuredContent contract; anything else stays a string."""
    try:
        return json.loads(result)
    except ValueError:
        return result


@_tool(description="Exchange task messages with a long-running application via 'action': "
                      "send (app_name, data payload string, timeout) delivers the payload and returns the app's "
                      "response in 'result' — a JSON response is returned as an object, anything else as the raw "
                      "string; cancel (app_name) cancels the in-flight task. "
                      "For the llm-agent App the payload is JSON: "
                      '{"action":"session_send","session_id":"...","input":"..."} asks one turn and continues the '
                      "conversation when session_id is reused; "
                      '{"action":"session_close","session_id":"..."} deletes the session; its reply has the form '
                      "{status:ok,data:{answer,iterations,turn_tokens}} or {status:error,code,message}. "
                      + _TARGET_HOST_DOC)
def run_task(
    action: Literal["send", "cancel"],
    app_name: str,
    data: str = "",
    timeout: int = 300,
    target_host: str = "",
    token: AccessToken = CurrentAccessToken(),
) -> dict:
    client = _client(token, target_host)
    if action == "send":
        return {"result": _task_result(client.run_task(app_name, data, timeout))}
    if action == "cancel":
        if not client.cancel_task(app_name):
            return {"success": False, "message": "No pending task to cancel"}
        return {"success": True}
    raise ValueError(f"unknown action: {action}")


# --------------------------------------------------------------------------- #
# Files: downloads come back as MCP resource links read through the
# appmesh://files/... resource below (bytes stream daemon -> MCP server ->
# client through the resources interface, never into the LLM context).
# --------------------------------------------------------------------------- #
def _daemon_public_url() -> str:
    """Daemon URL the CLIENT should hit (may differ from the server-side APPMESH_URL)."""
    raw = os.environ.get("APPMESH_DAEMON_PUBLIC_URL")
    if raw:
        return absolute_base_url(raw, "APPMESH_DAEMON_PUBLIC_URL")
    return appmesh_url()


def _validate_path(value: str, name: str, *, allow_empty: bool = False) -> str:
    if not allow_empty and not value:
        raise ValueError(f"{name} must not be empty")
    if any(ch in value for ch in ("\x00", "\r", "\n")):
        raise ValueError(f"{name} must not contain NUL, CR, or LF characters")
    return value


_FILE_PATH_NOTE = ("Pass an absolute path inside the daemon file jail, for example "
                   "/opt/appmesh/work/share/example.txt. A relative path such as share/example.txt is "
                   "not accepted (HTTP 403): the daemon requires an absolute path under its exchange "
                   "roots /opt/appmesh/work/share or /opt/appmesh/work/workspaces (or under a configured "
                   "FileAllowedBaseDir).")


def _file_resource_uri(remote_file: str, target_host: str = "") -> str:
    """Resource URI a client reads back through resources/read to stream the file."""
    uri = "appmesh://files/" + quote(remote_file, safe="/")
    host = _target_host(target_host)
    if host:
        uri += "?target_host=" + quote(host, safe="")
    return uri


@_tool(description="Transfer files between the client and the App Mesh daemon via 'action': "
                      "download (remote_file) returns an MCP resource link — read it back through the client's "
                      "resources interface to stream the file bytes (any size, never entering the LLM context); "
                      "upload_url (remote_file, overwrite) returns the daemon's signed one-time upload ticket — "
                      "POST the raw file bytes to upload_url with exactly the returned headers; the "
                      "X-File-Upload-Ticket header replaces any Authorization header, works once, and expires at "
                      "expires_at (a failed upload burns it — call upload_url again to retry). " +
                      _FILE_PATH_NOTE + " " + _TARGET_HOST_DOC,
     annotations={"readOnlyHint": False, "idempotentHint": False, "openWorldHint": False},
     output_schema={
         "type": "object",
         "properties": {
             "resource_uri": {"type": "string", "description": "MCP resource URI to read the download from"},
             "remote_file": {"type": "string"},
             "upload_url": {"type": "string"},
             "method": {"type": "string"},
             "headers": {"type": "object"},
             "note": {"type": "string"},
             "expires_at": {"type": "integer", "description": "Upload ticket expiry as epoch seconds"},
         },
         "required": ["remote_file"],
     })
def transfer_file(
    action: Literal["download", "upload_url"],
    remote_file: str,
    overwrite: bool = False,
    target_host: str = "",
    token: AccessToken = CurrentAccessToken(),
) -> Union[dict, ToolResult]:
    _validate_path(remote_file, "remote_file")
    if action == "download":
        uri = _file_resource_uri(remote_file, target_host)
        name = os.path.basename(remote_file.rstrip("/")) or "download.bin"
        return ToolResult(
            content=[ResourceLink(
                uri=uri,
                name=name,
                mime_type="application/octet-stream",                description="Read this resource to stream the file from the App Mesh daemon.",
            )],
            structured_content={"resource_uri": uri, "remote_file": remote_file},
        )
    if action == "upload_url":
        client = _client(token, target_host)
        # No public SDK method covers this route yet; the shared request helper
        # keeps TLS, bearer forwarding and X-Target-Host behavior identical.
        resp = client._request_http(
            AppMeshClient._Method.POST,
            path="/appmesh/files/upload-url",
            body={"file_path": remote_file, "overwrite": overwrite},
        )
        ticket = resp.json()
        upload_path = ticket.get("upload_url") if isinstance(ticket, dict) else None
        headers = ticket.get("headers") if isinstance(ticket, dict) else None
        if not isinstance(upload_path, str) or not upload_path.startswith("/") or "\n" in upload_path:
            raise ValueError("daemon returned an invalid upload_url")
        if not isinstance(headers, dict) or "X-File-Upload-Ticket" not in headers:
            raise ValueError("daemon returned an invalid upload ticket")
        headers = {str(k): str(v) for k, v in headers.items()}
        host = _target_host(target_host)
        if host:
            # The ticket is node-local: the upload must reach the same node
            # that issued it, so the redeem hop forwards identically.
            headers["X-Target-Host"] = host
        result = {
            "upload_url": _daemon_public_url() + upload_path,
            "method": "POST",
            "headers": headers,
            "remote_file": remote_file,
            "note": "POST the raw file bytes to upload_url with exactly the returned headers (multipart/form-data "
                    "is refused). The X-File-Upload-Ticket header replaces any Authorization header, is "
                    "single-use, and expires at expires_at — a failed upload burns it, call upload_url again to "
                    "retry. Verify TLS against the daemon CA. " + _FILE_PATH_NOTE,
        }
        if isinstance(ticket.get("expires_at"), int):
            result["expires_at"] = ticket["expires_at"]
        return result
    raise ValueError(f"unknown action: {action}")


@mcp.resource(
    "appmesh://files/{path*}{?target_host}",
    name="daemon_file",
    description="Read a file from the App Mesh daemon file jail; bytes stream daemon -> MCP server -> client.",
    mime_type="application/octet-stream",
    annotations={"readOnlyHint": True},
    # The path parameter is an absolute path inside the daemon's file jail by
    # design; the daemon enforces the jail, so exempt it from the generic
    # absolute-path screening. Control characters are rejected in _validate_path.
    security=ResourceSecurity(exempt_params={"path"}),
)
def read_daemon_file(
    path: str,
    target_host: str = "",
    token: AccessToken = CurrentAccessToken(),
) -> ResourceResult:
    remote_file = _validate_path(unquote(path), "path")
    try:
        client = _client(token, target_host)
        # The SDK downloads to a local path; stage in a temp dir and re-read so
        # the wire result is a plain bytes payload.
        with tempfile.TemporaryDirectory(prefix="appmesh-mcp-") as tmp_dir:
            staged = Path(tmp_dir) / "payload"
            client.download_file(remote_file, str(staged))
            data = staged.read_bytes()
    except (AppMeshAuthError, AppMeshRequestError, ValueError) as exc:
        raise ValueError(_sanitize_error(exc)) from exc
    # Files are mutable: never let the server-level cache hint pin a stale read.
    return ResourceResult(data, ttl_ms=0)


# --------------------------------------------------------------------------- #
# Principals / RBAC
# --------------------------------------------------------------------------- #
@_tool(description="Manage App Mesh authorization (RBAC) via 'action': "
                      "get_current_principal (current principal and its App Mesh authorization overlay); "
                      "list_principals (App Mesh authorization principals — not identity-provider users); "
                      "update_principal (principal_id, principal_data: roles, status, execution mapping); "
                      "delete_principal (principal_id — never deletes an identity-provider user); "
                      "list_permissions; get_effective_permissions (of the current principal); "
                      "list_roles; update_role (role_name, permission_set); delete_role (role_name).")
def manage_security(
    action: Literal[
        "get_current_principal", "list_principals", "update_principal", "delete_principal",
        "list_permissions", "get_effective_permissions", "list_roles", "update_role", "delete_role",
    ],
    principal_id: str = "",
    principal_data: Optional[dict] = None,
    role_name: str = "",
    permission_set: Optional[list[str]] = None,
    token: AccessToken = CurrentAccessToken(),
) -> dict:
    client = _client(token)
    if action == "get_current_principal":
        return client.get_current_principal()
    if action == "list_principals":
        return client.list_principals()
    if action == "update_principal":
        if principal_data is None:
            raise ValueError("update_principal requires 'principal_data'")
        client.update_principal(principal_id, principal_data)
        return {"success": True}
    if action == "delete_principal":
        client.delete_principal(principal_id)
        return {"success": True}
    if action == "list_permissions":
        return {"permissions": client.list_permissions()}
    if action == "get_effective_permissions":
        return {"permissions": client.get_effective_permissions()}
    if action == "list_roles":
        return client.list_roles()
    if action == "update_role":
        if permission_set is None:
            raise ValueError("update_role requires 'permission_set'")
        client.update_role(role_name, permission_set)
        return {"success": True}
    if action == "delete_role":
        client.delete_role(role_name)
        return {"success": True}
    raise ValueError(f"unknown action: {action}")


# --------------------------------------------------------------------------- #
# Host / configuration / labels
# --------------------------------------------------------------------------- #
@_tool(description="Manage the App Mesh host and daemon via 'action': "
                      "get_host_resources (CPU, memory, disk, network usage); get_metrics (Prometheus text); "
                      "get_config; set_config (config partial dict, returns the effective config); "
                      "set_log_level (level: DEBUG, INFO, WARN, ERROR); "
                      "list_labels; update_label (label_name, label_value); delete_label (label_name).")
def manage_host(
    action: Literal[
        "get_host_resources", "get_metrics", "get_config", "set_config", "set_log_level",
        "list_labels", "update_label", "delete_label",
    ],
    config: Optional[dict] = None,
    level: str = "",
    label_name: str = "",
    label_value: str = "",
    token: AccessToken = CurrentAccessToken(),
) -> dict:
    client = _client(token)
    if action == "get_host_resources":
        return client.get_host_resources()
    if action == "get_metrics":
        return {"metrics": client.get_metrics()}
    if action == "get_config":
        return client.get_config()
    if action == "set_config":
        if config is None:
            raise ValueError("set_config requires 'config'")
        return client.set_config(config)
    if action == "set_log_level":
        return {"level": client.set_log_level(level)}
    if action == "list_labels":
        return client.list_labels()
    if action == "update_label":
        client.update_label(label_name, label_value)
        return {"success": True}
    if action == "delete_label":
        client.delete_label(label_name)
        return {"success": True}
    raise ValueError(f"unknown action: {action}")


# --------------------------------------------------------------------------- #
# Entrypoint
# --------------------------------------------------------------------------- #
if __name__ == "__main__":
    bind_host = os.environ.get("APPMESH_MCP_HOST", "0.0.0.0")
    bind_port = int(os.environ.get("APPMESH_MCP_PORT", "6070"))

    # Stateless Streamable HTTP: no session state is kept between requests, and
    # each request gets a plain JSON response, per the 2026-07-28 spec.
    run_kwargs = {"transport": "http", "host": bind_host, "port": bind_port,
                  "stateless_http": True, "json_response": True}

    # Optional TLS for the MCP endpoint (recommended for remote clients).
    cert = resolve_tls_path("APPMESH_MCP_TLS_CERT")
    key = resolve_tls_path("APPMESH_MCP_TLS_KEY")
    if cert and key:
        run_kwargs["uvicorn_config"] = {"ssl_certfile": cert, "ssl_keyfile": key}

    logger.info("Starting App Mesh MCP Server (stateless Streamable HTTP) on %s:%s", bind_host, bind_port)
    mcp.run(**run_kwargs)
