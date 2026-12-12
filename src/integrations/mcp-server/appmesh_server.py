"""
App Mesh MCP Server
===================

Exposes App Mesh daemon operations as MCP tools over **Streamable HTTP**, so MCP
clients (Claude, etc.) can manage applications remotely.

Authentication is delegated to the configured authentication service. This process is an
OAuth resource server. It validates the access token and forwards the same token
to the daemon, so it never receives a password and never issues another token.

Designed to run **as an App Mesh App** (see ``appmesh_mcp_app.yaml``) so it can be
enabled / disabled / removed at any time, independently of the daemon.

Transport: Streamable HTTP. Run with::

    APPMESH_MCP_PORT=6070 python3 appmesh_server.py

Environment:
    APPMESH_URL        App Mesh REST base URL the server talks to (default https://127.0.0.1:6060)
    APPMESH_CA         CA file/dir for verifying the daemon (optional)
    APPMESH_SSL_VERIFY set "false" to disable daemon TLS verification (dev only)
    APPMESH_MCP_HOST   bind host (default 0.0.0.0)
    APPMESH_MCP_PORT   bind port (default 6070)
    APPMESH_MCP_PUBLIC_URL  public base URL used in OAuth metadata (default https://<host>:<port>)
    APPMESH_MCP_TLS_CERT / APPMESH_MCP_TLS_KEY  enable HTTPS for the MCP endpoint
    APPMESH_AUTH_ISSUER      canonical issuer embedded in tokens (required)
    APPMESH_AUTH_ACCESS_URL  network route to the authentication service (required)
    APPMESH_AUTH_CA_PATH     CA file/dir for independent TLS verification (optional)
    APPMESH_AUTH_TLS_VERIFY  set "false" to disable TLS verification (development only)
    APPMESH_AUTH_AUDIENCE    App Mesh resource audience (default appmesh-api)
"""

# pylint: disable=line-too-long,broad-exception-caught

import functools
import json
import logging
import os
import re
import shlex
from typing import Optional
from urllib.parse import quote

from fastmcp import FastMCP
from fastmcp.dependencies import CurrentAccessToken
from fastmcp.exceptions import ToolError
from fastmcp.server.auth import AccessToken
from fastmcp.server.dependencies import get_http_headers

from appmesh import App, AppMeshAuthError, AppMeshClient, AppMeshRequestError

from auth import absolute_base_url, appmesh_url, make_appmesh_client, make_auth_provider, resolve_tls_path

logging.basicConfig(level=logging.INFO, format="%(asctime)s - %(name)s - %(levelname)s - %(message)s")
logger = logging.getLogger("AppMesh-MCP")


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


_INTERNAL_URL_RE = re.compile(r"\s+for url:\s+\S+?(?=: |\s|$)")
_CONN_POOL_RE = re.compile(r"HTTPS?ConnectionPool\([^)]*\):\s*")


def _sanitize_error(exc: Exception) -> str:
    return _CONN_POOL_RE.sub("", _INTERNAL_URL_RE.sub("", str(exc)))


auth_provider = make_auth_provider(base_url=_public_url())
mcp = FastMCP("AppMesh", auth=auth_provider)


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
@_tool(description="List all registered applications. Empty values are omitted from the returned application data. "
                      + _TARGET_HOST_DOC)
def list_apps(target_host: str = "", token: AccessToken = CurrentAccessToken()) -> list:
    return [a.to_dict() for a in _client(token, target_host).list_apps()]


@_tool(description="Get detailed configuration and runtime status of one application by name. "
                      "Empty values are omitted from the returned application data. " + _TARGET_HOST_DOC)
def get_app(app_name: str, target_host: str = "", token: AccessToken = CurrentAccessToken()) -> dict:
    return _client(token, target_host).get_app(app_name).to_dict()


@_tool(description="Register a new application. 'app' is the application definition "
                      "(e.g. {\"name\":\"x\",\"command\":\"...\"}). " + _TARGET_HOST_DOC)
def add_app(app: dict, target_host: str = "", token: AccessToken = CurrentAccessToken()) -> dict:
    return _client(token, target_host).register_app(App(app)).to_dict()


@_tool(description="Delete (remove) an application by name. " + _TARGET_HOST_DOC)
def delete_app(app_name: str, target_host: str = "", token: AccessToken = CurrentAccessToken()) -> dict:
    if not _client(token, target_host).delete_app(app_name):
        raise ToolError(f"HTTP 404: Application '{app_name}' not found")
    return {"success": True}


@_tool(description="Enable an application so it can be scheduled/run. " + _TARGET_HOST_DOC)
def enable_app(app_name: str, target_host: str = "", token: AccessToken = CurrentAccessToken()) -> dict:
    _client(token, target_host).enable_app(app_name)
    return {"success": True}


@_tool(description="Disable an application (stops it and prevents scheduling). " + _TARGET_HOST_DOC)
def disable_app(app_name: str, target_host: str = "", token: AccessToken = CurrentAccessToken()) -> dict:
    _client(token, target_host).disable_app(app_name)
    return {"success": True}


@_tool(description="Check whether an application is healthy. Returns {healthy: bool}. " + _TARGET_HOST_DOC)
def check_app_health(app_name: str, target_host: str = "", token: AccessToken = CurrentAccessToken()) -> dict:
    return {"healthy": _client(token, target_host).check_app_health(app_name)}


@_tool(description="Read incremental stdout/stderr output of an application. "
                      "Returns output text, next cursor, and exit_code when finished. " + _TARGET_HOST_DOC)
def get_app_output(
    app_name: str,
    stdout_position: int = 0,
    stdout_index: int = 0,
    max_size: int = 10240,
    process_uuid: str = "",
    timeout: int = 0,
    target_host: str = "",
    token: AccessToken = CurrentAccessToken(),
) -> dict:
    out = _client(token, target_host).get_app_output(app_name, stdout_position, stdout_index, max_size, process_uuid, timeout)
    if out.status_code >= 400:
        detail = (out.output or "").strip()[:300]
        raise ToolError(f"HTTP {int(out.status_code)}: {detail}" if detail else f"HTTP {int(out.status_code)}")
    return {"status_code": out.status_code, "output": out.output,
            "output_position": out.output_position, "exit_code": out.exit_code}


@_tool(description="Run a command or application synchronously, blocking until completion. "
                      "Provide either 'command' (shell command) or 'app' (definition dict). ""Returns exit_code and stdout. "
                      + _TARGET_HOST_DOC)
def run_app_sync(
    command: Optional[str] = None,
    app: Optional[dict] = None,
    max_time: int = 0,
    target_host: str = "",
    token: AccessToken = CurrentAccessToken(),
) -> dict:
    if not command and not app:
        raise ValueError("provide either 'command' or 'app'")
    target = command if command else App(app)
    kwargs = {"max_time": max_time} if max_time else {}
    exit_code, output = _client(token, target_host).run_app(target, **kwargs)
    return {"exit_code": exit_code, "output": output}


@_tool(description="Run a command or application asynchronously. Returns app_name and process_uuid "
                      "to poll with get_app_output. Provide 'command' or 'app'. " + _TARGET_HOST_DOC)
def run_app_async(
    command: Optional[str] = None,
    app: Optional[dict] = None,
    target_host: str = "",
    token: AccessToken = CurrentAccessToken(),
) -> dict:
    if not command and not app:
        raise ValueError("provide either 'command' or 'app'")
    definition = App({"command": command, "shell": True}) if command else App(app)
    run = _client(token, target_host).run_app_nowait(definition)
    return {"app_name": run.app_name, "process_uuid": run.process_uuid}


# --------------------------------------------------------------------------- #
# Tasks (long-running app messaging)
# --------------------------------------------------------------------------- #
def _task_reply(data: str, result: str):
    """The JSON reply to a session_send request (llm-agent) is returned as an object,
    so the model reads its fields instead of an escaped string inside a string."""
    try:
        request, reply = json.loads(data), json.loads(result)
    except ValueError:
        return result
    if isinstance(request, dict) and request.get("action") == "session_send" and isinstance(reply, dict):
        return reply
    return result


@_tool(description="Send a task payload to a long-running application and return its response in 'result'. "
                      "For the llm-agent App the payload is JSON: "
                      '{"action":"session_send","session_id":"...","input":"..."} asks one turn and continues the '
                      "conversation when session_id is reused; "
                      '{"action":"session_close","session_id":"..."} deletes the session. '
                      "A session_send response is returned as an object: "
                      "{status:ok,data:{answer,iterations,turn_tokens}} or {status:error,code,message}. "
                      "Any other payload is returned as the raw response string. " + _TARGET_HOST_DOC)
def run_task(app_name: str, data: str, timeout: int = 300, target_host: str = "",
             token: AccessToken = CurrentAccessToken()) -> dict:
    return {"result": _task_reply(data, _client(token, target_host).run_task(app_name, data, timeout))}


@_tool(description="Cancel the in-flight task of an application. " + _TARGET_HOST_DOC)
def cancel_task(app_name: str, target_host: str = "", token: AccessToken = CurrentAccessToken()) -> dict:
    if not _client(token, target_host).cancel_task(app_name):
        return {"success": False, "message": "No pending task to cancel"}
    return {"success": True}


# --------------------------------------------------------------------------- #
# Host / metrics
# --------------------------------------------------------------------------- #
@_tool(description="Get host resource usage (CPU, memory, disk, network) of the App Mesh host.")
def get_host_resources(token: AccessToken = CurrentAccessToken()) -> dict:
    return _client(token).get_host_resources()


@_tool(description="Get Prometheus-format metrics text from the App Mesh daemon.")
def get_metrics(token: AccessToken = CurrentAccessToken()) -> dict:
    return {"metrics": _client(token).get_metrics()}


# --------------------------------------------------------------------------- #
# Files (the MCP server never touches the bytes — it returns a curl recipe the
# client runs itself, so the transfer streams daemon<->client directly, with no
# file content in MCP memory or the LLM context, and no size limit)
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


def _curl_form_file(local_file: str) -> str:
    escaped = local_file.replace("\\", "\\\\").replace('"', '\\"')
    return f'file=@"{escaped}"'


# Double-quoted intentionally so the user's shell expands $APPMESH_TOKEN.
_CURL_AUTH_HEADER = '-H "Authorization: Bearer $APPMESH_TOKEN"'
_FILE_PATH_NOTE = ("Pass an absolute path inside the daemon file jail, for example "
                   "/opt/appmesh/work/share/example.txt. A relative path such as share/example.txt is "
                   "not accepted (HTTP 403): the daemon requires an absolute path under its exchange "
                   "roots /opt/appmesh/work/share or /opt/appmesh/work/workspaces (or under a configured "
                   "FileAllowedBaseDir).")

_CURL_TOKEN_NOTE = ("Set APPMESH_TOKEN to an access token for the App Mesh API before running. -k is included "
                    "because the daemon normally presents a self-signed or private-CA certificate; use --cacert "
                    "instead if the client trusts the daemon CA.")


@_tool(description="Return a ready-to-run curl command that downloads a file DIRECTLY from the App Mesh daemon "
                      "to the client machine. The MCP server never reads the file — bytes stream daemon->client, "
                      "never entering MCP memory or the LLM context. Works for any size. " + _FILE_PATH_NOTE + " " +
                      _TARGET_HOST_DOC)
def file_download_command(remote_file: str, local_file: str = "", target_host: str = "",
                          token: AccessToken = CurrentAccessToken()) -> dict:
    _validate_path(remote_file, "remote_file")
    _validate_path(local_file, "local_file", allow_empty=True)
    dst = local_file or os.path.basename(remote_file.rstrip("/")) or "download.bin"
    if dst == "-":
        dst = "./-"
    url = _daemon_public_url() + "/appmesh/files"
    parts = [
        "curl -k -fSL",
        _CURL_AUTH_HEADER,
        f"-H {shlex.quote(f'X-File-Path: {quote(remote_file)}')}",
    ]
    forward = _target_host(target_host)
    if forward:
        parts.append(f"-H {shlex.quote(f'X-Target-Host: {forward}')}")
    parts.append(shlex.quote(url))
    parts.append(f"-o {shlex.quote(dst)}")
    return {"command": " ".join(parts), "remote_file": remote_file, "local_file": dst,
            "note": _CURL_TOKEN_NOTE + " " + _FILE_PATH_NOTE}


@_tool(description="Return a ready-to-run curl command that uploads a local file DIRECTLY to the App Mesh daemon. "
                      "The MCP server never reads the file — bytes stream client->daemon, never entering MCP memory. "
                      "Works for any size. " + _FILE_PATH_NOTE + " " + _TARGET_HOST_DOC)
def file_upload_command(local_file: str, remote_file: str, target_host: str = "",
                        token: AccessToken = CurrentAccessToken()) -> dict:
    _validate_path(local_file, "local_file")
    _validate_path(remote_file, "remote_file")
    src = "./-" if local_file == "-" else local_file
    url = _daemon_public_url() + "/appmesh/files"
    parts = [
        "curl -k -fSL -X POST",
        _CURL_AUTH_HEADER,
        f"-H {shlex.quote(f'X-File-Path: {quote(remote_file)}')}",
    ]
    forward = _target_host(target_host)
    if forward:
        parts.append(f"-H {shlex.quote(f'X-Target-Host: {forward}')}")
    parts.append(f"-F {shlex.quote(_curl_form_file(src))}")
    parts.append(shlex.quote(url))
    return {"command": " ".join(parts), "local_file": src, "remote_file": remote_file,
            "note": _CURL_TOKEN_NOTE + " " + _FILE_PATH_NOTE}


# --------------------------------------------------------------------------- #
# Configuration / labels
# --------------------------------------------------------------------------- #
@_tool(description="Get the App Mesh daemon configuration.")
def get_config(token: AccessToken = CurrentAccessToken()) -> dict:
    return _client(token).get_config()


@_tool(description="Update the App Mesh daemon configuration with the provided partial config dict. "
                      "Returns the effective config.")
def set_config(config: dict, token: AccessToken = CurrentAccessToken()) -> dict:
    return _client(token).set_config(config)


@_tool(description="Set the daemon log level (e.g. DEBUG, INFO, WARN, ERROR). Returns the effective level.")
def set_log_level(level: str, token: AccessToken = CurrentAccessToken()) -> dict:
    return {"level": _client(token).set_log_level(level)}


@_tool(description="List all host labels (key/value tags).")
def list_labels(token: AccessToken = CurrentAccessToken()) -> dict:
    return _client(token).list_labels()


@_tool(description="Add or update a host label.")
def update_label(label_name: str, label_value: str, token: AccessToken = CurrentAccessToken()) -> dict:
    _client(token).update_label(label_name, label_value)
    return {"success": True}


@_tool(description="Delete a host label by name.")
def delete_label(label_name: str, token: AccessToken = CurrentAccessToken()) -> dict:
    _client(token).delete_label(label_name)
    return {"success": True}


# --------------------------------------------------------------------------- #
# Principals / RBAC
# --------------------------------------------------------------------------- #
@_tool(description="Get the current principal and its App Mesh authorization overlay.")
def get_current_principal(token: AccessToken = CurrentAccessToken()) -> dict:
    return _client(token).get_current_principal()


@_tool(description="List App Mesh authorization principals. This does not list identity-provider users.")
def list_principals(token: AccessToken = CurrentAccessToken()) -> dict:
    return _client(token).list_principals()


@_tool(description="Create or update roles, status, and execution mapping for a principal.")
def update_principal(principal_id: str, principal_data: dict, token: AccessToken = CurrentAccessToken()) -> dict:
    _client(token).update_principal(principal_id, principal_data)
    return {"success": True}


@_tool(description="Delete an App Mesh principal policy. This never deletes an identity-provider user.")
def delete_principal(principal_id: str, token: AccessToken = CurrentAccessToken()) -> dict:
    _client(token).delete_principal(principal_id)
    return {"success": True}


@_tool(description="List all permission IDs defined in the system.")
def list_permissions(token: AccessToken = CurrentAccessToken()) -> dict:
    return {"permissions": _client(token).list_permissions()}


@_tool(description="List the current principal's effective permissions.")
def get_effective_permissions(token: AccessToken = CurrentAccessToken()) -> dict:
    return {"permissions": _client(token).get_effective_permissions()}


@_tool(description="List all roles and their permission sets.")
def list_roles(token: AccessToken = CurrentAccessToken()) -> dict:
    return _client(token).list_roles()


@_tool(description="Create or update a role with the given permission list.")
def update_role(role_name: str, permission_set: list[str], token: AccessToken = CurrentAccessToken()) -> dict:
    _client(token).update_role(role_name, permission_set)
    return {"success": True}


@_tool(description="Delete a role by name.")
def delete_role(role_name: str, token: AccessToken = CurrentAccessToken()) -> dict:
    _client(token).delete_role(role_name)
    return {"success": True}


# --------------------------------------------------------------------------- #
# Entrypoint
# --------------------------------------------------------------------------- #
if __name__ == "__main__":
    host = os.environ.get("APPMESH_MCP_HOST", "0.0.0.0")
    port = int(os.environ.get("APPMESH_MCP_PORT", "6070"))

    run_kwargs = {"transport": "http", "host": host, "port": port}

    # Optional TLS for the MCP endpoint (recommended for remote clients).
    cert = resolve_tls_path("APPMESH_MCP_TLS_CERT")
    key = resolve_tls_path("APPMESH_MCP_TLS_KEY")
    if cert and key:
        run_kwargs["uvicorn_config"] = {"ssl_certfile": cert, "ssl_keyfile": key}

    logger.info("Starting App Mesh MCP Server (Streamable HTTP) on %s:%s", host, port)
    mcp.run(**run_kwargs)
