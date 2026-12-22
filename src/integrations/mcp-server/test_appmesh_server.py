"""Unit tests for the App Mesh MCP server dispatch tools, file resources, and forwarding."""

import asyncio
import importlib
import os
import sys
import types
import unittest
from http import HTTPStatus
from types import SimpleNamespace
from unittest import mock

MCP_DIR = os.path.dirname(os.path.abspath(__file__))
if MCP_DIR not in sys.path:
    sys.path.insert(0, MCP_DIR)


def _ensure_fastmcp_stub() -> None:
    try:
        import fastmcp  # noqa: F401
        return
    except ModuleNotFoundError:
        pass

    fastmcp_mod = types.ModuleType("fastmcp")
    deps_mod = types.ModuleType("fastmcp.dependencies")
    exc_mod = types.ModuleType("fastmcp.exceptions")
    server_mod = types.ModuleType("fastmcp.server")
    auth_mod = types.ModuleType("fastmcp.server.auth")
    providers_mod = types.ModuleType("fastmcp.server.auth.providers")
    jwt_mod = types.ModuleType("fastmcp.server.auth.providers.jwt")
    srv_deps_mod = types.ModuleType("fastmcp.server.dependencies")
    middleware_mod = types.ModuleType("fastmcp.server.middleware")
    resources_mod = types.ModuleType("fastmcp.resources")
    tools_mod = types.ModuleType("fastmcp.tools")
    mcp_mod = types.ModuleType("mcp")
    mcp_types_mod = types.ModuleType("mcp.types")

    class ToolError(Exception):
        pass

    class AccessToken:
        def __init__(self, token: str = ""):
            self.token = token

    class FastMCP:
        def __init__(self, name, auth=None, **_kwargs):
            self.name = name
            self.auth = auth
            self.middleware = []

        def add_middleware(self, middleware):
            self.middleware.append(middleware)

        def tool(self, **_kwargs):
            def decorator(fn):
                return fn
            return decorator

        def resource(self, *_args, **_kwargs):
            def decorator(fn):
                return fn
            return decorator

    class Middleware:
        async def on_call_tool(self, context, call_next):
            return await call_next(context)

    class ResourceSecurity:
        def __init__(self, exempt_params=(), **_kwargs):
            self.exempt_params = set(exempt_params)

    class ResourceResult:
        def __init__(self, contents, ttl_ms=None, cache_scope=None, meta=None):
            self.contents = contents
            self.ttl_ms = ttl_ms
            self.cache_scope = cache_scope
            self.meta = meta

    class ToolResult:
        def __init__(self, content=None, structured_content=None, meta=None, is_error=False):
            self.content = content
            self.structured_content = structured_content
            self.meta = meta
            self.is_error = is_error

    class ResourceLink:
        def __init__(self, uri=None, name=None, mime_type=None, description=None, **_kwargs):
            self.uri = str(uri)
            self.name = name
            self.mime_type = mime_type
            self.description = description

    fastmcp_mod.FastMCP = FastMCP
    deps_mod.CurrentAccessToken = lambda: None
    exc_mod.ToolError = ToolError
    auth_mod.AccessToken = AccessToken
    auth_mod.RemoteAuthProvider = object
    jwt_mod.JWTVerifier = object
    srv_deps_mod.get_http_headers = lambda: {}
    middleware_mod.Middleware = Middleware
    resources_mod.ResourceResult = ResourceResult
    resources_mod.ResourceSecurity = ResourceSecurity
    tools_mod.ToolResult = ToolResult
    mcp_types_mod.ResourceLink = ResourceLink
    mcp_mod.types = mcp_types_mod

    for name, mod in (
        ("fastmcp", fastmcp_mod),
        ("fastmcp.dependencies", deps_mod),
        ("fastmcp.exceptions", exc_mod),
        ("fastmcp.server", server_mod),
        ("fastmcp.server.auth", auth_mod),
        ("fastmcp.server.auth.providers", providers_mod),
        ("fastmcp.server.auth.providers.jwt", jwt_mod),
        ("fastmcp.server.dependencies", srv_deps_mod),
        ("fastmcp.server.middleware", middleware_mod),
        ("fastmcp.resources", resources_mod),
        ("fastmcp.tools", tools_mod),
        ("mcp", mcp_mod),
        ("mcp.types", mcp_types_mod),
    ):
        sys.modules[name] = mod

    if "pydantic" not in sys.modules:
        try:
            import pydantic  # noqa: F401
        except ModuleNotFoundError:
            pydantic_mod = types.ModuleType("pydantic")
            pydantic_mod.AnyHttpUrl = str
            sys.modules["pydantic"] = pydantic_mod


_ensure_fastmcp_stub()

# The in-test stub has no __version__; the wire-level test below only runs
# against the real fastmcp/mcp SDK.
HAS_REAL_FASTMCP = getattr(sys.modules["fastmcp"], "__version__", None) is not None

import auth as auth_module  # noqa: E402
from appmesh import AppMeshAuthError, AppMeshClient, AppMeshRequestError  # noqa: E402
from fastmcp.exceptions import ToolError  # noqa: E402

with mock.patch.object(auth_module, "make_auth_provider", return_value=object()):
    appmesh_server = importlib.import_module("appmesh_server")


def _tool_fn(tool):
    return getattr(tool, "fn", tool)


class _ClientCase(unittest.TestCase):
    def setUp(self):
        self.token = SimpleNamespace(token="bearer-xyz")
        self.client = mock.Mock()
        self.client_patcher = mock.patch.object(appmesh_server, "_client", return_value=self.client)
        self.client_patcher.start()
        self.addCleanup(self.client_patcher.stop)


class TestManageApp(_ClientCase):
    def setUp(self):
        super().setUp()
        self.manage_app = _tool_fn(appmesh_server.manage_app)

    def test_list_apps_returns_apps_key(self):
        self.client.list_apps.return_value = [SimpleNamespace(to_dict=lambda: {"name": "a"})]
        self.assertEqual(self.manage_app("list_apps", token=self.token), {"apps": [{"name": "a"}]})

    def test_get_app(self):
        self.client.get_app.return_value = SimpleNamespace(to_dict=lambda: {"name": "a"})
        self.assertEqual(self.manage_app("get_app", app_name="a", token=self.token), {"name": "a"})

    def test_add_app_requires_definition(self):
        with self.assertRaises(ToolError):
            self.manage_app("add_app", token=self.token)
        self.client.register_app.return_value = SimpleNamespace(to_dict=lambda: {"name": "x"})
        self.assertEqual(self.manage_app("add_app", app={"name": "x"}, token=self.token), {"name": "x"})

    def test_delete_app_not_found_raises_tool_error(self):
        self.client.delete_app.return_value = False
        with self.assertRaises(ToolError) as ctx:
            self.manage_app("delete_app", app_name="missing", token=self.token)
        self.assertEqual(str(ctx.exception), "HTTP 404: Application 'missing' not found")

        self.client.delete_app.return_value = True
        self.assertEqual(self.manage_app("delete_app", app_name="present", token=self.token), {"success": True})

    def test_enable_disable_health(self):
        self.assertEqual(self.manage_app("enable_app", app_name="a", token=self.token), {"success": True})
        self.assertEqual(self.manage_app("disable_app", app_name="a", token=self.token), {"success": True})
        self.client.check_app_health.return_value = False
        self.assertEqual(self.manage_app("check_app_health", app_name="a", token=self.token), {"healthy": False})

    def test_get_app_output_error_status_raises_tool_error(self):
        self.client.get_app_output.return_value = SimpleNamespace(
            status_code=HTTPStatus.FORBIDDEN,
            output="  " + ("x" * 400) + "  ",
            output_position=None,
            exit_code=None,
        )
        with self.assertRaises(ToolError) as ctx:
            self.manage_app("get_app_output", app_name="app1", token=self.token)
        self.assertEqual(str(ctx.exception), "HTTP 403: " + ("x" * 300))

        self.client.get_app_output.return_value = SimpleNamespace(
            status_code=HTTPStatus.NOT_FOUND, output="   ", output_position=None, exit_code=None,
        )
        with self.assertRaises(ToolError) as ctx:
            self.manage_app("get_app_output", app_name="app1", token=self.token)
        self.assertEqual(str(ctx.exception), "HTTP 404")

    def test_get_app_output_success(self):
        self.client.get_app_output.return_value = SimpleNamespace(
            status_code=HTTPStatus.OK, output="hello", output_position=5, exit_code=0,
        )
        self.assertEqual(
            self.manage_app("get_app_output", app_name="app1", token=self.token),
            {"status_code": HTTPStatus.OK, "output": "hello", "output_position": 5, "exit_code": 0},
        )

    def test_run_app_sync_requires_target(self):
        with self.assertRaises(ToolError):
            self.manage_app("run_app_sync", token=self.token)

    def test_run_app_sync_command(self):
        self.client.run_app.return_value = (0, "done")
        self.assertEqual(
            self.manage_app("run_app_sync", command="echo hi", token=self.token),
            {"exit_code": 0, "output": "done"},
        )

    def test_run_app_async_command(self):
        self.client.run_app_nowait.return_value = SimpleNamespace(app_name="run-1", process_uuid="uuid-1")
        self.assertEqual(
            self.manage_app("run_app_async", command="sleep 1", token=self.token),
            {"app_name": "run-1", "process_uuid": "uuid-1"},
        )


class TestRunTask(_ClientCase):
    def setUp(self):
        super().setUp()
        self.run_task = _tool_fn(appmesh_server.run_task)

    def test_send_parses_json_result(self):
        self.client.run_task.return_value = '{"status":"ok","data":{"answer":"42"}}'
        self.assertEqual(
            self.run_task("send", app_name="llm-agent", data='{"action":"session_send"}', token=self.token),
            {"result": {"status": "ok", "data": {"answer": "42"}}},
        )

    def test_send_keeps_plain_string_result(self):
        self.client.run_task.return_value = "not json"
        self.assertEqual(
            self.run_task("send", app_name="echo", data="hi", token=self.token),
            {"result": "not json"},
        )

    def test_cancel_results_and_propagation(self):
        self.client.cancel_task.return_value = True
        self.assertEqual(self.run_task("cancel", app_name="app1", token=self.token), {"success": True})

        self.client.cancel_task.return_value = False
        self.assertEqual(
            self.run_task("cancel", app_name="app1", token=self.token),
            {"success": False, "message": "No pending task to cancel"},
        )

        self.client.cancel_task.side_effect = AppMeshAuthError("HTTP 403: Forbidden", 403)
        with self.assertRaises(ToolError) as ctx:
            self.run_task("cancel", app_name="app1", token=self.token)
        self.assertEqual(str(ctx.exception), "HTTP 403: Forbidden")


class TestTransferFile(unittest.TestCase):
    def setUp(self):
        self.transfer_file = _tool_fn(appmesh_server.transfer_file)
        self.headers_patcher = mock.patch.object(appmesh_server, "get_http_headers", return_value={})
        self.headers_patcher.start()
        self.addCleanup(self.headers_patcher.stop)
        self.token = SimpleNamespace(token="bearer-xyz")
        self.client = mock.Mock()
        self.client_patcher = mock.patch.object(appmesh_server, "_client", return_value=self.client)
        self.client_factory = self.client_patcher.start()
        self.addCleanup(self.client_patcher.stop)

    @staticmethod
    def _link(result):
        content = getattr(result, "content", None) or result[0]
        return content[0] if isinstance(content, list) else content

    @staticmethod
    def _ticket_response(overwrite=False):
        headers = {"X-File-Path": "/tmp/up%20file.txt", "X-File-Upload-Ticket": "amupl1.payload.sig"}
        if overwrite:
            headers["X-File-Overwrite"] = "true"
        resp = mock.Mock()
        resp.json.return_value = {
            "upload_url": "/appmesh/files/redeem",
            "method": "POST",
            "headers": headers,
            "expires_at": 1893456000,
        }
        return resp

    def test_download_returns_resource_link(self):
        result = self.transfer_file("download", remote_file="/opt/appmesh/work/share/a file.txt")
        link = self._link(result)
        self.assertEqual(link.uri, "appmesh://files//opt/appmesh/work/share/a%20file.txt")
        self.assertEqual(link.name, "a file.txt")
        self.assertEqual(link.mime_type, "application/octet-stream")
        structured = getattr(result, "structured_content", None) or {}
        self.assertEqual(structured.get("resource_uri"), link.uri)
        self.assertEqual(structured.get("remote_file"), "/opt/appmesh/work/share/a file.txt")

    def test_download_link_carries_target_host(self):
        with mock.patch.object(appmesh_server, "get_http_headers", return_value={"x-target-host": "node-2:6062"}):
            result = self.transfer_file("download", remote_file="/tmp/a.txt")
            self.assertIn("?target_host=node-2%3A6062", self._link(result).uri)
        result = self.transfer_file("download", remote_file="/tmp/a.txt", target_host="appmesh_slave1")
        self.assertIn("?target_host=appmesh_slave1", self._link(result).uri)

    def test_upload_url(self):
        self.client._request_http.return_value = self._ticket_response(overwrite=True)
        with mock.patch.dict(os.environ, {"APPMESH_DAEMON_PUBLIC_URL": "https://daemon.example:6060"}):
            result = self.transfer_file("upload_url", remote_file="/tmp/up file.txt", overwrite=True, token=self.token)
        self.assertEqual(result["upload_url"], "https://daemon.example:6060/appmesh/files/redeem")
        self.assertEqual(result["method"], "POST")
        self.assertEqual(result["headers"],
                         {"X-File-Path": "/tmp/up%20file.txt",
                          "X-File-Overwrite": "true",
                          "X-File-Upload-Ticket": "amupl1.payload.sig"})
        self.assertEqual(result["expires_at"], 1893456000)
        self.assertIn("single-use", result["note"])
        self.client._request_http.assert_called_once_with(
            AppMeshClient._Method.POST,
            path="/appmesh/files/upload-url",
            body={"file_path": "/tmp/up file.txt", "overwrite": True},
        )
        self.client_factory.assert_called_once_with(self.token, "")

    def test_upload_url_target_host_threads_into_redeem_headers(self):
        self.client._request_http.return_value = self._ticket_response()
        result = self.transfer_file("upload_url", remote_file="/tmp/up file.txt",
                                    target_host="appmesh_slave1", token=self.token)
        self.assertEqual(result["headers"]["X-Target-Host"], "appmesh_slave1")
        self.client_factory.assert_called_once_with(self.token, "appmesh_slave1")

    def test_upload_url_rejects_malformed_daemon_reply(self):
        resp = self._ticket_response()
        # A non-local upload_url would send the ticket to a host we did not issue it for.
        resp.json.return_value["upload_url"] = "https://other.example:6060/appmesh/files/redeem"
        self.client._request_http.return_value = resp
        with self.assertRaises(ToolError):
            self.transfer_file("upload_url", remote_file="/tmp/up file.txt", token=self.token)
        # The ticket header is what authenticates the redeem hop; without it the
        # returned coordinates are useless.
        resp.json.return_value = self._ticket_response().json.return_value
        resp.json.return_value["headers"] = {"X-File-Path": "/tmp/up%20file.txt"}
        with self.assertRaises(ToolError):
            self.transfer_file("upload_url", remote_file="/tmp/up file.txt", token=self.token)

    def test_upload_url_daemon_error_surfaces_sanitized(self):
        self.client._request_http.side_effect = AppMeshRequestError(
            "403 Client Error: Forbidden for url: https://appmesh-master:6060/appmesh/files/upload-url")
        with self.assertRaises(ToolError) as ctx:
            self.transfer_file("upload_url", remote_file="/tmp/up file.txt", token=self.token)
        self.assertEqual(str(ctx.exception), "403 Client Error: Forbidden")

    def test_upload_url_rejects_invalid_daemon_public_url(self):
        self.client._request_http.return_value = self._ticket_response()
        bad_urls = [
            "ftp://daemon.example:6060",
            "https://user:pass@daemon.example:6060",
            "https://daemon.example:6060?x=1",
            "https://daemon.example:6060#frag",
            "https://daemon.example:6060/a\nb",
        ]
        for bad in bad_urls:
            with mock.patch.dict(os.environ, {"APPMESH_DAEMON_PUBLIC_URL": bad}):
                with self.assertRaises(RuntimeError):
                    self.transfer_file("upload_url", remote_file="/tmp/a.txt", token=self.token)

    def test_control_chars_rejected_early(self):
        for bad in ("/tmp/a\x00b", "/tmp/a\rb", "/tmp/a\nb"):
            with self.assertRaises(ToolError):
                self.transfer_file("download", remote_file=bad)
            with self.assertRaises(ToolError):
                self.transfer_file("upload_url", remote_file=bad)
            with self.assertRaises(ToolError):
                self.transfer_file("download", remote_file="/tmp/ok", target_host=bad)

    def test_upload_url_requires_remote_file(self):
        with self.assertRaises(ToolError):
            self.transfer_file("upload_url", remote_file="")


class TestReadDaemonFileResource(unittest.TestCase):
    def setUp(self):
        self.token = SimpleNamespace(token="bearer-xyz")

    def _read(self, result):
        contents = getattr(result, "contents", result)
        if isinstance(contents, list):
            return getattr(contents[0], "content", contents[0])
        return contents

    def test_read_streams_bytes_with_zero_ttl(self):
        client = mock.Mock()
        def fake_download(_remote, staged):
            with open(staged, "wb") as fp:
                fp.write(b"file-bytes")
        client.download_file.side_effect = fake_download
        with mock.patch.object(appmesh_server, "_client", return_value=client) as factory:
            result = appmesh_server.read_daemon_file("/tmp/a%20b.txt", target_host="node-1", token=self.token)
        factory.assert_called_once_with(self.token, "node-1")
        client.download_file.assert_called_once()
        self.assertEqual(client.download_file.call_args[0][0], "/tmp/a b.txt")
        data = self._read(result)
        if isinstance(data, str):
            import base64
            data = base64.b64decode(data)
        self.assertEqual(data, b"file-bytes")
        self.assertEqual(result.ttl_ms, 0)

    def test_read_rejects_control_chars(self):
        for bad in ("/tmp/a\x00b", "/tmp/a\rb", "/tmp/a\nb"):
            with self.assertRaises((ValueError, ToolError)):
                appmesh_server.read_daemon_file(bad, token=self.token)

    def test_read_sanitizes_daemon_errors(self):
        client = mock.Mock()
        client.download_file.side_effect = AppMeshRequestError(
            "404 Client Error: Not Found for url: https://appmesh-master:6060/appmesh/files")
        with mock.patch.object(appmesh_server, "_client", return_value=client):
            with self.assertRaises(ValueError) as ctx:
                appmesh_server.read_daemon_file("/tmp/a.txt", token=self.token)
        self.assertEqual(str(ctx.exception), "404 Client Error: Not Found")


class TestManageSecurity(_ClientCase):
    def setUp(self):
        super().setUp()
        self.manage_security = _tool_fn(appmesh_server.manage_security)

    def test_list_principals(self):
        self.client.list_principals.return_value = {"admins": {}}
        self.assertEqual(self.manage_security("list_principals", token=self.token), {"admins": {}})

    def test_update_role_requires_permission_set(self):
        with self.assertRaises(ToolError):
            self.manage_security("update_role", role_name="r", token=self.token)
        self.assertEqual(
            self.manage_security("update_role", role_name="r", permission_set=["perm"], token=self.token),
            {"success": True},
        )
        self.client.update_role.assert_called_once_with("r", ["perm"])

    def test_update_principal_requires_data(self):
        with self.assertRaises(ToolError):
            self.manage_security("update_principal", principal_id="p", token=self.token)
        self.assertEqual(
            self.manage_security("update_principal", principal_id="p", principal_data={"roles": []},
                                 token=self.token),
            {"success": True},
        )

    def test_permission_lists(self):
        self.client.list_permissions.return_value = ["a", "b"]
        self.assertEqual(self.manage_security("list_permissions", token=self.token), {"permissions": ["a", "b"]})
        self.client.get_effective_permissions.return_value = ["a"]
        self.assertEqual(self.manage_security("get_effective_permissions", token=self.token), {"permissions": ["a"]})


class TestManageHost(_ClientCase):
    def setUp(self):
        super().setUp()
        self.manage_host = _tool_fn(appmesh_server.manage_host)

    def test_metrics_wrapped(self):
        self.client.get_metrics.return_value = "m 1"
        self.assertEqual(self.manage_host("get_metrics", token=self.token), {"metrics": "m 1"})

    def test_set_config_requires_config(self):
        with self.assertRaises(ToolError):
            self.manage_host("set_config", token=self.token)
        self.client.set_config.return_value = {"log_level": "DEBUG"}
        self.assertEqual(self.manage_host("set_config", config={"log_level": "DEBUG"}, token=self.token),
                         {"log_level": "DEBUG"})

    def test_labels(self):
        self.client.list_labels.return_value = {"zone": "a"}
        self.assertEqual(self.manage_host("list_labels", token=self.token), {"zone": "a"})
        self.assertEqual(self.manage_host("update_label", label_name="k", label_value="v", token=self.token),
                         {"success": True})
        self.client.update_label.assert_called_once_with("k", "v")
        self.assertEqual(self.manage_host("delete_label", label_name="k", token=self.token), {"success": True})

    def test_set_log_level(self):
        self.client.set_log_level.return_value = "DEBUG"
        self.assertEqual(self.manage_host("set_log_level", level="DEBUG", token=self.token), {"level": "DEBUG"})


class TestErrorHandlingAndForwarding(unittest.TestCase):
    def setUp(self):
        self.token = SimpleNamespace(token="bearer-xyz")

    def test_client_forwarding_header(self):
        fake_client = SimpleNamespace(forward_to="")
        with mock.patch.object(appmesh_server, "make_appmesh_client", return_value=fake_client), \
             mock.patch.object(appmesh_server, "get_http_headers", return_value={"x-target-host": "node-b:6062"}):
            client = appmesh_server._client(self.token)
            self.assertEqual(client.forward_to, "node-b:6062")

        with mock.patch.object(appmesh_server, "make_appmesh_client", return_value=fake_client), \
             mock.patch.object(appmesh_server, "get_http_headers", return_value={"x-target-host": "bad\r\nX-Injected: 1"}):
            with self.assertRaises(ValueError):
                appmesh_server._client(self.token)

    def test_client_target_host_argument_wins_over_header(self):
        fake_client = SimpleNamespace(forward_to="")
        with mock.patch.object(appmesh_server, "make_appmesh_client", return_value=fake_client), \
             mock.patch.object(appmesh_server, "get_http_headers", return_value={"x-target-host": "header-node"}):
            client = appmesh_server._client(self.token, "appmesh_slave1")
            self.assertEqual(client.forward_to, "appmesh_slave1")

            client = appmesh_server._client(self.token, "")
            self.assertEqual(client.forward_to, "header-node")

            client = appmesh_server._client(self.token, "  appmesh_slave1  ")
            self.assertEqual(client.forward_to, "appmesh_slave1")

    def test_tool_threads_target_host_into_client(self):
        fake_client = mock.Mock()
        fake_client.get_app.return_value = SimpleNamespace(to_dict=lambda: {"name": "a"})
        with mock.patch.object(appmesh_server, "_client", return_value=fake_client) as client_factory:
            fn = _tool_fn(appmesh_server.manage_app)
            self.assertEqual(fn("get_app", app_name="a", target_host="appmesh_slave1", token=self.token), {"name": "a"})
            client_factory.assert_called_once_with(self.token, "appmesh_slave1")

            fake_client.list_apps.return_value = []
            self.assertEqual(fn("list_apps", token=self.token), {"apps": []})
            client_factory.assert_called_with(self.token, "")

    def test_tool_wrapper_converts_expected_errors_and_strips_internal_url(self):
        fn = _tool_fn(appmesh_server.manage_app)
        fake_client = mock.Mock()
        with mock.patch.object(appmesh_server, "_client", return_value=fake_client):
            fake_client.get_app.side_effect = AppMeshRequestError(
                "HTTP request failed: 404 Client Error: Not Found for url: https://appmesh-master:6060/appmesh/apps/x: Not found"
            )
            with self.assertRaises(ToolError) as ctx:
                fn("get_app", app_name="x", token=self.token)
            self.assertEqual(str(ctx.exception), "HTTP request failed: 404 Client Error: Not Found: Not found")

            fake_client.get_app.side_effect = AppMeshAuthError(
                "403 Client Error: Forbidden for url: https://appmesh-master:6060/appmesh/apps"
            )
            with self.assertRaises(ToolError) as ctx:
                fn("get_app", app_name="x", token=self.token)
            self.assertEqual(str(ctx.exception), "403 Client Error: Forbidden")

            fake_client.get_app.side_effect = AppMeshRequestError(
                "HTTPSConnectionPool(host='appmesh-master', port=6060): Read timed out."
            )
            with self.assertRaises(ToolError) as ctx:
                fn("get_app", app_name="x", token=self.token)
            self.assertEqual(str(ctx.exception), "Read timed out.")

            fake_client.get_app.side_effect = ValueError("bad input")
            with self.assertRaises(ToolError) as ctx:
                fn("get_app", app_name="x", token=self.token)
            self.assertEqual(str(ctx.exception), "bad input")

            fake_client.get_app.side_effect = RuntimeError("unexpected bug")
            with self.assertRaises(RuntimeError):
                fn("get_app", app_name="x", token=self.token)

    def test_manage_app_signature_and_action_enum(self):
        import typing
        fn = _tool_fn(appmesh_server.manage_app)
        hints = typing.get_type_hints(fn)
        actions = set(typing.get_args(hints["action"]))
        self.assertEqual(actions, {
            "list_apps", "get_app", "add_app", "delete_app", "enable_app", "disable_app",
            "check_app_health", "get_app_output", "run_app_sync", "run_app_async",
        })
        self.assertEqual(hints["app"], typing.Optional[dict])

    def test_cache_kwargs_defaults_and_override(self):
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("APPMESH_MCP_CACHE_TTL", None)
            self.assertEqual(appmesh_server._cache_kwargs(), {"cache_ttl": 60, "cache_scope": "private"})
        with mock.patch.dict(os.environ, {"APPMESH_MCP_CACHE_TTL": "0"}):
            self.assertEqual(appmesh_server._cache_kwargs(), {})
        with mock.patch.dict(os.environ, {"APPMESH_MCP_CACHE_TTL": "abc"}):
            with self.assertRaises(RuntimeError):
                appmesh_server._cache_kwargs()


class TestToolCacheHint(unittest.TestCase):
    def test_allowlisted_list_actions(self):
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("APPMESH_MCP_CACHE_TTL", None)
            for tool, action in (
                ("manage_app", "list_apps"),
                ("manage_security", "list_principals"),
                ("manage_security", "list_roles"),
                ("manage_security", "list_permissions"),
                ("manage_host", "list_labels"),
            ):
                self.assertEqual(
                    appmesh_server._tool_cache_hint(tool, {"action": action}),
                    {"ttlMs": 60000, "cacheScope": "private"},
                )

    def test_mutations_and_other_tools_never_hint(self):
        for tool, action in (
            ("manage_app", "get_app"),
            ("manage_app", "run_app_async"),
            ("manage_app", "enable_app"),
            ("manage_security", "update_role"),
            ("manage_security", "get_effective_permissions"),
            ("manage_host", "get_config"),
            ("manage_host", "update_label"),
            ("run_task", "send"),
            ("transfer_file", "download"),
            ("transfer_file", "upload_url"),
        ):
            self.assertIsNone(appmesh_server._tool_cache_hint(tool, {"action": action}))

    def test_missing_arguments_and_unknown_tool(self):
        self.assertIsNone(appmesh_server._tool_cache_hint("manage_app", None))
        self.assertIsNone(appmesh_server._tool_cache_hint("manage_app", {}))
        self.assertIsNone(appmesh_server._tool_cache_hint("no_such_tool", {"action": "list_apps"}))

    def test_ttl_env_override_and_disable(self):
        with mock.patch.dict(os.environ, {"APPMESH_MCP_CACHE_TTL": "5"}):
            self.assertEqual(appmesh_server._tool_cache_hint("manage_app", {"action": "list_apps"}),
                             {"ttlMs": 5000, "cacheScope": "private"})
        with mock.patch.dict(os.environ, {"APPMESH_MCP_CACHE_TTL": "0"}):
            self.assertIsNone(appmesh_server._tool_cache_hint("manage_app", {"action": "list_apps"}))


class TestCacheHintMiddleware(unittest.TestCase):
    def setUp(self):
        from fastmcp.tools import ToolResult
        self.tool_result_cls = ToolResult
        self.middleware = appmesh_server._CacheHintMiddleware()

    def _call(self, name, arguments, is_error=False, meta=None):
        result = self.tool_result_cls(content=[], structured_content={"ok": True})
        result.is_error = is_error
        result.meta = meta
        context = SimpleNamespace(message=SimpleNamespace(name=name, arguments=arguments))

        async def call_next(_context):
            return result

        return asyncio.run(self.middleware.on_call_tool(context, call_next))

    def test_hint_stamped_on_list_result(self):
        with mock.patch.dict(os.environ, {"APPMESH_MCP_CACHE_TTL": "60"}):
            result = self._call("manage_app", {"action": "list_apps"})
        self.assertEqual(result.meta[appmesh_server.CACHE_HINT_META_KEY],
                         {"ttlMs": 60000, "cacheScope": "private"})

    def test_no_hint_on_mutation_or_error(self):
        result = self._call("manage_app", {"action": "delete_app"})
        self.assertIsNone(result.meta)
        result = self._call("manage_app", {"action": "list_apps"}, is_error=True)
        self.assertNotIn(appmesh_server.CACHE_HINT_META_KEY, result.meta or {})

    def test_existing_meta_preserved_and_own_hint_wins(self):
        own_hint = {"ttlMs": 1, "cacheScope": "private"}
        result = self._call("manage_security", {"action": "list_roles"},
                            meta={"other": 1, appmesh_server.CACHE_HINT_META_KEY: own_hint})
        self.assertEqual(result.meta["other"], 1)
        self.assertEqual(result.meta[appmesh_server.CACHE_HINT_META_KEY], own_hint)

    def test_registered_on_server(self):
        self.assertTrue(any(isinstance(mw, appmesh_server._CacheHintMiddleware)
                            for mw in appmesh_server.mcp.middleware))


@unittest.skipUnless(HAS_REAL_FASTMCP, "requires the real fastmcp/mcp SDK (not the in-test stub)")
class TestCacheHintOnTheWire(unittest.TestCase):
    """End-to-end: the hint survives middleware -> wire -> client as CallToolResult._meta."""

    def test_hint_reaches_client_meta_for_list_action_only(self):
        import anyio
        from fastmcp import Client, FastMCP

        server = FastMCP("cache-hint-wire-test")

        @server.tool(description="dispatch probe mirroring manage_app")
        def manage_app(action: str) -> dict:
            return {"apps": []}

        server.add_middleware(appmesh_server._CacheHintMiddleware())

        async def call(action):
            async with Client(server) as client:
                return await client.call_tool("manage_app", {"action": action})

        with mock.patch.dict(os.environ, {"APPMESH_MCP_CACHE_TTL": "60"}):
            hinted = anyio.run(call, "list_apps")
            unhinted = anyio.run(call, "enable_app")
        self.assertEqual(hinted.meta[appmesh_server.CACHE_HINT_META_KEY],
                         {"ttlMs": 60000, "cacheScope": "private"})
        self.assertNotIn(appmesh_server.CACHE_HINT_META_KEY, unhinted.meta or {})


if __name__ == "__main__":
    unittest.main()
