"""Unit tests for App Mesh MCP server command builders, error handling, and forwarding."""

import asyncio
import importlib
import json
import os
import shlex
import subprocess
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
    mw_mod = types.ModuleType("fastmcp.server.middleware")

    class ToolError(Exception):
        pass

    class AccessToken:
        def __init__(self, token: str = ""):
            self.token = token

    class Middleware:
        async def on_call_tool(self, context, call_next):
            return await call_next(context)

    class MiddlewareContext:
        pass

    class FastMCP:
        def __init__(self, name, auth=None):
            self.name = name
            self.auth = auth
            self.middlewares = []

        def add_middleware(self, middleware):
            self.middlewares.append(middleware)

        def tool(self, **_kwargs):
            def decorator(fn):
                return fn
            return decorator

    fastmcp_mod.FastMCP = FastMCP
    deps_mod.CurrentAccessToken = lambda: None
    exc_mod.ToolError = ToolError
    auth_mod.AccessToken = AccessToken
    auth_mod.RemoteAuthProvider = object
    jwt_mod.JWTVerifier = object
    srv_deps_mod.get_http_headers = lambda: {}
    mw_mod.Middleware = Middleware
    mw_mod.MiddlewareContext = MiddlewareContext

    for name, mod in (
        ("fastmcp", fastmcp_mod),
        ("fastmcp.dependencies", deps_mod),
        ("fastmcp.exceptions", exc_mod),
        ("fastmcp.server", server_mod),
        ("fastmcp.server.auth", auth_mod),
        ("fastmcp.server.auth.providers", providers_mod),
        ("fastmcp.server.auth.providers.jwt", jwt_mod),
        ("fastmcp.server.dependencies", srv_deps_mod),
        ("fastmcp.server.middleware", mw_mod),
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

import auth as auth_module  # noqa: E402
from appmesh import AppMeshAuthError, AppMeshRequestError  # noqa: E402
from fastmcp.exceptions import ToolError  # noqa: E402

with mock.patch.object(auth_module, "make_auth_provider", return_value=object()):
    appmesh_server = importlib.import_module("appmesh_server")


def _tool_fn(tool):
    return getattr(tool, "fn", tool)


def _sh_argv(curl_command: str, token: str = "tok-123") -> list[str]:
    assert curl_command.startswith("curl ")
    py_cmd = shlex.quote(sys.executable) + " -c 'import json,sys; print(json.dumps(sys.argv[1:]))'"
    rewritten = py_cmd + curl_command[4:]
    res = subprocess.run(
        ["/bin/sh", "-c", rewritten],
        env={"APPMESH_TOKEN": token},
        capture_output=True,
        text=True,
        check=True,
    )
    return json.loads(res.stdout)


class TestFileCommands(unittest.TestCase):
    def setUp(self):
        self.token = SimpleNamespace(token="bearer-xyz")
        self.download = _tool_fn(appmesh_server.file_download_command)
        self.upload = _tool_fn(appmesh_server.file_upload_command)

    def test_download_hostile_filenames_no_shell_expansion(self):
        hostile_cases = [
            "$(id)",
            "`whoami`",
            "file with spaces.txt",
            'a"b\'c\\d',
            "a;id;b",
            "a,b;filename=evil",
        ]
        with mock.patch.dict(os.environ, {"APPMESH_DAEMON_PUBLIC_URL": "https://daemon.example:6060"}), \
             mock.patch.object(appmesh_server, "get_http_headers", return_value={}):
            for name in hostile_cases:
                remote = f"/tmp/{name}"
                res = self.download(remote_file=remote, local_file="", token=self.token)
                argv = _sh_argv(res["command"], token="secret-tok")
                self.assertIn("Authorization: Bearer secret-tok", argv)
                self.assertEqual(argv[argv.index("-o") + 1], name)
                self.assertIn("https://daemon.example:6060/appmesh/files", argv)
                self.assertEqual(res["local_file"], name)

                res_local = self.download(remote_file="/tmp/safe.bin", local_file=remote, token=self.token)
                argv_local = _sh_argv(res_local["command"], token="secret-tok")
                self.assertEqual(argv_local[argv_local.index("-o") + 1], remote)

    def test_upload_hostile_filenames_escaped_for_curl_and_shell(self):
        hostile = '/tmp/a;type=foo,b "q" \'s\' `id` $(id) \\end.bin'
        with mock.patch.dict(os.environ, {"APPMESH_DAEMON_PUBLIC_URL": "https://daemon.example:6060"}), \
             mock.patch.object(appmesh_server, "get_http_headers", return_value={}):
            res = self.upload(local_file=hostile, remote_file="/remote/$(id);a b", token=self.token)
            argv = _sh_argv(res["command"], token="secret-tok")
            self.assertIn("Authorization: Bearer secret-tok", argv)
            expected_form = 'file=@"/tmp/a;type=foo,b \\"q\\" \'s\' `id` $(id) \\\\end.bin"'
            self.assertEqual(argv[argv.index("-F") + 1], expected_form)
            self.assertEqual(argv[-1], "https://daemon.example:6060/appmesh/files")

    def test_url_with_spaces_is_single_quoted_token(self):
        url_base = "https://daemon.example:6060/my prefix"
        with mock.patch.dict(os.environ, {"APPMESH_DAEMON_PUBLIC_URL": url_base}), \
             mock.patch.object(appmesh_server, "get_http_headers", return_value={}):
            dl = self.download(remote_file="/tmp/a.txt", local_file="a.txt", token=self.token)
            ul = self.upload(local_file="a.txt", remote_file="/tmp/a.txt", token=self.token)
            self.assertIn(url_base + "/appmesh/files", _sh_argv(dl["command"]))
            self.assertIn(url_base + "/appmesh/files", _sh_argv(ul["command"]))

    def test_invalid_daemon_public_url_rejected(self):
        bad_urls = [
            "ftp://daemon.example:6060",
            "https://user:pass@daemon.example:6060",
            "https://daemon.example:6060?x=1",
            "https://daemon.example:6060#frag",
            "https://daemon.example:6060/a\nb",
        ]
        for bad in bad_urls:
            with mock.patch.dict(os.environ, {"APPMESH_DAEMON_PUBLIC_URL": bad}), \
                 mock.patch.object(appmesh_server, "get_http_headers", return_value={}):
                with self.assertRaises(RuntimeError):
                    self.download(remote_file="/tmp/a.txt", token=self.token)

    def test_dash_destination_and_source_prefixed(self):
        with mock.patch.dict(os.environ, {"APPMESH_DAEMON_PUBLIC_URL": "https://daemon.example:6060"}), \
             mock.patch.object(appmesh_server, "get_http_headers", return_value={}):
            res1 = self.download(remote_file="/tmp/a.txt", local_file="-", token=self.token)
            self.assertEqual(res1["local_file"], "./-")
            argv1 = _sh_argv(res1["command"])
            self.assertEqual(argv1[argv1.index("-o") + 1], "./-")

            res2 = self.download(remote_file="/tmp/-", local_file="", token=self.token)
            self.assertEqual(res2["local_file"], "./-")
            argv2 = _sh_argv(res2["command"])
            self.assertEqual(argv2[argv2.index("-o") + 1], "./-")

            res3 = self.upload(local_file="-", remote_file="/tmp/a.txt", token=self.token)
            self.assertEqual(res3["local_file"], "./-")
            argv3 = _sh_argv(res3["command"])
            self.assertEqual(argv3[argv3.index("-F") + 1], 'file=@"./-"')

    def test_control_chars_rejected_early(self):
        for bad in ("/tmp/a\x00b", "/tmp/a\rb", "/tmp/a\nb"):
            with self.assertRaises(ToolError):
                self.download(remote_file=bad, token=self.token)
            with self.assertRaises(ToolError):
                self.download(remote_file="/tmp/ok", local_file=bad, token=self.token)
            with self.assertRaises(ToolError):
                self.upload(local_file=bad, remote_file="/tmp/ok", token=self.token)
            with self.assertRaises(ToolError):
                self.upload(local_file="/tmp/ok", remote_file=bad, token=self.token)

    def test_target_host_header_appended_to_curl_commands(self):
        with mock.patch.dict(os.environ, {"APPMESH_DAEMON_PUBLIC_URL": "https://daemon.example:6060"}), \
             mock.patch.object(appmesh_server, "get_http_headers", return_value={"x-target-host": "node-2:6062"}):
            dl = self.download(remote_file="/tmp/a.txt", local_file="a.txt", token=self.token)
            ul = self.upload(local_file="a.txt", remote_file="/tmp/a.txt", token=self.token)
            self.assertIn("X-Target-Host: node-2:6062", _sh_argv(dl["command"]))
            self.assertIn("X-Target-Host: node-2:6062", _sh_argv(ul["command"]))

    def test_target_host_param_overrides_header_and_forwarded_to_curl(self):
        with mock.patch.dict(os.environ, {"APPMESH_DAEMON_PUBLIC_URL": "https://daemon.example:6060"}), \
             mock.patch.object(appmesh_server, "get_http_headers", return_value={"x-target-host": "header-node"}):
            dl = self.download(remote_file="/tmp/a.txt", local_file="a.txt",
                               target_host="appmesh_slave1", token=self.token)
            ul = self.upload(local_file="a.txt", remote_file="/tmp/a.txt",
                             target_host="appmesh_slave1", token=self.token)
            self.assertIn("X-Target-Host: appmesh_slave1", _sh_argv(dl["command"]))
            self.assertIn("X-Target-Host: appmesh_slave1", _sh_argv(ul["command"]))
            self.assertNotIn("X-Target-Host: header-node", _sh_argv(dl["command"]))

    def test_target_host_control_chars_rejected(self):
        for bad in ("a\x00b", "a\rb", "a\nb"):
            with self.assertRaises(ToolError):
                self.download(remote_file="/tmp/ok", target_host=bad, token=self.token)
            with self.assertRaises(ToolError):
                self.upload(local_file="/tmp/ok", remote_file="/tmp/ok", target_host=bad, token=self.token)

    def test_curl_commands_work_against_self_signed_certs_and_require_absolute_paths(self):
        with mock.patch.dict(os.environ, {"APPMESH_DAEMON_PUBLIC_URL": "https://daemon.example:6060"}), \
             mock.patch.object(appmesh_server, "get_http_headers", return_value={}):
            dl = self.download(remote_file="/tmp/a.txt", local_file="a.txt", token=self.token)
            ul = self.upload(local_file="a.txt", remote_file="/tmp/a.txt", token=self.token)
            self.assertIn("-k", _sh_argv(dl["command"]))
            self.assertIn("-k", _sh_argv(ul["command"]))
            for note in (dl["note"], ul["note"]):
                self.assertIn("/opt/appmesh/work/share", note)
                self.assertIn("absolute", note)
                self.assertIn("share/example.txt", note)
                self.assertIn("403", note)


class TestErrorHandlingAndForwarding(unittest.TestCase):
    def setUp(self):
        self.token = SimpleNamespace(token="bearer-xyz")

    def test_cancel_task_results_and_propagation(self):
        fn = _tool_fn(appmesh_server.cancel_task)
        fake_client = mock.Mock()
        with mock.patch.object(appmesh_server, "_client", return_value=fake_client):
            fake_client.cancel_task.return_value = True
            self.assertEqual(fn("app1", token=self.token), {"success": True})

            fake_client.cancel_task.return_value = False
            self.assertEqual(fn("app1", token=self.token), {"success": False, "message": "No pending task to cancel"})

            fake_client.cancel_task.side_effect = AppMeshAuthError("HTTP 403: Forbidden", 403)
            with self.assertRaises(ToolError) as ctx:
                fn("app1", token=self.token)
            self.assertEqual(str(ctx.exception), "HTTP 403: Forbidden")

    def test_get_app_output_error_status_raises_tool_error(self):
        fn = _tool_fn(appmesh_server.get_app_output)
        fake_client = mock.Mock()
        with mock.patch.object(appmesh_server, "_client", return_value=fake_client):
            fake_client.get_app_output.return_value = SimpleNamespace(
                status_code=HTTPStatus.FORBIDDEN,
                output="  " + ("x" * 400) + "  ",
                output_position=None,
                exit_code=None,
            )
            with self.assertRaises(ToolError) as ctx:
                fn("app1", token=self.token)
            self.assertEqual(str(ctx.exception), "HTTP 403: " + ("x" * 300))

            fake_client.get_app_output.return_value = SimpleNamespace(
                status_code=HTTPStatus.NOT_FOUND,
                output="   ",
                output_position=None,
                exit_code=None,
            )
            with self.assertRaises(ToolError) as ctx:
                fn("app1", token=self.token)
            self.assertEqual(str(ctx.exception), "HTTP 404")

    def test_delete_app_not_found_raises_tool_error(self):
        fn = _tool_fn(appmesh_server.delete_app)
        fake_client = mock.Mock()
        with mock.patch.object(appmesh_server, "_client", return_value=fake_client):
            fake_client.delete_app.return_value = False
            with self.assertRaises(ToolError) as ctx:
                fn("missing", token=self.token)
            self.assertEqual(str(ctx.exception), "HTTP 404: Application 'missing' not found")

            fake_client.delete_app.return_value = True
            self.assertEqual(fn("present", token=self.token), {"success": True})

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

    def test_app_tool_threads_target_host_into_client(self):
        fake_client = mock.Mock()
        fake_client.get_app.return_value = SimpleNamespace(to_dict=lambda: {"name": "a"})
        with mock.patch.object(appmesh_server, "_client", return_value=fake_client) as client_factory:
            fn = _tool_fn(appmesh_server.get_app)
            self.assertEqual(fn("a", target_host="appmesh_slave1", token=self.token), {"name": "a"})
            client_factory.assert_called_once_with(self.token, "appmesh_slave1")

            fn = _tool_fn(appmesh_server.list_apps)
            fake_client.list_apps.return_value = []
            self.assertEqual(fn(token=self.token), [])
            client_factory.assert_called_with(self.token, "")

    def test_tool_wrapper_converts_expected_errors_and_strips_internal_url(self):
        fn = _tool_fn(appmesh_server.get_app)
        fake_client = mock.Mock()
        with mock.patch.object(appmesh_server, "_client", return_value=fake_client):
            fake_client.get_app.side_effect = AppMeshRequestError(
                "HTTP request failed: 404 Client Error: Not Found for url: https://appmesh-master:6060/appmesh/apps/x: Not found"
            )
            with self.assertRaises(ToolError) as ctx:
                fn("x", token=self.token)
            self.assertEqual(str(ctx.exception), "HTTP request failed: 404 Client Error: Not Found: Not found")

            fake_client.get_app.side_effect = AppMeshAuthError(
                "403 Client Error: Forbidden for url: https://appmesh-master:6060/appmesh/apps"
            )
            with self.assertRaises(ToolError) as ctx:
                fn("x", token=self.token)
            self.assertEqual(str(ctx.exception), "403 Client Error: Forbidden")

            fake_client.get_app.side_effect = AppMeshRequestError(
                "HTTPSConnectionPool(host='appmesh-master', port=6060): Read timed out."
            )
            with self.assertRaises(ToolError) as ctx:
                fn("x", token=self.token)
            self.assertEqual(str(ctx.exception), "Read timed out.")

            fake_client.get_app.side_effect = ValueError("bad input")
            with self.assertRaises(ToolError) as ctx:
                fn("x", token=self.token)
            self.assertEqual(str(ctx.exception), "bad input")

            fake_client.get_app.side_effect = RuntimeError("unexpected bug")
            with self.assertRaises(RuntimeError):
                fn("x", token=self.token)

    def test_update_role_permission_set_annotation(self):
        fn = _tool_fn(appmesh_server.update_role)
        self.assertEqual(fn.__annotations__["permission_set"], list[str])


if __name__ == "__main__":
    unittest.main()
