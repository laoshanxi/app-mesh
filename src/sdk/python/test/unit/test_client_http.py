"""Unit tests for client_http error handling, delete_app, cancel_task, run_app ceiling,
sync-run follow pages, wait_for_run drain semantics, and lifecycle query handling."""

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import requests
from requests.structures import CaseInsensitiveDict

from appmesh.client_http import AppMeshClient, _error_detail
from appmesh.client_tcp import AppMeshClientTCP
from appmesh.client_wss import AppMeshClientWSS
from appmesh.exceptions import AppMeshAuthError, AppMeshConnectionError, AppMeshRequestError

_RUN_APP_NAME = "sync-run-instance"
_PROCESS_UUID = "proc-uuid-1"


def _make_response(status: int, body: bytes, reason: str = "", headers: dict = None, url: str = "") -> requests.Response:
    resp = requests.Response()
    resp.status_code = status
    resp.reason = reason
    resp.url = url
    resp.headers = CaseInsensitiveDict(headers or {})
    resp._content = body
    resp._content_consumed = True
    return resp


class TestErrorDetail(unittest.TestCase):
    def test_json_dict_message_and_error(self):
        self.assertEqual(_error_detail(_make_response(400, b'{"message": "bad input"}')), ": bad input")
        self.assertEqual(_error_detail(_make_response(400, b'{"error": "invalid_scope"}')), ": invalid_scope")
        self.assertEqual(_error_detail(_make_response(400, b'{"other": 1}')), "")

    def test_bare_json_string(self):
        resp = _make_response(502, b'"Failed to connect to forwarding host"')
        self.assertEqual(_error_detail(resp), ": Failed to connect to forwarding host")

    def test_json_null_list_number_and_plain_text(self):
        self.assertEqual(_error_detail(_make_response(500, b"null")), "")
        self.assertEqual(_error_detail(_make_response(500, b"[1, 2]")), ": [1, 2]")
        self.assertEqual(_error_detail(_make_response(500, b"42")), ": 42")
        self.assertEqual(_error_detail(_make_response(500, b"plain   error\ntext")), ": plain error text")


class TestDeleteAppAndCancelTask(unittest.TestCase):
    def _client(self) -> AppMeshClient:
        return AppMeshClient("https://internal.host:6060", ssl_verify=False, bearer_token="tok")

    def test_delete_app_ok_and_404(self):
        client = self._client()
        with mock.patch.object(client.session, "delete", return_value=_make_response(200, b"{}", "OK")):
            self.assertTrue(client.delete_app("a"))
        with mock.patch.object(client.session, "delete", return_value=_make_response(404, b'{"message": "missing"}', "Not Found")):
            self.assertFalse(client.delete_app("a"))

    def test_delete_app_raises_typed_errors_without_url_leak(self):
        client = self._client()
        resp403 = _make_response(403, b'{"message": "denied"}', "Forbidden", url="https://internal.host:6060/appmesh/apps/a")
        with mock.patch.object(client.session, "delete", return_value=resp403):
            with self.assertRaises(AppMeshAuthError) as ctx:
                client.delete_app("a")
        self.assertEqual(ctx.exception.status_code, 403)
        self.assertIn("denied", str(ctx.exception))
        self.assertNotIn("internal.host", str(ctx.exception))

        resp500 = _make_response(500, b'"upstream down"', "Internal Server Error", url="https://internal.host:6060/appmesh/apps/a")
        with mock.patch.object(client.session, "delete", return_value=resp500):
            with self.assertRaises(AppMeshRequestError) as ctx:
                client.delete_app("a")
        self.assertEqual(ctx.exception.status_code, 500)
        self.assertIn("upstream down", str(ctx.exception))
        self.assertNotIn("internal.host", str(ctx.exception))

    def test_cancel_task_200_208_and_errors(self):
        client = self._client()
        with mock.patch.object(client.session, "delete", return_value=_make_response(200, b"{}", "OK")):
            self.assertTrue(client.cancel_task("a"))
        with mock.patch.object(client.session, "delete", return_value=_make_response(208, b"{}", "Already Reported")):
            self.assertFalse(client.cancel_task("a"))
        with mock.patch.object(client.session, "delete", return_value=_make_response(401, b'{"message": "expired"}', "Unauthorized")):
            with self.assertRaises(AppMeshAuthError) as ctx:
                client.cancel_task("a")
        self.assertEqual(ctx.exception.status_code, 401)
        with mock.patch.object(client.session, "delete", return_value=_make_response(404, b'{"message": "no app"}', "Not Found")):
            with self.assertRaises(AppMeshRequestError) as ctx:
                client.cancel_task("a")
        self.assertEqual(ctx.exception.status_code, 404)
        with mock.patch.object(client.session, "delete", return_value=_make_response(502, b'"bad gateway"', "Bad Gateway")):
            with self.assertRaises(AppMeshRequestError) as ctx:
                client.cancel_task("a")
        self.assertEqual(ctx.exception.status_code, 502)
        self.assertIn("bad gateway", str(ctx.exception))


class TestCreateUploadTicket(unittest.TestCase):
    def test_posts_ticket_request_and_returns_reply(self):
        client = AppMeshClient("https://127.0.0.1:6060", ssl_verify=False, bearer_token="tok")
        reply = {"upload_url": "/appmesh/files/redeem", "method": "POST", "headers": {}, "expires_at": 1}
        resp = _make_response(200, json.dumps(reply).encode(), "OK")
        with mock.patch.object(client, "_request_http", return_value=resp) as request:
            self.assertEqual(client.create_upload_ticket("/tmp/a", overwrite=True), reply)
        request.assert_called_once_with(
            AppMeshClient._Method.POST,
            path="/appmesh/files/upload-url",
            body={"file_path": "/tmp/a", "overwrite": True},
        )


class TestRunAppSinglePageCeiling(unittest.TestCase):
    def _client(self) -> AppMeshClient:
        return AppMeshClient("https://127.0.0.1:6060", ssl_verify=False, bearer_token="tok")

    def test_single_page_over_limit_raises_on_raw_bytes(self):
        client = self._client()
        payload = "中中中中".encode("utf-8")
        resp = _make_response(200, payload, "OK", headers={"X-Exit-Code": "0", "Content-Type": "text/plain; charset=utf-8"})
        with mock.patch.object(client.session, "post", return_value=resp):
            with self.assertRaises(AppMeshRequestError) as ctx:
                client.run_app("echo hi", max_output_bytes=10)
        self.assertEqual(ctx.exception.status_code, 200)
        self.assertIn("max_output_bytes=10 (12 bytes)", str(ctx.exception))
        self.assertNotIn("600", str(ctx.exception))

    def test_single_page_equal_to_ceiling_succeeds(self):
        client = self._client()
        payload = "中中中中".encode("utf-8")
        resp = _make_response(200, payload, "OK", headers={"X-Exit-Code": "0", "Content-Type": "text/plain; charset=utf-8"})
        with mock.patch.object(client.session, "post", return_value=resp):
            code, out = client.run_app("echo hi", max_output_bytes=len(payload))
        self.assertEqual(code, 0)
        self.assertEqual(out, "中中中中")


class TestDefaultCADiscovery(unittest.TestCase):
    def _write_ca(self, base: Path, rel: str) -> Path:
        p = base / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("dummy-ca", encoding="utf-8")
        return p

    def test_precedence_and_trimming(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            env_ca = self._write_ca(root, "custom/ca.pem")
            work_ca = self._write_ca(root, "work/ssl/ca.pem")
            home_work_ca = self._write_ca(root, "home/work/ssl/ca.pem")
            home_ca = self._write_ca(root, "home/ssl/ca.pem")

            with mock.patch.dict(os.environ, {
                "APPMESH_CA": f"  {env_ca} \t",
                "APPMESH_WORK_DIR": str(root / "work"),
                "APPMESH_HOME": str(root / "home"),
            }, clear=True):
                self.assertEqual(AppMeshClient._resolve_ssl_verify(None), str(env_ca))

            with mock.patch.dict(os.environ, {
                "APPMESH_CA": "   ",
                "APPMESH_WORK_DIR": f" {root / 'work'} ",
                "APPMESH_HOME": str(root / "home"),
            }, clear=True):
                self.assertEqual(AppMeshClient._resolve_ssl_verify(None), str(work_ca))

            with mock.patch.dict(os.environ, {"APPMESH_HOME": f" {root / 'home'} "}, clear=True):
                self.assertEqual(AppMeshClient._resolve_ssl_verify(None), str(home_work_ca))
                home_work_ca.unlink()
                self.assertEqual(AppMeshClient._resolve_ssl_verify(None), str(home_ca))

    def test_appmesh_ca_fail_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            missing = str(Path(tmp) / "missing.pem")
            with mock.patch.dict(os.environ, {"APPMESH_CA": f" {missing} "}, clear=True):
                with self.assertRaises(ValueError):
                    AppMeshClient._resolve_ssl_verify(None)

    def test_platform_candidates_and_system_fallback(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            with mock.patch("appmesh.client_http.os.name", "posix"):
                with mock.patch("appmesh.client_http.os.path.exists",
                                side_effect=lambda p: p == "/opt/appmesh/work/ssl/ca.pem"):
                    self.assertEqual(AppMeshClient._resolve_ssl_verify(None), "/opt/appmesh/work/ssl/ca.pem")
                with mock.patch("appmesh.client_http.os.path.exists",
                                side_effect=lambda p: p == "/opt/appmesh/ssl/ca.pem"):
                    self.assertEqual(AppMeshClient._resolve_ssl_verify(None), "/opt/appmesh/ssl/ca.pem")
                with mock.patch("appmesh.client_http.os.path.exists", return_value=False):
                    self.assertIs(AppMeshClient._resolve_ssl_verify(None), True)

            with mock.patch("appmesh.client_http.os.name", "nt"):
                with mock.patch("appmesh.client_http.os.path.exists",
                                side_effect=lambda p: p == "c:/local/appmesh/work/ssl/ca.pem"):
                    self.assertEqual(AppMeshClient._resolve_ssl_verify(None), "c:/local/appmesh/work/ssl/ca.pem")
                with mock.patch("appmesh.client_http.os.path.exists",
                                side_effect=lambda p: p == "c:/local/appmesh/ssl/ca.pem"):
                    self.assertEqual(AppMeshClient._resolve_ssl_verify(None), "c:/local/appmesh/ssl/ca.pem")

    def test_dynamic_env_and_explicit_override(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ca1 = self._write_ca(root, "ca1.pem")
            ca2 = self._write_ca(root, "ca2.pem")
            with mock.patch.dict(os.environ, {"APPMESH_CA": str(ca1)}, clear=True):
                self.assertEqual(AppMeshClient._resolve_ssl_verify(None), str(ca1))
                os.environ["APPMESH_CA"] = str(ca2)
                self.assertEqual(AppMeshClient._resolve_ssl_verify(None), str(ca2))
                self.assertIs(AppMeshClient._resolve_ssl_verify(False), False)
                self.assertIs(AppMeshClient._resolve_ssl_verify(True), True)
                self.assertEqual(AppMeshClient._resolve_ssl_verify(str(ca1)), str(ca1))


class TestEmptySSLVerifyUsesAutoDiscovery(unittest.TestCase):
    def test_empty_or_whitespace_path_matches_auto_and_never_disables(self):
        with tempfile.TemporaryDirectory() as tmp:
            env_ca = Path(tmp) / "ca.pem"
            env_ca.write_text("dummy-ca", encoding="utf-8")
            with mock.patch.dict(os.environ, {"APPMESH_CA": str(env_ca)}, clear=True):
                for value in ("", "   ", "\t\n"):
                    with self.subTest(ssl_verify=value):
                        self.assertEqual(AppMeshClient._resolve_ssl_verify(value), str(env_ca))
                        client = AppMeshClient("https://127.0.0.1:6060", ssl_verify=value, bearer_token="tok")
                        try:
                            self.assertEqual(client.ssl_verify, str(env_ca))
                        finally:
                            client.close()

    def test_explicit_false_still_disables_verification(self):
        client = AppMeshClient("https://127.0.0.1:6060", ssl_verify=False, bearer_token="tok")
        try:
            self.assertIs(client.ssl_verify, False)
        finally:
            client.close()

    def test_plain_transport_ignores_empty_ca_path(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            for factory in (
                lambda: AppMeshClientTCP(("127.0.0.1", 6062), ssl_verify="", plain_transport=True, bearer_token="tok"),
                lambda: AppMeshClientWSS(("127.0.0.1", 6063), ssl_verify="  ", plain_transport=True, bearer_token="tok"),
            ):
                client = factory()
                try:
                    self.assertIs(client.ssl_verify, False)
                finally:
                    client.close()


class TestSyncRunFollowPages(unittest.TestCase):
    """Sync-run continuation pages: the cursor follows ``X-Output-Position`` per page and only
    an empty page ends the run — a short page (even one splitting a UTF-8 character) is not EOF."""

    def _client(self) -> AppMeshClient:
        return AppMeshClient("https://127.0.0.1:6060", ssl_verify=False, bearer_token="tok")

    @staticmethod
    def _truncated_sync_reply(body: bytes, position: int) -> requests.Response:
        resp = _make_response(200, body, "OK", headers={
            "X-Exit-Code": "0",
            "X-App-Name": _RUN_APP_NAME,
            "X-Output-Truncated": "1",
            "X-Output-Position": str(position),
            "Content-Type": "text/plain; charset=utf-8",
        })
        # A real transport derives .encoding from the Content-Type charset; a hand-built
        # Response leaves it unset and the tiny bodies here defeat charset detection.
        resp.encoding = "utf-8"
        return resp

    @staticmethod
    def _output_page(body: bytes, position=None) -> requests.Response:
        headers = {"Content-Type": "text/plain; charset=utf-8"}
        if position is not None:
            headers["X-Output-Position"] = str(position)
        return _make_response(200, body, "OK", headers=headers)

    def _run_sync(self, client: AppMeshClient, sync_reply: requests.Response, pages: list):
        """Serve ``pages`` on successive output GETs; return (exit_code, output, positions, deletes)."""
        positions = []
        responses = list(pages)

        def record_get(url, params=None, **kwargs):
            positions.append((params or {}).get("stdout_position"))
            return responses.pop(0)

        with mock.patch.object(client.session, "post", return_value=sync_reply), \
                mock.patch.object(client.session, "get", side_effect=record_get), \
                mock.patch.object(client.session, "delete",
                                  return_value=_make_response(200, b"{}", "OK")) as delete:
            exit_code, output = client.run_app("big output run", 60)
        return exit_code, output, positions, delete.call_count

    def test_cursor_follows_header_and_empty_page_ends_run(self):
        # A docker ns-cursor advances the position more than the returned body bytes.
        client = self._client()
        sync = self._truncated_sync_reply(b"a" * 10, position=99)
        pages = [self._output_page(b"tail", position=222), self._output_page(b"", position=222)]
        exit_code, output, positions, deletes = self._run_sync(client, sync, pages)
        self.assertEqual(exit_code, 0)
        self.assertEqual(output, "a" * 10 + "tail")
        self.assertEqual(positions, ["99", "222"])
        self.assertEqual(deletes, 1)

    def test_short_page_splitting_utf8_character_is_not_eof(self):
        client = self._client()
        first = "中".encode("utf-8")[:2]
        second = "中".encode("utf-8")[2:] + "文".encode("utf-8")
        sync = self._truncated_sync_reply(first, position=len(first))
        pages = [self._output_page(second, position=len(first) + len(second)), self._output_page(b"")]
        exit_code, output, positions, deletes = self._run_sync(client, sync, pages)
        self.assertEqual(exit_code, 0)
        self.assertEqual(output, "中文")
        self.assertEqual(positions, [str(len(first)), str(len(first) + len(second))])
        self.assertEqual(deletes, 1)

    def test_missing_position_header_falls_back_to_page_length(self):
        client = self._client()
        sync = self._truncated_sync_reply(b"a" * 8, position=8)
        pages = [self._output_page(b"tail"), self._output_page(b"", position=12)]
        with self.assertLogs("appmesh.client_http", level="WARNING") as logs:
            exit_code, output, positions, deletes = self._run_sync(client, sync, pages)
        self.assertEqual(exit_code, 0)
        self.assertEqual(output, "a" * 8 + "tail")
        self.assertEqual(positions, ["8", "12"])
        self.assertEqual(deletes, 1)
        self.assertTrue(any("Missing X-Output-Position" in message for message in logs.output), logs.output)

    def test_invalid_position_header_falls_back_to_page_length(self):
        client = self._client()
        sync = self._truncated_sync_reply(b"a" * 8, position=8)
        pages = [self._output_page(b"tail", position="not-a-number"), self._output_page(b"", position=12)]
        with self.assertLogs("appmesh.client_http", level="WARNING") as logs:
            exit_code, output, positions, deletes = self._run_sync(client, sync, pages)
        self.assertEqual(exit_code, 0)
        self.assertEqual(positions, ["8", "12"])
        self.assertEqual(deletes, 1)
        self.assertTrue(any("Invalid X-Output-Position" in message for message in logs.output), logs.output)


class TestWaitForRunDrainsOutput(unittest.TestCase):
    """wait_for_run: a failed output query raises with status and body before the handler sees
    anything, and the temporary run app is deleted only once the output is drained."""

    def _client(self) -> AppMeshClient:
        return AppMeshClient("https://127.0.0.1:6060", ssl_verify=False, bearer_token="tok")

    @staticmethod
    def _run_reply() -> requests.Response:
        return _make_response(200, json.dumps({"name": _RUN_APP_NAME, "process_uuid": _PROCESS_UUID}).encode(),
            "OK", headers={"Content-Type": "application/json"})

    @staticmethod
    def _output_page(body: bytes, position=None, exit_code=None) -> requests.Response:
        headers = {}
        if position is not None:
            headers["X-Output-Position"] = str(position)
        if exit_code is not None:
            headers["X-Exit-Code"] = str(exit_code)
        return _make_response(200, body, "OK", headers=headers)

    def test_drains_after_exit_code_before_delete(self):
        client = self._client()
        chunks = []
        positions = []
        pages = [
            self._output_page(b"partial output", position=14),
            self._output_page(b"", position=14, exit_code=0),
        ]

        def record_get(url, params=None, **kwargs):
            positions.append((params or {}).get("stdout_position"))
            return pages.pop(0)

        with mock.patch.object(client.session, "post", return_value=self._run_reply()), \
                mock.patch.object(client.session, "get", side_effect=record_get), \
                mock.patch.object(client.session, "delete",
                                  return_value=_make_response(200, b"{}", "OK")) as delete:
            run = client.run_app_nowait("echo hi", 60)
            code = client.wait_for_run(run, lambda data, position: chunks.append((data, position)), 20)
        self.assertEqual(code, 0)
        self.assertEqual(chunks, [("partial output", 0)])
        self.assertEqual(positions, [None, "14"])
        self.assertEqual(delete.call_count, 1)

    def test_exit_code_with_pending_chunk_keeps_polling_until_drained(self):
        client = self._client()
        chunks = []
        pages = [
            self._output_page(b"more", position=4, exit_code=0),
            self._output_page(b"", position=4, exit_code=0),
        ]
        with mock.patch.object(client.session, "post", return_value=self._run_reply()), \
                mock.patch.object(client.session, "get", side_effect=lambda url, params=None, **kw: pages.pop(0)), \
                mock.patch.object(client.session, "delete",
                                  return_value=_make_response(200, b"{}", "OK")) as delete:
            run = client.run_app_nowait("echo hi", 60)
            code = client.wait_for_run(run, lambda data, position: chunks.append((data, position)), 20)
        self.assertEqual(code, 0)
        self.assertEqual(chunks, [("more", 0)])
        self.assertEqual(delete.call_count, 1)

    def test_failed_output_query_raises_before_feeding_handler(self):
        client = self._client()
        chunks = []
        error_page = _make_response(503, b"daemon exploded", "Service Unavailable")
        with mock.patch.object(client.session, "post", return_value=self._run_reply()), \
                mock.patch.object(client.session, "get", return_value=error_page), \
                mock.patch.object(client.session, "delete",
                                  return_value=_make_response(200, b"{}", "OK")) as delete:
            run = client.run_app_nowait("echo hi", 60)
            with self.assertRaises(AppMeshConnectionError) as ctx:
                client.wait_for_run(run, lambda data, position: chunks.append((data, position)), 20)
        self.assertIn("503", str(ctx.exception))
        self.assertIn("daemon exploded", str(ctx.exception))
        self.assertEqual(chunks, [])
        self.assertEqual(delete.call_count, 0)


class TestRunLifecycleQuery(unittest.TestCase):
    """``lifecycle`` is sent only when positive: the daemon keeps its default exit-grace
    retention otherwise and clamps a window below ``max_time`` upward."""

    def _client(self) -> AppMeshClient:
        return AppMeshClient("https://127.0.0.1:6060", ssl_verify=False, bearer_token="tok")

    @staticmethod
    def _run_reply() -> requests.Response:
        return _make_response(200, json.dumps({"name": _RUN_APP_NAME, "process_uuid": _PROCESS_UUID}).encode(),
            "OK", headers={"Content-Type": "application/json"})

    def test_nowait_omits_lifecycle_when_not_positive(self):
        client = self._client()
        with mock.patch.object(client.session, "post", return_value=self._run_reply()) as post:
            for lifecycle in (None, 0, -5, "PT0S"):
                with self.subTest(lifecycle=lifecycle):
                    client.run_app_nowait("echo hi", 60, lifecycle)
                    self.assertEqual(post.call_args.kwargs["params"], {"timeout": "60"})
        with mock.patch.object(client.session, "post", return_value=self._run_reply()) as post:
            client.run_app_nowait("echo hi", 60, 30)
            self.assertEqual(post.call_args.kwargs["params"], {"timeout": "60", "lifecycle": "30"})

    def test_sync_run_omits_lifecycle_when_not_positive(self):
        client = self._client()
        reply = _make_response(200, b"ok", "OK", headers={"X-Exit-Code": "0", "Content-Type": "text/plain"})
        with mock.patch.object(client.session, "post", return_value=reply) as post:
            for lifecycle in (None, 0, -5):
                with self.subTest(lifecycle=lifecycle):
                    client.run_app("echo hi", 60, lifecycle)
                    self.assertEqual(post.call_args.kwargs["params"], {"sync": "1", "timeout": "60"})
        with mock.patch.object(client.session, "post", return_value=reply) as post:
            client.run_app("echo hi", 60, 30)
            self.assertEqual(post.call_args.kwargs["params"], {"sync": "1", "timeout": "60", "lifecycle": "30"})


if __name__ == "__main__":
    unittest.main()
