"""Unit tests for client_http error handling, delete_app, cancel_task, and run_app_sync ceiling."""

import unittest
from unittest import mock

import requests
from requests.structures import CaseInsensitiveDict

from appmesh.client_http import AppMeshClient, _error_detail
from appmesh.exceptions import AppMeshAuthError, AppMeshRequestError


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


class TestRunAppSyncSinglePageCeiling(unittest.TestCase):
    def _client(self) -> AppMeshClient:
        return AppMeshClient("https://127.0.0.1:6060", ssl_verify=False, bearer_token="tok")

    def test_single_page_over_limit_raises_on_raw_bytes(self):
        client = self._client()
        # 4 chars, 12 UTF-8 bytes: char count <= 10, raw byte count > 10.
        payload = "中中中中".encode("utf-8")
        resp = _make_response(200, payload, "OK", headers={"X-Exit-Code": "0", "Content-Type": "text/plain; charset=utf-8"})
        with mock.patch.object(client.session, "post", return_value=resp):
            with self.assertRaises(AppMeshRequestError) as ctx:
                client.run_app_sync("echo hi", max_output_bytes=10)
        self.assertEqual(ctx.exception.status_code, 200)
        self.assertIn("max_output_bytes=10 (12 bytes)", str(ctx.exception))
        self.assertNotIn("600", str(ctx.exception))

    def test_single_page_equal_to_ceiling_succeeds(self):
        client = self._client()
        payload = "中中中中".encode("utf-8")
        resp = _make_response(200, payload, "OK", headers={"X-Exit-Code": "0", "Content-Type": "text/plain; charset=utf-8"})
        with mock.patch.object(client.session, "post", return_value=resp):
            code, out = client.run_app_sync("echo hi", max_output_bytes=len(payload))
        self.assertEqual(code, 0)
        self.assertEqual(out, "中中中中")


if __name__ == "__main__":
    unittest.main()
