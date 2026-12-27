"""File-transfer contract tests for the /appmesh/files route (recent contract landings).

Pins the resource addressing and method dispatch (9799e6ce), the upload
commit-ACK semantics (004042e9), the X-File-Mode decimal-bits contract and its
out-of-range 400 boundary (58dfc63c, 9130fdbd), DELETE semantics (directory
DELETE answers 404 by design, 9130fdbd), overwrite commit behavior (c8129624),
the policy-denial message that separates a protected path from a missing one
(925680f9) and missing-directory auto-create. Complements FileTransferMixin in
_support/client_mixins.py, which owns the generic download/roundtrip/readonly
scenarios and the path-traversal refusals.

Three faces under test: the engine REST face (drogon, config.WSS_REST_PORT),
the front agent proxy face (config.BASE_URL) and the TCP file-socket transport
(config.TCP_PORT). With REST.FileAllowedBaseDir unset the daemon jail only
exchanges the work share area, so remote scratch paths live under
<share>/IT_FL_*; APPMESH_TEST_WORK_SHARE overrides the share root exactly like
the shared mixins do.

Usage:
    python3 src/sdk/python/test/integration/test_files_contract.py
    cd src/sdk/python/test && python3 -m unittest integration.test_files_contract
"""
import os
import shutil
import sys
import tempfile
import unittest
import uuid
from urllib.parse import quote

import requests

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.abspath(os.path.join(_HERE, "..")))        # test/  -> _support package
sys.path.insert(0, os.path.abspath(os.path.join(_HERE, "..", "..")))  # src/sdk/python -> appmesh
from appmesh import App, AppMeshClient, AppMeshClientTCP, AppMeshRequestError
from _support import config
from _support import ssl_shim  # noqa: F401  # APPMESH_TEST_SSL_VERIFY override for self-signed daemons
from _support import app_cleanup

# End the module at the app list it started with; one-shot run apps otherwise leak.
setUpModule = app_cleanup.setUpModule
tearDownModule = app_cleanup.tearDownModule

SHARE_ROOT = os.environ.get("APPMESH_TEST_WORK_SHARE", "/opt/appmesh/work/share")
ENGINE_URL = "https://127.0.0.1:{}".format(config.WSS_REST_PORT)  # drogon file routes
AGENT_URL = config.BASE_URL                                       # front agent proxy face
TCP_ADDRESS = ("127.0.0.1", config.TCP_PORT)
FILES_ROUTE = "/appmesh/files"
LARGE_BYTES = 4 * 1024 * 1024

# Daemon-side python one-liners; the bodies avoid quote characters because the
# command string is wrapped in double quotes (also valid on the cmd.exe shell).
_STAT_MODE_CODE = "import os,sys; print(oct(os.stat(sys.argv[1]).st_mode & 0o777))"
_LISTDIR_CODE = "import os,sys; print(chr(10).join(sorted(os.listdir(sys.argv[1]))))"
_RMTREE_CODE = "import shutil,sys; shutil.rmtree(sys.argv[1], ignore_errors=True)"

# Daemon-side python binary; a Windows daemon runs python.exe, not python3.
DAEMON_PY = "python" if sys.platform == "win32" else "python3"


def _ssl_verify():
    return AppMeshClient._resolve_ssl_verify(None)


def _bearer_headers():
    token = os.environ.get(config.ACCESS_TOKEN_ENV)
    if not token:
        raise RuntimeError("{} must contain a Dex access token".format(config.ACCESS_TOKEN_ENV))
    # Replay protection is enforced by default; each direct engine request needs
    # a fresh nonce.
    return {"Authorization": "Bearer " + token, "X-Nonce": uuid.uuid4().hex}


class FilesContractBase(unittest.TestCase):
    """Per-test remote scratch dir under the share area, engine-face client, raw helpers."""

    PREFIX = "IT_FL"

    def _remote_dir(self):
        return os.path.join(SHARE_ROOT, "{}_{}".format(self.PREFIX, self._testMethodName))

    def _remote(self, name):
        return os.path.join(self._remote_dir(), name)

    def _engine_client(self):
        client = AppMeshClient(base_url=ENGINE_URL)
        config.attach_test_bearer(client)
        return client

    def setUp(self):
        self._headers = _bearer_headers()
        self._local_dirs = []
        self.engine = self._engine_client()
        self._daemon_run(_RMTREE_CODE, self._remote_dir())

    def tearDown(self):
        try:
            self._daemon_run(_RMTREE_CODE, self._remote_dir())
        except Exception:
            pass
        try:
            self.engine.close()
        except Exception:
            pass
        for path in self._local_dirs:
            shutil.rmtree(path, ignore_errors=True)

    def _local_dir(self):
        path = tempfile.mkdtemp(prefix="itfl_")
        self._local_dirs.append(path)
        return path

    def _daemon_run(self, code, argument):
        """Run one python one-liner on the daemon host; returns (exit_code, output)."""
        command = '{} -c "{}" {}'.format(DAEMON_PY, code, argument)
        return self.engine.run_app(App({"command": command, "shell": True}), max_time=30)

    def _engine_request(self, method, remote=None, data=None, extra=None):
        headers = _bearer_headers()
        if remote is not None:
            headers["X-File-Path"] = quote(remote)
        if extra:
            headers.update(extra)
        return requests.request(method, ENGINE_URL + FILES_ROUTE, headers=headers, data=data,
                                verify=_ssl_verify(), timeout=60)


class TestFilesRouteContract(FilesContractBase):
    """Engine drogon face: method dispatch, mode contract, DELETE semantics, commit ACK."""

    PREFIX = "IT_FL_REST"

    def test_01_unsupported_methods_answer_404(self):
        """Only GET/POST/DELETE exist on /appmesh/files and GET/POST on the /ws alias (9799e6ce)."""
        remote = self._remote("f.txt")
        for method in ("PUT", "PATCH"):
            r = self._engine_request(method, remote, data=b"x")
            self.assertEqual(404, r.status_code, method)
            self.assertIn("Route not found", r.text)
        for method in ("PUT", "DELETE"):
            r = requests.request(method, ENGINE_URL + FILES_ROUTE + "/ws", headers=_bearer_headers(),
                                 data=b"x", verify=_ssl_verify(), timeout=30)
            self.assertEqual(404, r.status_code, method + " /ws")

    def test_02_resource_path_addressing_answers_404(self):
        """The file is addressed only by the X-File-Path header; path-addressed URLs miss."""
        for method in ("GET", "POST"):
            r = requests.request(method, ENGINE_URL + FILES_ROUTE + "/nested.txt",
                                 headers=_bearer_headers(), data=b"x", verify=_ssl_verify(), timeout=30)
            self.assertEqual(404, r.status_code, method)
            self.assertIn("Path not found", r.text)

    def test_03_missing_x_file_path_answers_400(self):
        """Every method needs the X-File-Path header; its absence is a 400, not a 404."""
        for method in ("GET", "POST", "DELETE"):
            r = self._engine_request(method, None, data=b"x" if method == "POST" else None)
            self.assertEqual(400, r.status_code, method)
            self.assertIn("X-File-Path", r.text)

    def test_04_options_preflight_answers_204(self):
        """The daemon's own CORS preflight for the file routes answers 204."""
        for url in (FILES_ROUTE, FILES_ROUTE + "/ws"):
            r = requests.options(ENGINE_URL + url, headers=_bearer_headers(), verify=_ssl_verify(), timeout=30)
            self.assertEqual(204, r.status_code, url)

    def test_05_multipart_rejected_raw_body_only(self):
        """The engine face takes the raw file body only; multipart is refused before any byte lands."""
        r = self._engine_request("POST", self._remote("f.txt"), data=b"x",
                                 extra={"Content-Type": "multipart/form-data; boundary=itfl"})
        self.assertEqual(400, r.status_code)
        self.assertIn("multipart", r.text)

    def test_06_download_missing_and_directory(self):
        """GET answers 404 for a missing file and 400 for an existing directory."""
        missing = self._remote("nope.txt")
        r = self._engine_request("GET", missing)
        self.assertEqual(404, r.status_code)
        nested = self._remote("d").rstrip(os.sep)  # upload below auto-creates this directory
        upload = self._engine_request("POST", os.path.join(nested, "f.txt"), data=b"dir-holder")
        self.assertEqual(201, upload.status_code)
        r = self._engine_request("GET", nested)
        self.assertEqual(400, r.status_code)
        self.assertIn("Path is not a regular file", r.text)

    def test_07_upload_autocreates_missing_directories(self):
        """An upload into a missing directory creates it and the 201 body carries status/file/size."""
        remote = os.path.join(self._remote_dir(), "deep", "nest", "f.txt")
        body = b"auto-create"
        r = self._engine_request("POST", remote, data=body)
        self.assertEqual(201, r.status_code)
        payload = r.json()
        self.assertEqual("success", payload["status"])
        self.assertEqual("f.txt", payload["file"])
        self.assertEqual(len(body), payload["size"])
        downloaded = self._engine_request("GET", remote)
        self.assertEqual(body, downloaded.content)

    def test_08_commit_ack_response_follows_full_commit(self):
        """After the upload response the file is already committed: size and bytes read back whole (004042e9)."""
        body = bytes(range(256)) * 1024
        remote = self._remote("ack.bin")
        r = self._engine_request("POST", remote, data=body)
        self.assertEqual(201, r.status_code)
        self.assertEqual(len(body), r.json()["size"])
        downloaded = self._engine_request("GET", remote)
        self.assertEqual(200, downloaded.status_code)
        self.assertEqual(str(len(body)), downloaded.headers["Content-Length"])
        self.assertEqual(body, downloaded.content)

    def test_09_invalid_x_file_mode_rejected_without_commit(self):
        """Out-of-range or non-decimal modes answer 400 and leave no file behind (58dfc63c, 9130fdbd)."""
        for mode in ("99999", "-1", "abc", "755", "512", "1e2"):
            remote = self._remote("mode_{}.txt".format(mode))
            r = self._engine_request("POST", remote, data=b"x", extra={"X-File-Mode": mode})
            self.assertEqual(400, r.status_code, mode)
            self.assertIn("Invalid X-File-Mode", r.text, mode)
            self.assertEqual(404, self._engine_request("GET", remote).status_code, mode)

    @unittest.skipIf(sys.platform == "win32", "POSIX permission bits: a Windows daemon cannot stat an octal mode")
    def test_10_valid_x_file_mode_preserved(self):
        """Decimal permission bits 0-511 are applied and echoed by the download metadata headers."""
        expectations = {"493": "0o755", "416": "0o640", "511": "0o777"}
        for mode, octal in expectations.items():
            remote = self._remote("mode_{}.txt".format(mode))
            r = self._engine_request("POST", remote, data=b"mode", extra={"X-File-Mode": mode})
            self.assertEqual(201, r.status_code, mode)
            downloaded = self._engine_request("GET", remote)
            self.assertEqual(mode, downloaded.headers.get("x-file-mode"), mode)
        rc, output = self._daemon_run(_STAT_MODE_CODE, self._remote("mode_493.txt"))
        self.assertEqual(0, rc, output)
        self.assertEqual("0o755", output.strip())

    def test_11_delete_semantics(self):
        """DELETE removes a file (then it reads 404); a directory and a missing path answer 404 (9130fdbd)."""
        remote = self._remote("gone.txt")
        self.assertEqual(201, self._engine_request("POST", remote, data=b"bye").status_code)
        r = self._engine_request("DELETE", remote)
        self.assertEqual(200, r.status_code)
        self.assertEqual(404, self._engine_request("GET", remote).status_code)
        self.assertEqual(404, self._engine_request("DELETE", remote).status_code)
        self.assertEqual(404, self._engine_request("DELETE", self._remote_dir()).status_code)

    def test_12_overwrite_wins_without_partial_state(self):
        """Overwrite replaces atomically: second content wins, no 409 without the header, no temp residue (c8129624)."""
        remote = self._remote("f.txt")
        first, second = b"first-content", b"second-content-is-longer"
        self.assertEqual(201, self._engine_request("POST", remote, data=first).status_code)
        conflict = self._engine_request("POST", remote, data=second)
        self.assertEqual(409, conflict.status_code)
        self.assertEqual(first, self._engine_request("GET", remote).content)
        replaced = self._engine_request("POST", remote, data=second, extra={"X-File-Overwrite": "true"})
        self.assertEqual(201, replaced.status_code)
        self.assertEqual(len(second), replaced.json()["size"])
        self.assertEqual(second, self._engine_request("GET", remote).content)
        rc, output = self._daemon_run(_LISTDIR_CODE, self._remote_dir())
        self.assertEqual(0, rc, output)
        self.assertEqual(["f.txt"], output.split())

    def test_13_large_file_roundtrip_bytes_exact(self):
        """A >2MiB upload streams to disk and downloads back byte-identical."""
        body = os.urandom(LARGE_BYTES)
        remote = self._remote("large.bin")
        r = self._engine_request("POST", remote, data=body)
        self.assertEqual(201, r.status_code)
        self.assertEqual(LARGE_BYTES, r.json()["size"])
        downloaded = self._engine_request("GET", remote)
        self.assertEqual(LARGE_BYTES, len(downloaded.content))
        self.assertEqual(body, downloaded.content)

    def test_14_policy_denial_distinguishable_from_missing_path(self):
        """A jail-protected path answers 403 'File path is not allowed' (925680f9);
        a missing file inside the share stays 404 - the two cases stay legible."""
        protected = "/etc/hostname"
        for method in ("GET", "DELETE"):
            r = self._engine_request(method, protected)
            self.assertEqual(403, r.status_code, method)
            self.assertIn("File path is not allowed", r.text, method)
            self.assertNotIn("not found", r.text.lower(), method)
        r = self._engine_request("POST", "/etc/IT_FL_policy_probe.txt", data=b"x")
        self.assertEqual(403, r.status_code)
        self.assertIn("File path is not allowed", r.text)
        missing = self._remote("policy_missing.txt")
        r = self._engine_request("GET", missing)
        self.assertEqual(404, r.status_code)
        self.assertIn("not found", r.text.lower())
        self.assertNotIn("not allowed", r.text.lower())


class TestFilesAgentProxyFace(FilesContractBase):
    """Front agent face (config.BASE_URL): multipart dispatch, SDK commit-ACK and overwrite flow."""

    PREFIX = "IT_FL_AGENT"

    def setUp(self):
        super().setUp()
        self.agent = AppMeshClient(base_url=AGENT_URL)
        config.attach_test_bearer(self.agent)

    def tearDown(self):
        try:
            self.agent.close()
        except Exception:
            pass
        super().tearDown()

    def test_20_multipart_file_part_is_extracted(self):
        """Unlike the engine face, the agent face extracts the 'file' part of a multipart upload."""
        remote = self._remote("mp.txt")
        payload = b"multipart-bytes"
        r = requests.post(AGENT_URL + FILES_ROUTE,
                          headers={**_bearer_headers(), "X-File-Path": quote(remote)},
                          files={"file": ("part.txt", payload)}, verify=_ssl_verify(), timeout=60)
        self.assertEqual(200, r.status_code, r.text[:200])
        downloaded = requests.get(AGENT_URL + FILES_ROUTE,
                                  headers={**_bearer_headers(), "X-File-Path": quote(remote)},
                                  verify=_ssl_verify(), timeout=30)
        self.assertEqual(payload, downloaded.content)

    def test_21_sdk_roundtrip_commit_ack(self):
        """After upload_file returns, the file downloads whole and carries the download headers."""
        local_dir = self._local_dir()
        local = os.path.join(local_dir, "src.bin")
        payload = b"commit-ack-payload" * 100
        with open(local, "wb") as fp:
            fp.write(payload)
        remote = self._remote("round.bin")
        self.assertIsNone(self.agent.upload_file(local_file=local, remote_file=remote))
        target = os.path.join(local_dir, "dst.bin")
        self.assertIsNone(self.agent.download_file(remote_file=remote, local_file=target))
        with open(target, "rb") as fp:
            self.assertEqual(payload, fp.read())
        r = self._engine_request("GET", remote)
        self.assertEqual(200, r.status_code)
        self.assertIn("attachment", r.headers.get("Content-Disposition", ""))

    def test_22_sdk_conflict_then_overwrite(self):
        """upload_file refuses an existing destination with 409 and replaces it only with overwrite=True."""
        local_dir = self._local_dir()
        remote = self._remote("ow.bin")
        first, second = b"first", b"second-wins"
        local = os.path.join(local_dir, "src.bin")
        with open(local, "wb") as fp:
            fp.write(first)
        self.assertIsNone(self.agent.upload_file(local_file=local, remote_file=remote))
        with open(local, "wb") as fp:
            fp.write(second)
        with self.assertRaises(AppMeshRequestError) as ctx:
            self.agent.upload_file(local_file=local, remote_file=remote)
        self.assertEqual(409, ctx.exception.status_code)
        self.assertEqual(first, self._engine_request("GET", remote).content)
        self.assertIsNone(self.agent.upload_file(local_file=local, remote_file=remote, overwrite=True))
        self.assertEqual(second, self._engine_request("GET", remote).content)

    def test_23_sdk_download_missing_404(self):
        """download_file of a missing remote path raises AppMeshRequestError with status 404."""
        with self.assertRaises(AppMeshRequestError) as ctx:
            self.agent.download_file(remote_file=self._remote("nope.txt"), local_file="unused.local")
        self.assertEqual(404, ctx.exception.status_code)

    def test_24_agent_delete_contract(self):
        """DELETE through the agent matches the engine: 200 for a file, 404 for a directory or missing path."""
        remote = self._remote("gone.txt")
        self.assertIsNone(self.agent.upload_file(
            local_file=self._write_local(b"bye"), remote_file=remote))
        r = requests.delete(AGENT_URL + FILES_ROUTE,
                            headers={**_bearer_headers(), "X-File-Path": quote(remote)},
                            verify=_ssl_verify(), timeout=30)
        self.assertEqual(200, r.status_code)
        for path in (remote, self._remote_dir(), self._remote("never.txt")):
            r = requests.delete(AGENT_URL + FILES_ROUTE,
                                headers={**_bearer_headers(), "X-File-Path": quote(path)},
                                verify=_ssl_verify(), timeout=30)
            self.assertEqual(404, r.status_code, path)

    def test_25_agent_large_file_roundtrip_bytes_exact(self):
        """A >2MiB payload survives the agent staging path byte-identically."""
        local_dir = self._local_dir()
        payload = os.urandom(3 * 1024 * 1024)
        local = os.path.join(local_dir, "large.bin")
        with open(local, "wb") as fp:
            fp.write(payload)
        remote = self._remote("large.bin")
        self.assertIsNone(self.agent.upload_file(local_file=local, remote_file=remote))
        target = os.path.join(local_dir, "large.dst")
        self.assertIsNone(self.agent.download_file(remote_file=remote, local_file=target))
        with open(target, "rb") as fp:
            self.assertEqual(payload, fp.read())

    def test_26_malformed_multipart_leaves_no_residue(self):
        """A rejected multipart upload answers an error and stages no residue file.

        The daemon auto-creates the requested destination directory at request
        time (test_07 semantics), so only that directory may appear; the agent's
        uuid-named staging file must never surface in the share.
        """
        before = self._share_entries()
        headers = {**_bearer_headers(),
                   "X-File-Path": quote(self._remote("bad.txt")),
                   "Content-Type": "multipart/form-data; boundary=itfl"}
        r = requests.post(AGENT_URL + FILES_ROUTE, headers=headers, data=b"junk",
                          verify=_ssl_verify(), timeout=30)
        self.assertNotEqual(200, r.status_code)
        created = set(self._share_entries()) - set(before)
        self.assertTrue(created <= {os.path.basename(self._remote_dir())},
                        "unexpected staging residue: %s" % sorted(created))

    def _share_entries(self):
        rc, output = self._daemon_run(_LISTDIR_CODE, SHARE_ROOT)
        self.assertEqual(0, rc, output)
        return output.split()

    def _write_local(self, payload):
        local = os.path.join(self._local_dir(), "in.bin")
        with open(local, "wb") as fp:
            fp.write(payload)
        return local


class TestFilesTcpTransport(FilesContractBase):
    """TCP file-socket transport: commit ACK wait, conflict surface, mode preservation, chunking."""

    PREFIX = "IT_FL_TCP"

    def setUp(self):
        super().setUp()
        self.tcp = AppMeshClientTCP(tcp_address=TCP_ADDRESS, rest_port=config.WSS_REST_PORT)
        config.attach_test_bearer(self.tcp)

    def tearDown(self):
        try:
            self.tcp.close()
        except Exception:
            pass
        super().tearDown()

    def test_30_upload_commit_ack_and_readback(self):
        """A TCP upload returns only after the daemon committed; both faces read the whole bytes (004042e9)."""
        payload = b"tcp-commit-ack" * 4096
        remote = self._remote("tcp.bin")
        self.assertIsNone(self.tcp.upload_file(local_file=self._write_local(payload), remote_file=remote))
        self.assertEqual(payload, self._engine_request("GET", remote).content)
        target = os.path.join(self._local_dir(), "tcp.dst")
        self.assertIsNone(self.tcp.download_file(remote_file=remote, local_file=target))
        with open(target, "rb") as fp:
            self.assertEqual(payload, fp.read())

    def test_31_conflict_then_overwrite(self):
        """The TCP face surfaces the daemon's 409 for an existing destination; overwrite replaces atomically."""
        remote = self._remote("tcp.bin")
        first, second = b"tcp-first", b"tcp-second-wins"
        local = self._write_local(first)
        self.assertIsNone(self.tcp.upload_file(local_file=local, remote_file=remote))
        with open(local, "wb") as fp:
            fp.write(second)
        with self.assertRaises(AppMeshRequestError) as ctx:
            self.tcp.upload_file(local_file=local, remote_file=remote)
        self.assertEqual(409, ctx.exception.status_code)
        target = os.path.join(self._local_dir(), "first.dst")
        self.assertIsNone(self.tcp.download_file(remote_file=remote, local_file=target))
        with open(target, "rb") as fp:
            self.assertEqual(first, fp.read())
        self.assertIsNone(self.tcp.upload_file(local_file=local, remote_file=remote, overwrite=True))
        target2 = os.path.join(self._local_dir(), "second.dst")
        self.assertIsNone(self.tcp.download_file(remote_file=remote, local_file=target2))
        with open(target2, "rb") as fp:
            self.assertEqual(second, fp.read())

    def test_32_download_missing_404(self):
        """A missing remote path answers 404 over TCP instead of an empty transfer."""
        with self.assertRaises(AppMeshRequestError) as ctx:
            self.tcp.download_file(remote_file=self._remote("nope.txt"),
                                   local_file=os.path.join(self._local_dir(), "unused"))
        self.assertEqual(404, ctx.exception.status_code)

    @unittest.skipIf(sys.platform == "win32", "X-File-Mode preservation needs POSIX permission bits, absent on Windows")
    def test_33_preserve_permissions_carries_x_file_mode(self):
        """preserve_permissions rides X-File-Mode to the daemon and the mode is preserved (58dfc63c)."""
        local = self._write_local(b"mode-payload")
        os.chmod(local, 0o640)
        remote = self._remote("mode.bin")
        self.assertIsNone(self.tcp.upload_file(local_file=local, remote_file=remote,
                                               preserve_permissions=True, overwrite=True))
        r = self._engine_request("GET", remote)
        self.assertEqual("416", r.headers.get("x-file-mode"))  # 416 == 0o640 decimal
        rc, output = self._daemon_run(_STAT_MODE_CODE, remote)
        self.assertEqual(0, rc, output)
        self.assertEqual("0o640", output.strip())

    def test_34_large_file_roundtrip_bytes_exact(self):
        """A >2MiB TCP upload is chunked over the file socket and reads back byte-identical."""
        payload = os.urandom(LARGE_BYTES)
        remote = self._remote("large.bin")
        self.assertIsNone(self.tcp.upload_file(local_file=self._write_local(payload), remote_file=remote))
        target = os.path.join(self._local_dir(), "large.dst")
        self.assertIsNone(self.tcp.download_file(remote_file=remote, local_file=target))
        with open(target, "rb") as fp:
            self.assertEqual(payload, fp.read())

    def _write_local(self, payload):
        local = os.path.join(self._local_dir(), "in.bin")
        with open(local, "wb") as fp:
            fp.write(payload)
        return local


if __name__ == "__main__":
    unittest.main()
