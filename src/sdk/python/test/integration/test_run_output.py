"""Run output/input contract integration tests pinning the recent sync-run semantics.

Covers: >5MiB sync-run output assembled by SDK page continuation (5 MiB pages),
the wire truncation headers (X-Output-Truncated / X-Output-Position / X-App-Name),
the stdout_index validation gates, the stdin run contract, non-shell argv
semantics, the shell working-dir cd quoting (paths with spaces), and the SSE
flood regression (bugs 21/22: ordered delivery, UTF-8 seams, reasoned end, pacing).

Usage:
    python3 src/sdk/python/test/integration/test_run_output.py
    cd src/sdk/python/test && python3 -m unittest integration.test_run_output
"""
import os
import sys
import threading
import time
import unittest
from unittest import TestCase

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.abspath(os.path.join(_HERE, "..")))
sys.path.insert(0, os.path.abspath(os.path.join(_HERE, "..", "..")))
from appmesh import AppMeshClient, App, AppMeshRequestError
from _support import ssl_shim  # noqa: F401  # APPMESH_TEST_SSL_VERIFY override for self-signed daemons
from _support import config
from _support import app_cleanup

setUpModule = app_cleanup.setUpModule
tearDownModule = app_cleanup.tearDownModule

PAGE_BYTES = 5 * 1024 * 1024
BIG_RUN_LINES = 98304
BIG_RUN_LINE_BYTES = 64
SEAM_LINE = PAGE_BYTES // BIG_RUN_LINE_BYTES

BIG_RUN_COMMAND = ('python3 -c "import sys; w=sys.stdout.write; '
                   f'[w(\'IT%07d|%s\\n\' % (i, \'y\' * 53)) for i in range(1, {BIG_RUN_LINES + 1})]"')
BIG_RUN_EXPECTED = "".join("IT%07d|%s\n" % (i, "y" * 53) for i in range(1, BIG_RUN_LINES + 1))

BAD_STDOUT_INDEX_MESSAGE = "stdout_index must be a non-negative integer"

# Medium (not 77 MB) flood: enough to overflow the pre-attach backlog and cross
# many 256 KB page seams, with multibyte filler to pin UTF-8 boundary handling.
SSE_FLOOD_LINES = 4000
SSE_FLOOD_FILLER = "é" * 6 + "y" * 1180
SSE_FLOOD_COMMAND = ('python3 -c "import sys; w=sys.stdout.write; '
                     f"[w('L%09d|{SSE_FLOOD_FILLER}\\n' % (i,)) "
                     f"for i in range(1, {SSE_FLOOD_LINES + 1})]\"")
SSE_FLOOD_EXPECTED = "".join("L%09d|%s\n" % (i, SSE_FLOOD_FILLER) for i in range(1, SSE_FLOOD_LINES + 1))

DAEMON_PY = "python" if sys.platform == "win32" else "python3"


def poll_until(predicate, deadline_seconds, interval=0.5):
    """Poll predicate() until truthy; returns its last value."""
    end = time.monotonic() + deadline_seconds
    value = predicate()
    while not value and time.monotonic() < end:
        time.sleep(interval)
        value = predicate()
    return value


class RunOutputContractTest(TestCase):
    """Pins the run output/input wire contract on the HTTP transport."""

    def setUp(self):
        self.client = AppMeshClient(base_url=config.BASE_URL)
        config.attach_test_bearer(self.client)
        self.addCleanup(self._close_client)

    def _close_client(self):
        try:
            self.client.close()
        except Exception:
            pass

    def _register_sleep_app(self, name, seconds=20, **extra):
        definition = {"command": "sleep %d" % seconds, "name": name, "shell": True}
        definition.update(extra)
        self.client.register_app(App(definition))
        self.addCleanup(self._delete_app, name)
        return name

    def _delete_app(self, name):
        if not name:
            return
        try:
            self.client.delete_app(name)
        except Exception:
            pass

    def _run_shell(self, command, max_time=30):
        exit_code, output = self.client.run_app(command, max_time=max_time)
        return exit_code, output


    @unittest.skipIf(sys.platform == "win32", "byte-exact LF page assertions; Windows child stdout keeps CRLF")
    def test_10_run_app_gt_5mib_output_assembled_by_sdk_pagination(self):
        """run_app() over a 6 MiB output must stitch every page: full content, no dup/gap."""
        exit_code, output = self.client.run_app(BIG_RUN_COMMAND, max_time=90)
        self.assertEqual(0, exit_code)
        self.assertEqual(BIG_RUN_LINES * BIG_RUN_LINE_BYTES, len(output.encode()))
        self.assertEqual(BIG_RUN_EXPECTED, output)
        lines = output.splitlines()
        self.assertEqual(BIG_RUN_LINES, len(lines))
        self.assertEqual("IT%07d|%s" % (SEAM_LINE, "y" * 53), lines[SEAM_LINE - 1])
        self.assertEqual("IT%07d|%s" % (SEAM_LINE + 1, "y" * 53), lines[SEAM_LINE])

    @unittest.skipIf(sys.platform == "win32", "byte-exact LF page assertions; Windows child stdout keeps CRLF")
    def test_11_sync_run_truncation_headers_and_page_seam_on_wire(self):
        """Raw sync run: full page carries the truncation headers; continuation completes it."""
        retained_run = {}
        self.addCleanup(lambda: self._delete_app(retained_run.get("name", "")))
        resp = self.client._request_http(
            AppMeshClient._Method.POST,
            path="/appmesh/apps/run",
            body=App({"command": BIG_RUN_COMMAND, "shell": True}).to_dict(),
            query={"sync": "1", "timeout": "90", "lifecycle": "120"},
        )
        self.assertEqual(200, resp.status_code)
        self.assertEqual("0", resp.headers.get("X-Exit-Code"))
        run_name = resp.headers.get("X-App-Name")
        retained_run["name"] = run_name
        self.assertTrue(run_name)
        self.assertEqual("1", resp.headers.get("X-Output-Truncated"))
        self.assertEqual(str(PAGE_BYTES), resp.headers.get("X-Output-Position"))
        self.assertEqual(PAGE_BYTES, len(resp.content))
        self.assertEqual(BIG_RUN_EXPECTED[:PAGE_BYTES].encode(), resp.content)
        view = self.client._request_http(AppMeshClient._Method.GET,
                                         path="/appmesh/apps/%s/output" % run_name)
        self.assertEqual(PAGE_BYTES, len(view.content))
        page2 = self.client._request_http(
            AppMeshClient._Method.GET,
            path="/appmesh/apps/%s/output" % run_name,
            query={"stdout_position": str(PAGE_BYTES)},
        )
        self.assertEqual("0", page2.headers.get("X-Exit-Code"))
        tail = BIG_RUN_EXPECTED[PAGE_BYTES:].encode()
        self.assertEqual(tail, page2.content)
        self.assertEqual(BIG_RUN_EXPECTED.encode(), resp.content + page2.content)


    def test_12_stdout_index_negative_rejected_400(self):
        """stdout_index=-1 is a client typo: 400, never a silent page-0 read."""
        name = self._register_sleep_app("IT_OP_STDOUT_IDX_NEG")
        out = self.client.get_app_output(name, stdout_index=-1)
        self.assertEqual(400, out.status_code)
        self.assertIn(BAD_STDOUT_INDEX_MESSAGE, out.output)
        raw = self.client._request_http(AppMeshClient._Method.GET,
                                        path="/appmesh/apps/%s/output" % name,
                                        query={"stdout_index": "-1"}, raise_on_fail=False)
        self.assertEqual(400, raw.status_code)
        self.assertIn(BAD_STDOUT_INDEX_MESSAGE, raw.text)

    def test_13_stdout_index_non_integer_rejected_400(self):
        """Non-integer stdout_index used to silently parse as page 0; now a 400."""
        name = self._register_sleep_app("IT_OP_STDOUT_IDX_ABC")
        for bad in ("abc", "1.5"):
            raw = self.client._request_http(AppMeshClient._Method.GET,
                                            path="/appmesh/apps/%s/output" % name,
                                            query={"stdout_index": bad}, raise_on_fail=False)
            self.assertEqual(400, raw.status_code, "stdout_index=%s" % bad)
            self.assertIn(BAD_STDOUT_INDEX_MESSAGE, raw.text, "stdout_index=%s" % bad)

    def test_14_stdout_index_out_of_range_404(self):
        """A well-formed stdout_index beyond the retained slots names no output: 404."""
        name = self._register_sleep_app("IT_OP_STDOUT_IDX_RANGE")
        out = self.client.get_app_output(name, stdout_index=9)
        self.assertEqual(404, out.status_code)
        self.assertIn("no such index <9>", out.output)


    @unittest.skipIf(sys.platform == "win32", "the Windows stdin-pipe platform rejection answers before the metadata-conflict check")
    def test_15_run_stdin_rewire_conflicts_with_launch_metadata_400(self):
        """Rewiring stdin:pipe onto an existing app whose metadata feeds stdin is a 400."""
        base = "IT_OP_STDIN_META"
        self.client.register_app(App({"command": "echo meta-app", "name": base, "shell": True,
                                      "metadata": "launch-payload"}))
        self.addCleanup(self._delete_app, base)
        with self.assertRaises(AppMeshRequestError) as ctx:
            self.client.run_app(App({"name": base, "stdin": "pipe"}), max_time=30)
        self.assertEqual(400, ctx.exception.status_code)
        self.assertIn("stdin pipe cannot be combined with launch metadata", str(ctx.exception))

    def test_16_send_input_without_declared_stdin_pipe_rejected_409(self):
        """send_input on an app that never declared stdin: pipe is a conflict, not a write."""
        name = self._register_sleep_app("IT_OP_STDIN_NONE")
        with self.assertRaises(AppMeshRequestError) as ctx:
            self.client.send_input(name, "hello")
        self.assertEqual(409, ctx.exception.status_code)
        self.assertIn("stdin is not piped for this application", str(ctx.exception))

    @unittest.skipIf(sys.platform == "win32", "stdin pipe is not supported on Windows")
    def test_17_stdin_pipe_end_to_end_python_reads_sys_stdin(self):
        """A stdin:pipe app converses: injected bytes reach python3 sys.stdin, EOF ends it."""
        name = "IT_OP_STDIN_PIPE"
        self.client.register_app(App({
            "name": name,
            "command": "python3 -c 'import sys; print(\"got:\" + sys.stdin.read())'",
            "shell": True,
            "stdin": "pipe",
            "permission": 0,
        }))
        self.addCleanup(self._delete_app, name)
        sent = False
        deadline = time.monotonic() + 10
        while not sent and time.monotonic() < deadline:
            try:
                self.client.send_input(name, "IT-OP-stdin-payload\n", close=True)
                sent = True
            except AppMeshRequestError:
                time.sleep(0.5)
        self.assertTrue(sent, "send_input never accepted: process did not start")

        def got_output():
            out = self.client.get_app_output(name)
            return out if ("got:IT-OP-stdin-payload" in out.output and out.exit_code is not None) else None

        out = poll_until(got_output, 15)
        self.assertIsNotNone(out, "python3 echo never appeared in stdout")
        self.assertEqual(0, out.exit_code)
        self.assertIn("got:IT-OP-stdin-payload\n", out.output)


    @unittest.skipIf(sys.platform == "win32", "argv mode needs POSIX coreutils (echo/wc) and exact LF output")
    def test_18_non_shell_command_is_argv_without_shell_semantics(self):
        """shell: false tokenizes the command: metacharacters are literal argv, not operators."""
        exit_code, output = self.client.run_app(App({"command": "echo a && echo b", "shell": False}),
                                                max_time=30)
        self.assertEqual(0, exit_code)
        self.assertEqual("a && echo b\n", output)
        exit_code, output = self.client.run_app(App({"command": "echo x | wc -c", "shell": False}),
                                                max_time=30)
        self.assertEqual(0, exit_code)
        self.assertEqual("x | wc -c\n", output)
        exit_code, output = self._run_shell("echo a && echo b")
        self.assertEqual(0, exit_code)
        self.assertEqual("a\nb\n", output)


    @unittest.skipIf(sys.platform == "win32", "POSIX-only: /tmp paths, mkdir -p/pwd/rm -rf and sh quoting semantics")
    def test_19_working_dir_with_space_shell_cd_quoting(self):
        """A working_dir with spaces must survive the generated script's quoted cd."""
        work_dir = "/tmp/IT_OP_wd space"
        original_sandbox = self.client.get_config().get("Sandbox") or {}
        self.addCleanup(lambda: self.client.set_config({
            "Sandbox": {"Enable": bool(original_sandbox.get("Enable", True)),
                        "Mode": original_sandbox.get("Mode") or "write"}}))
        self.client.set_config({"Sandbox": {"Enable": False, "Mode": "off"}})
        self.assertEqual(0, self._run_shell("mkdir -p '%s'" % work_dir)[0])
        name = "IT_OP_WD_SPACE"
        try:
            self.client.register_app(App({"command": "pwd", "name": name, "shell": True,
                                          "working_dir": work_dir}))
            self.addCleanup(self._delete_app, name)
            exit_code, output = self.client.run_app(App({"name": name}), max_time=30)
            self.assertEqual(0, exit_code)
            self.assertEqual(work_dir + "\n", output)
            exit_code, output = self._run_shell('cd "%s" && pwd' % work_dir)
            self.assertEqual(0, exit_code)
            self.assertEqual(work_dir + "\n", output)
        finally:
            self._run_shell("rm -rf '%s'" % work_dir)


    @unittest.skipIf(sys.platform == "win32", "asserts exact LF output; Windows python emits CRLF")
    def test_20_run_app_exit_code_tuple_nonzero(self):
        """run_app() returns (exit_code, output) with non-zero codes propagated."""
        exit_code, output = self._run_shell("exit 7")
        self.assertEqual(7, exit_code)
        self.assertEqual("", output)
        exit_code, output = self._run_shell('python3 -c "import sys; print(\'before-exit\'); sys.exit(3)"')
        self.assertEqual(3, exit_code)
        self.assertEqual("before-exit\n", output)


    def test_21_negative_run_timeout_waits_like_zero_never_abs_kills(self):
        """A negative run timeout is not abs(): the run outlives |timeout| and finishes.

        The CLI maps timeout<0 to "wait until exit" (c455d51c); on the wire a
        negative query timeout folds to the daemon default (no early kill), while
        a negative body timeout is rejected with 400 naming the 0-max range.
        """
        started = time.monotonic()
        exit_code, output = self.client.run_app(App({"command": DAEMON_PY + ' -c "import time; time.sleep(8)"',
                                                     "shell": True}), max_time=-5)
        elapsed = time.monotonic() - started
        self.assertEqual(0, exit_code)
        self.assertGreaterEqual(elapsed, 7.0, "run was killed at |timeout| instead of waiting for exit")
        self.assertLess(elapsed, 30.0, "run did not finish after the process exited")

        resp = self.client._request_http(
            AppMeshClient._Method.POST,
            path="/appmesh/apps/run",
            body={"command": "echo x", "shell": True, "timeout": -5},
            query={"sync": "1"},
            raise_on_fail=False,
        )
        self.assertEqual(400, resp.status_code)
        self.assertIn("timeout must be an integer within 0-", resp.text)


class SseFloodOutputRegressionTest(TestCase):
    """Regression pins for the SSE output stream fixes (heavy-output bugs 21/22):
    ordered delivery across the pre-attach backlog overflow, unbroken UTF-8 at
    page seams, a reasoned terminal event, and steady pacing (no one giant chunk)."""

    def setUp(self):
        self.client = AppMeshClient(base_url=config.BASE_URL)
        config.attach_test_bearer(self.client)
        self.addCleanup(self._close_client)

    def _close_client(self):
        try:
            self.client.close()
        except Exception:
            pass

    @unittest.skipIf(sys.platform == "win32", "exact LF line assertions; Windows child stdout keeps CRLF")
    def test_30_sse_flood_full_delivery_ordering_utf8_and_pacing(self):
        """follow_output() over a multi-MB flood: no loss/gap, no U+FFFD, reasoned end, paced frames."""
        name = "IT_OP_SSE_FLOOD"
        self.client.register_app(App({"command": SSE_FLOOD_COMMAND, "name": name,
                                      "shell": False, "enabled": 0, "permission": 0}))
        self.addCleanup(self._delete_app, name)

        result = {}
        chunks = []  # (arrival time, text) so pacing can be judged after the run

        def consume():
            deadline = time.monotonic() + 10
            while True:  # the stdout file exists only after the first start; retry the attach
                gen = self.client.follow_output(name, stdout_position=0, follow=True, timeout=120)
                try:
                    while True:
                        chunks.append((time.monotonic(), next(gen)))
                except StopIteration as stop:
                    result["end"] = stop.value
                    return
                except AppMeshRequestError as exc:
                    if "no such index" not in str(exc) or time.monotonic() > deadline:
                        result["error"] = exc
                        return
                    time.sleep(0.3)
                except Exception as exc:  # surfaced below; keeps the thread from hanging the test
                    result["error"] = exc
                    return

        consumer = threading.Thread(target=consume, daemon=True)
        consumer.start()
        time.sleep(0.5)  # attach first so the run's backlog replays through the stream
        self.client.enable_app(name)
        consumer.join(180)
        self.assertFalse(consumer.is_alive(), "SSE consumer never reached a terminal event")
        self.assertNotIn("error", result, "stream failed: %r" % result.get("error"))
        end = result.get("end")
        self.assertIsNotNone(end, "no terminal event")
        self.assertEqual("exit", end.reason)
        self.assertEqual(0, end.exit_code)

        joined = "".join(text for _, text in chunks)
        self.assertEqual(SSE_FLOOD_EXPECTED, joined)  # byte-exact: full, ordered, no gap
        self.assertEqual(0, joined.count("\ufffd"), "U+FFFD: a page seam split a UTF-8 sequence")
        total = len(joined.encode("utf-8"))
        self.assertGreater(total, 3 * 1024 * 1024, "fixture shrank below the overflow scale")
        sizes = [len(text.encode("utf-8")) for _, text in chunks]
        self.assertGreaterEqual(len(chunks), 8, "output arrived as one bulk chunk, not paced frames")
        self.assertLess(max(sizes), total // 2, "a single frame carried most of the stream")

    def _delete_app(self, name):
        if not name:
            return
        try:
            self.client.delete_app(name)
        except Exception:
            pass


if __name__ == "__main__":
    unittest.main()
