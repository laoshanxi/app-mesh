"""Run output/input contract integration tests pinning the recent sync-run semantics.

Covers: >5MiB sync-run output assembled by SDK page continuation (5 MiB pages),
the wire truncation headers (X-Output-Truncated / X-Output-Position / X-App-Name),
the stdout_index validation gates, the stdin run contract, non-shell argv
semantics, and the shell working-dir cd quoting (paths with spaces).

Usage:
    python3 src/sdk/python/test/integration/test_run_output.py
    cd src/sdk/python/test && python3 -m unittest integration.test_run_output
"""
import os
import sys
import time
import unittest
from unittest import TestCase

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.abspath(os.path.join(_HERE, "..")))        # test/  -> _support package
sys.path.insert(0, os.path.abspath(os.path.join(_HERE, "..", "..")))  # src/sdk/python -> appmesh
from appmesh import AppMeshClient, App, AppMeshRequestError
from _support import ssl_shim  # noqa: F401  # APPMESH_TEST_SSL_VERIFY override for self-signed daemons
from _support import config
from _support import app_cleanup

# End the module at the app list it started with; one-shot run apps otherwise leak.
setUpModule = app_cleanup.setUpModule
tearDownModule = app_cleanup.tearDownModule

# Daemon answers one APP_STD_OUT_VIEW_DEFAULT_SIZE (5 MiB) page per sync run and
# per output view; a full page carries X-Output-Truncated and stays readable for
# 600s (SYNC_RUN_TRUNCATED_RETENTION_SECONDS) so the rest can be paged.
PAGE_BYTES = 5 * 1024 * 1024
BIG_RUN_LINES = 98304            # 98304 * 64 = 6 MiB, between one and two pages
BIG_RUN_LINE_BYTES = 64
SEAM_LINE = PAGE_BYTES // BIG_RUN_LINE_BYTES  # page edge falls exactly between lines

BIG_RUN_COMMAND = ('python3 -c "import sys; w=sys.stdout.write; '
                   f'[w(\'IT%07d|%s\\n\' % (i, \'y\' * 53)) for i in range(1, {BIG_RUN_LINES + 1})]"')
BIG_RUN_EXPECTED = "".join("IT%07d|%s\n" % (i, "y" * 53) for i in range(1, BIG_RUN_LINES + 1))

BAD_STDOUT_INDEX_MESSAGE = "stdout_index must be a non-negative integer"

# Daemon-side python binary; a Windows daemon runs python.exe (and cmd has no sleep).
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
        # LIFO: per-test app deletions registered later run before this close.
        self.addCleanup(self._close_client)

    def _close_client(self):
        # Close the requests.Session keepalive so the daemon's fd count stays flat.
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

    # -- sync run pagination (c190210c + c1f22834) ---------------------------------

    @unittest.skipIf(sys.platform == "win32", "byte-exact LF page assertions; Windows child stdout keeps CRLF")
    def test_10_run_app_gt_5mib_output_assembled_by_sdk_pagination(self):
        """run_app() over a 6 MiB output must stitch every page: full content, no dup/gap."""
        exit_code, output = self.client.run_app(BIG_RUN_COMMAND, max_time=90)
        self.assertEqual(0, exit_code)
        self.assertEqual(BIG_RUN_LINES * BIG_RUN_LINE_BYTES, len(output.encode()))
        self.assertEqual(BIG_RUN_EXPECTED, output)
        lines = output.splitlines()
        self.assertEqual(BIG_RUN_LINES, len(lines))
        # The 5 MiB page edge lands exactly after line SEAM_LINE: no byte lost or repeated there.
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
        # A position-less view of the retained run also answers the default 5 MiB page.
        view = self.client._request_http(AppMeshClient._Method.GET,
                                         path="/appmesh/apps/%s/output" % run_name)
        self.assertEqual(PAGE_BYTES, len(view.content))
        page2 = self.client._request_http(
            AppMeshClient._Method.GET,
            path="/appmesh/apps/%s/output" % run_name,
            query={"stdout_position": str(PAGE_BYTES)},
        )
        # The tail page is short: that is how callers detect completion.
        self.assertEqual("0", page2.headers.get("X-Exit-Code"))
        tail = BIG_RUN_EXPECTED[PAGE_BYTES:].encode()
        self.assertEqual(tail, page2.content)
        self.assertEqual(BIG_RUN_EXPECTED.encode(), resp.content + page2.content)

    # -- stdout_index validation gates (9130fdbd + R10 cursor move) ----------------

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

    # -- stdin run contract (b8905e2a) ---------------------------------------------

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
        # send before the scheduler started the process answers 409; retry briefly.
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

    # -- non-shell argv semantics (9130fdbd docs: sync-run command is argv) --------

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
        # Contrast: the same metacharacters in shell mode are operators.
        exit_code, output = self._run_shell("echo a && echo b")
        self.assertEqual(0, exit_code)
        self.assertEqual("a\nb\n", output)

    # -- shell working-dir cd quoting (b8905e2a ShellAppFileGen fix) ----------------

    @unittest.skipIf(sys.platform == "win32", "POSIX-only: /tmp paths, mkdir -p/pwd/rm -rf and sh quoting semantics")
    def test_19_working_dir_with_space_shell_cd_quoting(self):
        """A working_dir with spaces must survive the generated script's quoted cd."""
        work_dir = "/tmp/IT_OP_wd space"
        # working_dir is rejected while the node sandbox is active; turn it off
        # for this legacy working-directory contract and restore it afterwards.
        original_sandbox = self.client.get_config().get("Sandbox") or {}
        self.addCleanup(lambda: self.client.set_config({
            "Sandbox": {"Enable": bool(original_sandbox.get("Enable", True)),
                        "Mode": original_sandbox.get("Mode") or "write"}}))
        self.client.set_config({"Sandbox": {"Enable": False, "Mode": "off"}})
        self.assertEqual(0, self._run_shell("mkdir -p '%s'" % work_dir)[0])
        name = "IT_OP_WD_SPACE"
        try:
            # Registration rejects a missing working_dir, so the mkdir above must land first.
            self.client.register_app(App({"command": "pwd", "name": name, "shell": True,
                                          "working_dir": work_dir}))
            self.addCleanup(self._delete_app, name)
            exit_code, output = self.client.run_app(App({"name": name}), max_time=30)
            self.assertEqual(0, exit_code)
            self.assertEqual(work_dir + "\n", output)
            # The command text itself may also cd into a spaced path.
            exit_code, output = self._run_shell('cd "%s" && pwd' % work_dir)
            self.assertEqual(0, exit_code)
            self.assertEqual(work_dir + "\n", output)
        finally:
            self._run_shell("rm -rf '%s'" % work_dir)

    # -- exit code propagation through the run_app tuple ---------------------------

    @unittest.skipIf(sys.platform == "win32", "asserts exact LF output; Windows python emits CRLF")
    def test_20_run_app_exit_code_tuple_nonzero(self):
        """run_app() returns (exit_code, output) with non-zero codes propagated."""
        exit_code, output = self._run_shell("exit 7")
        self.assertEqual(7, exit_code)
        self.assertEqual("", output)
        exit_code, output = self._run_shell('python3 -c "import sys; print(\'before-exit\'); sys.exit(3)"')
        self.assertEqual(3, exit_code)
        self.assertEqual("before-exit\n", output)

    # -- negative run timeout semantics (c455d51c) ----------------------------------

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


if __name__ == "__main__":
    unittest.main()
