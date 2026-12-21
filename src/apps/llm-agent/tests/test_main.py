"""Entry-point session id resolution — no worker loop, no network.

An on-demand run instance launched from a shared worker-template App can override
env only, not the base App's command; the session id must therefore be passable via
LLMAGENT_SESSION_ID, with --session-id taking precedence and shared mode unaffected.
"""
import os
import sys
import tempfile
import types
import unittest
from unittest import mock

from llm_agent import __main__ as entry


def _fake_appmesh(ctx):
    """Minimal stand-in for the lazily imported appmesh worker SDK."""
    fake = types.ModuleType("appmesh")
    fake.AppMeshProcessSupersededError = type("AppMeshProcessSupersededError", (Exception,), {})
    fake.AppMeshWorkerRejectedError = type("AppMeshWorkerRejectedError", (Exception,), {})
    fake.AppMeshWorkerTCP = lambda tcp_address: ctx
    return fake


def _run_serve_once(ctx):
    """One fetch→dispatch→send cycle; the worker exits after it (exit_requested)."""
    handler = mock.Mock()
    handler.dispatch.return_value = {"status": "ok"}
    handler.exit_requested = True
    with mock.patch.dict(sys.modules, {"appmesh": _fake_appmesh(ctx)}):
        entry._serve(handler, ("127.0.0.1", 6062))
    return handler


class ServeOrphanedResultTest(unittest.TestCase):
    def test_timed_out_caller_result_warns_and_continues(self):
        """send_task_result hitting daemon 417 (caller timed out) is a single warning,
        not an error cycle, and must not trigger the internal_error re-answer."""
        ctx = mock.Mock()
        ctx.send_task_result.side_effect = Exception(
            'send_task_result failed with status 417: {"message":"no message request '
            'from client waiting for response"}')
        with self.assertLogs("llm_agent", level="WARNING") as logs:
            _run_serve_once(ctx)
        self.assertEqual(ctx.send_task_result.call_count, 1)  # no internal_error re-send
        self.assertIn("no receiver", logs.output[0])

    def test_other_send_failure_keeps_error_path(self):
        """A different send_task_result failure still logs the request-cycle error and
        answers with internal_error."""
        ctx = mock.Mock()
        ctx.send_task_result.side_effect = [Exception("send_task_result failed with status 500: boom"),
                                            None]
        with self.assertLogs("llm_agent", level="WARNING") as logs:
            _run_serve_once(ctx)
        self.assertEqual(ctx.send_task_result.call_count, 2)
        self.assertIn("unhandled error in request cycle", logs.output[0])

    def test_orphaned_result_matcher(self):
        self.assertTrue(entry._is_orphaned_result_error(Exception(
            "send_task_result failed with status 417: {}")))
        self.assertTrue(entry._is_orphaned_result_error(Exception(
            "no message request from client waiting for response")))
        self.assertFalse(entry._is_orphaned_result_error(Exception(
            "send_task_result failed with status 500: boom")))


class SessionIdTest(unittest.TestCase):
    def setUp(self):
        self.ws = tempfile.mkdtemp()

    def test_worker_serves_env_session_id_when_flag_is_absent(self):
        env = {"LLMAGENT_SESSION_ID": "from-env", "LLMAGENT_WORKSPACE_DIR": self.ws,
               "LLMAGENT_SESSION_IDLE_MINUTES": "0", "LLMAGENT_SESSION_MAX_HOURS": "0",
               "ANTHROPIC_API_KEY": "k"}
        with mock.patch.dict(os.environ, env, clear=True), \
                mock.patch.object(entry, "_setup_logging"), \
                mock.patch.object(entry, "Handler") as handler, \
                mock.patch.object(entry, "_serve"):
            rc = entry.main(["--session-worker", "--server", "127.0.0.1:6062"])
        self.assertEqual(rc, 0)
        self.assertEqual(handler.call_args.kwargs["worker_session_id"], "from-env")

    def test_cli_flag_wins_over_env(self):
        with mock.patch.dict(os.environ, {"LLMAGENT_SESSION_ID": "from-env"}, clear=True):
            self.assertEqual(entry._resolve_session_id("from-flag"), "from-flag")

    def test_worker_without_either_id_fails(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            args = mock.Mock(session_id="")
            with mock.patch("sys.stderr") as stderr:
                rc = entry._run_worker(args, {"workspace": self.ws}, ("127.0.0.1", 6062))
        self.assertEqual(rc, 1)
        self.assertIn("--session-id", stderr.write.call_args.args[0])

    def test_shared_mode_ignores_env_session_id(self):
        env = {"LLMAGENT_SESSION_ID": "from-env", "LLMAGENT_WORKSPACE_DIR": self.ws,
               "LLMAGENT_SESSION_TTL_HOURS": "0", "ANTHROPIC_API_KEY": "k"}
        with mock.patch.dict(os.environ, env, clear=True), \
                mock.patch.object(entry, "_setup_logging"), \
                mock.patch.object(entry, "Handler") as handler, \
                mock.patch.object(entry, "_serve"):
            rc = entry.main([])
        self.assertEqual(rc, 0)
        handler.assert_called_once()
        self.assertFalse(handler.call_args.kwargs.get("worker_session_id"))


if __name__ == "__main__":
    unittest.main()
