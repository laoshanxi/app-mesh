"""Entry-point session id resolution — no worker loop, no network.

An on-demand run instance launched from a shared worker-template App can override
env only, not the base App's command; the session id must therefore be passable via
LLMAGENT_SESSION_ID, with --session-id taking precedence and shared mode unaffected.
"""
import os
import tempfile
import unittest
from unittest import mock

from llm_agent import __main__ as entry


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
