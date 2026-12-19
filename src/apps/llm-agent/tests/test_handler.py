"""Handler dispatch — turn routing to an injected fake engine (no SDK / network).

Guards the App-Mesh-facing contract: continue_conversation continuity keyed by the
session's cwd (first turn fresh, later turns continue), the blank-input guard,
worker scoping, task-RPC streaming on shared App and workers, close dropping the
workdir, robustness to a malformed payload, and the configured worker endpoint.
"""
import argparse
import json
import os
import sys
import tempfile
import types
import unittest
from unittest import mock

from llm_agent import session
from llm_agent.claude_sdk import Result
from llm_agent.handler import Handler


class FakeEngine:
    def __init__(self, raise_first=False):
        self.calls = []
        self._raise_first = raise_first

    def __call__(self, user_input, *, cwd, continue_conversation, max_iterations, stream):
        self.calls.append({"input": user_input, "cwd": cwd, "continue": continue_conversation,
                           "max_iterations": max_iterations, "streamed": stream is not None})
        if self._raise_first and len(self.calls) == 1:
            raise RuntimeError("boom")
        if stream:
            stream(user_input)
        return Result(answer="stub: " + user_input, turn_tokens=42, iterations=1)


def _handler(worker_session_id="", max_iterations=0, raise_first=False, credential_configured=True):
    ws = tempfile.mkdtemp()
    eng = FakeEngine(raise_first=raise_first)
    h = Handler(workspace=ws, max_iterations=max_iterations,
                worker_session_id=worker_session_id, engine=eng,
                credential_configured=credential_configured)
    return h, eng, ws


def _send(h, **fields):
    return h.dispatch(json.dumps({"action": "session_send", **fields}))


class HandlerTest(unittest.TestCase):
    def test_session_open_is_gone(self):
        h, _, _ = _handler()
        r = h.dispatch(json.dumps({"action": "session_open"}))
        self.assertEqual(r["status"], "error")
        self.assertEqual(r["code"], "invalid_request")

    def test_blank_input_is_rejected(self):
        # A missing or blank "input" must fail fast instead of silently burning a
        # full agent turn on an empty prompt.
        h, eng, _ = _handler()
        for fields in ({"session_id": "s1"}, {"session_id": "s1", "input": ""},
                       {"session_id": "s1", "input": "   "}):
            r = _send(h, **fields)
            self.assertEqual(r["status"], "error")
            self.assertEqual(r["code"], "invalid_request")
            self.assertIn("input", r["message"])
        self.assertFalse(eng.calls)  # never reached the engine

    def test_send_runs_engine_and_returns_answer(self):
        h, eng, _ = _handler()
        r = _send(h, session_id="s1", input="hi")
        self.assertEqual(r["data"]["answer"], "stub: hi")
        self.assertEqual(r["data"]["turn_tokens"], 42)
        self.assertTrue(eng.calls[0]["cwd"])  # a per-session workdir was passed as cwd

    def test_first_turn_fresh_then_continues(self):
        # The cwd's existence is the continuity signal: created on the first send, so the
        # second send must continue the conversation rather than start over.
        h, eng, _ = _handler()
        _send(h, session_id="s1", input="one")
        _send(h, session_id="s1", input="two")
        self.assertFalse(eng.calls[0]["continue"])
        self.assertTrue(eng.calls[1]["continue"])

    def test_close_removes_the_workdir(self):
        h, _, ws = _handler()
        _send(h, session_id="s1", input="hi")
        self.assertTrue(os.path.isdir(session.workdir(ws, "s1")))
        h.dispatch(json.dumps({"action": "session_close", "session_id": "s1"}))
        self.assertFalse(os.path.isdir(session.workdir(ws, "s1")))

    def test_clear_resets_context_but_keeps_the_worker(self):
        # Clearing starts a fresh conversation in the same process: the SDK history
        # (workdir + marker) goes away, the worker does not exit, and the next turn is fresh.
        h, eng, ws = _handler(worker_session_id="W")
        _send(h, session_id="W", input="one")
        r = h.dispatch(json.dumps({"action": "session_clear", "session_id": "W"}))
        self.assertEqual(r["status"], "ok")
        self.assertFalse(h.exit_requested)
        self.assertFalse(os.path.isdir(session.workdir(ws, "W")))
        _send(h, session_id="W", input="two")
        self.assertFalse(eng.calls[1]["continue"])

    def test_worker_clear_rejects_other_session(self):
        h, _, ws = _handler(worker_session_id="W")
        other = session.workdir(ws, "other")
        os.makedirs(other)
        r = h.dispatch(json.dumps({"action": "session_clear", "session_id": "other"}))
        self.assertEqual(r["status"], "error")
        self.assertTrue(os.path.isdir(other))

    def test_malformed_max_iterations_does_not_crash(self):
        h, eng, _ = _handler()
        r = _send(h, session_id="s1", input="hi", max_iterations="not-a-number")
        self.assertEqual(r["status"], "ok")
        self.assertEqual(eng.calls[0]["max_iterations"], 0)

    def test_request_may_only_tighten_iteration_ceiling(self):
        h, eng, _ = _handler(max_iterations=5)
        _send(h, session_id="s1", input="hi", max_iterations=3)   # tighter → applies
        _send(h, session_id="s2", input="hi", max_iterations=9)   # looser → clamped to 5
        self.assertEqual(eng.calls[0]["max_iterations"], 3)
        self.assertEqual(eng.calls[1]["max_iterations"], 5)

    def test_shared_app_streams_partials(self):
        # Streaming rides the task RPC on the shared App too: partials reach the
        # streaming caller and the engine saw the stream sink.
        h, eng, _ = _handler()
        chunks = []
        r = h.dispatch(json.dumps({"action": "session_send", "session_id": "s1",
                                   "input": "hi", "stream": True}), partial=chunks.append)
        self.assertEqual(r["status"], "ok")
        self.assertEqual(chunks, ["hi"])
        self.assertTrue(eng.calls[0]["streamed"])

    def test_streaming_caller_gets_partials_by_default(self):
        # A streaming caller needs no flag; only an explicit "stream": false opts out.
        h, eng, _ = _handler()
        chunks = []
        payload = {"action": "session_send", "session_id": "s1", "input": "hi"}
        h.dispatch(json.dumps(payload), partial=chunks.append)
        self.assertEqual(chunks, ["hi"])
        self.assertTrue(eng.calls[0]["streamed"])
        chunks.clear()
        h.dispatch(json.dumps({**payload, "stream": False}), partial=chunks.append)
        self.assertEqual(chunks, [])
        self.assertFalse(eng.calls[1]["streamed"])

    def test_streaming_coalesces_token_bursts(self):
        # A partial is one HTTP round trip plus one SSE frame: streaming must not pay
        # that per token. A burst of deltas reaches the caller as a handful of chunks
        # with the text intact and the tail delivered before the final reply.
        h, _, _ = _handler()
        tokens = [f"tok{i} " for i in range(200)]

        def burst_engine(user_input, *, cwd, continue_conversation, max_iterations, stream):
            for token in tokens:
                stream(token)
            return Result(answer="".join(tokens), turn_tokens=1, iterations=1)

        h._engine = burst_engine
        chunks = []
        r = h.dispatch(json.dumps({"action": "session_send", "session_id": "s1", "input": "hi"}),
                       partial=chunks.append)
        self.assertEqual(r["status"], "ok")
        self.assertEqual("".join(chunks), "".join(tokens))
        self.assertLess(len(chunks), len(tokens))

    def test_streaming_size_cap_forces_mid_turn_flush(self):
        # Output keeps arriving during a long turn: the size threshold flushes before
        # the turn ends, and the remainder is still flushed before the reply.
        h, _, _ = _handler()

        def burst_engine(user_input, *, cwd, continue_conversation, max_iterations, stream):
            for _ in range(3):
                stream("x" * 3000)
            return Result(answer="", turn_tokens=1, iterations=1)

        h._engine = burst_engine
        chunks = []
        h.dispatch(json.dumps({"action": "session_send", "session_id": "s1", "input": "hi"}),
                   partial=chunks.append)
        self.assertEqual("".join(chunks), "x" * 9000)
        self.assertGreaterEqual(len(chunks), 2)

    def test_failed_turn_code_names_the_missing_credential(self):
        # The App has no credential env: the CLI cannot log in, so the failure is
        # reported as that rather than as a model error.
        for configured, code in ((True, "agent_error"), (False, "no_credential")):
            h, _, _ = _handler(raise_first=True, credential_configured=configured)
            r = _send(h, session_id="s1", input="one")
            self.assertEqual((r["status"], r["code"], r["message"]), ("error", code, "boom"))

    def test_worker_streams_and_scopes_to_its_session(self):
        h, eng, _ = _handler(worker_session_id="W")
        ok = _send(h, session_id="W", input="hi", stream=True)
        self.assertEqual(ok["status"], "ok")
        self.assertTrue(eng.calls[0]["streamed"])
        wrong = _send(h, session_id="other", input="hi")
        self.assertEqual(wrong["status"], "error")
        self.assertEqual(wrong["code"], "invalid_request")

    def test_close_on_worker_requests_exit(self):
        h, _, _ = _handler(worker_session_id="W")
        h.dispatch(json.dumps({"action": "session_close", "session_id": "W"}))
        self.assertTrue(h.exit_requested)

    def test_worker_close_rejects_other_session(self):
        # A worker's close must be scoped to its own session — it must not delete a
        # sibling session's workdir or exit on someone else's close.
        h, _, ws = _handler(worker_session_id="W")
        other = session.workdir(ws, "other")
        os.makedirs(other)
        r = h.dispatch(json.dumps({"action": "session_close", "session_id": "other"}))
        self.assertEqual(r["status"], "error")
        self.assertFalse(h.exit_requested)
        self.assertTrue(os.path.isdir(other))  # sibling workdir untouched

    def test_failed_first_turn_does_not_poison_resume(self):
        # First turn errors → cwd exists but no conversation was persisted; the retry must
        # start FRESH (continue=False), not resume into an empty cwd.
        h, eng, _ = _handler(raise_first=True)
        self.assertEqual(_send(h, session_id="s1", input="one")["status"], "error")
        self.assertEqual(_send(h, session_id="s1", input="two")["status"], "ok")
        self.assertFalse(eng.calls[0]["continue"])
        self.assertFalse(eng.calls[1]["continue"])  # not poisoned by the dir existing

    def test_failed_first_turn_leaves_no_empty_workdir(self):
        # The empty session directory created before a failed first turn is removed;
        # a directory with any content (a turn that did write files) survives.
        h, _, ws = _handler(raise_first=True)
        self.assertEqual(_send(h, session_id="s1", input="one")["status"], "error")
        self.assertFalse(os.path.isdir(session.workdir(ws, "s1")))
        keep, _, ws2 = _handler(raise_first=True)
        os.makedirs(session.workdir(ws2, "s1"), exist_ok=True)
        with open(os.path.join(session.workdir(ws2, "s1"), "artifact.txt"), "w") as f:
            f.write("x")
        self.assertEqual(_send(keep, session_id="s1", input="one")["status"], "error")
        self.assertTrue(os.path.isdir(session.workdir(ws2, "s1")))  # non-empty dir untouched


class WorkerTransportTest(unittest.TestCase):
    """The worker's task channel must dial the configured --server endpoint. A shifted
    TcpApiPort used to be accepted by the CLI and then silently ignored: the SDK dialed
    its 127.0.0.1:6062 default, so tasks (and their streaming partials) never arrived."""

    def test_server_option_parses_host_port(self):
        from llm_agent.__main__ import _parse_server
        self.assertEqual(_parse_server("10.0.0.5:16059"), ("10.0.0.5", 16059))
        self.assertEqual(_parse_server("appmesh.local:6062"), ("appmesh.local", 6062))
        for bad in ("127.0.0.1", ":6062", "host:", "host:port", "host:0", "host:70000"):
            with self.assertRaises(argparse.ArgumentTypeError):
                _parse_server(bad)

    def test_serve_hands_the_configured_address_to_the_worker(self):
        from llm_agent import __main__ as main_mod
        recorded = {}
        stop = type("_Stop", (Exception,), {})

        class _Worker:
            def __init__(self, *, tcp_address):
                recorded["address"] = tcp_address
                raise stop

        fake = types.ModuleType("appmesh")
        fake.AppMeshWorkerTCP = _Worker
        fake.AppMeshProcessSupersededError = type("Superseded", (Exception,), {})
        fake.AppMeshWorkerRejectedError = type("Rejected", (Exception,), {})
        with mock.patch.dict(sys.modules, {"appmesh": fake}):
            with self.assertRaises(stop):
                main_mod._serve(None, ("10.0.0.5", 16059))
        self.assertEqual(recorded["address"], ("10.0.0.5", 16059))


if __name__ == "__main__":
    unittest.main()
