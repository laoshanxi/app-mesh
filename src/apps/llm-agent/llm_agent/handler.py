"""Task RPC handler: dispatches session_send / session_close / session_clear and delegates
each turn to the Claude Agent SDK. Two roles — the shared App (many sessions, one stable cwd each) and a
per-session worker (one session, exits on close/reap); token streaming rides task-RPC partials
(``run_task_stream``) in both roles.

No auth, quota, owner, tenant, session store, or per-session lock: the daemon authorizes
``run_task`` (RBAC + the worker App's owner-permission), the serve loop is serial, and
the SDK owns the conversation (by cwd). A session is just its workdir.
"""
from __future__ import annotations

import json
import logging
import os
import sys
import threading
import time
from typing import Optional

from . import claude_sdk, session

log = logging.getLogger("llm_agent.handler")


def _ok(data: Optional[dict] = None) -> dict:
    return {"status": "ok", "data": data} if data is not None else {"status": "ok"}


def _err(message: str, code: str = "invalid_request") -> dict:
    return {"status": "error", "code": code, "message": message}


def _as_int(v) -> int:
    """Coerce an untrusted request field to a non-negative int; bad input → 0 (unset)."""
    try:
        n = int(v)
    except (TypeError, ValueError):
        return 0
    return n if n > 0 else 0


class _StreamCoalescer:
    """Batch token deltas before the network boundary.

    Every partial is one HTTP round trip plus one SSE frame; on a fast model that is
    dozens of tiny requests per second. Coalesce on a time window with a size cap so
    the caller still sees smooth streaming without per-token traffic."""

    def __init__(self, emit, interval: float = 0.05, max_chars: int = 4096):
        self._emit = emit
        self._interval = interval
        self._max_chars = max_chars
        self._buf = []
        self._size = 0
        self._last_flush = time.monotonic()

    def __call__(self, chunk: str) -> None:
        if not chunk:
            return
        self._buf.append(chunk)
        self._size += len(chunk)
        if self._size >= self._max_chars or time.monotonic() - self._last_flush >= self._interval:
            self.flush()

    def flush(self) -> None:
        if not self._buf:
            return
        data = "".join(self._buf)
        self._buf.clear()
        self._size = 0
        self._last_flush = time.monotonic()
        self._emit(data)


class Handler:
    def __init__(self, *, workspace: str, max_iterations: int = 0, worker_session_id: str = "", engine=None,
                 history_root: str = "", credential_configured: bool = True):
        self.workspace = workspace
        self.max_iterations = max_iterations  # 0 = no ceiling (SDK default)
        self.worker_session_id = worker_session_id
        self.credential_configured = credential_configured  # selects the no_credential error code
        self.history_root = history_root  # CLI projects dir; session_close also drops the transcript
        self._engine = engine or claude_sdk.run_turn  # seam: tests inject a fake
        # worker lifecycle
        self._mu = threading.Lock()
        self._inflight = 0
        self._created = time.time()
        self._last_active = time.time()
        self.exit_requested = False

    # ----- dispatch -----
    def dispatch(self, payload: str, partial=None) -> dict:
        """`partial(chunk)` pushes an incremental result to a streaming caller
        (run_task_stream); None in tests and legacy loops."""
        try:
            req = json.loads(payload)
        except Exception as e:
            return _err(f"invalid request JSON: {e}")
        if not isinstance(req, dict):
            return _err("request must be a JSON object")
        action = req.get("action")
        if action == "session_send":
            return self._send(req, partial)
        if action == "session_close":
            return self._close(req)
        if action == "session_clear":
            return self._clear(req)
        return _err(f"unknown action: {action}")

    def _send(self, req, partial=None) -> dict:
        sid = req.get("session_id", "")
        if not sid:
            return _err("session_id required")
        user_input = str(req.get("input") or "")
        if not user_input.strip():
            return _err("input is required")  # a blank prompt would still burn a full agent turn
        if self.worker_session_id and sid != self.worker_session_id:
            return _err("this worker serves a different session")

        cwd = session.workdir(self.workspace, sid)
        resume = session.started(cwd)  # a prior turn COMPLETED here → continue it (not mere dir existence)
        if cwd:
            try:
                os.makedirs(cwd, exist_ok=True)
                os.utime(cwd, None)  # touch: marks activity for idle reaping
            except OSError as e:
                log.warning("session workdir %s: %s (running without a fixed cwd)", cwd, e)
                cwd, resume = "", False

        # Partials ride the task RPC itself (run_task_stream) by default — "stream": false
        # opts out — on the shared App and workers alike; a one-shot worker caller keeps
        # the legacy stdout echo for STDOUT-subscribing clients.
        stream = None
        sink = None
        if req.get("stream", True) and (partial is not None or self.worker_session_id):
            def emit(chunk):
                if partial is not None:
                    if not self.worker_session_id:
                        partial(chunk)
                        return
                    if partial(chunk):
                        return
                if self.worker_session_id:
                    sys.stdout.write(chunk)
                    sys.stdout.flush()

            sink = _StreamCoalescer(emit)
            stream = sink
        try:
            res = self._engine(user_input, cwd=cwd, continue_conversation=resume,
                               max_iterations=self._effective_max_iterations(req), stream=stream)
        except Exception as e:
            session.discard_empty_workdir(cwd)  # don't strand the dir a failed first turn just created
            return _err(str(e), "agent_error" if self.credential_configured else "no_credential")
        finally:
            if sink is not None:
                sink.flush()
        session.mark_started(cwd)  # only after a successful turn, so a failed first turn won't poison resume
        return _ok({"answer": res.answer, "iterations": res.iterations, "turn_tokens": res.turn_tokens})

    def _close(self, req) -> dict:
        sid = req.get("session_id", "")
        if not sid:
            return _err("session_id required")
        if self.worker_session_id and sid != self.worker_session_id:
            return _err("this worker serves a different session")
        session.remove(self.workspace, sid, history_root=self.history_root)
        if self.worker_session_id:
            self.cleanup_and_exit_after_ack()
        return _ok()

    def _clear(self, req) -> dict:
        sid = req.get("session_id", "")
        if not sid:
            return _err("session_id required")
        if self.worker_session_id and sid != self.worker_session_id:
            return _err("this worker serves a different session")
        session.remove(self.workspace, sid, history_root=self.history_root)
        return _ok()

    def _effective_max_iterations(self, req) -> int:
        """A request may only tighten the operator ceiling (0 = no ceiling on either side)."""
        req_n = _as_int(req.get("max_iterations"))
        ceil = self.max_iterations
        if req_n and (ceil <= 0 or req_n < ceil):
            return req_n
        return ceil

    # ----- worker lifecycle -----
    def begin_request(self):
        with self._mu:
            self._inflight += 1
            self._last_active = time.time()

    def end_request(self):
        with self._mu:
            self._inflight -= 1
            self._last_active = time.time()

    def cleanup_and_exit_after_ack(self):
        with self._mu:
            self.exit_requested = True

    def reap_due(self, idle_ttl: float, max_life: float) -> Optional[str]:
        with self._mu:
            if self._inflight > 0:
                return None
            now = time.time()
            if idle_ttl > 0 and now - self._last_active > idle_ttl:
                return "idle"
            if max_life > 0 and now - self._created > max_life:
                return "max-lifetime"
        return None
