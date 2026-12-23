"""Entry point — runs the fetch_task/send_task_result loop in one of two roles.

Both are ordinary, admin-provisioned App Mesh Apps (this binary registers nothing):

  - default: the shared App, serving Scenario A (batch/DAG) sessions.
  - --session-worker --session-id=X: a per-session worker App serving one Scenario B
    (interactive, streaming) session; exits on close / idle / max-lifetime so the
    daemon (behavior: exit: remove) removes it.

The agent loop is the Claude Agent SDK (Claude Code-based). The model credential comes from
ANTHROPIC_API_KEY in the App's secured env; the task RPC is authenticated by the
daemon-injected APP_MESH_PROCESS_KEY and authorized by the daemon's RBAC.

Env (defaults in parens):
  LLMAGENT_MODEL  LLMAGENT_SYSTEM_PROMPT  LLMAGENT_ALLOWED_TOOLS  LLMAGENT_PERMISSION_MODE(bypassPermissions)
  LLMAGENT_WORKSPACE_DIR(./llm-agent-workspace)  LLMAGENT_MAX_ITERATIONS(0=no ceiling)
  LLMAGENT_SESSION_TTL_HOURS(168, shared)  LLMAGENT_SESSION_IDLE_MINUTES(30, worker)
  LLMAGENT_SESSION_MAX_HOURS(8, worker)  LLMAGENT_SESSION_ID(worker, when --session-id is empty)
"""
from __future__ import annotations

import argparse
import json
import logging
from logging.handlers import RotatingFileHandler
import os
import sys
import threading
import time

from . import session
from .handler import Handler

log = logging.getLogger("llm_agent")


def _env(key, default=""):
    return os.environ.get(key) or default


def _env_int(key, default):
    try:
        return int(os.environ[key])
    except (KeyError, ValueError):
        return default


def _parse_server(value: str):
    """HOST:PORT of the engine TCP API — the worker's task channel. A shifted
    TcpApiPort must reach the SDK instead of silently dialing the default."""
    host, sep, port = value.rpartition(":")
    if not sep or not host or not (port.isdigit() and 0 < int(port) < 65536):
        raise argparse.ArgumentTypeError(f"invalid host:port: {value!r}")
    return host, int(port)


def main(argv=None):
    p = argparse.ArgumentParser(prog="llm-agent")
    p.add_argument("--server", type=_parse_server, default=("127.0.0.1", 6062), metavar="HOST:PORT",
                   help="App Mesh TCP server host:port (default 127.0.0.1:6062)")
    p.add_argument("--session-worker", action="store_true", help="run as a single-session worker (Scenario B)")
    p.add_argument("--session-id", default="", help="worker: the session id this worker serves")
    p.add_argument("--version", action="store_true")
    args = p.parse_args(argv)
    if args.version:
        from . import __version__
        print("llm-agent", __version__)
        return 0

    workspace = os.path.abspath(_env("LLMAGENT_WORKSPACE_DIR", "./llm-agent-workspace"))
    # The Claude Code CLI persists session history under $CLAUDE_CONFIG_DIR (default
    # ~/.claude). The daemon does NOT propagate HOME to a spawned App, so an unset HOME
    # would leave the CLI with nowhere writable and break every turn. Default the config
    # dir to a writable path under the workspace unless the operator set one.
    cfg_dir = _env("CLAUDE_CONFIG_DIR") or os.path.join(workspace, ".claude")
    os.environ["CLAUDE_CONFIG_DIR"] = cfg_dir
    try:
        os.makedirs(cfg_dir, exist_ok=True)
    except OSError as e:
        log.warning("CLAUDE_CONFIG_DIR %s not writable: %s — session history may fail", cfg_dir, e)
    _setup_logging(args, workspace)
    common = dict(workspace=workspace, max_iterations=_env_int("LLMAGENT_MAX_ITERATIONS", 0),
                  history_root=os.path.join(cfg_dir, "projects"),
                  credential_configured=_warn_if_no_credential())
    if args.session_worker:
        return _run_worker(args, common, args.server)
    return _run_shared(common, args.server)


def _setup_logging(args, workspace: str):
    """Shared App: logs go to stderr (the daemon's output view). Session worker: the
    App's STDOUT is the answer stream a client subscribes to, so its own log lines must
    not mix into it — default to a file unless the operator asks for stderr."""
    target = _env("LLMAGENT_LOG_FILE", "" if not args.session_worker else
                  os.path.join(workspace, ".llmagent", f"worker-{_env('APP_MESH_APPLICATION_NAME', 'sess')}.log"))
    if target:
        parent = os.path.dirname(target)
        if parent:
            os.makedirs(parent, exist_ok=True)
        handler = RotatingFileHandler(target, maxBytes=10 * 1024 * 1024, backupCount=2, encoding="utf-8")
        logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s",
                            handlers=[handler])
        log.info("llm-agent logging to %s", target)
    else:
        logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")


def _warn_if_no_credential() -> bool:
    """A missing model credential surfaces only later as a CLI 'Not logged in' error
    that points at the wrong cause. Say it plainly at startup."""
    present = [k for k in ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN",
                           "CLAUDE_CODE_USE_BEDROCK", "CLAUDE_CODE_USE_VERTEX") if os.environ.get(k)]
    if not present:
        log.warning("no model credential env (ANTHROPIC_API_KEY / ANTHROPIC_AUTH_TOKEN / "
                    "CLAUDE_CODE_USE_BEDROCK / CLAUDE_CODE_USE_VERTEX) — every turn will fail; "
                    "register one as a secured env var (-z)")
    return bool(present)


def _run_shared(common, server):
    handler = Handler(**common)
    ttl = _env_int("LLMAGENT_SESSION_TTL_HOURS", 168) * 3600
    if ttl > 0:
        threading.Thread(target=_reap_loop, args=(common["workspace"], ttl), daemon=True).start()
    log.info("llm-agent shared App started (Claude Agent SDK) — accepting sessions via run_task")
    _serve(handler, server)
    return 0


def _resolve_session_id(cli_value: str) -> str:
    """Worker session id: --session-id wins, else LLMAGENT_SESSION_ID — an on-demand
    run instance from a shared worker-template App can override env but not command."""
    return cli_value or _env("LLMAGENT_SESSION_ID")


def _run_worker(args, common, server):
    sid = _resolve_session_id(args.session_id)
    if not sid:
        sys.stderr.write("worker mode requires --session-id or LLMAGENT_SESSION_ID\n")
        return 1
    handler = Handler(worker_session_id=sid, **common)
    idle = _env_int("LLMAGENT_SESSION_IDLE_MINUTES", 30) * 60
    max_life = _env_int("LLMAGENT_SESSION_MAX_HOURS", 8) * 3600
    if idle > 0 or max_life > 0:
        threading.Thread(target=_worker_reaper, args=(handler, sid, common["workspace"], idle, max_life),
                         daemon=True).start()
    log.info("llm-agent session worker started (Claude Agent SDK) — serving session %s", sid)
    _serve(handler, server)
    return 0


def _partial_forwarder(ctx):
    """Bridge the handler's stream callback onto the task RPC: each chunk becomes a
    run_task_stream partial; returns False for a one-shot caller (stdout echo fallback)."""

    def forward(chunk: str) -> bool:
        try:
            return bool(ctx.send_task_partial(chunk))
        except Exception as e:
            log.warning("send_task_partial failed: %s", e)
            return False

    return forward


_ORPHANED_RESULT_MESSAGE = "no message request from client waiting for response"


def _is_orphaned_result_error(exc: Exception) -> bool:
    """Daemon 417 on send_task_result: the invoking client's wait already timed out, so
    the finished turn's result has no receiver. Routine under client timeouts — not a
    handler failure, and nothing to re-answer."""
    text = str(exc)
    return "status 417" in text or _ORPHANED_RESULT_MESSAGE in text


def _serve(handler: Handler, server):
    """fetch_task → dispatch → send_task_result loop (serial). The request is bracketed
    in-flight so a worker reaper never exits mid-request."""
    from appmesh import AppMeshProcessSupersededError, AppMeshWorkerRejectedError, AppMeshWorkerTCP
    ctx = AppMeshWorkerTCP(tcp_address=server)
    partial = _partial_forwarder(ctx)
    backoff = 1.0
    while True:
        try:
            payload = ctx.fetch_task()
        except AppMeshProcessSupersededError:
            # App entry point: exit non-zero so the daemon treats the superseded worker as terminated.
            log.error("process key superseded — exiting session worker")
            sys.exit(1)
        except AppMeshWorkerRejectedError as e:
            log.error("worker request permanently rejected — exiting session worker: %s", e)
            sys.exit(1)
        except Exception as e:
            log.warning("fetch_task error: %s; retrying in %.0fs", e, backoff)
            time.sleep(backoff)
            backoff = min(backoff * 2, 30.0)
            continue
        backoff = 1.0
        handler.begin_request()
        try:
            resp = handler.dispatch(payload, partial=partial)
            try:
                ctx.send_task_result(json.dumps(resp))
            except Exception as e:
                if _is_orphaned_result_error(e):
                    log.warning("turn result has no receiver — caller timed out and left (%s); continuing", e)
                else:
                    raise
        except Exception as e:
            log.error("unhandled error in request cycle: %s", e, exc_info=True)
            # Always answer: an unhandled exception must not leave the caller
            # waiting out the task timeout.
            try:
                ctx.send_task_result(json.dumps({"status": "error", "code": "internal_error",
                                                 "message": f"internal error: {e}"}))
            except Exception:
                log.error("failed to deliver internal-error task result")
        finally:
            handler.end_request()
        if handler.exit_requested:
            log.info("session worker closed — exiting")
            return


def _reap_loop(workspace: str, ttl: float):
    while True:
        time.sleep(600)
        try:
            session.reap_workdirs(workspace, ttl)
        except Exception:
            log.warning("workdir reap error", exc_info=True)


def _worker_reaper(handler: Handler, sid: str, workspace: str, idle: float, max_life: float):
    while True:
        time.sleep(60)
        try:
            reason = handler.reap_due(idle, max_life)
        except Exception:
            log.warning("worker reaper error", exc_info=True)
            continue
        if reason:
            session.remove(workspace, sid, history_root=handler.history_root)
            log.info("session worker %s reaping (%s) — exiting; daemon removes the App", sid, reason)
            logging.shutdown()
            os._exit(0)


if __name__ == "__main__":
    sys.exit(main())
