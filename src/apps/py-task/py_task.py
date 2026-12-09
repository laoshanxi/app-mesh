#!/usr/bin/env python3
"""Python remote code string execution for application py-task"""

import os
import re
import sys
import traceback
from io import StringIO
from contextlib import redirect_stdout, redirect_stderr
from typing import Callable, Optional, Union

try:
    from appmesh import AppMeshClientTCP, AppMeshWorker, AppMeshWorkerTCP
except ImportError:
    sys.exit("py-task needs the appmesh Python SDK: pip3 install appmesh")


class _StreamingOutput(StringIO):
    """Output buffer that forwards every completed line to a streaming caller.

    ``send_partial`` is skipped entirely once it reports no streaming caller
    (or fails), so one-shot ``run_task`` payloads pay no extra round trips.
    """

    def __init__(self, send_partial: Optional[Callable[[str], bool]] = None):
        super().__init__()
        self._send_partial = send_partial
        self._pending = ""
        self._skip_partial = send_partial is None

    def write(self, s: str) -> int:
        if not self._skip_partial and s:
            self._pending += s
            while "\n" in self._pending:
                line, self._pending = self._pending.split("\n", 1)
                self._emit(line + "\n")
        return super().write(s)

    def _emit(self, line: str) -> None:
        # Flag first: the notice below re-enters write() when called under
        # redirect_stdout, and a lost partial must degrade only the stream
        # (losing the worker kills every tenant sharing it).
        self._skip_partial = True
        try:
            if self._send_partial(line):
                self._skip_partial = False
        except Exception as exc:
            print(f"[py-task] send_task_partial failed ({exc}); continuing without partials",
                  file=sys.__stderr__, flush=True)


def exec_with_output(code: Union[str, bytes], exec_globals: Optional[dict] = None,
                     send_partial: Optional[Callable[[str], bool]] = None) -> str:
    """Execute Python code and capture all output, streaming completed lines."""
    output_buffer = _StreamingOutput(send_partial)
    namespace = exec_globals or {}
    if isinstance(code, bytes):
        code = code.decode("utf-8", errors="replace")
    with redirect_stdout(output_buffer), redirect_stderr(output_buffer):
        try:
            exec(code, namespace)
        except Exception:
            traceback.print_exc()

    return output_buffer.getvalue()


def tcp_address_from_env():
    """Frame endpoint of the local daemon: the daemon exports its effective
    TCP port as APPMESH_REST_TcpApiPort, so shifted deployments work as-is."""
    port = int(os.environ.get("APPMESH_REST_TcpApiPort") or 6062)
    return ("127.0.0.1", port)


def _env_ssl_enabled():
    """APPMESH_REST_SSL_SSLEnabled override, parsed like the daemon's bool coercion:
    a numeric value enables when > 0, anything else only when exactly "true"."""
    value = os.environ.get("APPMESH_REST_SSL_SSLEnabled")
    if value is None:
        return None
    if re.fullmatch(r"[+-]?[0-9]+", value):
        return int(value) > 0
    return value == "true"


def _file_ssl_enabled(path):
    """REST.SSL.SSLEnabled of one daemon config.yaml; None when the file is missing.
    An existing file decides: absent key keeps TLS, a quoted value is invalid = TLS."""
    try:
        with open(path, encoding="utf-8") as config_file:
            lines = config_file.readlines()
    except OSError:
        return None
    rest = ssl = None  # indent widths of the enclosing "REST:" / "SSL:" keys
    for line in lines:
        entry = re.match(r"^(\s*)([A-Za-z][\w]*)\s*:(.*)$", line)
        if not entry:
            continue
        indent, key, value = entry.groups()
        if key == "REST":
            rest, ssl = len(indent), None
        elif rest is not None and len(indent) > rest and key == "SSL":
            ssl = len(indent)
        elif ssl is not None and len(indent) > ssl and key == "SSLEnabled":
            scalar = value.split("#", 1)[0].strip()
            if scalar[:1] in ("\"", "'"):
                return True
            return scalar.lower() not in ("false", "no", "off")
    return True


def _transport_plain():
    """Plaintext frames like the entrypoint/CLI/agent decide it: APPMESH_REST_SSL_SSLEnabled
    wins, then work/config/config.yaml shadows the install config; unreadable = TLS."""
    env_enabled = _env_ssl_enabled()
    if env_enabled is not None:
        return not env_enabled
    home = os.environ.get("APPMESH_HOME") or "/opt/appmesh"
    work = os.environ.get("APPMESH_WORK_DIR") or os.path.join(home, "work")
    for path in (os.path.join(work, "config", "config.yaml"), os.path.join(home, "config", "config.yaml")):
        ssl_enabled = _file_ssl_enabled(path)
        if ssl_enabled is not None:
            return not ssl_enabled
    return False


def build_worker():
    """Worker speaking the daemon's frame transport: TLS by default, plain under SSLEnabled=false."""
    address = tcp_address_from_env()
    worker, transport = None, "tls"
    if _transport_plain():
        try:
            worker = AppMeshWorker(client=AppMeshClientTCP(tcp_address=address, ssl_verify=False, plain_transport=True))
            transport = "plain"
        except TypeError:  # SDK predates plain_transport: keep the TLS dial
            pass
    if worker is None:
        worker = AppMeshWorkerTCP(tcp_address=address, ssl_verify=os.environ.get("APPMESH_CA") or None)
    print(f"[py-task] daemon frame transport: {transport}", file=sys.stderr, flush=True)
    return worker


def main():
    """Server loop: fetch a payload, execute it, return the output.

    Transient transport failures (the daemon recycles TCP connections) must end
    at most one task: a crashed worker answers "No process running" to every
    application sharing this App until the keepalive restart.
    """
    context = build_worker()
    if not hasattr(context, "send_task_partial"):
        sys.exit("py-task requires appmesh SDK >= 3.0.24 with task streaming support "
                 "(send_task_partial); upgrade with: pip3 install -U appmesh")
    while True:
        payload = context.fetch_task()  # Wait and fetch a payload (retries transient failures; 412/400 raise)
        output = exec_with_output(payload, send_partial=context.send_task_partial)
        try:
            context.send_task_result(output)  # Return the output back to the client
        except Exception as exc:
            # The caller's request times out on its own; keep serving new tasks.
            print(f"[py-task] send_task_result failed ({exc})", file=sys.__stderr__, flush=True)


if __name__ == "__main__":
    main()
