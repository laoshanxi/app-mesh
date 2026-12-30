"""Shared transport logic for TCP and WSS clients."""

import json
import logging
import threading
import uuid
from http import HTTPStatus
from typing import Optional

import requests
from requests.structures import CaseInsensitiveDict

from .app import App
from .app_run import OutputHandler
from .client_http import AppMeshClient
from .exceptions import AppMeshAppRemovedError, AppMeshAuthError, AppMeshConnectionError, AppMeshRequestError
from . import request_signature
from .streaming import route_hint
from .subscribe import (
    EVENT_TYPE_DISCONNECTED,
    AppEvent,
    EventCallback,
    MessageDemuxer,
    SubscriptionResult,
)
from .tcp_messages import RequestMessage, ResponseMessage

logger = logging.getLogger(__name__)

class TransportClientMixin:
    """Mixin providing shared request/response logic for TCP and WSS transport clients.

    Design note: TCP/WSS clients deliberately inherit AppMeshClient rather than wrap it —
    every REST method funnels through ``_request_http``, so overriding that one choke point
    with msgpack framing (adapted into a ``requests.Response``) reuses all inherited methods
    and bearer-token injection unchanged, at the cost of a mostly idle ``requests.Session``
    (which the WSS client reuses for its file-transfer HTTPS data channel).

    Subclasses must define:
        - _transport: the transport object (TCPTransport or WSSTransport)
        - _HTTP_USER_AGENT_TRANSPORT: user agent string for this transport
    """

    _ENCODING_UTF8 = "utf-8"

    _demuxer: Optional[MessageDemuxer] = None

    # Legacy direct reads (requests that predate the demuxer) register under a
    # per-instance condition so _ensure_demuxer drains them before a reader starts.
    _legacy_reads = 0
    _legacy_reads_cond: Optional[threading.Condition] = None
    _legacy_reads_cond_lock = threading.Lock()

    supports_events = True

    def _convert_bytes(self, body) -> bytes:
        """Prepare request body for transmission."""
        if body is None:
            return b""

        if isinstance(body, (bytes, bytearray, memoryview)):
            return bytes(body)

        if isinstance(body, str):
            return body.encode(self._ENCODING_UTF8)

        if isinstance(body, (dict, list)):
            # allow_nan=False: NaN/Infinity are invalid JSON and the daemon rejects
            # them with an opaque 400; fail at the sender instead.
            return json.dumps(body, allow_nan=False).encode(self._ENCODING_UTF8)

        raise TypeError(f"Unsupported body type: {type(body)}")

    def _request_http(
        self,
        method: AppMeshClient._Method,
        path: str,
        query: Optional[dict] = None,
        header: Optional[dict] = None,
        body=None,
        raise_on_fail: bool = True,
    ) -> requests.Response:
        """Send HTTP request over transport.

        Args:
            method: HTTP method.
            path: URI path.
            query: Query parameters.
            header: HTTP headers.
            body: Request body.
            raise_on_fail: Raise exception on HTTP error.

        Returns:
            Simulated HTTP response.
        """
        return self._request_on_transport(
            method,
            path,
            query=query,
            header=header,
            body=body,
            raise_on_fail=raise_on_fail,
        )

    def _request_on_transport(
        self,
        method: AppMeshClient._Method,
        path: str,
        query: Optional[dict] = None,
        header: Optional[dict] = None,
        body=None,
        raise_on_fail: bool = True,
        transport=None,
    ) -> requests.Response:
        body_bytes = self._convert_bytes(body)
        caller_manages_auth = bool(
            header and any(key.lower() == self._HTTP_HEADER_KEY_AUTH.lower() for key in header)
        )
        provider = None if caller_manages_auth else self._token_provider
        rejected_token = None
        # Snapshot for the 401 gate below (same rule as the HTTP transport): a signed
        # request only refreshes when the server pins the blame on the bearer.
        signing = self._request_signature_enabled()
        use_demuxer = transport is None

        for attempt in range(2):
            active_transport = self._transport if transport is None else transport

            token = None
            if provider is not None:
                token = self._get_bearer_token(
                    force_refresh=attempt == 1,
                    rejected_token=rejected_token,
                )
            elif header:
                authorization = next(
                    (value for key, value in header.items() if key.lower() == self._HTTP_HEADER_KEY_AUTH.lower()),
                    None,
                )
                if authorization and authorization.lower().startswith("bearer "):
                    token = authorization[7:].strip()

            set_handshake_token = getattr(active_transport, "set_bearer_token", None)
            if set_handshake_token:
                set_handshake_token(token)
            if not active_transport.connected():
                active_transport.connect()

            appmesh_request = RequestMessage()
            appmesh_request.uuid = str(uuid.uuid4())
            appmesh_request.http_method = method.value
            appmesh_request.request_uri = path
            appmesh_request.client_addr = self._transport_client_addr
            appmesh_request.headers[self._HTTP_HEADER_KEY_USER_AGENT] = self._HTTP_USER_AGENT_TRANSPORT
            if self.namespace and not (
                header and any(key.lower() == self._HTTP_HEADER_KEY_X_NAMESPACE.lower() for key in header)
            ):
                appmesh_request.headers[self._HTTP_HEADER_KEY_X_NAMESPACE] = self.namespace

            if provider is not None:
                # WSS authenticates once during upgrade; TCP has no handshake
                # and therefore carries the bearer in each request envelope.
                if token and not set_handshake_token:
                    appmesh_request.headers[self._HTTP_HEADER_KEY_AUTH] = f"Bearer {token}"

            target_host = self.forward_to
            if target_host:
                appmesh_request.headers[self._HTTP_HEADER_KEY_X_TARGET_HOST] = target_host
                # WSS authenticates the gateway during upgrade; a forwarded request
                # is a new hop, so the target must also receive the current bearer.
                if token:
                    appmesh_request.headers[self._HTTP_HEADER_KEY_AUTH] = f"Bearer {token}"
            if header:
                appmesh_request.headers.update(header)
            if query:
                appmesh_request.query.update(query)
            if body_bytes:
                appmesh_request.body = body_bytes
                if isinstance(body, (dict, list)) and not any(
                    k.lower() == "content-type" for k in appmesh_request.headers
                ):
                    # JSON bodies carry their type unless the caller set one
                    # (mirrors the HTTP transport).
                    appmesh_request.headers["Content-Type"] = "application/json"

            if self._request_signature_enabled():
                # Signature headers ride in the framed header map; the framed message
                # uuid is the nonce (Security.md). Signed after all fields are final.
                key_id, secret = self._api_credentials or ("", "")
                appmesh_request.headers.update(
                    request_signature.signed_headers(
                        key_id,
                        secret,
                        method.value,
                        path,
                        appmesh_request.query,
                        body_bytes,
                        nonce=appmesh_request.uuid,
                    )
                )

            data = appmesh_request.serialize()
            # Claiming a direct read and checking the demuxer is one atomic step, so a
            # concurrent _ensure_demuxer() drains the claim before starting the reader.
            direct_read = use_demuxer and self._begin_direct_read()
            try:
                if use_demuxer and not direct_read:
                    appmesh_resp = self._demuxer.send_and_receive(appmesh_request.uuid, data)
                    if not appmesh_resp:
                        active_transport.close()
                        raise AppMeshConnectionError(f"{self._transport_name} connection lost while waiting for response")
                else:
                    active_transport.send_message(data)
                    resp_data = active_transport.receive_message()
                    if not resp_data:
                        active_transport.close()
                        raise AppMeshConnectionError(f"{self._transport_name} connection broken")
                    appmesh_resp = ResponseMessage.from_bytes(resp_data)
            finally:
                if direct_read:
                    self._end_direct_read()

            response = requests.Response()
            response.status_code = appmesh_resp.http_status
            response.headers = CaseInsensitiveDict(appmesh_resp.headers)
            if isinstance(appmesh_resp.body, bytes):
                response._content = appmesh_resp.body
            else:
                response._content = str(appmesh_resp.body).encode(self._ENCODING_UTF8)
            if appmesh_resp.body_msg_type:
                response.headers["Content-Type"] = appmesh_resp.body_msg_type

            if (
                response.status_code == HTTPStatus.UNAUTHORIZED
                and attempt == 0
                and provider is not None
                and provider.can_refresh
                and self._should_retry_unauthorized(signing, response)
            ):
                rejected_token = token
                continue

            if raise_on_fail:
                response.reason = str(response._content)
                response.url = f"{str(active_transport)}/{path.lstrip('/')}"
                if response.status_code in (HTTPStatus.UNAUTHORIZED, HTTPStatus.FORBIDDEN):
                    raise AppMeshAuthError(
                        f"HTTP {response.status_code}: {response.reason}",
                        response.status_code,
                    )
                try:
                    response.raise_for_status()
                except requests.exceptions.HTTPError as e:
                    raise AppMeshRequestError(f"HTTP request failed: {e}", response.status_code) from e

            return response

        raise AppMeshAuthError("TokenProvider failed to replace a rejected access token", HTTPStatus.UNAUTHORIZED)

    def _sse_request(
        self,
        method: AppMeshClient._Method,
        path: str,
        query: Optional[dict] = None,
        body=None,
    ) -> requests.Response:
        """Open an SSE stream over a direct HTTPS connection.

        The framed transport cannot carry a chunked event stream, so streaming endpoints
        bypass it (like the WSS file data channel); without a bearer token the daemon
        answers 401.

        A forwarded stream (``forward_to`` set) dials the agent REST listener (``agent_port``)
        with ``X-Target-Host``: the engine listener rejects that header on stream routes.
        """
        from urllib import parse as _parse

        headers = {self._HTTP_HEADER_KEY_USER_AGENT: self._HTTP_USER_AGENT_TRANSPORT}
        if self.namespace:
            headers[self._HTTP_HEADER_KEY_X_NAMESPACE] = self.namespace
        token = self._get_bearer_token()
        if token:
            headers[self._HTTP_HEADER_KEY_AUTH] = f"Bearer {token}"
        # Same empty-body hash exemption as the streamed file side channels. The
        # signature never covers the target host, so it is valid on either listener.
        self._append_signature_headers(headers, method.value.replace("_STREAM", ""), path, query)
        url = _parse.urljoin(self.base_url, path)
        if self.forward_to:
            url = _parse.urljoin(self._agent_base_url, path)
            headers[self._HTTP_HEADER_KEY_X_TARGET_HOST] = self.forward_to
        request_kwargs = {
            "url": url,
            "headers": headers,
            "cert": self.ssl_client_cert,
            "verify": self.ssl_verify,
            "timeout": self.request_timeout,
        }
        try:
            if method in (AppMeshClient._Method.GET_STREAM, AppMeshClient._Method.GET):
                resp = self.session.get(params=query, stream=True, **request_kwargs)
            else:
                resp = self.session.post(params=query, data=body, stream=True, **request_kwargs)
        except requests.exceptions.RequestException as e:
            raise AppMeshConnectionError(f"SSE request failed: {e}") from e
        if resp.status_code in (HTTPStatus.UNAUTHORIZED, HTTPStatus.FORBIDDEN):
            raise AppMeshAuthError(f"HTTP {resp.status_code}: {resp.reason}", resp.status_code)
        try:
            resp.raise_for_status()
        except requests.exceptions.HTTPError as e:
            # 404/405 on a streaming route: the base_url endpoint does not serve it
            # (an older engine, or a proxy without the streaming location) — say so.
            hint = route_hint(resp.status_code)
            if self.forward_to and resp.status_code in (HTTPStatus.NOT_FOUND, HTTPStatus.METHOD_NOT_ALLOWED):
                # The agent forwards "host:port" to that port: an explicit TCP port lands the
                # stream on a listener without stream routes.
                hint += (f" The forward target {self.forward_to!r} names the target's TCP listener, which serves no"
                         " streams: use a bare host (or the target's agent REST port, 6060).")
            raise AppMeshRequestError(f"SSE request failed: {e}{hint}", resp.status_code) from e
        return resp

    def register_app(self, app: App, subscribe_events: Optional[list] = None, callback: Optional[EventCallback] = None) -> App:
        """Register an app, optionally subscribing atomically and wiring a local callback.

        Reuses the base ``register_app`` for the HTTP round-trip + ``subscription_id`` parsing,
        then registers ``callback`` against the local demuxer keyed by the new subscription.
        """
        # The daemon creates the subscription before starting the app, so an event can
        # race the response: the demuxer must own the read side before sending.
        if subscribe_events:
            self._ensure_demuxer()
        result_app = super().register_app(app, subscribe_events=subscribe_events)
        if callback and result_app.subscription_id:
            self._demuxer.register_event_callback(result_app.subscription_id, callback)
        return result_app

    def subscribe(self, app_name: str, events: Optional[list] = None,
        callback: Optional[EventCallback] = None) -> SubscriptionResult:
        """Subscribe to app events over the transport connection.

        Args:
            app_name: Application name, or "*" for all apps.
            events: List of event types (e.g. ["START", "EXIT", "STDOUT"]).
            callback: Function called with AppEvent for each received event.

        Returns:
            SubscriptionResult with subscription_id, app_name, and events.
        """
        # Once the server installs the subscription, an event may race its response:
        # start the sole socket reader first so replies and events separate by UUID/URI.
        self._ensure_demuxer()

        path = "/appmesh/apps/subscribe"
        if app_name and app_name != "*":
            path = f"/appmesh/apps/{app_name}/subscribe"

        query = {}
        if events:
            query["events"] = ",".join(events)

        resp = self._request_http(AppMeshClient._Method.POST, path=path, query=query)
        result_data = resp.json()
        result = SubscriptionResult(
            subscription_id=result_data.get("subscription_id", ""),
            app_name=result_data.get("app_name", ""),
            events=result_data.get("events", []),
        )

        if callback and result.subscription_id:
            self._demuxer.register_event_callback(result.subscription_id, callback)

        return result

    def unsubscribe(self, subscription_id: str) -> None:
        """Remove an event subscription.

        Idempotent: the daemon drops a subscription itself when its app is removed, so
        an unknown subscription id (HTTP 404) is not an error.

        Args:
            subscription_id: The subscription ID returned by subscribe().
        """
        query = {"subscription_id": subscription_id}
        try:
            self._request_http(AppMeshClient._Method.DELETE, path="/appmesh/apps/subscribe", query=query)
        except AppMeshRequestError as e:
            if e.status_code != HTTPStatus.NOT_FOUND:
                raise

        if self._demuxer:
            self._demuxer.unregister_event_callback(subscription_id)

    def _begin_direct_read(self) -> bool:
        """Claim a legacy direct read on the main connection.

        Returns False when the demuxer already owns the read side; otherwise the
        read is registered so a concurrent demuxer start waits for it to finish."""
        barrier = self._get_reads_barrier()
        with barrier:
            if self._demuxer and self._demuxer._running:
                return False
            self._legacy_reads += 1
            return True

    def _end_direct_read(self) -> None:
        """Release a claim from _begin_direct_read and wake a waiting demuxer start."""
        barrier = self._get_reads_barrier()
        with barrier:
            self._legacy_reads -= 1
            if not self._legacy_reads:
                barrier.notify_all()

    def _get_reads_barrier(self) -> threading.Condition:
        """The per-instance direct-read barrier, created on first use."""
        if self._legacy_reads_cond is None:
            with TransportClientMixin._legacy_reads_cond_lock:
                if self._legacy_reads_cond is None:
                    self._legacy_reads_cond = threading.Condition()
        return self._legacy_reads_cond

    def _ensure_demuxer(self) -> None:
        """Start the message demuxer if not already running."""
        if self._demuxer and self._demuxer._running:
            return
        transport = self._transport
        set_handshake_token = getattr(transport, "set_bearer_token", None)
        if set_handshake_token:
            set_handshake_token(self._get_bearer_token())
        if not transport.connected():
            transport.connect()
        self._demuxer = MessageDemuxer(transport)
        # Hold the barrier across start(): after the last direct read drains, no new
        # one can register until the reader thread owns the connection.
        barrier = self._get_reads_barrier()
        with barrier:
            while self._legacy_reads:
                barrier.wait()
            self._demuxer.start()

    @staticmethod
    def _run_base_candidate(instance_name: str) -> Optional[str]:
        """Strip the engine-generated ``_<index>`` suffix from a run instance name.

        The daemon appends ``_<index>`` to the base run name; a base name may
        itself end in ``_<digits>``, so only the last group goes.
        """
        idx = instance_name.rfind("_")
        if idx <= 0:
            return None
        suffix = instance_name[idx + 1:]
        return instance_name[:idx] if suffix.isdigit() else None

    def _run_event_base(self, candidate: str, instance_name: str) -> Optional[str]:
        """Resolve the topic ``PROCESS_START``/``PROCESS_EXIT`` are published under.

        A run of an existing registration publishes its process events under the base
        application's name; an ad-hoc run keeps the instance name. The daemon is
        asked instead of trusting the name shape: ``None`` when the candidate has no
        live registration behind it (or equals the instance name).
        """
        if not candidate or candidate == instance_name:
            return None
        try:
            self.get_app(candidate)
            return candidate
        except Exception:
            return None

    def wait_for_run(self, run, stdout_handler: Optional[OutputHandler] = None, timeout: int = 0) -> Optional[int]:
        """Override: use subscribe-based streaming on TCP/WSS instead of polling.

        Subscribes the run instance name for ``STDOUT``/``REMOVED`` (plus
        ``START``/``EXIT``, which an ad-hoc run publishes there) and — when the run
        targets a registered application — the base application's name for
        ``START``/``EXIT``: the process events of an on-demand run instance are
        published under its base application's name while stdout keeps the
        instance name.

        EXIT association: the payload carries ``pid`` but no process identity, and
        the base topic is shared by concurrent sibling runs. ``START`` events carry
        ``pid`` + ``process_uuid`` — the wait binds its own pid from the START that
        matches the run's ``process_uuid`` and accepts only an EXIT whose ``pid``
        matches. An unattributable EXIT (a sibling's, or ours when the subscribe
        landed after START) never wakes the wait directly: it triggers a
        ``get_app_output`` probe pinned to the run's ``process_uuid``, which reports
        ``exit_code`` only once THIS run's process finished. A one-shot backfill of
        the same endpoint covers bytes (and an exit) emitted before the subscribe
        took effect.

        Returns:
            Exit code if the process finished, or ``None`` when ``timeout`` elapsed first.

        Raises:
            AppMeshAppRemovedError: If the app was removed before its exit was observed.
            AppMeshConnectionError: If the transport disconnected while waiting, or the
                daemon delivered an unparseable exit code.
        """
        if not run or not run.app_name:
            return None

        wait_timeout: Optional[float] = None if timeout in (0, None) else float(timeout)

        exit_code: Optional[int] = None
        failure: Optional[Exception] = None
        disconnected = False
        delivered_until = 0
        done = threading.Event()
        lock = threading.Lock()
        bound_pid: Optional[int] = None

        def deliver(chunk, pos: int) -> None:
            nonlocal delivered_until
            if not chunk:
                return
            chunk_bytes = chunk.encode("utf-8") if isinstance(chunk, str) else bytes(chunk)
            with lock:
                end = pos + len(chunk_bytes)
                if end <= delivered_until:
                    return
                start_pos = pos
                if pos < delivered_until:
                    chunk_bytes = chunk_bytes[delivered_until - pos:]
                    start_pos = delivered_until
                delivered_until = end
            if stdout_handler is not None:
                try:
                    stdout_handler(chunk_bytes.decode("utf-8", errors="replace"), start_pos)
                except Exception:
                    pass

        def probe_output() -> None:
            """Settle an unattributable EXIT against our process-pinned output.

            Runs on a worker thread (one per suspicious EXIT) so the demuxer keeps
            dispatching; the pinned ``process_uuid`` makes the answer ours-only.
            """
            nonlocal exit_code
            try:
                probe = self.get_app_output(
                    app_name=run.app_name,
                    stdout_position=0,
                    stdout_index=0,
                    process_uuid=run.process_uuid,
                    timeout=0,
                )
                if probe.output:
                    deliver(probe.output, 0)
                if probe.exit_code is not None and exit_code is None:
                    exit_code = probe.exit_code
                    done.set()
            except Exception as exc:
                logger.warning("pinned output probe failed for %s: %s", run.app_name, exc)

        def on_event(event: AppEvent) -> None:
            nonlocal exit_code, failure, disconnected, bound_pid
            if event.event_type == "STDOUT":
                try:
                    pos = int(event.data.get("position", 0))
                except (TypeError, ValueError):
                    pos = 0
                deliver(event.data.get("output", ""), pos)
            elif event.event_type == "START":
                # START payload: pid + process_uuid — bind our pid for EXIT attribution.
                if run.process_uuid and event.data.get("process_uuid") == run.process_uuid:
                    try:
                        pid = int(event.data.get("pid", 0))
                    except (TypeError, ValueError):
                        pid = 0
                    if pid > 0:
                        bound_pid = pid
            elif event.event_type == "EXIT":
                try:
                    event_pid = int(event.data.get("pid"))
                except (TypeError, ValueError):
                    event_pid = None
                if event_pid is not None and bound_pid is not None and event_pid == bound_pid:
                    try:
                        exit_code = int(event.data.get("exit_code"))
                    except (TypeError, ValueError):
                        failure = AppMeshConnectionError(f"EXIT event for '{run.app_name}' carried an unparseable exit_code: "
                            f"{event.data.get('exit_code')!r}")
                    done.set()
                else:
                    # Not attributable to this instance (no pid binding yet, or a
                    # sibling's EXIT on the shared base topic): confirm against
                    # our pinned output before waking.
                    threading.Thread(target=probe_output, daemon=True).start()
            elif event.event_type == "REMOVED":
                if exit_code is None and failure is None:
                    failure = AppMeshAppRemovedError(f"app '{run.app_name}' was removed before its exit was observed")
                done.set()
            elif event.event_type == EVENT_TYPE_DISCONNECTED:
                disconnected = True
                if exit_code is None and failure is None:
                    failure = AppMeshConnectionError(f"transport disconnected while waiting for '{run.app_name}' to exit")
                done.set()

        # Base-name surface is added below when the run targets a registered
        # application (best-effort: a vanished base cascades a REMOVED under
        # the instance name, so the wait cannot hang silently).
        sub = self.subscribe(run.app_name, ["STDOUT", "START", "EXIT", "REMOVED"], callback=on_event)
        base_subscription_id = None
        candidate = self._run_base_candidate(run.app_name)
        base_topic = self._run_event_base(candidate, run.app_name) if candidate else None
        if base_topic:
            try:
                base_sub = self.subscribe(base_topic, ["START", "EXIT"], callback=on_event)
                base_subscription_id = base_sub.subscription_id
            except Exception as exc:
                logger.warning("base event subscription for '%s' failed: %s", base_topic, exc)

        try:
            # Backfill bytes emitted before subscribe took effect; also catches
            # the case where the process already exited.
            try:
                backfill = self.get_app_output(
                    app_name=run.app_name,
                    stdout_position=0,
                    stdout_index=0,
                    process_uuid=run.process_uuid,
                    timeout=0,
                )
                if backfill.output:
                    deliver(backfill.output, 0)
                if backfill.exit_code is not None and exit_code is None:
                    exit_code = backfill.exit_code
                    done.set()
            except Exception as exc:
                logger.warning("backfill failed for %s: %s", run.app_name, exc)

            done.wait(timeout=wait_timeout)
        finally:
            if not disconnected:
                try:
                    if sub.subscription_id:
                        self.unsubscribe(sub.subscription_id)
                except Exception:
                    pass
                if base_subscription_id:
                    try:
                        self.unsubscribe(base_subscription_id)
                    except Exception:
                        pass
                if exit_code is not None and failure is None:
                    try:
                        self.delete_app(run.app_name)
                    except Exception:
                        pass

        if failure is not None:
            raise failure
        return exit_code
