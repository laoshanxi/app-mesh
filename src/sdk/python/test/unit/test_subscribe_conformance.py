"""SDKContract subscribe conformance scenarios (docs/source/interfaces/SDKContract.md).

Pure unit tests: they stub the transport and never touch a daemon.
"""
import os
import queue
import sys
import threading
import time
import unittest
from unittest import TestCase
from unittest.mock import patch

import msgpack

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))


class TestSubscribeConformance(TestCase):
    """SDKContract conformance scenarios (docs/source/interfaces/SDKContract.md) — no daemon needed."""

    class _FakeWaitClient:
        """Stubs the REST half of wait_for_run; the events injected via
        ``inject_events`` are fired from the backfill call, after subscribe has
        registered the callback (mirrors events arriving mid-wait). The
        ``probe_exit_code`` is what the pinned-output probe (unattributable EXIT
        path) observes."""

        from appmesh.transport_mixin import TransportClientMixin

        wait_for_run = TransportClientMixin.wait_for_run
        _run_base_candidate = staticmethod(TransportClientMixin._run_base_candidate)
        _run_event_base = TransportClientMixin._run_event_base

        def __init__(self, inject_events=None, probe_exit_code=None):
            self.inject_events = inject_events or []
            self.probe_exit_code = probe_exit_code
            self.callback = None
            self.unsubscribed = False
            self.unsubscribe_calls = 0
            self.deleted = False

        def subscribe(self, app_name, events=None, callback=None):
            from appmesh.subscribe import SubscriptionResult

            self.callback = callback
            return SubscriptionResult(subscription_id="sub-" + app_name, app_name=app_name, events=events or [])

        def get_app(self, app_name):
            return {"name": app_name}

        def get_app_output(self, app_name, stdout_position=0, stdout_index=0, process_uuid="", timeout=0, **kwargs):
            from appmesh.app_output import AppOutput

            if self.callback and self.inject_events and not getattr(self, "_fired", False):
                self._fired = True
                for event in self.inject_events:
                    self.callback(event)
            return AppOutput(status_code=200, output="", output_position=None, exit_code=self.probe_exit_code)

        def unsubscribe(self, subscription_id):
            self.unsubscribed = True
            self.unsubscribe_calls += 1

        def delete_app(self, app_name):
            self.deleted = True

    @staticmethod
    def _fake_run():
        from types import SimpleNamespace

        return SimpleNamespace(app_name="waitapp", process_uuid="proc-1")

    @staticmethod
    def _bound_start_then_exit(exit_code):
        """START (binds pid 4321 to proc-1) followed by the process EXIT carrying that pid."""
        from appmesh.subscribe import AppEvent

        return [
            AppEvent(subscription_id="sub-1", event_type="START", data={"pid": 4321, "process_uuid": "proc-1"}),
            AppEvent(subscription_id="sub-1", event_type="EXIT", data={"exit_code": exit_code, "pid": 4321}),
        ]

    def test_s6_negative_exit_code(self):
        """Conformance: S6 — a negative exit code (signal kill, e.g. -2 = SIGINT) is
        returned as the exit code, never conflated with an error sentinel."""
        client = self._FakeWaitClient(inject_events=self._bound_start_then_exit(-2))
        code = client.wait_for_run(self._fake_run(), timeout=5)
        self.assertEqual(-2, code)
        self.assertTrue(client.deleted, "run app must be deleted after a real observed exit")

    def test_exit_topic_association_sibling_exit_does_not_wake(self):
        """Topic/association contract: an EXIT on the shared base topic whose pid does
        not match our binding (a sibling's exit) must NOT wake the wait — the
        pinned-output probe finds our process still running and the wait keeps going."""
        from appmesh.subscribe import AppEvent

        client = self._FakeWaitClient(inject_events=[
            AppEvent(subscription_id="sub-1", event_type="START", data={"pid": 9999, "process_uuid": "sibling-1"}),
            AppEvent(subscription_id="sub-1", event_type="EXIT", data={"exit_code": 7, "pid": 9999}),
        ])
        code = client.wait_for_run(self._fake_run(), timeout=2)
        self.assertIsNone(code, "a sibling's EXIT must not complete the wait")
        self.assertFalse(client.deleted, "no exit observed — run app must not be deleted")

    def test_exit_topic_association_unattributed_exit_settled_by_probe(self):
        """Topic/association contract: an unattributable EXIT (subscribe landed after
        START, so no pid binding) is settled by the process-uuid-pinned output probe."""
        from appmesh.subscribe import AppEvent

        client = self._FakeWaitClient(
            inject_events=[AppEvent(subscription_id="sub-1", event_type="EXIT", data={"exit_code": 3, "pid": 5555})],
            probe_exit_code=3)

        code = client.wait_for_run(self._fake_run(), timeout=5)
        self.assertEqual(3, code, "the pinned-output probe must settle our own exit")
        self.assertTrue(client.deleted, "run app must be deleted after the probe-confirmed exit")

    def test_s2_disconnect_unblocks_wait(self):
        """Conformance: S2 — transport disconnect mid-wait_for_run raises
        AppMeshConnectionError promptly instead of hanging, and skips cleanup
        requests on the dead transport."""
        from appmesh.exceptions import AppMeshConnectionError
        from appmesh.subscribe import EVENT_TYPE_DISCONNECTED, AppEvent

        client = self._FakeWaitClient(inject_events=[AppEvent(subscription_id="sub-1", event_type=EVENT_TYPE_DISCONNECTED)])
        with self.assertRaises(AppMeshConnectionError):
            client.wait_for_run(self._fake_run(), timeout=30)
        self.assertFalse(client.unsubscribed, "must not send unsubscribe on a dead transport")
        self.assertFalse(client.deleted, "must not delete the run app after a disconnect")

    def test_s7_response_races_send(self):
        """Conformance: S7 — the pending waiter is registered before the request is
        written, so a response arriving immediately after send is not dropped."""
        import msgpack

        from appmesh.subscribe import MessageDemuxer

        response_buf = msgpack.packb(
            {"uuid": "req-s7", "request_uri": "/appmesh/apps/test", "http_status": 200, "body_msg_type": "", "body": b"{}",
                "headers": {}}
        )
        delivered = threading.Event()

        class ScriptedTransport:
            """Delivers the response only after send_message — the reader thread can
            dispatch it before the sender starts waiting."""

            def __init__(self):
                self._sent = threading.Event()

            def send_message(self, data):
                self._sent.set()

            def receive_message(self):
                self._sent.wait(5)
                if delivered.is_set():
                    time.sleep(0.05)
                    return None
                delivered.set()
                return response_buf

        demuxer = MessageDemuxer(ScriptedTransport())
        demuxer.start()
        try:
            resp = demuxer.send_and_receive("req-s7", b"request-bytes", timeout=5)
            self.assertIsNotNone(resp, "response arriving right after send must not be dropped")
            self.assertEqual("req-s7", resp.uuid)
            self.assertEqual(200, resp.http_status)
        finally:
            demuxer.stop()

    def test_s8_send_failure_releases_pending_entries(self):
        """Conformance: S8 — a transport send failure releases the pending entry
        registered before the send, otherwise each failed request leaks a waiter."""
        from appmesh.exceptions import AppMeshConnectionError
        from appmesh.subscribe import MessageDemuxer

        class BrokenSendTransport:
            """send_message always fails; the reader idles so only the request side runs."""

            def send_message(self, data):
                raise AppMeshConnectionError("socket closed during send")

            def receive_message(self):
                time.sleep(0.05)
                return None

        demuxer = MessageDemuxer(BrokenSendTransport())
        demuxer.start()
        try:
            with self.assertRaises(AppMeshConnectionError):
                demuxer.send_and_receive("req-leak", b"request-bytes", timeout=5)
            self.assertEqual({}, demuxer._pending, "failed send must not leave a pending waiter")
            self.assertEqual({}, demuxer._pending_responses, "failed send must not leave a pending response slot")
        finally:
            demuxer.stop()

    class GatedTransport:
        """Answers every request with a 200 for its own uuid; the first receive blocks
        until released so the test controls when the legacy direct read completes."""

        def __init__(self):
            self._responses = queue.Queue()
            self.sent = threading.Event()
            self.release_first = threading.Event()
            self.receive_count = 0
            self.closed = False

        def set_bearer_token(self, token):
            pass

        def connected(self):
            return not self.closed

        def connect(self):
            pass

        def send_message(self, data):
            req = msgpack.unpackb(data, raw=False)
            if req["request_uri"].endswith("/subscribe"):
                body = b'{"subscription_id":"sub-1","app_name":"demo","events":["START"]}'
            else:
                body = b'{"name":"legacy-app"}'
            resp = {
                "uuid": req["uuid"],
                "request_uri": req["request_uri"],
                "http_status": 200,
                "body_msg_type": "application/json",
                "body": body,
                "headers": {},
            }
            self._responses.put(msgpack.packb(resp))
            self.sent.set()

        def receive_message(self):
            self.receive_count += 1
            if self.receive_count == 1:
                self.release_first.wait(10)
            try:
                return self._responses.get(timeout=0.5)
            except queue.Empty:
                from appmesh.exceptions import AppMeshTimeoutError

                raise AppMeshTimeoutError("no scripted response") from None

        def close(self):
            self.closed = True

        def __str__(self):
            return "tcp://gated"

    def test_demuxer_start_waits_for_in_flight_direct_read(self):
        """A subscribe starting while a legacy request is still reading must not let the
        new reader thread consume that request's response: the direct read registers
        itself and _ensure_demuxer drains it before starting the reader."""
        from appmesh.client_tcp import AppMeshClientTCP

        transport = self.GatedTransport()
        client = AppMeshClientTCP(ssl_verify=False, plain_transport=True, bearer_token="tok")
        client.tcp_transport = transport

        legacy_done = threading.Event()
        legacy_result = {}

        def do_legacy_read():
            try:
                legacy_result["app"] = client.get_app("legacy-app")
            except Exception as e:  # pylint: disable=broad-exception-caught
                legacy_result["error"] = e
            finally:
                legacy_done.set()

        reader = threading.Thread(target=do_legacy_read, daemon=True)
        reader.start()
        self.assertTrue(transport.sent.wait(5), "legacy request must have been sent")

        sub_done = threading.Event()
        sub_result = {}

        def do_subscribe():
            try:
                sub_result["result"] = client.subscribe("demo", ["START"])
            except Exception as e:  # pylint: disable=broad-exception-caught
                sub_result["error"] = e
            finally:
                sub_done.set()

        subscriber = threading.Thread(target=do_subscribe, daemon=True)
        subscriber.start()
        # The subscribe thread parks in _ensure_demuxer with the demuxer assigned but
        # not started while the legacy read holds the barrier.
        deadline = time.time() + 5
        while time.time() < deadline and not (client._demuxer and not client._demuxer._running):
            time.sleep(0.01)
        self.assertIsNotNone(client._demuxer, "subscribe must have created the demuxer")
        self.assertFalse(client._demuxer._running, "reader must not start before the direct read drains")

        transport.release_first.set()
        self.assertTrue(legacy_done.wait(10))
        self.assertNotIn("error", legacy_result, f"legacy read failed: {legacy_result.get('error')}")
        self.assertEqual("legacy-app", legacy_result["app"].name)
        self.assertTrue(sub_done.wait(10))
        self.assertNotIn("error", sub_result, f"subscribe failed: {sub_result.get('error')}")
        self.assertEqual("sub-1", sub_result["result"].subscription_id)
        self.assertTrue(client._demuxer._running, "reader starts once the direct read drained")

    def test_atomic_add_starts_demuxer_before_request(self):
        """The reader must own the connection before atomic register_app can emit START."""
        from types import SimpleNamespace

        from appmesh.transport_mixin import TransportClientMixin

        actions = []

        class FakeDemuxer:
            def register_event_callback(self, sub_id, callback):
                actions.append(("callback", sub_id, callback))

        class FakeBase:
            def register_app(self, app, subscribe_events=None):
                actions.append(("request", tuple(subscribe_events or ())))
                return SimpleNamespace(subscription_id="sub-atomic")

        class FakeClient(TransportClientMixin, FakeBase):
            def __init__(self):
                self._demuxer = None

            def _ensure_demuxer(self):
                actions.append(("demuxer",))
                self._demuxer = FakeDemuxer()

        callback = lambda event: None
        result = FakeClient().register_app(object(), subscribe_events=["START", "EXIT"], callback=callback)

        self.assertEqual("sub-atomic", result.subscription_id)
        self.assertEqual(["demuxer", "request", "callback"], [action[0] for action in actions])

    def test_ensure_demuxer_connects_first_and_replaces_stopped_reader(self):
        """A reader started on a disconnected transport exits immediately; reconnect
        before starting it, and never retain that stopped demuxer on recovery."""
        from types import SimpleNamespace

        from appmesh.transport_mixin import TransportClientMixin

        actions = []

        class FakeTransport:
            def __init__(self):
                self.is_connected = False

            def connected(self):
                return self.is_connected

            def connect(self):
                actions.append("connect")
                self.is_connected = True

        class FakeDemuxer:
            def __init__(self, transport):
                self._running = False
                actions.append("construct-connected" if transport.connected() else "construct-disconnected")

            def start(self):
                actions.append("start")
                self._running = True

        client = SimpleNamespace(_transport=FakeTransport(), _demuxer=SimpleNamespace(_running=False))
        # _ensure_demuxer drains the direct-read barrier before starting the reader.
        client._legacy_reads = 0
        client._legacy_reads_cond = threading.Condition()
        client._get_reads_barrier = lambda: client._legacy_reads_cond
        with patch("appmesh.transport_mixin.MessageDemuxer", FakeDemuxer):
            TransportClientMixin._ensure_demuxer(client)

        self.assertEqual(["connect", "construct-connected", "start"], actions)
        self.assertIsInstance(client._demuxer, FakeDemuxer)

    def test_tcp_file_transfer_uses_ephemeral_connection_while_demuxer_active(self):
        """File upload/download succeed over an ephemeral TCP connection without stopping the demuxer."""
        import socket
        import struct
        import tempfile
        from pathlib import Path
        import msgpack
        from appmesh.client_tcp import AppMeshClientTCP
        from appmesh.tcp_transport import TCPTransport
        from appmesh.token_provider import TokenProvider

        MAGIC = TCPTransport.TCP_MESSAGE_MAGIC
        HDR = TCPTransport.TCP_MESSAGE_HEADER_LENGTH

        def recv_exact(conn, n):
            buf = bytearray()
            while len(buf) < n:
                chunk = conn.recv(n - len(buf))
                if not chunk:
                    raise EOFError()
                buf.extend(chunk)
            return bytes(buf)

        def recv_frame(conn):
            magic, length = struct.unpack("!II", recv_exact(conn, HDR))
            self.assertEqual(magic, MAGIC)
            return recv_exact(conn, length) if length > 0 else b""

        def send_frame(conn, payload: bytes):
            conn.sendall(struct.pack("!II", MAGIC, len(payload)) + payload)

        class RefreshProvider(TokenProvider):
            def __init__(self):
                self.token = "tok-1"
                self.refreshes = 0

            def get_access_token(self):
                return self.token

            @property
            def can_refresh(self):
                return True

            def refresh_access_token(self, rejected_token=None):
                if rejected_token == self.token:
                    self.refreshes += 1
                    self.token = "tok-2"
                return self.token

        uploaded = bytearray()
        upload_headers_seen = []
        primary_conn_holder = []
        conn_count = [0]
        stop_server = threading.Event()

        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", 0))
        port = srv.getsockname()[1]
        srv.listen(8)
        srv.settimeout(0.2)

        def handle_conn(conn):
            try:
                while not stop_server.is_set():
                    raw = recv_frame(conn)
                    req = msgpack.unpackb(raw, raw=False)
                    uri = req["request_uri"]
                    if uri.endswith("/subscribe"):
                        primary_conn_holder.append(conn)
                        resp = {
                            "uuid": req["uuid"],
                            "request_uri": uri,
                            "http_status": 200,
                            "body_msg_type": "application/json",
                            "body": b'{"subscription_id":"sub-live","app_name":"demo","events":["START"]}',
                            "headers": {},
                        }
                        send_frame(conn, msgpack.packb(resp))
                        stop_server.wait(5)
                        return
                    if uri == "/appmesh/files" and req["http_method"] == "POST":
                        upload_headers_seen.append(dict(req["headers"]))
                        if req["headers"].get("Authorization") == "Bearer tok-1":
                            resp = {
                                "uuid": req["uuid"],
                                "request_uri": uri,
                                "http_status": 401,
                                "body_msg_type": "application/json",
                                "body": b'{"message":"expired"}',
                                "headers": {"WWW-Authenticate": 'Bearer error="invalid_token"'},
                            }
                            send_frame(conn, msgpack.packb(resp))
                            continue
                        resp = {
                            "uuid": req["uuid"],
                            "request_uri": uri,
                            "http_status": 200,
                            "body_msg_type": "",
                            "body": b"",
                            "headers": {
                                "X-Send-File-Socket": "true",
                                "X-File-Upload-Ack": "true",
                            },
                        }
                        send_frame(conn, msgpack.packb(resp))
                        while True:
                            chunk = recv_frame(conn)
                            if not chunk:
                                break
                            uploaded.extend(chunk)
                        ack = {
                            "uuid": req["uuid"],
                            "request_uri": uri,
                            "http_status": 200,
                            "body_msg_type": "application/json",
                            "body": b'{"message":"OK"}',
                            "headers": {"Content-Type": "application/json"},
                        }
                        send_frame(conn, msgpack.packb(ack))
                        return
                    if uri == "/appmesh/files" and req["http_method"] == "GET":
                        resp = {
                            "uuid": req["uuid"],
                            "request_uri": uri,
                            "http_status": 200,
                            "body_msg_type": "",
                            "body": b"",
                            "headers": {"X-Recv-File-Socket": "true"},
                        }
                        send_frame(conn, msgpack.packb(resp))
                        send_frame(conn, bytes(uploaded[:5]))
                        send_frame(conn, bytes(uploaded[5:]))
                        send_frame(conn, b"")
                        return
            except (EOFError, OSError):
                pass
            finally:
                conn.close()

        threads = []

        def accept_loop():
            while not stop_server.is_set():
                try:
                    c, _ = srv.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                conn_count[0] += 1
                t = threading.Thread(target=handle_conn, args=(c,), daemon=True)
                t.start()
                threads.append(t)

        accepter = threading.Thread(target=accept_loop, daemon=True)
        accepter.start()

        events_seen = []
        event_arrived = threading.Event()
        provider = RefreshProvider()
        client = AppMeshClientTCP(
            tcp_address=("127.0.0.1", port),
            ssl_verify=False,
            plain_transport=True,
            token_provider=provider,
            api_key="k1",
            api_secret="s1",
        )
        client.forward_to = "node-b"
        try:
            def on_event(ev):
                events_seen.append(ev)
                event_arrived.set()

            client.subscribe("demo", ["START"], callback=on_event)
            self.assertTrue(client._demuxer._running)

            payload = b"hello-ephemeral-transfer-payload"
            with tempfile.TemporaryDirectory() as tmp:
                src = Path(tmp) / "src.bin"
                dst = Path(tmp) / "dst.bin"
                src.write_bytes(payload)
                client.upload_file(str(src), "/remote/file.bin")
                client.download_file("/remote/file.bin", str(dst))
                self.assertEqual(dst.read_bytes(), payload)

            self.assertEqual(bytes(uploaded), payload)
            self.assertEqual(provider.refreshes, 1)
            self.assertEqual(len(upload_headers_seen), 2)
            self.assertEqual(upload_headers_seen[0]["X-Target-Host"], "node-b")
            self.assertEqual(upload_headers_seen[1]["Authorization"], "Bearer tok-2")
            self.assertNotEqual(upload_headers_seen[0]["X-Nonce"], upload_headers_seen[1]["X-Nonce"])
            self.assertEqual(conn_count[0], 3)
            self.assertTrue(client._demuxer._running)

            evt_resp = {
                "uuid": "evt-1",
                "request_uri": "/appmesh/event",
                "http_status": 200,
                "body_msg_type": "application/json",
                "body": b'{"subscription_id":"sub-live","event_type":"START","app_name":"demo","timestamp":1,"sequence":1,"data":{}}',
                "headers": {},
            }
            send_frame(primary_conn_holder[0], msgpack.packb(evt_resp))
            self.assertTrue(event_arrived.wait(2))
            self.assertEqual(events_seen[0].event_type, "START")
        finally:
            stop_server.set()
            client.close()
            srv.close()
            accepter.join(timeout=2)
            for t in threads:
                t.join(timeout=2)


if __name__ == "__main__":
    unittest.main()
