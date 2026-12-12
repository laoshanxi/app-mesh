"""Event subscription semantics regression pins (round-13, b8905e2a).

Pins the daemon-side lifecycle-event contract that the round-13 SDK fix relies
on (dual-name association + pid binding + pinned output probe): a run of a
registered application publishes START/EXIT under the *base* application name
while stdout keeps the ``<base>_N`` instance name (docs/source/engine/
AppManagement.md section 2), so a base-name EXIT subscription must not hang.

Also pins: EXIT payload fields (exit_code/pid/last_error), argv-mode runs,
sync run_app dispatch, subscribe/unsubscribe error semantics, and the
subscription auto-cleanup on app deletion.

Requires a running daemon with a bearer token in APPMESH_TEST_ACCESS_TOKEN.

Usage:
    python3 src/sdk/python/test/integration/test_events.py
    cd src/sdk/python/test && python3 -m unittest integration.test_events
"""
import os
import sys
import threading
import time
import unittest
from unittest import TestCase
from urllib.parse import urlsplit

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.abspath(os.path.join(_HERE, "..")))        # test/  -> _support package
sys.path.insert(0, os.path.abspath(os.path.join(_HERE, "..", "..")))  # src/sdk/python -> appmesh
from _support import ssl_shim  # noqa: F401  # APPMESH_TEST_SSL_VERIFY override for self-signed daemons
from _support import config
from appmesh import App, AppMeshClient, AppMeshClientTCP, AppMeshClientWSS, AppMeshRequestError
from _support import app_cleanup

# End the module at the app list it started with; one-shot run apps otherwise leak.
setUpModule = app_cleanup.setUpModule
tearDownModule = app_cleanup.tearDownModule

# Event deliveries are push-based; the deadline leaves headroom for slow CI.
EVENT_DEADLINE = 30
# Bounded settle window for negative assertions, after a positive signal arrived.
SETTLE_SECONDS = 2.0
# Daemon-side python binary; a Windows daemon runs python.exe (and cmd has no sleep).
DAEMON_PY = "python" if sys.platform == "win32" else "python3"


def wss_address():
    """WSS endpoint of the test daemon, honoring APPMESH_TEST_URL/WSS_PORT."""
    u = urlsplit(config.BASE_URL)
    return (u.hostname or "127.0.0.1", config.WSS_REST_PORT)


class _EventCollector:
    """Records pushed events and flags the first EXIT; light enough for callbacks."""

    def __init__(self):
        self.events = []
        self.exit_seen = threading.Event()

    def __call__(self, event):
        self.events.append(event)
        if event.event_type == "EXIT":
            self.exit_seen.set()

    def exit_events(self):
        return [e for e in self.events if e.event_type == "EXIT"]

    def describe(self):
        return "; ".join("{} app={} data={}".format(e.event_type, e.app_name, e.data) for e in self.events) \
            or "no events"


class EventSemanticsMixin:
    """Transport-agnostic pins; concrete classes supply self.client (TCP or WSS)."""

    def _make_client(self):
        raise NotImplementedError

    def setUp(self):
        self.client = self._make_client()
        config.attach_test_bearer(self.client)

    def tearDown(self):
        try:
            self.client.close()
        except Exception:
            pass

    def _register_disabled(self, name, command, shell=True):
        """Register a disabled app (auto-start would blur which run emitted events)."""
        try:
            self.client.delete_app(name)  # stale leftover of a failed earlier run
        except Exception:
            pass
        self.client.register_app(App({"command": command, "name": name, "shell": shell, "enabled": 0}))

    def _unsubscribe_safely(self, *subs):
        for sub in subs:
            sub_id = getattr(sub, "subscription_id", None)
            if sub_id:
                try:
                    self.client.unsubscribe(sub_id)
                except Exception:
                    pass

    def _delete_apps_safely(self, *names):
        for name in names:
            try:
                self.client.delete_app(name)
            except Exception:
                pass

    def _raw_unsubscribe(self, sub_id):
        """Daemon-level unsubscribe status code (SDK unsubscribe swallows 404 by design)."""
        response = self.client._request_http(
            AppMeshClient._Method.DELETE,
            path="/appmesh/apps/subscribe",
            query={"subscription_id": sub_id},
            raise_on_fail=False,
        )
        return response.status_code

    # -- round-13 regression pins ------------------------------------------------

    def test_01_registered_shell_spaces_exit_on_base_name(self):
        """Shell command with spaces + cd: base-name EXIT subscription fires (b8905e2a).

        The round-13 failure: waiters listened only on the ``<base>_N`` instance
        name while EXIT publishes under the base name, so a spaces/cd shell app
        seemed to never emit EXIT.
        """
        app_name = "IT_EV_EXIT_SPACES"
        sub = None
        try:
            # cd . keeps the cd+&& shape of the b8905e2a regression on all three shells.
            self._register_disabled(app_name, "cd . && echo it_ev_spaces_ok && exit 0")
            collector = _EventCollector()
            sub = self.client.subscribe(app_name, ["EXIT"], callback=collector)
            run = self.client.run_app_nowait(App({"name": app_name}), max_time=30)
            self.assertTrue(run.app_name.startswith(app_name + "_"),
                            "run of a registered app must instance as <base>_N, got " + run.app_name)
            self.assertTrue(collector.exit_seen.wait(timeout=EVENT_DEADLINE),
                            "no EXIT on base-name subscription within {}s: {}".format(
                                EVENT_DEADLINE, collector.describe()))
            exit_event = collector.exit_events()[-1]
            self.assertEqual("EXIT", exit_event.event_type)
            self.assertEqual(app_name, exit_event.app_name,
                             "EXIT must publish under the base name, got app_name=" + exit_event.app_name)
            self.assertEqual(0, exit_event.data.get("exit_code"))
        finally:
            self._unsubscribe_safely(sub)
            self._delete_apps_safely(app_name)

    def test_02_exit_not_delivered_on_instance_name(self):
        """Dual-name contract: EXIT only on the base name; instance name gets no EXIT."""
        app_name = "IT_EV_DUAL_NAME"
        base_sub = inst_sub = run = None
        try:
            self._register_disabled(app_name, "cd . && echo it_ev_dual && " + DAEMON_PY + ' -c "import time; time.sleep(2)"')
            base_collector = _EventCollector()
            inst_collector = _EventCollector()
            base_sub = self.client.subscribe(app_name, ["EXIT"], callback=base_collector)
            run = self.client.run_app_nowait(App({"name": app_name}), max_time=30)
            # The process sleeps 2s, so the instance-name subscription installs in time.
            inst_sub = self.client.subscribe(run.app_name, ["EXIT"], callback=inst_collector)
            self.assertTrue(base_collector.exit_seen.wait(timeout=EVENT_DEADLINE),
                            "no EXIT on base name within {}s: {}".format(
                                EVENT_DEADLINE, base_collector.describe()))
            self.assertEqual(app_name, base_collector.exit_events()[-1].app_name)
            time.sleep(SETTLE_SECONDS)
            self.assertEqual([], inst_collector.exit_events(),
                             "EXIT must not be delivered under the instance name: " + inst_collector.describe())
        finally:
            self._unsubscribe_safely(base_sub, inst_sub)
            self._delete_apps_safely(run.app_name if run else None, app_name)

    def test_03_wait_for_run_registered_app_does_not_hang(self):
        """SDK wait_for_run of a registered-app run returns instead of hanging.

        Direct pin of the b8905e2a SDK fix (base-name START/EXIT subscription +
        pid binding): a regressed wait_for_run blocks until the timeout and
        returns None, which this assertion flags.
        """
        app_name = "IT_EV_WAIT_REG"
        try:
            self._register_disabled(app_name, "cd . && echo it_ev_wait_a && " + DAEMON_PY
                                              + ' -c "import time; time.sleep(1)" && echo it_ev_wait_b')
            run = self.client.run_app_nowait(App({"name": app_name}), max_time=30)
            code = run.wait(timeout=25)
            self.assertIsNotNone(code, "wait_for_run timed out: round-13 base-name EXIT hang regression")
            self.assertEqual(0, code)
        finally:
            self._delete_apps_safely(app_name)

    def test_04_argv_mode_run_exit_on_base_name(self):
        """Non-shell (argv) command: EXIT of a registered-app run also reaches the base name."""
        app_name = "IT_EV_ARGV_EXIT"
        sub = run = None
        try:
            # argv mode spawns a real executable: cmd.exe exists on Windows, sleep(1) is POSIX.
            self._register_disabled(app_name, "cmd.exe /c exit 0" if sys.platform == "win32" else "sleep 1",
                                    shell=False)
            collector = _EventCollector()
            sub = self.client.subscribe(app_name, ["EXIT"], callback=collector)
            run = self.client.run_app_nowait(App({"name": app_name}), max_time=30)
            self.assertTrue(collector.exit_seen.wait(timeout=EVENT_DEADLINE),
                            "no EXIT for argv-mode run within {}s: {}".format(
                                EVENT_DEADLINE, collector.describe()))
            exit_event = collector.exit_events()[-1]
            self.assertEqual(app_name, exit_event.app_name)
            self.assertEqual(0, exit_event.data.get("exit_code"))
        finally:
            self._unsubscribe_safely(sub)
            self._delete_apps_safely(run.app_name if run else None, app_name)

    def test_05_exit_payload_contract_nonzero(self):
        """EXIT payload carries exit_code/pid/last_error; START carries pid/process_uuid.

        The pid + process_uuid pair is what the round-13 waiters bind an EXIT to
        its own run with; last_error names the return code for nonzero exits.
        """
        app_name = "IT_EV_EXIT7"
        sub = None
        run = None
        try:
            self._register_disabled(app_name, "exit 7")
            collector = _EventCollector()
            sub = self.client.subscribe(app_name, ["START", "EXIT"], callback=collector)
            run = self.client.run_app_nowait(App({"name": app_name}), max_time=30)
            self.assertTrue(collector.exit_seen.wait(timeout=EVENT_DEADLINE),
                            "no EXIT within {}s: {}".format(EVENT_DEADLINE, collector.describe()))
            start_events = [e for e in collector.events if e.event_type == "START"]
            self.assertTrue(start_events, "no START event: " + collector.describe())
            start = start_events[-1]
            self.assertEqual(app_name, start.app_name)
            self.assertIsInstance(start.data.get("pid"), int)
            self.assertGreater(start.data["pid"], 0)
            self.assertEqual(run.process_uuid, start.data.get("process_uuid"),
                             "START process_uuid must match the run handle")
            exit_event = collector.exit_events()[-1]
            self.assertEqual(app_name, exit_event.app_name)
            self.assertEqual(sub.subscription_id, exit_event.subscription_id)
            self.assertIsInstance(exit_event.timestamp, int)
            self.assertGreater(exit_event.timestamp, 0)
            self.assertIsInstance(exit_event.sequence, int)
            self.assertEqual(7, exit_event.data.get("exit_code"))
            self.assertIsInstance(exit_event.data.get("pid"), int)
            self.assertGreater(exit_event.data["pid"], 0)
            self.assertEqual(exit_event.data["pid"], start.data["pid"],
                             "START and EXIT must report the same process pid")
            self.assertIn("return code: 7", exit_event.data.get("last_error") or "",
                          "last_error must name the exit code for a nonzero exit")
        finally:
            self._unsubscribe_safely(sub)
            self._delete_apps_safely(run.app_name if run else None, app_name)

    # -- subscription lifecycle and error semantics ------------------------------

    def test_06_subscribe_nonexistent_app_rejected(self):
        """Subscribing a missing application fails with HTTP 404."""
        with self.assertRaises(AppMeshRequestError) as ctx:
            self.client.subscribe("IT_EV_MISSING_APP", ["EXIT"])
        self.assertEqual(404, ctx.exception.status_code,
                         "missing-app subscribe must map to 404, got " + str(ctx.exception.status_code))

    def test_07_unsubscribe_unknown_and_repeat(self):
        """Daemon answers 404 for unknown/repeated unsubscribe; SDK is idempotent."""
        app_name = "IT_EV_UNSUB"
        sub = None
        try:
            self.assertEqual(404, self._raw_unsubscribe("IT_EV_NO_SUCH_SUB"),
                             "unsubscribe of an unknown id must be 404 at daemon level")
            self.client.unsubscribe("IT_EV_NO_SUCH_SUB")  # SDK contract: 404 swallowed
            self._register_disabled(app_name, "sleep 1000")
            sub = self.client.subscribe(app_name, ["EXIT"])
            self.client.unsubscribe(sub.subscription_id)
            self.assertEqual(404, self._raw_unsubscribe(sub.subscription_id),
                             "second unsubscribe of the same id must be 404 (subscription removed)")
            self.client.unsubscribe(sub.subscription_id)  # repeat must stay a no-op
        finally:
            self._unsubscribe_safely(sub)
            self._delete_apps_safely(app_name)

    def test_08_sync_run_app_publishes_exit(self):
        """Blocking run_app triggers the same EXIT push as run_app_nowait."""
        app_name = "IT_EV_SYNC_EXIT"
        sub = None
        try:
            self._register_disabled(app_name, DAEMON_PY + ' -c "import time; time.sleep(1)" && echo it_ev_sync')
            collector = _EventCollector()
            sub = self.client.subscribe(app_name, ["EXIT"], callback=collector)
            code, output = self.client.run_app(App({"name": app_name}), max_time=30)
            self.assertEqual(0, code, "sync run failed, output: " + str(output)[:200])
            self.assertTrue(collector.exit_seen.wait(timeout=EVENT_DEADLINE),
                            "no EXIT after sync run_app within {}s: {}".format(
                                EVENT_DEADLINE, collector.describe()))
            self.assertEqual(app_name, collector.exit_events()[-1].app_name)
        finally:
            self._unsubscribe_safely(sub)
            self._delete_apps_safely(app_name)

    def test_09_subscription_purged_when_app_deleted(self):
        """App deletion purges its subscriptions: stale id gets 404 and no events."""
        app_name = "IT_EV_AUTO_CLEAN"
        old_sub = new_sub = run = None
        try:
            self._register_disabled(app_name, "sleep 1000")
            old_collector = _EventCollector()
            old_sub = self.client.subscribe(app_name, ["EXIT"], callback=old_collector)
            self.client.delete_app(app_name)
            self.assertEqual(404, self._raw_unsubscribe(old_sub.subscription_id),
                             "the daemon must purge subscriptions on app deletion")
            self.client.unsubscribe(old_sub.subscription_id)  # SDK-side: still a no-op
            # A same-name re-registration and run must not resurrect the old id.
            self._register_disabled(app_name, "sleep 1")
            new_collector = _EventCollector()
            new_sub = self.client.subscribe(app_name, ["EXIT"], callback=new_collector)
            run = self.client.run_app_nowait(App({"name": app_name}), max_time=30)
            self.assertTrue(new_collector.exit_seen.wait(timeout=EVENT_DEADLINE),
                            "fresh subscription saw no EXIT within {}s: {}".format(
                                EVENT_DEADLINE, new_collector.describe()))
            time.sleep(SETTLE_SECONDS)
            self.assertEqual([], old_collector.events,
                             "stale subscription_id must not receive events after app deletion")
        finally:
            self._unsubscribe_safely(old_sub, new_sub)
            self._delete_apps_safely(run.app_name if run else None, app_name)


class TestEventsTCP(EventSemanticsMixin, TestCase):
    """Event semantics over the framed TCP transport."""

    def _make_client(self):
        return AppMeshClientTCP(tcp_address=("127.0.0.1", config.TCP_PORT), rest_port=config.WSS_REST_PORT)


class TestEventsWSS(EventSemanticsMixin, TestCase):
    """Event semantics over the WebSocket Secure transport (same SDK override)."""

    def _make_client(self):
        return AppMeshClientWSS(wss_address=wss_address())


if __name__ == "__main__":
    unittest.main()
