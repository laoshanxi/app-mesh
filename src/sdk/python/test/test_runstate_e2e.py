"""End-to-end tests for the RunState driving refactor (see docs/adr/0007).

Exercise a RUNNING daemon via the Python SDK:
  test_01 restart-on-exit      test_02 REMOVE deletes (stop_grace_period > tick: the headline bug)
  test_03 periodic runs        test_04 disable/enable reschedules
  test_05 concurrent reads      test_06 run sync/async
  test_07 crash-loop backoff (bounded restarts)   test_08 spawn-failure is terminal then recovers
  test_09 attach adopts a live pid & detects its exit (APPMESH_TEST_ATTACH=1, same-host)
  test_10 recurring replacement with stop grace buffer
  test_11 agent PSK restart doesn't deadlock the timer thread (APPMESH_TEST_AGENT=1)

Prereqs: a daemon at https://127.0.0.1:6060 (APPMESH_TEST_URL) and a Dex
access token in APPMESH_TEST_ACCESS_TOKEN. test_02 uses stop_grace_period > the
daemon's ScheduleInterval.

Usage:
    cd src/sdk/python/test
    python3 -m unittest --verbose test_runstate_e2e
    APPMESH_TEST_RETENTION_SEC=8 python3 -m unittest test_runstate_e2e.TestRunStateE2E.test_02_remove_behavior_deletes_app
"""

import concurrent.futures
import os
import signal
import subprocess
import sys
import time
import unittest

current_directory = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(current_directory))

from appmesh import AppMeshClient, App
from _support import ssl_shim  # noqa: F401  # APPMESH_TEST_SSL_VERIFY override for self-signed daemons
from _support import config

BASE_URL = config.BASE_URL
RETENTION_SEC = int(os.environ.get("APPMESH_TEST_RETENTION_SEC", "8"))

NAME_PREFIX = "e2e_runstate_"


def _poll(predicate, timeout: float, interval: float = 0.2):
    """Poll predicate() until truthy or timeout; return the last value."""
    deadline = time.time() + timeout
    value = predicate()
    while not value and time.time() < deadline:
        time.sleep(interval)
        value = predicate()
    return value


class TestRunStateE2E(unittest.TestCase):
    def setUp(self):
        self.client = AppMeshClient(base_url=BASE_URL)
        config.attach_test_bearer(self.client)
        self._created = set()

    def tearDown(self):
        for name in list(self._created):
            try:
                self.client.delete_app(name)
            except Exception:
                pass

    def _name(self, suffix: str) -> str:
        return f"{NAME_PREFIX}{suffix}_{os.getpid()}"

    def _add(self, data: dict) -> App:
        app = self.client.register_app(App(data))
        self._created.add(data["name"])
        return app

    def _app_names(self):
        return {a.name for a in self.client.list_apps()}

    def _starts(self, name: str) -> int:
        return int(self.client.get_app(name).start_count or 0)

    def _pid(self, name: str) -> int:
        return int(self.client.get_app(name).pid or 0)

    def test_01_restart_on_exit_increments_starts(self):
        name = self._name("restart")
        self._add({
            "name": name,
            "command": "sh -c 'sleep 1; exit 0'",
            "shell": True,
            "behavior": {"exit": "restart"},
        })
        baseline = self._starts(name)
        grew = _poll(lambda: self._starts(name) >= baseline + 3, timeout=20)
        self.assertTrue(grew, f"app did not restart on exit (starts stuck near {baseline})")

    def test_02_remove_behavior_deletes_app(self):
        name = self._name("remove")
        self._add({
            "name": name,
            "command": "sh -c 'exit 0'",
            "shell": True,
            "behavior": {"exit": "remove"},
            "stop_grace_period": str(RETENTION_SEC),
        })
        self.assertIn(name, self._app_names(), "app should exist right after registration")
        removed = _poll(lambda: name not in self._app_names(), timeout=RETENTION_SEC + 20)
        self.assertTrue(removed, f"REMOVE app was not deleted within {RETENTION_SEC + 20}s")
        if not removed:
            return
        self._created.discard(name)

    def test_03_periodic_runs_repeatedly(self):
        name = self._name("periodic")
        self._add({
            "name": name,
            "command": "echo periodic_tick",
            "shell": True,
            "interval": "3",
        })
        baseline = self._starts(name)
        grew = _poll(lambda: self._starts(name) >= baseline + 2, timeout=20)
        self.assertTrue(grew, "periodic app did not run repeatedly")

    def test_04_disable_enable_reschedules(self):
        name = self._name("toggle")
        self._add({"name": name, "command": "sleep 1000"})
        self.assertTrue(_poll(lambda: self._pid(name) > 0, timeout=15), "app never started")

        self.client.disable_app(name)
        self.assertTrue(_poll(lambda: self._pid(name) <= 0, timeout=15), "disabled app still running")

        self.client.enable_app(name)
        self.assertTrue(_poll(lambda: self._pid(name) > 0, timeout=15),
                        "re-enabled app did not reschedule/start")

    def test_05_concurrent_status_reads_during_rapid_restart(self):
        name = self._name("race")
        self._add({
            "name": name,
            "command": "sh -c 'sleep 0.3; exit 1'",
            "shell": True,
            "behavior": {"exit": "restart"},
        })
        _poll(lambda: self._pid(name) > 0, timeout=10)

        errors = []
        stop_at = time.time() + 6

        def hammer():
            while time.time() < stop_at:
                try:
                    self.client.get_app(name)
                except Exception as ex:  # noqa: BLE001
                    errors.append(repr(ex))
                    return

        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            futures = [pool.submit(hammer) for _ in range(8)]
            concurrent.futures.wait(futures)

        self.assertEqual(errors, [], f"status reads failed during restart churn: {errors[:3]}")

    def test_06_run_sync_and_async_smoke(self):
        rc, _ = self.client.run_app(App({"command": "echo done", "shell": True}), max_time=10)
        self.assertEqual(rc, 0, "synchronous run did not return exit code 0")

        run = self.client.run_app_nowait(App({"command": "sh -c 'sleep 1; exit 0'", "shell": True}), max_time=10)
        rc = self.client.wait_for_run(run, timeout=15)
        self.assertEqual(rc, 0, "asynchronous run did not return exit code 0")

    def test_07_crash_loop_backoff_throttles_restarts(self):
        name = self._name("backoff")
        self._add({
            "name": name,
            "command": "sh -c 'exit 1'",
            "shell": True,
            "behavior": {"exit": "restart"},
        })
        self.assertTrue(_poll(lambda: self._starts(name) >= 1, timeout=15), "app never started")
        baseline = self._starts(name)
        window = 22
        time.sleep(window)
        delta = self._starts(name) - baseline
        self.assertGreaterEqual(delta, 2, f"crash-loop app stopped restarting (delta={delta})")
        self.assertLessEqual(delta, 10, f"backoff not applied: {delta} restarts in {window}s")

    def test_08_spawn_failure_is_reported_then_recovers(self):
        name = self._name("spawnfail")
        self._add({"name": name, "command": "/nonexistent_e2e_spawnfail_binary"})
        failed = _poll(
            lambda: (lambda app: app if (app.pid or 0) <= 1 and app.last_error else None)(
                self.client.get_app(name)
            ),
            timeout=20,
        )
        self.assertTrue(failed, "spawn failure did not publish last_error without a live pid")
        self.assertTrue(failed.last_error, "spawn failure did not expose last_error")
        failed_starts = failed.start_count or 0

        self._add({"name": name, "command": "sleep 1000"})
        self.assertTrue(_poll(lambda: self._pid(name) > 0, timeout=20),
                        "app did not start after the bad command was corrected")
        self.assertGreater(self._starts(name), failed_starts,
                           "recovery did not record an accepted process start")

    @unittest.skipUnless(os.environ.get("APPMESH_TEST_ATTACH") == "1",
                         "needs a native same-host daemon (set APPMESH_TEST_ATTACH=1)")
    @unittest.skipUnless(os.name == "posix", "spawns a local 'sleep' child")
    def test_09_attach_adopts_live_pid_and_detects_its_exit(self):
        name = self._name("attach")
        child = subprocess.Popen(["sleep", "60"])
        try:
            self._add({
                "name": name,
                "command": "sleep 60",
                "pid": child.pid,
                "behavior": {"exit": "restart"},
            })
            self.assertTrue(_poll(lambda: self._pid(name) == child.pid, timeout=15),
                            f"daemon did not adopt pid {child.pid} (got {self._pid(name)})")
            time.sleep(5)
            self.assertIsNone(child.poll(), "attach killed the live target process")
            self.assertEqual(self._pid(name), child.pid, "daemon spawned over the attached process")

            child.kill()
            child.wait()
            restarted = _poll(lambda: self._pid(name) > 0 and self._pid(name) != child.pid, timeout=30)
            self.assertTrue(restarted, "recovered process exit was not detected/restarted")
        finally:
            if child.poll() is None:
                child.kill()
                child.wait()

    def test_10_recurring_retention_buffer(self):
        name = self._name("retention_buffer")
        self._add({
            "name": name,
            "command": "sleep 8",
            "interval": "2",
            "stop_grace_period": "10",
        })
        self.assertTrue(_poll(lambda: self._starts(name) >= 1, timeout=15), "app never started")
        baseline = self._starts(name)
        first_pid = self._pid(name)

        def replacement_published():
            app = self.client.get_app(name)
            replaced = (app and (app.start_count or 0) > baseline
                        and (app.pid or 0) > 1 and app.pid != first_pid)
            return app if replaced else None

        self.assertTrue(_poll(replacement_published, timeout=6),
                        "the next occurrence did not replace the still-running current run")
        self.assertIn(name, self._app_names(), "buffered-process exit removed the current application")

    @unittest.skipUnless(os.environ.get("APPMESH_TEST_AGENT") == "1",
                         "disruptive: kills the agent process (set APPMESH_TEST_AGENT=1)")
    def test_11_agent_psk_restart_recovers(self):
        def agent_pid():
            try:
                return int(self.client.get_app("agent").pid or 0)
            except Exception:  # noqa: BLE001 - REST may be down while the agent restarts
                return 0

        old_pid = agent_pid()
        if old_pid <= 0:
            self.skipTest("no 'agent' application on this daemon")
        try:
            os.kill(old_pid, signal.SIGKILL)
        except PermissionError:
            self.skipTest("insufficient permission to signal the agent process")

        recovered = _poll(lambda: agent_pid() > 0 and agent_pid() != old_pid, timeout=40, interval=0.5)
        self.assertTrue(recovered, "agent did not restart after kill")
        stable_pid = agent_pid()
        time.sleep(4)
        self.assertEqual(agent_pid(), stable_pid, "agent is crash-looping (PSK handshake broken)")
        rc, _ = self.client.run_app(App({"command": "echo agent_ok", "shell": True}), max_time=10)
        self.assertEqual(rc, 0, "REST/agent path not functional after agent restart")


if __name__ == "__main__":
    unittest.main(verbosity=2)
