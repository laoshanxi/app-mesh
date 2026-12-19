"""Integration tests for App Mesh Workflow engine *semantics* recently landed on main.

Complements ``test/test_workflow_engine.py`` (run-graph behaviour) with the
engine's lifecycle/trigger contract:

    enable     — registering a workflow arms its definition App (``workflow-<name>``)
                 enabled immediately, so the registration is active at once
                 (daemon commit c9432d04)
    regtime    — ``register_time`` is server-owned: a REST PUT cannot set it
                 (c9432d04)
    park       — disabling the definition App parks the workflow out of the
                 engine registry (manual runs answer "not found", triggers stop)
                 until the App is enabled again (9130fdbd)
    linenum    — cron / app_event validation errors carry a ``line N:`` prefix
                 via the shared lineError helper (9130fdbd)
    schedule   — schedule field names (``cron``) and the 5-6 field cron arity
                 contract; periods below one scan interval are refused
    merge      — the same-source merge window collapses an event storm on one
                 workflow+app+event source into a single run and breaks a
                 workflow→own-source feedback loop (9130fdbd)
    restart    — registered workflows survive a workflow engine App restart

Usage:
    python3 src/sdk/python/test/integration/test_workflow_semantics.py
    cd src/sdk/python/test && python3 -m unittest integration.test_workflow_semantics
"""

import json
import os
import sys
import time
import unittest

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.abspath(os.path.join(_HERE, "..")))        # test/  -> _support package
sys.path.insert(0, os.path.abspath(os.path.join(_HERE, "..", "..")))  # src/sdk/python -> appmesh

from appmesh import App, AppMeshClientWSS
from _support import config
from _support import ssl_shim  # noqa: F401  APPMESH_TEST_SSL_VERIFY override for self-signed daemons
from _support import app_cleanup

# End the module at the app list it started with; one-shot run apps otherwise leak.
setUpModule = app_cleanup.setUpModule
tearDownModule = app_cleanup.tearDownModule

WF_APP = "workflow"            # engine App name (default install)
PREFIX = "IT_WF_"              # every workflow/source-app name in this module
ENGINE_DEF_APP_PREFIX = "workflow-"
# Engine constants (src/apps/workflow/internal/trigger/service.go): the trigger
# service rescans every SCAN_INTERVAL_S, which is also the same-source merge window.
SCAN_INTERVAL_S = 30
# Burst size for the storm test: a regression that loses the merge window fires
# ~STORM_EVENTS runs, so the assertions keep a wide margin against flakes.
STORM_EVENTS = 6
TERMINAL = ("success", "failure", "cancelled")
# Substrings that mean transport/auth failure, not a workflow business error.
_INFRA_MARKERS = ("Token has been revoked", "Unauthorized", "Forbidden", " 401", " 403")


class TestWorkflowSemantics(unittest.TestCase):
    """Workflow engine lifecycle and trigger semantics over the Task API."""

    @classmethod
    def setUpClass(cls):
        from urllib.parse import urlsplit
        u = urlsplit(config.BASE_URL)
        cls.client = AppMeshClientWSS(wss_address=(u.hostname or "127.0.0.1", config.WSS_REST_PORT))
        config.attach_test_bearer(cls.client)
        # The engine App lives in the system namespace since the multi-tenancy move.
        cls.sys_client = AppMeshClientWSS(wss_address=(u.hostname or "127.0.0.1", config.WSS_REST_PORT),
                                          namespace="system")
        config.attach_test_bearer(cls.sys_client)

    @classmethod
    def tearDownClass(cls):
        for c in (cls.client, cls.sys_client):
            try:
                c.close()
            except Exception:
                pass

    def setUp(self):
        """Fail fast on an unhealthy engine session instead of flipping negative tests green."""
        probe = self.call("workflow_list")
        self.assertEqual(probe.get("status"), "ok", f"engine health probe failed: {probe.get('message')}")

    # ---- helpers ----

    def call(self, action, timeout=90, **kw):
        """One workflow Task API action as JSON; auth/transport failures raise instead of returning."""
        payload = {"action": action, "token": self.client._get_bearer_token(), **kw}
        raw = self.client.run_task(WF_APP, json.dumps(payload), timeout=timeout)
        try:
            resp = json.loads(raw)
        except (json.JSONDecodeError, TypeError):
            raise RuntimeError(f"non-JSON engine response (transport/auth failure?): {raw!r}")
        if resp.get("status") == "error":
            msg = resp.get("message") or ""
            if "authentication" in msg.lower() or any(m in msg for m in _INFRA_MARKERS):
                raise RuntimeError(f"infrastructure/auth failure, not a workflow error: {msg}")
        return resp

    def add(self, name, yaml_text):
        self.call("workflow_rm", workflow=name)
        return self.call("workflow_add", workflow=name, content=yaml_text)

    def def_app_name(self, name):
        return ENGINE_DEF_APP_PREFIX + name

    def basic_yaml(self, name, trigger_block=None):
        lines = [f"name: {name}"]
        if trigger_block:
            lines.append(trigger_block.rstrip("\n"))
        lines += ["jobs:", "  j:", "    steps:", "      - name: s", '        command: "echo IT_WF_ok"']
        return "\n".join(lines) + "\n"

    def register_source_app(self, name):
        """A minimal instant-exit App whose on-demand runs publish EXIT events under its base name."""
        try:
            self.client.delete_app(name)
        except Exception:
            pass
        app = self.client.register_app(App({"name": name, "command": "true", "shell": True}))
        self.assertTrue(app.enabled, f"source app {name} did not register enabled")

    def poll(self, fn, timeout, interval=2.0):
        """Call fn() every interval until truthy; None on deadline."""
        deadline = time.monotonic() + timeout
        while True:
            result = fn()
            if result:
                return result
            if time.monotonic() >= deadline:
                return None
            time.sleep(interval)

    def wait_run_terminal(self, name, run_id, timeout=30):
        detail = self.poll(
            lambda: (lambda d: d if d.get("status") in TERMINAL else None)(
                self.call("run_detail", workflow=name, run_id=run_id).get("data") or {}),
            timeout)
        return (detail or {}).get("status", "")

    def event_runs(self, name, source_app):
        marker = f"app_event:{source_app}:"
        runs = self.call("runs", workflow=name).get("data") or []
        return [r for r in runs if str(r.get("source", "")).startswith(marker)]

    def cleanup_workflow(self, name):
        """Best-effort: enable def app, engine rm, delete def app."""
        def_app = self.def_app_name(name)
        try:
            self.client.enable_app(def_app)
        except Exception:
            pass
        try:
            self.call("workflow_rm", workflow=name)
        except Exception:
            pass
        try:
            self.client.delete_app(def_app)
        except Exception:
            pass

    def cleanup_app(self, name):
        try:
            self.client.delete_app(name)
        except Exception:
            pass

    @staticmethod
    def line_of(yaml_text, needle):
        for i, line in enumerate(yaml_text.splitlines(), 1):
            if needle in line:
                return i
        raise AssertionError(f"needle {needle!r} not found in YAML text")

    # ---- tests ----

    def test_01_enable_definition_app_active_immediately(self):
        """A committed workflow YAML leaves its definition App enabled at once (c9432d04)."""
        name = PREFIX + "semantics_enable"
        try:
            add = self.add(name, self.basic_yaml(name))
            self.assertEqual(add.get("status"), "ok", f"add failed: {add.get('message')}")
            # No scheduling wait: the enable is committed before workflow_add answers.
            app = self.client.get_app(self.def_app_name(name))
            self.assertTrue(app.enabled, f"definition App {self.def_app_name(name)} is not enabled right after registration")
        finally:
            self.cleanup_workflow(name)

    def test_02_enable_register_time_server_owned(self):
        """A REST PUT cannot set register_time; the daemon re-registers at current time (c9432d04)."""
        name = PREFIX + "semantics_regtime"
        def_app = self.def_app_name(name)
        try:
            self.assertEqual(self.add(name, self.basic_yaml(name)).get("status"), "ok")
            original = self.client.get_app(def_app)
            self.assertGreater(original.register_time, 0, "definition App has no server register_time")
            stale = int(time.time()) - 100000
            body = original.to_dict()
            body["register_time"] = stale
            self.client.register_app(App(body))  # same-name PUT overwrite: re-registers server-side
            after = self.client.get_app(def_app)
            now = int(time.time())
            self.assertNotEqual(after.register_time, stale, "client-supplied register_time was accepted")
            self.assertLessEqual(after.register_time, now + 5, "register_time not server-stamped")
            self.assertGreater(after.register_time, now - 120, "register_time not refreshed at overwrite time")
            # The overwrite must keep the workflow definition engine-owned and runnable.
            meta = json.loads(json.dumps(original.to_dict().get("metadata") or {}))
            self.assertEqual(meta.get("type"), "workflow", "workflow metadata lost across PUT overwrite")
            names = [w.get("name") for w in (self.call("workflow_list").get("data") or [])]
            self.assertIn(name, names, "workflow missing from registry after PUT overwrite")
        finally:
            self.cleanup_workflow(name)

    def test_03_enable_validation_errors_carry_line_numbers(self):
        """Cron and app_event validation errors are prefixed with their YAML source line (9130fdbd)."""
        bad_cron = (
            "name: %s\n"
            "on:\n"
            "  schedule:\n"
            "    - cron: \"0 2 * *\"\n"          # 4 fields: invalid
            "jobs:\n"
            "  j:\n"
            "    steps:\n"
            "      - name: s\n"
            "        command: \"echo no\"\n"
        ) % (PREFIX + "semantics_line")
        bad_event = (
            "name: %s\n"
            "on:\n"
            "  app_event:\n"
            "    app: some-app\n"
            "    events: [DESTROY]\n"           # not a supported event
            "jobs:\n"
            "  j:\n"
            "    steps:\n"
            "      - name: s\n"
            "        command: \"echo no\"\n"
        ) % (PREFIX + "semantics_line2")
        missing_app_event = (
            "name: %s\n"
            "on:\n"
            "  app_event: {}\n"                 # app/events can never fire
            "jobs:\n"
            "  j:\n"
            "    steps:\n"
            "      - name: s\n"
            "        command: \"echo no\"\n"
        ) % (PREFIX + "semantics_line3")
        bad_interval_key = (
            "name: %s\n"
            "on:\n"
            "  schedule:\n"
            "    - interval: 30\n"              # schedule entries take only "cron"
            "jobs:\n"
            "  j:\n"
            "    steps:\n"
            "      - name: s\n"
            "        command: \"echo no\"\n"
        ) % (PREFIX + "semantics_line4")
        cases = [
            (PREFIX + "semantics_line", bad_cron, "- cron:", "invalid cron"),
            (PREFIX + "semantics_line2", bad_event, "app_event:", "is not supported"),
            (PREFIX + "semantics_line3", missing_app_event, "app_event: {}", "requires app and events"),
            (PREFIX + "semantics_line4", bad_interval_key, "- interval:", "cron and interval are mutually exclusive"),
        ]
        for name, yaml_text, needle, reason in cases:
            with self.subTest(reason=reason):
                resp = self.call("workflow_add", workflow=name, content=yaml_text)
                self.assertEqual(resp.get("status"), "error", f"{reason}: malformed YAML was accepted")
                msg = resp.get("message") or ""
                expected_line = self.line_of(yaml_text, needle)
                self.assertIn(f"line {expected_line}:", msg,
                              f"{reason}: error lacks line-number prefix: {msg!r}")
                self.assertIn(reason, msg, f"error does not explain the failure: {msg!r}")

    def test_04_enable_schedule_field_and_cron_arity_contract(self):
        """on.schedule takes ``cron`` (5-6 fields); other field names and arities are refused."""
        name = PREFIX + "sched_contract"
        base = (
            "name: {name}\n"
            "on:\n"
            "  schedule:\n"
            "    - {entry}\n"
            "jobs:\n"
            "  j:\n"
            "    steps:\n"
            "      - name: s\n"
            "        command: \"echo no\"\n"
        )
        accepted = {
            '"30 2 * * *"': "5-field standard form",
            '"0 30 2 * * *"': "6-field form with seconds",
            '"* * * * *"': "every-minute period at engine resolution",
        }
        for entry, label in accepted.items():
            with self.subTest(accepted=label):
                resp = self.add(name, base.format(name=name, entry=f"cron: {entry}"))
                self.assertEqual(resp.get("status"), "ok", f"{label} rejected: {resp.get('message')}")
        rejected = {
            '"0 2 *"': "expected 5 to 6 fields, found 3",
            '"0 2 * *"': "expected 5 to 6 fields, found 4",
            '"0 0 2 * * * 2026"': "expected 5 to 6 fields, found 7",   # year is not engine cron
            '"0 0 0 2 * * * *"': "expected 5 to 6 fields, found 8",
            '"*/5 * * * * *"': "below the engine's minimum schedule resolution",
            '"*/20 * * * * *"': "below the engine's minimum schedule resolution",
        }
        for entry, reason in rejected.items():
            with self.subTest(rejected=entry, reason=reason):
                resp = self.call("workflow_add", workflow=name, content=base.format(name=name, entry=f"cron: {entry}"))
                self.assertEqual(resp.get("status"), "error", f"cron {entry} was accepted")
                self.assertIn(reason, resp.get("message") or "", f"rejection lacks reason: {resp.get('message')!r}")
        bad_fields = {
            "interval: 30": "cron and interval are mutually exclusive",
            "cron_schedule: \"0 2 * * *\"": "unsupported schedule field",
        }
        for entry, reason in bad_fields.items():
            with self.subTest(rejected_field=entry.split(":")[0]):
                resp = self.call("workflow_add", workflow=name, content=base.format(name=name, entry=entry))
                self.assertEqual(resp.get("status"), "error", f"schedule entry {entry} was accepted")
                self.assertIn(reason, resp.get("message") or "", f"rejection lacks reason: {resp.get('message')!r}")
                self.assertIn("line", resp.get("message") or "", f"{reason}: error lacks line number")
        self.cleanup_workflow(name)

    def test_05_enable_disabled_definition_app_parks_until_reenable(self):
        """Disable parks the workflow out of the engine registry; re-enable restores it (9130fdbd)."""
        name = PREFIX + "semantics_park"
        def_app = self.def_app_name(name)
        try:
            self.assertEqual(self.add(name, self.basic_yaml(name)).get("status"), "ok")
            rid = (self.call("run", workflow=name).get("data") or {}).get("run_id", "")
            self.assertTrue(rid, "sanity manual run did not return a run_id")
            self.assertEqual(self.wait_run_terminal(name, rid, timeout=20), "success")

            self.client.disable_app(def_app)
            self.assertFalse(self.client.get_app(def_app).enabled,
                             "definition App still enabled after disable")
            # The def App stays registered (disabled), not deleted — only the engine
            # registry view parks it, which the manual-run rejection below observes.
            parked = self.poll(
                lambda: (lambda r: r if r.get("status") == "error" and "not found" in (r.get("message") or "") else None)(
                    self.call("run", workflow=name, timeout=15)),
                timeout=45)
            self.assertIsNotNone(parked, "workflow still runnable one scan interval after disable")
            names = [w.get("name") for w in (self.call("workflow_list").get("data") or [])]
            self.assertIn(name, names, "parked workflow definition disappeared from the registry view")
            self.assertEqual(self.call("workflow_get", workflow=name).get("status"), "ok",
                             "parked workflow YAML no longer readable")

            self.client.enable_app(def_app)
            restored = self.poll(
                lambda: (lambda r: r if r.get("status") == "ok" else None)(
                    self.call("run", workflow=name, timeout=15)),
                timeout=50)
            self.assertIsNotNone(restored, "workflow still parked one scan interval after re-enable")
            rid2 = (restored.get("data") or {}).get("run_id", "")
            self.assertEqual(self.wait_run_terminal(name, rid2, timeout=20), "success")
        finally:
            self.cleanup_workflow(name)

    def test_06_merge_event_storm_collapses_to_single_run(self):
        """N rapid EXIT events from one source fire one run: same-source merge window (9130fdbd)."""
        name = PREFIX + "semantics_storm"
        src = PREFIX + "semantics_storm_src"
        trigger = (
            "on:\n"
            "  app_event:\n"
            f"    app: {src}\n"
            "    events: [EXIT]\n"
        )
        try:
            self.register_source_app(src)
            self.assertEqual(self.add(name, self.basic_yaml(name, trigger)).get("status"), "ok")
            t_burst = time.monotonic()
            for _ in range(STORM_EVENTS):
                self.client.run_app_nowait(App({"name": src}))
            first = self.poll(lambda: self.event_runs(name, src) or None, timeout=15)
            self.assertIsNotNone(first, "no workflow run within 15s of the event burst")
            # The merge window is one scan interval: keep counting until the window
            # has fully closed after the last possible event, then count.
            time.sleep(max(0.0, (t_burst + 5 + SCAN_INTERVAL_S + 3) - time.monotonic()))
            merged_runs = self.event_runs(name, src)
            self.assertTrue(merged_runs, "no event-sourced run recorded after the storm fired one")
            self.assertLess(len(merged_runs), STORM_EVENTS,
                            f"event storm fired one run per event (merge window lost): {len(merged_runs)} runs")
            self.assertLessEqual(len(merged_runs), 2,
                                 f"merge window produced {len(merged_runs)} runs for a ~3s burst")
            self.assertEqual(merged_runs[0].get("status"), "success",
                             f"merged run did not succeed: {merged_runs[0]}")
        finally:
            self.cleanup_workflow(name)
            self.cleanup_app(src)

    def test_07_merge_feedback_loop_to_own_source_is_broken(self):
        """A workflow step re-running its own app_event source stays at one run: the loop stops."""
        name = PREFIX + "semantics_fb"
        src = PREFIX + "semantics_fb_src"
        trigger = (
            "on:\n"
            "  app_event:\n"
            f"    app: {src}\n"
            "    events: [EXIT]\n"
        )
        yaml_text = (
            f"name: {name}\n"
            + trigger
            + "jobs:\n"
            "  j:\n"
            "    steps:\n"
            "      - name: bounce\n"
            f"        app: {src}\n"
            "        timeout: 20\n"
        )
        try:
            self.register_source_app(src)
            self.assertEqual(self.add(name, yaml_text).get("status"), "ok")
            t0 = time.monotonic()
            self.client.run_app_nowait(App({"name": src}))  # event -> run -> step re-runs src -> self-EXIT
            first = self.poll(lambda: self.event_runs(name, src) or None, timeout=15)
            self.assertIsNotNone(first, "event trigger did not fire the workflow")
            rid = first[0].get("run_id")
            self.assertEqual(self.wait_run_terminal(name, rid, timeout=20), "success",
                             "feedback-loop run did not complete")
            # The step's own re-run of src lands inside one scan interval and must merge.
            time.sleep(max(0.0, (t0 + 10 + SCAN_INTERVAL_S + 3) - time.monotonic()))
            runs = self.event_runs(name, src)
            self.assertEqual(len(runs), 1,
                             f"feedback loop not broken: {len(runs)} event runs at {time.monotonic() - t0:.0f}s: "
                             f"{[r.get('run_id') for r in runs]}")
        finally:
            self.cleanup_workflow(name)
            self.cleanup_app(src)

    @unittest.skipIf(sys.platform == "win32", "probes the restart via pkill, which does not exist on Windows")
    def test_08_restart_engine_app_preserves_workflows(self):
        """Registered workflows and their enabled definition Apps survive an engine App restart."""
        name = PREFIX + "semantics_restart"
        try:
            self.assertEqual(self.add(name, self.basic_yaml(name)).get("status"), "ok")
            before = self.sys_client.get_app(WF_APP)
            self.assertTrue(before.enabled, "workflow engine App is disabled on this daemon")

            # App-level restart via the engine's exit:restart behavior (daemon restarts it);
            # the [w] bracket keeps the pattern from matching this run's own shell cmdline,
            # and the bin/ prefix matches both the container and a local build tree path.
            self.client.run_app_nowait("pkill -f 'bin/[w]orkflow'")

            def restarted():
                app = self.sys_client.get_app(WF_APP)  # raises while the engine App is down
                return app if (app.pid != before.pid or app.start_count > before.start_count) else None
            self.assertIsNotNone(self.poll(restarted, timeout=75, interval=2.0),
                                 "workflow engine App did not restart within 75s")
            self.poll(lambda: (lambda r: r if r.get("status") == "ok" else None)(
                self.call("workflow_list", timeout=15)), timeout=30, interval=2.0)

            names = [w.get("name") for w in (self.call("workflow_list").get("data") or [])]
            self.assertIn(name, names, "workflow lost across engine restart")
            self.assertTrue(self.client.get_app(self.def_app_name(name)).enabled,
                            "definition App not enabled across engine restart")
            rid = (self.call("run", workflow=name).get("data") or {}).get("run_id", "")
            self.assertTrue(rid, "manual run after engine restart returned no run_id")
            self.assertEqual(self.wait_run_terminal(name, rid, timeout=30), "success",
                             "manual run failed after engine restart")
        finally:
            self.cleanup_workflow(name)

    def test_09_workflow_list_returns_entries_sorted_by_name(self):
        """workflow_list sorts entries by name before returning (2bcf2e36).

        The daemon registry hands workflows over in map order, so the engine
        must sort: the returned names are ordered regardless of the chaotic
        registration order and the order is stable across consecutive reads.
        """
        names = [PREFIX + "semantics_sort_" + s for s in ("zebra", "alpha", "mango")]
        try:
            # Chaotic registration order; every add must succeed.
            for name in names:
                add = self.add(name, self.basic_yaml(name))
                self.assertEqual(add.get("status"), "ok", f"add failed for {name}: {add.get('message')}")
            listed = [w.get("name") for w in (self.call("workflow_list").get("data") or [])]
            self.assertEqual(sorted(listed), listed, "workflow_list entries are not sorted by name")
            for name in names:
                self.assertIn(name, listed, f"workflow {name} missing from the sorted list")
            # The user-facing regression was reordering between refreshes.
            listed_again = [w.get("name") for w in (self.call("workflow_list").get("data") or [])]
            self.assertEqual(listed, listed_again, "workflow_list order changed between two reads")
        finally:
            for name in names:
                self.cleanup_workflow(name)


if __name__ == "__main__":
    unittest.main(verbosity=2)
