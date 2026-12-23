"""App lifecycle and registration semantics integration tests.

Pins recent daemon behavior against a live daemon:
- manual run expiry gate: a run of an app whose end_time passed is rejected with
  400 "end_time has passed (<end_time>)", while a future start_time stays allowed
  (window pacing belongs to the scheduler, not the run path)
- register_time is server-owned: REST PUT cannot set it, same-name re-registration
  refreshes it
- a disabled application (enabled: 0) is a legitimate manual-run template, matching
  factory apps like py-exec that ship enabled: false
- resource_limit honesty: a daemon without cgroup delegation answers 400 for every
  limit it cannot enforce (memory_mb / cpu / cpu_shares / memory_virt_mb), on both
  the registration and the on-demand run path; never silently unlimited
- run metrics echoed by GET are read-only: PUT accepts them and ignores them
- malformed epoch fields (start_time / end_time) are rejected with 400 naming the field (e011d144)
- application names that differ only by letter case collide with 409
- owner-scoped visibility: the seeded admin holds app-view-all (which expands to
  app-view) and keeps seeing every app; a restricted principal is provisioned
  through the principals/roles REST surface

Usage:
    python3 src/sdk/python/test/integration/test_app_lifecycle.py
    cd src/sdk/python/test && python3 -m unittest integration.test_app_lifecycle
"""
import hashlib
import os
import re
import sys
import time
import unittest
from datetime import datetime, timezone
from unittest import TestCase

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.abspath(os.path.join(_HERE, "..")))        # test/  -> _support package
sys.path.insert(0, os.path.abspath(os.path.join(_HERE, "..", "..")))  # src/sdk/python -> appmesh
from appmesh import AppMeshClient, App, AppMeshAuthError, AppMeshRequestError
from _support import ssl_shim  # noqa: F401  # APPMESH_TEST_SSL_VERIFY override for self-signed daemons
from _support import config
from _support import app_cleanup

# End the module at the app list it started with; one-shot run apps otherwise leak.
setUpModule = app_cleanup.setUpModule
tearDownModule = app_cleanup.tearDownModule

# Synthetic identity for the owner-scoped visibility provisioning test. The
# daemon derives an OIDC principal id as sha256(issuer + NUL + subject) hex.
_VISIBILITY_ISSUER = "https://it-lc.test/auth"
_VISIBILITY_SUBJECT = "it-lc-restricted-service"

# Daemon-side python binary; a Windows daemon runs python.exe (and cmd has no sleep).
DAEMON_PY = "python" if sys.platform == "win32" else "python3"


def _stable_principal_id(issuer, subject):
    """Mirror Principal::stableId: 'oidc:' + lowercase hex sha256(issuer + NUL + subject)."""
    digest = hashlib.sha256(issuer.encode() + b"\x00" + subject.encode()).hexdigest()
    return "oidc:" + digest


def _message_timestamp_epoch(text):
    """Epoch seconds of the ISO timestamp inside 'end_time has passed (<ts>)', None if absent.

    The daemon renders the value in its local zone (offset like +08); Python<3.11
    fromisoformat needs the offset colon, hence the normalization.
    """
    match = re.search(r"end_time has passed \(([^)]+)\)", text)
    if not match:
        return None
    stamp = match.group(1)
    stamp = re.sub(r"([+-]\d{2})$", r"\1:00", stamp)
    try:
        parse = datetime.fromisoformat  # Python >= 3.7
    except AttributeError:
        from aniso8601 import parse_datetime as parse  # Python 3.6
    try:
        return parse(stamp).timestamp()
    except ValueError:
        return None


class AppLifecycleTest(TestCase):
    """Registration and run semantics of managed applications."""

    @classmethod
    def _cgroup_enforceable_cached(cls, client):
        """True when this daemon can enforce resource_limit values.

        Probed by honestly registering a tiny memory limit: an enforceable daemon
        accepts it, a daemon without cgroup delegation answers 400 naming cgroup
        delegation (c9432d04/58dfc63c). The answer never changes within one run.
        """
        if cls._cgroup_enforceable is None:
            probe = App({"name": "IT_LC_CGPROBE", "command": "true", "shell": True,
                         "resource_limit": {"memory_mb": 16}})
            try:
                client.register_app(probe)
                cls._cgroup_enforceable = True
            except AppMeshRequestError as error:
                if error.status_code == 400 and "cgroup" in str(error):
                    cls._cgroup_enforceable = False
                else:
                    raise
            finally:
                try:
                    client.delete_app("IT_LC_CGPROBE")
                except AppMeshRequestError:
                    pass
        return cls._cgroup_enforceable

    _cgroup_enforceable = None

    def setUp(self):
        self.client = AppMeshClient(base_url=config.BASE_URL)
        config.attach_test_bearer(self.client)

    def tearDown(self):
        try:
            self.client.close()
        except Exception:
            pass

    def _delete_app_quiet(self, name):
        try:
            self.client.delete_app(name)
        except (AppMeshAuthError, AppMeshRequestError):
            pass

    def test_01_register_rejects_past_end_time_with_value(self):
        """A validity window that already closed is rejected naming the end_time value."""
        end_time = int(time.time()) - 60
        with self.assertRaises(AppMeshRequestError) as ctx:
            self.client.register_app(App({"name": "IT_LC_EXPIRED_DEF", "command": "sleep 1", "end_time": end_time}))
        self.assertEqual(400, ctx.exception.status_code)
        self.assertIn("end_time has passed (", str(ctx.exception))
        echoed = _message_timestamp_epoch(str(ctx.exception))
        self.assertIsNotNone(echoed, "rejection must carry the end_time value: " + str(ctx.exception))
        self.assertAlmostEqual(end_time, echoed, delta=120)

    def test_02_expired_app_manual_run_rejected_sync_and_async(self):
        """After the window closes, run by name fails on both paths; the definition survives.

        A short window (2s) exercises the gate without a long test; the rejection
        happens while registering the temporary run instance, so no run-instance
        app is left behind.
        """
        name = "IT_LC_EXPIRE_RUN"
        end_time = int(time.time()) + 2
        try:
            self.client.register_app(App({"name": name, "command": "sleep 1", "end_time": end_time}))
            time.sleep(2.5)
            self.assertGreaterEqual(time.time(), end_time, "test window mispaced")

            with self.assertRaises(AppMeshRequestError) as sync_ctx:
                self.client.run_app(App({"name": name}), max_time=5)
            self.assertEqual(400, sync_ctx.exception.status_code)
            self.assertIn("end_time has passed (", str(sync_ctx.exception))
            echoed = _message_timestamp_epoch(str(sync_ctx.exception))
            self.assertIsNotNone(echoed)
            self.assertAlmostEqual(end_time, echoed, delta=120)

            with self.assertRaises(AppMeshRequestError) as async_ctx:
                self.client.run_app_nowait(App({"name": name}), max_time=5)
            self.assertEqual(400, async_ctx.exception.status_code)
            self.assertIn("end_time has passed (", str(async_ctx.exception))

            fetched = self.client.get_app(name)
            self.assertEqual(name, fetched.name)
            self.assertFalse(any(a.name.startswith(name + "_") for a in self.client.list_apps()),
                             "rejected run must not leave a run instance behind")
        finally:
            self._delete_app_quiet(name)

    def test_03_future_start_time_manual_run_allowed(self):
        """A future valid_from must not block a manual run (window pacing is scheduler-only)."""
        name = "IT_LC_FUTURE_START"
        start_time = int(time.time()) + 3600
        try:
            registered = self.client.register_app(App({"name": name, "command": "echo future-start-run",
                                                       "start_time": start_time}))
            self.assertEqual(start_time, registered.valid_from)
            exit_code, output = self.client.run_app(App({"name": name}), max_time=5)
            self.assertEqual(0, exit_code)
            self.assertIn("future-start-run", output)
        finally:
            self._delete_app_quiet(name)

    def test_04_register_time_is_server_owned_and_refreshes(self):
        """PUT register_time is ignored; the server stamps registration time and refreshes on overwrite."""
        name = "IT_LC_REGTIME"
        before = int(time.time())
        try:
            forged = self.client.register_app(App({"name": name, "command": "sleep 1",
                                                   "register_time": before - 100000}))
            self.assertGreaterEqual(forged.register_time, before - 2, "PUT register_time must be ignored")
            first = self.client.get_app(name)
            self.assertIsNotNone(first.register_time)
            self.assertGreaterEqual(first.register_time, before - 2)
            self.assertLessEqual(first.register_time, int(time.time()) + 5)

            time.sleep(1.2)
            self.client.register_app(App({"name": name, "command": "sleep 1"}))
            second = self.client.get_app(name)
            self.assertGreater(second.register_time, first.register_time,
                               "same-name re-registration must refresh register_time")
        finally:
            self._delete_app_quiet(name)

    def test_05_valid_window_round_trip_and_delete(self):
        """valid_from/valid_until survive a register/get round trip exactly; delete removes the app."""
        name = "IT_LC_WINDOW"
        start_time = int(time.time()) + 600
        end_time = start_time + 3600
        definition = App({"name": name, "command": "sleep 1"})
        definition.set_valid_time(datetime.fromtimestamp(start_time, tz=timezone.utc),
                                  datetime.fromtimestamp(end_time, tz=timezone.utc))
        try:
            registered = self.client.register_app(definition)
            self.assertEqual(start_time, registered.valid_from)
            self.assertEqual(end_time, registered.valid_until)
            fetched = self.client.get_app(name)
            self.assertEqual(start_time, fetched.valid_from)
            self.assertEqual(end_time, fetched.valid_until)
            self.assertTrue(self.client.delete_app(name))
            with self.assertRaises(AppMeshRequestError) as ctx:
                self.client.get_app(name)
            self.assertEqual(404, ctx.exception.status_code)
            self.assertFalse(any(app.name == name for app in self.client.list_apps()))
        finally:
            self._delete_app_quiet(name)

    def test_06_disabled_app_is_a_valid_run_template(self):
        """enabled: 0 registers and runs by name (factory py-exec ships exactly like this)."""
        name = "IT_LC_DISABLED_TEMPLATE"
        try:
            registered = self.client.register_app(App({"name": name, "command": "echo disabled-template-ok",
                                                       "enabled": False}))
            self.assertFalse(registered.enabled)
            self.assertFalse(self.client.get_app(name).enabled)
            exit_code, output = self.client.run_app(App({"name": name}), max_time=5)
            self.assertEqual(0, exit_code)
            self.assertIn("disabled-template-ok", output)

            self.client.enable_app(name)
            self.assertTrue(self.client.get_app(name).enabled)
            self.client.disable_app(name)
            self.assertFalse(self.client.get_app(name).enabled)

            # The regression this pins: the bundled py-exec ships enabled: false and must run as a template.
            try:
                self.client.get_app("py-exec")
            except AppMeshRequestError:
                self.skipTest("bundled py-exec app is not registered on this daemon")
            self.assertFalse(self.client.get_app("py-exec").enabled)
            exit_code, output = self.client.run_app(
                App({"name": "py-exec", "metadata": "print('IT_LC_PYEXEC_TEMPLATE_OK', end='')"}), max_time=10)
            self.assertEqual(0, exit_code)
            self.assertIn("IT_LC_PYEXEC_TEMPLATE_OK", output)
        finally:
            self._delete_app_quiet(name)

    def test_07_enable_disable_on_oneshot_run_instance_conflicts(self):
        """Enable/disable answers 409 on a one-shot run instance: it is a registration concept."""
        run = self.client.run_app_nowait(App({"command": DAEMON_PY + ' -c "import time; time.sleep(6)"', "shell": True}),
                                         max_time=8)
        try:
            deadline = time.time() + 6
            while time.time() < deadline:
                instance = self.client.get_app(run.app_name)
                if instance.pid:
                    break
                time.sleep(0.3)
            self.assertTrue(instance.pid, "run instance never reported a pid")

            with self.assertRaises(AppMeshRequestError) as enable_ctx:
                self.client.enable_app(run.app_name)
            self.assertEqual(409, enable_ctx.exception.status_code)
            self.assertIn("one-shot run instance", str(enable_ctx.exception))
            with self.assertRaises(AppMeshRequestError) as disable_ctx:
                self.client.disable_app(run.app_name)
            self.assertEqual(409, disable_ctx.exception.status_code)
            self.assertIn("one-shot run instance", str(disable_ctx.exception))
        finally:
            self.client.wait_for_run(run, timeout=10)
            self._delete_app_quiet(run.app_name)

    def test_08_resource_limit_rejected_without_cgroup_delegation(self):
        """A daemon without cgroup delegation answers 400 for every unenforceable limit.

        The honest rejection (never silently unlimited) covers the registration of
        a definition app and the on-demand run path alike; the no-limit control
        proves the limit is what gets rejected.
        """
        if self._cgroup_enforceable_cached(self.client):
            self.skipTest("this daemon enforces resource limits (cgroup delegation); "
                          "the honest-rejection branch does not apply here")
        name = "IT_LC_CG_HONEST"
        try:
            self.client.register_app(App({"name": name, "command": "sleep 1"}))
            for limits in ({"memory_mb": 16}, {"cpu": 0.5}, {"cpu_shares": 100},
                           {"memory_mb": 16, "memory_virt_mb": 32}):
                with self.assertRaises(AppMeshRequestError) as ctx:
                    self.client.register_app(App({"name": name, "command": "sleep 1",
                                                  "resource_limit": limits}))
                self.assertEqual(400, ctx.exception.status_code)
                self.assertIn("resource_limit requires cgroup delegation", str(ctx.exception))

            with self.assertRaises(AppMeshRequestError) as run_ctx:
                self.client.run_app(App({"command": "sleep 1", "resource_limit": {"memory_mb": 16}}), max_time=5)
            self.assertEqual(400, run_ctx.exception.status_code)
            self.assertIn("resource_limit requires cgroup delegation", str(run_ctx.exception))
        finally:
            self._delete_app_quiet(name)

    def test_09_resource_limit_round_trip_with_cgroup_delegation(self):
        """With delegation the limits register, round trip through GET, and the app runs."""
        if not self._cgroup_enforceable_cached(self.client):
            self.skipTest("this daemon cannot enforce resource limits (no cgroup delegation); "
                          "test_08 pins its honest-rejection behavior")
        name = "IT_LC_CG_LIMITED"
        try:
            registered = self.client.register_app(App({"name": name, "command": "sleep 1",
                                                       "resource_limit": {"memory_mb": 64, "memory_virt_mb": 128}}))
            self.assertEqual(64, registered.resource_limits.memory_mb)
            self.assertEqual(128, registered.resource_limits.memory_total_mb)
            fetched = self.client.get_app(name)
            self.assertEqual(64, fetched.resource_limits.memory_mb)
            self.assertEqual(128, fetched.resource_limits.memory_total_mb)
            exit_code, _ = self.client.run_app(App({"name": name}), max_time=6)
            self.assertEqual(0, exit_code)
        finally:
            self._delete_app_quiet(name)

    def test_10_run_metrics_are_read_only(self):
        """PUT accepts runtime metric fields and ignores them; they never become limits."""
        name = "IT_LC_METRICS_RO"
        definition = App({"name": name, "command": "sleep 1"})
        definition.pid = 4321
        definition.start_count = 42
        definition.memory_usage = 999999999
        definition.cpu_usage = 99.5
        definition.fd_count = 500
        definition.exit_code = 7
        try:
            self.client.register_app(definition)
            fetched = self.client.get_app(name)
            self.assertNotEqual(42, fetched.start_count, "starts is daemon-owned runtime state")
            self.assertNotEqual(4321, fetched.pid)
            self.assertNotEqual(999999999, fetched.memory_usage)
            self.assertIsNone(fetched.resource_limits.memory_mb, "metric fields must not become resource limits")
        finally:
            self._delete_app_quiet(name)

    def test_11_case_variant_name_conflicts_with_409(self):
        """Names differing only by letter case collide (case-insensitive filesystems) with 409."""
        lower, upper = "it_lc_caseconf", "IT_LC_CASECONF"
        try:
            self.client.register_app(App({"name": lower, "command": "sleep 1"}))
            with self.assertRaises(AppMeshRequestError) as ctx:
                self.client.register_app(App({"name": upper, "command": "sleep 1"}))
            self.assertEqual(409, ctx.exception.status_code)
            self.assertIn("differs only by letter case", str(ctx.exception))
            self.assertTrue(self.client.delete_app(lower))
            # With the lowercase holder gone the uppercase spelling registers freely.
            self.client.register_app(App({"name": upper, "command": "sleep 1"}))
            self.assertEqual(upper, self.client.get_app(upper).name)
        finally:
            self._delete_app_quiet(lower)
            self._delete_app_quiet(upper)

    def test_12_owner_scoped_visibility_provisioning_and_expansion(self):
        """A restricted principal is provisioned over REST; app-view-all still lists its app.

        The visibility list filter is owner-scoped (a6c7535c): the seeded admin
        role holds app-view-all, which expands to app-view, so the admin keeps
        seeing an application owned by the restricted principal. Deleting the
        principal is refused while it owns an application.
        """
        role = "it_lc_viewer_role"
        principal_id = _stable_principal_id(_VISIBILITY_ISSUER, _VISIBILITY_SUBJECT)
        app_name = "IT_LC_VIS_APP"
        try:
            self.client.update_role(role, ["app-view"])
            self.assertIn(role, self.client.list_roles())

            try:
                self.client.update_principal(principal_id, {"kind": "service", "issuer": _VISIBILITY_ISSUER,
                                                            "subject": _VISIBILITY_SUBJECT, "roles": [role]})
            except AppMeshRequestError as error:
                # A previous run leaves a durable tombstone; restoring is a deliberate update.
                if "tombstoned" not in str(error):
                    raise
                self.client.update_principal(principal_id, {"status": "active", "roles": [role]})
            entry = self.client.list_principals()[principal_id]
            self.assertEqual("service", entry["kind"])
            self.assertIn(role, entry["roles"])
            self.assertEqual("active", entry["status"])

            registered = self.client.register_app(App({"name": app_name, "command": "sleep 1",
                                                       "owner_principal_id": principal_id}))
            self.assertEqual(principal_id, registered.owner_principal_id)
            self.assertEqual(principal_id, self.client.get_app(app_name).owner_principal_id)
            self.assertTrue(any(app.name == app_name for app in self.client.list_apps()),
                            "app-view-all (admin) must expand to app-view and keep listing the app")

            with self.assertRaises(AppMeshAuthError) as del_ctx:
                self.client.delete_principal(principal_id)
            self.assertEqual(403, del_ctx.exception.status_code)
            self.assertIn("owns application", str(del_ctx.exception))
        finally:
            self._delete_app_quiet(app_name)
            try:
                self.client.delete_principal(principal_id)
            except (AppMeshAuthError, AppMeshRequestError):
                pass
            try:
                self.client.delete_role(role)
            except (AppMeshAuthError, AppMeshRequestError):
                pass
        self.assertNotIn(role, self.client.list_roles())
        # The principal survives deletion as a durable tombstone (authorization audit boundary).
        self.assertEqual("tombstoned", self.client.list_principals()[principal_id]["status"])

    @unittest.skipUnless(os.environ.get("APPMESH_TEST_RESTRICTED_TOKEN"),
                         "needs a bearer for a non-owner principal in APPMESH_TEST_RESTRICTED_TOKEN; the test "
                         "daemon's Dex seeds only the admin user and API keys sign but never authenticate, so "
                         "the restricted-principal list filter cannot be exercised from REST provisioning alone")
    def test_13_owner_scoped_list_filter_for_restricted_principal(self):
        """With a restricted token: owner-only apps are hidden, shared (permission 0) apps are listed."""
        restricted = AppMeshClient(base_url=config.BASE_URL)
        restricted.set_bearer_token(os.environ["APPMESH_TEST_RESTRICTED_TOKEN"])
        private, shared = "IT_LC_VIS_PRIVATE", "IT_LC_VIS_SHARED"
        try:
            self.client.register_app(App({"name": private, "command": "sleep 1", "permission": 11}))
            self.client.register_app(App({"name": shared, "command": "sleep 1", "permission": 0}))
            restricted_names = {app.name for app in restricted.list_apps()}
            self.assertNotIn(private, restricted_names)
            self.assertIn(shared, restricted_names)
            with self.assertRaises((AppMeshAuthError, AppMeshRequestError)) as ctx:
                restricted.get_app(private)
            self.assertIn(ctx.exception.status_code, (403, 404))
        finally:
            self._delete_app_quiet(private)
            self._delete_app_quiet(shared)
            try:
                restricted.close()
            except Exception:
                pass

    def test_14_malformed_epoch_fields_rejected_naming_field(self):
        """Non-integer start_time/end_time JSON answers 400 naming the field (e011d144).

        The malformed values only exist on the wire, so this drives raw REST through
        the SDK's HTTP escape hatch. A representable negative int is accepted (the
        window simply stays unarmed); only values outside int64 are malformed.
        """
        name = "IT_LC_EPOCH_BAD"

        def put_raw(body_extra):
            body = {"name": name, "command": "sleep 1", "shell": True}
            body.update(body_extra)
            return self.client._request_http(AppMeshClient._Method.PUT,
                                             path="/appmesh/apps/" + name,
                                             body=body, raise_on_fail=False)

        try:
            for field in ("start_time", "end_time"):
                for bad in ("abc", "12", 10 ** 30):
                    with self.subTest(field=field, value=bad):
                        resp = put_raw({field: bad})
                        self.assertEqual(400, resp.status_code, resp.text)
                        message = resp.text
                        self.assertIn(field, message, "error must name the field: " + message)
                        self.assertIn("must be an epoch timestamp in seconds", message)
            resp = put_raw({"start_time": -1})
            self.assertEqual(200, resp.status_code, resp.text)
        finally:
            self._delete_app_quiet(name)


if __name__ == "__main__":
    unittest.main()
