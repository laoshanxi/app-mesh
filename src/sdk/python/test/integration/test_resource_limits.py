"""Resource limit contract and enforcement tests.

Two groups:

1. Registration-time validation (test_01..test_06) runs on every daemon: the
   wire contract (ranges, fractions, unknown keys) is answered by the REST
   layer before any cgroup involvement, so a plain CI container exercises it.
2. Enforcement (test_20..test_26) needs a privileged daemon: non-container
   limits ride on cgroup v2/v1 delegation and the Docker case needs a Docker
   endpoint. They are disabled by default and only arm with
   ``APPMESH_TEST_PRIVILEGED=1``; each then re-probes the daemon capability
   and skips (never fails) when that capability is absent, so the file stays
   green on every environment that opts in without the feature.

Usage:
    python3 src/sdk/python/test/integration/test_resource_limits.py
    APPMESH_TEST_PRIVILEGED=1 python3 src/sdk/python/test/integration/test_resource_limits.py
    cd src/sdk/python/test && python3 -m unittest integration.test_resource_limits
"""
import glob
import os
import sys
import time
import unittest

import requests

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.abspath(os.path.join(_HERE, "..")))
sys.path.insert(0, os.path.abspath(os.path.join(_HERE, "..", "..")))
from appmesh import App, AppMeshClient, AppMeshRequestError
from _support import config
from _support import ssl_shim  # noqa: F401  # APPMESH_TEST_SSL_VERIFY override for self-signed daemons
from _support import app_cleanup

setUpModule = app_cleanup.setUpModule
tearDownModule = app_cleanup.tearDownModule

PREFIX = "IT_RL"
CGROUP_GLOB = "/sys/fs/cgroup/*/appmesh"
SPINNER = 'python3 -c "while True: pass"'
OOM_HOG = 'python3 -c "b=bytearray(200*1024*1024)"'
BOUNDED_HOG = 'python3 -c "b=bytearray(30*1024*1024)"'
STAGED_HOG = ('python3 -c "import time; b=bytearray(30*1024*1024); time.sleep(1); '
              'b2=bytearray(40*1024*1024); time.sleep(2)"')


def _bearer_headers():
    token = os.environ.get(config.ACCESS_TOKEN_ENV)
    if not token:
        raise RuntimeError("{} must contain a Dex access token".format(config.ACCESS_TOKEN_ENV))
    return {"Authorization": "Bearer " + token, "X-Nonce": str(time.time_ns())}


def _raw_register(name, limits):
    """Raw REST registration for wire payloads the SDK App model would normalize away."""
    import uuid
    headers = _bearer_headers()
    headers["Content-Type"] = "application/json"
    body = {"name": name, "command": "true", "resource_limit": limits}
    return requests.request("PUT", config.BASE_URL + "/appmesh/apps/" + name, json=body,
                            headers=headers, verify=AppMeshClient._resolve_ssl_verify(None), timeout=30)


def _privileged_enabled():
    """Privileged cases need an explicit opt-in and a POSIX daemon."""
    return os.environ.get("APPMESH_TEST_PRIVILEGED") == "1" and sys.platform != "win32"


_cgroup_enforceable = None


def _cgroup_enforceable_cached(client):
    """True when this daemon can enforce resource_limit values (cached per process).

    An enforceable daemon accepts a tiny memory limit; a daemon without cgroup
    delegation answers 400 naming cgroup delegation. Mirrors test_app_lifecycle.
    """
    global _cgroup_enforceable
    if _cgroup_enforceable is None:
        probe = App({"name": "%s_CGPROBE" % PREFIX, "command": "true", "shell": True,
                     "resource_limit": {"memory_mb": 16}})
        try:
            client.register_app(probe)
            _cgroup_enforceable = True
        except AppMeshRequestError as error:
            if error.status_code == 400 and "cgroup" in str(error):
                _cgroup_enforceable = False
            else:
                raise
        finally:
            try:
                client.delete_app("%s_CGPROBE" % PREFIX)
            except AppMeshRequestError:
                pass
    return _cgroup_enforceable


class TestResourceLimitContract(unittest.TestCase):
    """Wire-contract validation; runs on any daemon, no cgroup or Docker needed."""

    def setUp(self):
        self.client = AppMeshClient(base_url=config.BASE_URL)
        config.attach_test_bearer(self.client)

    def _register_expect(self, limits, want_code, message_part=None):
        name = "%s_VAL" % PREFIX
        try:
            with self.assertRaises(AppMeshRequestError) as ctx:
                self.client.register_app(App({"name": name, "command": "true", "shell": True,
                                              "resource_limit": limits}))
            self.assertEqual(want_code, ctx.exception.status_code)
            if message_part:
                self.assertIn(message_part, str(ctx.exception))
        finally:
            try:
                self.client.delete_app(name)
            except AppMeshRequestError:
                pass

    def _register_ok(self, limits):
        """Register accepted limits (cgroup-capable daemon) or the honest 400 rejection.

        A daemon without cgroup delegation answers 400 for every enforceable limit
        (honest rejection, never silently unlimited); both branches are pinned here
        so the test stays green on privileged and plain daemons alike.
        """
        name = "%s_VAL_OK" % PREFIX
        app = None
        try:
            app = self.client.register_app(App({"name": name, "command": "true", "shell": True,
                                                "resource_limit": limits}))
            self.assertTrue(_cgroup_enforceable_cached(self.client),
                            "this daemon rejected an enforceable-looking limit without a probe match")
            self.assertIsNotNone(app.resource_limits)
            return app
        except AppMeshRequestError as error:
            self.assertEqual(400, error.status_code)
            self.assertIn("resource_limit requires cgroup delegation", str(error))
            return None
        finally:
            try:
                self.client.delete_app(name)
            except AppMeshRequestError:
                pass

    def test_01_fractional_integer_fields_rejected(self):
        """memory_mb, memory_virt_mb and cpu_shares must be integers (no silent truncation).

        Raw REST because the SDK App model truncates fractions client-side. A stock
        daemon that still truncates answers the honest-rejection 400 instead; both
        rejections are contract-clean.
        """
        for limits in ({"memory_mb": 50.5}, {"memory_virt_mb": 50.5, "memory_mb": 50},
                       {"cpu_shares": 100.5}):
            resp = _raw_register("%s_VAL" % PREFIX, limits)
            self.assertEqual(400, resp.status_code, resp.text)
            self.assertTrue("must be integers" in resp.text or
                            "resource_limit requires cgroup delegation" in resp.text, resp.text)

    def test_02_negative_limits_rejected(self):
        self._register_expect({"memory_mb": -5}, 400, "cannot be negative")
        self._register_expect({"cpu": -1}, 400, "cpu (cores) must be between 0 and 1024")
        self._register_expect({"cpu_shares": -2}, 400, "cannot be negative")

    def test_03_cpu_shares_range_validated(self):
        self._register_expect({"cpu_shares": 1}, 400, "cpu_shares must be between 2 and 262144")
        self._register_expect({"cpu_shares": 262145}, 400, "cpu_shares must be between 2 and 262144")
        self._register_ok({"cpu_shares": 2})
        self._register_ok({"cpu_shares": 262144})

    def test_04_cpu_cores_range_validated(self):
        self._register_expect({"cpu": 1025}, 400, "cpu (cores) must be between 0 and 1024")
        app = self._register_ok({"cpu": 0.5})
        if app is not None:
            self.assertEqual(0.5, app.resource_limits.cpu_cores)

    def test_05_memory_virt_requires_memory_and_not_less(self):
        self._register_expect({"memory_virt_mb": 49, "memory_mb": 50}, 400,
                              "memory_virt_mb requires positive memory_mb")
        self._register_expect({"memory_virt_mb": 100}, 400,
                              "memory_virt_mb requires positive memory_mb")
        self._register_ok({"memory_mb": 50, "memory_virt_mb": 50})
        self._register_ok({"memory_mb": 50, "memory_virt_mb": 100})

    def test_06_unknown_resource_limit_key_rejected(self):
        """Unknown keys are rejected on the wire (the SDK model would drop them silently)."""
        resp = _raw_register("%s_VAL" % PREFIX, {"memory_mb": 50, "bogus": 1})
        self.assertEqual(400, resp.status_code, resp.text)
        self.assertIn("unknown resource_limit field", resp.text)


class _PrivilegedCase(unittest.TestCase):
    """Base for enforcement cases: explicit opt-in plus a live daemon capability probe."""

    def setUp(self):
        if not _privileged_enabled():
            self.skipTest("privileged-only: needs a daemon with cgroup v2 delegation "
                          "(and Docker for the container case); enable with APPMESH_TEST_PRIVILEGED=1")
        self.client = AppMeshClient(base_url=config.BASE_URL)
        config.attach_test_bearer(self.client)

    def _skip_without_cgroup(self):
        if not _cgroup_enforceable_cached(self.client):
            self.skipTest("this daemon has no cgroup delegation; the enforcement branch "
                          "cannot run here (validation contract is covered by the other class)")

    def _find_leaf(self, run_name, filename):
        """Locate the run's cgroup leaf file; empty when the test cannot see the cgroup fs."""
        pattern = "%s/%s-*/%s" % (CGROUP_GLOB, run_name, filename)
        for _ in range(10):
            found = sorted(glob.glob(pattern))
            if found:
                return found[0]
            time.sleep(0.5)
        return ""

    def _run_named(self, name, command, limits, max_time=120):
        """Start a named one-shot run so the cgroup leaf and cleanup are deterministic."""
        app = App({"name": name, "command": command, "resource_limit": limits})
        run = self.client.run_app_nowait(app, max_time=max_time)
        self.assertEqual(name, run.app_name)
        return run

    def _wait_exit(self, name, timeout=90):
        """Poll the run record until exit; wait_for_run cannot be used because it
        deletes the temporary run on success, which would erase last_error."""
        deadline = time.monotonic() + timeout
        exit_code, last_error = None, ""
        while time.monotonic() < deadline:
            view = self.client.get_app(name)
            exit_code = view.exit_code
            last_error = view.last_error or ""
            if exit_code is not None:
                break
            time.sleep(0.5)
        return exit_code, last_error


class TestCgroupEnforcement(_PrivilegedCase):
    """Non-container enforcement; requires cgroup delegation (privileged daemon)."""

    def test_20_memory_limit_oom_kills_and_annotates(self):
        """A run exceeding its capped memory is OOM-killed and reported as an OOM kill."""
        self._skip_without_cgroup()
        run = self._run_named("%s_OOM" % PREFIX, OOM_HOG,
                              {"memory_mb": 50, "memory_virt_mb": 50})
        try:
            exit_code, last_error = self._wait_exit(run.app_name)
            self.assertIsNotNone(exit_code)
            self.assertNotEqual(0, exit_code)
            self.assertIn("(OOM kill)", last_error)
        finally:
            try:
                self.client.delete_app(run.app_name)
            except AppMeshRequestError:
                pass

    def test_21_memory_limit_bounds_smaller_allocation(self):
        """An allocation within the cap completes normally."""
        self._skip_without_cgroup()
        run = self._run_named("%s_OK" % PREFIX, BOUNDED_HOG, {"memory_mb": 50})
        try:
            exit_code, _ = self._wait_exit(run.app_name)
            self.assertEqual(0, exit_code)
        finally:
            try:
                self.client.delete_app(run.app_name)
            except AppMeshRequestError:
                pass

    def test_22_equal_virt_disables_swap_so_overcommit_dies(self):
        """memory_virt_mb == memory_mb disables swap; 80MB demand under a 50MB cap dies."""
        self._skip_without_cgroup()
        run = self._run_named("%s_NOSWAP" % PREFIX, 'python3 -c "b=bytearray(80*1024*1024)"',
                              {"memory_mb": 50, "memory_virt_mb": 50})
        try:
            exit_code, _ = self._wait_exit(run.app_name)
            self.assertIsNotNone(exit_code)
            self.assertNotEqual(0, exit_code)
        finally:
            try:
                self.client.delete_app(run.app_name)
            except AppMeshRequestError:
                pass

    def test_23_virt_headroom_absorbs_overcommit(self):
        """memory_virt_mb above memory_mb allows swap: 70MB demand under 50MB survives."""
        self._skip_without_cgroup()
        run = self._run_named("%s_SWAP" % PREFIX, STAGED_HOG,
                              {"memory_mb": 50, "memory_virt_mb": 100})
        try:
            exit_code, _ = self._wait_exit(run.app_name)
            self.assertEqual(0, exit_code)
        finally:
            try:
                self.client.delete_app(run.app_name)
            except AppMeshRequestError:
                pass

    def test_24_cpu_quota_written_to_leaf(self):
        """A cpu-only run gets a cgroup leaf whose cpu.max matches the requested cores."""
        self._skip_without_cgroup()
        run = self._run_named("%s_CGFILE" % PREFIX, "sleep 6", {"cpu": 0.5})
        try:
            leaf = self._find_leaf(run.app_name, "cpu.max")
            if not leaf:
                self.skipTest("cgroup fs layout not visible from the test process; "
                              "the quota file cannot be asserted here")
            with open(leaf) as handle:
                self.assertEqual("50000 100000", handle.read().strip())
        finally:
            try:
                self.client.disable_app(run.app_name)
            except AppMeshRequestError:
                pass
            try:
                self.client.delete_app(run.app_name)
            except AppMeshRequestError:
                pass

    def test_25_cpu_quota_throttles_the_process(self):
        """A 0.25-core cap throttles a spinner to well under one core over the sample window."""
        self._skip_without_cgroup()
        run = self._run_named("%s_QUOTA" % PREFIX, SPINNER, {"cpu": 0.25})
        try:
            leaf = self._find_leaf(run.app_name, "cpu.stat")
            if not leaf:
                self.skipTest("cgroup fs layout not visible from the test process")
            time.sleep(0.5)
            start = _usage_usec(leaf)
            wall_start = time.monotonic()
            time.sleep(6.0)
            used = _usage_usec(leaf) - start
            wall = time.monotonic() - wall_start
            self.assertGreater(used, 0)
            # quota caps absolute CPU time, so a busy machine only lowers usage
            self.assertLess(used, 0.6 * wall * 1e6,
                            "spinner used %.1fs CPU over %.1fs wall; the 0.25-core cap did not throttle"
                            % (used / 1e6, wall))
        finally:
            try:
                self.client.disable_app(run.app_name)
            except AppMeshRequestError:
                pass
            try:
                self.client.delete_app(run.app_name)
            except AppMeshRequestError:
                pass


def _usage_usec(cpu_stat_path):
    with open(cpu_stat_path) as handle:
        for line in handle:
            if line.startswith("usage_usec"):
                return int(line.split()[1])
    return 0


class TestDockerEnforcement(_PrivilegedCase):
    """Container enforcement; requires a Docker endpoint and a python image on the node."""

    def test_26_docker_memory_oom_annotated(self):
        """A container exceeding its memory limit exits 137 and reports an OOM kill."""
        name = "%s_DKOOM" % PREFIX
        app = App({"name": name, "docker_image": "python:slim-bookworm",
                   "command": OOM_HOG, "resource_limit": {"memory_mb": 50, "memory_virt_mb": 50}})
        try:
            self.client.register_app(app)
        except AppMeshRequestError as error:
            if error.status_code == 400 and "docker" in str(error).lower():
                self.skipTest("this daemon has no Docker endpoint: %s" % error)
            raise
        try:
            self.client.enable_app(name)
        except AppMeshRequestError as error:
            self.skipTest("container start unavailable here (image missing or engine "
                          "unreachable): %s" % error)
        try:
            deadline = time.monotonic() + 60
            exit_code = None
            last_error = ""
            while time.monotonic() < deadline:
                view = self.client.get_app(name)
                exit_code = view.exit_code
                last_error = view.last_error or ""
                if exit_code not in (None, 0):
                    break
                time.sleep(1.0)
            self.assertEqual(137, exit_code)
            self.assertIn("(OOM kill)", last_error)
        finally:
            try:
                self.client.disable_app(name)
            except AppMeshRequestError:
                pass
            try:
                self.client.delete_app(name)
            except AppMeshRequestError:
                pass


if __name__ == "__main__":
    unittest.main(verbosity=2)
