"""Application file-system sandbox integration tests (Linux Landlock).

Pins the contracts of docs/source/engine/Sandbox.md: the node-level
``Sandbox.Enable`` / ``Sandbox.Mode`` config keys, the Principal
``sandbox.mode`` override, workspace semantics, ``no_new_privs`` and real
Landlock enforcement in ``strict`` / ``write`` / ``off`` modes.

Enforcement tests need a daemon whose kernel supports Landlock (probed live via
GET /appmesh/resources) and a non-root application user; everywhere else they
skip cleanly. The config/principal/view contract tests run on all platforms.

Usage:
    python3 src/sdk/python/test/integration/test_sandbox.py
    cd src/sdk/python/test && python3 -m unittest integration.test_sandbox
"""
import hashlib
import json
import os
import sys
import time
import unittest
import uuid

import requests

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.abspath(os.path.join(_HERE, "..")))        # test/  -> _support package
sys.path.insert(0, os.path.abspath(os.path.join(_HERE, "..", "..")))  # src/sdk/python -> appmesh
from appmesh import App, AppMeshClient, AppMeshRequestError
from _support import config
from _support import ssl_shim  # noqa: F401  # APPMESH_TEST_SSL_VERIFY override for self-signed daemons
from _support import app_cleanup

# End the module at the app list it started with; one-shot run apps otherwise leak.
setUpModule = app_cleanup.setUpModule
tearDownModule = app_cleanup.tearDownModule

# Daemon-side scratch area (the only node-wide exchange area); work root derived from it.
WORK_SHARE = os.environ.get("APPMESH_TEST_WORK_SHARE", "/opt/appmesh/work/share")
WORK_ROOT = os.path.dirname(WORK_SHARE)
# Daemon-side python binary; a Windows daemon runs python.exe, not python3.
DAEMON_PY = "python" if sys.platform == "win32" else "python3"
# /tmp is the canonical forbidden write location for sandboxed apps (Sandbox.md section 8).
TMP_DIR = os.path.normpath("/tmp")
PREFIX = "IT_SB"


def _bearer_headers():
    token = os.environ.get(config.ACCESS_TOKEN_ENV)
    if not token:
        raise RuntimeError("{} must contain a Dex access token".format(config.ACCESS_TOKEN_ENV))
    return {"Authorization": "Bearer " + token, "X-Nonce": uuid.uuid4().hex}


def _raw_request(method, path, body=None):
    """Raw REST against the agent face, for wire keys the SDK App object drops."""
    return requests.request(method, config.BASE_URL + path, json=body, headers=_bearer_headers(),
                            verify=AppMeshClient._resolve_ssl_verify(None), timeout=30)


def _probe_code(ws_name, read_name):
    """Landlock probe: one JSON line with write/read verdicts, cwd and NoNewPrivs.

    Paths are JSON-embedded because the body is wrapped in single quotes by the
    daemon shell script; the code must not contain single quotes.
    """
    paths = {
        "ws": os.path.join(".", ws_name),
        "share": os.path.join(WORK_SHARE, "IT_SB_OUT_%s" % ws_name),
        "tmp": os.path.join(TMP_DIR, "IT_SB_OUT_%s" % ws_name),
        "outside": os.path.join(WORK_ROOT, "IT_SB_OUT_%s" % ws_name),
        "read_outside": os.path.join(WORK_ROOT, read_name),
    }
    code = (
        'import json,os\n'
        'r={{}}\n'
        'def p(k,f):\n'
        '    try:\n'
        '        f()\n'
        '        r[k]="ok"\n'
        '    except Exception as e:\n'
        '        r[k]=type(e).__name__\n'
        'p("ws_write",lambda:open({ws},"w").write("x"))\n'
        'p("share_write",lambda:open({share},"w").write("x"))\n'
        'p("tmp_write",lambda:open({tmp},"w").write("x"))\n'
        'p("outside_write",lambda:open({outside},"w").write("x"))\n'
        'p("read_hosts",lambda:open("/etc/hosts").read())\n'
        'p("read_outside",lambda:open({read_outside}).read())\n'
        'p("read_proc",lambda:open("/proc/self/status").read())\n'
        'for path in ({ws},{share},{tmp},{outside}):\n'
        '    try:\n'
        '        os.remove(path)\n'
        '    except OSError:\n'
        '        pass\n'
        'r["cwd"]=os.getcwd()\n'
        'r["nonewprivs"]=[l.split()[-1] for l in open("/proc/self/status").read().splitlines()'
        ' if l.startswith("NoNewPrivs")]\n'
        'print(json.dumps(r))\n'
    ).format(**{k: json.dumps(v) for k, v in paths.items()})
    assert "'" not in code, "probe body must survive single-quote shell wrapping"
    return "{} -c '{}'".format(DAEMON_PY, code)


class SandboxTestBase(unittest.TestCase):
    """Client per test, plus sandbox state capture/restore and probe helpers."""

    def setUp(self):
        self.client = AppMeshClient(base_url=config.BASE_URL)
        config.attach_test_bearer(self.client)
        # LIFO cleanups: app deletions registered by tests run before this close.
        self.addCleanup(self._close_client)

    def _close_client(self):
        try:
            self.client.close()
        except Exception:
            pass

    # -- sandbox state ------------------------------------------------------
    def _capture_sandbox_state(self):
        return (self.client.get_config().get("Sandbox") or {}, self._principal_sandbox_mode())

    def _restore_sandbox_state(self, state):
        node_config, principal_mode = state
        self.client.set_config({"Sandbox": {"Enable": bool(node_config.get("Enable", True)),
                                            "Mode": node_config.get("Mode") or "write"}})
        # An empty mode removes the Principal override (Sandbox.md section 2).
        self._patch_principal_sandbox(principal_mode or "")

    def _patch_principal_sandbox(self, mode):
        self.client.update_principal(self._principal_id(), {"sandbox": {"mode": mode}})

    def _principal_id(self):
        return self.client.get_current_principal()["principal_id"]

    def _principal_sandbox_mode(self):
        entry = self.client.list_principals().get(self._principal_id()) or {}
        return (entry.get("sandbox") or {}).get("mode")

    def _principal_hash16(self):
        return hashlib.sha256(self._principal_id().encode("utf-8")).hexdigest()[:16]

    # -- app helpers --------------------------------------------------------
    def _daemon_run(self, command, max_time=30):
        exit_code, output = self.client.run_app(App({"command": command, "shell": True}),
                                                max_time=max_time, lifecycle=60)
        return exit_code, output

    def _register_probe_app(self, name, command):
        self.client.register_app(App({"name": name, "command": command, "shell": True}))
        self.addCleanup(self._delete_app_quiet, name)

    def _run_probe_app(self, name):
        exit_code, output = self.client.run_app(App({"name": name}), max_time=60, lifecycle=120)
        self.assertEqual(0, exit_code, "probe app <{}> failed: {}".format(name, output))
        return json.loads(output.strip().splitlines()[-1])

    def _delete_app_quiet(self, name):
        try:
            self.client.delete_app(name)
        except Exception:
            pass

    def _remove_daemon_files(self, *paths):
        if not paths:
            return
        code = ("import os,sys\n"
                "for p in sys.argv[1:]:\n"
                "    try:\n"
                "        os.remove(p)\n"
                "    except OSError:\n"
                "        pass")
        assert "'" not in code
        self._daemon_run(DAEMON_PY + " -c '" + code + "'" + "".join(" " + p for p in paths))


class TestSandboxConfigContract(SandboxTestBase):
    """Node-level Sandbox.Enable / Sandbox.Mode config contract (all platforms)."""

    def test_00_defaults_and_resources_view(self):
        node = self.client.get_config()["Sandbox"]
        self.assertTrue(node["Enable"], "Sandbox.Enable must default to true; a previous run leaked it")
        self.assertEqual("write", node["Mode"], "Sandbox.Mode must default to write; a previous run leaked it")
        sandbox = self.client.get_host_resources()["sandbox"]
        self.assertEqual(node["Enable"], sandbox["enabled"])
        self.assertEqual(node["Mode"], sandbox["mode"])
        self.assertIsInstance(sandbox["supported"], bool)
        self.assertIsInstance(sandbox["abi"], int)

    def test_01_enable_roundtrip_reflected_in_resources(self):
        original = self._capture_sandbox_state()
        try:
            updated = self.client.set_config({"Sandbox": {"Enable": True, "Mode": "write"}})
            self.assertTrue(updated["Sandbox"]["Enable"])
            self.assertEqual("write", updated["Sandbox"]["Mode"])
            sandbox = self.client.get_host_resources()["sandbox"]
            self.assertTrue(sandbox["enabled"])
            self.assertEqual("write", sandbox["mode"])
        finally:
            self._restore_sandbox_state(original)
        restored = self.client.get_config()["Sandbox"]
        self.assertTrue(restored["Enable"])
        self.assertEqual("write", restored["Mode"])

    def test_02_mode_normalization_and_unknown_value_kept(self):
        original = self._capture_sandbox_state()
        try:
            updated = self.client.set_config({"Sandbox": {"Mode": "STRICT"}})
            self.assertEqual("strict", updated["Sandbox"]["Mode"], "Sandbox.Mode must normalize to lower case")
            # An unknown value keeps the previous mode and logs a warning (Sandbox.md section 2).
            kept = self.client.set_config({"Sandbox": {"Mode": "bogus"}})
            self.assertEqual("strict", kept["Sandbox"]["Mode"])
        finally:
            self._restore_sandbox_state(original)

    def test_03_enable_must_be_boolean(self):
        original = self._capture_sandbox_state()
        try:
            with self.assertRaises(AppMeshRequestError) as ctx:
                self.client.set_config({"Sandbox": {"Enable": "true"}})
            self.assertEqual(400, ctx.exception.status_code)
            self.assertIn("boolean", str(ctx.exception))
            self.assertTrue(self.client.get_config()["Sandbox"]["Enable"])
        finally:
            self._restore_sandbox_state(original)


class TestSandboxPrincipalContract(SandboxTestBase):
    """Principal sandbox.mode overlay contract (all platforms)."""

    def test_10_patch_modes_accepted_and_echoed(self):
        original = self._principal_sandbox_mode()
        try:
            for mode in ("off", "write", "strict"):
                self._patch_principal_sandbox(mode)
                self.assertEqual(mode, self._principal_sandbox_mode(),
                                 "PATCH sandbox.mode=<{}> must be accepted and echoed".format(mode))
        finally:
            self._patch_principal_sandbox(original or "")

    def test_11_empty_mode_removes_override(self):
        original = self._principal_sandbox_mode()
        try:
            self._patch_principal_sandbox("write")
            self.assertEqual("write", self._principal_sandbox_mode())
            self._patch_principal_sandbox("")
            self.assertIsNone(self._principal_sandbox_mode(),
                              "an empty sandbox.mode must remove the override")
        finally:
            self._patch_principal_sandbox(original or "")


class TestSandboxEnforcement(SandboxTestBase):
    """Real Landlock behavior; needs a Landlock-capable daemon kernel."""

    def setUp(self):
        super().setUp()
        sandbox = self.client.get_host_resources().get("sandbox") or {}
        if not sandbox.get("supported") or not sandbox.get("abi", 0):
            self.skipTest("daemon kernel has no Landlock: resources.sandbox={}".format(sandbox))

    def _skip_if_root_run_user(self):
        # A root daemon refuses to sandbox a root app (Sandbox.md section 4).
        exit_code, output = self._daemon_run("id -u")
        if exit_code == 0 and output.strip().splitlines()[-1] == "0":
            self.skipTest("daemon runs applications as root; sandbox enforcement needs a non-root execution_user")

    def _daemon_no_new_privs(self):
        """The daemon's own NoNewPrivs, the baseline every child inherits; None if unreadable."""
        daemon_pid = self.client.get_host_resources().get("pid")
        exit_code, output = self._daemon_run("grep -E '^NoNewPrivs' /proc/{}/status".format(daemon_pid))
        if exit_code != 0:
            return None
        return output.strip().rsplit(":", 1)[-1].strip()

    def _read_target_code(self, name):
        # Pre-created unsandboxed so a strict-mode refusal is EACCES, not ENOENT.
        target = os.path.join(WORK_ROOT, name)
        code = 'import sys\n' \
               'open({target},"w").write("sandbox-read-probe")\n'.format(target=json.dumps(target))
        assert "'" not in code
        exit_code, output = self._daemon_run("{} -c '{}'".format(DAEMON_PY, code))
        self.assertEqual(0, exit_code, "pre-creating the read target failed: " + output)
        return target

    def test_20_strict_mode_enforcement(self):
        self._skip_if_root_run_user()
        original = self._capture_sandbox_state()
        read_target = self._read_target_code("IT_SB_READ_strict.txt")
        name = PREFIX + "_STRICT"
        try:
            self._patch_principal_sandbox("strict")
            self.client.set_config({"Sandbox": {"Enable": True}})
            self._register_probe_app(name, _probe_code("strict", read_target))
            view = self._raw_app_view(name)
            self.assertEqual("strict", view["sandbox_mode"])
            workdir = view["sandbox_workdir"]
            self.assertEqual(os.path.join(WORK_ROOT, "workspaces", self._principal_hash16(), name), workdir)
            probe = self._run_probe_app(name)
            self.assertEqual("ok", probe["ws_write"])
            self.assertEqual("ok", probe["share_write"])
            self.assertEqual("PermissionError", probe["tmp_write"], "/tmp must not be writable in strict mode")
            self.assertEqual("PermissionError", probe["outside_write"], "only workspace and share are writable")
            self.assertEqual("ok", probe["read_hosts"], "/etc/hosts is on the strict read baseline")
            self.assertEqual("PermissionError", probe["read_outside"], "reads outside the baseline must fail")
            self.assertEqual(["1"], probe["nonewprivs"])
            self.assertEqual(workdir, probe["cwd"], "the process must run inside its workspace")
        finally:
            self._restore_sandbox_state(original)
            self._delete_app_quiet(name)
        self._assert_workspace_removed(name)
        self._remove_daemon_files(read_target)

    def test_21_write_mode_enforcement(self):
        self._skip_if_root_run_user()
        original = self._capture_sandbox_state()
        read_target = self._read_target_code("IT_SB_READ_write.txt")
        name = PREFIX + "_WRITE"
        try:
            self._patch_principal_sandbox("write")
            self.client.set_config({"Sandbox": {"Enable": True}})
            self._register_probe_app(name, _probe_code("write", read_target))
            self.assertEqual("write", self._raw_app_view(name)["sandbox_mode"])
            probe = self._run_probe_app(name)
            self.assertEqual("ok", probe["ws_write"])
            self.assertEqual("ok", probe["share_write"])
            self.assertEqual("PermissionError", probe["tmp_write"], "only workspace and share are writable")
            self.assertEqual("PermissionError", probe["outside_write"])
            self.assertEqual("ok", probe["read_hosts"])
            self.assertEqual("ok", probe["read_outside"], "write mode leaves reads unrestricted")
            self.assertEqual(["1"], probe["nonewprivs"])
        finally:
            self._restore_sandbox_state(original)
            self._delete_app_quiet(name)
        self._remove_daemon_files(read_target)

    def test_22_principal_off_replaces_strict_node_default(self):
        original = self._capture_sandbox_state()
        read_target = self._read_target_code("IT_SB_READ_off.txt")
        name = PREFIX + "_OFF"
        try:
            self.client.set_config({"Sandbox": {"Enable": True, "Mode": "strict"}})
            self._patch_principal_sandbox("off")
            self._register_probe_app(name, _probe_code("off", read_target))
            view = self._raw_app_view(name)
            self.assertEqual("off", view["sandbox_mode"])
            self.assertNotIn("sandbox_workdir", view, "sandbox_workdir appears only for a non-off mode")
            probe = self._run_probe_app(name)
            self.assertEqual("ok", probe["tmp_write"], "an unsandboxed app writes /tmp")
            self.assertEqual("ok", probe["outside_write"])
            self.assertEqual("ok", probe["read_outside"])
            # no_new_privs is inherited: a hardened daemon (e.g. a container with
            # no-new-privileges) already carries it, so compare with the daemon
            # instead of assuming every unsandboxed child starts at zero.
            daemon_nnp = self._daemon_no_new_privs()
            if daemon_nnp is not None:
                self.assertEqual([daemon_nnp], probe["nonewprivs"], "off mode must not change no_new_privs")
            self.assertEqual(WORK_SHARE, probe["cwd"], "an unsandboxed app defaults to the share directory")
        finally:
            self._restore_sandbox_state(original)
            self._delete_app_quiet(name)
        self._remove_daemon_files(read_target,
                                  os.path.join(WORK_ROOT, "IT_SB_OUT_off"),
                                  os.path.join(TMP_DIR, "IT_SB_OUT_off"))

    def test_23_node_default_mode_applies_without_override(self):
        self._skip_if_root_run_user()
        original = self._capture_sandbox_state()
        read_target = self._read_target_code("IT_SB_READ_node.txt")
        name = PREFIX + "_NODE"
        try:
            self._patch_principal_sandbox("")
            self.client.set_config({"Sandbox": {"Enable": True, "Mode": "write"}})
            self._register_probe_app(name, _probe_code("node", read_target))
            view = self._raw_app_view(name)
            self.assertEqual("write", view["sandbox_mode"], "node Mode applies when the owner sets no mode")
            self.assertIn("sandbox_workdir", view)
            probe = self._run_probe_app(name)
            self.assertEqual("PermissionError", probe["tmp_write"])
            self.assertEqual("ok", probe["read_outside"])
            self.assertEqual(["1"], probe["nonewprivs"])
            # Hot reload: the next start picks up the changed node Mode.
            self.client.set_config({"Sandbox": {"Mode": "strict"}})
            self.assertEqual("strict", self._raw_app_view(name)["sandbox_mode"])
            probe = self._run_probe_app(name)
            self.assertEqual("PermissionError", probe["read_outside"], "strict applies from the next start")
        finally:
            self._restore_sandbox_state(original)
            self._delete_app_quiet(name)
        self._remove_daemon_files(read_target)

    def test_24_principal_write_raises_over_node_off(self):
        self._skip_if_root_run_user()
        original = self._capture_sandbox_state()
        name = PREFIX + "_RAISE"
        try:
            self.client.set_config({"Sandbox": {"Enable": True, "Mode": "off"}})
            self._patch_principal_sandbox("write")
            self._register_probe_app(name, _probe_code("raise", "IT_SB_READ_unused.txt"))
            view = self._raw_app_view(name)
            self.assertEqual("write", view["sandbox_mode"], "the Principal mode replaces the node default")
            self.assertEqual("off", self.client.get_host_resources()["sandbox"]["mode"],
                             "resources report the node default, not the effective app mode")
            probe = self._run_probe_app(name)
            self.assertEqual("PermissionError", probe["tmp_write"])
        finally:
            self._restore_sandbox_state(original)
            self._delete_app_quiet(name)
        self._remove_daemon_files(os.path.join(WORK_ROOT, "IT_SB_OUT_raise"))

    def test_25_anonymous_run_is_sandboxed_in_temp_workspace(self):
        self._skip_if_root_run_user()
        original = self._capture_sandbox_state()
        try:
            self.client.set_config({"Sandbox": {"Enable": True}})
            self._patch_principal_sandbox("strict")
            exit_code, output = self._daemon_run(_probe_code("anon", "IT_SB_READ_unused.txt"))
            self.assertEqual(0, exit_code, output)
            probe = json.loads(output.strip().splitlines()[-1])
            expected_root = os.path.join(WORK_ROOT, "workspaces", self._principal_hash16()) + os.sep
            self.assertTrue(probe["cwd"].startswith(expected_root),
                            "anonymous run must use a temp workspace under the caller: " + probe["cwd"])
            self.assertEqual("PermissionError", probe["tmp_write"])
        finally:
            self._restore_sandbox_state(original)
        self._remove_daemon_files(os.path.join(WORK_ROOT, "IT_SB_OUT_anon"))

    def test_26_working_dir_rejected_while_sandboxed(self):
        original = self._capture_sandbox_state()
        name = PREFIX + "_WDIR"
        self.addCleanup(self._delete_app_quiet, name)
        try:
            self.client.set_config({"Sandbox": {"Enable": True}})
            self._patch_principal_sandbox("write")
            response = _raw_request("PUT", "/appmesh/apps/" + name,
                                    {"name": name, "command": "echo hi", "shell": True, "working_dir": "/tmp"})
            self.assertEqual(400, response.status_code)
            self.assertIn("working_dir", response.text)
            with self.assertRaises(AppMeshRequestError) as ctx:
                self.client.run_app(App({"command": "echo hi", "shell": True, "working_dir": "/tmp"}),
                                    max_time=30, lifecycle=60)
            self.assertEqual(400, ctx.exception.status_code)
            # With the override off the client owns the directory again (Sandbox.md section 9).
            self._patch_principal_sandbox("off")
            response = _raw_request("PUT", "/appmesh/apps/" + name,
                                    {"name": name, "command": "echo hi", "shell": True, "working_dir": "/tmp"})
            self.assertEqual(200, response.status_code, response.text)
        finally:
            self._restore_sandbox_state(original)

    def test_27_root_execution_user_rejected_on_root_daemon(self):
        exit_code, output = self._daemon_run("id -u")
        self.assertEqual(0, exit_code, output)
        daemon_uid = output.strip().splitlines()[-1]
        if daemon_uid != "0":
            self.skipTest("daemon runs unprivileged (uid={}); the root-execution-user rejection "
                          "is only reachable on a root daemon".format(daemon_uid))
        original = self._capture_sandbox_state()
        name = PREFIX + "_ROOTUSR"
        self.addCleanup(self._delete_app_quiet, name)
        try:
            self.client.set_config({"Sandbox": {"Enable": True}})
            self._patch_principal_sandbox("strict")
            response = _raw_request("PUT", "/appmesh/apps/" + name,
                                    {"name": name, "command": "echo hi", "shell": True, "execution_user": "root"})
            self.assertEqual(200, response.status_code, response.text)
            try:
                exit_code, output = self.client.run_app(App({"name": name}), max_time=60, lifecycle=120)
            except AppMeshRequestError as error:
                self.assertIn("execution_user", str(error))
            else:
                self.assertNotEqual(0, exit_code, "a sandboxed app with execution_user=root must not start")
            view = self._raw_app_view(name)
            self.assertIn("non-root execution_user", view.get("last_error") or "")
        finally:
            self._restore_sandbox_state(original)

    # -- shared assertions --------------------------------------------------
    def _raw_app_view(self, name):
        response = _raw_request("GET", "/appmesh/apps/" + name)
        self.assertEqual(200, response.status_code, response.text)
        return response.json()

    def _assert_workspace_removed(self, app_name):
        workspace = os.path.join(WORK_ROOT, "workspaces", self._principal_hash16(), app_name)
        code = "import os,sys\nprint(os.path.isdir({}))".format(json.dumps(workspace))
        deadline = time.time() + 10
        while time.time() < deadline:
            _, output = self._daemon_run("{} -c '{}'".format(DAEMON_PY, code))
            if output.strip() == "False":
                return
            time.sleep(0.5)
        self.fail("deleting the app must delete its workspace: " + workspace)


if __name__ == "__main__":
    unittest.main()
