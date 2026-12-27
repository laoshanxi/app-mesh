"""REST route and verb standardization contract tests.

Pins the route table landed by commit 9799e6ce: plural collection routes
(apps, labels, roles, principals, apikeys under /appmesh/security),
resource-addressed /appmesh/files with method-disambiguated transports,
PATCH/PUT update verbs, the single run endpoint with sync=1 - plus the
round-13 corrections (literal-route priority over capture patterns, the
principal PATCH schema check) and the anchored label routes that reject
keys carrying '/' or '*' (e76d870d). No compatibility aliases exist: the legacy
singular routes (/appmesh/app, /appmesh/applications, /appmesh/file/*,
/appmesh/label, /appmesh/principal, /appmesh/role, /appmesh/app/syncrun)
must answer 404.

Focus is the routing/verb contract itself; CRUD flows, transfer semantics
and subscription delivery stay in test_client.py.

Usage:
    python3 src/sdk/python/test/integration/test_routes.py
    cd src/sdk/python/test && python3 -m unittest integration.test_routes
"""
import hashlib
import os
import sys
import time
import unittest
from unittest import TestCase

import uuid

import requests

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.abspath(os.path.join(_HERE, "..")))        # test/  -> _support package
sys.path.insert(0, os.path.abspath(os.path.join(_HERE, "..", "..")))  # src/sdk/python -> appmesh
from appmesh import AppMeshClient, App, AppMeshRequestError
from _support import ssl_shim  # noqa: F401  # APPMESH_TEST_SSL_VERIFY override for self-signed daemons
from _support import config
from _support import app_cleanup

# End the module at the app list it started with; one-shot run apps otherwise leak.
setUpModule = app_cleanup.setUpModule
tearDownModule = app_cleanup.tearDownModule

_PREFIX = "IT_RT_"
_SHARE_DIR = os.environ.get("APPMESH_TEST_WORK_SHARE", "/opt/appmesh/work/share")
# Daemon-side python binary; a Windows daemon runs python.exe (and cmd has no sleep).
DAEMON_PY = "python" if sys.platform == "win32" else "python3"

# Route/verb matrix: method -> path the standardized table must serve.
_COLLECTIONS = (
    ("/appmesh/apps", list),
    ("/appmesh/labels", dict),
    ("/appmesh/roles", dict),
    ("/appmesh/principals", dict),
    ("/appmesh/security/apikeys", list),
)

# Pre-9799e6ce addresses that lost their aliases. URI suffixes ending in
# "/subscribe" are intercepted by the worker as subscription attempts and
# never reach the 404 path, so they stay out of this matrix.
_LEGACY_ROUTES = (
    ("GET", "/appmesh/applications"),
    ("GET", "/appmesh/app/x"),
    ("PUT", "/appmesh/app/x"),
    ("DELETE", "/appmesh/app/x"),
    ("POST", "/appmesh/app/run"),
    ("POST", "/appmesh/app/syncrun"),
    ("GET", "/appmesh/app/x/output"),
    ("GET", "/appmesh/app/x/task"),
    ("GET", "/appmesh/file/download"),
    ("POST", "/appmesh/file/upload"),
    ("DELETE", "/appmesh/file/delete"),
    ("PUT", "/appmesh/label/k"),
    ("DELETE", "/appmesh/label/k"),
    ("GET", "/appmesh/label"),
    ("GET", "/appmesh/principal"),
    ("GET", "/appmesh/principal/self"),
    ("GET", "/appmesh/principal/self/permissions"),
    ("GET", "/appmesh/role"),
    ("PUT", "/appmesh/role/k"),
    ("DELETE", "/appmesh/role/k"),
    ("GET", "/appmesh/security/apikey"),
    ("DELETE", "/appmesh/security/apikey/k"),
)


def _ssl_verify():
    return AppMeshClient._resolve_ssl_verify(None)


def _raw(method, path, **kw):
    """One raw REST call without an Authorization header."""
    kw.setdefault("timeout", 15)
    return requests.request(method, config.BASE_URL + path, verify=_ssl_verify(), **kw)


def _auth(method, path, token=None, **kw):
    """One raw REST call carrying the test bearer."""
    headers = kw.pop("headers", None) or {}
    headers["Authorization"] = "Bearer " + (token or os.environ[config.ACCESS_TOKEN_ENV])
    headers.setdefault("X-Nonce", uuid.uuid4().hex)
    return _raw(method, path, headers=headers, **kw)


def _cleanup_app(name):
    """Best-effort delete so a failed test leaves no IT_RT_ application behind."""
    try:
        _auth("DELETE", "/appmesh/apps/" + name)
    except requests.RequestException:
        pass


def _principal_id_of_self():
    """The OIDC stable id (sha256 of issuer+NUL+subject) addressing the caller."""
    self_json = _auth("GET", "/appmesh/principals/self").json()
    identity = self_json["issuer"] + "\0" + self_json["subject"]
    return "oidc:" + hashlib.sha256(identity.encode("utf-8")).hexdigest()


class TestPluralCollections(TestCase):
    """The five plural collection routes and the absence of legacy aliases."""

    def test_collections_answer_200_for_admin(self):
        token = os.environ[config.ACCESS_TOKEN_ENV]
        for path, kind in _COLLECTIONS:
            resp = _auth("GET", path, token)
            self.assertEqual(200, resp.status_code, "GET " + path)
            self.assertIsInstance(resp.json(), kind, path)

    def test_singular_routes_have_no_compat_alias(self):
        for method, path in _LEGACY_ROUTES:
            resp = _auth(method, path, json={"name": _PREFIX + "x", "command": "echo"})
            self.assertEqual(404, resp.status_code, "{} {}".format(method, path))

    def test_route_table_404_shape(self):
        # Distinguish the routing-layer 404 from a handler's NotFound: only the
        # former proves the alias is gone from the dispatch table.
        resp = _auth("GET", "/appmesh/apikeys")
        self.assertEqual(404, resp.status_code)
        self.assertIn("Path not found", resp.text)

    def test_method_not_bound_on_route_is_405(self):
        # PATCH belongs to principals only; PUT is not a principal verb.
        # Another method serves each of these paths, so the dispatch layer
        # answers 405 Method Not Allowed (0f0e986b), not a routing 404.
        for method, path in (
            ("PATCH", "/appmesh/apps/" + _PREFIX + "x"),
            ("PATCH", "/appmesh/labels/k"),
            ("PATCH", "/appmesh/roles/k"),
            ("PUT", "/appmesh/principals/self"),
            ("POST", "/appmesh/labels"),
        ):
            resp = _auth(method, path, json={"status": "active"})
            self.assertEqual(405, resp.status_code, "{} {}".format(method, path))
            self.assertIn("Method not allowed", resp.text, path)

    def test_label_keys_with_separator_or_wildcard_rejected(self):
        # A decoded '/' or '*' must fail the anchored label route (e76d870d)
        # instead of silently truncating to the first path segment. A literal
        # separator never matches the route (404); percent-encoded it matches
        # the route but fails the handler's re-anchored capture (400).
        before = _auth("GET", "/appmesh/labels").json()
        probes = (
            ("PUT", "/appmesh/labels/" + _PREFIX + "a/b", 404),
            ("PUT", "/appmesh/labels/" + _PREFIX + "a*b", 404),
            ("DELETE", "/appmesh/labels/" + _PREFIX + "a/b", 404),
            ("DELETE", "/appmesh/labels/" + _PREFIX + "a*b", 404),
            ("PUT", "/appmesh/labels/" + _PREFIX + "a%2Fb", 400),
            ("PUT", "/appmesh/labels/" + _PREFIX + "a%2Ab", 400),
            ("DELETE", "/appmesh/labels/" + _PREFIX + "a%2Fb", 400),
            ("DELETE", "/appmesh/labels/" + _PREFIX + "a%2Ab", 400),
        )
        for method, path, expected in probes:
            resp = _auth(method, path, params={"value": "v"})
            self.assertEqual(expected, resp.status_code, "{} {} -> {}".format(method, path, resp.text[:120]))
            if expected == 404:
                self.assertIn("Path not found", resp.text, path)
            else:
                self.assertIn("Invalid label key", resp.text, path)
        after = _auth("GET", "/appmesh/labels").json()
        self.assertEqual(before, after, "a rejected label key must not write any label")


class TestAppResourceVerbs(TestCase):
    """PUT/GET/DELETE /appmesh/apps/<name> and the single run endpoint."""

    def test_put_creates_then_get_delete_same_resource_path(self):
        name = _PREFIX + "RES"
        body = {"name": name, "command": "echo hi", "enabled": 0}
        try:
            created = _auth("PUT", "/appmesh/apps/" + name, json=body)
            self.assertEqual(200, created.status_code, created.text)
            self.assertEqual(name, created.json()["name"])
            self.assertFalse(created.json()["enabled"])

            viewed = _auth("GET", "/appmesh/apps/" + name)
            self.assertEqual(200, viewed.status_code, viewed.text)
            self.assertEqual("echo hi", viewed.json()["command"])

            removed = _auth("DELETE", "/appmesh/apps/" + name)
            self.assertEqual(200, removed.status_code, removed.text)
            self.assertEqual(404, _auth("GET", "/appmesh/apps/" + name).status_code)
        finally:
            _cleanup_app(name)

    def test_put_rejects_url_body_name_mismatch(self):
        # The body name is authoritative; a mismatch is a client bug (400).
        resp = _auth("PUT", "/appmesh/apps/" + _PREFIX + "URL",
                     json={"name": _PREFIX + "BODY", "command": "echo"})
        self.assertEqual(400, resp.status_code)
        self.assertIn("must match", resp.text)
        resp = _auth("PUT", "/appmesh/apps/" + _PREFIX + "URL", json={"command": "echo"})
        self.assertEqual(400, resp.status_code)
        self.assertIn("required in the request body", resp.text)

    def test_delete_and_get_missing_app_are_404(self):
        self.assertEqual(404, _auth("GET", "/appmesh/apps/" + _PREFIX + "MISSING").status_code)
        self.assertEqual(404, _auth("DELETE", "/appmesh/apps/" + _PREFIX + "MISSING").status_code)

    def test_sync_run_endpoint_streams_output(self):
        resp = _auth("POST", "/appmesh/apps/run?sync=1",
                     json={"command": "echo " + _PREFIX + "SYNC_OUT", "shell": True}, timeout=30)
        self.assertEqual(200, resp.status_code, resp.text)
        self.assertEqual("0", resp.headers.get("X-Exit-Code"), resp.headers)
        self.assertIn(_PREFIX + "SYNC_OUT", resp.text)

    def test_run_endpoint_without_sync_returns_process_handle(self):
        # sync absent and sync=0 are both the async variant: the reply is the
        # run-instance name plus process uuid, never buffered output.
        names = []
        try:
            for query in ({}, {"sync": "0"}):
                params = dict(query, timeout="60")
                resp = _auth("POST", "/appmesh/apps/run",
                             json={"command": DAEMON_PY + ' -c "import time; time.sleep(30)"', "shell": True},
                             params=params)
                self.assertEqual(200, resp.status_code, resp.text)
                handle = resp.json()
                names.append(handle.get("name"))
                self.assertTrue(handle["name"])
                self.assertTrue(handle["process_uuid"])
                self.assertNotIn("output", handle)
        finally:
            for name in names:
                _cleanup_app(name)

    def test_run_endpoint_rejects_commandless_body(self):
        resp = _auth("POST", "/appmesh/apps/run?sync=1", json={})
        self.assertEqual(400, resp.status_code)

    def test_app_output_route(self):
        handle = None
        try:
            resp = _auth("POST", "/appmesh/apps/run",
                         json={"command": "echo " + _PREFIX + "OUT_ROUTE; sleep 30", "shell": True},
                         params={"timeout": "60"})
            self.assertEqual(200, resp.status_code, resp.text)
            handle = resp.json()["name"]
            deadline = time.monotonic() + 15
            body = ""
            while time.monotonic() < deadline:
                out = _auth("GET", "/appmesh/apps/{}/output".format(handle))
                self.assertEqual(200, out.status_code, out.text)
                body = out.text
                if _PREFIX + "OUT_ROUTE" in body:
                    break
                time.sleep(0.5)
            self.assertIn(_PREFIX + "OUT_ROUTE", body, "output route never delivered stdout")
        finally:
            if handle:
                _cleanup_app(handle)

    def test_literal_route_wins_over_capture_pattern(self):
        # DELETE /appmesh/apps/subscribe must hit the unsubscribe literal, not
        # the delete-app regex capturing "subscribe" as an app name.
        resp = _auth("DELETE", "/appmesh/apps/subscribe")
        self.assertEqual(400, resp.status_code)
        self.assertIn("subscription_id", resp.text)
        # GET has no literal for it: "subscribe" is just a missing app name.
        resp = _auth("GET", "/appmesh/apps/subscribe")
        self.assertEqual(404, resp.status_code)


class TestPatchVerb(TestCase):
    """PATCH is the principal update verb; PUT full-replacement stays app/config only.

    The 405s for PATCH on apps/labels/roles and the missing PUT principal route
    are pinned in TestPluralCollections.test_method_not_bound_on_route_is_405.
    """

    def test_patch_principal_partial_update_is_accepted(self):
        pid = _principal_id_of_self()
        principals = _auth("GET", "/appmesh/principals").json()
        self.assertIn(pid, principals, "computed stable id not listed")
        roles = principals[pid]["roles"]
        patched = _auth("PATCH", "/appmesh/principals/" + pid, json={"roles": roles})
        self.assertEqual(200, patched.status_code, patched.text)
        self.assertEqual(roles, patched.json()["roles"])
        self.assertEqual(pid, patched.json()["principal_id"])
        patched = _auth("PATCH", "/appmesh/principals/" + pid, json={"status": "active"})
        self.assertEqual(200, patched.status_code, patched.text)
        self.assertEqual("active", patched.json()["status"])

    def test_patch_principal_rejects_unknown_fields_and_claims(self):
        # Identity claims come from the verified token only; a body key outside
        # the writable set is rejected instead of silently no-oping.
        pid = _principal_id_of_self()
        for field in ("display_name", "email"):
            resp = _auth("PATCH", "/appmesh/principals/" + pid, json={field: _PREFIX + "x"})
            self.assertEqual(400, resp.status_code, field)
            self.assertIn("unknown principal field", resp.text)
        resp = _auth("PATCH", "/appmesh/principals/" + pid, json={"subject": _PREFIX + "other"})
        self.assertEqual(400, resp.status_code)
        resp = _auth("PATCH", "/appmesh/principals/" + pid, json={"sandbox": {"mode": "bogus"}})
        self.assertEqual(400, resp.status_code)

    def test_patch_rejects_tombstone_status(self):
        pid = _principal_id_of_self()
        resp = _auth("PATCH", "/appmesh/principals/" + pid, json={"status": "tombstoned"})
        self.assertEqual(403, resp.status_code)

    def test_patch_unknown_principal_requires_identity(self):
        # A PATCH addressing a principal the store lacks may only upsert with a
        # full kind/issuer/subject binding; status alone is a 400.
        resp = _auth("PATCH", "/appmesh/principals/" + _PREFIX + "NOPE", json={"status": "active"})
        self.assertEqual(400, resp.status_code)


class TestFilesRouteDispatch(TestCase):
    """One /appmesh/files resource addressed by X-File-Path; verbs pick the transport."""

    def _remote(self):
        return _SHARE_DIR + os.sep + _PREFIX + "routes.log"

    def test_files_route_requires_x_file_path_header(self):
        for method in ("GET", "POST", "DELETE"):
            resp = _auth(method, "/appmesh/files")
            self.assertEqual(400, resp.status_code, method)
            self.assertIn("X-File-Path", resp.text)

    def test_files_verb_dispatch_roundtrip(self):
        remote = self._remote()
        try:
            uploaded = _auth("POST", "/appmesh/files",
                             headers={"X-File-Path": remote, "X-File-Overwrite": "true"},
                             data=b"route-dispatch")
            self.assertEqual(200, uploaded.status_code, uploaded.text)
            downloaded = _auth("GET", "/appmesh/files", headers={"X-File-Path": remote})
            self.assertEqual(200, downloaded.status_code, downloaded.text)
            self.assertEqual(b"route-dispatch", downloaded.content)
            removed = _auth("DELETE", "/appmesh/files", headers={"X-File-Path": remote})
            self.assertEqual(200, removed.status_code, removed.text)
            self.assertEqual(404, _auth("GET", "/appmesh/files", headers={"X-File-Path": remote}).status_code)
        finally:
            try:
                _auth("DELETE", "/appmesh/files", headers={"X-File-Path": remote})
            except requests.RequestException:
                pass

    def test_files_missing_leaf_and_jail_rejection(self):
        remote = self._remote()
        for method in ("GET", "DELETE"):
            resp = _auth(method, "/appmesh/files", headers={"X-File-Path": remote})
            self.assertEqual(404, resp.status_code, method)
        resp = _auth("GET", "/appmesh/files", headers={"X-File-Path": "/etc/hostname"})
        self.assertEqual(403, resp.status_code)


class TestUnauthenticatedRoutes(TestCase):
    """New routes exist but are guarded: no bearer means 401, never a silent 200."""

    def test_new_routes_require_bearer(self):
        probes = (
            ("GET", "/appmesh/apps"),
            ("GET", "/appmesh/labels"),
            ("GET", "/appmesh/roles"),
            ("GET", "/appmesh/principals"),
            ("GET", "/appmesh/security/apikeys"),
            ("PUT", "/appmesh/apps/" + _PREFIX + "x"),
            ("POST", "/appmesh/apps/run"),
            ("PATCH", "/appmesh/principals/x"),
            ("GET", "/appmesh/apps/x/output"),
            ("GET", "/appmesh/files"),
            ("DELETE", "/appmesh/files"),
        )
        for method, path in probes:
            resp = _raw(method, path, json={"name": _PREFIX + "x"})
            self.assertEqual(401, resp.status_code, "{} {}".format(method, path))

    def test_gone_routes_stay_404_without_auth(self):
        # Routing precedes authentication: a 404 here (vs the 401 above) is the
        # proof the legacy address no longer exists at all.
        self.assertEqual(404, _raw("GET", "/appmesh/app/x").status_code)
        self.assertEqual(404, _raw("GET", "/appmesh/apikeys").status_code)


class TestSdkRawCrossCheck(TestCase):
    """The Python SDK rides exactly these routes; both channels must agree."""

    def test_sdk_and_raw_agree_on_routes(self):
        client = AppMeshClient(base_url=config.BASE_URL)
        config.attach_test_bearer(client)
        name = _PREFIX + "SDKRAW"
        try:
            # Collections: SDK response equals the raw route payload.
            sdk_apps = sorted(app.name for app in client.list_apps())
            raw_apps = sorted(a["name"] for a in _auth("GET", "/appmesh/apps").json())
            self.assertEqual(raw_apps, sdk_apps)
            self.assertEqual(_auth("GET", "/appmesh/labels").json(), client.list_labels())
            self.assertEqual(_auth("GET", "/appmesh/roles").json(), client.list_roles())
            self.assertEqual(_auth("GET", "/appmesh/principals").json(), client.list_principals())

            # register_app goes through PUT /appmesh/apps/<name>; the raw
            # resource path must then serve the same definition.
            client.register_app(App({"name": name, "command": "echo " + _PREFIX + "SDK", "enabled": 0}))
            raw_view = _auth("GET", "/appmesh/apps/" + name)
            self.assertEqual(200, raw_view.status_code)
            self.assertEqual("echo " + _PREFIX + "SDK", raw_view.json()["command"])
            self.assertEqual(name, client.get_app(name).name)

            # run_app uses POST /appmesh/apps/run?sync=1.
            exit_code, output = client.run_app("echo " + _PREFIX + "CROSS", max_time=30)
            self.assertEqual(0, exit_code)
            self.assertIn(_PREFIX + "CROSS", output)
        except AppMeshRequestError as exc:
            self.fail("SDK request rejected: {}".format(exc))
        finally:
            try:
                client.delete_app(name)
            except Exception:
                pass
            _cleanup_app(name)
            client.close()


if __name__ == "__main__":
    unittest.main()
