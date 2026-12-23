"""Unit tests for multi-tenant namespace, role, binding, group and policy methods."""

import json
import unittest
from unittest import mock

# Python 3.6 compatibility: unittest.mock._Call gained .args/.kwargs in 3.8.
if not hasattr(mock._Call, "kwargs"):  # pragma: no cover - version dependent
    mock._Call.args = property(lambda self: self[0] if len(self) == 2 else self)
    mock._Call.kwargs = property(lambda self: self[1] if len(self) == 2 else {})

import requests
from requests.structures import CaseInsensitiveDict

from appmesh.client_http import AppMeshClient


def _response(status: int = 200, body=None) -> requests.Response:
    resp = requests.Response()
    resp.status_code = status
    resp.reason = "OK" if status < 400 else "Not Found"
    resp.headers = CaseInsensitiveDict({"Content-Type": "application/json"})
    resp._content = b"" if body is None else json.dumps(body).encode()
    resp._content_consumed = True
    resp.url = "https://internal.host:6060"
    return resp


class TestNamespaceHeader(unittest.TestCase):
    def test_header_attached_only_when_configured(self):
        client = AppMeshClient("https://internal.host:6060", ssl_verify=False, bearer_token="tok")
        with mock.patch.object(client.session, "get", return_value=_response(body=[])) as get:
            client.list_apps()
        self.assertNotIn("X-AppMesh-Namespace", get.call_args.kwargs["headers"])

        scoped = AppMeshClient(
            "https://internal.host:6060", ssl_verify=False, bearer_token="tok", namespace="team-a")
        with mock.patch.object(scoped.session, "get", return_value=_response(body=[])) as get:
            scoped.list_apps()
        self.assertEqual(get.call_args.kwargs["headers"]["X-AppMesh-Namespace"], "team-a")

    def test_explicit_header_wins_over_client_namespace(self):
        scoped = AppMeshClient(
            "https://internal.host:6060", ssl_verify=False, bearer_token="tok", namespace="team-a")
        with mock.patch.object(scoped.session, "get", return_value=_response(body=[])) as get:
            scoped._request_http(
                AppMeshClient._Method.GET, path="/appmesh/apps", header={"X-AppMesh-Namespace": "team-b"})
        self.assertEqual(get.call_args.kwargs["headers"]["X-AppMesh-Namespace"], "team-b")


class TestTenancyMethods(unittest.TestCase):
    def _client(self) -> AppMeshClient:
        return AppMeshClient("https://internal.host:6060", ssl_verify=False, bearer_token="tok")

    def test_namespaces(self):
        client = self._client()
        with mock.patch.object(client.session, "get", return_value=_response(body=[{"name": "team-a"}])) as get:
            self.assertEqual(client.list_namespaces(), [{"name": "team-a"}])
        self.assertEqual(get.call_args.kwargs["url"], "https://internal.host:6060/appmesh/namespaces")

        with mock.patch.object(client.session, "post", return_value=_response(body={"name": "team-a"})) as post:
            self.assertEqual(
                client.create_namespace("team-a", {"description": "Team A", "labels": {"env": "prod"}}),
                {"name": "team-a"},
            )
        self.assertEqual(post.call_args.kwargs["url"], "https://internal.host:6060/appmesh/namespaces")
        self.assertEqual(
            json.loads(post.call_args.kwargs["data"]),
            {"name": "team-a", "description": "Team A", "labels": {"env": "prod"}},
        )

        with mock.patch.object(client.session, "post") as post:
            with self.assertRaisesRegex(ValueError, "metadata.name must match namespace"):
                client.create_namespace("team-a", {"name": "team-b"})
            post.assert_not_called()

        with mock.patch.object(client.session, "get", return_value=_response(body={"name": "team-a"})) as get:
            self.assertEqual(client.get_namespace("team-a"), {"name": "team-a"})
        self.assertEqual(get.call_args.kwargs["url"], "https://internal.host:6060/appmesh/namespaces/team-a")

        with mock.patch.object(client.session, "delete", return_value=_response(body={"ok": True})) as delete:
            self.assertTrue(client.delete_namespace("team-a"))
        self.assertEqual(delete.call_args.kwargs["url"], "https://internal.host:6060/appmesh/namespaces/team-a")
        self.assertIsNone(delete.call_args.kwargs["params"])

        with mock.patch.object(client.session, "delete", return_value=_response(body={"deleted": True})) as delete:
            self.assertTrue(client.delete_namespace("team-a", force=True))
        self.assertEqual(delete.call_args.kwargs["params"], {"force": "true"})

        with mock.patch.object(client.session, "delete", return_value=_response(404, body={"message": "missing"})):
            self.assertFalse(client.delete_namespace("team-a"))

    def test_roles_and_bindings(self):
        client = self._client()
        roles = "https://internal.host:6060/appmesh/namespaces/team-a/roles"
        bindings = "https://internal.host:6060/appmesh/namespaces/team-a/bindings"
        role = {"rules": [{"resources": ["apps"], "actions": ["view"]}]}
        binding = {"effect": "allow", "role": "deployer", "subjects": [{"kind": "group", "name": "team-a"}]}

        with mock.patch.object(client.session, "get", return_value=_response(body=[{"name": "deployer"}])) as get:
            client.list_namespace_roles("team-a")
        self.assertEqual(get.call_args.kwargs["url"], roles)
        with mock.patch.object(client.session, "get", return_value=_response(body=role)) as get:
            client.get_namespace_role("team-a", "deployer")
        self.assertEqual(get.call_args.kwargs["url"], roles + "/deployer")
        with mock.patch.object(client.session, "put", return_value=_response(body=role)) as put:
            client.put_namespace_role("team-a", "deployer", role)
        self.assertEqual(put.call_args.kwargs["url"], roles + "/deployer")
        self.assertEqual(json.loads(put.call_args.kwargs["data"]), role)
        with mock.patch.object(client.session, "delete", return_value=_response(body={})):
            self.assertTrue(client.delete_namespace_role("team-a", "deployer"))

        with mock.patch.object(client.session, "get", return_value=_response(body=[])) as get:
            client.list_namespace_bindings("team-a")
        self.assertEqual(get.call_args.kwargs["url"], bindings)
        with mock.patch.object(client.session, "put", return_value=_response(body=binding)) as put:
            client.put_namespace_binding("team-a", "b-1", binding)
        self.assertEqual(put.call_args.kwargs["url"], bindings + "/b-1")
        self.assertEqual(json.loads(put.call_args.kwargs["data"]), binding)
        with mock.patch.object(client.session, "get", return_value=_response(body={"allow": True})) as get:
            client.effective_namespace_bindings("team-a", "group:team-a", "apps")
        self.assertEqual(get.call_args.kwargs["url"], bindings + "/effective")
        self.assertEqual(get.call_args.kwargs["params"], {"subject": "group:team-a", "resource": "apps"})
        with mock.patch.object(client.session, "get", return_value=_response(body={"allow": True})) as get:
            client.effective_namespace_bindings("team-a", "group:team-a")
        self.assertEqual(get.call_args.kwargs["params"], {"subject": "group:team-a"})
        with mock.patch.object(client.session, "get", return_value=_response(body={"allow": True})) as get:
            client.effective_namespace_bindings("team-a", "group:team-a", "")
        self.assertEqual(get.call_args.kwargs["params"], {"subject": "group:team-a"})
        with mock.patch.object(client.session, "delete", return_value=_response(404, body={})):
            self.assertFalse(client.delete_namespace_binding("team-a", "b-1"))

    def test_groups_and_policy(self):
        client = self._client()
        groups = "https://internal.host:6060/appmesh/security/groups"
        with mock.patch.object(client.session, "get", return_value=_response(body=[{"name": "team-a"}])) as get:
            client.list_groups()
        self.assertEqual(get.call_args.kwargs["url"], groups)
        with mock.patch.object(client.session, "put", return_value=_response(body={"name": "team-a"})) as put:
            client.put_group("team-a", {"name": "team-a", "members": ["p1"]})
        self.assertEqual(put.call_args.kwargs["url"], groups + "/team-a")
        self.assertEqual(json.loads(put.call_args.kwargs["data"]), {"name": "team-a", "members": ["p1"]})
        with mock.patch.object(client.session, "get", return_value=_response(body={"name": "team-a", "members": ["p1"]})) as get:
            client.get_group("team-a")
        self.assertEqual(get.call_args.kwargs["url"], groups + "/team-a")
        with mock.patch.object(client.session, "delete", return_value=_response(body={})):
            self.assertTrue(client.delete_group("team-a"))

        with mock.patch.object(client.session, "get", return_value=_response(body={"documents": []})) as get:
            self.assertEqual(client.export_policy(), {"documents": []})
        self.assertEqual(get.call_args.kwargs["url"], "https://internal.host:6060/appmesh/security/policy")

        documents = [{"apiVersion": "appmesh.io/v1", "kind": "Namespace", "metadata": {"name": "team-a"}}]
        with mock.patch.object(client.session, "post", return_value=_response(body={"dry_run": True})) as post:
            self.assertEqual(client.apply_policy(documents, dry_run=True), {"dry_run": True})
        self.assertEqual(post.call_args.kwargs["url"], "https://internal.host:6060/appmesh/security/policy/apply")
        self.assertEqual(json.loads(post.call_args.kwargs["data"]), {"documents": documents, "dry_run": True})
    def test_blank_path_parameters_are_rejected_without_requests(self):
        client = self._client()
        operations = [
            ("create namespace", lambda value: client.create_namespace(value)),
            ("get namespace", lambda value: client.get_namespace(value)),
            ("delete namespace", lambda value: client.delete_namespace(value)),
            ("list roles", lambda value: client.list_namespace_roles(value)),
            ("get role namespace", lambda value: client.get_namespace_role(value, "role")),
            ("get role name", lambda value: client.get_namespace_role("team-a", value)),
            ("put role namespace", lambda value: client.put_namespace_role(value, "role", {})),
            ("put role name", lambda value: client.put_namespace_role("team-a", value, {})),
            ("delete role namespace", lambda value: client.delete_namespace_role(value, "role")),
            ("delete role name", lambda value: client.delete_namespace_role("team-a", value)),
            ("list bindings", lambda value: client.list_namespace_bindings(value)),
            ("get binding namespace", lambda value: client.get_namespace_binding(value, "b-1")),
            ("get binding ID", lambda value: client.get_namespace_binding("team-a", value)),
            ("put binding namespace", lambda value: client.put_namespace_binding(value, "b-1", {})),
            ("put binding ID", lambda value: client.put_namespace_binding("team-a", value, {})),
            ("delete binding namespace", lambda value: client.delete_namespace_binding(value, "b-1")),
            ("delete binding ID", lambda value: client.delete_namespace_binding("team-a", value)),
            ("effective bindings", lambda value: client.effective_namespace_bindings(value, "subject")),
            ("get group", lambda value: client.get_group(value)),
            ("put group", lambda value: client.put_group(value, {})),
            ("delete group", lambda value: client.delete_group(value)),
        ]
        with mock.patch.object(client, "_request_http") as request:
            for name, operation in operations:
                for value in ("", " \t\n", None):
                    with self.subTest(operation=name, value=value):
                        with self.assertRaisesRegex(ValueError, "required"):
                            operation(value)
                        request.assert_not_called()

    def test_apply_policy_none_normalizes_to_empty_list(self):
        client = self._client()
        with mock.patch.object(client.session, "post", return_value=_response(body={"revision": 1})) as post:
            self.assertEqual(client.apply_policy(None), {"revision": 1})
        self.assertEqual(
            json.loads(post.call_args.kwargs["data"]), {"documents": [], "dry_run": False})


if __name__ == "__main__":
    unittest.main()
