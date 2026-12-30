import os
import sys
import unittest

import uuid

import requests

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.abspath(os.path.join(_HERE, "..")))
sys.path.insert(0, os.path.abspath(os.path.join(_HERE, "..", "..")))
from appmesh import AppMeshClient, AppMeshClientTCP, AppMeshClientWSS
from _support import ssl_shim  # noqa: F401  # APPMESH_TEST_SSL_VERIFY override for self-signed daemons
from _support import config

BASE_URL = config.BASE_URL
REQUEST_TIMEOUT = 15

ANONYMOUS_ENV = "APPMESH_TEST_ANONYMOUS"
ANONYMOUS_PRINCIPAL_ID = "system:anonymous"
ANONYMOUS_ROLE = "appmesh-admin"
BAD_BEARER = "invalid.token.here"

SSL_VERIFY = AppMeshClient._resolve_ssl_verify(None)


def _wss_address():
    from urllib.parse import urlsplit
    u = urlsplit(BASE_URL)
    return (u.hostname or "127.0.0.1", config.WSS_REST_PORT)


def _access_token():
    return os.environ.get(config.ACCESS_TOKEN_ENV) or None


def _request(method, path, bearer=None, **kwargs):
    headers = dict(kwargs.pop("headers", None) or {})
    if bearer is not None:
        headers["Authorization"] = "Bearer " + bearer
        headers.setdefault("X-Nonce", uuid.uuid4().hex)
    return requests.request(
        method, BASE_URL + path, verify=SSL_VERIFY, timeout=REQUEST_TIMEOUT, headers=headers, **kwargs
    )


def _assert_bearer_challenge(test, response, where):
    test.assertEqual(401, response.status_code, where + " -> " + response.text[:120])
    test.assertEqual(
        'Bearer realm="appmesh", error="invalid_token"',
        response.headers.get("WWW-Authenticate"),
        "challenge header on " + where,
    )


@unittest.skipUnless(
    os.environ.get(ANONYMOUS_ENV) == "1",
    "requires a daemon started in anonymous mode (REST.AnonymousRoles set, {}=1)".format(ANONYMOUS_ENV),
)
class TestAnonymousAccess(unittest.TestCase):
    def test_protected_route_served_without_authorization_header(self):
        response = _request("GET", "/appmesh/apps")
        self.assertEqual(200, response.status_code, response.text[:120])
        self.assertIsInstance(response.json(), list, "protected GET still answers an app list")

    def test_anonymous_principal_identity(self):
        response = _request("GET", "/appmesh/principals/self")
        self.assertEqual(200, response.status_code, response.text[:120])
        body = response.json()
        self.assertEqual(ANONYMOUS_PRINCIPAL_ID, body.get("principal_id"), body)
        self.assertEqual("system", body.get("kind"), body)
        self.assertIn(ANONYMOUS_ROLE, body.get("roles") or [], body)
        self.assertIsInstance(body.get("permissions"), list, body)
        self.assertTrue(body["permissions"], "anonymous principal resolves its role permissions")

    def test_bad_bearer_still_rejected_on_protected_route(self):
        response = _request("GET", "/appmesh/apps", bearer=BAD_BEARER)
        _assert_bearer_challenge(self, response, "bad bearer on /appmesh/apps")

    def test_bad_bearer_does_not_block_public_route(self):
        response = _request("GET", "/appmesh/auth/config", bearer=BAD_BEARER)
        self.assertEqual(200, response.status_code, response.text[:120])
        self.assertTrue(response.json().get("issuer"), "discovery document still served")

    def test_auth_config_advertises_anonymous_access(self):
        body = _request("GET", "/appmesh/auth/config").json()
        self.assertIs(True, body.get("anonymous_access"), body)

    def test_wss_upgrade_without_token(self):
        client = AppMeshClientWSS(wss_address=_wss_address(), ssl_verify=SSL_VERIFY)
        try:
            apps = client.list_apps()
            self.assertIsInstance(apps, list, "headerless WSS session answers a view request")
        finally:
            client.close()

    def test_tcp_frame_without_bearer(self):
        client = AppMeshClientTCP(
            tcp_address=("127.0.0.1", config.TCP_PORT), rest_port=config.WSS_REST_PORT, ssl_verify=SSL_VERIFY
        )
        try:
            apps = client.list_apps()
            self.assertIsInstance(apps, list, "headerless TCP frame answers a view request")
        finally:
            client.close()

    def test_config_update_rejects_anonymous_roles(self):
        token = _access_token()
        if not token:
            self.skipTest(config.ACCESS_TOKEN_ENV + " not set; the startup-only rejection needs an admin bearer")
        response = _request("PUT", "/appmesh/config", bearer=token, json={"REST": {"AnonymousRoles": ["appmesh-viewer"]}})
        self.assertEqual(400, response.status_code, response.text[:120])
        self.assertIn("startup-only", response.json().get("message", ""), response.text[:200])

    def test_good_token_still_authenticates_alongside_anonymous(self):
        token = _access_token()
        if not token:
            self.skipTest(config.ACCESS_TOKEN_ENV + " not set; the mixed-mode case needs a real bearer")
        response = _request("GET", "/appmesh/principals/self", bearer=token)
        self.assertEqual(200, response.status_code, response.text[:120])
        body = response.json()
        self.assertTrue(body.get("principal_id"), body)
        self.assertNotEqual(ANONYMOUS_PRINCIPAL_ID, body["principal_id"], "a good bearer must not fall back to anonymous")


if __name__ == "__main__":
    unittest.main()
