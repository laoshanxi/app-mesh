"""Authentication and discovery surface integration tests.

Pins the daemon's authentication error-face contract (status codes, not
messages): anonymous and malformed-credential requests to protected routes are
401 with a Bearer challenge; the public discovery documents keep their field
contract; the replication-policy endpoint only ever answers a replication
token; and the request-signing API key lifecycle (issue / signed use / revoke /
post-revoke rejection under ``REST.RequestSignature: enforce``). The packaged
guest principal ships exactly once, bound to the configured issuer (925680f9).

Usage:
    python3 src/sdk/python/test/integration/test_auth_surface.py   # from repo root
    cd src/sdk/python/test && python3 -m unittest integration.test_auth_surface
"""
import base64
import hashlib
import json
import os
import sys
import unittest

import uuid

import requests

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.abspath(os.path.join(_HERE, "..")))        # test/  -> _support package
sys.path.insert(0, os.path.abspath(os.path.join(_HERE, "..", "..")))  # src/sdk/python -> appmesh
from appmesh import AppMeshClient
from appmesh.request_signature import signed_headers
from _support import ssl_shim  # noqa: F401  # APPMESH_TEST_SSL_VERIFY override for self-signed daemons
from _support import config
from _support import app_cleanup

# End the module at the app list it started with; one-shot run apps otherwise leak.
setUpModule = app_cleanup.setUpModule
tearDownModule = app_cleanup.tearDownModule

BASE_URL = config.BASE_URL
# Resolved after ssl_shim import: honors APPMESH_TEST_SSL_VERIFY (CA path).
SSL_VERIFY = AppMeshClient._resolve_ssl_verify(None)
REQUEST_TIMEOUT = 15

# Protected routes exercised without credentials: every handler runs
# permissionCheck before any body/existence logic, so the anonymous face is a uniform 401.
_PROTECTED_REQUESTS = (
    ("GET", "/appmesh/apps", None),
    ("POST", "/appmesh/apps/run", {}),
    ("PUT", "/appmesh/apps/IT_AU_nonexistent", {}),
    ("DELETE", "/appmesh/apps/IT_AU_nonexistent", None),
    ("GET", "/appmesh/config", None),
)


def _bearer():
    token = os.environ.get(config.ACCESS_TOKEN_ENV)
    if not token:
        raise RuntimeError("{} must contain a Dex access token".format(config.ACCESS_TOKEN_ENV))
    return token


def _request(method, path, bearer=None, headers=None, **kwargs):
    """One REST request against the daemon with the shared SSL resolution."""
    merged = dict(headers or {})
    if bearer is not None:
        merged["Authorization"] = "Bearer " + bearer
        merged.setdefault("X-Nonce", uuid.uuid4().hex)
    return requests.request(
        method, BASE_URL + path, verify=SSL_VERIFY, timeout=REQUEST_TIMEOUT, headers=merged, **kwargs
    )


def _jwt_payload_claims(token):
    """Decode the payload segment of a JWT without verifying it (test helper)."""
    segment = token.split(".")[1]
    segment += "=" * (-len(segment) % 4)
    return json.loads(base64.urlsafe_b64decode(segment.encode("ascii")))


def _issue_api_key(bearer):
    """POST /appmesh/security/apikeys; returns the one-time secret response."""
    response = _request("POST", "/appmesh/security/apikeys", bearer=bearer)
    assert response.status_code == 200, response.text
    return response.json()


def _delete_api_key_quietly(key_id, bearer):
    _request("DELETE", "/appmesh/security/apikeys/" + key_id, bearer=bearer)


class AuthSurfaceTestBase(unittest.TestCase):
    def setUp(self):
        self.bearer = _bearer()

    def assertBearerChallenge(self, response, where):
        self.assertEqual(401, response.status_code, where + " -> " + response.text[:120])
        self.assertEqual(
            'Bearer realm="appmesh", error="invalid_token"',
            response.headers.get("WWW-Authenticate"),
            "challenge header on " + where,
        )
        body = response.json()
        self.assertIsInstance(body.get("message"), str, "message body on " + where)
        self.assertTrue(body["message"], "non-empty message on " + where)


class TestProtectedRoutesAnonymous(AuthSurfaceTestBase):
    """No Authorization header: every protected route answers 401, never 404/403."""

    def test_anonymous_requests_are_uniform_401(self):
        for method, path, body in _PROTECTED_REQUESTS:
            response = _request(method, path, json=body)
            self.assertBearerChallenge(response, "{} {}".format(method, path))


class TestMalformedAuthorization(AuthSurfaceTestBase):
    """Bad credentials stay 401 with the same challenge face as a missing one."""

    def _rejected(self, header_value):
        response = _request("GET", "/appmesh/apps", headers={"Authorization": header_value})
        self.assertBearerChallenge(response, "Authorization: " + header_value[:24])

    def test_basic_scheme_rejected(self):
        self._rejected("Basic dXNlcjpwYXNz")

    def test_bearer_without_credential_rejected(self):
        self._rejected("Bearer")

    def test_bearer_garbage_rejected(self):
        self._rejected("Bearer not-a-token-IT_AU_garbage")

    def test_jwt_shaped_garbage_rejected(self):
        # Three segments but no parseable claims: the decoder rejects before any
        # claim check, so the face matches plain garbage.
        self._rejected("Bearer eyJhbGciOiJSUzI1NiJ9.e30.c2ln")

    def test_well_formed_jwt_with_unknown_kid_rejected(self):
        # Every claim the verifier checks is present, but the kid is unknown:
        # the negative key cache rejects before signature work.
        def b64(segment):
            return base64.urlsafe_b64encode(json.dumps(segment).encode("utf-8")).rstrip(b"=").decode("ascii")

        header = b64({"alg": "RS256", "typ": "JWT", "kid": "IT_AU_unknown_kid_000000"})
        claims = _jwt_payload_claims(self.bearer)
        payload = b64({"iss": claims["iss"], "sub": "IT_AU_forged", "aud": claims["aud"],
                       "exp": claims["exp"] + 3600, "iat": claims["iat"]})
        self._rejected("Bearer {}.{}.ZmFrZVNpZ25hdHVyZQ".format(header, payload))


class TestPublicDiscoveryContract(AuthSurfaceTestBase):
    """Anonymous discovery documents: the field contract of the auth face."""

    def setUp(self):
        super().setUp()
        self.auth_config = _request("GET", "/appmesh/auth/config").json()

    def test_auth_config_anonymous_contract(self):
        issuer = self.auth_config["issuer"]
        self.assertTrue(issuer.startswith(("http://", "https://")), issuer)
        self.assertFalse(issuer.endswith("/"), "issuer is normalized without a trailing slash")
        for field in ("resource", "audience", "public_client_id", "browser_entry"):
            self.assertTrue(self.auth_config.get(field), field)
        self.assertIsInstance(self.auth_config["refresh_token"], bool)
        enrollment = self.auth_config["first_admin_enrollment"]
        self.assertIsInstance(enrollment, dict)
        self.assertIsInstance(enrollment.get("available"), bool)
        flows = self.auth_config["flows"]
        self.assertIn("authorization_code_pkce", flows)
        self.assertIn("device_code", flows)
        self.assertIn("audience:server:client_id:" + self.auth_config["audience"], self.auth_config["scopes"])

    def test_accepted_token_claims_follow_advertised_issuer(self):
        # Discovery dials the listener the issuer names (env ISSUER without
        # ACCESS_URL moves discovery with it): bearers verify against the advertised issuer.
        claims = _jwt_payload_claims(self.bearer)
        self.assertEqual(self.auth_config["issuer"], claims["iss"])
        self.assertIn(self.auth_config["audience"], claims["aud"])
        response = _request("GET", "/appmesh/principals/self", bearer=self.bearer)
        self.assertEqual(200, response.status_code, response.text[:120])

    def test_protected_resource_metadata_contract(self):
        response = _request("GET", "/.well-known/oauth-protected-resource")
        self.assertEqual(200, response.status_code, response.text[:120])
        metadata = response.json()
        self.assertEqual(self.auth_config["resource"], metadata["resource"])
        self.assertEqual([self.auth_config["issuer"]], metadata["authorization_servers"])
        self.assertEqual(self.auth_config["scopes"], metadata["scopes_supported"])
        self.assertEqual(["header"], metadata["bearer_methods_supported"])


class TestReplicationPolicyIsolation(AuthSurfaceTestBase):
    """GET /appmesh/auth/replication/policy only ever answers a replication token.

    Without a configured token source the route answers as unknown (404, the
    deployment-independent face); with one, a non-replication credential is a
    plain 401 - an admin bearer never pulls the policy snapshot.
    """

    def _pull_status(self, bearer=None):
        return _request("GET", "/appmesh/auth/replication/policy", bearer=bearer)

    def _assertNeverServesAdminBearer(self, response, where):
        self.assertIn(response.status_code, (401, 404), where + " -> " + response.text[:120])
        self.assertNotEqual(403, response.status_code, where)
        self.assertNotEqual(200, response.status_code, where)
        self.assertNotIn("roles", response.text, "policy snapshot leaked on " + where)
        if response.status_code == 404:
            self.assertEqual({"message": "Path not found"}, response.json(), where)
        else:
            self.assertEqual({"message": "invalid replication token"}, response.json(), where)

    def test_admin_bearer_cannot_pull_policy(self):
        self._assertNeverServesAdminBearer(self._pull_status(bearer=self.bearer), "admin bearer pull")

    def test_anonymous_pull_rejected_the_same_way(self):
        # The token check runs before the Authorization header matters: both
        # faces agree, so the endpoint's state is legible to the operator.
        anonymous = self._pull_status()
        with_bearer = self._pull_status(bearer=self.bearer)
        self.assertEqual(anonymous.status_code, with_bearer.status_code)
        self._assertNeverServesAdminBearer(anonymous, "anonymous pull")


class TestApiKeyLifecycle(AuthSurfaceTestBase):
    """Request-signing key lifecycle over the plural /appmesh/security/apikeys routes.

    The secret is returned exactly once; a signed request is accepted while the
    key exists and rejected once it is revoked - the rejection is a hardening
    401 under ``REST.RequestSignature: enforce``, so this test flips the mode
    for a sub-second window and restores the original value signed (an
    unsigned restore could not pass its own enforce mode).
    """

    def _signed(self, key, method, path, body=b""):
        headers = signed_headers(key["key_id"], key["secret"], method, path, body=body)
        headers["Authorization"] = "Bearer " + self.bearer
        return headers

    def _config_request(self, bearer=None, headers=None):
        return _request("GET", "/appmesh/config", bearer=bearer, headers=headers)

    def test_anonymous_issue_rejected(self):
        response = _request("POST", "/appmesh/security/apikeys")
        self.assertBearerChallenge(response, "POST apikeys")

    def test_delete_unknown_api_key_is_404(self):
        response = _request("DELETE", "/appmesh/security/apikeys/IT_AU_missing_key", bearer=self.bearer)
        self.assertEqual(404, response.status_code, response.text[:120])

    def test_signed_request_without_bearer_never_authenticates(self):
        key = _issue_api_key(self.bearer)
        try:
            headers = signed_headers(key["key_id"], key["secret"], "GET", "/appmesh/principals/self")
            response = _request("GET", "/appmesh/principals/self", headers=headers)
            self.assertEqual(401, response.status_code, response.text[:120])
        finally:
            _delete_api_key_quietly(key["key_id"], self.bearer)

    def test_lifecycle_issue_use_revoke(self):
        mode_response = self._config_request(bearer=self.bearer)
        self.assertEqual(200, mode_response.status_code, mode_response.text[:120])
        original_mode = mode_response.json()["REST"]["RequestSignature"]
        if original_mode == "enforce":
            self.skipTest("daemon already enforces request signatures; a key could not be issued unsigned")

        principal_id = _request("GET", "/appmesh/principals/self", bearer=self.bearer).json()["principal_id"]
        key_a = _issue_api_key(self.bearer)
        key_b = _issue_api_key(self.bearer)
        try:
            self.assertTrue(key_a["key_id"].startswith("ak-"), key_a["key_id"])
            self.assertEqual(principal_id, key_a["principal"])
            self.assertTrue(key_a["secret"])
            self.assertIsInstance(key_a["created_at"], int)
            listing = _request("GET", "/appmesh/security/apikeys", bearer=self.bearer).json()
            ids = {item["key_id"] for item in listing}
            self.assertIn(key_a["key_id"], ids)
            self.assertNotIn("secret", listing[0], "listing must never carry the secret")
            all_view = _request("GET", "/appmesh/security/apikeys?all=1", bearer=self.bearer)
            self.assertEqual(200, all_view.status_code, all_view.text[:120])

            # Signed use while the key exists: the daemon accepts the request.
            response = _request("GET", "/appmesh/principals/self", headers=self._signed(key_a, "GET", "/appmesh/principals/self"))
            self.assertEqual(200, response.status_code, response.text[:120])

            revoked = _request("DELETE", "/appmesh/security/apikeys/" + key_b["key_id"], bearer=self.bearer)
            self.assertEqual(204, revoked.status_code)
            listing = _request("GET", "/appmesh/security/apikeys", bearer=self.bearer).json()
            self.assertNotIn(key_b["key_id"], {item["key_id"] for item in listing})

            # Enforcement window: revoke rejection is only observable under
            # REST.RequestSignature=enforce; the window stays a few round trips.
            enforce_body = json.dumps({"REST": {"RequestSignature": "enforce"}}).encode("utf-8")
            restore_body = json.dumps({"REST": {"RequestSignature": original_mode}}).encode("utf-8")
            flipped = _request("PUT", "/appmesh/config",
                               headers=self._signed(key_a, "PUT", "/appmesh/config", enforce_body), data=enforce_body)
            self.assertEqual(200, flipped.status_code, flipped.text[:120])
            try:
                unsigned = _request("GET", "/appmesh/principals/self", bearer=self.bearer)
                self.assertEqual(401, unsigned.status_code, "unsigned authenticated request under enforce")
                self.assertIn("request signature required", unsigned.json()["message"])
                valid = _request("GET", "/appmesh/principals/self",
                                 headers=self._signed(key_a, "GET", "/appmesh/principals/self"))
                self.assertEqual(200, valid.status_code, valid.text[:120])
                dead = _request("GET", "/appmesh/principals/self",
                                headers=self._signed(key_b, "GET", "/appmesh/principals/self"))
                self.assertEqual(401, dead.status_code, dead.text[:120])
                self.assertIn("unknown request signing key", dead.json()["message"])
            finally:
                restored = _request("PUT", "/appmesh/config",
                                    headers=self._signed(key_a, "PUT", "/appmesh/config", restore_body),
                                    data=restore_body)
                self.assertEqual(200, restored.status_code, restored.text[:120])
            back = self._config_request(bearer=self.bearer)
            self.assertEqual(200, back.status_code, "restore lifted enforcement (unsigned request works)")
            self.assertEqual(original_mode, back.json()["REST"]["RequestSignature"])
        finally:
            _delete_api_key_quietly(key_a["key_id"], self.bearer)
            _delete_api_key_quietly(key_b["key_id"], self.bearer)


class TestBearerValidityContrast(AuthSurfaceTestBase):
    """Same route, same instant: a garbage token is 401 and the real one 200.

    This pins the auth-failure semantics of the error face - the 401s above are
    token validation failures on live routes, not missing routes.
    """

    def test_garbage_401_valid_200_same_route(self):
        garbage = _request("GET", "/appmesh/principals/self", bearer="IT_AU_invalid_credential")
        self.assertBearerChallenge(garbage, "garbage bearer on principals/self")
        valid = _request("GET", "/appmesh/principals/self", bearer=self.bearer)
        self.assertEqual(200, valid.status_code, valid.text[:120])
        self.assertTrue(valid.json().get("principal_id"), valid.text[:120])


class TestPackagedGuestPrincipal(AuthSurfaceTestBase):
    """The packaged guest identity is seeded once per deployment, bound to the
    configured issuer (925680f9): the principals list shows exactly one
    guest@appmesh.local, and with an issuer other than the packaged default it
    never shows the factory-default-issuer binding the old authorization
    template shipped (that one can never authenticate).
    """

    # Issuer the packaged authorization template historically hardcoded for the
    # guest binding (src/apps/identity/appmesh-auth.sh DEX_FACTORY_DEFAULT_ISSUER).
    FACTORY_DEFAULT_ISSUER = "http://127.0.0.1:6065/auth"
    GUEST_EMAIL = "guest@appmesh.local"

    def _principal_id(self, issuer, subject):
        digest = hashlib.sha256(issuer.encode("utf-8") + b"\x00" + subject.encode("utf-8")).hexdigest()
        return "oidc:" + digest

    def test_exactly_one_guest_bound_to_configured_issuer(self):
        issuer = _request("GET", "/appmesh/auth/config").json()["issuer"]
        principals = _request("GET", "/appmesh/principals", bearer=self.bearer).json()
        guests = {pid: entry for pid, entry in principals.items() if entry.get("email") == self.GUEST_EMAIL}
        self.assertEqual(1, len(guests), "expected exactly one guest principal, got: {}".format(
            {pid: entry.get("issuer") for pid, entry in guests.items()}))
        principal_id, entry = next(iter(guests.items()))
        self.assertEqual(issuer, entry["issuer"], "guest binding must follow the daemon's configured issuer")
        self.assertEqual("user", entry["kind"])
        self.assertEqual("guest", entry.get("display_name"))
        self.assertEqual("active", entry["status"])
        self.assertIn("appmesh-viewer", entry["roles"], entry)
        # The stable id derives from the configured issuer + packaged subject.
        self.assertEqual(principal_id, entry["principal_id"])
        self.assertEqual(self._principal_id(issuer, entry["subject"]), principal_id)
        # A factory-default-issuer binding is retired only when it differs from
        # the configured issuer; with the packaged default configured (CI) it is
        # the active binding. Mirrors the guard in appmesh-auth.sh.
        if issuer != self.FACTORY_DEFAULT_ISSUER:
            retired = self._principal_id(self.FACTORY_DEFAULT_ISSUER, entry["subject"])
            self.assertNotIn(retired, principals, "factory-default-issuer guest binding must be retired")


if __name__ == "__main__":
    unittest.main()
