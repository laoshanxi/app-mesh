"""Access-token provider contracts and implementations for App Mesh SDK clients.

Providers own token acquisition and refresh.  Engine clients consume only the
resulting access token and never receive passwords, refresh tokens, or OAuth
authorization responses.

This module is the single token-management abstraction of the SDK:

- :class:`TokenProvider` — the provider contract every Engine client consumes.
- :class:`StaticAccessTokenProvider` — a caller-supplied, non-refreshing token.
- :class:`OAuthClient` — standards-based OAuth 2.0 / OpenID Connect flows
  (authorization code with PKCE, device authorization, refresh-token grant,
  revocation).
- :class:`ClientCredentialsProvider` — the client_credentials grant for
  machine identities.

Identity authentication happens directly at the authentication service. App Mesh receives
only the access token as an RFC 6750 bearer token. It never receives client secrets,
passwords, MFA challenges, or directory-management requests.
"""

from abc import ABCMeta, abstractmethod
import base64
import hashlib
import ipaddress
import os
import secrets
import threading
import time
from threading import RLock
from typing import TYPE_CHECKING, Any, Callable, Dict, Iterable, Optional, Tuple, Union
from urllib import parse

import requests

from .exceptions import AppMeshAuthError, AppMeshRequestError

if TYPE_CHECKING:
    from .client_http import AppMeshClient

# Refresh margin: renew once 10% of the access TTL has burned, floored at
# MIN_REFRESH_MARGIN_SECONDS — mirrors MIN_REFRESH_MARGIN_* in the sibling SDKs.
MIN_REFRESH_MARGIN_SECONDS = 30.0
_REFRESH_MARGIN_LIFETIME_RATIO = 0.1


class TokenProvider(metaclass=ABCMeta):
    """Provide a usable access token to an App Mesh Engine client.

    ``get_access_token`` may refresh proactively when the current token is near
    expiry.  ``refresh_access_token`` is called at most once after the Engine
    rejects a provider-managed token with HTTP 401.  Implementations should use
    ``rejected_token`` to avoid duplicate refreshes when requests race.

    Providers keep refresh credentials private; only an access token crosses
    this boundary into the Engine client.
    """

    @abstractmethod
    def get_access_token(self) -> Optional[str]:
        """Return a current access token, refreshing before expiry when possible."""

    @property
    def can_refresh(self) -> bool:
        """Whether this provider can replace a rejected or expiring token."""
        return False

    def refresh_access_token(self, rejected_token: Optional[str] = None) -> Optional[str]:
        """Replace a rejected token and return the new access token."""
        del rejected_token
        return self.get_access_token()

    def clear(self) -> None:
        """Forget provider-owned in-memory token state, if any."""


class StaticAccessTokenProvider(TokenProvider):
    """In-memory provider for a caller-supplied access token."""

    def __init__(self, token: str):
        self._lock = RLock()
        self._token = self._validate(token)

    @staticmethod
    def _validate(token: str) -> str:
        if not isinstance(token, str) or not token.strip():
            raise ValueError("bearer token must be a non-empty string")
        return token.strip()

    def get_access_token(self) -> Optional[str]:
        with self._lock:
            return self._token

    def clear(self) -> None:
        with self._lock:
            self._token = None


class OAuthError(AppMeshAuthError):
    """The authentication service rejected a request or returned an invalid response."""


class OAuthClient(TokenProvider):
    """Acquire tokens and attach their access token to an :class:`AppMeshClient`.

    The implementation supports OAuth authorization code with PKCE (RFC 7636), device
    authorization (RFC 8628), refresh tokens, and token revocation (RFC 7009).
    """

    _DEVICE_GRANT = "urn:ietf:params:oauth:grant-type:device_code"
    _DEFAULT_SCOPES = ("openid", "profile", "email", "groups", "offline_access")
    _AUTHORIZATION_REQUEST_LIFETIME = 600

    def __init__(
        self,
        appmesh_client: "AppMeshClient",
        issuer: str,
        access_url: Optional[str] = None,
        client_id: Optional[str] = None,
        audience: Optional[str] = None,
        scopes: Optional[Iterable[str]] = None,
        ssl_verify: Union[bool, str] = True,
        timeout: Optional[Tuple[float, float]] = None,
        allow_plain_http: bool = False,
        refresh_token: bool = True,
    ):
        if not client_id:
            raise ValueError("client_id is required")
        if not access_url:
            raise ValueError("access_url is required")

        selected_scopes = self._DEFAULT_SCOPES if scopes is None else scopes
        self._bootstrap(
            appmesh_client=appmesh_client,
            client_id=client_id,
            ssl_verify=ssl_verify,
            timeout=timeout,
            issuer=self._normalize_base_url(issuer, "issuer", allow_plain_http),
            access_url=self._normalize_base_url(access_url, "access_url", allow_plain_http),
            audience=audience,
            scopes=selected_scopes.split() if isinstance(selected_scopes, str) else selected_scopes,
            refresh_token=refresh_token,
        )
        self.metadata = self._discover()

    def _bootstrap(
        self,
        appmesh_client: Optional["AppMeshClient"],
        client_id: str,
        ssl_verify: Union[bool, str],
        timeout: Optional[Tuple[float, float]],
        issuer: Optional[str] = None,
        access_url: Optional[str] = None,
        audience: Optional[str] = None,
        scopes: Iterable[str] = (),
        refresh_token: bool = True,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> None:
        self.appmesh_client = appmesh_client
        self.issuer = issuer
        self.access_url = access_url
        self.client_id = client_id
        self.audience = audience
        self.scopes = tuple(scopes)
        # When the Engine advertises refresh_token=false, do not request the
        # offline_access scope so the service issues no refresh token.
        self.refresh_token = bool(refresh_token)
        # The authentication service and Engine are independent TLS peers.
        # Do not inherit the Engine CA. The caller selects trust roots here.
        self.ssl_verify = self._validate_ssl_verify(ssl_verify)
        if timeout is not None:
            self.timeout = timeout
        elif appmesh_client is not None:
            self.timeout = appmesh_client.request_timeout
        else:
            self.timeout = None
        self._lock = threading.RLock()
        self.session = requests.Session()
        self.metadata: Dict[str, Any] = metadata or {}
        self._token_endpoint_override: Optional[str] = None
        self._tokens: Dict[str, Any] = {}
        self._refresh_at: Optional[float] = None
        self._grant_kind: Optional[str] = None
        self._pending_authorizations: Dict[str, Dict[str, Any]] = {}

    @classmethod
    def from_appmesh(
        cls,
        appmesh_client: "AppMeshClient",
        access_url: Optional[str] = None,
        client_id: Optional[str] = None,
        scopes: Optional[Iterable[str]] = None,
        ssl_verify: Union[bool, str] = True,
        allow_plain_http: bool = False,
    ) -> "OAuthClient":
        """Construct from App Mesh's public ``/appmesh/auth/config`` response.

        ``appmesh_client.base_url`` selects the Engine host. ``access_url`` selects
        how this process reaches the authentication service. The canonical issuer
        comes from the Engine and must match discovery and token claims.
        """
        config = appmesh_client.get_auth_config()
        return cls(
            appmesh_client=appmesh_client,
            issuer=config["issuer"],
            client_id=client_id or config["public_client_id"],
            access_url=access_url or config["issuer"],
            audience=config.get("audience"),
            scopes=scopes or config.get("scopes"),
            ssl_verify=ssl_verify,
            allow_plain_http=allow_plain_http,
            refresh_token=config.get("refresh_token", True),
        )

    @classmethod
    def from_token_set(
        cls,
        token_url: str,
        client_id: str = "appmesh-cli",
        access_token: Optional[str] = None,
        refresh_token: Optional[str] = None,
        expires_in: Optional[float] = None,
        appmesh_client: Optional["AppMeshClient"] = None,
        ssl_verify: Union[bool, str] = True,
        timeout: Optional[Tuple[float, float]] = None,
        allow_plain_http: bool = False,
    ) -> "OAuthClient":
        """Construct a refresh-only provider from a caller-supplied token pair.

        The token endpoint is explicit, so no issuer discovery is performed. The
        endpoint must use HTTPS, or plain HTTP only on a loopback host. The provider
        refreshes the access token proactively before expiry (when ``expires_in`` is
        known) and on demand via :meth:`refresh_access_token` after an Engine 401.
        When the token response carries a new refresh token it replaces the stored
        one; otherwise the previous refresh token stays valid and is kept.
        """
        endpoint = cls._normalize_base_url(token_url, "token_url", allow_plain_http)
        if not client_id:
            raise ValueError("client_id is required")
        if not isinstance(access_token, str) or not access_token:
            raise ValueError("access_token is required")
        if not isinstance(refresh_token, str) or not refresh_token:
            raise ValueError("refresh_token is required")

        instance = cls.__new__(cls)
        instance._bootstrap(
            appmesh_client=appmesh_client,
            client_id=client_id,
            ssl_verify=ssl_verify,
            timeout=timeout,
            metadata={"token_endpoint": endpoint},
        )
        instance._token_endpoint_override = endpoint
        tokens: Dict[str, Any] = {
            "access_token": access_token,
            "token_type": "Bearer",
            "refresh_token": refresh_token,
        }
        if expires_in is not None:
            tokens["expires_in"] = expires_in
        instance._install(tokens, grant_kind="refresh_token")
        return instance

    @property
    def tokens(self) -> Dict[str, Any]:
        """Return a copy of the in-memory token response."""
        with self._lock:
            return dict(self._tokens)

    @staticmethod
    def _env_allows_plain_http() -> bool:
        """The ``APPMESH_AUTH_ALLOW_HTTP`` opt-in for a plain-HTTP authentication
        service on a trusted network, with the same semantics as the Rust CLI:
        any value except empty/``0``/``false``/``no`` enables it; unset stays
        fail-closed."""
        value = os.environ.get("APPMESH_AUTH_ALLOW_HTTP")
        return value is not None and value.strip().lower() not in ("", "0", "false", "no")

    @staticmethod
    def _normalize_base_url(value: str, name: str, allow_plain_http: bool = False) -> str:
        """Validate and normalize an absolute HTTP(S) service base URL."""
        if not isinstance(value, str) or not value.strip():
            raise ValueError(name + " is required")
        candidate = value.strip().rstrip("/")
        parsed = parse.urlsplit(candidate)
        try:
            port = parsed.port
        except ValueError as exc:
            raise ValueError(name + " has an invalid port") from exc
        if (
            parsed.scheme not in ("http", "https")
            or not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
            or parsed.query
            or parsed.fragment
            or port is not None and not 0 < port < 65536
        ):
            raise ValueError(name + " must be an absolute HTTP(S) URL without credentials, query, or fragment")
        if (
            parsed.scheme == "http"
            and not allow_plain_http
            and not OAuthClient._env_allows_plain_http()
            and not OAuthClient._is_loopback_host(parsed.hostname)
        ):
            raise ValueError(
                name
                + " must use HTTPS unless it targets loopback; set allow_plain_http=True or APPMESH_AUTH_ALLOW_HTTP=1 "
                    "to allow plain HTTP on a trusted network"
            )
        return candidate

    @staticmethod
    def _is_loopback_host(host: str) -> bool:
        if host.lower() == "localhost":
            return True
        try:
            return ipaddress.ip_address(host).is_loopback
        except ValueError:
            return False

    @staticmethod
    def _validate_ssl_verify(value: Union[bool, str]) -> Union[bool, str]:
        if isinstance(value, bool):
            return value
        if isinstance(value, str) and value and os.path.exists(value):
            return value
        raise ValueError("ssl_verify must be true, false, or an existing CA path")

    def _discover(self) -> Dict[str, Any]:
        url = self.access_url + "/.well-known/openid-configuration"
        try:
            response = self.session.get(url, verify=self.ssl_verify, timeout=self.timeout)
            response.raise_for_status()
            metadata = response.json()
        except (requests.RequestException, ValueError) as exc:
            raise AppMeshRequestError("Authentication service discovery failed") from exc

        discovered_issuer = metadata.get("issuer")
        if discovered_issuer != self.issuer:
            raise OAuthError("The discovered issuer does not match the configured issuer")
        for endpoint in ("authorization_endpoint", "token_endpoint"):
            if not metadata.get(endpoint):
                raise OAuthError("Discovery metadata is missing " + endpoint)
            self._access_endpoint(metadata[endpoint])
        return metadata

    def _access_endpoint(self, published_url: str) -> str:
        """Map a canonical endpoint to the selected network address."""
        if not isinstance(published_url, str) or not published_url:
            raise OAuthError("Discovery metadata published an invalid endpoint")
        published = parse.urlsplit(published_url)
        issuer = parse.urlsplit(self.issuer)
        try:
            published_port = published.port
        except ValueError as exc:
            raise OAuthError("Discovery metadata published an endpoint with an invalid port") from exc
        if (
            published.scheme not in ("http", "https")
            or not published.hostname
            or published.username is not None
            or published.password is not None
            or published.fragment
            or published_port is not None and not 0 < published_port < 65536
            or (published.scheme, published.netloc) != (issuer.scheme, issuer.netloc)
        ):
            raise OAuthError("Discovery metadata published an endpoint outside the configured issuer")
        issuer_path = issuer.path.rstrip("/")
        if issuer_path and published.path != issuer_path and not published.path.startswith(issuer_path + "/"):
            raise OAuthError("The discovered endpoint is outside the configured issuer path")
        suffix = published.path[len(issuer_path):]
        target = self.access_url + suffix
        if published.query:
            target += "?" + published.query
        return target

    def _scope(
        self,
        scopes: Optional[Iterable[str]] = None,
        include_audience: bool = True,
        require_openid: bool = True,
    ) -> str:
        selected = self.scopes if scopes is None else scopes
        requested = selected.split() if isinstance(selected, str) else list(selected)
        if not self.refresh_token:
            requested = [scope for scope in requested if scope != "offline_access"]
        if require_openid and "openid" not in requested:
            requested.insert(0, "openid")
        if include_audience and self.audience:
            audience_scope = "audience:server:client_id:" + self.audience
            if audience_scope not in requested:
                requested.append(audience_scope)
        return " ".join(dict.fromkeys(requested))

    @staticmethod
    def _oauth_error(response: requests.Response) -> OAuthError:
        try:
            payload = response.json()
        except ValueError:
            payload = {}
        code = payload.get("error") or "oauth_request_failed"
        description = payload.get("error_description")
        message = str(code) if not description else "{}: {}".format(code, description)
        return OAuthError(message, response.status_code)

    def _post_form(self, endpoint: str, form: Dict[str, Any], auth: Optional[Tuple[str, str]] = None) -> Dict[str, Any]:
        try:
            with self._lock:
                if self.session is None:
                    raise AppMeshRequestError("OAuth client is closed")
                response = self.session.post(
                    endpoint,
                    data=form,
                    auth=auth,
                    verify=self.ssl_verify,
                    timeout=self.timeout,
                )
        except requests.RequestException as exc:
            raise AppMeshRequestError("Token request failed") from exc
        if not response.ok:
            raise self._oauth_error(response)
        try:
            return response.json()
        except ValueError as exc:
            raise OAuthError("The authentication service returned a non-JSON token response", response.status_code) from exc

    def _install(
        self,
        tokens: Dict[str, Any],
        grant_kind: Optional[str] = None,
    ) -> Dict[str, Any]:
        access_token = tokens.get("access_token")
        if not isinstance(access_token, str) or not access_token:
            raise OAuthError("The token response did not include an access token")
        token_type = tokens.get("token_type", "Bearer")
        if not isinstance(token_type, str) or token_type.lower() != "bearer":
            raise OAuthError("The authentication service returned an unsupported access-token type")

        refresh_at = None
        if tokens.get("expires_in") is not None:
            try:
                lifetime = float(tokens["expires_in"])
            except (TypeError, ValueError) as exc:
                raise OAuthError("The authentication service returned an invalid access-token lifetime") from exc
            if lifetime <= 0:
                raise OAuthError("The authentication service returned an expired access token")
            margin = max(MIN_REFRESH_MARGIN_SECONDS, lifetime * _REFRESH_MARGIN_LIFETIME_RATIO)
            refresh_at = time.monotonic() + lifetime - margin

        with self._lock:
            self._tokens = dict(tokens)
            self._refresh_at = refresh_at
            if grant_kind is not None:
                self._grant_kind = grant_kind
            if self.appmesh_client is not None:
                self.appmesh_client.set_token_provider(self)
            return dict(self._tokens)

    @property
    def can_refresh(self) -> bool:
        """Return whether the provider can replace the current access token."""
        with self._lock:
            return bool(self._tokens.get("refresh_token"))

    def get_access_token(self) -> Optional[str]:
        """Return an access token and refresh it shortly before expiry."""
        with self._lock:
            token = self._tokens.get("access_token")
            if token and self._refresh_at is not None and time.monotonic() >= self._refresh_at and self.can_refresh:
                return self._renew_locked()
            return token if isinstance(token, str) else None

    def refresh_access_token(self, rejected_token: Optional[str] = None) -> Optional[str]:
        """Refresh a token rejected by Engine, coalescing concurrent refreshes."""
        with self._lock:
            current = self._tokens.get("access_token")
            if rejected_token and current and current != rejected_token:
                return current
            return self._renew_locked()

    def _renew_locked(self) -> str:
        if self._tokens.get("refresh_token"):
            tokens = self._refresh_with_token_locked()
        else:
            raise OAuthError("No credential is available to refresh the access token")
        return tokens["access_token"]

    @staticmethod
    def _pkce_pair() -> Tuple[str, str]:
        verifier = secrets.token_urlsafe(64)
        digest = hashlib.sha256(verifier.encode("ascii")).digest()
        challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
        return verifier, challenge

    def authorization_request(
        self,
        redirect_uri: str,
        scopes: Optional[Iterable[str]] = None,
        state: Optional[str] = None,
        nonce: Optional[str] = None,
    ) -> Dict[str, str]:
        """Create a browser authorization request using PKCE S256.

        The request is retained in memory so :meth:`complete_authorization_callback`
        can validate the callback state before exchanging the code. This helper consumes
        access tokens for Engine API calls; it does not treat ID-token claims as an
        authenticated identity. Callers that explicitly supply ``nonce`` must also pass
        a standards-compliant ID-token validator when completing the callback.
        """
        verifier, challenge = self._pkce_pair()
        state = state or secrets.token_urlsafe(32)
        if not isinstance(state, str) or not state:
            raise ValueError("state must be a non-empty string")
        if nonce is not None and (not isinstance(nonce, str) or not nonce):
            raise ValueError("nonce must be a non-empty string when supplied")
        query = {
            "response_type": "code",
            "client_id": self.client_id,
            "redirect_uri": redirect_uri,
            "scope": self._scope(scopes),
            "state": state,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        }
        if nonce is not None:
            query["nonce"] = nonce

        now = time.monotonic()
        with self._lock:
            self._pending_authorizations = {
                key: value
                for key, value in self._pending_authorizations.items()
                if now - value["created_at"] <= self._AUTHORIZATION_REQUEST_LIFETIME
            }
            if state in self._pending_authorizations:
                raise OAuthError("An authorization request already uses this state")
            self._pending_authorizations[state] = {
                "redirect_uri": redirect_uri,
                "code_verifier": verifier,
                "nonce": nonce,
                "created_at": now,
            }

        authorization_endpoint = self.metadata["authorization_endpoint"]
        # Validate metadata, but preserve the canonical public URL for the browser.
        self._access_endpoint(authorization_endpoint)
        separator = "&" if parse.urlsplit(authorization_endpoint).query else "?"
        return {
            "authorization_url": authorization_endpoint + separator + parse.urlencode(query),
            "code_verifier": verifier,
            "state": state,
            "nonce": nonce or "",
        }

    def complete_authorization_callback(
        self,
        callback_url: str,
        id_token_validator: Optional[Callable[[str, str, Dict[str, Any]], None]] = None,
    ) -> Dict[str, Any]:
        """Validate a browser callback and install its access token.

        ``id_token_validator`` is required only when the authorization request explicitly
        included a nonce. It must cryptographically validate the ID token according to
        OIDC (signature, issuer, audience, expiry) and compare its nonce with the supplied
        expected value. The SDK itself never consumes ID-token identity claims.
        """
        if not isinstance(callback_url, str) or not callback_url:
            raise ValueError("callback_url is required")
        callback = parse.urlsplit(callback_url)
        parameters = parse.parse_qs(callback.query, keep_blank_values=True)
        states = parameters.get("state", [])
        if len(states) != 1 or not states[0]:
            raise OAuthError("Authorization callback is missing a single valid state")
        state = states[0]

        with self._lock:
            pending = self._pending_authorizations.pop(state, None)
        if pending is None:
            raise OAuthError("Authorization callback state is invalid or already consumed")
        if time.monotonic() - pending["created_at"] > self._AUTHORIZATION_REQUEST_LIFETIME:
            raise OAuthError("Authorization callback state has expired")

        expected_redirect = parse.urlsplit(pending["redirect_uri"])
        if (callback.scheme, callback.netloc, callback.path) != (
            expected_redirect.scheme,
            expected_redirect.netloc,
            expected_redirect.path,
        ):
            raise OAuthError("Authorization callback does not match the registered redirect URI")

        errors = parameters.get("error", [])
        if errors:
            description = parameters.get("error_description", [""])[0]
            message = errors[0] if not description else "{}: {}".format(errors[0], description)
            raise OAuthError(message)
        codes = parameters.get("code", [])
        if len(codes) != 1 or not codes[0]:
            raise OAuthError("Authorization callback is missing a single code")

        expected_nonce = pending["nonce"]
        if expected_nonce is not None and id_token_validator is None:
            raise OAuthError("An OIDC ID-token validator is required for a nonce-bearing request")

        tokens = self._exchange_authorization_code(
            code=codes[0],
            redirect_uri=pending["redirect_uri"],
            code_verifier=pending["code_verifier"],
        )
        if expected_nonce is not None:
            id_token = tokens.get("id_token")
            if not isinstance(id_token, str) or not id_token:
                raise OAuthError("The token response did not include the nonce-bound ID token")
            id_token_validator(id_token, expected_nonce, dict(self.metadata))
        return self._install(tokens, grant_kind="authorization_code")

    def _token_request_endpoint(self) -> str:
        """Resolve the token endpoint, explicit or discovered."""
        if self._token_endpoint_override is not None:
            return self._token_endpoint_override
        return self._access_endpoint(self.metadata["token_endpoint"])

    def _exchange_authorization_code(self, code: str, redirect_uri: str, code_verifier: str) -> Dict[str, Any]:
        return self._post_form(
            self._token_request_endpoint(),
            {
                "grant_type": "authorization_code",
                "client_id": self.client_id,
                "code": code,
                "redirect_uri": redirect_uri,
                "code_verifier": code_verifier,
            },
        )

    def exchange_authorization_code(self, code: str, redirect_uri: str, code_verifier: str) -> Dict[str, Any]:
        """Low-level code exchange after the caller has independently validated state.

        Prefer :meth:`complete_authorization_callback` for browser callbacks. Do not use
        this method to consume a nonce-bearing OIDC response without independently
        validating the ID token.
        """
        tokens = self._exchange_authorization_code(code, redirect_uri, code_verifier)
        return self._install(tokens, grant_kind="authorization_code")

    def device_authorization(self, scopes: Optional[Iterable[str]] = None) -> Dict[str, Any]:
        """Start RFC 8628 device authorization and return the user-facing prompt data."""
        endpoint = self.metadata.get("device_authorization_endpoint")
        if not endpoint:
            raise OAuthError("The authentication service does not advertise a device authorization endpoint")
        device = self._post_form(
            self._access_endpoint(endpoint),
            {"client_id": self.client_id, "scope": self._scope(scopes)},
        )
        for key in ("verification_uri", "verification_uri_complete"):
            if device.get(key):
                # Validate the URL, but preserve the canonical public front-channel URL.
                self._access_endpoint(device[key])
        return device

    def wait_for_device_authorization(
        self,
        device: Dict[str, Any],
        on_prompt: Optional[Callable[[Dict[str, Any]], None]] = None,
    ) -> Dict[str, Any]:
        """Poll until a device request is approved, denied, or expires."""
        if on_prompt:
            on_prompt(dict(device))
        interval = max(int(device.get("interval", 5)), 1)
        deadline = time.monotonic() + int(device.get("expires_in", 600))
        while time.monotonic() < deadline:
            time.sleep(min(interval, max(deadline - time.monotonic(), 0)))
            try:
                tokens = self._post_form(
                    self._token_request_endpoint(),
                    {
                        "grant_type": self._DEVICE_GRANT,
                        "client_id": self.client_id,
                        "device_code": device["device_code"],
                    },
                )
            except OAuthError as exc:
                error = str(exc).split(":", 1)[0]
                if error == "authorization_pending":
                    continue
                if error == "slow_down":
                    interval += 5
                    continue
                raise
            return self._install(tokens, grant_kind="device_code")
        raise OAuthError("Device authorization expired before approval")

    def refresh(self) -> Dict[str, Any]:
        """Refresh and atomically replace the App Mesh bearer access token."""
        with self._lock:
            return self._refresh_with_token_locked()

    def _refresh_with_token_locked(self) -> Dict[str, Any]:
        refresh_token = self._tokens.get("refresh_token")
        if not refresh_token:
            raise OAuthError("No refresh token is available")
        previous_refresh_token = refresh_token
        try:
            tokens = self._post_form(
                self._token_request_endpoint(),
                {
                    "grant_type": "refresh_token",
                    "client_id": self.client_id,
                    "refresh_token": refresh_token,
                },
            )
        except OAuthError as exc:
            # invalid_grant means the refresh token is dead; drop all token
            # state. Other errors are transient, so the state is kept.
            if str(exc).split(":", 1)[0] == "invalid_grant":
                self.clear()
            raise
        if not tokens.get("refresh_token"):
            tokens["refresh_token"] = previous_refresh_token
        return self._install(tokens, grant_kind=self._grant_kind)

    def revoke(self) -> bool:
        """Revoke held refresh and access tokens. Then clear local authentication state.

        Each token is revoked independently: a failure on one (network error or non-2xx) is
        recorded in the return value but does not prevent the other from being revoked.
        """
        success = True
        try:
            endpoint = self.metadata.get("revocation_endpoint")
            tokens = self.tokens
            if endpoint:
                for hint in ("refresh_token", "access_token"):
                    token = tokens.get(hint)
                    if not token:
                        continue
                    try:
                        response = self.session.post(
                            self._access_endpoint(endpoint),
                            data={"token": token, "token_type_hint": hint, "client_id": self.client_id},
                            verify=self.ssl_verify,
                            timeout=self.timeout,
                        )
                        success = response.ok and success
                    except (requests.RequestException, OAuthError, AttributeError):
                        success = False
            else:
                success = not tokens
        except (requests.RequestException, OAuthError, AttributeError):
            success = False
        finally:
            self.clear()
        return success

    def clear(self) -> None:
        """Forget local tokens without making a network request."""
        with self._lock:
            self._tokens = {}
            self._refresh_at = None
            self._grant_kind = None
            self._pending_authorizations = {}
            if self.appmesh_client is not None and self.appmesh_client.token_provider is self:
                self.appmesh_client.clear_bearer_token()

    def close(self) -> None:
        """Close local HTTP resources. Call :meth:`revoke` to revoke tokens."""
        with self._lock:
            if self.session:
                self.session.close()
                self.session = None
            if self.appmesh_client is not None and self.appmesh_client.token_provider is self:
                access_token = self._tokens.get("access_token")
                if access_token:
                    self.appmesh_client.set_bearer_token(access_token)
                else:
                    self.appmesh_client.clear_bearer_token()

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self.close()


class ClientCredentialsProvider(OAuthClient):
    """Acquire Engine access tokens with the OAuth client_credentials grant.

    Unattended machine identities (containers, host agents, integrations) use
    this provider with a confidential OAuth client: it mints a token on first
    use, re-mints shortly before expiry, and re-authenticates once after an
    Engine 401. The credential comes from ``credential_file`` (the launcher's
    ``client_id=`` / ``secret=`` file, re-read on every grant so rotation needs
    no restart) or from an explicit client id and secret.

    The token endpoint must use HTTPS, or plain HTTP only on a loopback host.
    """

    # Errors that mean the client credentials are dead, not the request.
    _DEAD_CREDENTIAL_ERRORS = ("invalid_client", "unauthorized_client")

    def __init__(
        self,
        token_url: str,
        client_id: Optional[str] = None,
        client_secret: Optional[str] = None,
        client_secret_file: Optional[str] = None,
        credential_file: Optional[str] = None,
        scope: str = "audience:server:client_id:appmesh-api",
        appmesh_client: Optional["AppMeshClient"] = None,
        ssl_verify: Union[bool, str] = True,
        timeout: Optional[Tuple[float, float]] = None,
    ):
        endpoint = self._normalize_base_url(token_url, "token_url")
        selected_client_id = client_id.strip() if isinstance(client_id, str) else ""
        if credential_file is not None:
            if selected_client_id or client_secret is not None or client_secret_file is not None:
                raise ValueError("credential_file cannot be combined with client_id or client_secret")
            if not isinstance(credential_file, str) or not credential_file.strip():
                raise ValueError("credential_file is required")
            try:
                selected_client_id, _ = self._read_credential_file(credential_file)
            except AppMeshRequestError as exc:
                raise ValueError(str(exc)) from exc
        else:
            if not selected_client_id:
                raise ValueError("client_id is required")
            if (client_secret is None) == (client_secret_file is None):
                raise ValueError("exactly one of client_secret and client_secret_file is required")
            if client_secret is not None and not client_secret:
                raise ValueError("client_secret must be a non-empty string")
            if client_secret_file is not None:
                try:
                    self._read_secret_file(client_secret_file)
                except AppMeshRequestError as exc:
                    raise ValueError(str(exc)) from exc

        self._bootstrap(
            appmesh_client=appmesh_client,
            client_id=selected_client_id,
            ssl_verify=ssl_verify,
            timeout=timeout,
            metadata={"token_endpoint": endpoint},
        )
        self._token_endpoint_override = endpoint
        self.scope = scope
        self._client_secret = client_secret
        self._client_secret_file = client_secret_file
        self._credential_file = credential_file
        self._grant_dead = False

    @staticmethod
    def _read_secret_file(path: str) -> str:
        try:
            with open(path, "r", encoding="utf-8") as handle:
                secret = handle.read().rstrip("\r\n")
        except OSError as exc:
            raise AppMeshRequestError(f"client secret file is not readable: {path}") from exc
        if not secret:
            raise AppMeshRequestError(f"client secret file is empty: {path}")
        return secret

    @staticmethod
    def _read_credential_file(path: str) -> Tuple[str, str]:
        try:
            with open(path, "r", encoding="utf-8") as handle:
                lines = handle.read().splitlines()
        except OSError as exc:
            raise AppMeshRequestError(f"credential file is not readable: {path}") from exc
        values: Dict[str, str] = {}
        for line in lines:
            if "=" in line:
                key, value = line.split("=", 1)
                values[key] = value
        client_id = values.get("client_id", "").strip()
        secret = values.get("secret", "").strip()
        if not client_id or not secret:
            raise AppMeshRequestError(f"credential file must contain client_id and secret: {path}")
        return client_id, secret

    @property
    def can_refresh(self) -> bool:
        """Whether the credentials can still mint a replacement token."""
        with self._lock:
            return not self._grant_dead

    def get_access_token(self) -> Optional[str]:
        """Return an access token, minting one on first use or near expiry."""
        with self._lock:
            token = self._tokens.get("access_token")
            if token and (self._refresh_at is None or time.monotonic() < self._refresh_at):
                return token
            if self._grant_dead:
                return token if isinstance(token, str) else None
            return self._renew_locked()

    def refresh_access_token(self, rejected_token: Optional[str] = None) -> Optional[str]:
        """Re-authenticate after an Engine 401, coalescing concurrent refreshes."""
        with self._lock:
            current = self._tokens.get("access_token")
            if rejected_token and current and current != rejected_token:
                return current
            return self._renew_locked()

    def _renew_locked(self) -> str:
        if self._grant_dead:
            raise OAuthError("The client_credentials grant is dead; create a new provider with valid credentials")
        if self._credential_file is not None:
            client_id, secret = self._read_credential_file(self._credential_file)
        else:
            client_id = self.client_id
            secret = self._client_secret
            if self._client_secret_file is not None:
                secret = self._read_secret_file(self._client_secret_file)
        try:
            tokens = self._post_form(
                self._token_endpoint_override,
                {
                    "grant_type": "client_credentials",
                    "scope": self.scope,
                },
                auth=(client_id, secret),
            )
        except OAuthError as exc:
            if str(exc).split(":", 1)[0] in self._DEAD_CREDENTIAL_ERRORS:
                self._grant_dead = True
                self.clear()
            raise
        return self._install(tokens, grant_kind="client_credentials")["access_token"]
