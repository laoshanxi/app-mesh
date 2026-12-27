# client_http.py
# pylint: disable=broad-exception-raised,line-too-long,broad-exception-caught,too-many-lines,import-outside-toplevel

"""App Mesh HTTP Client SDK for REST API interactions."""

# Standard library imports
import json
import logging
import os
import re
import sys
import uuid
import warnings
from contextlib import suppress
from datetime import datetime
from enum import Enum, unique
from http import HTTPStatus
from http.cookiejar import DefaultCookiePolicy
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Tuple, Union
from urllib import parse

# Third-party imports
import aniso8601
import requests
from requests.structures import CaseInsensitiveDict

# Local imports
from . import request_signature
from .app import App
from .app_output import AppOutput
from .app_run import AppRun, OutputHandler
from .exceptions import AppMeshAuthError, AppMeshConnectionError, AppMeshError, AppMeshRequestError
from .streaming import StreamEnd, end_from_payload, iter_sse_events, raise_on_error_end, route_hint
from .token_provider import StaticAccessTokenProvider, TokenProvider

logger = logging.getLogger(__name__)

# SSE stream routes sign the empty-body hash, the same exemption set as the JS SDK.
_EMPTY_BODY_EXEMPT_STREAM_RE = re.compile(r"^/appmesh/apps/[^/]+/(output|task)/stream$")


def _error_detail(resp) -> str:
    """The engine's reason from an error response, as a ``": reason"`` suffix ('' when absent)."""
    if resp is None:
        return ""
    try:
        body = resp.text
    except Exception:  # noqa: BLE001 - the detail is best effort, never masks the status error
        return ""
    try:
        parsed = json.loads(body)
    except ValueError:
        pass
    else:
        if isinstance(parsed, dict):
            body = parsed.get("message") or parsed.get("error") or ""
        elif parsed is None:
            body = ""
        else:
            body = parsed
    body = " ".join(str(body).split())
    return f": {body[:300]}" if body else ""


def _raise_for_response(resp: requests.Response) -> None:
    if resp.status_code < 400:
        return
    reason = resp.reason
    if not reason:
        try:
            reason = HTTPStatus(resp.status_code).phrase
        except ValueError:
            reason = ""
    msg = (
        f"HTTP {resp.status_code}: {reason}{_error_detail(resp)}"
        if reason
        else f"HTTP {resp.status_code}{_error_detail(resp)}"
    )
    if resp.status_code in (HTTPStatus.UNAUTHORIZED, HTTPStatus.FORBIDDEN):
        raise AppMeshAuthError(msg, resp.status_code)
    raise AppMeshRequestError(msg, resp.status_code)


class _RejectAllCookiesPolicy(DefaultCookiePolicy):
    """Prevent Engine responses from creating SDK authentication state."""

    def set_ok(self, cookie, request):
        del cookie, request
        return False

    def return_ok(self, cookie, request):
        del cookie, request
        return False

    def domain_return_ok(self, domain, request):
        del domain, request
        return False

    def path_return_ok(self, path, request):
        del path, request
        return False


class AppMeshClient:
    """
    HTTP (REST) client for the App Mesh service.

    Manages application lifecycle, monitoring, and configuration over HTTPS,
    with TLS transport and bearer-token authentication.

    Methods:
        # Authentication context
        - set_token_provider()
        - set_bearer_token()
        - clear_bearer_token()
        - enable_request_signature()
        - disable_request_signature()
        - get_auth_config()
        - get_current_principal()

        # Application Management
        - get_app()
        - list_apps()
        - get_app_output()
        - check_app_health()
        - register_app()
        - delete_app()
        - enable_app()
        - disable_app()

        # Run Application Operations
        - run_app_nowait()
        - wait_for_run()
        - run_app()
        - run_task()
        - cancel_task()

        # Streaming (SSE; generator APIs)
        - follow_output()
        - run_task_stream()
        - run_app_stream()
        - send_input()

        # Event Subscription (AppMeshClientTCP/AppMeshClientWSS only; see `supports_events`)
        - subscribe()
        - unsubscribe()

        # System & Configuration
        - forward_to
        - set_config()
        - get_config()
        - set_log_level()
        - get_host_resources()
        - get_metrics()
        - update_label()
        - delete_label()
        - list_labels()

        # File Management
        - download_file()
        - upload_file()

        # Authorization Management
        - list_principals()
        - update_principal()
        - delete_principal()
        - get_effective_permissions()
        - list_permissions()
        - list_roles()
        - update_role()
        - delete_role()

        # Client Lifecycle
        - close()

    Example:
        >>> from appmesh import AppMeshClient
        >>> client = AppMeshClient(bearer_token="access-token")
        >>> app = client.get_app(app_name="ping")
    """

    # Polling interval for wait_for_run (seconds)
    _POLL_INTERVAL = 1

    # Whether this client can deliver app events (True on TCP/WSS transports only)
    supports_events = False

    _DURATION_TWO_DAYS_ISO = "P2D"
    _DURATION_TWO_DAYS_HALF_ISO = "P2DT12H"

    # HTTP headers and constants
    _JSON_KEY_MESSAGE = "message"
    _HTTP_USER_AGENT = "appmesh/python"
    _HTTP_HEADER_KEY_AUTH = "Authorization"
    _HTTP_HEADER_KEY_USER_AGENT = "User-Agent"
    _HTTP_HEADER_KEY_X_TARGET_HOST = "X-Target-Host"
    _HTTP_HEADER_KEY_X_FILE_PATH = "X-File-Path"
    _HTTP_HEADER_KEY_X_FILE_OVERWRITE = "X-File-Overwrite"
    _HTTP_HEADER_KEY_X_FILE_MODE = "X-File-Mode"
    _HTTP_HEADER_KEY_X_FILE_USER = "X-File-User"
    _HTTP_HEADER_KEY_X_FILE_GROUP = "X-File-Group"
    _HTTP_HEADER_KEY_X_OUTPUT_POSITION = "X-Output-Position"
    _HTTP_HEADER_KEY_X_OUTPUT_TRUNCATED = "X-Output-Truncated"
    _HTTP_HEADER_KEY_X_APP_NAME = "X-App-Name"
    _HTTP_HEADER_KEY_X_EXIT_CODE = "X-Exit-Code"
    _HTTP_HEADER_KEY_X_INPUT_CLOSE = "X-Input-Close"
    _HTTP_HEADER_KEY_X_NAMESPACE = "X-AppMesh-Namespace"
    # The daemon answers a sync run with one output page and keeps the run only
    # for a short retention once that page is full.
    _SYNC_RUN_OUTPUT_PAGE_BYTES = 5 * 1024 * 1024
    _SYNC_RUN_TRUNCATED_RETENTION_SECONDS = 600

    @unique
    class _Method(Enum):
        """REST methods"""

        GET = "GET"
        GET_STREAM = "GET_STREAM"
        PUT = "PUT"
        POST = "POST"
        PATCH = "PATCH"
        DELETE = "DELETE"
        POST_STREAM = "POST_STREAM"

    @classmethod
    def _resolve_ssl_verify(cls, ssl_verify: Union[bool, str, None], plain_transport: bool = False) -> Union[bool, str]:
        """Resolve ``ssl_verify``: ``None`` auto-discovers CA via env/platform defaults or falls back
        to system CAs. An empty or whitespace-only path counts as unset and uses the same auto
        discovery. A configured missing CA path (explicit or ``APPMESH_CA``) is a hard error.
        """
        if plain_transport:
            return False
        if ssl_verify is None or (isinstance(ssl_verify, str) and not ssl_verify.strip()):
            env_ca = os.environ.get("APPMESH_CA", "").strip()
            if env_ca:
                if not os.path.exists(env_ca):
                    raise ValueError(f"APPMESH_CA path '{env_ca}' does not exist")
                return env_ca
            # Plain-string probes: os.path keeps the POSIX flavour even when a
            # test mocks os.name, and foreign-flavour Path() would raise.
            candidates = []
            work_dir = os.environ.get("APPMESH_WORK_DIR", "").strip()
            if work_dir:
                candidates.append(os.path.join(work_dir, "ssl", "ca.pem"))
            home_dir = os.environ.get("APPMESH_HOME", "").strip()
            if home_dir:
                candidates.append(os.path.join(home_dir, "work", "ssl", "ca.pem"))
                candidates.append(os.path.join(home_dir, "ssl", "ca.pem"))
            if os.name == "nt":
                candidates.extend(["c:/local/appmesh/work/ssl/ca.pem", "c:/local/appmesh/ssl/ca.pem"])
            else:
                candidates.extend(["/opt/appmesh/work/ssl/ca.pem", "/opt/appmesh/ssl/ca.pem"])
            for candidate in candidates:
                if os.path.exists(candidate):
                    return candidate
            return True
        if isinstance(ssl_verify, str) and not os.path.exists(ssl_verify):
            raise ValueError(f"ssl_verify path '{ssl_verify}' does not exist")
        return ssl_verify

    def __init__(
        self,
        base_url: str = "https://127.0.0.1:6060",
        ssl_verify: Union[bool, str, None] = None,
        ssl_client_cert: Optional[Union[str, Tuple[str, str]]] = None,
        request_timeout: Tuple[float, float] = (60, 300),
        *,
        bearer_token: Optional[str] = None,
        token_provider: Optional[TokenProvider] = None,
        api_key: Optional[str] = None,
        api_secret: Optional[str] = None,
        namespace: Optional[str] = None,
    ):
        """Initialize an App Mesh HTTP client for interacting with the App Mesh server via secure HTTPS.

        Args:
            base_url: The server's base URI. Defaults to "https://127.0.0.1:6060".
            ssl_verify: SSL server verification mode:
              - None (default): Auto — use the App Mesh CA bundle if installed, otherwise system CAs.
              - True: Use system CAs.
              - False: Disable verification (insecure, must be requested explicitly).
              - str: Path to custom CA or directory (must exist); empty/whitespace counts as unset (auto). To include
                  system CAs, combine them into one file (e.g., cat custom_ca.pem /etc/ssl/certs/ca-certificates.crt > combined_ca.pem).
            ssl_client_cert: SSL client certificate file(s):
              - str: Single PEM file with cert+key
              - tuple: (cert_path, key_path)
              - None (default): Do not send a client certificate. mTLS is opt-in.
            request_timeout: Timeouts `(connect_timeout, read_timeout)` in seconds.  Default `(60, 300)`.
            bearer_token: Access token to send as an RFC 6750 bearer token. Token acquisition,
              refresh, persistence, and revocation are handled by :class:`OAuthClient`.
            token_provider: Provider that supplies and refreshes access tokens. Mutually
              exclusive with ``bearer_token``. Refresh credentials remain provider-private.
            api_key: API key id for opt-in HMAC request signing (see
              :meth:`enable_request_signature`); requires ``api_secret``.
            api_secret: API key secret. Signing activates only when both
              ``api_key`` and ``api_secret`` are set; the secret is never logged.
            namespace: Default namespace sent as ``X-AppMesh-Namespace`` on REST
              requests. ``None`` leaves the header off (server default ``default``).
        """
        self._ensure_logging_configured()
        self.base_url = self._normalize_base_url(base_url)
        self.ssl_verify = self._resolve_ssl_verify(ssl_verify)
        self.ssl_client_cert = ssl_client_cert
        self.request_timeout = request_timeout
        self._forward_to = None
        self.namespace = namespace or None

        # One attribute holds the (key_id, secret) pair so enable/disable is a single assignment.
        self._api_credentials: Optional[Tuple[str, str]] = None
        if api_key is not None or api_secret is not None:
            # Validate through the shared setter so partial pairs are rejected.
            self.enable_request_signature(api_key or "", api_secret or "")

        if bearer_token is not None and token_provider is not None:
            raise ValueError("bearer_token and token_provider are mutually exclusive")
        self._token_provider = None
        if token_provider is not None:
            self.set_token_provider(token_provider)
        elif bearer_token is not None:
            self.set_bearer_token(bearer_token)
        self.session = requests.Session()
        # CLI/SDK authentication is bearer-only. Reject Engine/proxy cookies at
        # the jar policy layer so concurrent requests cannot retain or replay them.
        self.session.cookies.set_policy(_RejectAllCookiesPolicy())

    @staticmethod
    def _normalize_base_url(base_url: str) -> str:
        """Require a stable absolute HTTP(S) Engine URL."""
        if not isinstance(base_url, str) or not base_url.strip():
            raise ValueError("base_url is required")
        candidate = base_url.strip().rstrip("/")
        parsed = parse.urlsplit(candidate)
        try:
            port = parsed.port
        except ValueError as exc:
            raise ValueError("base_url has an invalid port") from exc
        if (
            parsed.scheme not in ("http", "https")
            or not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
            or parsed.query
            or parsed.fragment
            or port is not None and not 0 < port < 65536
        ):
            raise ValueError("base_url must be an absolute HTTP(S) URL without credentials, query, or fragment")
        return candidate

    @staticmethod
    def _ensure_logging_configured() -> None:
        """Ensure logging is configured with a default console handler if needed."""
        if not logging.root.handlers:
            logging.basicConfig(
                level=logging.INFO,
                format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
                datefmt="%Y-%m-%d %H:%M:%S",
            )

    @property
    def token_provider(self) -> Optional[TokenProvider]:
        """Return the provider currently attached to this Engine client."""
        return self._token_provider

    def _get_bearer_token(
        self,
        force_refresh: bool = False,
        rejected_token: Optional[str] = None,
    ) -> Optional[str]:
        """Return an access token without exposing provider refresh credentials."""
        provider = self._token_provider
        if provider is None:
            return None
        token = (
            provider.refresh_access_token(rejected_token=rejected_token)
            if force_refresh
            else provider.get_access_token()
        )
        if token is None:
            return None
        if not isinstance(token, str) or not token.strip():
            raise AppMeshAuthError("TokenProvider returned an invalid access token")
        return token.strip()

    def set_token_provider(self, provider: TokenProvider) -> None:
        """Attach a refresh-capable provider to this bearer-only Engine client."""
        if not isinstance(provider, TokenProvider):
            raise TypeError("token_provider must implement TokenProvider")
        self._token_provider = provider

    def set_bearer_token(self, token: str) -> None:
        """Attach a caller-owned, non-refreshing access token."""
        self._token_provider = StaticAccessTokenProvider(token)

    def clear_bearer_token(self) -> None:
        """Detach local authentication state without contacting the authentication service."""
        self._token_provider = None

    def enable_request_signature(self, key_id: str, secret: str) -> None:
        """Enable opt-in HMAC request signing (see Security.md, "Request replay
        protection and signatures").

        Once enabled, every request from this client carries the
        ``X-Request-Key``/``X-Timestamp``/``X-Nonce``/``X-Signature`` headers
        over an HMAC-SHA256 of the canonical request string, mirroring the
        daemon's ``RequestSignature`` verification. The key pair comes from
        ``POST /appmesh/security/apikeys``; the secret is kept in memory only
        and never logged. The signature is an integrity layer on top of the
        bearer token, not a replacement for it.

        Args:
            key_id: API key id sent as ``X-Request-Key``.
            secret: API key secret; only its HMAC crosses the wire.
        """
        if not isinstance(key_id, str) or not key_id:
            raise ValueError("key_id must be a non-empty string")
        if not isinstance(secret, str) or not secret:
            raise ValueError("secret must be a non-empty string")
        self._api_credentials = (key_id, secret)

    def disable_request_signature(self) -> None:
        """Turn off request signing previously enabled via ``enable_request_signature``."""
        self._api_credentials = None

    def _request_signature_enabled(self) -> bool:
        """Signing is active only when both the key id and secret are set."""
        return self._api_credentials is not None

    def _signature_headers(self, method: "AppMeshClient._Method", path: str, query: Optional[dict], body) -> dict:
        """Build the four signature headers for one HTTP request.

        ``body`` is the already-JSON-normalized body (str/bytes) or the raw
        caller value. A callable body (a streamed upload) is accepted only on
        the empty-body exempt paths (streamed file routes and SSE streams, the
        JS SDK's ``isEmptyBodyExemptPath`` set) where it signs the empty-string
        hash; anywhere else a lazily produced body cannot be hashed, so it is
        rejected here instead of sending a request the daemon is bound to 401.
        """
        if callable(body):
            signing_path = request_signature.canonical_signing_path(path)
            if (
                signing_path not in request_signature.FILE_ENDPOINT_EMPTY_HASH_PATHS
                and _EMPTY_BODY_EXEMPT_STREAM_RE.match(signing_path) is None
            ):
                raise ValueError(
                    f"a callable body cannot be HMAC-signed on a non-exempt path ({path}); "
                    "only the streamed file endpoints and SSE streams sign the empty-body hash"
                )
            body = None
        key_id, secret = self._api_credentials or ("", "")
        return request_signature.signed_headers(
            key_id,
            secret,
            method.value,
            path,
            query,
            body,
        )

    @staticmethod
    def _should_retry_unauthorized(signed: bool, resp: "requests.Response") -> bool:
        """Whether a 401 justifies spending the provider's single-use refresh
        token: an unsigned request's 401 is a bearer problem, but a signed
        request rejected without an ``invalid_token`` WWW-Authenticate challenge
        is a signature failure — force-refreshing there would burn the session
        without fixing the request."""
        if not signed:
            return True
        return "invalid_token" in resp.headers.get("WWW-Authenticate", "")

    def _append_signature_headers(self, headers: dict, method: str, path: str, query: Optional[dict] = None) -> None:
        """Attach the replay nonce and, when enabled, the four signature headers
        to a caller-built request that does not funnel through
        ``_request_http`` (e.g. a WSS/TCP file or SSE side-channel request).
        Streamed file endpoints sign the empty-string body hash — the streamed
        content is exempt."""
        if self._request_signature_enabled():
            key_id, secret = self._api_credentials or ("", "")
            headers.update(request_signature.signed_headers(key_id, secret, method, path, query, None))
        else:
            headers.setdefault("X-Nonce", uuid.uuid4().hex)

    def close(self) -> None:
        """Close the client and release resources."""
        if self.session:
            self.session.close()
            self.session = None

    def __enter__(self):
        """Support for context manager protocol."""
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        """Support for context manager protocol, ensuring resources are released."""
        self.close()

    def __del__(self):
        """Ensure resources are released when the object is garbage collected."""
        try:
            self.close()
        except Exception:  # pylint: disable=broad-exception-caught
            pass  # suppress all exceptions

    @property
    def forward_to(self) -> str:
        """Target host for request forwarding in a cluster.

        Supports:
        - "hostname" or "IP" → uses current service port
        - "hostname:port" or "IP:port" → uses specified port

        Returns:
            str: Target host (e.g., "node" or "node:6062"), or empty string if unset.

        Notes:
            Every target node must trust the same issuer and App Mesh resource audience.
            If port is omitted, the current service port is used. It applies to the
            streaming calls (follow_output, run_task_stream, run_app_stream) as well: the
            stream is served by the target node.

        Warning:
            Shared, per-client state read by every request; ``AppRun.wait()`` temporarily
            overrides it. Use separate client instances for concurrent multi-host access.
        """
        return self._forward_to or ""

    @forward_to.setter
    def forward_to(self, host: str) -> None:
        """Set target host for forwarding.

        Examples:
            >>> client.forward_to = "backend-node"       # Server resolves its own TCP port (6062)
            >>> client.forward_to = "backend-node:6062"  # Use specific port (the target's TCP API port)
            >>> client.forward_to = None                 # Disable forwarding
        """
        self._forward_to = host

    ########################################
    # Security
    ########################################
    def get_auth_config(self) -> Dict[str, Any]:
        """Return the public OAuth/OIDC configuration advertised by App Mesh."""
        resp = self._request_http(AppMeshClient._Method.GET, path="/appmesh/auth/config")
        return resp.json()

    def get_current_principal(self) -> Dict[str, Any]:
        """Return the verified principal represented by the current bearer token."""
        resp = self._request_http(AppMeshClient._Method.GET, path="/appmesh/principals/self")
        return resp.json()

    ########################################
    # Application view
    ########################################
    def get_app(self, app_name: str) -> App:
        """Get information about a specific application."""
        resp = self._request_http(AppMeshClient._Method.GET, path=f"/appmesh/apps/{app_name}")
        return App(resp.json())

    def list_apps(self) -> List[App]:
        """Get information about all applications."""
        resp = self._request_http(AppMeshClient._Method.GET, path="/appmesh/apps")
        return [App(app) for app in resp.json()]

    def get_app_output(
        self,
        app_name: str,
        stdout_position: int = 0,
        stdout_index: int = 0,
        max_size: int = 10240,
        process_uuid: str = "",
        timeout: int = 0,
    ) -> AppOutput:
        """Get incremental stdout/stderr output for a running or completed application.

        Args:
            app_name: the application name
            stdout_position: start read position, 0 means start from beginning.
            stdout_index: index of history process stdout, 0 means get from current running process,
                the stdout number depends on 'stdout_file_count' of the application.
            max_size: max buffer size in bytes to read (wire query ``stdout_maxsize``).
            process_uuid: used to get the specified process instance instead of the latest one.
            timeout: long-poll wait time in seconds before returning when no new output is available.

        Returns:
            ``AppOutput`` containing response status, payload text, the next read cursor
            (``output_position``), and ``exit_code`` when the process has already finished.
        """
        resp = self._request_http(
            AppMeshClient._Method.GET,
            path=f"/appmesh/apps/{app_name}/output",
            query={
                **({"stdout_position": str(stdout_position)} if stdout_position != 0 else {}),
                **({"stdout_index": str(stdout_index)} if stdout_index != 0 else {}),
                **({"stdout_maxsize": str(max_size)} if max_size != 0 else {}),
                **({"process_uuid": process_uuid} if process_uuid != "" else {}),
                **({"timeout": str(timeout)} if timeout != 0 else {}),
            },
            raise_on_fail=False,
        )

        output_position = int(resp.headers[self._HTTP_HEADER_KEY_X_OUTPUT_POSITION]) if self._HTTP_HEADER_KEY_X_OUTPUT_POSITION in resp.headers else None
        exit_code = int(resp.headers[self._HTTP_HEADER_KEY_X_EXIT_CODE]) if self._HTTP_HEADER_KEY_X_EXIT_CODE in resp.headers else None

        return AppOutput(status_code=resp.status_code, output=resp.text, output_position=output_position,
            exit_code=exit_code)

    def check_app_health(self, app_name: str) -> bool:
        """Check the health status of an application."""
        resp = self._request_http(AppMeshClient._Method.GET, path=f"/appmesh/apps/{app_name}/health")
        return int(resp.text) == 0

    ########################################
    # Application manage
    ########################################
    def register_app(self, app: App, subscribe_events: Optional[List[str]] = None) -> App:
        """Register a new application.

        ``subscribe_events`` only takes effect on a persistent connection (TCP/WSS) and is
        ignored by the HTTP transport (no demuxer to deliver events to; a ``RuntimeWarning``
        is emitted). When the daemon creates a subscription, the returned App carries
        ``subscription_id``.
        """
        if subscribe_events and not self.supports_events:
            warnings.warn("subscribe_events has no effect over HTTP; use AppMeshClientTCP/AppMeshClientWSS to receive "
                "events", RuntimeWarning, stacklevel=2)
        query = {"subscribe_events": ",".join(subscribe_events)} if subscribe_events else None
        resp = self._request_http(AppMeshClient._Method.PUT, path=f"/appmesh/apps/{app.name}", query=query,
            body=app.to_dict())
        return App(resp.json())

    def delete_app(self, app_name: str) -> bool:
        """Remove an application.

        Returns:
            bool: ``True`` when the app was deleted, ``False`` when it did not exist (404).
            Any other error status raises ``AppMeshAuthError`` (401/403) or ``AppMeshRequestError``.
        """
        resp = self._request_http(AppMeshClient._Method.DELETE, path=f"/appmesh/apps/{app_name}", raise_on_fail=False)

        if resp.status_code == HTTPStatus.OK:
            return True
        if resp.status_code == HTTPStatus.NOT_FOUND:
            return False

        logger.warning("Failed to delete app: %s", resp.text)
        _raise_for_response(resp)
        return False

    def enable_app(self, app_name: str) -> None:
        """Enable an application."""
        self._request_http(AppMeshClient._Method.POST, path=f"/appmesh/apps/{app_name}/enable")

    def disable_app(self, app_name: str) -> None:
        """Disable an application."""
        self._request_http(AppMeshClient._Method.POST, path=f"/appmesh/apps/{app_name}/disable")

    ########################################
    # Configuration
    ########################################
    def get_host_resources(self) -> Dict[str, Any]:
        """Get a report of host resources including CPU, memory, and disk."""
        resp = self._request_http(AppMeshClient._Method.GET, path="/appmesh/resources")
        return resp.json()

    def get_config(self) -> Dict[str, Any]:
        """Get the App Mesh configuration in JSON format."""
        resp = self._request_http(AppMeshClient._Method.GET, path="/appmesh/config")
        return resp.json()

    def set_config(self, config: dict) -> Dict[str, Any]:
        """Update the configuration. Keys mirror the daemon's YAML configuration
        (e.g. ``{"BaseConfig": {"LogLevel": "DEBUG"}}``, see ``set_log_level``)."""
        resp = self._request_http(AppMeshClient._Method.PUT, path="/appmesh/config", body=config)
        return resp.json()

    def set_log_level(self, level: str = "DEBUG") -> str:
        """Update the log level."""
        config_dict = self.set_config(config={"BaseConfig": {"LogLevel": level}})
        return config_dict["BaseConfig"]["LogLevel"]

    ########################################
    # Principal and authorization management
    ########################################
    def list_principals(self) -> Dict[str, Any]:
        """List App Mesh authorization overlays keyed by immutable principal ID."""
        resp = self._request_http(method=AppMeshClient._Method.GET, path="/appmesh/principals")
        return resp.json()

    def update_principal(self, principal_id: str, principal_data: dict) -> None:
        """Create or update an App Mesh authorization overlay for a principal."""
        principal = parse.quote(principal_id, safe="")
        self._request_http(method=AppMeshClient._Method.PATCH, path=f"/appmesh/principals/{principal}", body=principal_data)

    def delete_principal(self, principal_id: str) -> None:
        """Delete an App Mesh authorization overlay; this never deletes an identity-provider user."""
        principal = parse.quote(principal_id, safe="")
        self._request_http(method=AppMeshClient._Method.DELETE, path=f"/appmesh/principals/{principal}")

    def list_permissions(self) -> List[str]:
        """Get information about all available permissions."""
        resp = self._request_http(method=AppMeshClient._Method.GET, path="/appmesh/permissions")
        return resp.json()

    def get_effective_permissions(self) -> List[str]:
        """Return effective permissions for the current verified principal."""
        resp = self._request_http(method=AppMeshClient._Method.GET, path="/appmesh/principals/self/permissions")
        return resp.json()

    def list_roles(self) -> Dict[str, Dict]:
        """Get information about all roles with permission definitions."""
        resp = self._request_http(method=AppMeshClient._Method.GET, path="/appmesh/roles")
        return resp.json()

    def update_role(self, role_name: str, permission_set: list) -> None:
        """Update or add a role with defined permissions."""
        self._request_http(method=AppMeshClient._Method.PUT, path=f"/appmesh/roles/{role_name}", body=permission_set)

    def delete_role(self, role_name: str) -> None:
        """Delete an App Mesh authorization role."""
        self._request_http(method=AppMeshClient._Method.DELETE, path=f"/appmesh/roles/{role_name}")

    ########################################
    # Namespaces and policy management
    ########################################
    @staticmethod
    def _segment(value: str) -> str:
        if not isinstance(value, str) or not value.strip():
            raise ValueError("path parameter is required")
        return parse.quote(value, safe="")

    @staticmethod
    def _json_or_true(resp: requests.Response):
        return resp.json() if resp.content else True

    def _delete_resource(self, path: str, query: Optional[dict] = None) -> bool:
        resp = self._request_http(AppMeshClient._Method.DELETE, path=path, query=query, raise_on_fail=False)
        if resp.status_code in (HTTPStatus.OK, HTTPStatus.NO_CONTENT):
            return True
        if resp.status_code == HTTPStatus.NOT_FOUND:
            return False
        _raise_for_response(resp)
        return False

    def list_namespaces(self) -> List[Dict[str, Any]]:
        """List namespaces."""
        resp = self._request_http(AppMeshClient._Method.GET, path="/appmesh/namespaces")
        return resp.json()

    def create_namespace(self, namespace: str, metadata: Optional[dict] = None) -> Dict[str, Any]:
        """Create a namespace; ``metadata`` supplies optional description/labels."""
        if not isinstance(namespace, str) or not namespace.strip():
            raise ValueError("namespace is required")
        body = dict(metadata) if metadata else {}
        if "name" in body and body["name"] is not None and body["name"] != namespace:
            raise ValueError("metadata.name must match namespace")
        body["name"] = namespace
        resp = self._request_http(AppMeshClient._Method.POST, path="/appmesh/namespaces", body=body)
        return self._json_or_true(resp)

    def get_namespace(self, namespace: str) -> Dict[str, Any]:
        """Get one namespace."""
        resp = self._request_http(AppMeshClient._Method.GET, path=f"/appmesh/namespaces/{self._segment(namespace)}")
        return resp.json()

    def delete_namespace(self, namespace: str, force: bool = False) -> bool:
        """Delete a namespace; ``force`` also deletes its applications and bindings. Returns False when it does not exist."""
        query = {"force": "true"} if force else None
        return self._delete_resource(f"/appmesh/namespaces/{self._segment(namespace)}", query=query)

    def list_namespace_roles(self, namespace: str) -> List[Dict[str, Any]]:
        """List roles in a namespace."""
        resp = self._request_http(
            AppMeshClient._Method.GET, path=f"/appmesh/namespaces/{self._segment(namespace)}/roles")
        return resp.json()

    def get_namespace_role(self, namespace: str, role_name: str) -> Dict[str, Any]:
        """Get one namespace role."""
        resp = self._request_http(
            AppMeshClient._Method.GET,
            path=f"/appmesh/namespaces/{self._segment(namespace)}/roles/{self._segment(role_name)}")
        return resp.json()

    def put_namespace_role(self, namespace: str, role_name: str, role: dict):
        """Create or update a namespace role."""
        resp = self._request_http(
            AppMeshClient._Method.PUT,
            path=f"/appmesh/namespaces/{self._segment(namespace)}/roles/{self._segment(role_name)}",
            body=role)
        return self._json_or_true(resp)

    def delete_namespace_role(self, namespace: str, role_name: str) -> bool:
        """Delete a namespace role; returns False when it does not exist."""
        return self._delete_resource(
            f"/appmesh/namespaces/{self._segment(namespace)}/roles/{self._segment(role_name)}")

    def list_namespace_bindings(self, namespace: str) -> List[Dict[str, Any]]:
        """List bindings in a namespace."""
        resp = self._request_http(
            AppMeshClient._Method.GET, path=f"/appmesh/namespaces/{self._segment(namespace)}/bindings")
        return resp.json()

    def get_namespace_binding(self, namespace: str, binding_id: str) -> Dict[str, Any]:
        """Get one namespace binding."""
        resp = self._request_http(
            AppMeshClient._Method.GET,
            path=f"/appmesh/namespaces/{self._segment(namespace)}/bindings/{self._segment(binding_id)}")
        return resp.json()

    def put_namespace_binding(self, namespace: str, binding_id: str, binding: dict):
        """Create or update a namespace binding."""
        resp = self._request_http(
            AppMeshClient._Method.PUT,
            path=f"/appmesh/namespaces/{self._segment(namespace)}/bindings/{self._segment(binding_id)}",
            body=binding)
        return self._json_or_true(resp)

    def delete_namespace_binding(self, namespace: str, binding_id: str) -> bool:
        """Delete a namespace binding; returns False when it does not exist."""
        return self._delete_resource(
            f"/appmesh/namespaces/{self._segment(namespace)}/bindings/{self._segment(binding_id)}")

    def effective_namespace_bindings(
        self, namespace: str, subject: str, resource: Optional[str] = None
    ) -> Dict[str, Any]:
        """Explain effective permissions for a subject, optionally narrowed to a resource."""
        query = {"subject": subject}
        if resource:
            query["resource"] = resource
        resp = self._request_http(
            AppMeshClient._Method.GET,
            path=f"/appmesh/namespaces/{self._segment(namespace)}/bindings/effective",
            query=query)
        return resp.json()

    def list_groups(self) -> List[Dict[str, Any]]:
        """List security groups."""
        resp = self._request_http(AppMeshClient._Method.GET, path="/appmesh/security/groups")
        return resp.json()

    def get_group(self, group_name: str) -> Dict[str, Any]:
        """Get one security group."""
        resp = self._request_http(
            AppMeshClient._Method.GET, path=f"/appmesh/security/groups/{self._segment(group_name)}")
        return resp.json()

    def put_group(self, group_name: str, group: dict):
        """Create or update a security group."""
        resp = self._request_http(
            AppMeshClient._Method.PUT, path=f"/appmesh/security/groups/{self._segment(group_name)}", body=group)
        return self._json_or_true(resp)

    def delete_group(self, group_name: str) -> bool:
        """Delete a security group; returns False when it does not exist."""
        return self._delete_resource(f"/appmesh/security/groups/{self._segment(group_name)}")

    def export_policy(self) -> Dict[str, Any]:
        """Export the current policy document set."""
        resp = self._request_http(AppMeshClient._Method.GET, path="/appmesh/security/policy")
        return resp.json()

    def apply_policy(self, documents: list, dry_run: bool = False):
        """Apply declarative policy documents, optionally as a dry run."""
        resp = self._request_http(
            AppMeshClient._Method.POST,
            path="/appmesh/security/policy/apply",
            body={"documents": documents if documents is not None else [], "dry_run": dry_run})
        return self._json_or_true(resp)

    ########################################
    # Label management
    ########################################
    def update_label(self, label_name: str, label_value: str) -> None:
        """Create or update a label."""
        self._request_http(AppMeshClient._Method.PUT, query={"value": label_value}, path=f"/appmesh/labels/{label_name}")

    def delete_label(self, label_name: str) -> None:
        """Delete a label."""
        self._request_http(AppMeshClient._Method.DELETE, path=f"/appmesh/labels/{label_name}")

    def list_labels(self) -> Dict[str, str]:
        """Get information about all labels."""
        resp = self._request_http(AppMeshClient._Method.GET, path="/appmesh/labels")
        return resp.json()


    ########################################
    # Prometheus metrics
    ########################################
    def get_metrics(self) -> str:
        """Get Prometheus metrics."""
        resp = self._request_http(AppMeshClient._Method.GET, path="/appmesh/metrics")
        return resp.text

    ########################################
    # File management
    ########################################
    @staticmethod
    def _apply_file_attributes(local_path: Path, headers: CaseInsensitiveDict) -> None:
        """
        Apply file attributes from headers to local file.
        Expected headers: X-File-Mode (decimal str), X-File-User (username), X-File-Group (groupname).
        """
        if sys.platform == "win32":
            return

        headers = CaseInsensitiveDict(headers or {})

        # Ownership by name - apply FIRST, as chown clears setuid/setgid bits
        user_header = headers.get(AppMeshClient._HTTP_HEADER_KEY_X_FILE_USER)
        group_header = headers.get(AppMeshClient._HTTP_HEADER_KEY_X_FILE_GROUP)

        if user_header is not None and group_header is not None:
            chown = getattr(os, "chown", None)
            if callable(chown):
                try:
                    import pwd
                    import grp
                    # Try to resolve as username/groupname first
                    try:
                        uid = pwd.getpwnam(user_header).pw_uid
                    except KeyError:
                        # Fall back to numeric UID if name lookup fails
                        try:
                            uid = int(user_header)
                        except ValueError:
                            uid = None

                    try:
                        gid = grp.getgrnam(group_header).gr_gid
                    except KeyError:
                        # Fall back to numeric GID if name lookup fails
                        try:
                            gid = int(group_header)
                        except ValueError:
                            gid = None

                    if uid is not None and gid is not None:
                        with suppress(OSError):
                            chown(str(local_path), uid, gid)
                    else:
                        logger.warning("Could not resolve X-File-User/Group: %s/%s", user_header, group_header)

                except (ValueError, KeyError) as e:
                    logger.warning("Invalid X-File-User/Group values: %s/%s - %s", user_header, group_header, e)

        # Mode - apply AFTER chown to preserve permission bits
        if AppMeshClient._HTTP_HEADER_KEY_X_FILE_MODE in headers:
            try:
                file_mode = int(headers[AppMeshClient._HTTP_HEADER_KEY_X_FILE_MODE])
                # Validate mode is within valid range (0-511 for 0o777)
                if 0 <= file_mode <= 0o777:
                    with suppress(OSError):
                        local_path.chmod(file_mode)
                else:
                    logger.warning("X-File-Mode value out of range: %s", file_mode)
            except ValueError:
                logger.warning("Invalid X-File-Mode value: %s", headers.get(AppMeshClient._HTTP_HEADER_KEY_X_FILE_MODE))

    @staticmethod
    def _get_file_attributes(local_path: Path) -> dict:
        """Get file attributes as header dictionary."""
        if sys.platform == "win32":
            return {}

        try:
            import pwd
            import grp
            st = local_path.stat()
            result = {
                AppMeshClient._HTTP_HEADER_KEY_X_FILE_MODE: str(st.st_mode & 0o777),  # Mask to keep only permission bits
            }

            # Get username/groupname for portability
            try:
                result[AppMeshClient._HTTP_HEADER_KEY_X_FILE_USER] = pwd.getpwuid(st.st_uid).pw_name
            except KeyError:
                # User not found, fall back to UID
                result[AppMeshClient._HTTP_HEADER_KEY_X_FILE_USER] = str(st.st_uid)

            try:
                result[AppMeshClient._HTTP_HEADER_KEY_X_FILE_GROUP] = grp.getgrgid(st.st_gid).gr_name
            except KeyError:
                # Group not found, fall back to GID
                result[AppMeshClient._HTTP_HEADER_KEY_X_FILE_GROUP] = str(st.st_gid)

            return result

        except OSError:
            return {}

    def download_file(self, remote_file: str, local_file: Optional[str] = None, preserve_permissions: bool = False) -> None:
        """Download a remote file (``local_file`` defaults to the remote basename).

        Plain-HTTP transport: GET answers the file bytes; the agent proxy serves
        the same route from local disk. ``preserve_permissions`` applies returned
        POSIX metadata best-effort on non-Windows platforms.
        """
        if not local_file:
            local_file = os.path.basename(remote_file)

        r = self._request_http(
            AppMeshClient._Method.GET_STREAM,
            path="/appmesh/files",
            header={self._HTTP_HEADER_KEY_X_FILE_PATH: parse.quote(remote_file)},
        )
        # A JSON reply without Content-Disposition is a legacy placeholder, not content.
        content_type = r.headers.get("Content-Type", "")
        if (r.status_code == HTTPStatus.OK and "Content-Disposition" not in r.headers
                and "json" in content_type.lower()):
            r.close()
            raise AppMeshRequestError(
                "File download is not supported by this server surface (legacy reply without content)")
        try:
            if r.status_code != HTTPStatus.OK:
                raise AppMeshRequestError(f"File download failed: HTTP {r.status_code}: {r.text[:200]}")
            local_path = Path(local_file)
            with local_path.open("wb") as fp:
                for chunk in r.iter_content(chunk_size=64 * 1024):
                    if chunk:
                        fp.write(chunk)
            if preserve_permissions:
                self._apply_file_attributes(local_path, r.headers)
        finally:
            r.close()

    def upload_file(
        self,
        local_file: str,
        remote_file: Optional[str] = None,
        preserve_permissions: bool = False,
        overwrite: bool = False,
    ) -> None:
        """Upload a local file (``remote_file`` defaults to the local file's basename).

        Plain-HTTP transport: POST streams the raw file bytes as the body; the
        agent proxy accepts the same route. ``preserve_permissions`` sends local
        POSIX metadata so the server can recreate it. ``overwrite`` replaces an
        existing remote file; the default keeps the server's 409 refusal.
        """
        if not remote_file:
            remote_file = os.path.basename(local_file)
        local_path = Path(local_file)
        if not local_path.exists():
            raise FileNotFoundError(f"Local file not found: {local_file}")

        header = {self._HTTP_HEADER_KEY_X_FILE_PATH: parse.quote(remote_file)}
        if overwrite:
            header[self._HTTP_HEADER_KEY_X_FILE_OVERWRITE] = "true"
        if preserve_permissions:
            header.update(self._get_file_attributes(local_path))

        r = self._request_http(
            AppMeshClient._Method.POST,
            path="/appmesh/files",
            header=header,
            body=lambda: local_path.open("rb"),
        )
        try:
            if r.status_code not in (HTTPStatus.OK, HTTPStatus.CREATED):
                raise AppMeshRequestError(f"File upload failed: HTTP {r.status_code}: {r.text[:200]}")
            # A 200 JSON status reply means a legacy daemon stored nothing.
            content_type = r.headers.get("Content-Type", "")
            if r.status_code == HTTPStatus.OK and "json" in content_type.lower():
                try:
                    if isinstance(r.json(), dict) and "message" in r.json():
                        raise AppMeshRequestError(
                            "File upload is not supported by this server surface (legacy reply without storage)")
                except ValueError:
                    pass
        finally:
            r.close()

    ########################################
    # Application run
    ########################################
    @staticmethod
    def _parse_duration(timeout: Union[int, str]) -> int:
        """Parse duration from int or ISO 8601 string."""
        if isinstance(timeout, int):
            return timeout
        if isinstance(timeout, str):
            return int(aniso8601.parse_duration(timeout).total_seconds())
        raise TypeError(f"Invalid timeout type: {timeout}")

    def run_task(self, app_name: str, payload: str, timeout: int = 300) -> str:
        """Client send an invocation message to a running App Mesh application and wait for result.

        Args:
            app_name: Name of the target application (as registered in App Mesh).
            payload: Payload to deliver to the application. Typically a string.
            timeout: Maximum time in seconds to wait for a response from the application. Defaults to 300 seconds.

        Returns:
            str: The HTTP response body returned by the remote application/service.
        """
        if timeout <= 0:
            timeout = 300
        resp = self._request_http(
            AppMeshClient._Method.POST,
            path=f"/appmesh/apps/{app_name}/task",
            body=payload,
            query={"timeout": str(timeout)},
        )
        return resp.text

    def cancel_task(self, app_name: str) -> bool:
        """Cancel a running task for an App Mesh application.

        Returns:
            bool: ``True`` if a task existed and was cancelled, ``False`` when no task
            was pending (208). Any error status (>=400) raises ``AppMeshAuthError`` or
            ``AppMeshRequestError``.
        """
        resp = self._request_http(
            AppMeshClient._Method.DELETE, path=f"/appmesh/apps/{app_name}/task", raise_on_fail=False
        )
        if resp.status_code == HTTPStatus.OK:
            return True
        if resp.status_code == HTTPStatus.ALREADY_REPORTED:
            return False
        _raise_for_response(resp)
        return False

    ########################################
    # Streaming (SSE)
    ########################################
    def _sse_request(
        self,
        method: _Method,
        path: str,
        query: Optional[dict] = None,
        body=None,
    ) -> requests.Response:
        """Open an SSE stream as a streamed response; SSE cannot ride a framed
        (TCP/WSS) transport, so framed subclasses redirect this to a direct HTTPS side channel.
        """
        try:
            return self._request_http(method, path=path, query=query, body=body)
        except AppMeshRequestError as e:
            # 404/405 on a streaming route means the request reached neither the
            # engine listener nor the agent's local relay — explain the routes.
            if e.status_code in (HTTPStatus.NOT_FOUND, HTTPStatus.METHOD_NOT_ALLOWED):
                raise AppMeshRequestError(f"{e}{route_hint(e.status_code)}", e.status_code) from e
            if e.status_code == HTTPStatus.BAD_REQUEST and self.forward_to:
                # The engine listener behind base_url refuses X-Target-Host on stream routes;
                # say why instead of leaving a bare 400.
                raise AppMeshRequestError(
                    f"{e} Streaming through node forwarding (forward_to={self.forward_to!r}) needs the agent REST"
                    f" listener (default port 6060) as base_url; {self.base_url} does not relay forwarded streams.",
                    e.status_code) from e
            raise

    def run_task_stream(self, app_name: str, payload: str, timeout: int = 300) -> Iterator[str]:
        """Streaming task RPC: send an invocation and yield incremental results as they arrive.

        Streaming counterpart of run_task(): the worker may push any number of partials
        (``worker.send_task_partial``) before its final reply, each yielded in order.
        The streaming routes are native to the engine listener (default wss/https
        6063); the agent REST listener (the default ``base_url``, port 6060) relays
        them and also forwards them: with ``forward_to`` set the task runs on the
        target node, like run_task(). Only a ``base_url`` on the engine listener itself
        cannot forward a stream (it answers 400, raised as AppMeshRequestError).

        Args:
            app_name: Name of the target application (as registered in App Mesh).
            payload: Payload to deliver to the application (same contract as run_task).
            timeout: Maximum seconds for the whole call; exceeding it raises AppMeshTimeoutError.

        Returns:
            The generator's return value is a ``StreamEnd`` whose ``result`` carries the final
            payload (the same string run_task would return); retrieve it with
            ``end = yield from client.run_task_stream(...)`` or StopIteration.value.

        Raises:
            AppMeshTimeoutError: The task did not finish within ``timeout``.
            AppMeshRequestError: The stream ended with an error.
        """
        query = {"timeout": str(timeout)} if timeout and timeout > 0 else None
        resp = self._sse_request(AppMeshClient._Method.POST_STREAM, path=f"/appmesh/apps/{app_name}/task/stream",
            query=query, body=payload)
        end: Optional[StreamEnd] = None
        final_result: Optional[str] = None
        try:
            for event, payload in iter_sse_events(resp):
                if event == "partial":
                    yield str(payload.get("data", ""))
                elif event == "final":
                    final_result = payload.get("result")
                elif event == "end":
                    end = end_from_payload(payload, result=final_result)
                    break
        finally:
            resp.close()
        if end is None:
            end = StreamEnd(reason="closed", result=final_result)
        raise_on_error_end(end)
        return end

    def follow_output(
        self,
        app_name: str,
        stdout_position: int = 0,
        process_uuid: str = "",
        follow: bool = True,
        timeout: int = 3600,
    ) -> Iterator[str]:
        """Stream an application's stdout incrementally over server-sent events.

        Replays from ``stdout_position``, then (with ``follow=True``) yields live output
        until exit/removal/timeout; the server de-duplicates the replay/live boundary,
        so no polling or position bookkeeping is needed here. The engine serves the
        streaming routes natively (default wss/https 6063); the agent REST listener
        on the default ``base_url`` (port 6060) relays them, through node forwarding
        too (see ``run_task_stream``).

        Args:
            app_name: Name of the target application.
            stdout_position: Byte cursor to start from (0 replays from the beginning).
            process_uuid: Pin the stream to one run; empty follows the current run.
            follow: ``False`` replays to the current end of output and stops.
            timeout: Overall stream lifetime cap in seconds (server-side).

        Returns:
            The generator's return value is a ``StreamEnd`` (``exit_code``/``position``
            filled on a natural exit); retrieve it with
            ``end = yield from client.follow_output(...)`` or StopIteration.value.

        Raises:
            AppMeshRequestError: The stream ended with an error.
        """
        query = {
            "stdout_position": str(stdout_position),
            "follow": "true" if follow else "false",
            "timeout": str(timeout),
        }
        if process_uuid:
            query["process_uuid"] = process_uuid
        resp = self._sse_request(AppMeshClient._Method.GET_STREAM, path=f"/appmesh/apps/{app_name}/output/stream",
            query=query)
        end: Optional[StreamEnd] = None
        try:
            for event, payload in iter_sse_events(resp):
                if event == "stdout":
                    yield str(payload.get("output", ""))
                elif event == "end":
                    end = end_from_payload(payload)
                    break
        finally:
            resp.close()
        if end is None:
            end = StreamEnd(reason="closed")
        raise_on_error_end(end)
        return end

    def run_app_stream(
        self,
        app: Union[App, str],
        max_time: Union[int, str] = _DURATION_TWO_DAYS_ISO,
        lifecycle: Union[int, str, None] = None,
    ) -> Iterator[str]:
        """Run a one-shot application remotely and stream its stdout incrementally.

        Equivalent to run_app_nowait() + follow_output() + delete_app(); serves continuous-output
        processes (model inference, log producers) that the fully-buffered run_app()
        cannot show until completion. Like ``follow_output``, this uses the streaming
        routes (engine-native 6063, relayed by the agent REST listener 6060), so a
        ``forward_to`` target runs the app and serves its stream on the target node.

        Args:
            app: An ``App`` instance or a shell command string (same contract as run_app_nowait).
            max_time: Maximum runtime for the remote process (seconds or ISO 8601 duration).
            lifecycle: Retention window for the temporary run app (seconds or ISO 8601 duration);
                omitted means the daemon's post-exit grace governs cleanup.

        Returns:
            The generator's return value is the run's ``StreamEnd`` (``exit_code`` on a
            natural exit). The temporary application is always deleted on exit.

        Raises:
            AppMeshRequestError: The stream ended with an error.
        """
        run = self.run_app_nowait(app, max_time, lifecycle)
        follow_timeout = self._parse_duration(max_time)
        if lifecycle is not None:
            follow_timeout = max(follow_timeout, self._parse_duration(lifecycle))
        try:
            end = yield from self.follow_output(run.app_name, process_uuid=run.process_uuid, follow=True,
                timeout=follow_timeout)
        finally:
            with suppress(Exception):
                self.delete_app(run.app_name)
        return end

    def send_input(self, app_name: str, data: Union[str, bytes], close: bool = False, process_uuid: str = "") -> int:
        """Inject bytes into the stdin of a running application.

        The application must be registered with ``stdin: "pipe"``; the daemon-held write
        end makes it a conversational resource (interactive CLI, agent REPL) whose output
        is read with follow_output().

        Args:
            app_name: Name of the target application.
            data: Bytes (or text, encoded as UTF-8) to write to the process stdin.
            close: Also close the pipe write end so the process reads EOF.
            process_uuid: Restrict the write to this run; empty targets the current run.

        Returns:
            Number of bytes written.

        Raises:
            AppMeshRequestError: The stdin pipe buffer is full (retry with the
                remainder) or the write failed.
        """
        if isinstance(data, str):
            data = data.encode("utf-8")
        header = {self._HTTP_HEADER_KEY_X_INPUT_CLOSE: "true"} if close else None
        query = {"process_uuid": process_uuid} if process_uuid else None
        resp = self._request_http(
            AppMeshClient._Method.POST,
            path=f"/appmesh/apps/{app_name}/input",
            query=query,
            header=header,
            body=data,
        )
        return int(resp.json().get("bytes_written", 0))

    def run_app_nowait(
        self,
        app: Union[App, str],
        max_time: Union[int, str] = _DURATION_TWO_DAYS_ISO,
        lifecycle: Union[int, str, None] = None,
    ) -> AppRun:
        """Run an application asynchronously on a remote system without blocking the API.

        Args:
            app: An `App` instance or a shell command string.
                - If `app` is a string, it is treated as a shell command for the remote run,
                and an `App` instance is created as:
                `App({"command": "<command_string>", "shell": True})`.
                - If `app` is an `App` object, providing only the `name` attribute (without
                a command) will run an existing application; otherwise, it is treated as a new application.
            max_time: Maximum runtime for the remote process, after which the daemon kills it
                (sent as the wire query parameter ``timeout``).
                Accepts integer seconds or ISO 8601 duration format (e.g., 'P1Y2M3DT4H5M6S', 'P5W'). Defaults to `P2D`.
            lifecycle: Retention window for the temporary run app (wire query parameter
                ``lifecycle``; integer seconds or ISO 8601 duration). When omitted (default),
                the parameter is not sent and the daemon's post-exit grace applies: the run is
                purged ~60s after exit (the grace keeps output readable for late pollers). Pin a
                window explicitly only when result collection needs longer than that.

        Returns:
            ``AppRun`` handle that captures the current ``forward_to`` target so later polling can
            continue against the same cluster node.
        """
        if isinstance(app, str):
            app = App({"command": app, "shell": True})

        query = {"timeout": str(self._parse_duration(max_time))}
        if lifecycle is not None:
            query["lifecycle"] = str(self._parse_duration(lifecycle))
        resp = self._request_http(
            AppMeshClient._Method.POST,
            body=app.to_dict(),
            path="/appmesh/apps/run",
            query=query,
        )

        response_data = resp.json()
        return AppRun(self, response_data["name"], response_data["process_uuid"])

    def wait_for_run(self, run: AppRun, stdout_handler: Optional[OutputHandler] = None,
        timeout: int = 0) -> Optional[int]:
        """Wait for an asynchronous run to finish.

        Args:
            run: asynchronous run handle returned by run_app_nowait().
            stdout_handler: optional callback ``(data, position) -> None`` invoked with each
                chunk of remote stdout (``print_output_handler`` prints to console).
            timeout: wait max timeout seconds and return if not finished, 0 means wait until finished

        Returns:
            Exit code if the process finished, or ``None`` when ``timeout`` elapsed first.
            On success, this method also makes a best-effort attempt to delete the temporary run app.

        Raises:
            AppMeshConnectionError: If polling the app output fails (non-OK response).
        """
        if not run:
            return None

        last_output_position = 0
        start = datetime.now()
        interval = self._POLL_INTERVAL

        while run.process_uuid:
            app_out = self.get_app_output(
                app_name=run.app_name,
                stdout_position=last_output_position,
                stdout_index=0,
                process_uuid=run.process_uuid,
                timeout=interval,
            )

            if app_out.output and stdout_handler is not None:
                stdout_handler(app_out.output, last_output_position)

            if app_out.output_position is not None:
                last_output_position = app_out.output_position

            if app_out.exit_code is not None:
                # success
                with suppress(Exception):
                    self.delete_app(run.app_name)
                return app_out.exit_code

            if app_out.status_code != HTTPStatus.OK:
                raise AppMeshConnectionError(f"wait_for_run polling failed for '{run.app_name}' with status "
                    f"{app_out.status_code}: {app_out.output}")

            if timeout > 0 and (datetime.now() - start).total_seconds() > timeout:
                # timeout
                break

        return None

    def run_app(
        self,
        app: Union[App, str],
        max_time: Union[int, str] = _DURATION_TWO_DAYS_ISO,
        lifecycle: Union[int, str, None] = None,
        max_output_bytes: Optional[int] = None,
    ) -> Tuple[Union[int, None], str]:
        """Synchronously run an application remotely, blocking until completion, and return the result.

        If 'app' is a string, it is treated as a shell command and converted to an App instance.
        If 'app' is App object, the name attribute is used to run an existing application if specified.

        Args:
            app: An App instance or a shell command string.
                If a string, an App instance is created as:
                `appmesh.App({"command": "<command_string>", "shell": True})`
            max_time: Maximum runtime for the remote process, after which the daemon kills it
                (sent as the wire query parameter ``timeout``).
                Accepts integer seconds or ISO 8601 duration format (e.g., 'P1Y2M3DT4H5M6S', 'P5W').
            lifecycle: Retention window for the temporary run app (wire query parameter
                ``lifecycle``; integer seconds or ISO 8601 duration). When omitted (default),
                the daemon's post-exit grace purges the run shortly after completion instead of
                retaining it for a fixed window.
            max_output_bytes: Ceiling for the returned output; exceeding it raises
                ``AppMeshRequestError`` instead of returning a truncated result.

        Returns:
            ``(exit_code, stdout_text)``. ``exit_code`` is ``None`` when the server did not return
            an ``X-Exit-Code`` header.
        """
        if isinstance(app, str):
            app = App({"command": app, "shell": True})

        query = {
            "sync": "1",
            "timeout": str(self._parse_duration(max_time)),
        }
        if lifecycle is not None:
            query["lifecycle"] = str(self._parse_duration(lifecycle))
        resp = self._request_http(
            AppMeshClient._Method.POST,
            body=app.to_dict(),
            path="/appmesh/apps/run",
            query=query,
        )

        exit_code = None
        if self._HTTP_HEADER_KEY_X_EXIT_CODE in resp.headers:
            exit_code = int(resp.headers[self._HTTP_HEADER_KEY_X_EXIT_CODE])

        run_name = resp.headers.get(self._HTTP_HEADER_KEY_X_APP_NAME)
        if run_name and resp.headers.get(self._HTTP_HEADER_KEY_X_OUTPUT_TRUNCATED) == "1":
            return exit_code, self._read_truncated_run_output(resp, run_name, max_output_bytes)

        if max_output_bytes is not None and len(resp.content) > max_output_bytes:
            raise AppMeshRequestError(
                f"run output exceeds max_output_bytes={max_output_bytes} ({len(resp.content)} bytes)",
                resp.status_code,
            )

        return exit_code, resp.text

    def _read_truncated_run_output(self, first: requests.Response, run_name: str,
                                   max_output_bytes: Optional[int]) -> str:
        """Read the output pages that follow a full sync-run reply page, then drop the run."""
        content = first.content
        position = int(first.headers[self._HTTP_HEADER_KEY_X_OUTPUT_POSITION])
        complete = False

        def check_ceiling() -> None:
            if max_output_bytes is not None and len(content) > max_output_bytes:
                raise AppMeshRequestError(
                    f"run output exceeds max_output_bytes={max_output_bytes}; the rest stays readable on "
                    f"application '{run_name}' for {self._SYNC_RUN_TRUNCATED_RETENTION_SECONDS} seconds",
                    first.status_code)

        try:
            check_ceiling()
            while True:
                page = self._request_http(
                    AppMeshClient._Method.GET,
                    path=f"/appmesh/apps/{run_name}/output",
                    query={"stdout_position": str(position)},
                ).content
                content += page
                position += len(page)
                check_ceiling()
                if len(page) < self._SYNC_RUN_OUTPUT_PAGE_BYTES:
                    complete = True
                    break
        finally:
            # Best effort: the daemon removes the run when the retention ends.
            if complete:
                try:
                    self.delete_app(run_name)
                except AppMeshError as e:
                    logger.debug("Failed to remove sync run application '%s': %s", run_name, e)
        return content.decode(first.encoding or first.apparent_encoding or "utf-8", errors="replace")

    def _request_http(
        self,
        method: _Method,
        path: str,
        query: Optional[dict] = None,
        header: Optional[dict] = None,
        body=None,
        raise_on_fail: bool = True,
    ) -> requests.Response:
        """Make an HTTP request. A callable ``body`` is invoked per attempt and must
        return a closeable stream (a file opened for reading)."""
        # urljoin drops a base path prefix; keep it on the wire and in the signature.
        base = self.base_url.rstrip("/")
        url = base + path if path.startswith("/") else parse.urljoin(base, path)

        base_headers = header.copy() if header else {}
        if self.namespace and not any(key.lower() == self._HTTP_HEADER_KEY_X_NAMESPACE.lower() for key in base_headers):
            base_headers[self._HTTP_HEADER_KEY_X_NAMESPACE] = self.namespace
        caller_manages_auth = any(key.lower() == self._HTTP_HEADER_KEY_AUTH.lower() for key in base_headers)
        provider = None if caller_manages_auth else self._token_provider

        if self.forward_to:
            # Sent as given: a bare host is resolved to the server's own service port. The
            # client-side port may be a host-side mapping that does not exist on the target.
            base_headers[self._HTTP_HEADER_KEY_X_TARGET_HOST] = self.forward_to

        base_headers[self._HTTP_HEADER_KEY_USER_AGENT] = self._HTTP_USER_AGENT

        # Convert body to JSON string if it's a dict or list
        # allow_nan=False: NaN/Infinity are invalid JSON and the daemon rejects
        # them with an opaque 400; fail at the sender instead.
        if isinstance(body, (dict, list)):
            body = json.dumps(body, allow_nan=False)
            base_headers.setdefault("Content-Type", "application/json")

        # Signed requests carry a percent-only encoded query: the daemon decodes
        # %XX but keeps '+' literal, so urllib.parse.quote (never quote_plus)
        # must build the wire form — the daemon-visible decoded values must
        # equal the values that were signed. Unsigned requests keep the
        # library-default (dict) encoding.
        params = query
        signing = self._request_signature_enabled()
        if signing:
            params = request_signature.encode_query(query)
            # Prepare with requests itself and sign the prepared URL's path:
            # requests repairs the URL on send, so a separately derived wire
            # path can drift and the daemon would verify a different path.
            wire_method = "GET" if method is AppMeshClient._Method.GET_STREAM else method.value
            if method is AppMeshClient._Method.POST_STREAM:
                wire_method = "POST"
            prepared = requests.Request(method=wire_method, url=url, params=params).prepare()
            wire_path = parse.urlsplit(prepared.url).path
            url = prepared.url
            params = None  # the query is already inside the prepared URL

        # Streaming/multipart bodies cannot be assumed replayable after a 401 response.
        replayable = body is None or isinstance(body, (str, bytes, bytearray)) or callable(body)
        rejected_token = None

        try:
            for attempt in range(2):
                headers = dict(base_headers)
                bearer_token = None
                if provider is not None:
                    bearer_token = self._get_bearer_token(
                        force_refresh=attempt == 1,
                        rejected_token=rejected_token,
                    )
                    if bearer_token:
                        headers[self._HTTP_HEADER_KEY_AUTH] = f"Bearer {bearer_token}"

                # Every authenticated HTTP request carries a fresh nonce so the
                # daemon's replay protection (enforce by default) never rejects
                # callers that do not enable request signing.
                headers.setdefault("X-Nonce", uuid.uuid4().hex)
                if signing:
                    # Fresh timestamp and nonce per attempt: a retried request
                    # must not reuse a nonce the daemon may have already seen.
                    # The wire path (not the caller's raw path) is signed.
                    headers.update(self._signature_headers(method, wire_path, query, body))

                request_kwargs = {
                    "url": url,
                    "headers": headers,
                    "cert": self.ssl_client_cert,
                    "verify": self.ssl_verify,
                    "timeout": self.request_timeout,
                }

                payload = body() if callable(body) else body
                try:
                    if method == AppMeshClient._Method.GET:
                        resp = self.session.get(params=params, **request_kwargs)
                    elif method == AppMeshClient._Method.GET_STREAM:
                        resp = self.session.get(params=params, stream=True, **request_kwargs)
                    elif method == AppMeshClient._Method.POST:
                        resp = self.session.post(params=params, data=payload, **request_kwargs)
                    elif method == AppMeshClient._Method.POST_STREAM:
                        resp = self.session.post(params=params, data=payload, stream=True, **request_kwargs)
                    elif method == AppMeshClient._Method.DELETE:
                        # params is passed like on every other method so a signed
                        # DELETE+query matches the wire (the signature covers it).
                        resp = self.session.delete(params=params, **request_kwargs)
                    elif method == AppMeshClient._Method.PUT:
                        resp = self.session.put(params=params, data=payload, **request_kwargs)
                    elif method == AppMeshClient._Method.PATCH:
                        resp = self.session.patch(params=params, data=payload, **request_kwargs)
                    else:
                        raise AppMeshRequestError(f"Invalid http method: {method}")
                finally:
                    if payload is not body:
                        payload.close()

                if (
                    resp.status_code == HTTPStatus.UNAUTHORIZED
                    and attempt == 0
                    and replayable
                    and provider is not None
                    and provider.can_refresh
                    and self._should_retry_unauthorized(signing, resp)
                ):
                    rejected_token = bearer_token
                    resp.close()
                    continue

                if raise_on_fail:
                    _raise_for_response(resp)

                return resp

            raise AppMeshAuthError("TokenProvider failed to replace a rejected access token", HTTPStatus.UNAUTHORIZED)

        except requests.exceptions.RequestException as e:
            status = getattr(getattr(e, "response", None), "status_code", None)
            raise AppMeshRequestError(f"HTTP request failed: {e}{_error_detail(getattr(e, 'response', None))}", status) from e
