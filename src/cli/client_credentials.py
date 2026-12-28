"""OAuth client_credentials TokenProvider for the container agent scripts.

The container agent image installs the published appmesh SDK from PyPI, so this
provider stays inside the script directory and depends only on the SDK's
TokenProvider contract plus requests. It reads the launcher's machine client
credential file (client_id= / secret=) on every grant, so a secret rotation
takes effect without a restart.
"""

import threading
import time

import requests
from appmesh import TokenProvider


class ClientCredentialsProvider(TokenProvider):
    """Mint and refresh access tokens with a confidential OAuth client."""

    def __init__(self, token_url, credential_file, ssl_verify=True, timeout=(5, 10)):
        self.token_url = token_url
        self.credential_file = credential_file
        self.ssl_verify = ssl_verify
        self.timeout = timeout
        self.scope = "audience:server:client_id:appmesh-api"
        self._lock = threading.RLock()
        self._token = None
        self._refresh_at = None
        self._dead = False
        # Fail early on an unreadable or incomplete credential file.
        self._read_credential()

    def _read_credential(self):
        try:
            with open(self.credential_file, "r", encoding="utf-8") as handle:
                lines = handle.read().splitlines()
        except OSError as exc:
            raise RuntimeError(f"credential file is not readable: {self.credential_file}") from exc
        values = {}
        for line in lines:
            if "=" in line:
                key, value = line.split("=", 1)
                values[key] = value.strip()
        client_id = values.get("client_id", "")
        secret = values.get("secret", "")
        if not client_id or not secret:
            raise RuntimeError(f"credential file must contain client_id and secret: {self.credential_file}")
        return client_id, secret

    @property
    def can_refresh(self):
        with self._lock:
            return not self._dead

    def get_access_token(self):
        with self._lock:
            if self._token and (self._refresh_at is None or time.monotonic() < self._refresh_at):
                return self._token
            if self._dead:
                return self._token
            return self._renew()

    def refresh_access_token(self, rejected_token=None):
        with self._lock:
            if rejected_token and self._token and self._token != rejected_token:
                return self._token
            return self._renew()

    def _renew(self):
        if self._dead:
            raise RuntimeError("The client_credentials grant is dead; check the client credential")
        client_id, secret = self._read_credential()
        try:
            response = requests.post(
                self.token_url,
                data={"grant_type": "client_credentials", "scope": self.scope},
                auth=(client_id, secret),
                verify=self.ssl_verify,
                timeout=self.timeout,
            )
        except requests.RequestException as exc:
            raise RuntimeError(f"Token request failed: {exc}") from exc
        if not response.ok:
            code = "oauth_request_failed"
            try:
                code = response.json().get("error") or code
            except ValueError:
                pass
            if code in ("invalid_client", "unauthorized_client"):
                self._dead = True
                self._token = None
                self._refresh_at = None
            raise RuntimeError(f"Token request rejected ({response.status_code}): {code}")
        try:
            payload = response.json()
        except ValueError as exc:
            raise RuntimeError("Authentication service returned a non-JSON token response") from exc
        token = payload.get("access_token")
        if not isinstance(token, str) or not token:
            raise RuntimeError("Token response has no access_token")
        lifetime = payload.get("expires_in")
        refresh_at = None
        if lifetime is not None:
            seconds = float(lifetime)
            refresh_at = time.monotonic() + max(seconds - max(30.0, seconds * 0.1), 0.0)
        self._token = token
        self._refresh_at = refresh_at
        return token

    def clear(self):
        with self._lock:
            self._token = None
            self._refresh_at = None
