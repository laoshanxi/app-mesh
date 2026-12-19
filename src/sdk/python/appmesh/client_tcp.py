# client_tcp.py
# pylint: disable=line-too-long,broad-exception-raised,broad-exception-caught,import-outside-toplevel,protected-access

# Standard library imports
from http import HTTPStatus
import socket
from pathlib import Path
from typing import Optional, Tuple, Union
from urllib import parse

# Local imports
from .client_http import AppMeshClient
from .exceptions import AppMeshRequestError
from .tcp_messages import ResponseMessage
from .tcp_transport import TCPTransport
from .token_provider import TokenProvider
from .transport_mixin import TransportClientMixin


class AppMeshClientTCP(TransportClientMixin, AppMeshClient):
    """
    App Mesh client over TCP.

    Same API as ``AppMeshClient`` but overrides file up/download to use a TCP
    side channel for faster large-file transfers, and supports event subscription.

    Methods:
        # Overridden for the TCP transport
        - download_file()
        - upload_file()
        - register_app()        # subscribe atomically when the app starts
        - wait_for_run()        # subscribe-based output streaming
        - close()

        # Event Subscription (TCP/WSS only)
        - subscribe()
        - unsubscribe()

        Inherits all other methods from AppMeshClient.

    Example:
        >>> from appmesh import AppMeshClientTCP
        >>> client = AppMeshClientTCP(bearer_token="access-token")
        >>> client.download_file("/tmp/os-release", "os-release")
    """

    # TLS-optimized chunk size, leaves room for TLS overhead within the 16 KB limit
    _TCP_BLOCK_SIZE = 16 * 1024 - 128
    _HTTP_USER_AGENT_TRANSPORT = "appmesh/python/tcp"
    _HTTP_HEADER_KEY_X_SEND_FILE_SOCKET = "X-Send-File-Socket"
    _HTTP_HEADER_KEY_X_RECV_FILE_SOCKET = "X-Recv-File-Socket"

    def __init__(
        self,
        tcp_address: Tuple[str, int] = ("127.0.0.1", 6062),
        ssl_verify: Union[bool, str, None] = None,
        ssl_client_cert: Optional[Union[str, Tuple[str, str]]] = None,
        *,
        plain_transport: bool = False,
        rest_port: Optional[int] = None,
        agent_port: int = 6060,
        bearer_token: Optional[str] = None,
        token_provider: Optional[TokenProvider] = None,
        api_key: Optional[str] = None,
        api_secret: Optional[str] = None,
        namespace: Optional[str] = None,
    ):
        """Construct a TCP transport client that reuses the standard App Mesh client API.

        Args:
            tcp_address: Server address as (host, port) tuple, defaults to ("127.0.0.1", 6062).
            ssl_verify: SSL certificate verification behavior. Can be None, True, False, or a path to CA bundle.
              - None (default): Auto — use the App Mesh CA bundle if installed, otherwise system CAs
              - True: Use system CA certificates (e.g., /etc/ssl/certs/ on Linux)
              - False:  Disable verification (insecure, must be requested explicitly)
              - str: Path to custom CA bundle or directory (must exist)
            ssl_client_cert: SSL client certificate:
              - str: Path to single PEM with cert+key
              - tuple: (cert_path, key_path)
            plain_transport: Dial plaintext TCP instead of TLS.
            rest_port: Port of the engine's native HTTPS listener (the WSS port) on the
              same daemon, used by the streaming side channel (follow_output /
              run_task_stream / run_app_stream) for local streams; default 6063.
            agent_port: Port of the agent REST listener on the same host, used by the
              streaming side channel when ``forward_to`` is set: the engine listener
              does not stream through node forwarding, the agent relays it; default 6060.
            bearer_token: Caller-owned access token.
            token_provider: Provider that supplies and refreshes access tokens.
            api_key: API key id for opt-in HMAC request signing (see
              ``AppMeshClient.enable_request_signature``); requires ``api_secret``.
            api_secret: API key secret. Signing activates only when both are set.
            namespace: Default namespace sent as ``X-AppMesh-Namespace``.

        Note:
            TCP connections require an explicit full-chain CA specification for certificate validation,
            unlike HTTP, which can retrieve intermediate certificates automatically.
        """
        if plain_transport and ssl_verify is None:
            ssl_verify = False  # plaintext dials no CA, like the Go/Rust transports
        ssl_verify = AppMeshClient._resolve_ssl_verify(ssl_verify)
        self.tcp_transport = TCPTransport(
            address=tcp_address, ssl_verify=ssl_verify, ssl_client_cert=ssl_client_cert, plain_transport=plain_transport
        )
        self._transport_client_addr = socket.gethostname()
        self._transport_name = "Socket"
        # The SSE side channel (_sse_request) dials the daemon's native listener (the
        # WSS port) on the same host; deployments with shifted ports pass rest_port. A
        # forwarded stream dials the agent REST listener instead (it relays X-Target-Host).
        host = tcp_address[0]
        scheme = "http" if plain_transport else "https"
        self._agent_base_url = f"{scheme}://{host}:{agent_port}"
        super().__init__(
            base_url=f"{'http' if plain_transport else 'https'}://{host}:{rest_port or 6063}",
            ssl_verify=ssl_verify,
            ssl_client_cert=ssl_client_cert,
            bearer_token=bearer_token,
            token_provider=token_provider,
            api_key=api_key,
            api_secret=api_secret,
            namespace=namespace,
        )

    @property
    def _transport(self):
        """Return the TCP transport instance."""
        return self.tcp_transport

    def close(self) -> None:
        """Close the connection and release resources."""
        if self._demuxer:
            self._demuxer.stop()
        if hasattr(self, "tcp_transport") and self.tcp_transport:
            # Wakes the demuxer reader (blocked in recv) before the join below.
            self.tcp_transport.close()
            self.tcp_transport = None
        if self._demuxer:
            self._demuxer.join()
            self._demuxer = None
        return super().close()

    def __del__(self):
        """Ensure resources are properly released when the object is garbage collected."""
        try:
            self.close()
        except Exception:  # pylint: disable=broad-exception-caught
            pass  # suppress all exceptions

    def _has_active_demuxer(self) -> bool:
        return bool(self._demuxer and self._demuxer._running)

    def _new_file_transport(self) -> TCPTransport:
        # Dedicated connection avoids racing the running demuxer reader for raw chunk frames.
        return TCPTransport(
            address=self.tcp_transport.address,
            ssl_verify=self.tcp_transport.ssl_verify,
            ssl_client_cert=self.tcp_transport.ssl_client_cert,
            plain_transport=self.tcp_transport._plain_transport,
        )

    def download_file(self, remote_file: str, local_file: Optional[str] = None, preserve_permissions: bool = False) -> None:
        """Copy a remote file to local through the TCP file-socket side channel.

        Args:
            remote_file: Remote file path.
            local_file: Local destination path; defaults to the remote file's basename.
            preserve_permissions: Apply remote file permissions/ownership locally on a best-effort basis.
        """
        if not local_file:
            local_file = Path(remote_file).name
        header = {
            AppMeshClient._HTTP_HEADER_KEY_X_FILE_PATH: parse.quote(remote_file),
            self._HTTP_HEADER_KEY_X_RECV_FILE_SOCKET: "true",
        }
        ephemeral = self._new_file_transport() if self._has_active_demuxer() else None
        transport = ephemeral or self.tcp_transport
        try:
            if ephemeral is not None:
                resp = self._request_on_transport(
                    AppMeshClient._Method.GET, path="/appmesh/files", header=header, transport=ephemeral
                )
            else:
                resp = self._request_http(AppMeshClient._Method.GET, path="/appmesh/files", header=header)

            if self._HTTP_HEADER_KEY_X_RECV_FILE_SOCKET not in resp.headers:
                raise ValueError(
                    f"Server did not respond with socket transfer option: {self._HTTP_HEADER_KEY_X_RECV_FILE_SOCKET}"
                )

            local_path = Path(local_file)
            with local_path.open("wb") as fp:
                while True:
                    chunk_data = transport.receive_message()
                    if not chunk_data:
                        break
                    fp.write(chunk_data)

            if preserve_permissions:
                AppMeshClient._apply_file_attributes(local_path, resp.headers)
        finally:
            if ephemeral is not None:
                ephemeral.close()

    def upload_file(
        self,
        local_file: str,
        remote_file: Optional[str] = None,
        preserve_permissions: bool = False,
        overwrite: bool = False,
    ) -> None:
        """Upload a local file to the remote server through the TCP file-socket side channel.

        Args:
            local_file: Local file path.
            remote_file: Remote destination path; defaults to the local file's basename.
            preserve_permissions: Send local file permissions/ownership metadata when available.
            overwrite: Replace an existing remote file; the default keeps the server's 409 refusal.
        """
        if not remote_file:
            remote_file = Path(local_file).name
        local_path = Path(local_file)
        if not local_path.exists():
            raise FileNotFoundError(f"Local file not found: {local_file}")

        header = {
            AppMeshClient._HTTP_HEADER_KEY_X_FILE_PATH: parse.quote(remote_file),
            "Content-Type": "application/octet-stream",
            self._HTTP_HEADER_KEY_X_SEND_FILE_SOCKET: "true",
            "X-File-Upload-Ack": "true",
        }
        if overwrite:
            header[AppMeshClient._HTTP_HEADER_KEY_X_FILE_OVERWRITE] = "true"
        if preserve_permissions:
            header.update(AppMeshClient._get_file_attributes(local_path))

        ephemeral = self._new_file_transport() if self._has_active_demuxer() else None
        transport = ephemeral or self.tcp_transport
        try:
            if ephemeral is not None:
                resp = self._request_on_transport(
                    AppMeshClient._Method.POST, path="/appmesh/files", header=header, transport=ephemeral
                )
            else:
                resp = self._request_http(AppMeshClient._Method.POST, path="/appmesh/files", header=header)

            if self._HTTP_HEADER_KEY_X_SEND_FILE_SOCKET not in resp.headers:
                raise ValueError(
                    f"Server did not respond with socket transfer option: {self._HTTP_HEADER_KEY_X_SEND_FILE_SOCKET}"
                )

            with local_path.open("rb") as fp:
                while True:
                    chunk_data = fp.read(self._TCP_BLOCK_SIZE)
                    if not chunk_data:
                        transport.send_message(b"")  # EOF signal
                        break
                    transport.send_message(chunk_data)

            if resp.headers.get("X-File-Upload-Ack", "").lower() == "true":
                ack_raw = transport.receive_message()
                if not ack_raw:
                    raise AppMeshRequestError("Upload commit failed: connection closed before acknowledgment")
                ack = ResponseMessage.from_bytes(ack_raw)
                if ack.http_status != HTTPStatus.OK:
                    ack_body = (
                        ack.body.decode("utf-8", errors="replace")
                        if isinstance(ack.body, (bytes, bytearray))
                        else str(ack.body or "")
                    )
                    raise AppMeshRequestError(f"HTTP {ack.http_status}: {ack_body}", ack.http_status)
        finally:
            if ephemeral is not None:
                ephemeral.close()
