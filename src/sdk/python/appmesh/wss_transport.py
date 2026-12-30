"""WebSocket Secure (WSS) Transport layer handling WebSocket connections."""
__all__ = ["WSSTransport"]

import ssl
import socket
from pathlib import Path
from typing import Optional, Union, Tuple

from .exceptions import AppMeshConnectionError, AppMeshTimeoutError

try:
    from websocket import WebSocket, create_connection, WebSocketException, WebSocketTimeoutException
    from websocket._abnf import frame_buffer
except ImportError as exc:
    raise ImportError(
        "websocket-client library is required for WSS support. Install it with: pip install websocket-client"
    ) from exc


class WSSTransport:
    """WebSocket Secure (WSS) Transport layer with TLS support using synchronous websocket-client library."""

    # 160 MiB clears the daemon's 128 MiB forward-stream ceiling with headroom and
    # bounds how much a hostile peer can make the client buffer.
    WSS_MAX_BLOCK_SIZE = 160 * 1024 * 1024
    WSS_CONNECT_TIMEOUT = 30
    WSS_MESSAGE_TIMEOUT = 60

    def __init__(
        self,
        address: Tuple[str, int],
        ssl_verify: Union[bool, str],
        ssl_client_cert: Optional[Union[str, Tuple[str, str]]] = None,
        plain_transport: bool = False,
    ):
        """
        Initialize WebSocket Secure (WSS) transport with TLS configuration.

        Args:
            address: Server address as (host, port) tuple.
            ssl_verify: SSL server verification mode:
                - True: Use system CA certificates
                - False: Disable verification (insecure)
                - str: Path to custom CA bundle or directory
            ssl_client_cert: SSL client certificate:
                - str: Path to PEM file with cert and key
                - tuple: (cert_path, key_path)
            plain_transport: Dial ws:// without TLS (daemon
                SSL.SSLEnabled=false behind a gateway); TLS stays the default.
        """
        self.address = address
        self.ssl_verify = ssl_verify
        self.ssl_client_cert = ssl_client_cert
        self._plain_transport = plain_transport
        self._websocket = None
        self._connect_timeout = self.WSS_CONNECT_TIMEOUT
        self._message_timeout = self.WSS_MESSAGE_TIMEOUT
        self._bearer_token: Optional[str] = None

    def set_bearer_token(self, token: Optional[str]) -> None:
        """Set the bearer used on the next WebSocket upgrade.

        An established session keeps its pinned identity; a refreshed token is
        used automatically after reconnect.
        """
        self._bearer_token = token or None

    def __enter__(self):
        """Context manager entry."""
        if not self.connected():
            self.connect()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        """Context manager exit."""
        self.close()

    def __del__(self):
        try:
            self.close()
        except Exception:  # pylint: disable=broad-exception-caught
            pass  # suppress all exceptions

    def __str__(self) -> str:
        """Return the URI representation (ws:// when plain, wss:// otherwise)."""
        host, port = self.address
        scheme = "ws" if self._plain_transport else "wss"
        return f"{scheme}://{host}:{port}"

    def connect(self) -> None:
        """Establish WSS connection to server."""
        if self.connected():
            return

        uri = f"{self}/"
        if self._plain_transport:
            # Plain ws://: websocket-client applies sslopt only to wss URLs.
            try:
                self._websocket = create_connection(
                    uri,
                    timeout=self._connect_timeout,
                    class_=_BoundedWebSocket,
                    subprotocols=["appmesh-ws"],
                    sslopt=None,
                    header=[f"Authorization: Bearer {self._bearer_token}"] if self._bearer_token else [],
                )
            except (socket.timeout, socket.error, ssl.SSLError) as e:
                self._websocket = None
                raise AppMeshConnectionError(f"Failed to connect to {self.address}: {e}") from e
            self._websocket.settimeout(self._message_timeout)
            return

        sslopt: dict = {}

        if self.ssl_verify is not False:
            sslopt["cert_reqs"] = ssl.CERT_REQUIRED
            if isinstance(self.ssl_verify, str):
                path = Path(self.ssl_verify)
                if path.is_file():
                    sslopt["ca_certs"] = str(path)
                elif path.is_dir():
                    sslopt["ca_cert_path"] = str(path)  # websocket-client maps this to capath
                else:
                    raise ValueError(f"ssl_verify path '{self.ssl_verify}' is invalid")
        else:
            sslopt["cert_reqs"] = ssl.CERT_NONE
            sslopt["check_hostname"] = False

        if self.ssl_client_cert:
            if isinstance(self.ssl_client_cert, tuple):
                sslopt["certfile"] = self.ssl_client_cert[0]
                sslopt["keyfile"] = self.ssl_client_cert[1]
            else:
                sslopt["certfile"] = self.ssl_client_cert

        try:
            headers = [f"Authorization: Bearer {self._bearer_token}"] if self._bearer_token else []
            self._websocket = create_connection(
                uri,
                timeout=self._connect_timeout,
                class_=_BoundedWebSocket,
                subprotocols=["appmesh-ws"],
                sslopt=sslopt if sslopt else None,
                header=headers,
            )
            self._websocket.settimeout(self._message_timeout)

        except (socket.timeout, socket.error, ssl.SSLError) as e:
            self._websocket = None
            raise AppMeshConnectionError(f"Failed to connect to {self.address}: {e}") from e

    def close(self) -> None:
        """Close WebSocket connection."""
        if self._websocket:
            try:
                self._websocket.settimeout(3)
                self._websocket.close()
            except Exception:  # pylint: disable=broad-exception-caught
                pass
            finally:
                self._websocket = None

    def abort(self) -> None:
        """Abort without the closing handshake (a concurrent reader owns the socket)."""
        websocket = self._websocket
        self._websocket = None
        if websocket is None:
            return
        try:
            websocket.abort()
        except Exception:  # pylint: disable=broad-exception-caught
            pass

    @property
    def is_connected(self) -> bool:
        """Whether the websocket-client ``connected`` flag reports connected (updated on
        close/error); does NOT probe the peer with network I/O."""
        if self._websocket is None:
            return False
        try:
            if hasattr(self._websocket, "connected"):
                return self._websocket.connected
            return False
        except Exception:  # pylint: disable=broad-exception-caught
            return False

    def connected(self) -> bool:
        """Compatibility method; prefer the ``is_connected`` property."""
        return self.is_connected

    def send_message(self, data: Optional[Union[bytes, bytearray, list]]) -> None:
        """
        Send a message over WebSocket.

        Args:
            data: Message data to send. ``b""`` (empty bytes) is the canonical EOF
                signal; an empty list or ``None`` is also accepted for compatibility.

        Note:
            The WebSocket layer frames messages itself; no length header is
            added (unlike TCPTransport).
        """
        if not self._websocket:
            raise AppMeshConnectionError("Cannot send message: not connected")

        try:
            message_data = bytes(data) if data else b""
            self._websocket.send_binary(message_data)

        except socket.timeout as e:
            self.close()
            raise AppMeshConnectionError(f"Message send timeout after {self._message_timeout}s") from e
        except (ConnectionError, WebSocketException) as e:
            self.close()
            raise AppMeshConnectionError(f"WebSocket connection closed: {e}") from e
        except Exception as e:  # pylint: disable=broad-exception-caught
            self.close()
            raise AppMeshConnectionError(f"Error sending message: {e}") from e

    def receive_message(self) -> Optional[bytearray]:
        """
        Receive one application message from the WebSocket.

        Uses the high-level ``recv()`` API so that control frames (PING/PONG/CLOSE) are handled
        inside websocket-client — in particular, PING is auto-replied with PONG, which is what
        keeps long-idle subscribe connections alive against server-side ``idleTimeout``.
        Returns the data as bytearray, or an empty bytearray for EOF / non-data frames
        (falsy, matching TCPTransport's ``b""`` EOF convention).
        """
        if not self._websocket:
            raise AppMeshConnectionError("Cannot receive message: not connected")

        try:
            data = self._websocket.recv()

            if not data:
                return bytearray()
            if isinstance(data, str):
                return bytearray(data.encode("utf-8"))
            if isinstance(data, (bytes, bytearray)):
                return bytearray(data)
            raise TypeError(f"Unexpected data type from WebSocket: {type(data)}")

        except socket.timeout as e:
            raise AppMeshTimeoutError(f"Message receive timeout after {self._message_timeout}s") from e
        except WebSocketTimeoutException as e:
            raise AppMeshTimeoutError(f"WebSocket timeout: {e}") from e
        except (ConnectionError, WebSocketException) as e:
            self.close()
            raise AppMeshConnectionError(f"WebSocket connection closed: {e}") from e
        except Exception as e:  # pylint: disable=broad-exception-caught
            self.close()
            raise AppMeshConnectionError(f"Error receiving message: {e}") from e


class _BoundedFrameBuffer(frame_buffer):
    """Frame reader that rejects oversized declared lengths before the payload is read."""

    def __init__(self, recv_fn, skip_utf8_validation: bool, max_payload: int):
        super().__init__(recv_fn, skip_utf8_validation)
        self._max_payload = max_payload

    def recv_length(self) -> None:
        super().recv_length()
        if self.length > self._max_payload:
            raise AppMeshConnectionError(f"Message size {self.length} exceeds maximum {self._max_payload}")


class _BoundedWebSocket(WebSocket):
    """WebSocket using _BoundedFrameBuffer (websocket-client has no receive size cap)."""

    def __init__(self, **options):
        super().__init__(**options)
        self.frame_buffer = _BoundedFrameBuffer(
            self._recv, options.get("skip_utf8_validation", False), WSSTransport.WSS_MAX_BLOCK_SIZE
        )
