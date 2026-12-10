# tcp_transport.py
"""TCP Transport layer handling socket connections."""
__all__ = ["TCPTransport"]

import logging
import select
import socket
import ssl
import struct
import threading
from pathlib import Path
from typing import Optional, Union, Tuple

from .exceptions import AppMeshConnectionError

logger = logging.getLogger(__name__)


class TCPTransport:
    """TCP Transport layer with TLS support."""

    # Message framing header: two big-endian unsigned 32-bit integers
    # (magic number 0x07C707F8 followed by body length), 8 bytes total.
    # Must match the C++ service implementation.
    TCP_MESSAGE_HEADER_LENGTH = 8
    TCP_MESSAGE_MAGIC = 0x07C707F8  # Magic number
    TCP_MAX_BLOCK_SIZE = 1024 * 1024 * 1024  # 1 GB
    TCP_RECV_CHUNK_SIZE = 64 * 1024  # per non-blocking read

    def __init__(
        self,
        address: Tuple[str, int],
        ssl_verify: Union[bool, str],
        ssl_client_cert: Optional[Union[str, Tuple[str, str]]] = None,
        plain_transport: bool = False,
    ):
        """
        Initialize TCP transport with TLS configuration.

        Args:
            address: Server address as (host, port) tuple.
            ssl_verify: SSL server verification mode:
                - True: Use system CA certificates
                - False:  Disable verification (insecure)
                - str: Path to custom CA bundle or directory
            ssl_client_cert: SSL client certificate:
                - str: Path to PEM file with cert and key
                - tuple: (cert_path, key_path)
            plain_transport: Speak plaintext frames (daemon SSL.SSLEnabled=false
                behind a gateway); TLS stays the default.

        Note:
            TCP connections require an explicit full-chain CA specification for certificate validation,
            unlike HTTP, which can retrieve intermediate certificates automatically.
        """
        self.address = address
        self._plain_transport = plain_transport
        self.ssl_verify = ssl_verify
        self.ssl_client_cert = ssl_client_cert
        self._socket: Optional[Union[ssl.SSLSocket, socket.socket]] = None
        # OpenSSL SSL objects are not thread-safe: the demuxer reader shares this
        # socket with request writers, so every SSL call runs under this lock.
        self._io_lock = threading.Lock()
        self._recv_buffer = bytearray()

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
        """Return TCP URI representation."""
        scheme = "tcp" if self._plain_transport else ("tcps" if self.ssl_verify else "tcp")
        host, port = self.address
        return f"{scheme}://{host}:{port}"

    def connect(self) -> None:
        """Establish a TLS connection, or a plain TCP connection when constructed with plain_transport=True."""
        # Create a TCP socket
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setblocking(True)

        try:
            if self._plain_transport:
                sock.connect(self.address)
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                sock.setblocking(False)
                self._recv_buffer.clear()
                self._socket = sock
                return
            context = self._create_ssl_context()
            # Wrap the socket with SSL/TLS
            ssl_socket = context.wrap_socket(sock, server_hostname=self.address[0])
            ssl_socket.connect(self.address)
            # Disable Nagle's algorithm
            ssl_socket.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            # Non-blocking I/O keeps the lock from spanning a peer wait.
            ssl_socket.setblocking(False)
            self._recv_buffer.clear()
            self._socket = ssl_socket
        except (socket.error, ssl.SSLError) as e:
            sock.close()
            raise AppMeshConnectionError(f"Failed to connect to {self.address}: {e}") from e

    def _create_ssl_context(self) -> ssl.SSLContext:
        """Create and configure SSL context."""
        context = ssl.create_default_context(ssl.Purpose.SERVER_AUTH)

        # Set minimum TLS version
        if hasattr(context, "minimum_version"):
            context.minimum_version = ssl.TLSVersion.TLSv1_2
        else:
            context.options |= ssl.OP_NO_TLSv1 | ssl.OP_NO_TLSv1_1

        # Configure SSL verification
        if not self.ssl_verify:
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
        else:
            context.verify_mode = ssl.CERT_REQUIRED  # Require certificate verification
            context.load_default_certs()  # Load system's default CA certificates

            if isinstance(self.ssl_verify, str):
                path = Path(self.ssl_verify)
                if path.is_file():
                    # Load custom CA certificate file
                    context.load_verify_locations(cafile=str(path))
                elif path.is_dir():
                    # Load CA certificates from directory
                    context.load_verify_locations(capath=str(path))
                else:
                    raise ValueError(f"ssl_verify path '{self.ssl_verify}' is invalid")

        # Load client certificate if provided
        if self.ssl_client_cert:
            if isinstance(self.ssl_client_cert, tuple):
                # Separate cert and key files
                context.load_cert_chain(certfile=self.ssl_client_cert[0], keyfile=self.ssl_client_cert[1])
            else:
                # Cert and key in the same PEM file
                context.load_cert_chain(certfile=self.ssl_client_cert)

        return context

    def close(self) -> None:
        """Close socket"""
        # Detach first: the reader thread woken by shutdown() may close() concurrently.
        sock, self._socket = self._socket, None
        if sock is None:
            return
        try:
            # close() alone does not wake a thread blocked in recv on Linux.
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            sock.close()
        except Exception as e:
            logger.warning("Error closing socket: %s", e)

    @property
    def is_connected(self) -> bool:
        """Whether the transport holds an open socket object. Local state only — does NOT
        probe the peer, so a server-dropped connection may report ``True`` until the next I/O fails."""
        return self._socket is not None

    def connected(self) -> bool:
        """Compatibility method; prefer the ``is_connected`` property (local socket state only)."""
        return self.is_connected

    def send_message(self, data: Optional[Union[bytes, bytearray, list]]) -> None:
        """
        Send a message with prefixed header.

        Args:
            data: Message data to send. ``b""`` (empty bytes) is the canonical EOF
                signal; an empty list or ``None`` is also accepted for compatibility.
        """
        sock = self._socket
        if not sock:
            raise AppMeshConnectionError("Cannot send message: not connected")

        try:
            length = len(data) if data else 0
            # Pack the header into 8 bytes using big-endian format
            header = struct.pack("!II", self.TCP_MESSAGE_MAGIC, length)
            with self._io_lock:
                # close() may have run between the check above and lock acquisition.
                if self._socket is not sock:
                    raise AppMeshConnectionError("Cannot send message: not connected")
                self._send_all(sock, header)
                if length > 0:
                    self._send_all(sock, data)
        except (socket.error, ssl.SSLError) as e:
            self.close()
            raise AppMeshConnectionError(f"Error sending message: {e}") from e

    def _send_all(self, sock: Union[ssl.SSLSocket, socket.socket], data) -> None:
        """Send all bytes on a non-blocking socket (caller holds the I/O lock)."""
        view = memoryview(data)
        while view:
            try:
                sent = sock.send(view)
            except (ssl.SSLWantWriteError, ssl.SSLWantReadError):
                select.select([sock], [sock], [], 0.5)
                continue
            if sent <= 0:
                raise ConnectionResetError("send returned 0")
            view = view[sent:]

    def receive_message(self) -> bytes:
        """
        Receive a message with prefixed header.

        Returns:
            Message data, or ``b""`` for a zero-length EOF frame (earlier releases
            returned ``None``; both are falsy).
        """
        sock = self._socket
        if not sock:
            raise AppMeshConnectionError("Cannot receive message: not connected")

        try:
            while True:
                frame = self._pop_frame()
                if frame is not None:
                    return frame
                # Wait outside the lock: an idle reader must not stall writers.
                if not self._wait_readable(sock):
                    raise AppMeshConnectionError("Cannot receive message: not connected")
                with self._io_lock:
                    if self._socket is not sock:
                        raise AppMeshConnectionError("Cannot receive message: not connected")
                    try:
                        chunk = sock.recv(self.TCP_RECV_CHUNK_SIZE)
                    except ssl.SSLWantReadError:
                        continue
                    except ssl.SSLWantWriteError:
                        # TLS post-handshake exchange needs a write first.
                        select.select([sock], [sock], [], 0.5)
                        continue
                    if not chunk:
                        raise EOFError("Connection closed by peer")
                    self._recv_buffer.extend(chunk)

        except (socket.error, ssl.SSLError, EOFError, ValueError) as e:
            self.close()
            raise AppMeshConnectionError(f"Error receiving message: {e}") from e

    def _pop_frame(self) -> Optional[bytes]:
        """Return one complete frame from the receive buffer, or None when incomplete."""
        if len(self._recv_buffer) < self.TCP_MESSAGE_HEADER_LENGTH:
            return None
        magic, length = struct.unpack("!II", self._recv_buffer[:self.TCP_MESSAGE_HEADER_LENGTH])
        if magic != self.TCP_MESSAGE_MAGIC:
            raise ValueError(f"Invalid magic number: 0x{magic:X}")
        if length > self.TCP_MAX_BLOCK_SIZE:
            raise ValueError(f"Message size {length} exceeds maximum {self.TCP_MAX_BLOCK_SIZE}")
        total = self.TCP_MESSAGE_HEADER_LENGTH + length
        if len(self._recv_buffer) < total:
            return None
        frame = bytes(self._recv_buffer[self.TCP_MESSAGE_HEADER_LENGTH:total])
        del self._recv_buffer[:total]
        return frame

    def _wait_readable(self, sock: Union[ssl.SSLSocket, socket.socket]) -> bool:
        """Block until data is readable; False when the connection was closed.

        Polls at most every 0.5s to notice a concurrent close().
        """
        while self._socket is sock:
            try:
                # SSL can hold decrypted bytes that select() cannot see.
                if isinstance(sock, ssl.SSLSocket) and sock.pending():
                    return True
                readable, _, _ = select.select([sock], [], [], 0.5)
            except (OSError, ValueError):
                return False
            if readable:
                return True
        return False
