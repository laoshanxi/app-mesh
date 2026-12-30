"""Unit coverage for the WSS transport receive frame-size cap (no daemon needed)."""

import socket
import struct
import unittest
from unittest import mock

from appmesh.exceptions import AppMeshConnectionError
from appmesh.wss_transport import WSSTransport, _BoundedWebSocket


class TestWSSMaxFrameSize(unittest.TestCase):
    """A frame whose declared payload length exceeds the cap is rejected before the
    payload is read off the socket, so a hostile peer cannot make the client buffer it."""

    def _wire_transport(self, receive_sock):
        """Build a transport over a raw socket pair, bypassing the WS handshake."""
        transport = WSSTransport(("127.0.0.1", 1), ssl_verify=False)
        websocket = _BoundedWebSocket(sslopt=None)
        websocket.sock = receive_sock
        transport._websocket = websocket
        return transport

    def test_cap_matches_daemon_forward_ceiling(self):
        """160 MiB clears the daemon's 128 MiB forward-stream ceiling with headroom."""
        self.assertEqual(160 * 1024 * 1024, WSSTransport.WSS_MAX_BLOCK_SIZE)

    def test_connect_wires_the_bounded_websocket(self):
        transport = WSSTransport(("127.0.0.1", 1), ssl_verify=False, plain_transport=True)
        with mock.patch("appmesh.wss_transport.create_connection") as create:
            create.return_value = mock.Mock()
            transport.connect()
        self.assertIs(_BoundedWebSocket, create.call_args.kwargs["class_"])

    def test_receive_rejects_oversized_declared_length(self):
        cap = WSSTransport.WSS_MAX_BLOCK_SIZE
        server, client = socket.socketpair()
        transport = self._wire_transport(client)
        try:
            # Binary frame (0x82) with 64-bit declared length one byte over the cap;
            # the declared length is checked before the payload bytes are requested.
            server.sendall(b"\x82\x7f" + struct.pack("!Q", cap + 1))
            with self.assertRaises(AppMeshConnectionError) as ctx:
                transport.receive_message()
            self.assertIn("exceeds maximum", str(ctx.exception))
        finally:
            server.close()
            client.close()

    def test_receive_delivers_frame_within_cap(self):
        server, client = socket.socketpair()
        transport = self._wire_transport(client)
        try:
            server.sendall(b"\x82\x0bhello frame")
            self.assertEqual(bytearray(b"hello frame"), transport.receive_message())
        finally:
            server.close()
            client.close()


if __name__ == "__main__":
    unittest.main()
