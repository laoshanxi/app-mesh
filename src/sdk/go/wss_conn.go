package appmesh

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/coder/websocket"
)

// WSSConnection wraps a websocket connection for binary message exchange.
type WSSConnection struct {
	conn      *websocket.Conn
	localAddr net.Addr
	muConn    sync.Mutex
	muSend    sync.Mutex
	muRead    sync.Mutex
}

// currentConn returns the live connection, or nil when it was never established
// or already closed. Callers must not hold muConn while using the result.
func (w *WSSConnection) currentConn() *websocket.Conn {
	w.muConn.Lock()
	defer w.muConn.Unlock()
	return w.conn
}

// NewWSSConnection returns an empty connection wrapper.
func NewWSSConnection() *WSSConnection {
	return &WSSConnection{}
}

// ensureWScheme maps https/http URL schemes onto the wss/ws WebSocket schemes.
func ensureWScheme(u *url.URL) {
	switch u.Scheme {
	case "https":
		u.Scheme = "wss"
	case "http":
		u.Scheme = "ws"
	}
}

// Connect establishes a WSS connection to the given address (url.URL expected).
// sslClientCert and sslClientCertKey may be empty. sslCAPath may be empty to skip verification.
func (w *WSSConnection) Connect(u *url.URL, sslClientCert, sslClientCertKey, sslCAPath, bearerToken string) error {
	tlsConf := &tls.Config{
		MinVersion: tls.VersionTLS12,
	}
	switch sslCAPath {
	case caSystemTrust:
		// Verify against the system trust store (RootCAs left nil); see caSystemTrust.
	case "":
		tlsConf.InsecureSkipVerify = true
	default:
		caPool, err := LoadCA(sslCAPath)
		if err != nil {
			return fmt.Errorf("failed to load CA: %w", err)
		}
		tlsConf.RootCAs = caPool
	}

	if sslClientCert != "" && sslClientCertKey != "" {
		cert, err := LoadCertificatePair(sslClientCert, sslClientCertKey)
		if err != nil {
			return fmt.Errorf("failed to load client cert: %w", err)
		}
		tlsConf.Certificates = []tls.Certificate{cert}
	}

	// coder/websocket keeps the dialed socket private; record the local
	// address in the transport's dial so ClientAddress keeps working.
	dialer := &net.Dialer{Timeout: 30 * time.Second}
	var addrMu sync.Mutex
	var localAddr net.Addr
	transport := &http.Transport{
		Proxy:           http.ProxyFromEnvironment,
		TLSClientConfig: tlsConf,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			conn, err := dialer.DialContext(ctx, network, addr)
			if err == nil {
				addrMu.Lock()
				localAddr = conn.LocalAddr()
				addrMu.Unlock()
			}
			return conn, err
		},
	}

	// Ensure scheme is wss:// or ws:// depending on tls config
	ensureWScheme(u)

	headers := http.Header{}
	if bearerToken != "" {
		headers.Set(headerAuthorization, headerBearerSpace+bearerToken)
	}
	// The context deadline bounds the whole handshake (gorilla's HandshakeTimeout).
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	conn, _, err := websocket.Dial(ctx, u.String(), &websocket.DialOptions{
		HTTPClient: &http.Client{Transport: transport},
		HTTPHeader: headers,
		// Request sub-protocol used by the server
		Subprotocols: []string{"appmesh-ws"},
	})
	if err != nil {
		return fmt.Errorf("failed to dial wss %s: %w", u.String(), err)
	}
	// 160 MiB clears the daemon's 128 MiB forward ceiling (gorilla defaulted to no read limit).
	conn.SetReadLimit(160 << 20)

	w.muConn.Lock()
	w.conn = conn
	addrMu.Lock()
	w.localAddr = localAddr
	addrMu.Unlock()
	w.muConn.Unlock()
	return nil
}

// ReadMessage reads a single binary message from the websocket. Empty message returns nil slice.
func (w *WSSConnection) ReadMessage() ([]byte, error) {
	w.muRead.Lock()
	defer w.muRead.Unlock()

	conn := w.currentConn()
	if conn == nil {
		return nil, fmt.Errorf("not connected")
	}

	// Read returns the message type and payload
	mt, data, err := conn.Read(context.Background())
	if err != nil {
		// The websocket is dead after any read error (Close frame, IO failure).
		// Drop it so Connected() reports false and the next request reconnects
		// instead of failing on the stale connection forever.
		w.Close()
		return nil, err
	}
	// Treat text frames as UTF-8 bytes, binary frames as-is
	if mt == websocket.MessageText || mt == websocket.MessageBinary {
		if len(data) == 0 {
			return []byte{}, nil
		}
		return data, nil
	}
	return nil, fmt.Errorf("unsupported message type: %d", mt)
}

// SendMessage sends a single binary message. Empty buffer is used as EOF marker.
func (w *WSSConnection) SendMessage(ctx context.Context, buffer []byte) error {
	w.muSend.Lock()
	defer w.muSend.Unlock()

	conn := w.currentConn()
	if conn == nil {
		return fmt.Errorf("not connected")
	}

	// Use MessageBinary for bytes
	dataToSend := buffer
	if dataToSend == nil {
		dataToSend = []byte{}
	}

	if err := conn.Write(ctx, websocket.MessageBinary, dataToSend); err != nil {
		// The websocket is unusable after a write failure; drop it so
		// Connected() reports false and the next request re-dials instead of
		// failing on the stale connection forever.
		w.Close()
		return err
	}
	return nil
}

// Ping sends a WebSocket ping to keep the connection alive through the
// server's idle timeout (a long-poll request carries no data for minutes).
// The demuxer's read loop answers the peer's pong.
func (w *WSSConnection) Ping() error {
	w.muSend.Lock()
	defer w.muSend.Unlock()

	conn := w.currentConn()
	if conn == nil {
		return fmt.Errorf("not connected")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return conn.Ping(ctx)
}

// Close closes the websocket connection.
func (w *WSSConnection) Close() {
	w.muConn.Lock()
	defer w.muConn.Unlock()
	if w.conn != nil {
		_ = w.conn.Close(websocket.StatusNormalClosure, "")
		w.conn = nil
		w.localAddr = nil
	}
}

// Connected returns whether the websocket is present.
func (w *WSSConnection) Connected() bool {
	return w.currentConn() != nil
}

// ClientAddress returns local address string if available.
func (w *WSSConnection) ClientAddress() string {
	w.muConn.Lock()
	defer w.muConn.Unlock()
	if w.localAddr != nil {
		return w.localAddr.String()
	}
	return ""
}
