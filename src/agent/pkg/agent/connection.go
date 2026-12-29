package agent

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/laoshanxi/app-mesh/src/agent/pkg/config"
	appmesh "github.com/laoshanxi/app-mesh/src/sdk/go"
)

var (
	remoteConnections      sync.Map
	remoteConnectionsMutex sync.Mutex

	lastTCPDialWarnNs atomic.Int64
)

func warnTCPDialFallback(dialErr error) {
	if last := lastTCPDialWarnNs.Load(); last == 0 || time.Since(time.Unix(0, last)) > time.Minute {
		lastTCPDialWarnNs.Store(time.Now().UnixNano())
		logger.Warnf("TCP connect to local daemon <%s> failed (%v), trying WSS <%s>", localTCPAddr, dialErr, localWSSAddr)
	} else {
		logger.Debugf("TCP connect to local daemon <%s> failed (%v), using WSS <%s>", localTCPAddr, dialErr, localWSSAddr)
	}
}

type Connection struct {
	key string
	messageConnection

	pending      map[string]chan *Response
	pendingMu    sync.Mutex
	atomicSendMu sync.Mutex

	closed    chan struct{}
	closeOnce sync.Once
}

type messageConnection interface {
	ReadMessage() ([]byte, error)
	SendMessage(ctx context.Context, buffer []byte) error
	Close()
	ClientAddress() string
}

func getOrCreatePooled(key string, dial func() (*Connection, error), startServices func(*Connection)) (*Connection,
	error) {
	if conn, ok := remoteConnections.Load(key); ok {
		return conn.(*Connection), nil
	}

	remoteConnectionsMutex.Lock()
	defer remoteConnectionsMutex.Unlock()

	if conn, ok := remoteConnections.Load(key); ok {
		return conn.(*Connection), nil
	}

	conn, err := dial()
	if err != nil {
		return nil, err
	}

	remoteConnections.Store(key, conn)
	startServices(conn)
	return conn, nil
}

func getOrCreateConnection(tcpAddress net.Addr, verifyServer, allowError bool) (*Connection, error) {
	key := "tcp://" + tcpAddress.String()
	return getOrCreatePooled(key,
		func() (*Connection, error) { return dialTCPConnection(tcpAddress, verifyServer) },
		func(conn *Connection) {
			go func() {
				logger.Infof("Monitoring response from: %s", tcpAddress)
				MonitorConnectionResponse(conn, allowError)
			}()
		})
}

func resolveTLSMaterial(verifyServer bool) (clientCert, clientCertKey, caPath string) {
	clientCert = config.ConfigData.REST.SSL.SSLClientCertificateFile
	clientCertKey = config.ConfigData.REST.SSL.SSLClientCertificateKeyFile
	caPath = config.ConfigData.REST.SSL.SSLCAPath
	if !verifyServer {
		caPath = appmesh.InsecureCAPath
	}
	return clientCert, clientCertKey, caPath
}

func dialTCPConnection(tcpAddress net.Addr, verifyServer bool) (*Connection, error) {
	sConn := &Connection{
		key:               "tcp://" + tcpAddress.String(),
		messageConnection: appmesh.NewTCPConnection(),
		pending:           make(map[string]chan *Response),
		closed:            make(chan struct{}),
	}

	plain := !config.ConfigData.REST.SSL.Enabled()
	clientCert, clientCertKey, caPath := resolveTLSMaterial(verifyServer)

	var err error
	if plain {
		logger.Infof("Connecting to %s (plain, TLS terminates upstream)", tcpAddress)
		err = sConn.messageConnection.(*appmesh.TCPConnection).ConnectPlain(tcpAddress)
	} else {
		logger.Infof("Connecting to %s (CA: %q, Cert: %q, Key: %q)", tcpAddress, caPath, clientCert, clientCertKey)
		err = sConn.messageConnection.(*appmesh.TCPConnection).Connect(tcpAddress, clientCert, clientCertKey, caPath)
	}
	if err != nil {
		logger.Errorf("Failed to connect to %s: %v", tcpAddress, err)
		return nil, fmt.Errorf("connect to %s: %w", tcpAddress, err)
	}

	return sConn, nil
}

func wssPoolKey(wssHostPort string) string {
	return "wss://" + wssHostPort
}

var wssPingInterval = 60 * time.Second

func keepWSSAlive(conn *Connection, wssURL *url.URL, poolKey string, interval time.Duration, ping func() error) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-conn.closed:
			return
		case <-ticker.C:
			if err := ping(); err != nil {
				logger.Warnf("WSS ping to %s failed, dropping the connection: %v", wssURL, err)
				deleteConnectionByKey(poolKey)
				return
			}
		}
	}
}

const reclaimGracePeriod = 30 * time.Second

func reclaimWSSFallback(wssHostPort string) {
	quiesceConnection(wssPoolKey(wssHostPort))
}

func quiesceConnection(key string) {
	value, ok := remoteConnections.LoadAndDelete(key)
	if !ok {
		return
	}
	conn, ok := value.(*Connection)
	if !ok {
		return
	}
	go func() {
		deadline := time.Now().Add(reclaimGracePeriod)
		for time.Now().Before(deadline) {
			conn.pendingMu.Lock()
			pending := len(conn.pending)
			conn.pendingMu.Unlock()
			if pending == 0 {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		conn.close()
	}()
}

func getOrCreateWSSConnection(wssHostPort string, verifyServer bool) (*Connection, error) {
	key := wssPoolKey(wssHostPort)
	return getOrCreatePooled(key,
		func() (*Connection, error) { return dialWSSConnection(wssHostPort, verifyServer) },
		func(conn *Connection) {
			go func() {
				logger.Infof("Monitoring response from: %s", wssHostPort)
				MonitorConnectionResponse(conn, false)
			}()

			wss := conn.messageConnection.(*appmesh.WSSConnection)
			go keepWSSAlive(conn, &url.URL{Scheme: wssScheme(), Host: wssHostPort, Path: "/"}, key, wssPingInterval,
				wss.Ping)
		})
}

func dialWSSConnection(wssHostPort string, verifyServer bool) (*Connection, error) {
	sConn := &Connection{
		key:               wssPoolKey(wssHostPort),
		messageConnection: appmesh.NewWSSConnection(),
		pending:           make(map[string]chan *Response),
		closed:            make(chan struct{}),
	}

	clientCert, clientCertKey, caPath := resolveTLSMaterial(verifyServer)

	plain := !config.ConfigData.REST.SSL.Enabled()
	scheme := "wss"
	if plain {
		scheme = "ws"
		clientCert, clientCertKey, caPath = "", "", ""
	}
	wssURL := &url.URL{Scheme: scheme, Host: wssHostPort, Path: "/"}
	if plain {
		logger.Infof("Connecting to %s (plain transport)", wssURL)
	} else {
		logger.Infof("Connecting to %s (CA: %q, Cert: %q, Key: %q)", wssURL, caPath, clientCert, clientCertKey)
	}
	if err := sConn.messageConnection.(*appmesh.WSSConnection).Connect(wssURL, clientCert, clientCertKey, caPath,
		""); err != nil {
		logger.Errorf("Failed to connect to %s: %v", wssURL, err)
		return nil, fmt.Errorf("connect to %s: %w", wssURL, err)
	}

	return sConn, nil
}

func wssScheme() string {
	if !config.ConfigData.REST.SSL.Enabled() {
		return "ws"
	}
	return "wss"
}

func openLocalFileTransferConnection() (*Connection, error) {
	if localTCPAddr == nil {
		return nil, fmt.Errorf("local daemon address not initialized")
	}
	conn, err := dialTCPConnection(localTCPAddr, config.ConfigData.REST.SSL.VerifyServer)
	if err == nil {
		markFileTransferConnection(conn)
		go MonitorConnectionResponse(conn, false)
		return conn, nil
	}
	warnTCPDialFallback(err)
	conn, err = dialWSSConnection(localWSSAddr, config.ConfigData.REST.SSL.VerifyServer)
	if err != nil {
		return nil, err
	}
	markFileTransferConnection(conn)
	go MonitorConnectionResponse(conn, false)
	return conn, nil
}

func markFileTransferConnection(conn *Connection) {
	conn.key = "file-transfer+" + conn.key
}

func (c *Connection) String() string {
	return c.key
}

type requestNotSentError struct {
	err error
}

func (e *requestNotSentError) Error() string { return e.err.Error() }

func (e *requestNotSentError) Unwrap() error { return e.err }

func isRequestNotSent(err error) bool {
	var notSent *requestNotSentError
	return errors.As(err, &notSent)
}

func (c *Connection) sendRequestDataWithContext(ctx context.Context, request *Request) (*Response, error) {
	if err := ctx.Err(); err != nil {
		return nil, &requestNotSentError{fmt.Errorf("context cancelled before sending: %w", err)}
	}

	select {
	case <-c.closed:
		return nil, &requestNotSentError{fmt.Errorf("connection closed")}
	default:
	}

	bodyData, err := request.Serialize()
	if err != nil {
		return nil, &requestNotSentError{fmt.Errorf("serialize request %s: %w", request.UUID, err)}
	}

	logger.Debugf("Sending request: %s %s %s %s", request.ClientAddress, request.HTTPMethod, request.RequestURI,
		request.UUID)

	respCh := c.registerPendingResp(request.UUID)
	defer c.unregisterPendingResp(request.UUID)

	c.atomicSendMu.Lock()
	err = c.SendMessage(ctx, bodyData)
	c.atomicSendMu.Unlock()
	if err != nil {
		return nil, &requestNotSentError{fmt.Errorf("send request %s: %w", request.UUID, err)}
	}

	return c.waitForResponse(ctx, request.UUID, respCh)
}

func (c *Connection) waitForResponse(ctx context.Context, uuid string, respCh <-chan *Response) (*Response, error) {
	select {
	case resp, ok := <-respCh:
		if !ok {
			return nil, fmt.Errorf("response channel closed (UUID: %s)", uuid)
		}
		return resp, nil
	default:
	}

	select {
	case <-c.closed:
		select {
		case resp, ok := <-respCh:
			if ok {
				return resp, nil
			}
		default:
		}
		return nil, fmt.Errorf("connection closed (UUID: %s)", uuid)

	case <-ctx.Done():
		switch ctx.Err() {
		case context.DeadlineExceeded:
			logger.Warnf("Request timeout for UUID: %s", uuid)
		case context.Canceled:
			logger.Warnf("Request canceled for UUID: %s", uuid)
		}
		return nil, fmt.Errorf("request %s: %w", uuid, ctx.Err())

	case resp, ok := <-respCh:
		if !ok {
			return nil, fmt.Errorf("response channel closed (UUID: %s)", uuid)
		}
		return resp, nil
	}
}

func (c *Connection) registerPendingResp(uuid string) chan *Response {
	ch := make(chan *Response, 1)
	c.pendingMu.Lock()
	c.pending[uuid] = ch
	c.pendingMu.Unlock()
	return ch
}

func (c *Connection) unregisterPendingResp(uuid string) {
	c.pendingMu.Lock()
	ch, exists := c.pending[uuid]
	if exists {
		delete(c.pending, uuid)
	}
	c.pendingMu.Unlock()

	if exists {
		close(ch)
	}
}

func (c *Connection) loadAndDeletePendingResp(uuid string) (chan *Response, bool) {
	c.pendingMu.Lock()
	defer c.pendingMu.Unlock()
	ch, ok := c.pending[uuid]
	if ok {
		delete(c.pending, uuid)
	}
	return ch, ok
}

func (c *Connection) onResponse(response *Response) {
	uuid := response.UUID
	ch, ok := c.loadAndDeletePendingResp(uuid)
	if !ok {
		logger.Warnf("Request ID <%s> not found for response (likely timed out or canceled)", uuid)
		return
	}

	select {
	case ch <- response:
	default:
		logger.Warnf("Failed to send response for request <%s> (channel closed/full)", uuid)
	}
}

func (c *Connection) sendFileDataWithContext(ctx context.Context, localFile string) error {
	file, err := os.Open(localFile)
	if err != nil {
		return fmt.Errorf("open file %q: %w", localFile, err)
	}

	defer file.Close()

	reader := bufio.NewReaderSize(file, TCPChunkBlockSize)
	buf := make([]byte, TCPChunkBlockSize)

	c.atomicSendMu.Lock()
	defer c.atomicSendMu.Unlock()

	for {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("file upload cancelled: %w", err)
		}

		n, err := reader.Read(buf)
		if err != nil && err != io.EOF {
			return fmt.Errorf("read file %q: %w", localFile, err)
		}
		if n == 0 {
			break
		}
		if err := c.SendMessage(ctx, buf[:n]); err != nil {
			return fmt.Errorf("send file chunk: %w", err)
		}
	}

	return c.SendMessage(ctx, []byte{})
}

func (c *Connection) sendFileDataAndWaitAck(ctx context.Context, uuid, localFile string, ackTimeout time.Duration) (*Response, error) {
	ackCh := c.registerPendingResp(uuid)
	defer c.unregisterPendingResp(uuid)

	if err := c.sendFileDataWithContext(ctx, localFile); err != nil {
		return nil, err
	}

	ackCtx, cancel := context.WithTimeout(ctx, ackTimeout)
	defer cancel()
	return c.waitForResponse(ackCtx, uuid, ackCh)
}

func refreshLocalConnection(stale *Connection) {
	if remoteConnections.CompareAndDelete(stale.key, stale) {
		stale.close()
	}
}

func deleteConnection(target *Connection) {
	deleteConnectionByKey(target.key)
}

func deleteConnectionByKey(key string) {
	if value, ok := remoteConnections.LoadAndDelete(key); ok {
		if conn, ok := value.(*Connection); ok {
			conn.close()
			logger.Infof("Removed connection: %s", conn)
		}
	}
}

func (c *Connection) close() {
	c.closeOnce.Do(func() {
		close(c.closed)

		if c.messageConnection != nil {
			c.messageConnection.Close()
		}

		c.pendingMu.Lock()
		pendings := c.pending
		c.pending = make(map[string]chan *Response)
		c.pendingMu.Unlock()

		for uuid, ch := range pendings {
			close(ch)
			logger.Debugf("Closed pending response channel for UUID: %s", uuid)
		}

		logger.Debugf("Connection closed and cleaned up: %s", c.key)
	})
}
