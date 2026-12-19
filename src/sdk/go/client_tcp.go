// client_tcp.go
package appmesh

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

const (
	// restPathFiles is the one canonical file route; the HTTP method selects the
	// arm (GET download, POST upload, DELETE delete), so demux/arm decisions must
	// match (method, path) pairs, never the path alone.
	restPathFiles = "/appmesh/files"

	// defaultRESTPort is the SSE side channel's REST port when Option.RestPort is unset.
	defaultRESTPort = 6063
	// defaultAgentPort is the agent REST listener a forwarded SSE side channel dials
	// when Option.AgentPort is unset.
	defaultAgentPort = 6060
)

// AppMeshClientTCP interacts with the TCP server using REST API requests via a socket.
type AppMeshClientTCP struct {
	*AppMeshClient
	tcpReq *TCPRequester // Used for file operations.
}

// NewTCPClient creates a TCP transport client that reuses the standard App Mesh client API.
func NewTCPClient(options Option) (*AppMeshClientTCP, error) {
	// Determine the connection URL, defaulting to DefaultTCPURI if not provided.
	uri := options.AppMeshURI
	if uri == "" {
		uri = DefaultTCPURI
	}
	parsed, err := ParseURL(uri)
	if err != nil {
		return nil, fmt.Errorf("invalid URL: %w", err)
	}
	connectAddr, err := net.ResolveTCPAddr("tcp", net.JoinHostPort(parsed.Hostname(), parsed.Port()))
	if err != nil {
		return nil, fmt.Errorf("failed to resolve address %s: %v", uri, err)
	}

	// The SSE side channel dials the REST listener on the same host; shifted ports pass Option.RestPort.
	restPort := options.RestPort
	if restPort <= 0 {
		restPort = defaultRESTPort
	}
	// A plaintext-frame daemon serves plaintext REST too.
	restScheme := parsed.Scheme
	if options.PlainTransport {
		restScheme = "http"
	}
	agentPort := options.AgentPort
	if agentPort <= 0 {
		agentPort = defaultAgentPort
	}

	// Set up TCP requester and client.
	tcpRequester := &TCPRequester{
		TCPConnection:  NewTCPConnection(),
		baseURL:        *parsed,
		psk:            options.PSK,
		connectAddr:    connectAddr,
		plainTransport: options.PlainTransport,
		restBase:       url.URL{Scheme: restScheme, Host: net.JoinHostPort(parsed.Hostname(), strconv.Itoa(restPort))},
		agentBase:      url.URL{Scheme: restScheme, Host: net.JoinHostPort(parsed.Hostname(), strconv.Itoa(agentPort))},
	}

	// Create the AppMeshClientTCP.
	httpClient, err := newHTTPClientWithRequester(options, tcpRequester)
	if err != nil {
		return nil, fmt.Errorf("failed to create HTTP Client: %v", err)
	}
	tcpClient := &AppMeshClientTCP{
		AppMeshClient: httpClient,
		tcpReq:        tcpRequester,
	}

	// Retain the TLS parameters so a request after a transport error can
	// transparently re-establish the connection.
	tcpRequester.sslClientCert = tcpClient.sslClientCert
	tcpRequester.sslClientCertKey = tcpClient.sslClientCertKey
	tcpRequester.sslCAFile = tcpClient.sslCAFile

	// Plain mode dials the frame port without a TLS handshake.
	if options.PlainTransport {
		if err := tcpRequester.ConnectPlain(connectAddr); err != nil {
			return nil, err
		}
	} else if err := tcpRequester.Connect(connectAddr, tcpClient.sslClientCert, tcpClient.sslClientCertKey,
		tcpClient.sslCAFile); err != nil {
		return nil, err
	}
	return tcpClient, nil
}

// CloseConnection closes only the underlying TCP transport connection.
func (c *AppMeshClientTCP) CloseConnection() {
	c.tcpReq.Close()
}

func (c *AppMeshClientTCP) ReadMessage() ([]byte, error) {
	return c.tcpReq.TCPConnection.ReadMessage()
}

func (c *AppMeshClientTCP) SendMessage(ctx context.Context, buffer []byte) error {
	return c.tcpReq.TCPConnection.SendMessage(ctx, buffer)
}

func (c *AppMeshClientTCP) hasActiveDemuxer() bool {
	if c.tcpReq == nil {
		return false
	}
	demux := c.tcpReq.getDemuxer()
	return demux != nil && demux.isRunning()
}

// DownloadFileContext downloads a file through the TCP file-socket side channel.
// When applyFileAttributes is true, returned POSIX metadata is applied locally best-effort.
func (c *AppMeshClientTCP) DownloadFileContext(ctx context.Context, remoteFile, localFile string,
	applyFileAttributes bool) error {
	if remoteFile == "" {
		return errors.New("remote file path cannot be empty")
	}
	// Default the local filename to the remote file's base name when omitted.
	if localFile == "" {
		localFile = filepath.Base(remoteFile)
	}

	// Encode: the daemon percent-decodes X-File-Path once, so a raw %2F/%2E would resolve elsewhere.
	headers := map[string]string{
		headerFilePath:       escapeRemoteFilePath(remoteFile),
		headerRecvFileSocket: "true",
	}

	var (
		status          int
		msg             []byte
		responseHeaders http.Header
		err             error
		conn            = c.tcpReq.TCPConnection
	)
	if c.hasActiveDemuxer() {
		ep := c.tcpReq.newEphemeralRequester()
		defer ep.Close()
		conn = ep.TCPConnection
		status, msg, responseHeaders, err = ep.SendContext(ctx, http.MethodGet, restPathFiles, nil,
			c.withNamespace(headers), nil)
	} else {
		status, msg, responseHeaders, err = c.get(restPathFiles, nil, headers)
	}
	if err != nil {
		return fmt.Errorf("download request failed: %w", err)
	}
	if status != http.StatusOK {
		return newAPIErrorText("download file", status, string(msg),
			fmt.Sprintf("failed to download %q: status=%d msg=%s", remoteFile, status, msg))
	}
	if err := requireHeader(responseHeaders, headerRecvFileSocket); err != nil {
		return err
	}

	return receiveFileFrom(ctx, conn, localFile, responseHeaders, applyFileAttributes)
}

func receiveFileFrom(ctx context.Context, conn *TCPConnection, localFile string, headers http.Header,
	applyFileAttributes bool) error {
	file, err := os.Create(localFile)
	if err != nil {
		return fmt.Errorf("create local file %q failed: %w", localFile, err)
	}
	defer file.Close()

	for {
		// Fast-fail on canceled context (ReadMessage itself takes no context).
		if err := ctx.Err(); err != nil {
			return err
		}
		chunkData, err := conn.ReadMessage()
		if err != nil {
			return fmt.Errorf("read chunk failed: %w", err)
		}
		if len(chunkData) == 0 {
			break
		}
		if _, err := file.Write(chunkData); err != nil {
			return fmt.Errorf("write chunk failed: %w", err)
		}
	}

	if applyFileAttributes {
		_ = ApplyFileAttributes(localFile, headers)
	}
	return nil
}

// DownloadFile downloads a file via the TCP file-socket side channel.
func (c *AppMeshClientTCP) DownloadFile(remoteFile, localFile string, applyFileAttributes bool) error {
	return c.DownloadFileContext(context.Background(), remoteFile, localFile, applyFileAttributes)
}

// UploadFileContext uploads a file through the TCP file-socket side channel.
// When applyFileAttributes is true, local POSIX metadata is sent so the server can recreate it.
// Optional UploadOptions replace an existing remote file; without them an
// existing destination answers 409 Conflict.
func (c *AppMeshClientTCP) UploadFileContext(ctx context.Context, localFile, remoteFile string,
	applyFileAttributes bool, opts ...UploadOptions) error {
	if localFile == "" {
		return errors.New("local file path cannot be empty")
	}
	// Default the remote filename to the local file's base name when omitted.
	if remoteFile == "" {
		remoteFile = filepath.Base(localFile)
	}

	file, err := os.Open(localFile)
	if err != nil {
		return fmt.Errorf("open local file %q failed: %w", localFile, err)
	}
	defer file.Close()

	headers := map[string]string{
		headerFilePath:       escapeRemoteFilePath(remoteFile),
		headerSendFileSocket: "true",
		"X-File-Upload-Ack":  "true",
	}
	applyUploadOptions(headers, opts)

	// Get the file attributes.
	if applyFileAttributes {
		attrs, err := fileAttributes(localFile)
		if err != nil {
			return fmt.Errorf("failed to read file attributes of %q: %w", localFile, err)
		}
		for key, value := range attrs {
			headers[key] = value
		}
	}

	var (
		status          int
		msg             []byte
		responseHeaders http.Header
		conn            = c.tcpReq.TCPConnection
	)
	if c.hasActiveDemuxer() {
		ep := c.tcpReq.newEphemeralRequester()
		defer ep.Close()
		conn = ep.TCPConnection
		status, msg, responseHeaders, err = ep.SendContext(ctx, http.MethodPost, restPathFiles, nil,
			c.withNamespace(headers), nil)
	} else {
		status, msg, responseHeaders, err = c.post(restPathFiles, nil, headers, nil)
	}
	if err != nil {
		return fmt.Errorf("upload request failed: %w", err)
	}
	if status != http.StatusOK {
		return newAPIErrorText("upload file", status, string(msg), fmt.Sprintf("failed to upload %q: status=%d msg=%s",
			localFile, status, msg))
	}
	if err := requireHeader(responseHeaders, headerSendFileSocket); err != nil {
		return err
	}

	if err := uploadFileChunksTo(ctx, conn, file); err != nil {
		return err
	}
	if strings.EqualFold(responseHeaders.Get("X-File-Upload-Ack"), "true") {
		ackData, err := conn.ReadMessageContext(ctx)
		if err != nil {
			return fmt.Errorf("upload commit acknowledgment failed: %w", err)
		}
		var ack Response
		if err := ack.Deserialize(ackData); err != nil {
			return fmt.Errorf("failed to parse upload acknowledgment: %w", err)
		}
		if ack.HTTPStatus != http.StatusOK {
			return newAPIErrorText("upload file", ack.HTTPStatus, string(ack.Body),
				fmt.Sprintf("failed to upload %q: status=%d msg=%s", localFile, ack.HTTPStatus, ack.Body))
		}
	}
	return nil
}

func uploadFileChunksTo(ctx context.Context, conn *TCPConnection, file *os.File) error {
	reader := bufio.NewReader(file)
	buffer := make([]byte, TCPChunkBlockSize)

	for {
		n, err := reader.Read(buffer)
		if err != nil && err != io.EOF {
			return fmt.Errorf("read chunk failed: %w", err)
		}
		if n == 0 {
			break
		}
		if err := conn.SendMessage(ctx, buffer[:n]); err != nil {
			return fmt.Errorf("send chunk failed: %w", err)
		}
	}
	return conn.SendMessage(ctx, []byte{}) // EOF marker
}

// UploadFile uploads a local file via the TCP file-socket side channel.
// Optional UploadOptions replace an existing remote file; without them an
// existing destination answers 409 Conflict.
func (c *AppMeshClientTCP) UploadFile(localFile, remoteFile string, applyFileAttributes bool, opts ...UploadOptions) error {
	return c.UploadFileContext(context.Background(), localFile, remoteFile, applyFileAttributes, opts...)
}

// sseRequest opens an SSE stream over a direct HTTPS connection to the daemon
// REST listener: the framed TCP transport cannot carry a chunked stream, so
// streams bypass it like the WSS file data channel. A forwarded stream dials the
// agent REST listener with X-Target-Host instead (see sseSideChannel.open).
func (t *TCPRequester) sseRequest(ctx context.Context, method string, apiPath string, queries url.Values,
	headers map[string]string, body []byte) (int, io.ReadCloser, http.Header, error) {
	base := t.restBase
	if base.Host == "" {
		// No REST base: derive it from the frame address (same host, default REST port).
		scheme := t.baseURL.Scheme
		if scheme == "" {
			scheme = "https"
		}
		if t.plainTransport {
			scheme = "http"
		}
		base = url.URL{Scheme: scheme, Host: net.JoinHostPort(t.baseURL.Hostname(), strconv.Itoa(defaultRESTPort))}
	}
	return sseSideChannel{base: base, agentBase: t.agentBase, forwardTarget: t.getForwardTo(),
		token: t.getAccessToken(), agent: userAgentTCP, signer: t.getRequestSigner(),
		clientCert: t.sslClientCert, clientKey: t.sslClientCertKey, caFile: t.sslCAFile}.open(ctx, method, apiPath,
		queries, headers, body)
}

// requireHeader ensures a required header exists.
func requireHeader(headers http.Header, key string) error {
	if headers.Get(key) == "" {
		return fmt.Errorf("missing required header %q", key)
	}
	return nil
}
