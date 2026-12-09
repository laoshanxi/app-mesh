// agent_response.go
package agent

import (
	"bufio"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/laoshanxi/app-mesh/src/agent/pkg/config"
	"github.com/laoshanxi/app-mesh/src/agent/pkg/utils"
	appmesh "github.com/laoshanxi/app-mesh/src/sdk/go"
)

// Response represents the message received over TCP
type Response struct {
	appmesh.Response
	TempDownloadFilePath string
	TempUploadFilePath   string
}

type ResponseMessage struct {
	Message string `json:"message"`
}

// tempDirBase overrides the staging root in tests; empty uses GetAppMeshWorkDir.
var tempDirBase = ""

func transferShareDir() string {
	if tempDirBase != "" {
		return filepath.Join(tempDirBase, config.ShareDirName)
	}
	return filepath.Join(config.GetAppMeshWorkDir(), config.ShareDirName)
}

// readResponseFromConn reads and parses a new response from the connection
func readResponseFromConn(conn *Connection) (*Response, error) {
	data, err := conn.ReadMessage()
	if err != nil {
		return nil, fmt.Errorf("read message: %w", err)
	}

	if data == nil {
		return nil, errors.New("empty message received")
	}

	r := new(Response)
	if err := r.Deserialize(data); err != nil {
		return nil, fmt.Errorf("deserialize response: %w", err)
	}

	// Handle TCP file download
	if value, exists := r.Headers[HTTPHeaderKeyXRecvFileSocket]; exists && r.HTTPStatus == http.StatusOK {
		if err := r.downloadFileFromConn(conn, value); err != nil {
			return nil, fmt.Errorf("handle file download for UUID %s: %w", r.UUID, err)
		}
	}

	// Handle TCP file upload
	if value, exists := r.Headers[HTTPHeaderKeyXSendFileSocket]; exists && r.HTTPStatus == http.StatusOK {
		if err := r.prepareFileUpload(value); err != nil {
			return nil, fmt.Errorf("prepare file upload for UUID %s: %w", r.UUID, err)
		}
	}

	return r, nil
}

// downloadFileFromConn processes file download from the connection
func (r *Response) downloadFileFromConn(conn *Connection, encodedPath string) error {
	bytes, err := base64.StdEncoding.DecodeString(encodedPath)
	if err != nil {
		return fmt.Errorf("decode base64 path: %w", err)
	}

	r.TempDownloadFilePath = filepath.Join(transferShareDir(), r.UUID)
	if err := os.MkdirAll(filepath.Dir(r.TempDownloadFilePath), 0700); err != nil {
		return fmt.Errorf("prepare temp dir: %w", err)
	}
	remoteFile := string(bytes)

	logger.Infof("Downloading remote file <%s> to local file <%s>", remoteFile, r.TempDownloadFilePath)

	if err := r.readFileFromConn(conn, r.TempDownloadFilePath); err != nil {
		// Clean up partial file on error
		os.Remove(r.TempDownloadFilePath)
		return fmt.Errorf("read file data from %s: %w", remoteFile, err)
	}

	return nil
}

// prepareFileUpload sets up for file upload
func (r *Response) prepareFileUpload(encodedPath string) error {
	bytes, err := base64.StdEncoding.DecodeString(encodedPath)
	if err != nil {
		return fmt.Errorf("decode base64 path: %w", err)
	}

	r.TempUploadFilePath = filepath.Join(transferShareDir(), r.UUID)
	// Create staging dir on demand so a fresh or cleaned work dir never breaks handoff.
	if err := os.MkdirAll(filepath.Dir(r.TempUploadFilePath), 0700); err != nil {
		return fmt.Errorf("prepare temp dir: %w", err)
	}

	remoteFile := string(bytes)

	logger.Debugf("Preparing to upload local file <%s> to remote file <%s>", r.TempUploadFilePath, remoteFile)
	return nil
}

// readFileFromConn reads file data from the connection and writes it to the target file path
func (r *Response) readFileFromConn(conn *Connection, targetFilePath string) error {
	// No need lock here, as ReadAppMeshResponse() is a single thread
	f, err := os.OpenFile(targetFilePath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		return fmt.Errorf("create file: %w", err)
	}
	defer f.Close()

	// Use larger buffer for better performance
	bufWriter := bufio.NewWriterSize(f, 128*1024) // 128KB buffer
	defer bufWriter.Flush()

	for {
		bodyBuf, err := conn.ReadMessage()
		if err != nil {
			return fmt.Errorf("read TCP file chunk: %w", err)
		}

		// EOF marker
		if len(bodyBuf) == 0 {
			break
		}

		if _, err = bufWriter.Write(bodyBuf); err != nil {
			return fmt.Errorf("write to file: %w", err)
		}
	}

	return bufWriter.Flush()
}

// writeToHTTPResponse applies the response to the HTTP response writer.
// The returned error marks a request that already failed: its client answer
// is committed, so no follow-up transfer may still be attempted for it.
func (r *Response) writeToHTTPResponse(w http.ResponseWriter, req *http.Request) error {
	// Set headers
	for k, v := range r.Headers {
		w.Header().Set(k, v)
	}

	// Only an OK answer carries a file; error replies proxy like any REST reply.
	// Download and upload share the unified /appmesh/files endpoint; a DELETE
	// answers plain JSON and must fall through to the proxy branch.
	if r.HTTPStatus == http.StatusOK && r.RequestURI == RestPathDownload &&
		(req.Method == http.MethodGet || req.Method == http.MethodPost) {
		if err := HandleRESTFile(w, req, r); err != nil {
			// Client mistakes (bad destination path) are not server failures; a
			// permission denial stays a plain I/O error (500), matching the daemon.
			status := http.StatusInternalServerError
			switch {
			case errors.Is(err, errInvalidFileName):
				status = http.StatusForbidden
			case errors.Is(err, errNoArmedTransfer):
				// The daemon's answer lacked the armed transfer — an upstream
				// protocol problem, not the client's.
				status = http.StatusBadGateway
			case errors.Is(err, os.ErrNotExist), errors.Is(err, syscall.EISDIR), errors.Is(err, syscall.ENOTDIR):
				// These can only come from the agent's own staging temp file
				// (work/share/<uuid>), i.e. local infrastructure trouble — 500,
				// like the daemon maps its own internal failures (a missing
				// remote file arrives as the daemon's 404, never as this error).
				status = http.StatusInternalServerError
			}
			utils.HTTPError(w, err.Error(), status)
			return err
		}
		logger.Debugf("File REST call finished %s", r.UUID)
	} else {
		// A rejected upload drains its request body so the client can reuse the
		// connection; the unified /appmesh/files endpoint uploads only via POST.
		if r.HTTPStatus != http.StatusOK && req != nil && req.Method == http.MethodPost &&
			(r.RequestURI == RestPathUpload || (req.URL != nil && req.URL.Path == RestPathUpload)) {
			drainRejectedUploadBody(w, req, r.HTTPStatus)
		}

		// Set content type
		if len(r.BodyMsgType) > 0 {
			w.Header().Set("Content-Type", r.BodyMsgType)
		}

		// Set status code
		w.WriteHeader(r.HTTPStatus)

		if len(r.Body) > 0 {
			if _, err := w.Write(r.Body); err != nil {
				logger.Warnf("Error writing response body for %s: %v", r.UUID, err)
			}
		}
		logger.Debugf("REST call finished %s", r.UUID)
	}
	return nil
}

const (
	maxDrainUploadBytes = 16 << 20
	drainUploadDeadline = 2 * time.Second
)

func drainRejectedUploadBody(w http.ResponseWriter, req *http.Request, status int) {
	if req == nil || req.Body == nil || status == http.StatusUnauthorized {
		return
	}
	for _, v := range req.Header.Values("Expect") {
		if strings.EqualFold(strings.TrimSpace(v), "100-continue") {
			return
		}
	}
	if req.ContentLength <= 0 || req.ContentLength > maxDrainUploadBytes {
		return
	}
	rc := http.NewResponseController(w)
	if err := rc.SetReadDeadline(time.Now().Add(drainUploadDeadline)); err == nil {
		defer func() { _ = rc.SetReadDeadline(time.Time{}) }()
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(req.Body, maxDrainUploadBytes))
}
