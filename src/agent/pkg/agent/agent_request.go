package agent

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	appmesh "github.com/laoshanxi/app-mesh/src/sdk/go"
)

const maxBodySize = 100 * 1024 * 1024 // 100 MB

var errRequestBodyTooLarge = errors.New("request body exceeds the 100 MB agent limit")

type Request struct {
	*appmesh.Request
}

func newRequestFromHTTP(req *http.Request) (*Request, error) {
	req.Header.Del("Connection")
	req.Header.Del("X-AppMesh-Process-Key")
	query := req.URL.Query()
	if _, supplied := query["process_key"]; supplied {
		query.Del("process_key")
		req.URL.RawQuery = query.Encode()
	}

	r := &Request{appmesh.NewRequest()}
	r.HTTPMethod = req.Method
	r.RequestURI = req.URL.EscapedPath()
	r.ClientAddress = req.RemoteAddr

	for key, values := range req.Header {
		if len(values) > 0 {
			r.Headers[key] = strings.Join(values, ", ") // frame map cannot hold repeats; RFC 7230 3.2.2 allows combining
		}
	}

	forwarded := req.Header.Get(HTTPHeaderKeyAppmeshForwarded) == "1"
	if forwarded && req.Header.Get("X-Forwarded-Host") != "" {
	} else if req.Host != "" {
		r.Headers["X-Forwarded-Host"] = req.Host
	} else {
		delete(r.Headers, "X-Forwarded-Host")
	}
	for key, values := range req.URL.Query() {
		if len(values) > 0 {
			r.Query[key] = values[0]
		}
	}

	if req.Body != nil && !(req.URL.Path == RestPathUpload && req.Method == http.MethodPost) {
		if err := r.loadBodyFromHTTP(req); err != nil {
			return nil, fmt.Errorf("read request body for %s: %w", req.URL.Path, err)
		}
	}

	return r, nil
}

func markFileTransferHeaders(request *Request) {
	if request.RequestURI != RestPathDownload {
		return
	}
	switch request.HTTPMethod {
	case http.MethodGet:
		request.Headers[HTTPHeaderKeyXRecvFileSocket] = "true"
	case http.MethodPost:
		request.Headers[HTTPHeaderKeyXSendFileSocket] = "true"
		request.Headers[HTTPHeaderKeyXFileUploadAck] = "true"
	}
}

func (r *Request) loadBodyFromHTTP(req *http.Request) error {
	defer req.Body.Close()

	bodyBytes, err := io.ReadAll(io.LimitReader(req.Body, maxBodySize+1))
	if err != nil {
		return fmt.Errorf("failed to read request body: %w", err)
	}
	if len(bodyBytes) > maxBodySize {
		return errRequestBodyTooLarge
	}

	r.Body = bodyBytes

	return nil
}
