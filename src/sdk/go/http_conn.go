package appmesh

import (
	"net/http"
	"time"
)

// HTTPConnection is an HTTP client with App Mesh TLS defaults.
type HTTPConnection struct {
	*http.Client
}

func newHTTPConnection(clientCertFile string, clientCertKeyFile string, caFile string) (*HTTPConnection, error) {
	tlsConfig, err := newClientTLSConfig(caFile, clientCertFile, clientCertKeyFile)
	if err != nil {
		return nil, err
	}

	client := &http.Client{
		Timeout: 2 * time.Minute,
		Transport: &http.Transport{
			TLSClientConfig: tlsConfig,

			MaxIdleConns:        100,
			MaxIdleConnsPerHost: 20,
			IdleConnTimeout:     90 * time.Second,
			MaxConnsPerHost:     100,

			ForceAttemptHTTP2:  true,
			DisableKeepAlives:  false,
			DisableCompression: false,
		}}

	return &HTTPConnection{Client: client}, nil
}
