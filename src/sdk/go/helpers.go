package appmesh

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

const tcpConnectTimeoutSeconds = 10

// InsecureCAPath is the low-level Connect CA-path sentinel that disables server
// certificate verification. The high-level Option uses InsecureSkipVerify instead.
const InsecureCAPath = "<insecure>"

func newClientTLSConfig(sslCAPath, sslClientCert, sslClientCertKey string) (*tls.Config, error) {
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12}

	switch strings.TrimSpace(sslCAPath) {
	case caSystemTrust:
	case InsecureCAPath:
		tlsConfig.InsecureSkipVerify = true
	case "":
		return newClientTLSConfig(resolveDefaultCAFile(), sslClientCert, sslClientCertKey)
	default:
		caCert, err := LoadCA(sslCAPath)
		if err != nil {
			return nil, fmt.Errorf("failed to load server CA: %w", err)
		}
		tlsConfig.RootCAs = caCert
	}

	if sslClientCert != "" && sslClientCertKey != "" {
		clientCert, err := LoadCertificatePair(sslClientCert, sslClientCertKey)
		if err != nil {
			return nil, fmt.Errorf("failed to load client certificate: %w", err)
		}
		tlsConfig.Certificates = []tls.Certificate{clientCert}
	}
	return tlsConfig, nil
}

// caSystemTrust is an internal CA-path sentinel meaning "verify against the
// system trust store" (tls.Config.RootCAs left nil). Produced when SSLTrustedCA
// is nil and no default App Mesh CA exists.
const caSystemTrust = "<system>"

func resolveDefaultCAFile() string {
	return resolveDefaultCAFileWith(os.Getenv, runtime.GOOS == "windows", isRegularFileExist)
}

func isRegularFileExist(path string) bool {
	if path == "" {
		return false
	}
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}

func resolveDefaultCAFileWith(getenv func(string) string, isWindows bool, exists func(string) bool) string {
	if ca := strings.TrimSpace(getenv("APPMESH_CA")); ca != "" {
		return ca
	}

	var candidates []string
	if workDir := strings.TrimSpace(getenv("APPMESH_WORK_DIR")); workDir != "" {
		candidates = append(candidates, filepath.Join(workDir, "ssl", "ca.pem"))
	}
	if home := strings.TrimSpace(getenv("APPMESH_HOME")); home != "" {
		candidates = append(candidates,
			filepath.Join(home, "work", "ssl", "ca.pem"),
			filepath.Join(home, "ssl", "ca.pem"),
		)
	}
	if isWindows {
		candidates = append(candidates, "c:/local/appmesh/work/ssl/ca.pem", "c:/local/appmesh/ssl/ca.pem")
	} else {
		candidates = append(candidates, "/opt/appmesh/work/ssl/ca.pem", "/opt/appmesh/ssl/ca.pem")
	}

	for _, p := range candidates {
		if exists(p) {
			return p
		}
	}
	return caSystemTrust
}

// IsFileExist checks if the file at the given path exists.
func IsFileExist(path string) bool {
	if path == "" {
		return false
	}
	_, err := os.Stat(path)
	return !os.IsNotExist(err)
}

// escapeRemoteFilePath percent-encodes a remote file path (RFC 3986, UTF-8 bytes)
// for the X-File-Path header: '/' separators stay literal and a space becomes
// %20 (never '+'), so the single percent-decode in the daemon and the agent
// restores the exact path.
func escapeRemoteFilePath(path string) string {
	segments := strings.Split(path, "/")
	for i, segment := range segments {
		segments[i] = url.PathEscape(segment)
	}
	return strings.Join(segments, "/")
}

// LoadCertificatePair loads a TLS certificate and key from the given PEM and key file paths.
func LoadCertificatePair(pem, key string) (tls.Certificate, error) {
	if !IsFileExist(pem) || !IsFileExist(key) {
		return tls.Certificate{}, fmt.Errorf("certificate <%s> or key <%s> file not found", pem, key)
	}

	cert, err := tls.LoadX509KeyPair(pem, key)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("failed to load X509KeyPair: %w", err)
	}

	return cert, nil
}

// LoadCA loads a CA certificate, either from a single file or from a directory of certificates.
// Wire/transport internal shared with the App Mesh agent; not covered by SDK compatibility guarantees.
func LoadCA(caPath string) (*x509.CertPool, error) {
	if !IsFileExist(caPath) {
		return nil, fmt.Errorf("CA path not found: %s", caPath)
	}

	info, err := os.Stat(caPath)
	if err != nil {
		return nil, fmt.Errorf("error stating CA path: %v", err)
	}

	if !info.IsDir() {
		return LoadCACertificate(caPath)
	}

	return LoadCACertificates(caPath)
}

// LoadCACertificate loads a single CA certificate from a file and returns a CertPool containing it.
// Wire/transport internal shared with the App Mesh agent; not covered by SDK compatibility guarantees.
func LoadCACertificate(certFile string) (*x509.CertPool, error) {
	caCrt, err := os.ReadFile(certFile)
	if err != nil {
		return nil, fmt.Errorf("failed to read CA certificate: %v", err)
	}

	certPool := x509.NewCertPool()

	if !certPool.AppendCertsFromPEM(caCrt) {
		return nil, fmt.Errorf("failed to append certs from PEM file: %s", certFile)
	}

	return certPool, nil
}

// LoadCACertificates loads multiple CA certificates from a directory.
// Wire/transport internal shared with the App Mesh agent; not covered by SDK compatibility guarantees.
func LoadCACertificates(certDir string) (*x509.CertPool, error) {
	caCertPool := x509.NewCertPool()

	files, err := os.ReadDir(certDir)
	if err != nil {
		return nil, fmt.Errorf("failed to read directory: %v", err)
	}

	for _, file := range files {
		if file.IsDir() {
			continue
		}

		certPath := filepath.Join(certDir, file.Name())

		certPEM, err := os.ReadFile(certPath)
		if err != nil {
			return nil, fmt.Errorf("failed to read CA file %s: %w", certPath, err)
		}

		if ok := caCertPool.AppendCertsFromPEM(certPEM); !ok {
			logf("skipping %s: no PEM certificates found in file", certPath)
			continue
		}
	}

	return caCertPool, nil
}

// ParseURL parses the given input string into a URL object.
// It ensures that the URL has a valid scheme and host, adding "https://" as the default scheme if necessary.
func ParseURL(input string) (*url.URL, error) {
	input = strings.TrimSpace(input)

	if input == "" {
		return nil, fmt.Errorf("input is empty")
	}

	if !strings.Contains(input, "://") {
		input = "https://" + input
	}

	parsedURL, err := url.Parse(input)
	if err != nil {
		return nil, fmt.Errorf("failed to parse URL: %v", err)
	}

	parsedURL.Scheme = strings.ToLower(parsedURL.Scheme)

	if parsedURL.Host == "" && parsedURL.Path != "" {
		parsedURL.Host = parsedURL.Path
		parsedURL.Path = ""
	}

	return parsedURL, nil
}

func setTCPNoDelay(conn net.Conn) error {
	var tcpConn *net.TCPConn

	switch c := conn.(type) {
	case *net.TCPConn:
		tcpConn = c
	case *tls.Conn:
		if innerConn, ok := c.NetConn().(*net.TCPConn); ok {
			tcpConn = innerConn
		} else {
			return errors.New("tls.Conn does not wrap *net.TCPConn")
		}
	default:
		return errors.New("unsupported connection type")
	}

	if tcpConn == nil {
		return errors.New("not a TCP connection")
	}

	return tcpConn.SetNoDelay(true)
}
