package agent

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/laoshanxi/app-mesh/src/agent/pkg/config"
	appmesh "github.com/laoshanxi/app-mesh/src/sdk/go"
)

type testPKI struct {
	caPath     string
	caPool     *x509.CertPool
	serverCert tls.Certificate
	clientCert string
	clientKey  string
}

func newECDSAKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ECDSA key: %v", err)
	}
	return key
}

func writePEMFile(t *testing.T, path, blockType string, der []byte) {
	t.Helper()
	data := pem.EncodeToMemory(&pem.Block{Type: blockType, Bytes: der})
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

// newTestPKI builds one cluster CA and per-role server/client leaf certificates.
func newTestPKI(t *testing.T) testPKI {
	t.Helper()
	dir := t.TempDir()
	notBefore, notAfter := time.Now().Add(-time.Hour), time.Now().Add(time.Hour)

	caKey := newECDSAKey(t)
	caTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "agent-test-ca"},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create CA certificate: %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("parse CA certificate: %v", err)
	}
	caPool := x509.NewCertPool()
	caPool.AddCert(caCert)
	caPath := filepath.Join(dir, "ca.pem")
	writePEMFile(t, caPath, "CERTIFICATE", caDER)

	serverKey := newECDSAKey(t)
	serverTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	serverDER, err := x509.CreateCertificate(rand.Reader, serverTemplate, caCert, &serverKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create server certificate: %v", err)
	}

	clientKey := newECDSAKey(t)
	clientTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(3),
		Subject:      pkix.Name{CommonName: "agent-test-client"},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	clientDER, err := x509.CreateCertificate(rand.Reader, clientTemplate, caCert, &clientKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create client certificate: %v", err)
	}
	clientKeyDER, err := x509.MarshalECPrivateKey(clientKey)
	if err != nil {
		t.Fatalf("marshal client key: %v", err)
	}
	clientCertPath := filepath.Join(dir, "client.pem")
	clientKeyPath := filepath.Join(dir, "client-key.pem")
	writePEMFile(t, clientCertPath, "CERTIFICATE", clientDER)
	writePEMFile(t, clientKeyPath, "EC PRIVATE KEY", clientKeyDER)

	return testPKI{
		caPath:     caPath,
		caPool:     caPool,
		serverCert: tls.Certificate{Certificate: [][]byte{serverDER}, PrivateKey: serverKey},
		clientCert: clientCertPath,
		clientKey:  clientKeyPath,
	}
}

// newVerifyClientServer starts a TLS server that enforces REST.SSL.VerifyClient.
func newVerifyClientServer(t *testing.T, pki testPKI) *httptest.Server {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{pki.serverCert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    pki.caPool,
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

// configureDelegateTLS installs the SSL config for a test and resets the
// process-wide delegate clients so the next getDelegateClient builds from it.
func configureDelegateTLS(t *testing.T, mutate func(ssl *appmesh.SSLConfig)) {
	t.Helper()
	saved := config.ConfigData.REST.SSL
	mutate(&config.ConfigData.REST.SSL)
	delegateClientOnce = sync.Once{}
	delegateClient, delegateLongClient, delegateClientErr = nil, nil, nil
	t.Cleanup(func() {
		config.ConfigData.REST.SSL = saved
		delegateClientOnce = sync.Once{}
		delegateClient, delegateLongClient, delegateClientErr = nil, nil, nil
	})
}

// delegateClientForTest rebuilds the delegate client's TLS policy without the
// forward SSRF dial guard, which would otherwise block the loopback test server.
func delegateClientForTest(client *http.Client) *http.Client {
	tr := client.Transport.(*http.Transport).Clone()
	tr.DialContext = nil
	return &http.Client{Transport: tr, Timeout: 5 * time.Second}
}

func TestDelegateClientPresentsClientCertificate(t *testing.T) {
	pki := newTestPKI(t)
	srv := newVerifyClientServer(t, pki)
	enabled := true
	configureDelegateTLS(t, func(ssl *appmesh.SSLConfig) {
		ssl.SSLEnabled = &enabled
		ssl.VerifyServer = true
		ssl.SSLCAPath = pki.caPath
		ssl.SSLClientCertificateFile = pki.clientCert
		ssl.SSLClientCertificateKeyFile = pki.clientKey
	})

	for _, longRunning := range []bool{false, true} {
		client, err := getDelegateClient(longRunning)
		if err != nil {
			t.Fatalf("longRunning=%v: getDelegateClient failed: %v", longRunning, err)
		}
		resp, err := delegateClientForTest(client).Get(srv.URL + "/")
		if err != nil {
			t.Fatalf("longRunning=%v: delegate request with client certificate failed: %v", longRunning, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("longRunning=%v: status = %d, want 200", longRunning, resp.StatusCode)
		}
	}
}

func TestDelegateClientWithoutCertificateRejectedByVerifyClient(t *testing.T) {
	pki := newTestPKI(t)
	srv := newVerifyClientServer(t, pki)
	enabled := true
	configureDelegateTLS(t, func(ssl *appmesh.SSLConfig) {
		ssl.SSLEnabled = &enabled
		ssl.VerifyServer = true
		ssl.SSLCAPath = pki.caPath
		ssl.SSLClientCertificateFile = ""
		ssl.SSLClientCertificateKeyFile = ""
	})

	client, err := getDelegateClient(false)
	if err != nil {
		t.Fatalf("getDelegateClient without client certificate: %v", err)
	}
	resp, err := delegateClientForTest(client).Get(srv.URL + "/")
	if err == nil {
		resp.Body.Close()
		t.Fatalf("delegate without a client certificate was accepted with status %d", resp.StatusCode)
	}
}

func TestClientCertificateLoadFailureSurfaces(t *testing.T) {
	pki := newTestPKI(t)
	missing := t.TempDir()
	enabled := true
	configureDelegateTLS(t, func(ssl *appmesh.SSLConfig) {
		ssl.SSLEnabled = &enabled
		ssl.VerifyServer = false
		ssl.SSLClientCertificateFile = filepath.Join(missing, "client.pem")
		ssl.SSLClientCertificateKeyFile = filepath.Join(missing, "client-key.pem")
	})

	if _, err := getDelegateClient(false); err == nil {
		t.Fatal("getDelegateClient accepted a missing client certificate pair")
	}
	if _, err := newStreamRelayClient(); err == nil {
		t.Fatal("newStreamRelayClient accepted a missing client certificate pair")
	}
	recorder := httptest.NewRecorder()
	target, _ := url.Parse("https://127.0.0.1:6060")
	ForwardAppMeshRequest(recorder, httptest.NewRequest(http.MethodGet, "https://agent/appmesh/config", nil), target)
	if recorder.Code != http.StatusBadGateway {
		t.Fatalf("forward with missing client certificate: status = %d, want 502", recorder.Code)
	}

	configureDelegateTLS(t, func(ssl *appmesh.SSLConfig) {
		ssl.SSLEnabled = &enabled
		ssl.VerifyServer = true
		ssl.SSLCAPath = filepath.Join(missing, "ca.pem")
		ssl.SSLClientCertificateFile = pki.clientCert
		ssl.SSLClientCertificateKeyFile = pki.clientKey
	})
	if _, err := getDelegateClient(false); err == nil {
		t.Fatal("getDelegateClient accepted a missing CA")
	}
}

func TestDelegateClientPlaintextIgnoresCertificateMaterial(t *testing.T) {
	missing := t.TempDir()
	disabled := false
	configureDelegateTLS(t, func(ssl *appmesh.SSLConfig) {
		ssl.SSLEnabled = &disabled
		ssl.VerifyServer = true
		ssl.SSLCAPath = filepath.Join(missing, "missing-ca.pem")
		ssl.SSLClientCertificateFile = filepath.Join(missing, "missing.pem")
		ssl.SSLClientCertificateKeyFile = ""
	})

	tr := getDelegateClientForTest(t, false).Transport.(*http.Transport)
	if len(tr.TLSClientConfig.Certificates) != 0 {
		t.Fatalf("plaintext delegate client loaded %d certificates", len(tr.TLSClientConfig.Certificates))
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(srv.Close)
	resp, err := delegateClientForTest(getDelegateClientForTest(t, false)).Get(srv.URL + "/")
	if err != nil {
		t.Fatalf("plaintext delegate request failed: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}

	relay, err := newStreamRelayClient()
	if err != nil {
		t.Fatalf("plaintext relay client: %v", err)
	}
	relay.CloseIdleConnections()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		conn, acceptErr := ln.Accept()
		if acceptErr == nil {
			conn.Close()
		}
	}()
	conn, err := dialTCPConnection(ln.Addr(), true)
	if err != nil {
		t.Fatalf("plaintext TCP dial with half-set certificate material failed: %v", err)
	}
	conn.close()
}

func getDelegateClientForTest(t *testing.T, longRunning bool) *http.Client {
	t.Helper()
	client, err := getDelegateClient(longRunning)
	if err != nil {
		t.Fatalf("getDelegateClient(%v): %v", longRunning, err)
	}
	return client
}
