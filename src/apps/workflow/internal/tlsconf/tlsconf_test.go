package tlsconf

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	appmesh "github.com/laoshanxi/app-mesh/src/sdk/go"
)

func unsetEnv(t *testing.T, key string) {
	t.Helper()
	saved, had := os.LookupEnv(key)
	if err := os.Unsetenv(key); err != nil {
		t.Fatal(err)
	}
	if had {
		t.Cleanup(func() { _ = os.Setenv(key, saved) })
		return
	}
	t.Cleanup(func() { _ = os.Unsetenv(key) })
}

func isolateHostInstall(t *testing.T) {
	t.Helper()
	t.Setenv(EnvConfigRoot, t.TempDir())
	t.Setenv("APPMESH_HOME", "")
	t.Setenv("APPMESH_WORK_DIR", "")
	t.Setenv("APPMESH_BaseConfig_WorkingDirectory", "")
	unsetEnv(t, EnvSSLEnabled)
}

func TestApplyDefaultsToVerify(t *testing.T) {
	isolateHostInstall(t)
	const anyCA = "/opt/appmesh/ssl/ca.pem"
	cases := []struct {
		name       string
		verifyEnv  string
		caEnv      string
		skipVerify bool
		caPinned   bool
	}{
		{"unset verifies", "", "", false, false},
		{"explicit true verifies", "true", "", false, false},
		{"false disables verification", "false", "", true, false},
		{"zero disables verification", "0", "", true, false},
		{"uppercase FALSE disables verification", "FALSE", "", true, false},
		{"unrecognized value fails closed to verification", "yes", "", false, false},
		{"CA pinned while verifying", "", anyCA, false, true},
		{"opt-out wins over pinned CA", "false", anyCA, true, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(EnvVerify, tc.verifyEnv)
			t.Setenv(EnvCA, tc.caEnv)
			t.Setenv(EnvTransport, "tls")
			opt := appmesh.Option{}
			Apply(&opt)
			if opt.InsecureSkipVerify != tc.skipVerify {
				t.Fatalf("InsecureSkipVerify = %v, want %v", opt.InsecureSkipVerify, tc.skipVerify)
			}
			if tc.caPinned && (opt.SSLTrustedCA == nil || *opt.SSLTrustedCA != tc.caEnv) {
				t.Fatalf("SSLTrustedCA = %v, want %q", opt.SSLTrustedCA, tc.caEnv)
			}
			if !tc.caPinned && opt.SSLTrustedCA != nil {
				t.Fatalf("SSLTrustedCA = %q, want nil", *opt.SSLTrustedCA)
			}
		})
	}
}

func TestApplyVerifiesDaemonCertificate(t *testing.T) {
	addr, goodCA := startTestTLSDaemon(t)
	badDER, _ := generateSelfSigned(t)
	badCA := writeCert(t, badDER)

	t.Setenv(EnvVerify, "")
	t.Setenv(EnvCA, goodCA)
	t.Setenv(EnvTransport, "tls")
	opt := appmesh.Option{AppMeshURI: addr}
	Apply(&opt)
	if opt.InsecureSkipVerify {
		t.Fatal("pinned-CA client must not skip verification")
	}
	client, err := appmesh.NewTCPClient(opt)
	if err != nil {
		t.Fatalf("client with pinned CA must verify and connect: %v", err)
	}
	client.CloseConnection()

	t.Setenv(EnvCA, badCA)
	opt = appmesh.Option{AppMeshURI: addr}
	Apply(&opt)
	if client, err := appmesh.NewTCPClient(opt); err == nil {
		client.CloseConnection()
		t.Fatal("client with mismatched CA must fail closed, not connect")
	}
}

func generateSelfSigned(t *testing.T) ([]byte, tls.Certificate) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "appmesh-test-daemon"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		BasicConstraintsValid: true,
		IsCA:                  true,
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return der, tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func writeCert(t *testing.T, der []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func startTestTLSDaemon(t *testing.T) (addr, caFile string) {
	t.Helper()
	der, serverCert := generateSelfSigned(t)
	caFile = writeCert(t, der)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	tlsLn := tls.NewListener(ln, &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{serverCert},
	})
	go func() {
		for {
			conn, err := tlsLn.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
					return
				}
				buf := make([]byte, 1)
				_, _ = conn.Read(buf)
			}()
		}
	}()
	return ln.Addr().String(), caFile
}

func writeDaemonConfig(t *testing.T, rel, content string) string {
	t.Helper()
	root := t.TempDir()
	path := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	return root
}

func sslConfig(enabled bool) string {
	return fmt.Sprintf("REST:\n  SSL:\n    SSLEnabled: %v\n", enabled)
}

func TestTransportPlainResolvesByEnvThenConfig(t *testing.T) {
	cases := []struct {
		name      string
		env       string
		envSet    bool
		workCfg   string
		mainCfg   string
		wantPlain bool
	}{
		{"env plain wins over TLS config", "plain", true, sslConfig(true), "", true},
		{"env tls wins over plain config", "tls", true, sslConfig(false), "", false},
		{"env unset, work config disables SSL", "", false, sslConfig(false), sslConfig(true), true},
		{"env unset, work config enables SSL", "", false, sslConfig(true), sslConfig(false), false},
		{"env unset, fallback config disables SSL", "", false, "", sslConfig(false), true},
		{"env unset, absent key defaults to TLS", "", false, "REST:\n  SSL:\n", "", false},
		{"env unset, no config defaults to TLS", "", false, "", "", false},
		{"env unset, broken config fails closed to TLS", "", false, "\t:::not yaml:::", "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			isolateHostInstall(t)
			if tc.envSet {
				t.Setenv(EnvTransport, tc.env)
			} else {
				t.Setenv(EnvTransport, "")
			}
			if tc.workCfg != "" {
				t.Setenv(EnvConfigRoot, writeDaemonConfig(t, filepath.Join("work", "config", "config.yaml"), tc.workCfg))
			} else if tc.mainCfg != "" {
				t.Setenv(EnvConfigRoot, writeDaemonConfig(t, filepath.Join("config", "config.yaml"), tc.mainCfg))
			}

			if got := TransportPlain(); got != tc.wantPlain {
				t.Fatalf("TransportPlain() = %v, want %v", got, tc.wantPlain)
			}
			wantName := "tls"
			if tc.wantPlain {
				wantName = "plain"
			}
			if got := TransportName(); got != wantName {
				t.Fatalf("TransportName() = %q, want %q", got, wantName)
			}
		})
	}
}

func TestApplyPlainSkipsCA(t *testing.T) {
	isolateHostInstall(t)
	t.Setenv(EnvTransport, "plain")
	t.Setenv(EnvCA, filepath.Join(t.TempDir(), "absent-ca.pem"))

	opt := appmesh.Option{}
	Apply(&opt)
	if !opt.PlainTransport {
		t.Fatal("plain transport must be selected in plain mode")
	}
	if opt.SSLTrustedCA != nil {
		t.Fatalf("plain mode must not pin a CA, got %q", *opt.SSLTrustedCA)
	}
	if opt.InsecureSkipVerify {
		t.Fatal("plain mode must not touch InsecureSkipVerify")
	}
}

func TestRESTPortUsesAppMeshHomeWhenConfigRootUnset(t *testing.T) {
	home := writeDaemonConfig(t, filepath.Join("work", "config", "config.yaml"),
		"REST:\n  WebSocketPort: 0\n  RestListenPort: 7070\n")
	t.Setenv(EnvConfigRoot, "")
	t.Setenv("APPMESH_HOME", home)
	t.Setenv("APPMESH_WORK_DIR", "")
	t.Setenv("APPMESH_BaseConfig_WorkingDirectory", "")
	t.Setenv(EnvWebSocketPort, "")
	t.Setenv(EnvRestListenPort, "")
	if got := RESTPort(); got != 7070 {
		t.Fatalf("RESTPort() = %d, want 7070 from $APPMESH_HOME/work/config/config.yaml", got)
	}
}

func TestRESTPortResolvesEffectiveConfig(t *testing.T) {
	cases := []struct {
		name    string
		config  string
		wsEnv   string
		restEnv string
		want    int
	}{
		{"no config uses shipped defaults", "", "", "", 6063},
		{"native listener from config", "REST:\n  WebSocketPort: 7063\n  RestListenPort: 7060\n", "", "", 7063},
		{"disabled native listener falls back to agent", "REST:\n  WebSocketPort: 0\n  RestListenPort: 7060\n", "", "", 7060},
		{"absent keys mirror daemon zeros", "REST:\n  SSL:\n    SSLEnabled: true\n", "", "", 6060},
		{"out-of-range agent port defaults", "REST:\n  WebSocketPort: 0\n  RestListenPort: 80\n", "", "", 6060},
		{"env native port overrides config", "REST:\n  WebSocketPort: 7063\n  RestListenPort: 7060\n", "7090", "", 7090},
		{"env agent port used when native disabled", "REST:\n  WebSocketPort: 0\n  RestListenPort: 7060\n", "", "7091", 7091},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			isolateHostInstall(t)
			if tc.config != "" {
				t.Setenv(EnvConfigRoot, writeDaemonConfig(t, filepath.Join("work", "config", "config.yaml"), tc.config))
			}
			t.Setenv(EnvWebSocketPort, tc.wsEnv)
			t.Setenv(EnvRestListenPort, tc.restEnv)
			if got := RESTPort(); got != tc.want {
				t.Fatalf("RESTPort() = %d, want %d", got, tc.want)
			}
		})
	}
}

func TestResolveInstallRootFrom(t *testing.T) {
	t.Setenv("APPMESH_WORK_DIR", "")
	t.Setenv("APPMESH_BaseConfig_WorkingDirectory", "")

	t.Run("config root env wins and is cleaned", func(t *testing.T) {
		base := t.TempDir()
		t.Setenv(EnvConfigRoot, base+"/x/../root")
		t.Setenv("APPMESH_HOME", base+"/ignored")
		if got := resolveInstallRootFrom(""); got != filepath.Join(base, "root") {
			t.Fatalf("resolveInstallRootFrom = %q, want %q", got, filepath.Join(base, "root"))
		}
	})

	t.Run("APPMESH_HOME when config root unset", func(t *testing.T) {
		t.Setenv(EnvConfigRoot, "  ")
		home := t.TempDir()
		t.Setenv("APPMESH_HOME", " "+home+" ")
		if got := resolveInstallRootFrom(""); got != home {
			t.Fatalf("resolveInstallRootFrom = %q, want %q", got, home)
		}
	})

	t.Run("install layout with config dir", func(t *testing.T) {
		t.Setenv(EnvConfigRoot, "")
		t.Setenv("APPMESH_HOME", "")
		install := filepath.Join(t.TempDir(), "appmesh-3.0.1")
		if err := os.MkdirAll(filepath.Join(install, "config"), 0o755); err != nil {
			t.Fatal(err)
		}
		if got := resolveInstallRootFrom(filepath.Join(install, "bin", "workflow")); got != install {
			t.Fatalf("resolveInstallRootFrom = %q, want %q", got, install)
		}
	})

	t.Run("install layout with work dir", func(t *testing.T) {
		t.Setenv(EnvConfigRoot, "")
		t.Setenv("APPMESH_HOME", "")
		install := filepath.Join(t.TempDir(), "appmesh-3.0.1")
		if err := os.MkdirAll(filepath.Join(install, "work"), 0o755); err != nil {
			t.Fatal(err)
		}
		if got := resolveInstallRootFrom(filepath.Join(install, "bin", "workflow")); got != install {
			t.Fatalf("resolveInstallRootFrom = %q, want %q", got, install)
		}
	})

	t.Run("symlinked executable resolves through links", func(t *testing.T) {
		t.Setenv(EnvConfigRoot, "")
		t.Setenv("APPMESH_HOME", "")
		base := t.TempDir()
		install := filepath.Join(base, "appmesh-3.0.1")
		if err := os.MkdirAll(filepath.Join(install, "bin"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(install, "config"), 0o755); err != nil {
			t.Fatal(err)
		}
		exe := filepath.Join(install, "bin", "workflow")
		if err := os.WriteFile(exe, []byte("bin"), 0o755); err != nil {
			t.Fatal(err)
		}
		link := filepath.Join(base, "link-workflow")
		if err := os.Symlink(exe, link); err != nil {
			t.Fatal(err)
		}
		want, err := filepath.EvalSymlinks(install)
		if err != nil {
			t.Fatal(err)
		}
		if got := resolveInstallRootFrom(link); got != want {
			t.Fatalf("resolveInstallRootFrom = %q, want %q", got, want)
		}
	})

	t.Run("no markers falls back to OS default", func(t *testing.T) {
		t.Setenv(EnvConfigRoot, "")
		t.Setenv("APPMESH_HOME", "")
		want := "c:/local/appmesh"
		if runtime.GOOS != "windows" {
			want = "/opt/appmesh"
		}
		if got := resolveInstallRootFrom(filepath.Join(t.TempDir(), "bin", "workflow")); got != want {
			t.Fatalf("resolveInstallRootFrom = %q, want %q", got, want)
		}
	})
}

func TestResolveWorkDir(t *testing.T) {
	root := t.TempDir()

	t.Run("default is root/work", func(t *testing.T) {
		t.Setenv("APPMESH_WORK_DIR", "")
		t.Setenv("APPMESH_BaseConfig_WorkingDirectory", "")
		if got := resolveWorkDir(root); got != filepath.Join(root, "work") {
			t.Fatalf("resolveWorkDir = %q, want %q", got, filepath.Join(root, "work"))
		}
	})

	t.Run("APPMESH_WORK_DIR wins and is cleaned", func(t *testing.T) {
		t.Setenv("APPMESH_WORK_DIR", root+"/a/../workdir")
		t.Setenv("APPMESH_BaseConfig_WorkingDirectory", "ignored")
		if got := resolveWorkDir(root); got != filepath.Join(root, "workdir") {
			t.Fatalf("resolveWorkDir = %q, want %q", got, filepath.Join(root, "workdir"))
		}
	})

	t.Run("relative APPMESH_WORK_DIR joins root", func(t *testing.T) {
		t.Setenv("APPMESH_WORK_DIR", "relative-work")
		if got := resolveWorkDir(root); got != filepath.Join(root, "relative-work") {
			t.Fatalf("resolveWorkDir = %q, want %q", got, filepath.Join(root, "relative-work"))
		}
	})

	t.Run("APPMESH_BaseConfig_WorkingDirectory is second", func(t *testing.T) {
		t.Setenv("APPMESH_WORK_DIR", "  ")
		t.Setenv("APPMESH_BaseConfig_WorkingDirectory", "base-work")
		if got := resolveWorkDir(root); got != filepath.Join(root, "base-work") {
			t.Fatalf("resolveWorkDir = %q, want %q", got, filepath.Join(root, "base-work"))
		}
	})
}

func TestResolveCA(t *testing.T) {
	isolateHostInstall(t)
	root := t.TempDir()
	t.Setenv(EnvConfigRoot, root)
	workDir := filepath.Join(root, "work")
	writeFile := func(path string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("ca"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("APPMESH_CA wins even when absent", func(t *testing.T) {
		absent := filepath.Join(t.TempDir(), "absent.pem")
		t.Setenv(EnvCA, absent)
		if got := ResolveCA(); got != absent {
			t.Fatalf("ResolveCA = %q, want %q", got, absent)
		}
	})

	t.Run("work CA wins over root CA", func(t *testing.T) {
		t.Setenv(EnvCA, "")
		writeFile(filepath.Join(workDir, "ssl", "ca.pem"))
		writeFile(filepath.Join(root, "ssl", "ca.pem"))
		if got := ResolveCA(); got != filepath.Join(workDir, "ssl", "ca.pem") {
			t.Fatalf("ResolveCA = %q, want the work-dir CA", got)
		}
	})

	t.Run("root CA is the fallback", func(t *testing.T) {
		if err := os.RemoveAll(filepath.Join(workDir, "ssl")); err != nil {
			t.Fatal(err)
		}
		if got := ResolveCA(); got != filepath.Join(root, "ssl", "ca.pem") {
			t.Fatalf("ResolveCA = %q, want the root CA", got)
		}
	})

	t.Run("directory named ca.pem is rejected", func(t *testing.T) {
		if err := os.RemoveAll(filepath.Join(root, "ssl")); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(root, "ssl", "ca.pem"), 0o755); err != nil {
			t.Fatal(err)
		}
		if got := ResolveCA(); got != "" {
			t.Fatalf("ResolveCA = %q, want empty for a directory", got)
		}
	})

	t.Run("no CA anywhere returns empty", func(t *testing.T) {
		if err := os.RemoveAll(filepath.Join(root, "ssl")); err != nil {
			t.Fatal(err)
		}
		if got := ResolveCA(); got != "" {
			t.Fatalf("ResolveCA = %q, want empty", got)
		}
	})
}

func TestApplyCAPrecedence(t *testing.T) {
	isolateHostInstall(t)
	root := t.TempDir()
	t.Setenv(EnvConfigRoot, root)
	workCA := filepath.Join(root, "work", "ssl", "ca.pem")
	rootCA := filepath.Join(root, "ssl", "ca.pem")
	for _, p := range []string{workCA, rootCA} {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("ca"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("explicit APPMESH_CA wins over discovered CAs", func(t *testing.T) {
		t.Setenv(EnvTransport, "tls")
		t.Setenv(EnvVerify, "")
		explicit := filepath.Join(t.TempDir(), "custom-ca.pem")
		t.Setenv(EnvCA, explicit)
		opt := appmesh.Option{}
		Apply(&opt)
		if opt.SSLTrustedCA == nil || *opt.SSLTrustedCA != explicit {
			t.Fatalf("SSLTrustedCA = %v, want %q", opt.SSLTrustedCA, explicit)
		}
	})

	t.Run("work CA wins over root CA", func(t *testing.T) {
		t.Setenv(EnvTransport, "tls")
		t.Setenv(EnvVerify, "")
		t.Setenv(EnvCA, "")
		opt := appmesh.Option{}
		Apply(&opt)
		if opt.SSLTrustedCA == nil || *opt.SSLTrustedCA != workCA {
			t.Fatalf("SSLTrustedCA = %v, want %q", opt.SSLTrustedCA, workCA)
		}
		if opt.InsecureSkipVerify {
			t.Fatal("CA-pinned client must not skip verification")
		}
	})

	t.Run("verify opt-out skips discovered CA", func(t *testing.T) {
		t.Setenv(EnvTransport, "tls")
		t.Setenv(EnvVerify, "false")
		t.Setenv(EnvCA, "")
		opt := appmesh.Option{}
		Apply(&opt)
		if !opt.InsecureSkipVerify || opt.SSLTrustedCA != nil {
			t.Fatalf("opt-out got skip=%v ca=%v, want skip=true ca=nil", opt.InsecureSkipVerify, opt.SSLTrustedCA)
		}
	})

	t.Run("plain mode skips discovered CA", func(t *testing.T) {
		t.Setenv(EnvTransport, "plain")
		t.Setenv(EnvVerify, "")
		t.Setenv(EnvCA, "")
		opt := appmesh.Option{}
		Apply(&opt)
		if !opt.PlainTransport || opt.SSLTrustedCA != nil {
			t.Fatalf("plain got plain=%v ca=%v, want plain=true ca=nil", opt.PlainTransport, opt.SSLTrustedCA)
		}
	})

	t.Run("root CA fallback when work CA absent", func(t *testing.T) {
		if err := os.Remove(workCA); err != nil {
			t.Fatal(err)
		}
		t.Setenv(EnvTransport, "tls")
		t.Setenv(EnvVerify, "")
		t.Setenv(EnvCA, "")
		opt := appmesh.Option{}
		Apply(&opt)
		if opt.SSLTrustedCA == nil || *opt.SSLTrustedCA != rootCA {
			t.Fatalf("SSLTrustedCA = %v, want %q", opt.SSLTrustedCA, rootCA)
		}
	})
}

func TestEnvSSLEnabledOverridesConfigFile(t *testing.T) {
	cases := []struct {
		name      string
		sslEnv    string
		workCfg   string
		wantPlain bool
	}{
		{"env 0 with no config file dials plain", "0", "", true},
		{"env false with no config file dials plain", "false", "", true},
		{"env false overrides TLS config file", "false", sslConfig(true), true},
		{"env true overrides plain config file", "true", sslConfig(false), false},
		{"numeric 1 enables TLS", "1", "", false},
		{"numeric +1 enables TLS", "+1", "", false},
		{"numeric -1 disables TLS", "-1", "", true},
		{"numeric 0 disables TLS", "0", sslConfig(true), true},
		{"garbage value disables like the daemon coercion", "yes", sslConfig(true), true},
		{"only the exact literal true enables", "TRUE", "", true},
		{"huge numeric stays TLS via the sign", "99999999999999999999", "", false},
		{"set-empty disables like the daemon coercion", "", sslConfig(true), true},
		{"env unset keeps the config file decision", "", sslConfig(true), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			isolateHostInstall(t)
			if tc.name != "env unset keeps the config file decision" {
				t.Setenv(EnvSSLEnabled, tc.sslEnv)
			}
			if tc.workCfg != "" {
				t.Setenv(EnvConfigRoot, writeDaemonConfig(t, filepath.Join("work", "config", "config.yaml"), tc.workCfg))
			}

			if got := TransportPlain(); got != tc.wantPlain {
				t.Fatalf("TransportPlain() = %v, want %v (sslEnv=%q)", got, tc.wantPlain, tc.sslEnv)
			}
		})
	}
}

func TestEnvSSLEnabledParsing(t *testing.T) {
	cases := []struct {
		name           string
		value          string
		wantEnabled    bool
		wantOverridden bool
	}{
		{"absent leaves the decision to the config", "", false, false},
		{"present-empty coerces to disabled", "", false, true},
		{"one is enabled", "1", true, true},
		{"plus-signed one is enabled", "+1", true, true},
		{"zero is disabled", "0", false, true},
		{"minus zero is disabled", "-0", false, true},
		{"leading zeros are numeric", "007", true, true},
		{"minus one is disabled", "-1", false, true},
		{"negative overflow is disabled", "-99999999999999999999", false, true},
		{"positive overflow is enabled", "99999999999999999999", true, true},
		{"decimal point is not numeric: disabled", "1.5", false, true},
		{"padded value is not numeric: disabled", " 1", false, true},
		{"bare sign is not numeric: disabled", "+", false, true},
		{"literal true is enabled", "true", true, true},
		{"capitalized true is disabled", "True", false, true},
		{"literal false is disabled", "false", false, true},
		{"garbage is disabled", "yes", false, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.name == "absent leaves the decision to the config" {
				unsetEnv(t, EnvSSLEnabled)
			} else {
				t.Setenv(EnvSSLEnabled, tc.value)
			}
			enabled, overridden := envSSLEnabled()
			if enabled != tc.wantEnabled || overridden != tc.wantOverridden {
				t.Fatalf("envSSLEnabled() = (%v, %v), want (%v, %v) for %q",
					enabled, overridden, tc.wantEnabled, tc.wantOverridden, tc.value)
			}
		})
	}
}

func TestResolveClientCertificate(t *testing.T) {
	isolateHostInstall(t)
	root := t.TempDir()
	t.Setenv(EnvConfigRoot, root)
	workDir := filepath.Join(root, "work")
	writeFiles := func(dir string) {
		t.Helper()
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"client.pem", "client-key.pem"} {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(name), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}

	if cert, key := ResolveClientCertificate(); cert != "" || key != "" {
		t.Fatalf("ResolveClientCertificate = %q,%q, want empty", cert, key)
	}

	t.Run("root pair is the fallback", func(t *testing.T) {
		writeFiles(filepath.Join(root, "ssl"))
		cert, key := ResolveClientCertificate()
		if cert != filepath.Join(root, "ssl", "client.pem") || key != filepath.Join(root, "ssl", "client-key.pem") {
			t.Fatalf("ResolveClientCertificate = %q,%q, want the root pair", cert, key)
		}
	})

	t.Run("work pair wins over root pair", func(t *testing.T) {
		writeFiles(filepath.Join(workDir, "ssl"))
		cert, key := ResolveClientCertificate()
		if cert != filepath.Join(workDir, "ssl", "client.pem") || key != filepath.Join(workDir, "ssl", "client-key.pem") {
			t.Fatalf("ResolveClientCertificate = %q,%q, want the work pair", cert, key)
		}
	})

	t.Run("an incomplete work pair falls back to the root pair", func(t *testing.T) {
		if err := os.Remove(filepath.Join(workDir, "ssl", "client-key.pem")); err != nil {
			t.Fatal(err)
		}
		cert, key := ResolveClientCertificate()
		if cert != filepath.Join(root, "ssl", "client.pem") || key != filepath.Join(root, "ssl", "client-key.pem") {
			t.Fatalf("ResolveClientCertificate = %q,%q, want the root pair", cert, key)
		}
	})
}

func TestApplyPresentsClientCertificate(t *testing.T) {
	isolateHostInstall(t)
	root := t.TempDir()
	t.Setenv(EnvConfigRoot, root)
	t.Setenv(EnvTransport, "tls")
	t.Setenv(EnvVerify, "")
	t.Setenv(EnvCA, "")

	clientDER, clientCert := generateSelfSigned(t)
	dir := filepath.Join(root, "work", "ssl")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(clientCert.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "client.pem"),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: clientCert.Certificate[0]}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "client-key.pem"),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}

	addr, caFile := startTestMTLSDaemon(t, clientDER)
	t.Setenv(EnvCA, caFile)
	opt := appmesh.Option{AppMeshURI: addr}
	Apply(&opt)
	wantCert := filepath.Join(dir, "client.pem")
	wantKey := filepath.Join(dir, "client-key.pem")
	if opt.SSLClientCertificateFile != wantCert || opt.SSLClientCertificateKeyFile != wantKey {
		t.Fatalf("client certificate = %q,%q, want %q,%q", opt.SSLClientCertificateFile,
			opt.SSLClientCertificateKeyFile, wantCert, wantKey)
	}
	client, err := appmesh.NewTCPClient(opt)
	if err != nil {
		t.Fatalf("client with node certificate must pass VerifyClient mTLS: %v", err)
	}
	client.CloseConnection()

	if err := os.Remove(filepath.Join(dir, "client.pem")); err != nil {
		t.Fatal(err)
	}
	noCert := appmesh.Option{AppMeshURI: addr}
	Apply(&noCert)
	if noCert.SSLClientCertificateFile != "" || noCert.SSLClientCertificateKeyFile != "" {
		t.Fatalf("missing client certificate must leave paths empty")
	}
	if client, err := appmesh.NewTCPClient(noCert); err == nil {
		client.CloseConnection()
		t.Fatal("client without a client certificate must fail the VerifyClient handshake")
	}
}

func startTestMTLSDaemon(t *testing.T, clientDER []byte) (addr, caFile string) {
	t.Helper()
	der, serverCert := generateSelfSigned(t)
	caFile = writeCert(t, der)
	clientRoot, err := x509.ParseCertificate(clientDER)
	if err != nil {
		t.Fatal(err)
	}
	clientPool := x509.NewCertPool()
	clientPool.AddCert(clientRoot)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	tlsLn := tls.NewListener(ln, &tls.Config{
		MinVersion:   tls.VersionTLS12,
		MaxVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{serverCert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    clientPool,
	})
	go func() {
		for {
			conn, err := tlsLn.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
					return
				}
				buf := make([]byte, 1)
				_, _ = conn.Read(buf)
			}()
		}
	}()
	return ln.Addr().String(), caFile
}
