// Package tlsconf resolves the Workflow engine's connection policy for
// connections that carry real credentials (caller Dex bearers, run/control
// capabilities).
//
// Transport: the daemon's frame port speaks TLS by default, plaintext frames
// under SSL.SSLEnabled=false. APPMESH_ENGINE_TRANSPORT overrides; otherwise the
// daemon's effective configuration decides — the config.yaml as overridden by
// the APPMESH_REST_<Key> env variables the daemon itself applies — and anything
// unreadable defaults to TLS. All engine clients must resolve their Option
// through Apply — never hardcode a transport or InsecureSkipVerify. TLS
// verification mirrors the daemon's OIDC semantics: on by default, an optional
// CA pins the anchor, and only an explicit opt-out disables it.
package tlsconf

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	appmesh "github.com/laoshanxi/app-mesh/src/sdk/go"
)

// EnvVerify disables verification when set to "false"/"0" (case-insensitive).
const EnvVerify = "APPMESH_ENGINE_TLS_VERIFY"

// EnvCA is the PEM CA file (or directory) replacing the trust anchor.
const EnvCA = "APPMESH_CA"

// EnvTransport forces the daemon frame transport: "plain" or "tls" (default);
// unset falls back to the daemon config file.
const EnvTransport = "APPMESH_ENGINE_TRANSPORT"

// EnvConfigRoot overrides the daemon installation root probed for the effective config.yaml.
const EnvConfigRoot = "APPMESH_ENGINE_CONFIG_ROOT"

// EnvWebSocketPort, EnvTcpApiPort and EnvRestListenPort mirror the daemon's
// APPMESH_REST_<Key> overrides; the workflow process inherits them from the daemon.
const (
	EnvWebSocketPort  = "APPMESH_REST_WebSocketPort"
	EnvTcpApiPort     = "APPMESH_REST_TcpApiPort"
	EnvRestListenPort = "APPMESH_REST_RestListenPort"
)

// EnvSSLEnabled mirrors the daemon's APPMESH_REST_SSL_SSLEnabled override of
// the REST.SSL.SSLEnabled config leaf: an env-only deployment disables daemon
// TLS through it, so the workflow must honor it as well or keep dialing the
// plaintext frame port with TLS.
const EnvSSLEnabled = "APPMESH_REST_SSL_SSLEnabled"

// Default REST listener ports from the shipped daemon config.yaml.
const (
	defaultWebSocketPort  = 6063
	defaultRestListenPort = 6060
	defaultTcpApiPort     = 6062
)

// VerifyEnabled reports whether daemon connections must verify the server
// certificate. Verification is the default; any value other than an explicit
// opt-out ("false"/"0") keeps it on, so a typo fails closed instead of open.
func VerifyEnabled() bool {
	v := os.Getenv(EnvVerify)
	return !strings.EqualFold(v, "false") && v != "0"
}

// TransportPlain reports whether engine connections dial the daemon's plaintext
// frame port: the env override wins, else the daemon config; unreadable = TLS.
func TransportPlain() bool {
	if value, set := os.LookupEnv(EnvTransport); set && value != "" {
		return strings.EqualFold(value, "plain")
	}
	return !daemonSSLEnabled()
}

// TransportName labels the selected transport for startup errors and logs.
func TransportName() string {
	if TransportPlain() {
		return "plain"
	}
	return "tls"
}

// RESTPort returns the port of the daemon REST entry local Engine calls use:
// the native WebSocketPort listener when enabled, otherwise the agent's
// RestListenPort (the only REST entry when the native listener is disabled).
func RESTPort() int {
	cfg := readDaemonRESTConfig()
	if cfg.webSocketPort > 0 {
		return cfg.webSocketPort
	}
	return cfg.restListenPort
}

type daemonRESTConfig struct {
	sslEnabled     bool
	webSocketPort  int
	restListenPort int
	tcpApiPort     int
}

func isDir(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.IsDir()
}

func isRegularFile(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}

func resolveInstallRoot() string {
	exePath, _ := os.Executable()
	return resolveInstallRootFrom(exePath)
}

func resolveInstallRootFrom(exePath string) string {
	if root := strings.TrimSpace(os.Getenv(EnvConfigRoot)); root != "" {
		return filepath.Clean(root)
	}
	if root := strings.TrimSpace(os.Getenv("APPMESH_HOME")); root != "" {
		return filepath.Clean(root)
	}
	if exePath = strings.TrimSpace(exePath); exePath != "" {
		if resolved, err := filepath.EvalSymlinks(exePath); err == nil {
			exePath = resolved
		}
		dir := filepath.Dir(filepath.Dir(filepath.Clean(exePath)))
		if isDir(filepath.Join(dir, "config")) || isDir(filepath.Join(dir, "work")) {
			return dir
		}
	}
	if runtime.GOOS == "windows" {
		return "c:/local/appmesh"
	}
	return "/opt/appmesh"
}

func resolveWorkDir(root string) string {
	workDir := strings.TrimSpace(os.Getenv("APPMESH_WORK_DIR"))
	if workDir == "" {
		workDir = strings.TrimSpace(os.Getenv("APPMESH_BaseConfig_WorkingDirectory"))
	}
	if workDir == "" {
		return filepath.Join(root, "work")
	}
	if !filepath.IsAbs(workDir) {
		workDir = filepath.Join(root, workDir)
	}
	return filepath.Clean(workDir)
}

// ResolveCA returns the PEM CA path for daemon TLS verification: APPMESH_CA,
// then <workDir>/ssl/ca.pem, then <root>/ssl/ca.pem, or "" if absent.
func ResolveCA() string {
	if ca := strings.TrimSpace(os.Getenv(EnvCA)); ca != "" {
		return ca
	}
	root := resolveInstallRoot()
	workDir := resolveWorkDir(root)
	for _, candidate := range []string{
		filepath.Join(workDir, "ssl", "ca.pem"),
		filepath.Join(root, "ssl", "ca.pem"),
	} {
		if isRegularFile(candidate) {
			return candidate
		}
	}
	return ""
}

// ResolveClientCertificate returns the client certificate and key pair that the
// workflow presents to a daemon with VerifyClient enabled: the first complete
// pair found at <workDir>/ssl/client.pem + client-key.pem, then
// <root>/ssl/client.pem + client-key.pem. Both paths are empty when neither
// location has the pair.
func ResolveClientCertificate() (certPath, keyPath string) {
	root := resolveInstallRoot()
	workDir := resolveWorkDir(root)
	for _, dir := range []string{
		filepath.Join(workDir, "ssl"),
		filepath.Join(root, "ssl"),
	} {
		cert := filepath.Join(dir, "client.pem")
		key := filepath.Join(dir, "client-key.pem")
		if isRegularFile(cert) && isRegularFile(key) {
			return cert, key
		}
	}
	return "", ""
}

// readDaemonRESTConfig reads the daemon's effective REST settings from the
// first existing config file in its own search order, then applies the
// APPMESH_REST_<Key> overrides both processes honor — the port keys and the
// SSL.SSLEnabled toggle. A missing file keeps the shipped defaults (TLS on,
// 6060/6063) minus the env overrides; a broken file fails closed to TLS but
// keeps the port defaults. Like the daemon, an out-of-range RestListenPort
// falls back to its default.
func readDaemonRESTConfig() daemonRESTConfig {
	cfg := daemonRESTConfig{
		sslEnabled:     true,
		webSocketPort:  defaultWebSocketPort,
		restListenPort: defaultRestListenPort,
		tcpApiPort:     defaultTcpApiPort,
	}
	root := resolveInstallRoot()
	workDir := resolveWorkDir(root)
	for _, candidate := range []string{
		filepath.Join(workDir, "config", "config.yaml"),
		filepath.Join(root, "config", "config.yaml"),
	} {
		data, err := os.ReadFile(candidate)
		if err != nil {
			continue // missing/unreadable: try the next candidate
		}
		var raw struct {
			REST struct {
				WebSocketPort  *int `yaml:"WebSocketPort"`
				RestListenPort *int `yaml:"RestListenPort"`
				TcpApiPort     *int `yaml:"TcpApiPort"`
				SSL            struct {
					// Nil (key absent) keeps TLS on, like the daemon's own default.
					SSLEnabled *bool `yaml:"SSLEnabled"`
				} `yaml:"SSL"`
			} `yaml:"REST"`
		}
		if err := yaml.Unmarshal(data, &raw); err != nil {
			return cfg // broken file: fail closed to TLS (and default ports)
		}
		cfg.sslEnabled = raw.REST.SSL.SSLEnabled == nil || *raw.REST.SSL.SSLEnabled
		// A port key absent from an existing file mirrors the daemon's parsed
		// zero value: WebSocketPort/TcpApiPort 0 disables that listener.
		cfg.webSocketPort = 0
		if raw.REST.WebSocketPort != nil {
			cfg.webSocketPort = *raw.REST.WebSocketPort
		}
		cfg.restListenPort = 0
		if raw.REST.RestListenPort != nil {
			cfg.restListenPort = *raw.REST.RestListenPort
		}
		cfg.tcpApiPort = 0
		if raw.REST.TcpApiPort != nil {
			cfg.tcpApiPort = *raw.REST.TcpApiPort
		}
		break
	}
	if v, ok := envInt(EnvWebSocketPort); ok {
		cfg.webSocketPort = v
	}
	if v, ok := envInt(EnvTcpApiPort); ok {
		cfg.tcpApiPort = v
	}
	if v, ok := envInt(EnvRestListenPort); ok {
		cfg.restListenPort = v
	}
	if cfg.restListenPort < 1000 || cfg.restListenPort > 65534 {
		cfg.restListenPort = defaultRestListenPort
	}
	// The daemon overrides the parsed REST.SSL.SSLEnabled leaf from
	// APPMESH_REST_SSL_SSLEnabled (Configuration::applyEnvConfig on the bool
	// leaf) after loading its file; an env-only deployment keeps the config
	// file untouched, so this side must read the same effective value or it
	// keeps dialing a plaintext frame port with TLS (crash-loop on invalid
	// frame headers). A broken file returns above: the daemon refuses to start
	// then, and the answer stays fail-closed TLS.
	if enabled, overridden := envSSLEnabled(); overridden {
		cfg.sslEnabled = enabled
	}
	return cfg
}

// DefaultTCPAddress returns the host:port of the daemon frame API the engine
// dials, resolved the same way the daemon resolves its own TcpApiPort, or ""
// when the TCP listener is disabled or the port is out of range.
func DefaultTCPAddress() string {
	port := readDaemonRESTConfig().tcpApiPort
	if port < 1000 || port > 65534 {
		return ""
	}
	return fmt.Sprintf("127.0.0.1:%d", port)
}

func envInt(name string) (int, bool) {
	value := strings.TrimSpace(os.Getenv(name))
	if value == "" {
		return 0, false
	}
	n, err := strconv.Atoi(value)
	if err != nil {
		return 0, false
	}
	return n, true
}

// daemonSSLEnabled reports whether the daemon's effective config enables TLS.
func daemonSSLEnabled() bool {
	return readDaemonRESTConfig().sslEnabled
}

// daemonNumberPattern matches Utility::isNumber: an optional sign followed by
// at least one ASCII digit.
var daemonNumberPattern = regexp.MustCompile(`^[+-]?[0-9]+$`)

// envSSLEnabled parses APPMESH_REST_SSL_SSLEnabled with the daemon's bool
// coercion (Configuration::applyEnvConfig on the SSLEnabled bool leaf, the same
// chain py_task.py follows): a numeric value enables when > 0, any other value
// enables only when exactly "true". overridden is true whenever the daemon
// would apply the override — i.e. whenever the variable is present, including
// an empty or unparsable value, which coerces to disabled — so a garbage value
// keeps both sides in (safe) disagreement with the config file, never in
// opposite transports.
func envSSLEnabled() (enabled, overridden bool) {
	value, set := os.LookupEnv(EnvSSLEnabled)
	if !set {
		return false, false
	}
	if daemonNumberPattern.MatchString(value) {
		if n, err := strconv.Atoi(value); err == nil {
			return n > 0, true
		}
		// Beyond int range the sign alone decides "> 0", like the daemon's
		// std::stoi comparison on an isNumber value.
		return !strings.HasPrefix(value, "-"), true
	}
	return value == "true", true
}

// Apply sets the transport, verification, and client-certificate fields of opt
// from the environment: plaintext dials when the daemon runs plaintext frames
// (no CA is loaded then — a leftover APPMESH_CA must not become a hard
// failure), and on TLS verify by default, pin APPMESH_CA when provided, and
// present the node client certificate pair when it exists, skipping
// verification only on explicit opt-out. A configured CA that cannot be loaded
// is a hard error at client creation — never a silent fallback to skipping
// verification.
func Apply(opt *appmesh.Option) {
	if TransportPlain() {
		opt.PlainTransport = true
		return
	}
	if certPath, keyPath := ResolveClientCertificate(); certPath != "" {
		opt.SSLClientCertificateFile = certPath
		opt.SSLClientCertificateKeyFile = keyPath
	}
	if !VerifyEnabled() {
		opt.InsecureSkipVerify = true
		return
	}
	if caPath := ResolveCA(); caPath != "" {
		opt.SSLTrustedCA = &caPath
	}
}
