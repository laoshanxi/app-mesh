package config

import (
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/laoshanxi/app-mesh/src/agent/pkg/utils"
	appmesh "github.com/laoshanxi/app-mesh/src/sdk/go"
)

type (
	BaseConfig struct {
		LogLevel         string `yaml:"LogLevel"`
		WorkingDirectory string `yaml:"WorkingDirectory"`
	}
	RESTConfig struct {
		RESTEnabled                  bool   `yaml:"RestEnabled"`
		RESTListenAddress            string `yaml:"RestListenAddress"`
		RESTListenPort               int    `yaml:"RestListenPort"`
		TCPAPIPort                   int    `yaml:"TcpApiPort"`
		WebSocketPort                int    `yaml:"WebSocketPort"`
		PrometheusExporterListenPort int    `yaml:"PrometheusExporterListenPort"`
		CORSDisabled                 bool   `yaml:"CorsDisabled"`
		// CORS is opt-in like on the daemon: the request Origin is echoed only
		// when listed here. The default empty list sends no CORS headers at all
		// (the UI is a same-origin proxy and needs none).
		CorsAllowOrigins []string `yaml:"CorsAllowOrigins"`

		SSL appmesh.SSLConfig `yaml:"SSL"`
	}
	DockerConfig struct {
		// Mirrors the daemon's Docker.Enable: false keeps the container
		// service and events push off this node.
		Enable bool `yaml:"enable"`
	}
	OIDCConfig struct {
		Issuer    string `yaml:"issuer"`
		AccessURL string `yaml:"access_url"`
		TLSVerify bool   `yaml:"tls_verify"`
		CAPath    string `yaml:"ca_path"`
	}

	Configuration struct {
		BaseConfig BaseConfig   `yaml:"BaseConfig"`
		REST       RESTConfig   `yaml:"REST"`
		Docker     DockerConfig `yaml:"Docker"`
	}
)

var logger *utils.Logger = utils.GetLogger()

func defaultConfiguration() Configuration {
	return Configuration{
		BaseConfig: BaseConfig{
			LogLevel: "INFO",
		},
		REST: RESTConfig{
			RESTEnabled:                  true,
			RESTListenAddress:            "127.0.0.1",
			RESTListenPort:               6060,
			TCPAPIPort:                   6062,
			WebSocketPort:                6063,
			PrometheusExporterListenPort: 0,
			CORSDisabled:                 false,
			CorsAllowOrigins:             []string{},

			SSL: appmesh.SSLConfig{
				SSLCAPath:                   "ssl/ca.pem",
				SSLCertificateFile:          "ssl/server.pem",
				SSLCertificateKeyFile:       "ssl/server-key.pem",
				SSLClientCertificateFile:    "ssl/client.pem",
				SSLClientCertificateKeyFile: "ssl/client-key.pem",
				VerifyClient:                false,
				VerifyServer:                true,
			},
		},
		Docker: DockerConfig{
			Enable: true,
		},
	}
}

// default configuration
var ConfigData = defaultConfiguration()

var OIDCData = OIDCConfig{
	Issuer:    "http://127.0.0.1:6065/auth",
	AccessURL: "http://127.0.0.1:6065/auth",
	TLSVerify: true,
}

func applyLogLevel(rawLevel string) {
	level := strings.TrimSpace(rawLevel)
	if level == "" {
		return
	}
	if err := utils.SetLogLevel(level); err != nil {
		logger.Warnf("Invalid BaseConfig.LogLevel %q, keeping current level: %v", level, err)
	}
}

func init() {
	if err := readConfigInto(&ConfigData); err != nil {
		logger.Errorf("Failed to initialize config: %v", err)
	} else {
		applyLogLevel(ConfigData.BaseConfig.LogLevel)
	}
	if err := readOIDCConfig(); err != nil {
		logger.Errorf("Failed to initialize OIDC config: %v", err)
	}
}

// Reload re-reads config.yaml into a fresh Configuration without mutating ConfigData.
func Reload() (Configuration, error) {
	cfg := defaultConfiguration()
	if err := readConfigInto(&cfg); err != nil {
		return cfg, err
	}
	applyLogLevel(cfg.BaseConfig.LogLevel)
	resolveSSLPaths(&cfg)
	return cfg, nil
}

// Installation-root layout names; mirrors the daemon's APPMESH_WORK_* macros.
const (
	WorkDirName   = "work"
	ShareDirName  = "share"
	ConfigDirName = "config"
)

// ConfigFileCandidates lists the config locations the loader searches and a watcher stats.
func ConfigFileCandidates() []string {
	return []string{
		filepath.Join(GetAppMeshWorkDir(), ConfigDirName, "config.yaml"),
		filepath.Join(GetAppMeshHomeDir(), ConfigDirName, "config.yaml"),
	}
}

func resolveSSLPaths(cfg *Configuration) {
	cfg.REST.SSL.SSLCAPath = ResolveAbsolutePath(cfg.REST.SSL.SSLCAPath)
	cfg.REST.SSL.SSLCertificateFile = ResolveAbsolutePath(cfg.REST.SSL.SSLCertificateFile)
	cfg.REST.SSL.SSLCertificateKeyFile = ResolveAbsolutePath(cfg.REST.SSL.SSLCertificateKeyFile)
	cfg.REST.SSL.SSLClientCertificateFile = ResolveAbsolutePath(cfg.REST.SSL.SSLClientCertificateFile)
	cfg.REST.SSL.SSLClientCertificateKeyFile = ResolveAbsolutePath(cfg.REST.SSL.SSLClientCertificateKeyFile)
}

// Convert all relative paths to absolute paths
func ResolveAbsolutePaths() {
	resolveSSLPaths(&ConfigData)
	if OIDCData.CAPath != "" {
		OIDCData.CAPath = ResolveAbsolutePath(OIDCData.CAPath)
	}
}

// canonicalYAML parses YAML through a generic map, rewriting keys to the
// yaml-tag casing of targetType (see canonicalizeKeys), and returns the
// canonical bytes plus the parsed map: which keys the file actually defines
// governs environment overrides (viper/mapstructure used to match keys
// case-insensitively). The caller unmarshals the bytes into the target struct.
func canonicalYAML(data []byte, targetType reflect.Type) ([]byte, map[string]interface{}, error) {
	var fileConfig map[string]interface{}
	if err := yaml.Unmarshal(data, &fileConfig); err != nil {
		return nil, nil, err
	}
	canonicalizeKeys(fileConfig, targetType)
	content, err := yaml.Marshal(fileConfig)
	if err != nil {
		return nil, nil, err
	}
	return content, fileConfig, nil
}

func readConfig() error {
	return readConfigInto(&ConfigData)
}

func readConfigInto(target *Configuration) error {
	path, err := findConfigFile("config", "../../../../daemon")
	if err != nil {
		// Pure-environment deployment: no config file anywhere. Seed the key
		// set from the defaults so APPMESH_* env overrides still apply.
		logger.Infof("no config file found; applying environment overrides to defaults")
		if defaultBytes, marshalErr := yaml.Marshal(target); marshalErr == nil {
			var defaults map[string]interface{}
			if yaml.Unmarshal(defaultBytes, &defaults) == nil {
				return overrideConfigWithEnv(target, defaults)
			}
		}
		return overrideConfigWithEnv(target, map[string]interface{}{})
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("failed to read config file: %w", err)
	}

	content, fileConfig, err := canonicalYAML(data, reflect.TypeOf(Configuration{}))
	if err != nil {
		return fmt.Errorf("failed to unmarshal config: %w", err)
	}
	if err := yaml.Unmarshal(content, target); err != nil {
		return fmt.Errorf("failed to unmarshal config: %w", err)
	}

	// Override config with environment variables
	return overrideConfigWithEnv(target, fileConfig)
}

// findConfigFile locates name.yaml in <WorkDir>/config then <HomeDir>/config,
// prepending devPath only in local dev when no explicit install/work env is set.
func findConfigFile(name, devPath string) (string, error) {
	var paths []string
	if !IsAgentProdEnv() && devPath != "" &&
		strings.TrimSpace(os.Getenv("APPMESH_HOME")) == "" &&
		strings.TrimSpace(os.Getenv("APPMESH_WORK_DIR")) == "" {
		paths = append(paths, devPath)
	}
	paths = append(paths,
		filepath.Join(GetAppMeshWorkDir(), ConfigDirName),
		filepath.Join(GetAppMeshHomeDir(), ConfigDirName),
	)
	for _, dir := range paths {
		candidate := filepath.Join(dir, name+".yaml")
		if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
			return candidate, nil
		}
	}
	return "", fmt.Errorf("config file %q not found in %v", name+".yaml", paths)
}

// canonicalizeKeys rewrites map keys to the exact yaml tag casing of the
// target struct fields, matching case-insensitively, recursively.
func canonicalizeKeys(node map[string]interface{}, t reflect.Type) {
	if t.Kind() == reflect.Ptr {
		t = t.Elem()
	}
	if t.Kind() != reflect.Struct {
		return
	}
	for key, value := range node {
		field, tagName, ok := findFieldByYAMLTag(t, key)
		if !ok {
			continue
		}
		if tagName != key {
			delete(node, key)
			node[tagName] = value
		}
		if child, ok := value.(map[string]interface{}); ok {
			canonicalizeKeys(child, field.Type)
		}
	}
}

// findFieldByYAMLTag returns the struct field whose yaml tag (or lowercased
// field name) matches key case-insensitively.
func findFieldByYAMLTag(t reflect.Type, key string) (reflect.StructField, string, bool) {
	for i := 0; i < t.NumField(); i++ {
		field := t.Field(i)
		if field.PkgPath != "" {
			continue // unexported
		}
		tagName := field.Tag.Get("yaml")
		if idx := strings.IndexByte(tagName, ','); idx >= 0 {
			tagName = tagName[:idx]
		}
		if tagName == "-" {
			continue
		}
		if tagName == "" {
			tagName = strings.ToLower(field.Name)
		}
		if strings.EqualFold(tagName, key) {
			return field, tagName, true
		}
	}
	return reflect.StructField{}, "", false
}

func readOIDCConfig() error {
	path, err := findConfigFile("oidc", "../../../../daemon/security")
	if err != nil {
		return fmt.Errorf("failed to read oidc config file: %w", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("failed to read oidc config file: %w", err)
	}
	root := struct {
		OIDC OIDCConfig `yaml:"OIDC"`
	}{OIDC: OIDCConfig{TLSVerify: true}}
	// Canonicalize key casing to the struct yaml tags, as in readConfig.
	content, _, err := canonicalYAML(data, reflect.TypeOf(root))
	if err != nil {
		return fmt.Errorf("failed to unmarshal oidc config: %w", err)
	}
	if err := yaml.Unmarshal(content, &root); err != nil {
		return fmt.Errorf("failed to unmarshal oidc config: %w", err)
	}
	if root.OIDC.Issuer == "" {
		return fmt.Errorf("OIDC issuer is required")
	}
	if value := firstNonEmptyEnv("APPMESH_AUTH_ISSUER"); value != "" {
		root.OIDC.Issuer = value
	}
	if value := firstNonEmptyEnv("APPMESH_AUTH_ACCESS_URL"); value != "" {
		root.OIDC.AccessURL = value
	}
	if value := firstNonEmptyEnv("APPMESH_AUTH_CA_PATH"); value != "" {
		root.OIDC.CAPath = value
	}
	if value := firstNonEmptyEnv("APPMESH_AUTH_TLS_VERIFY"); value != "" {
		root.OIDC.TLSVerify = value != "0" && !strings.EqualFold(value, "false")
	}
	root.OIDC.Issuer = strings.TrimRight(root.OIDC.Issuer, "/")
	root.OIDC.AccessURL = strings.TrimRight(root.OIDC.AccessURL, "/")
	if root.OIDC.Issuer == "" || root.OIDC.AccessURL == "" {
		return fmt.Errorf("OIDC issuer and access URL must be non-empty absolute URLs")
	}
	if err := ValidateAbsoluteHTTPURL(root.OIDC.Issuer); err != nil {
		return fmt.Errorf("invalid OIDC issuer: %w", err)
	}
	if err := ValidateAbsoluteHTTPURL(root.OIDC.AccessURL); err != nil {
		return fmt.Errorf("invalid OIDC access URL: %w", err)
	}
	OIDCData = root.OIDC
	return nil
}

func firstNonEmptyEnv(names ...string) string {
	for _, name := range names {
		if value := os.Getenv(name); value != "" {
			return value
		}
	}
	return ""
}

// ValidateAbsoluteHTTPURL rejects anything that is not a bare absolute
// http(s) URL (no credentials, query, or fragment).
func ValidateAbsoluteHTTPURL(value string) error {
	parsed, err := url.Parse(value)
	if err != nil {
		return err
	}
	if (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" || parsed.Hostname() == "" {
		return fmt.Errorf("must be an absolute HTTP(S) URL")
	}
	if parsed.User != nil || parsed.RawQuery != "" || parsed.ForceQuery || parsed.Fragment != "" {
		return fmt.Errorf("credentials, query, and fragment are not allowed")
	}
	return nil
}

// overrideConfigWithEnv overrides configuration with environment variables that have the APPMESH_ prefix.
// An override applies only when the key path already exists in the config file
// (matched case-insensitively), replicating viper's IsSet semantics.
func overrideConfigWithEnv(target *Configuration, fileConfig map[string]interface{}) error {
	const prefix = "APPMESH_"
	for _, env := range os.Environ() {
		if !strings.HasPrefix(env, prefix) {
			continue
		}

		key, value, _ := strings.Cut(env, "=")
		configKey := strings.ToLower(strings.NewReplacer(prefix, "", "_", ".").Replace(key))
		path := strings.Split(configKey, ".")

		// Check if the key already exists in config and set
		if existing, ok := lookupConfigKey(fileConfig, path); ok {
			previous := fmt.Sprintf("%v", existing)
			if err := setConfigValue(target, path, value); err != nil {
				return fmt.Errorf("failed to override config %q: %w", configKey, err)
			}
			logger.Infof("Overriding config: %s (previous: %s, new: %s)", configKey, utils.MaskSecret(previous, 2,
				"***"), utils.MaskSecret(value, 2, "***"))
		} else {
			logger.Infof("Ignoring environment variable: '%s' (not found in config)", key)
		}
	}
	return nil
}

// lookupConfigKey returns the value at the dot-separated key path in the
// parsed config file map, matching keys case-insensitively.
func lookupConfigKey(node map[string]interface{}, path []string) (interface{}, bool) {
	for i, segment := range path {
		var value interface{}
		found := false
		for key, v := range node {
			if strings.EqualFold(key, segment) {
				value, found = v, true
				break
			}
		}
		if !found {
			return nil, false
		}
		if i == len(path)-1 {
			return value, true
		}
		child, ok := value.(map[string]interface{})
		if !ok {
			return nil, false
		}
		node = child
	}
	return nil, false
}

// setConfigValue walks the struct along the dot-separated key path (matching
// yaml tags case-insensitively) and sets the leaf field, converting the string
// value to the field type. Keys that exist in the file but not in the struct
// are accepted and dropped, as viper's Unmarshal did; only conversion failures
// on known fields are errors.
func setConfigValue(target interface{}, path []string, value string) error {
	v := reflect.ValueOf(target)
	for _, segment := range path {
		if v.Kind() == reflect.Ptr {
			v = v.Elem()
		}
		if v.Kind() != reflect.Struct {
			return fmt.Errorf("key %q is not a config section", segment)
		}
		field, _, ok := findFieldByYAMLTag(v.Type(), segment)
		if !ok {
			return nil
		}
		v = v.FieldByIndex(field.Index)
	}

	// Optional leaves (SSLConfig.SSLEnabled is a *bool: nil keeps the TLS
	// default) allocate on first override, preserving absent-means-default.
	if v.Kind() == reflect.Ptr {
		if v.IsNil() {
			v.Set(reflect.New(v.Type().Elem()))
		}
		v = v.Elem()
	}

	switch v.Kind() {
	case reflect.String:
		v.SetString(value)
	case reflect.Bool:
		parsed, err := strconv.ParseBool(value)
		if err != nil {
			return err
		}
		v.SetBool(parsed)
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		parsed, err := strconv.ParseInt(value, 10, 64)
		if err != nil {
			return err
		}
		v.SetInt(parsed)
	case reflect.Slice:
		// Only []string leaves exist (e.g. CorsAllowOrigins); an environment
		// variable carries them as a comma-separated list, like the daemon.
		if v.Type().Elem().Kind() != reflect.String {
			return fmt.Errorf("unsupported config field type %s", v.Kind())
		}
		parts := []string{}
		for _, item := range strings.Split(value, ",") {
			if item = strings.TrimSpace(item); item != "" {
				parts = append(parts, item)
			}
		}
		v.Set(reflect.ValueOf(parts))
	default:
		return fmt.Errorf("unsupported config field type %s", v.Kind())
	}
	return nil
}

func isRegularFile(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}

func resolveAppMeshHomeDir(currentAbPath string, isProd bool) string {
	if home := strings.TrimSpace(os.Getenv("APPMESH_HOME")); home != "" {
		return filepath.Clean(home)
	}
	if parent := utils.GetParentDir(currentAbPath); parent != "" {
		if isProd ||
			isRegularFile(filepath.Join(parent, ConfigDirName, "config.yaml")) ||
			isRegularFile(filepath.Join(parent, WorkDirName, ConfigDirName, "config.yaml")) {
			return parent
		}
	}
	if runtime.GOOS == "windows" {
		return "C:\\local\\appmesh"
	}
	return "/opt/appmesh"
}

// GetAppMeshHomeDir determines the app mesh home directory
func GetAppMeshHomeDir() string {
	return resolveAppMeshHomeDir(utils.GetCurrentAbPath(), IsAgentProdEnv())
}

// GetAppMeshWorkDir resolves the mutable work directory from env, config, or <home>/work.
func GetAppMeshWorkDir() string {
	home := GetAppMeshHomeDir()
	workDir := strings.TrimSpace(os.Getenv("APPMESH_WORK_DIR"))
	if workDir == "" {
		workDir = strings.TrimSpace(os.Getenv("APPMESH_BaseConfig_WorkingDirectory"))
	}
	if workDir == "" {
		workDir = strings.TrimSpace(ConfigData.BaseConfig.WorkingDirectory)
	}
	if workDir == "" {
		return filepath.Join(home, WorkDirName)
	}
	if !filepath.IsAbs(workDir) {
		workDir = filepath.Join(home, workDir)
	}
	return filepath.Clean(workDir)
}

// agentBinaryName is the production binary file name of the agent executable.
const agentBinaryName = "agent"

// IsAgentProdEnv checks if the current environment is production
func IsAgentProdEnv() bool {
	exePath, _ := os.Executable()
	baseName := filepath.Base(exePath)
	baseName = strings.TrimSuffix(baseName, ".exe") // Remove .exe postfix
	return filepath.Base(baseName) == agentBinaryName
}

func ResolveAbsolutePath(p string) string {
	if p == "" || filepath.IsAbs(p) {
		return p
	}
	workCandidate := filepath.Join(GetAppMeshWorkDir(), p)
	if isRegularFile(workCandidate) {
		logger.Infof("Converting relative path <%s> to absolute path <%s>", p, workCandidate)
		return workCandidate
	}
	absPath := filepath.Join(GetAppMeshHomeDir(), p)
	logger.Infof("Converting relative path <%s> to absolute path <%s>", p, absPath)
	return absPath
}
