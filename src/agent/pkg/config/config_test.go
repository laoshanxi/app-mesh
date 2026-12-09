package config

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	"github.com/laoshanxi/app-mesh/src/agent/pkg/utils"
)

func TestConfig(t *testing.T) {
	savedConfig := ConfigData
	t.Cleanup(func() { ConfigData = savedConfig })
	// An empty temp home keeps the ambient OS-default install (e.g. /opt/appmesh
	// on a dev box) out of the config search; only the env overrides apply.
	t.Setenv("APPMESH_HOME", t.TempDir())
	t.Setenv("APPMESH_WORK_DIR", "")
	t.Setenv("APPMESH_BaseConfig_WorkingDirectory", "")
	t.Setenv("APPMESH_ABC", "DEF")
	t.Setenv("APPMESH_REST_RestEnabled", "false")
	t.Setenv("APPMESH_REST_RestListenAddress", "ABC")
	t.Setenv("APPMESH_REST_RestListenPort", "999")
	t.Setenv("APPMESH_REST_SSL_SSLCaPath", "DEF")
	readConfig()
	require.Equal(t, ConfigData.REST.RESTListenAddress, "ABC")
	require.Equal(t, ConfigData.REST.RESTEnabled, false)
	require.Equal(t, ConfigData.REST.RESTListenPort, 999)
	require.Equal(t, ConfigData.REST.SSL.SSLCAPath, "DEF")

	t.Setenv("APPMESH_REST_TcpApiPort", "777")
	readConfig()
	require.Equal(t, ConfigData.REST.TCPAPIPort, 777)

	// The CORS allowlist defaults to empty (the agent then sends no CORS
	// headers at all, like the daemon), also when the local config file
	// predates the REST.CorsAllowOrigins key.
	require.Empty(t, ConfigData.REST.CorsAllowOrigins)

	// The environment override for the allowlist is a comma-separated list.
	// Set directly (not via APPMESH_REST_CorsAllowOrigins) because the env
	// override path only applies to keys the config file already defines, and
	// installed files may predate the key.
	err := setConfigValue(&ConfigData, []string{"rest", "corsalloworigins"},
		"https://ui.example.com, https://alt.example.com")
	require.NoError(t, err)
	require.Equal(t, ConfigData.REST.CorsAllowOrigins,
		[]string{"https://ui.example.com", "https://alt.example.com"})

	// Docker.Enable parse semantics: absent key keeps true (an installed file
	// may predate the key), explicit false wins. The env override mirrors the
	// daemon's APPMESH_DOCKER_Enable and, like every override here, applies
	// only when the config file already defines the key.
	require.True(t, ConfigData.Docker.Enable)
	var withDocker Configuration
	require.NoError(t, yaml.Unmarshal([]byte("REST:\n  RestEnabled: true\nDocker:\n  Enable: false\n"), &withDocker))
	require.False(t, withDocker.Docker.Enable)

	require.Equal(t, "info", utils.DefaultConfig().Level)
	require.NoError(t, utils.SetLogLevel("notice"))
	require.Error(t, utils.SetLogLevel("bogus-level"))

	var withLog Configuration
	require.NoError(t, yaml.Unmarshal([]byte("BaseConfig:\n  LogLevel: NOTICE\n"), &withLog))
	require.Equal(t, "NOTICE", withLog.BaseConfig.LogLevel)

	savedLevel := ConfigData.BaseConfig.LogLevel
	t.Cleanup(func() {
		applyLogLevel(savedLevel)
	})
	applyLogLevel("INVALID_LEVEL")
}

func writeTestFile(t *testing.T, path, content string) {
	t.Helper()
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
}

func osDefaultHome() string {
	if runtime.GOOS == "windows" {
		return "C:\\local\\appmesh"
	}
	return "/opt/appmesh"
}

func TestResolveAppMeshHomeDir(t *testing.T) {
	t.Setenv("APPMESH_HOME", "")

	t.Run("env wins and is trimmed and cleaned", func(t *testing.T) {
		base := t.TempDir()
		t.Setenv("APPMESH_HOME", "  "+base+"/sub/../home  ")
		require.Equal(t, filepath.Join(base, "home"), resolveAppMeshHomeDir(filepath.Join(base, "appmesh-3.0.1", "bin"), false))
	})

	t.Run("dotted install layout via config file", func(t *testing.T) {
		install := filepath.Join(t.TempDir(), "appmesh-3.0.1")
		binDir := filepath.Join(install, "bin")
		writeTestFile(t, filepath.Join(install, "config", "config.yaml"), "BaseConfig:\n")
		require.Equal(t, install, resolveAppMeshHomeDir(binDir, false))
	})

	t.Run("dotted install layout via work config file", func(t *testing.T) {
		install := filepath.Join(t.TempDir(), "appmesh-3.0.1")
		binDir := filepath.Join(install, "bin")
		writeTestFile(t, filepath.Join(install, "work", "config", "config.yaml"), "BaseConfig:\n")
		require.Equal(t, install, resolveAppMeshHomeDir(binDir, false))
	})

	t.Run("prod parent without config markers", func(t *testing.T) {
		install := filepath.Join(t.TempDir(), "appmesh-3.0.1")
		binDir := filepath.Join(install, "bin")
		require.Equal(t, install, resolveAppMeshHomeDir(binDir, true))
	})

	t.Run("dev parent without config markers falls back to OS default", func(t *testing.T) {
		binDir := filepath.Join(t.TempDir(), "appmesh-3.0.1", "bin")
		require.Equal(t, osDefaultHome(), resolveAppMeshHomeDir(binDir, false))
	})

	t.Run("empty currentAbPath falls back to OS default", func(t *testing.T) {
		require.Equal(t, osDefaultHome(), resolveAppMeshHomeDir("", true))
	})
}

func TestGetAppMeshWorkDir(t *testing.T) {
	home := t.TempDir()
	t.Setenv("APPMESH_HOME", home)
	saved := ConfigData
	t.Cleanup(func() { ConfigData = saved })
	ConfigData.BaseConfig.WorkingDirectory = ""

	t.Run("default is home/work", func(t *testing.T) {
		t.Setenv("APPMESH_WORK_DIR", "")
		t.Setenv("APPMESH_BaseConfig_WorkingDirectory", "")
		require.Equal(t, filepath.Join(home, "work"), GetAppMeshWorkDir())
	})

	t.Run("APPMESH_WORK_DIR wins and is cleaned", func(t *testing.T) {
		t.Setenv("APPMESH_WORK_DIR", " "+home+"/x/../workdir ")
		t.Setenv("APPMESH_BaseConfig_WorkingDirectory", "ignored")
		require.Equal(t, filepath.Join(home, "workdir"), GetAppMeshWorkDir())
	})

	t.Run("relative APPMESH_WORK_DIR joins home", func(t *testing.T) {
		t.Setenv("APPMESH_WORK_DIR", "rel-work/../final-work")
		require.Equal(t, filepath.Join(home, "final-work"), GetAppMeshWorkDir())
	})

	t.Run("APPMESH_BaseConfig_WorkingDirectory is second", func(t *testing.T) {
		t.Setenv("APPMESH_WORK_DIR", "   ")
		t.Setenv("APPMESH_BaseConfig_WorkingDirectory", "env-work")
		ConfigData.BaseConfig.WorkingDirectory = "cfg-work"
		require.Equal(t, filepath.Join(home, "env-work"), GetAppMeshWorkDir())
	})

	t.Run("ConfigData.WorkingDirectory is third", func(t *testing.T) {
		t.Setenv("APPMESH_WORK_DIR", "")
		t.Setenv("APPMESH_BaseConfig_WorkingDirectory", "")
		ConfigData.BaseConfig.WorkingDirectory = "cfg-work"
		require.Equal(t, filepath.Join(home, "cfg-work"), GetAppMeshWorkDir())
	})
}

func TestConfigFileCandidates(t *testing.T) {
	home := t.TempDir()
	work := t.TempDir()
	t.Setenv("APPMESH_HOME", home)
	t.Setenv("APPMESH_WORK_DIR", work)
	t.Setenv("APPMESH_BaseConfig_WorkingDirectory", "")
	saved := ConfigData
	t.Cleanup(func() { ConfigData = saved })
	ConfigData.BaseConfig.WorkingDirectory = ""

	require.Equal(t, []string{
		filepath.Join(work, "config", "config.yaml"),
		filepath.Join(home, "config", "config.yaml"),
	}, ConfigFileCandidates())

	t.Setenv("APPMESH_WORK_DIR", "")
	require.Equal(t, []string{
		filepath.Join(home, "work", "config", "config.yaml"),
		filepath.Join(home, "config", "config.yaml"),
	}, ConfigFileCandidates())
}

func TestFindConfigFile(t *testing.T) {
	home := t.TempDir()
	work := t.TempDir()
	devDir := t.TempDir()
	t.Setenv("APPMESH_HOME", home)
	t.Setenv("APPMESH_WORK_DIR", "")
	t.Setenv("APPMESH_BaseConfig_WorkingDirectory", "")
	saved := ConfigData
	t.Cleanup(func() { ConfigData = saved })
	ConfigData.BaseConfig.WorkingDirectory = ""

	t.Run("dev path skipped when APPMESH_HOME set", func(t *testing.T) {
		writeTestFile(t, filepath.Join(devDir, "config.yaml"), "from: dev\n")
		writeTestFile(t, filepath.Join(home, "config", "config.yaml"), "from: home\n")
		found, err := findConfigFile("config", devDir)
		require.NoError(t, err)
		require.Equal(t, filepath.Join(home, "config", "config.yaml"), found)
	})

	t.Run("dev path skipped when APPMESH_WORK_DIR set", func(t *testing.T) {
		t.Setenv("APPMESH_HOME", "")
		t.Setenv("APPMESH_WORK_DIR", work)
		writeTestFile(t, filepath.Join(devDir, "workonly.yaml"), "from: dev\n")
		writeTestFile(t, filepath.Join(work, "config", "workonly.yaml"), "from: work\n")
		found, err := findConfigFile("workonly", devDir)
		require.NoError(t, err)
		require.Equal(t, filepath.Join(work, "config", "workonly.yaml"), found)
	})

	t.Run("dev path used in dev without install env", func(t *testing.T) {
		t.Setenv("APPMESH_HOME", "")
		t.Setenv("APPMESH_WORK_DIR", "")
		writeTestFile(t, filepath.Join(devDir, "oidc.yaml"), "issuer: http://127.0.0.1:6065/auth\n")
		found, err := findConfigFile("oidc", devDir)
		require.NoError(t, err)
		require.Equal(t, filepath.Join(devDir, "oidc.yaml"), found)
	})

	t.Run("work config wins over home config", func(t *testing.T) {
		t.Setenv("APPMESH_WORK_DIR", work)
		writeTestFile(t, filepath.Join(work, "config", "config.yaml"), "from: work\n")
		writeTestFile(t, filepath.Join(home, "config", "config.yaml"), "from: home\n")
		found, err := findConfigFile("config", devDir)
		require.NoError(t, err)
		require.Equal(t, filepath.Join(work, "config", "config.yaml"), found)
	})

	t.Run("missing file errors", func(t *testing.T) {
		_, err := findConfigFile("absent", devDir)
		require.Error(t, err)
		require.Contains(t, err.Error(), "absent.yaml")
	})
}

func TestResolveAbsolutePath(t *testing.T) {
	home := t.TempDir()
	work := t.TempDir()
	t.Setenv("APPMESH_HOME", home)
	t.Setenv("APPMESH_WORK_DIR", work)
	t.Setenv("APPMESH_BaseConfig_WorkingDirectory", "")

	require.Equal(t, "", ResolveAbsolutePath(""))
	absolute := filepath.Join(home, "absolute.pem")
	require.Equal(t, absolute, ResolveAbsolutePath(absolute))

	writeTestFile(t, filepath.Join(work, "ssl", "ca.pem"), "work")
	require.Equal(t, filepath.Join(work, "ssl", "ca.pem"), ResolveAbsolutePath("ssl/ca.pem"))

	writeTestFile(t, filepath.Join(home, "ssl", "server.pem"), "home")
	require.Equal(t, filepath.Join(home, "ssl", "server.pem"), ResolveAbsolutePath("ssl/server.pem"))
}

func TestResolveAbsolutePaths(t *testing.T) {
	home := t.TempDir()
	work := t.TempDir()
	t.Setenv("APPMESH_HOME", home)
	t.Setenv("APPMESH_WORK_DIR", work)
	t.Setenv("APPMESH_BaseConfig_WorkingDirectory", "")
	writeTestFile(t, filepath.Join(work, "ssl", "ca.pem"), "ca")
	writeTestFile(t, filepath.Join(work, "ssl", "oidc-ca.pem"), "oidc-ca")

	savedConfig := ConfigData
	savedOIDC := OIDCData
	t.Cleanup(func() { ConfigData = savedConfig; OIDCData = savedOIDC })

	ConfigData.REST.SSL.SSLCAPath = "ssl/ca.pem"
	ConfigData.REST.SSL.SSLCertificateFile = "ssl/server.pem"
	OIDCData.CAPath = "ssl/oidc-ca.pem"
	ResolveAbsolutePaths()
	require.Equal(t, filepath.Join(work, "ssl", "ca.pem"), ConfigData.REST.SSL.SSLCAPath)
	require.Equal(t, filepath.Join(home, "ssl", "server.pem"), ConfigData.REST.SSL.SSLCertificateFile)
	require.Equal(t, filepath.Join(work, "ssl", "oidc-ca.pem"), OIDCData.CAPath)

	OIDCData.CAPath = ""
	ResolveAbsolutePaths()
	require.Equal(t, "", OIDCData.CAPath)
}

func TestBaseConfigWorkingDirectoryYAML(t *testing.T) {
	var cfg Configuration
	require.NoError(t, yaml.Unmarshal([]byte("BaseConfig:\n  WorkingDirectory: /data/appmesh-work\n"), &cfg))
	require.Equal(t, "/data/appmesh-work", cfg.BaseConfig.WorkingDirectory)
}
