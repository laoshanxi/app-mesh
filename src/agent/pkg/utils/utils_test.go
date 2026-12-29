package utils

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestIsGoTempBinary(t *testing.T) {
	tmpDir := t.TempDir()

	dottedExe := filepath.Join(tmpDir, "appmesh-3.0.1", "bin", "agent")
	require.False(t, isGoTempBinary(dottedExe, tmpDir))

	require.False(t, isGoTempBinary(dottedExe, ""))
	require.False(t, isGoTempBinary(dottedExe, "   "))
	require.False(t, isGoTempBinary(dottedExe, "."))
	require.False(t, isGoTempBinary(dottedExe, "./"))

	goBuildExe := filepath.Join(tmpDir, "go-build123456789", "b001", "exe", "agent")
	require.True(t, isGoTempBinary(goBuildExe, tmpDir))

	require.True(t, isGoTempBinary(filepath.Join(tmpDir, "utils.test"), tmpDir))
	require.True(t, isGoTempBinary(filepath.Join(tmpDir, "utils.TEST"), tmpDir))
	require.True(t, isGoTempBinary(filepath.Join(tmpDir, "sub", "utils.test.exe"), tmpDir))
	require.True(t, isGoTempBinary(filepath.Join(tmpDir, "go-test-x", "utils.test"), tmpDir))
	require.False(t, isGoTempBinary(filepath.Join("/opt/appmesh/bin", "load.test"), tmpDir))
	require.False(t, isGoTempBinary(filepath.Join("/opt/appmesh/bin", "load.test"), ""))
}

func TestResolveAbPath(t *testing.T) {
	tmpDir := t.TempDir()
	callerDir := getCurrentAbPathByCaller()

	installBin := filepath.Join(tmpDir, "appmesh-3.0.1", "bin")
	require.NoError(t, os.MkdirAll(installBin, 0o755))
	installExe := filepath.Join(installBin, "agent")
	require.NoError(t, os.WriteFile(installExe, []byte("bin"), 0o755))

	resolvedBin, err := filepath.EvalSymlinks(installBin)
	require.NoError(t, err)
	require.Equal(t, resolvedBin, resolveAbPath(installExe, tmpDir))

	goBuildExe := filepath.Join(tmpDir, "go-build98765", "b001", "exe", "agent")
	require.Equal(t, callerDir, resolveAbPath(goBuildExe, tmpDir))
	require.Equal(t, callerDir, resolveAbPath(filepath.Join(installBin, "agent.test"), tmpDir))
	require.Equal(t, callerDir, resolveAbPath(filepath.Join(installBin, "agent.test.exe"), tmpDir))
}

func TestResolveAbPathSymlinks(t *testing.T) {
	base := t.TempDir()
	realTmp := filepath.Join(base, "real-tmp")
	linkTmp := filepath.Join(base, "link-tmp")
	require.NoError(t, os.MkdirAll(realTmp, 0o755))
	require.NoError(t, os.Symlink(realTmp, linkTmp))

	realBin := filepath.Join(base, "real-install", "appmesh-3.0.1", "bin")
	require.NoError(t, os.MkdirAll(realBin, 0o755))
	realExe := filepath.Join(realBin, "agent")
	require.NoError(t, os.WriteFile(realExe, []byte("bin"), 0o755))

	linkInstall := filepath.Join(base, "link-install")
	require.NoError(t, os.Symlink(filepath.Join(base, "real-install", "appmesh-3.0.1"), linkInstall))
	resolvedRealBin, err := filepath.EvalSymlinks(realBin)
	require.NoError(t, err)
	require.Equal(t, resolvedRealBin, resolveAbPath(filepath.Join(linkInstall, "bin", "agent"), linkTmp))

	goBuildDir := filepath.Join(realTmp, "go-build42", "b001", "exe")
	require.NoError(t, os.MkdirAll(goBuildDir, 0o755))
	goBuildExe := filepath.Join(goBuildDir, "agent")
	require.NoError(t, os.WriteFile(goBuildExe, []byte("bin"), 0o755))

	callerDir := getCurrentAbPathByCaller()
	require.True(t, isGoTempBinary(filepath.Join(linkTmp, "go-build42", "b001", "exe", "agent"), realTmp))
	require.True(t, isGoTempBinary(goBuildExe, linkTmp))
	require.Equal(t, callerDir, resolveAbPath(filepath.Join(linkTmp, "go-build42", "b001", "exe", "agent"), linkTmp))
	require.Equal(t, callerDir, resolveAbPath(goBuildExe, linkTmp))
}
