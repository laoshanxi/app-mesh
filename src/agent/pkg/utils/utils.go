package utils

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

func GetCurrentAbPath() string {
	exePath, err := os.Executable()
	if err != nil {
		GetLogger().Fatal(err)
	}
	return resolveAbPath(exePath, os.TempDir())
}

func resolveAbPath(exePath, tmpDir string) string {
	if resolved, err := filepath.EvalSymlinks(exePath); err == nil {
		exePath = resolved
	}
	if isGoTempBinary(exePath, tmpDir) {
		return getCurrentAbPathByCaller()
	}
	return filepath.Dir(filepath.Clean(exePath))
}

func isGoTempBinary(exePath, tmpDir string) bool {
	trimmedTmp := strings.TrimSpace(tmpDir)
	if trimmedTmp == "" {
		return false
	}
	cleanTmp := filepath.Clean(trimmedTmp)
	if cleanTmp == "" || cleanTmp == "." {
		return false
	}
	resolvedTmp := cleanTmp
	if r, err := filepath.EvalSymlinks(cleanTmp); err == nil {
		resolvedTmp = filepath.Clean(r)
	}
	if resolvedTmp == "" || resolvedTmp == "." {
		return false
	}

	candidates := []string{filepath.Clean(exePath)}
	if resolvedExe, err := filepath.EvalSymlinks(exePath); err == nil {
		if cleaned := filepath.Clean(resolvedExe); cleaned != candidates[0] {
			candidates = append(candidates, cleaned)
		}
	}
	// A deployed *.test binary must keep its install dir, so the suffix counts
	// only inside the temp tree; go-build covers the default `go test` location.
	base := strings.ToLower(filepath.Base(exePath))
	testSuffix := strings.HasSuffix(base, ".test") || strings.HasSuffix(base, ".test.exe")
	prefixes := []string{filepath.Join(resolvedTmp, "go-build")}
	if cleanPrefix := filepath.Join(cleanTmp, "go-build"); cleanPrefix != prefixes[0] {
		prefixes = append(prefixes, cleanPrefix)
	}
	if testSuffix {
		prefixes = append(prefixes, resolvedTmp)
		if cleanTmp != resolvedTmp {
			prefixes = append(prefixes, cleanTmp)
		}
	}
	for _, candidate := range candidates {
		for _, prefix := range prefixes {
			if hasPathPrefix(candidate, prefix) {
				return true
			}
		}
	}
	return false
}

func hasPathPrefix(path, prefix string) bool {
	if runtime.GOOS == "windows" {
		return strings.HasPrefix(strings.ToLower(path), strings.ToLower(prefix))
	}
	return strings.HasPrefix(path, prefix)
}

func getCurrentAbPathByCaller() string {
	var abPath string
	_, filename, _, ok := runtime.Caller(0)
	if ok {
		abPath = filepath.Dir(filename)
	}
	return abPath
}

// GetParentDir returns the parent directory of the given path.
func GetParentDir(directory string) string {
	if directory == "" {
		return ""
	}

	// filepath.Dir handles both Windows and Unix path separators correctly
	return filepath.Dir(filepath.Clean(directory))
}

// MaskSecret masks the input secret, keeping `visibleChars` at the beginning and end, replacing the middle with `mask`.
// Defaults: visibleChars = 2, mask = "***".
func MaskSecret(secret string, visibleChars int, mask string) string {
	// Handle invalid input
	if visibleChars < 0 {
		visibleChars = 0
	}

	length := len(secret)

	if length <= visibleChars*2 {
		return "***"
	}

	result := make([]byte, 0, visibleChars*2+len(mask))
	result = append(result, secret[:visibleChars]...)
	result = append(result, mask...)
	result = append(result, secret[length-visibleChars:]...)

	return string(result)
}

// HTTPError replies to the request with the specified error message and HTTP code.
// Unlike http.Error, this does NOT append a newline to the error message.
func HTTPError(w http.ResponseWriter, msg string, code int) {
	h := w.Header()

	// Delete the Content-Length header, which might be for some other content.
	// We don't delete Content-Encoding to support gzip middleware.
	h.Del("Content-Length")

	// Reset to text/plain for the error message.
	h.Set("Content-Type", "text/plain; charset=utf-8")
	h.Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(code)

	// Use Fprint instead of Fprintln to avoid appending a newline
	fmt.Fprint(w, msg)
}

func HTTPJSONError(w http.ResponseWriter, msg string, code int) {
	body, err := json.Marshal(struct {
		Message string `json:"message"`
	}{Message: msg})
	if err != nil {
		HTTPError(w, msg, code)
		return
	}
	h := w.Header()
	h.Del("Content-Length")
	h.Set("Content-Type", "application/json")
	h.Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(code)
	_, _ = w.Write(body)
}
