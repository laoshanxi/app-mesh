package utils

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"
)

func GetCurrentAbPath() string {
	dir := getCurrentAbPathByExecutable()
	if strings.Contains(dir, getTmpDir()) {
		return getCurrentAbPathByCaller()
	}
	return dir
}

func getTmpDir() string {
	dir := os.Getenv("TEMP")
	if dir == "" {
		dir = os.Getenv("TMP")
	}
	res, _ := filepath.EvalSymlinks(dir)
	return res
}

func getCurrentAbPathByExecutable() string {
	exePath, err := os.Executable()
	if err != nil {
		GetLogger().Fatal(err)
	}
	res, _ := filepath.EvalSymlinks(filepath.Dir(exePath))
	return res
}

func getCurrentAbPathByCaller() string {
	var abPath string
	_, filename, _, ok := runtime.Caller(0)
	if ok {
		abPath = path.Dir(filename)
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
