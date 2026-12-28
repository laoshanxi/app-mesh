//go:build !windows
// +build !windows

package appmesh

import (
	"net/http"
	"os"
	"path/filepath"
	"testing"
)

func TestApplyFileAttributesModeRange(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "f")

	created := 0o600
	modes := []struct {
		header string
		want   os.FileMode
	}{
		{"755", os.FileMode(created)},
		{"493", 0o755},
		{"0", 0},
	}
	for _, m := range modes {
		f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, os.FileMode(created))
		if err != nil {
			t.Fatal(err)
		}
		f.Close()
		h := http.Header{}
		h.Set(headerFileMode, m.header)
		if err := ApplyFileAttributes(path, h); err != nil {
			t.Fatalf("mode %q: %v", m.header, err)
		}
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if got := info.Mode().Perm(); got != m.want {
			t.Errorf("mode %q: got %04o, want %04o", m.header, got, m.want)
		}
	}
}
