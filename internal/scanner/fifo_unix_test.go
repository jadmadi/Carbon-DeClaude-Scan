//go:build unix

package scanner

import (
	"syscall"
	"testing"
)

func makeTestFIFO(t *testing.T, path string) bool {
	t.Helper()
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Fatalf("mkfifo %s: %v", path, err)
	}
	return true
}
