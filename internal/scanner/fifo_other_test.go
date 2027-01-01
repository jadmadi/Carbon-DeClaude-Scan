//go:build !unix

package scanner

import "testing"

func makeTestFIFO(t *testing.T, _ string) bool {
	t.Helper()
	return false
}
