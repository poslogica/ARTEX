package sandbox

import (
	"os"
	"testing"
)

// testSocketDir returns a short-lived directory for a fake Docker Engine's unix
// socket. t.TempDir() embeds the whole test name in the path, and a unix socket
// path is capped at ~104 bytes on macOS: the longer MCP and network tests
// overflowed it and failed with `bind: invalid argument` before serving a single
// request. The socket only has to live somewhere, so it does not need the
// per-test directory.
func testSocketDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "arthsock")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}
