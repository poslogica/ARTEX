package sandbox

import (
	"net/http"
	"testing"

	"github.com/Autumn-27/artex/outbound"
)

// testDockerTransport gets the concrete transport beneath the process-wide
// custom-header wrapper so a test can point its DialContext at a fake daemon.
func testDockerTransport(t *testing.T, b *DockerBackend) *http.Transport {
	t.Helper()
	tr, ok := outbound.Unwrap(b.http.Transport).(*http.Transport)
	if !ok {
		t.Fatalf("docker HTTP transport = %T, want *http.Transport after unwrapping", b.http.Transport)
	}
	return tr
}
