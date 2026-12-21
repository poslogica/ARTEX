package traffic

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/Autumn-27/artex/outbound"
)

// The per-task recorder runs separately from the panel. Its request hook loads
// the runner-written snapshot file, so a changed setting applies to the next
// request without restarting the recorder.
func TestRecorderReloadsOutboundHeaderFile(t *testing.T) {
	prev := outbound.Current()
	t.Cleanup(func() {
		outbound.SetConfigFile("")
		outbound.Set(prev)
	})
	path := filepath.Join(t.TempDir(), "outbound_headers.json")
	write := func(cfg outbound.Config) {
		t.Helper()
		raw, err := json.Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(outbound.Config{Enabled: true, Headers: []outbound.Header{{Name: "X-Worker-Header", Value: "first", Enabled: true}}})
	outbound.SetConfigFile(path)

	tr, _, proxyURL := startProxy(t)
	seen := make(chan string, 3)
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen <- r.Header.Get("X-Worker-Header")
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()
	client := proxyClient(t, tr, proxyURL)
	get(t, client, target.URL)
	if got := <-seen; got != "first" {
		t.Fatalf("first proxied request X-Worker-Header = %q, want first", got)
	}

	write(outbound.Config{Enabled: true, Headers: []outbound.Header{{Name: "X-Worker-Header", Value: "second", Enabled: true}}})
	get(t, client, target.URL)
	if got := <-seen; got != "second" {
		t.Fatalf("request after config change X-Worker-Header = %q, want second", got)
	}

	write(outbound.Config{Enabled: false, Headers: []outbound.Header{{Name: "X-Worker-Header", Value: "second", Enabled: true}}})
	get(t, client, target.URL)
	if got := <-seen; got != "" {
		t.Fatalf("request after master-off X-Worker-Header = %q, want empty", got)
	}
}
