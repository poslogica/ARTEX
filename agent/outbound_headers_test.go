package agent

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Autumn-27/artex/outbound"
	"github.com/Autumn-27/norma/transcript"
)

func TestGlobalHeadersApplyLastOnLLMRequests(t *testing.T) {
	previous := outbound.Current()
	t.Cleanup(func() { outbound.Set(previous) })
	outbound.Set(outbound.Config{Enabled: true, Headers: []outbound.Header{
		{Name: "X-Global", Value: "every-request", Enabled: true},
		{Name: "User-Agent", Value: "global-agent/1.0", Enabled: true},
		{Name: "X-Session-ID", Value: "global-session", Enabled: true},
	}})

	got := make(chan http.Header, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got <- r.Header.Clone()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	client, err := quotaAwareHTTPClient("", "X-Session-ID", "profile-agent/1.0")
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, srv.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	req = req.WithContext(transcript.WithSessionID(req.Context(), "profile-session"))
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()

	headers := <-got
	if got := headers.Get("X-Global"); got != "every-request" {
		t.Fatalf("X-Global = %q", got)
	}
	if got := headers.Get("User-Agent"); got != "global-agent/1.0" {
		t.Fatalf("User-Agent = %q, want the global value after quotaAwareTransport", got)
	}
	if got := headers.Get("X-Session-ID"); got != "global-session" {
		t.Fatalf("X-Session-ID = %q, want the global value after session routing", got)
	}
}
