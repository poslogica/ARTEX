package outbound

import (
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func resetConfig(t *testing.T) {
	t.Helper()
	previous := Current()
	Set(Config{})
	t.Cleanup(func() { Set(previous) })
}

func TestValidateAcceptsMultipleHeadersAndDisabledRows(t *testing.T) {
	cfg := Config{Enabled: true, Headers: []Header{
		{ID: "tenant", Name: " X-Tenant-ID ", Value: "acme", Enabled: true},
		{ID: "token", Name: "Authorization", Value: "Bearer example", Enabled: true},
		{ID: "off", Name: "X-Not-Sent", Value: "still stored", Enabled: false},
	}}
	if err := Validate(cfg); err != nil {
		t.Fatalf("Validate(valid config): %v", err)
	}
	if err := Validate(Config{}); err != nil {
		t.Fatalf("Validate(empty config): %v", err)
	}
}

func TestValidateRejectsUnsafeHeadersWithoutLeakingValues(t *testing.T) {
	secret := "must-not-appear-in-the-error"
	tooMany := make([]Header, MaxHeaders+1)
	for i := range tooMany {
		tooMany[i] = Header{Name: "X-Row-" + strings.Repeat("A", i+1), Value: "ok"}
	}
	longValue := strings.Repeat("v", MaxHeaderValueLength+1)
	totalBig := make([]Header, 9)
	for i := range totalBig {
		totalBig[i] = Header{Name: "X-Total-" + strings.Repeat("a", i+1), Value: strings.Repeat("x", 8000)}
	}
	tests := []struct {
		name string
		cfg  Config
		want string
	}{
		{"blank name", Config{Headers: []Header{{Name: "  ", Value: "v"}}}, "name is required"},
		{"invalid name", Config{Headers: []Header{{Name: "X Bad", Value: "v"}}}, "invalid header name"},
		{"newline name", Config{Headers: []Header{{Name: "X-Bad\r\nName", Value: "v"}}}, "invalid header name"},
		{"host", Config{Headers: []Header{{Name: "Host", Value: "v"}}}, "cannot be set here"},
		{"content-length", Config{Headers: []Header{{Name: "content-length", Value: "1"}}}, "cannot be set here"},
		{"proxy header", Config{Headers: []Header{{Name: "Proxy-Authorization", Value: "v"}}}, "cannot be set here"},
		{"duplicate", Config{Headers: []Header{{Name: "X-Repeat", Value: "a"}, {Name: "x-repeat", Value: "b"}}}, "duplicate header name"},
		{"invalid value", Config{Headers: []Header{{Name: "X-Secret", Value: secret + "\r\nInjected: yes"}}}, "invalid header value"},
		{"too many", Config{Headers: tooMany}, "too many headers"},
		{"name too long", Config{Headers: []Header{{Name: "X-" + strings.Repeat("n", MaxHeaderNameLength), Value: "v"}}}, "name is too long"},
		{"value too long", Config{Headers: []Header{{Name: "X-Long", Value: longValue}}}, "value is too long"},
		{"total too large", Config{Headers: totalBig}, "too large"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := Validate(tc.cfg)
			if err == nil {
				t.Fatal("Validate returned nil")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Validate error = %q, want substring %q", err, tc.want)
			}
			if strings.Contains(err.Error(), secret) {
				t.Fatalf("Validate error leaked a header value: %q", err)
			}
		})
	}
}

func TestSetAppliesMasterAndPerHeaderSwitches(t *testing.T) {
	resetConfig(t)
	rows := []Header{
		{Name: "X-Tenant-ID", Value: "acme", Enabled: true},
		{Name: "X-Not-Sent", Value: "dormant", Enabled: false},
	}

	Set(Config{Enabled: false, Headers: rows})
	if HasActive() {
		t.Fatal("HasActive is true with the master switch off")
	}
	h := http.Header{"X-Not-Sent": {"original"}}
	Apply(h)
	if got := h.Get("X-Tenant-ID"); got != "" {
		t.Fatalf("master-off Apply set X-Tenant-ID=%q", got)
	}
	if got := h.Get("X-Not-Sent"); got != "original" {
		t.Fatalf("master-off Apply changed X-Not-Sent=%q", got)
	}
	if cfg := Current(); cfg.Enabled || len(cfg.Headers) != 2 || cfg.Headers[1].Value != "dormant" {
		t.Fatalf("Current lost the disabled master or rows: %+v", cfg)
	}

	Set(Config{Enabled: true, Headers: rows})
	if !HasActive() {
		t.Fatal("HasActive is false with the master switch and a row enabled")
	}
	h = http.Header{"x-tenant-id": {"request-value"}, "X-Not-Sent": {"original"}}
	Apply(h)
	if got := h.Values("X-Tenant-ID"); len(got) != 1 || got[0] != "acme" {
		t.Fatalf("active Apply X-Tenant-ID = %#v, want one overriding value", got)
	}
	if got := h.Get("X-Not-Sent"); got != "original" {
		t.Fatalf("disabled row changed X-Not-Sent=%q", got)
	}

	// Turning the master off stops every header without losing the rows.
	Set(Config{Enabled: false, Headers: rows})
	if HasActive() {
		t.Fatal("HasActive is true after turning the master switch off")
	}
	h = make(http.Header)
	Apply(h)
	if len(h) != 0 {
		t.Fatalf("master-off Apply added headers: %#v", h)
	}

	// Turning the master back on and disabling the last row leaves nothing
	// active, while the values remain available for the settings UI.
	Set(Config{Enabled: true, Headers: []Header{{Name: "X-Tenant-ID", Value: "acme", Enabled: false}}})
	if HasActive() {
		t.Fatal("HasActive is true with only disabled rows")
	}
	h = make(http.Header)
	Apply(h)
	if len(h) != 0 {
		t.Fatalf("disabled-row Apply added headers: %#v", h)
	}
}

func TestSetRejectsInvalidConfigDefensively(t *testing.T) {
	resetConfig(t)
	Set(Config{Enabled: true, Headers: []Header{{Name: "X-Good", Value: "yes", Enabled: true}}})
	Set(Config{Enabled: true, Headers: []Header{{Name: "X-Bad\nName", Value: "no", Enabled: true}}})
	if HasActive() {
		t.Fatal("an invalid config left active headers in place")
	}
	h := make(http.Header)
	Apply(h)
	if len(h) != 0 {
		t.Fatalf("invalid config applied headers: %#v", h)
	}
	if cfg := Current(); cfg.Enabled || len(cfg.Headers) != 0 {
		t.Fatalf("invalid config was retained: %+v", cfg)
	}
}

func TestCurrentReturnsADeepCopy(t *testing.T) {
	resetConfig(t)
	Set(Config{Enabled: true, Headers: []Header{{Name: "X-One", Value: "one", Enabled: true}}})
	cfg := Current()
	cfg.Enabled = false
	cfg.Headers[0].Value = "mutated"
	if got := Current(); !got.Enabled || got.Headers[0].Value != "one" {
		t.Fatalf("mutating Current's result changed the live config: %+v", got)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestWrapAddsHeadersToEveryRequestAndReactsToChanges(t *testing.T) {
	resetConfig(t)
	Set(Config{Enabled: true, Headers: []Header{
		{Name: "X-Tenant-ID", Value: "acme", Enabled: true},
		{Name: "X-Disabled", Value: "no", Enabled: false},
	}})

	var mu sync.Mutex
	var seen []http.Header
	base := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		mu.Lock()
		seen = append(seen, req.Header.Clone())
		mu.Unlock()
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("ok")), Request: req}, nil
	})
	transport := Wrap(base)
	if Wrap(transport) != transport {
		t.Fatal("Wrap double-wrapped its own transport")
	}
	if Unwrap(transport) == nil || Unwrap(http.DefaultTransport) != http.DefaultTransport {
		t.Fatal("Unwrap did not return the underlying transport")
	}
	client := &http.Client{Transport: transport}

	// A per-request value is overridden, and cloning protects the caller's request.
	req, _ := http.NewRequest(http.MethodGet, "https://example.invalid/one", nil)
	req.Header.Set("x-tenant-id", "per-request")
	req.Header.Set("X-Disabled", "kept")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if got := req.Header.Get("X-Tenant-ID"); got != "per-request" {
		t.Fatalf("Wrap mutated the caller's request: X-Tenant-ID=%q", got)
	}

	mu.Lock()
	first := seen[len(seen)-1]
	mu.Unlock()
	if got := first.Values("X-Tenant-ID"); len(got) != 1 || got[0] != "acme" {
		t.Fatalf("first request X-Tenant-ID = %#v, want one global value", got)
	}
	if got := first.Get("X-Disabled"); got != "kept" {
		t.Fatalf("disabled row changed the request: %q", got)
	}

	// The same client picks up a later settings change without rebuilding.
	Set(Config{Enabled: true, Headers: []Header{{Name: "X-Tenant-ID", Value: "next", Enabled: true}}})
	req2, _ := http.NewRequest(http.MethodGet, "https://example.invalid/two", nil)
	resp, err = client.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	mu.Lock()
	second := seen[len(seen)-1]
	mu.Unlock()
	if got := second.Get("X-Tenant-ID"); got != "next" {
		t.Fatalf("same client after Set: X-Tenant-ID=%q, want next", got)
	}
	if got := second.Get("X-Disabled"); got != "" {
		t.Fatalf("removed header still sent: %q", got)
	}

	// The master switch disables all rows immediately.
	Set(Config{Enabled: false, Headers: []Header{{Name: "X-Tenant-ID", Value: "next", Enabled: true}}})
	req3, _ := http.NewRequest(http.MethodGet, "https://example.invalid/three", nil)
	resp, err = client.Do(req3)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	mu.Lock()
	third := seen[len(seen)-1]
	mu.Unlock()
	if got := third.Get("X-Tenant-ID"); got != "" {
		t.Fatalf("master-off request still carried X-Tenant-ID=%q", got)
	}
}

func TestWrapIsSafeForConcurrentRequestsAndConfigChanges(t *testing.T) {
	resetConfig(t)
	Set(Config{Enabled: true, Headers: []Header{{Name: "X-Worker", Value: "0", Enabled: true}}})
	base := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("ok")), Request: req}, nil
	})
	client := &http.Client{Transport: Wrap(base)}

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for n := 0; n < 50; n++ {
				Set(Config{Enabled: n%2 == 0, Headers: []Header{{Name: "X-Worker", Value: "value", Enabled: true}}})
				req, _ := http.NewRequest(http.MethodGet, "https://example.invalid/race", nil)
				resp, err := client.Do(req)
				if err != nil {
					t.Errorf("request: %v", err)
					return
				}
				_, _ = io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
				_ = Current()
				_ = HasActive()
			}
		}(i)
	}
	wg.Wait()
}

func TestReloadFromFile(t *testing.T) {
	resetConfig(t)
	t.Cleanup(func() { SetConfigFile("") })
	path := filepath.Join(t.TempDir(), "outbound_headers.json")
	write := func(cfg Config) {
		t.Helper()
		raw, err := json.Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	if err := ReloadFromFile(); err != nil {
		t.Fatalf("ReloadFromFile without a path: %v", err)
	}
	SetConfigFile(path)
	first := Config{Enabled: true, Headers: []Header{
		{Name: "X-Worker", Value: "first", Enabled: true},
		{Name: "X-Disabled", Value: "no", Enabled: false},
	}}
	write(first)
	if err := ReloadFromFile(); err != nil {
		t.Fatal(err)
	}
	h := make(http.Header)
	Apply(h)
	if h.Get("X-Worker") != "first" || h.Get("X-Disabled") != "" {
		t.Fatalf("file config applied as %#v", h)
	}

	second := Config{Enabled: true, Headers: []Header{{Name: "X-Worker", Value: "second", Enabled: true}}}
	write(second)
	if err := ReloadFromFile(); err != nil {
		t.Fatal(err)
	}
	h = make(http.Header)
	Apply(h)
	if h.Get("X-Worker") != "second" {
		t.Fatalf("reloaded value = %q, want second", h.Get("X-Worker"))
	}

	if err := os.WriteFile(path, []byte("{broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ReloadFromFile(); err == nil {
		t.Fatal("ReloadFromFile accepted malformed JSON")
	}
	h = make(http.Header)
	Apply(h)
	if h.Get("X-Worker") != "second" {
		t.Fatalf("a failed reload replaced the last good config: %#v", h)
	}
}
