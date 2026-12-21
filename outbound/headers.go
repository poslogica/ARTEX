// Package outbound owns the process-wide custom HTTP request headers. The
// settings UI writes a Config, and the HTTP clients and recording proxy read
// the current snapshot for every request, so a save takes effect without
// recreating agents or clients.
package outbound

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync/atomic"

	"golang.org/x/net/http/httpguts"
)

const (
	// MaxHeaders is a guard against an accidental paste turning every request
	// into an oversized header block.
	MaxHeaders = 50
	// MaxHeaderNameLength is the RFC token limit used by net/http.
	MaxHeaderNameLength = 256
	// MaxHeaderValueLength bounds one value. Real API tokens are far shorter;
	// a generous value still keeps an edited setting from bloating requests.
	MaxHeaderValueLength = 8192
	// MaxTotalHeaderBytes caps the header block added to a request.
	MaxTotalHeaderBytes = 64 << 10
)

// Header is one configured outbound header. ID keeps the value attached to the
// row while the UI edits it. Enabled controls that individual row.
type Header struct {
	ID      string `json:"id,omitempty"`
	Name    string `json:"name"`
	Value   string `json:"value,omitempty"`
	Enabled bool   `json:"enabled"`
}

// Config is the whole setting: a master switch and the configured rows. A
// disabled row keeps its value so re-enabling it does not require retyping it.
type Config struct {
	Enabled bool     `json:"enabled"`
	Headers []Header `json:"headers"`
}

// activeConfig is the immutable snapshot read by requests. configured keeps
// every row (including disabled rows and their values) for the settings UI;
// active contains only validated, enabled rows in canonical HTTP form.
type activeConfig struct {
	configured Config
	headers    []Header
}

var currentConfig atomic.Pointer[activeConfig]

// Validate checks a complete config without applying it. Error messages name
// the row and field, never the value.
func Validate(c Config) error {
	if len(c.Headers) > MaxHeaders {
		return fmt.Errorf("too many headers: %d (max %d)", len(c.Headers), MaxHeaders)
	}
	seen := make(map[string]struct{}, len(c.Headers))
	total := 0
	for i, h := range c.Headers {
		name := strings.TrimSpace(h.Name)
		if name == "" {
			return fmt.Errorf("header %d: name is required", i+1)
		}
		if len(name) > MaxHeaderNameLength {
			return fmt.Errorf("header %d: name is too long", i+1)
		}
		if !httpguts.ValidHeaderFieldName(name) {
			return fmt.Errorf("header %d: invalid header name", i+1)
		}
		if forbidden(name) {
			return fmt.Errorf("header %d (%q): this header is managed by HTTP and cannot be set here", i+1, name)
		}
		key := strings.ToLower(name)
		if _, ok := seen[key]; ok {
			return fmt.Errorf("header %d (%q): duplicate header name", i+1, name)
		}
		seen[key] = struct{}{}
		if len(h.Value) > MaxHeaderValueLength {
			return fmt.Errorf("header %d (%q): value is too long", i+1, name)
		}
		if !httpguts.ValidHeaderFieldValue(h.Value) {
			return fmt.Errorf("header %d (%q): invalid header value", i+1, name)
		}
		total += len(name) + len(h.Value)
		if total > MaxTotalHeaderBytes {
			return fmt.Errorf("headers are too large: %d bytes (max %d)", total, MaxTotalHeaderBytes)
		}
	}
	return nil
}

// forbidden reports the request headers the HTTP implementation owns. Setting
// these globally would change framing/routing rather than add metadata.
func forbidden(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	switch lower {
	case "host", "content-length", "transfer-encoding", "connection", "keep-alive",
		"proxy-connection", "te", "trailer", "upgrade", "http2-settings":
		return true
	}
	return strings.HasPrefix(lower, "proxy-")
}

// Set publishes c for all subsequent requests. An invalid config disables the
// feature rather than leaking an unvalidated header onto the network. Callers
// validate before saving and writing the UI, so this is only a defensive guard.
func Set(c Config) {
	valid := Validate(c) == nil
	next := &activeConfig{}
	if valid {
		next.configured = Config{Enabled: c.Enabled, Headers: append([]Header(nil), c.Headers...)}
	}
	if c.Enabled && valid {
		next.headers = make([]Header, 0, len(c.Headers))
		for _, h := range c.Headers {
			if !h.Enabled {
				continue
			}
			next.headers = append(next.headers, Header{
				Name:    http.CanonicalHeaderKey(strings.TrimSpace(h.Name)),
				Value:   h.Value,
				Enabled: true,
			})
		}
	}
	currentConfig.Store(next)
}

// Current returns a deep copy of the configured rows (including disabled ones).
func Current() Config {
	a := currentConfig.Load()
	if a == nil {
		return Config{}
	}
	out := Config{Enabled: a.configured.Enabled, Headers: append([]Header(nil), a.configured.Headers...)}
	return out
}

// configFile is set only in the runner-owned worker proxies (egress proxy and
// per-task recorder). Those are separate processes from the panel, so they
// receive the setting as a JSON file and reload it before building a request.
var configFile atomic.Pointer[string]

// SetConfigFile names the JSON file ReloadFromFile reads. An empty path clears
// it. The panel does not set it; worker-side processes do.
func SetConfigFile(path string) {
	path = strings.TrimSpace(path)
	if path == "" {
		configFile.Store(nil)
		return
	}
	configFile.Store(&path)
}

// ReloadFromFile publishes the config stored at the path set by SetConfigFile.
// It is a no-op when no path is set. An invalid or unreadable file leaves the
// current config in place. It returns the error for a startup check or test;
// worker-side request paths may call it and keep using the last valid snapshot.
func ReloadFromFile() error {
	p := configFile.Load()
	if p == nil {
		return nil
	}
	raw, err := os.ReadFile(*p)
	if err != nil {
		return fmt.Errorf("read outbound header config: %w", err)
	}
	var cfg Config
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return fmt.Errorf("decode outbound header config: %w", err)
	}
	if err := Validate(cfg); err != nil {
		return fmt.Errorf("validate outbound header config: %w", err)
	}
	Set(cfg)
	return nil
}

// HasActive reports whether at least one enabled header will be added.
func HasActive() bool {
	a := currentConfig.Load()
	return a != nil && len(a.headers) > 0
}

// Apply sets the active headers on h, overriding same-named request headers.
// It is safe to call with a nil h (it is a no-op).
func Apply(h http.Header) {
	if h == nil {
		return
	}
	a := currentConfig.Load()
	if a == nil {
		return
	}
	for _, header := range a.headers {
		h.Set(header.Name, header.Value)
	}
}

// headerTransport adds the current headers to every request. It is the
// RoundTripper used by all ARTEX-managed HTTP clients (LLM providers, WebFetch,
// search, MCP, notifications, custom tools and the target clients).
type headerTransport struct {
	base http.RoundTripper
}

// Wrap decorates base. A nil base means http.DefaultTransport. The returned
// transport reads the current setting on every request, so later settings
// changes apply without rebuilding the client.
func Wrap(base http.RoundTripper) http.RoundTripper {
	if base == nil {
		base = http.DefaultTransport
	}
	if _, ok := base.(*headerTransport); ok {
		return base
	}
	return &headerTransport{base: base}
}

// Unwrap returns the base transport of a wrapper created by Wrap. Other
// RoundTrippers are returned unchanged. It lets callers that need the concrete
// transport (for example a test injecting a DialContext) find it again.
func Unwrap(rt http.RoundTripper) http.RoundTripper {
	if t, ok := rt.(*headerTransport); ok {
		return t.base
	}
	return rt
}

func (t *headerTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if !HasActive() {
		return t.base.RoundTrip(req)
	}
	// RoundTripper implementations must not modify the request passed to them.
	// Clone also gives redirects/retries a fresh header map.
	out := req.Clone(req.Context())
	if out.Header == nil {
		out.Header = make(http.Header)
	} else {
		out.Header = req.Header.Clone()
	}
	Apply(out.Header)
	return t.base.RoundTrip(out)
}
