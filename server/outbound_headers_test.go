package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/outbound"
)

func outboundString(s string) *string { return &s }

func TestUpdateOutboundHeadersPreservesOmittedValues(t *testing.T) {
	current := outbound.Config{Enabled: true, Headers: []outbound.Header{
		{ID: "tenant", Name: "X-Tenant-ID", Value: "acme", Enabled: true},
		{ID: "dormant", Name: "X-Dormant", Value: "old-secret", Enabled: false},
	}}
	allOff := false
	next, err := updateOutboundHeaders(current, &allOff, nil)
	if err != nil {
		t.Fatal(err)
	}
	if next.Enabled || next.Headers[0].Value != "acme" || next.Headers[1].Value != "old-secret" {
		t.Fatalf("master-only patch lost values: %+v", next)
	}

	// The settings UI receives stored values and sends them back. API patches
	// may omit the value of an existing row, which must carry it forward; an
	// explicit value replaces one, and "" clears it.
	inputs := []outboundHeaderInput{
		{ID: "tenant", Name: "X-Tenant-ID", Enabled: false},
		{ID: "dormant", Name: "X-Dormant", Value: outboundString("new-secret"), Enabled: true},
		{Name: "X-New", Value: outboundString("fresh"), Enabled: true},
	}
	allOn := true
	next, err = updateOutboundHeaders(next, &allOn, &inputs)
	if err != nil {
		t.Fatal(err)
	}
	if !next.Enabled || len(next.Headers) != 3 {
		t.Fatalf("config after patch = %+v", next)
	}
	if next.Headers[0].Value != "acme" || next.Headers[0].Enabled {
		t.Fatalf("existing value was not preserved with its disabled state: %+v", next.Headers[0])
	}
	if next.Headers[1].Value != "new-secret" || !next.Headers[1].Enabled {
		t.Fatalf("explicit value was not applied: %+v", next.Headers[1])
	}
	if next.Headers[2].ID == "" || next.Headers[2].Name != "X-New" || next.Headers[2].Value != "fresh" {
		t.Fatalf("new row = %+v", next.Headers[2])
	}

	clear := []outboundHeaderInput{{ID: next.Headers[2].ID, Name: "X-New", Value: outboundString(""), Enabled: true}}
	next, err = updateOutboundHeaders(next, nil, &clear)
	if err != nil {
		t.Fatal(err)
	}
	if len(next.Headers) != 1 || next.Headers[0].Value != "" {
		t.Fatalf("explicit empty value did not clear the row: %+v", next.Headers)
	}

	empty := []outboundHeaderInput{}
	next, err = updateOutboundHeaders(next, nil, &empty)
	if err != nil {
		t.Fatal(err)
	}
	if len(next.Headers) != 0 {
		t.Fatalf("empty list did not clear all rows: %+v", next.Headers)
	}
}

func TestUpdateOutboundHeadersRejectsBadPatchWithoutLeakingValues(t *testing.T) {
	secret := "do-not-echo-this"
	current := outbound.Config{Enabled: true, Headers: []outbound.Header{{ID: "one", Name: "X-One", Value: "kept", Enabled: true}}}
	bad := []outboundHeaderInput{
		{ID: "one", Name: "X-One", Value: outboundString(secret + "\r\nX-Injected: yes"), Enabled: true},
	}
	if _, err := updateOutboundHeaders(current, nil, &bad); err == nil {
		t.Fatal("newline in a header value was accepted")
	} else if strings.Contains(err.Error(), secret) {
		t.Fatalf("validation error leaked the value: %q", err)
	}
	dup := []outboundHeaderInput{
		{Name: "X-Dup", Value: outboundString("a"), Enabled: true},
		{Name: "x-dup", Value: outboundString("b"), Enabled: true},
	}
	if _, err := updateOutboundHeaders(current, nil, &dup); err == nil {
		t.Fatal("duplicate header name was accepted")
	}
	if current.Headers[0].Value != "kept" || !current.Enabled {
		t.Fatalf("validation mutated the current config: %+v", current)
	}
}

// TestOutboundHeadersSettingsRoundTrip exercises the encrypted setting through
// the real settings API: stored values are returned to the settings UI,
// omitted values survive API edits, the master switch and each row switch both
// take effect, and a rejected patch does not write anything from the same request.
func TestOutboundHeadersSettingsRoundTrip(t *testing.T) {
	skipWithoutDSN(t)
	outbound.Set(outbound.Config{})
	t.Cleanup(func() { outbound.Set(outbound.Config{}) })

	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close() })
	t.Cleanup(func() {
		outbound.Set(outbound.Config{})
		_, _ = m.pg.Exec(`DELETE FROM settings WHERE key=$1`, settingOutboundHeaders)
	})

	// Clear a leftover from a failed prior run before the test manager loaded it.
	if _, err := m.pg.Exec(`DELETE FROM settings WHERE key=$1`, settingOutboundHeaders); err != nil {
		t.Fatal(err)
	}
	outbound.Set(outbound.Config{})

	ctx, cancel := context.WithCancel(context.Background())
	s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir())
	defer stopTestServer(t, s, cancel)
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	do := func(method, path, body string) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+token)
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		return w
	}
	type headerView struct {
		ID       string `json:"id"`
		Name     string `json:"name"`
		Value    string `json:"value"`
		Enabled  bool   `json:"enabled"`
		ValueSet bool   `json:"value_set"`
	}
	type settingsView struct {
		Enabled bool         `json:"outbound_custom_headers_enabled"`
		Headers []headerView `json:"outbound_custom_headers"`
	}
	read := func() settingsView {
		t.Helper()
		w := do(http.MethodGet, "/api/settings", "")
		if w.Code != http.StatusOK {
			t.Fatalf("GET settings: HTTP %d %s", w.Code, w.Body.String())
		}
		var got settingsView
		if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		return got
	}

	if got := read(); got.Enabled || got.Headers == nil || len(got.Headers) != 0 {
		t.Fatalf("initial outbound header settings = %+v, want disabled and []", got)
	}

	// A bad row is validated before any other field in the same request is
	// written; the response must not bounce the secret value back.
	bad := `{"traffic_retention_days":77,"outbound_custom_headers_enabled":true,"outbound_custom_headers":[{"name":"Host","value":"secret-value","enabled":true}]}`
	if w := do(http.MethodPut, "/api/settings", bad); w.Code != http.StatusBadRequest {
		t.Fatalf("PUT invalid outbound header: HTTP %d %s, want 400", w.Code, w.Body.String())
	} else if strings.Contains(w.Body.String(), "secret-value") {
		t.Fatalf("invalid PUT echoed the value: %s", w.Body.String())
	}
	if _, ok, _ := m.pg.GetSetting(settingTrafficRetentionDays); ok {
		t.Fatal("rejected outbound header patch also wrote traffic_retention_days")
	}
	if got := read(); got.Enabled || len(got.Headers) != 0 {
		t.Fatalf("rejected patch changed settings: %+v", got)
	}

	first := `{"outbound_custom_headers_enabled":true,"outbound_custom_headers":[{"id":"tenant","name":"X-Tenant-ID","value":"acme-secret","enabled":true},{"name":"X-Off","value":"dormant-secret","enabled":false}]}`
	w := do(http.MethodPut, "/api/settings", first)
	if w.Code != http.StatusOK {
		t.Fatalf("PUT valid headers: HTTP %d %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), `"value":"acme-secret"`) || !strings.Contains(w.Body.String(), `"value":"dormant-secret"`) {
		t.Fatalf("PUT response did not return stored header values: %s", w.Body.String())
	}
	got := read()
	if !got.Enabled || len(got.Headers) != 2 {
		t.Fatalf("saved outbound settings = %+v", got)
	}
	if got.Headers[0].ID != "tenant" || got.Headers[0].Name != "X-Tenant-ID" || got.Headers[0].Value != "acme-secret" || !got.Headers[0].Enabled || !got.Headers[0].ValueSet {
		t.Fatalf("first saved header view = %+v", got.Headers[0])
	}
	if got.Headers[1].ID == "" || got.Headers[1].Value != "dormant-secret" || got.Headers[1].Enabled || !got.Headers[1].ValueSet {
		t.Fatalf("disabled saved header view = %+v", got.Headers[1])
	}
	secondID := got.Headers[1].ID

	// Stored in the DB encrypted, not in clear text.
	var rawStored string
	if err := m.pg.QueryRow(`SELECT value FROM settings WHERE key=$1`, settingOutboundHeaders).Scan(&rawStored); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(rawStored, "acme-secret") || strings.Contains(rawStored, "dormant-secret") {
		t.Fatalf("outbound header value stored in clear text: %.80q", rawStored)
	}
	live := outbound.Current()
	if !live.Enabled || len(live.Headers) != 2 || live.Headers[0].Value != "acme-secret" || live.Headers[1].Enabled {
		t.Fatalf("saved config was not published: %+v", live)
	}

	// An API patch that omits values still preserves them while flipping the
	// per-row switches (the UI sends its visible values on save).
	flip := `{"outbound_custom_headers":[{"id":"tenant","name":"X-Tenant-ID","enabled":false},{"id":"` + secondID + `","name":"X-Off","enabled":true}]}`
	if w := do(http.MethodPut, "/api/settings", flip); w.Code != http.StatusOK {
		t.Fatalf("PUT toggled rows: HTTP %d %s", w.Code, w.Body.String())
	}
	live = outbound.Current()
	if !live.Enabled || len(live.Headers) != 2 || live.Headers[0].Enabled || live.Headers[0].Value != "acme-secret" ||
		!live.Headers[1].Enabled || live.Headers[1].Value != "dormant-secret" {
		t.Fatalf("row switch save did not preserve values / apply switches: %+v", live)
	}
	if got := read(); got.Headers[0].Value != "acme-secret" || got.Headers[1].Value != "dormant-secret" {
		t.Fatalf("omitted values were not preserved in the returned views: %+v", got.Headers)
	}
	h := http.Header{}
	outbound.Apply(h)
	if h.Get("X-Tenant-ID") != "" || h.Get("X-Off") != "dormant-secret" {
		t.Fatalf("per-row switch was not applied to requests: %+v", h)
	}

	// The master switch disables every row while keeping the rows and values.
	if w := do(http.MethodPut, "/api/settings", `{"outbound_custom_headers_enabled":false}`); w.Code != http.StatusOK {
		t.Fatalf("PUT master off: HTTP %d %s", w.Code, w.Body.String())
	}
	live = outbound.Current()
	if live.Enabled || len(live.Headers) != 2 || live.Headers[1].Value != "dormant-secret" {
		t.Fatalf("master off lost rows or stayed active: %+v", live)
	}
	h = http.Header{}
	outbound.Apply(h)
	if len(h) != 0 {
		t.Fatalf("master-off still applies headers: %+v", h)
	}

	// An explicit empty value clears one value; a following list edit can
	// remove rows, and an empty array removes all.
	clear := `{"outbound_custom_headers":[{"id":"` + secondID + `","name":"X-Off","value":"","enabled":true}]}`
	if w := do(http.MethodPut, "/api/settings", clear); w.Code != http.StatusOK {
		t.Fatalf("PUT clear value: HTTP %d %s", w.Code, w.Body.String())
	}
	if got := read(); len(got.Headers) != 1 || got.Headers[0].Value != "" || got.Headers[0].ValueSet || !got.Headers[0].Enabled {
		t.Fatalf("after clear value: %+v", got)
	}
	if w := do(http.MethodPut, "/api/settings", `{"outbound_custom_headers":[]}`); w.Code != http.StatusOK {
		t.Fatalf("PUT clear rows: HTTP %d %s", w.Code, w.Body.String())
	}
	if got := read(); len(got.Headers) != 0 {
		t.Fatalf("after clearing rows: %+v", got)
	}
}

func TestLoadOutboundHeadersDisablesMalformedStoredValue(t *testing.T) {
	skipWithoutDSN(t)
	outbound.Set(outbound.Config{})
	t.Cleanup(func() { outbound.Set(outbound.Config{}) })
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close() })
	t.Cleanup(func() {
		outbound.Set(outbound.Config{})
		_, _ = m.pg.Exec(`DELETE FROM settings WHERE key=$1`, settingOutboundHeaders)
	})
	if err := m.pg.SetSetting(settingOutboundHeaders, `{not-json`); err != nil {
		t.Fatal(err)
	}
	if err := loadOutboundHeaders(m.pg); err == nil {
		t.Fatal("loadOutboundHeaders accepted malformed JSON")
	}
	if cfg := outbound.Current(); cfg.Enabled || len(cfg.Headers) != 0 {
		t.Fatalf("malformed stored value left headers active: %+v", cfg)
	}
}
