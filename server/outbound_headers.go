package server

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/outbound"
)

// settingOutboundHeaders holds the JSON persisted for the global custom-request
// header setting. Its value can contain credentials, so it is listed in
// db.secretSettingKeys and is encrypted at rest. The authenticated settings
// API returns the values so the UI can display and edit them; treat its
// response as sensitive.
const settingOutboundHeaders = "outbound_custom_headers"

// outboundHeaderView is the read shape in GET /api/settings. Value is the
// stored value, returned so the settings UI can show and edit it; value_set
// remains a presence flag for API callers.
type outboundHeaderView struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Value    string `json:"value"`
	Enabled  bool   `json:"enabled"`
	ValueSet bool   `json:"value_set"`
}

// outboundHeaderInput is one item in a PUT /api/settings
// outbound_custom_headers array. A nil Value preserves the previous value for
// the same ID (or, for API callers that omit IDs, the same name); an explicit
// string sets it, including "" to clear it.
type outboundHeaderInput struct {
	ID      string  `json:"id"`
	Name    string  `json:"name"`
	Value   *string `json:"value"`
	Enabled bool    `json:"enabled"`
}

func outboundHeadersPayload() (enabled bool, headers []outboundHeaderView) {
	cfg := outbound.Current()
	headers = make([]outboundHeaderView, 0, len(cfg.Headers))
	for _, h := range cfg.Headers {
		headers = append(headers, outboundHeaderView{
			ID: h.ID, Name: h.Name, Value: h.Value, Enabled: h.Enabled, ValueSet: h.Value != "",
		})
	}
	return cfg.Enabled, headers
}

// loadOutboundHeaders publishes the stored setting into the process-wide
// outbound package. It is called once after the DB is open (and after secrets
// are initialized). A malformed stored value leaves the feature disabled
// rather than sending unvalidated headers.
func loadOutboundHeaders(pg *db.DB) error {
	cfg := outbound.Config{}
	raw, ok, err := pg.GetSetting(settingOutboundHeaders)
	if err != nil {
		outbound.Set(outbound.Config{})
		return fmt.Errorf("read outbound custom headers: %w", err)
	}
	if ok && strings.TrimSpace(raw) != "" {
		if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
			outbound.Set(outbound.Config{})
			return fmt.Errorf("decode outbound custom headers: %w", err)
		}
		if err := outbound.Validate(cfg); err != nil {
			outbound.Set(outbound.Config{})
			return fmt.Errorf("validate outbound custom headers: %w", err)
		}
	}
	// Earlier hand-edited rows may have no ID. Give them one before the UI
	// edits them; no response or request header is affected by the migration.
	usedIDs := make(map[string]struct{}, len(cfg.Headers))
	changed := false
	for i := range cfg.Headers {
		id := strings.TrimSpace(cfg.Headers[i].ID)
		if !validOutboundHeaderID(id) {
			id = newOutboundHeaderID(usedIDs)
			cfg.Headers[i].ID = id
			changed = true
		}
		if _, dup := usedIDs[id]; dup {
			id = newOutboundHeaderID(usedIDs)
			cfg.Headers[i].ID = id
			changed = true
		}
		usedIDs[id] = struct{}{}
	}
	outbound.Set(cfg)
	if changed {
		if err := saveOutboundHeaders(pg, cfg); err != nil {
			log.Printf("[settings] outbound header IDs not saved: %v", err)
		}
	}
	return nil
}

func saveOutboundHeaders(pg *db.DB, cfg outbound.Config) error {
	raw, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	return pg.SetSetting(settingOutboundHeaders, string(raw))
}

// updateOutboundHeaders turns the API patch into the next complete config. It
// validates before any write. A missing list keeps the current rows; a
// non-nil empty list clears them. Values omitted from existing rows are kept,
// so an API patch can preserve a stored value; the settings UI sends the
// visible values back on every save.
func updateOutboundHeaders(current outbound.Config, enabled *bool, inputs *[]outboundHeaderInput) (outbound.Config, error) {
	next := outbound.Config{Enabled: current.Enabled, Headers: append([]outbound.Header(nil), current.Headers...)}
	if enabled != nil {
		next.Enabled = *enabled
	}
	if inputs == nil {
		if err := outbound.Validate(next); err != nil {
			return outbound.Config{}, err
		}
		return next, nil
	}

	byID := make(map[string]outbound.Header, len(current.Headers))
	byName := make(map[string]outbound.Header, len(current.Headers))
	for _, h := range current.Headers {
		if h.ID != "" {
			byID[h.ID] = h
		}
		byName[strings.ToLower(strings.TrimSpace(h.Name))] = h
	}
	usedIDs := make(map[string]struct{}, len(*inputs))
	next.Headers = make([]outbound.Header, 0, len(*inputs))
	for _, in := range *inputs {
		name := strings.TrimSpace(in.Name)
		id := strings.TrimSpace(in.ID)
		prev, found := outbound.Header{}, false
		if id != "" {
			prev, found = byID[id]
			if found {
				delete(byID, id)
			}
		}
		if !found && name != "" {
			prev, found = byName[strings.ToLower(name)]
			if found {
				delete(byName, strings.ToLower(name))
			}
		}
		value := ""
		if found {
			value = prev.Value
			if id == "" {
				id = prev.ID
			}
		}
		if in.Value != nil {
			value = *in.Value
		}
		if !validOutboundHeaderID(id) {
			id = newOutboundHeaderID(usedIDs)
		} else if _, taken := usedIDs[id]; taken {
			id = newOutboundHeaderID(usedIDs)
		}
		usedIDs[id] = struct{}{}
		next.Headers = append(next.Headers, outbound.Header{ID: id, Name: name, Value: value, Enabled: in.Enabled})
	}
	if err := outbound.Validate(next); err != nil {
		return outbound.Config{}, err
	}
	return next, nil
}

// validOutboundHeaderID accepts the short stable identifiers the UI sends
// back on every save. Anything else (blank, oversized or unusual) gets a new
// server-generated ID and is otherwise not security-relevant.
func validOutboundHeaderID(id string) bool {
	if id == "" || len(id) > 64 {
		return false
	}
	for _, c := range id {
		if c == '_' || c == '-' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
			continue
		}
		return false
	}
	return true
}

func newOutboundHeaderID(used map[string]struct{}) string {
	for {
		var b [8]byte
		if _, err := rand.Read(b[:]); err == nil {
			id := "h_" + hex.EncodeToString(b[:])
			if _, ok := used[id]; !ok {
				return id
			}
		}
		// crypto/rand failing is practically impossible; still avoid a panic or
		// an empty stable ID in the UI.
		for i := 1; i < 1<<20; i++ {
			id := fmt.Sprintf("h_%d", i)
			if _, ok := used[id]; !ok {
				return id
			}
		}
	}
}
