package server

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// TestRecorderOffsetsLiveOutsideRunRootAndMigrate guards the ingest-offset
// location: data/mcp-recorder is created by the runner as root and the panel
// cannot write into it, so offsets there were silently lost on every restart
// and journals were replayed. The new file sits in the panel-writable data dir;
// the old one is read once so an upgrade does not replay already-ingested rows.
func TestRecorderOffsetsLiveOutsideRunRootAndMigrate(t *testing.T) {
	dir := t.TempDir()
	s := &Server{m: &Manager{dir: dir}}

	legacyDir := filepath.Join(dir, "mcp-recorder")
	if err := os.MkdirAll(legacyDir, 0o755); err != nil {
		t.Fatal(err)
	}
	legacyRaw, _ := json.Marshal(map[string]int64{"4": 42})
	if err := os.WriteFile(filepath.Join(legacyDir, "ingest-offsets.json"), legacyRaw, 0o644); err != nil {
		t.Fatal(err)
	}

	s.loadRecorderOffsetsLocked()
	if got := s.recorderIngestOffsets["4"]; got != 42 {
		t.Fatalf("migrated offset = %d, want 42", got)
	}

	s.recorderIngestOffsets["5"] = 99
	s.saveRecorderOffsetsLocked()

	newPath := filepath.Join(dir, "mcp-recorder-offsets.json")
	raw, err := os.ReadFile(newPath)
	if err != nil {
		t.Fatalf("offsets not written to the panel-writable data dir: %v", err)
	}
	var saved map[string]int64
	if err := json.Unmarshal(raw, &saved); err != nil {
		t.Fatal(err)
	}
	if saved["4"] != 42 || saved["5"] != 99 {
		t.Fatalf("saved offsets = %v, want the migrated and the new entry", saved)
	}

	// A fresh Server models a panel restart: the offsets must come back, so
	// already-ingested journals are not replayed into the traffic index.
	s2 := &Server{m: &Manager{dir: dir}}
	s2.loadRecorderOffsetsLocked()
	if s2.recorderIngestOffsets["4"] != 42 || s2.recorderIngestOffsets["5"] != 99 {
		t.Fatalf("offsets lost across restart: %v", s2.recorderIngestOffsets)
	}
}
