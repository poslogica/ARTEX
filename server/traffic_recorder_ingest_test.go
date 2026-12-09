package server

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/traffic"
)

// TestIngestRecorderJournal proves the recorder journal reaches the traffic
// store traffic_search reads, and that a second ingest of the same journal does
// not duplicate the exchange (the byte offset advances).
func TestIngestRecorderJournal(t *testing.T) {
	dir := t.TempDir()
	m := &Manager{dir: dir}
	tr, err := traffic.Open(filepath.Join(dir, "traffic"), ":0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tr.Close() })
	m.traffic = tr
	s := &Server{m: m}

	taskDir := filepath.Join(dir, "mcp-recorder", "9")
	if err := os.MkdirAll(taskDir, 0o755); err != nil {
		t.Fatal(err)
	}
	line := `{"id":"1","method":"GET","url":"https://example.com/a","status":200,` +
		`"requestHeaders":{"accept":"*/*"},"requestBody":"",` +
		`"responseHeaders":{"content-type":"text/plain"},"responseBody":"recorded body"}` + "\n"
	if err := os.WriteFile(filepath.Join(taskDir, "ingest.jsonl"), []byte(line), 0o644); err != nil {
		t.Fatal(err)
	}

	s.ingestMCPRecorders()
	s.ingestMCPRecorders() // offset must stop a second copy

	if n, err := tr.Count(); err != nil || n != 1 {
		t.Fatalf("traffic count = %d (%v), want 1", n, err)
	}
	rows, total, err := tr.Page(traffic.PageQuery{Query: "example.com", RespMin: -1, RespMax: -1}, 0, 10)
	if err != nil {
		t.Fatal(err)
	}
	if total != 1 || len(rows) != 1 {
		t.Fatalf("page = %d rows (total %d), want the ingested exchange", len(rows), total)
	}
	_, body, err := tr.Get(rows[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(body, "recorded body") {
		t.Fatalf("ingested response body missing: %q", body)
	}
	if !strings.HasPrefix(rows[0].ID, "mcp-9-") {
		t.Fatalf("ingested id = %q, want the mcp-<task>- prefix", rows[0].ID)
	}
}
