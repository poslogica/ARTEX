package server

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/traffic"
	actool "github.com/Autumn-27/norma/tool"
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

	// Run the actual tool the agents call. It ingests the journal in its
	// beforeRead hook, then queries the same store traffic_search reports from.
	var search actool.CoreTool
	for _, tool := range tr.Tools() {
		if tool.Name() == "traffic_search" {
			search = tool
		}
	}
	if search == nil {
		t.Fatal("traffic_search tool not found")
	}
	res, err := search.Call(context.Background(), json.RawMessage(`{"host":"example.com"}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("traffic_search: %v %s", err, res.Flatten())
	}
	out := res.Flatten()
	if !strings.Contains(out, "https://example.com/a") || !strings.Contains(out, "mcp-9-") {
		t.Fatalf("traffic_search did not return the ingested exchange: %s", out)
	}

	_, body, err := tr.Get("mcp-9-1")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(body, "recorded body") {
		t.Fatalf("ingested response body missing: %q", body)
	}
}
