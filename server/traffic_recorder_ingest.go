package server

import (
	"bufio"
	"encoding/json"
	"log"
	"os"
	"path/filepath"
	"strings"

	"github.com/Autumn-27/artex/traffic"
)

// ingestMCPRecorders copies exchanges captured by per-task MCP recorders into
// the global traffic store. The recorder publishes an append-only JSONL journal
// (<data>/mcp-recorder/<task>/ingest.jsonl); reading that file is safe across
// containers, while opening the recorder SQLite WAL across a bind mount is not.
//
// Exchange IDs are deterministic (mcp-<task>-<source-id>), and RecordExternal
// uses INSERT OR REPLACE, so refreshing the Traffic page updates rows instead
// of duplicating them.
func (s *Server) ingestMCPRecorders() {
	tr := s.m.Traffic()
	if tr == nil {
		return
	}
	root := filepath.Join(s.m.dir, "mcp-recorder")
	entries, err := os.ReadDir(root)
	if err != nil {
		return
	}
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		taskID := entry.Name()
		if strings.ContainsAny(taskID, "/\\") || taskID == "" {
			continue
		}
		journal := filepath.Join(root, taskID, "ingest.jsonl")
		if _, err := os.Stat(journal); err != nil {
			continue
		}
		s.ingestRecorderJournal(tr, taskID, journal)
	}
}

func (s *Server) ingestRecorderJournal(tr *traffic.Traffic, taskID, journal string) {
	f, err := os.Open(journal)
	if err != nil {
		log.Printf("[traffic] recorder ingest open task=%s: %v", taskID, err)
		return
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for sc.Scan() {
		var e struct {
			ID              string            `json:"id"`
			Method          string            `json:"method"`
			URL             string            `json:"url"`
			Status          int               `json:"status"`
			RequestHeaders  map[string]string `json:"requestHeaders"`
			RequestBody     string            `json:"requestBody"`
			ResponseHeaders map[string]string `json:"responseHeaders"`
			ResponseBody    string            `json:"responseBody"`
		}
		if json.Unmarshal(sc.Bytes(), &e) != nil || e.URL == "" {
			continue // a line can be mid-append; it is read on the next page load
		}
		ext := traffic.ExternalExchange{
			ID:              "mcp-" + taskID + "-" + e.ID,
			Method:          e.Method,
			URL:             e.URL,
			Status:          e.Status,
			RequestHeaders:  e.RequestHeaders,
			RequestBody:     e.RequestBody,
			ResponseHeaders: e.ResponseHeaders,
			ResponseBody:    e.ResponseBody,
		}
		if err := tr.RecordExternal(ext); err != nil {
			log.Printf("[traffic] recorder ingest task=%s id=%s: %v", taskID, e.ID, err)
		}
	}
	if err := sc.Err(); err != nil {
		log.Printf("[traffic] recorder ingest scan task=%s: %v", taskID, err)
	}
}
