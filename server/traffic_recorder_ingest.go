package server

import (
	"database/sql"
	"log"
	"os"
	"path/filepath"
	"strings"

	"github.com/Autumn-27/artex/traffic"
)

// ingestMCPRecorders copies exchanges captured by per-task MCP recorders into
// the global traffic store. Recorder stores are task-local SQLite databases
// under <data>/mcp-recorder/<task>/_index/index.sqlite; the panel owns the data
// directory, so this is a local read, not a network ingest.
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
		dbPath := filepath.Join(root, taskID, "_index", "index.sqlite")
		if _, err := os.Stat(dbPath); err != nil {
			continue
		}
		s.ingestRecorderDB(tr, taskID, dbPath)
	}
}

func (s *Server) ingestRecorderDB(tr *traffic.Traffic, taskID, dbPath string) {
	db, err := sql.Open("sqlite", "file:"+dbPath+"?mode=ro&_pragma=busy_timeout(5000)")
	if err != nil {
		log.Printf("[traffic] recorder ingest open task=%s: %v", taskID, err)
		return
	}
	defer db.Close()

	rows, err := db.Query(`SELECT e.id,e.method,e.url,e.status,b.req_body,b.resp_body
FROM exchanges e LEFT JOIN exchange_bodies b ON b.id=e.id ORDER BY e.ts`)
	if err != nil {
		log.Printf("[traffic] recorder ingest query task=%s: %v", taskID, err)
		return
	}
	defer rows.Close()
	for rows.Next() {
		var sourceID, method, rawURL string
		var status int
		var reqBody, respBody []byte
		if err := rows.Scan(&sourceID, &method, &rawURL, &status, &reqBody, &respBody); err != nil {
			continue
		}
		e := traffic.ExternalExchange{
			ID:           "mcp-" + taskID + "-" + sourceID,
			Method:       method,
			URL:          rawURL,
			Status:       status,
			RequestBody:  string(reqBody),
			ResponseBody: string(respBody),
		}
		if err := tr.RecordExternal(e); err != nil {
			log.Printf("[traffic] recorder ingest task=%s id=%s: %v", taskID, sourceID, err)
		}
	}
	if err := rows.Err(); err != nil {
		log.Printf("[traffic] recorder ingest rows task=%s: %v", taskID, err)
	}
}
