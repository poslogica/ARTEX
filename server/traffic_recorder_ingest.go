package server

import (
	"bufio"
	"encoding/json"
	"io"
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
// A persistent byte offset per task means a page load only reads new lines.
// Re-ingesting the whole journal on every request was the Traffic-page lag.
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

// recorderOffsetsPath stores ingest byte offsets beside the data dir, not inside
// data/mcp-recorder: the runner creates that directory as root and the panel
// (an unprivileged uid) cannot write into it, which silently reset the offsets
// on every restart and replayed whole journals into the traffic index.
func (s *Server) recorderOffsetsPath() string {
	return filepath.Join(s.m.dir, "mcp-recorder-offsets.json")
}

// legacyRecorderOffsetsPath is where offsets were kept before the move; read
// once so an upgrade does not replay journals that were already ingested.
func (s *Server) legacyRecorderOffsetsPath() string {
	return filepath.Join(s.m.dir, "mcp-recorder", "ingest-offsets.json")
}

func (s *Server) loadRecorderOffsetsLocked() {
	if s.recorderIngestLoaded {
		return
	}
	s.recorderIngestLoaded = true
	if s.recorderIngestOffsets == nil {
		s.recorderIngestOffsets = map[string]int64{}
	}
	b, err := os.ReadFile(s.recorderOffsetsPath())
	if err != nil {
		// One-time migration from the old, panel-unwritable location.
		b, err = os.ReadFile(s.legacyRecorderOffsetsPath())
		if err != nil {
			return
		}
	}
	_ = json.Unmarshal(b, &s.recorderIngestOffsets)
}

func (s *Server) saveRecorderOffsetsLocked() {
	b, err := json.Marshal(s.recorderIngestOffsets)
	if err != nil {
		return
	}
	path := s.recorderOffsetsPath()
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		log.Printf("[traffic] recorder ingest offsets: %v", err)
		return
	}
	if err := os.Rename(tmp, path); err != nil {
		log.Printf("[traffic] recorder ingest offsets rename: %v", err)
	}
}

func (s *Server) ingestRecorderJournal(tr *traffic.Traffic, taskID, journal string) {
	s.recorderIngestMu.Lock()
	defer s.recorderIngestMu.Unlock()
	s.loadRecorderOffsetsLocked()

	offset := s.recorderIngestOffsets[taskID]
	f, err := os.Open(journal)
	if err != nil {
		log.Printf("[traffic] recorder ingest open task=%s: %v", taskID, err)
		return
	}
	defer f.Close()
	if fi, err := f.Stat(); err == nil && fi.Size() < offset {
		offset = 0 // journal was truncated or rotated
	}
	if offset > 0 {
		if _, err := f.Seek(offset, io.SeekStart); err != nil {
			return
		}
	}
	rd := bufio.NewReader(f)
	for {
		line, err := rd.ReadString('\n')
		if len(line) == 0 && (err == nil || err == io.EOF) {
			break
		}
		if !strings.HasSuffix(line, "\n") {
			break // partial append; the next request reads it
		}
		offset += int64(len(line))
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
		if json.Unmarshal([]byte(line), &e) != nil || e.URL == "" {
			continue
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
		if err == io.EOF {
			break
		}
	}
	s.recorderIngestOffsets[taskID] = offset
	s.saveRecorderOffsetsLocked()
}
