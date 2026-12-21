// Command artex-mcp-recorder runs the per-task MITM recording proxy for
// task-scoped MCP traffic.
//
// It listens on the task network, intercepts HTTP(S) with a task-local CA, and
// forwards every target request through the task egress proxy so the existing
// scope/never-list policy remains authoritative. The exchange store is
// task-local; phase 2 mounts only the CA certificate into the MCP container and
// phase 3 publishes task-tagged snapshots to the panel Traffic store.
package main

import (
	"bufio"
	"encoding/json"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/Autumn-27/artex/origin"
	"github.com/Autumn-27/artex/outbound"
	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/artex/traffic"
)

func envOr(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

func main() {
	taskID := strings.TrimSpace(os.Getenv("ARTEX_TASK_ID"))
	dir := envOr("ARTEX_MCP_RECORDER_DIR", "/data/traffic")
	addr := envOr("ARTEX_MCP_RECORDER_ADDR", ":3128")
	upstream := strings.TrimSpace(os.Getenv("ARTEX_MCP_RECORDER_UPSTREAM"))
	if taskID == "" {
		log.Fatal("[mcp-recorder] ARTEX_TASK_ID is required")
	}
	outbound.SetConfigFile(os.Getenv(sandbox.EnvOutboundHeadersFile))
	if err := outbound.ReloadFromFile(); err != nil {
		log.Fatalf("[mcp-recorder] task=%s outbound headers: %v", taskID, err)
	}

	tr, err := traffic.Open(dir, addr)
	if err != nil {
		log.Fatalf("[mcp-recorder] open traffic store: %v", err)
	}
	defer func() { _ = tr.Close() }()
	if upstream != "" {
		if err := tr.SetUpstreamProxy(upstream); err != nil {
			log.Fatalf("[mcp-recorder] upstream egress proxy: %v", err)
		}
	}
	// Declared target origins (S3): an out-of-origin port is answered with the
	// same 403 reason the egress proxy gives instead of go-mitmproxy's 502.
	if raw := sandbox.ParseCSV(os.Getenv("ARTEX_SCOPE_ORIGINS")); len(raw) > 0 {
		var origins []origin.Origin
		for _, r := range raw {
			origins = append(origins, origin.ParseDeclared(r)...)
		}
		tr.SetOriginGuard(origins)
	}
	// Traffic.Start blocks while the proxy serves. Keep the recorder's own
	// journal writer and signal handler on the main goroutine.
	go func() {
		if err := tr.Start(); err != nil {
			log.Printf("[mcp-recorder] proxy stopped: %v", err)
		}
	}()

	log.Printf("[mcp-recorder] task=%s proxy=%s ca=%s upstream=%s", taskID, tr.ProxyAddr(), tr.CACertPath(), upstream)
	go publishIngest(tr, filepath.Join(dir, "ingest.jsonl"))

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	<-sig
	log.Printf("[mcp-recorder] task=%s stopping", taskID)
}

// publishIngest mirrors new exchanges to an append-only JSONL file. The panel
// reads that file instead of opening the recorder SQLite store: SQLite WAL
// shared-memory locks do not work reliably across two containers on a bind
// mount, and a read-only open failed with disk I/O error 522.
func publishIngest(tr *traffic.Traffic, path string) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		log.Printf("[mcp-recorder] open ingest journal: %v", err)
		return
	}
	defer func() { _ = f.Close() }()
	w := bufio.NewWriter(f)
	var lastRowID int64
	_ = tr.DB().QueryRow(`SELECT COALESCE(MAX(rowid),0) FROM exchanges`).Scan(&lastRowID)
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for range tick.C {
		rows, err := tr.DB().Query(`SELECT e.rowid,e.id,e.method,e.url,e.status,b.req_head,b.req_body,b.resp_head,b.resp_body
FROM exchanges e LEFT JOIN exchange_bodies b ON b.id=e.id WHERE e.rowid>? ORDER BY e.rowid`, lastRowID)
		if err != nil {
			continue
		}
		for rows.Next() {
			var rowID int64
			var sourceID, method, rawURL string
			var status int
			var reqHead, respHead string
			var reqBody, respBody []byte
			if err := rows.Scan(&rowID, &sourceID, &method, &rawURL, &status, &reqHead, &reqBody, &respHead, &respBody); err != nil {
				continue
			}
			lastRowID = rowID
			reqHeaders := parseHeadHeaders(reqHead)
			respHeaders := parseHeadHeaders(respHead)
			reqBody = decodeRecordedBody(reqHeaders, reqBody)
			respBody = decodeRecordedBody(respHeaders, respBody)
			line, err := json.Marshal(map[string]any{
				"id": sourceID, "method": method, "url": rawURL, "status": status,
				"requestHeaders": reqHeaders, "requestBody": string(reqBody),
				"responseHeaders": respHeaders, "responseBody": string(respBody),
			})
			if err != nil {
				continue
			}
			_, _ = w.Write(append(line, '\n'))
		}
		_ = rows.Close()
		_ = w.Flush()
		_ = f.Sync()
	}
}

func parseHeadHeaders(head string) map[string]string {
	out := map[string]string{}
	for i, line := range strings.Split(head, "\n") {
		if i == 0 {
			continue
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		out[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(v)
	}
	return out
}

func decodeRecordedBody(headers map[string]string, body []byte) []byte {
	ce := strings.TrimSpace(headers["content-encoding"])
	if ce == "" || strings.EqualFold(ce, "identity") || len(body) == 0 {
		return body
	}
	h := http.Header{}
	h.Set("Content-Encoding", ce)
	dec, ok := traffic.DecodeBody(h, body, 8<<20)
	if !ok {
		return body
	}
	delete(headers, "content-encoding")
	delete(headers, "content-length")
	return dec
}
