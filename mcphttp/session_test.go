package mcphttp

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

// A Streamable HTTP server that forgets its session (a restart, or the
// retention window expiring) answers the next request with 404 "Session not
// found". The client must drop the dead id, handshake again and retry, or every
// tool of that server stays unusable for the rest of the run (REA).
func TestStreamableClientRecoversAnExpiredSession(t *testing.T) {
	// The test server listens on loopback; upstream's dialer refuses loopback
	// unless this is set (see the MCP SSRF guard).
	t.Setenv("ARTEX_MCP_ALLOW_LOCAL", "1")
	var mu sync.Mutex
	valid := "s1"
	initializes := 0

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req rpcRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		switch req.Method {
		case "initialize":
			mu.Lock()
			initializes++
			if initializes > 1 {
				valid = fmt.Sprintf("s%d", initializes)
			}
			sid := valid
			mu.Unlock()
			w.Header().Set("Mcp-Session-Id", sid)
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"result":{"protocolVersion":"2025-06-18","capabilities":{},"serverInfo":{"name":"t","version":"0"}}}`, req.ID)
		case "notifications/initialized":
			w.WriteHeader(http.StatusAccepted)
		case "tools/list", "tools/call":
			mu.Lock()
			ok := r.Header.Get("Mcp-Session-Id") == valid
			mu.Unlock()
			if !ok {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusNotFound)
				_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"error":{"code":-32001,"message":"Session not found"}}`, req.ID)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			if req.Method == "tools/list" {
				_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"result":{"tools":[{"name":"ping","description":"ping","inputSchema":{"type":"object"}}]}}`, req.ID)
				return
			}
			_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"result":{"content":[{"type":"text","text":"pong"}]}}`, req.ID)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	c, err := New(ctx, "t", srv.URL, nil, false, 5)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer c.Close()
	if _, err := c.Tools(ctx); err != nil {
		t.Fatalf("first tools/list: %v", err)
	}

	// The server forgets s1; a fresh initialize will hand out s2.
	mu.Lock()
	valid = "expired"
	mu.Unlock()

	tools, err := c.Tools(ctx)
	if err != nil {
		t.Fatalf("tools/list after the session expired: %v", err)
	}
	if len(tools) != 1 || tools[0].Name() != "mcp__t__ping" {
		t.Fatalf("tools after recovery = %v", tools)
	}
	if _, err := c.Call(ctx, "ping", nil); err != nil {
		t.Fatalf("tools/call after recovery: %v", err)
	}
	mu.Lock()
	got := initializes
	mu.Unlock()
	if got != 2 {
		t.Fatalf("initialize calls = %d, want 2 (one recovery handshake)", got)
	}
}
