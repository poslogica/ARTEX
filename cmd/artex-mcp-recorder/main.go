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
	"log"
	"os"
	"os/signal"
	"strings"
	"syscall"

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

	tr, err := traffic.Open(dir, addr)
	if err != nil {
		log.Fatalf("[mcp-recorder] open traffic store: %v", err)
	}
	defer tr.Close()
	if upstream != "" {
		if err := tr.SetUpstreamProxy(upstream); err != nil {
			log.Fatalf("[mcp-recorder] upstream egress proxy: %v", err)
		}
	}
	if err := tr.Start(); err != nil {
		log.Fatalf("[mcp-recorder] start: %v", err)
	}

	log.Printf("[mcp-recorder] task=%s proxy=%s ca=%s upstream=%s", taskID, tr.ProxyAddr(), tr.CACertPath(), upstream)

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	<-sig
	log.Printf("[mcp-recorder] task=%s stopping", taskID)
}
