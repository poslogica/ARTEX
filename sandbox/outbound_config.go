package sandbox

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/Autumn-27/artex/outbound"
)

// OutboundHeadersFileName is the file the runner writes into the per-task
// egress proxy and recorder mounts. Both processes reload it per request.
const OutboundHeadersFileName = "outbound_headers.json"

// writeOutboundHeadersFile atomically publishes cfg in dir with owner-only
// permissions. The directory is owned by the worker uid because the proxies run
// as that uid and must be able to read it. The content includes credential-like
// header values, so it is never world-readable.
func writeOutboundHeadersFile(dir string, cfg outbound.Config) error {
	if err := outbound.Validate(cfg); err != nil {
		return fmt.Errorf("invalid outbound header config: %w", err)
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		return fmt.Errorf("encode outbound header config: %w", err)
	}
	name := filepath.Join(dir, OutboundHeadersFileName)
	if existing, err := os.ReadFile(name); err == nil && bytes.Equal(existing, raw) {
		return nil
	}
	f, err := os.CreateTemp(dir, ".outbound-headers-*.tmp")
	if err != nil {
		return fmt.Errorf("create outbound header config: %w", err)
	}
	tmp := f.Name()
	defer func() { _ = os.Remove(tmp) }()
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return fmt.Errorf("chmod outbound header config: %w", err)
	}
	if _, err := f.Write(raw); err != nil {
		_ = f.Close()
		return fmt.Errorf("write outbound header config: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close outbound header config: %w", err)
	}
	// Best effort, matching the existing directory ownership handling: a runner
	// running as the worker uid cannot chown but is already the right owner.
	_ = os.Chown(tmp, WorkerUID, WorkerGID)
	if err := os.Rename(tmp, name); err != nil {
		return fmt.Errorf("publish outbound header config: %w", err)
	}
	return nil
}
