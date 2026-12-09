package ghidra

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The sidecar runs in its own compose project (ai-reverse-engineering/sidecar)
// on the shared external network `ghidra-mcp`. This overlay only joins ARTEX to
// that network and points the panel and the task runner at it; the sidecar's
// own hardening (read-only rootfs, tmpfs, resource limits, no host port) is
// asserted where that compose file lives.
func TestComposeOverlayJoinsExternalGhidraNetwork(t *testing.T) {
	root := filepath.Join("..")
	baseFile := filepath.Join(root, "docker-compose.yml")
	overlayFile := filepath.Join(root, "docker-compose.ghidra.yml")

	raw, err := os.ReadFile(overlayFile)
	if err != nil {
		t.Fatalf("read overlay: %v", err)
	}
	text := string(raw)
	for _, needle := range []string{
		"ghidra-mcp:",
		"external: true",
		"ARTEX_GHIDRA_URL",
		"ARTEX_GHIDRA_NET",
		"ARTEX_GHIDRA_MCP_URL",
	} {
		if !strings.Contains(text, needle) {
			t.Errorf("docker-compose.ghidra.yml missing %q", needle)
		}
	}
	// The overlay must not (re)define the sidecar: its project owns the image,
	// hardening and network membership.
	for _, forbidden := range []string{"ghidra-internal:", "read_only:", "image: basewarden-ghidra-rest"} {
		if strings.Contains(text, forbidden) {
			t.Errorf("docker-compose.ghidra.yml must not declare the sidecar itself, found %q", forbidden)
		}
	}

	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("docker CLI not available; static overlay assertions passed")
	}
	cmd := exec.Command("docker", "compose", "-f", baseFile, "-f", overlayFile, "config", "--format", "json")
	cmd.Env = append(os.Environ(), "POSTGRES_PASSWORD=test", "ARTEX_RUNNER_TOKEN=testtoken")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("docker compose config failed: %v\n%s", err, out)
	}
	var cfg struct {
		Networks map[string]struct {
			External bool `json:"external"`
			Internal bool `json:"internal"`
		} `json:"networks"`
		Services map[string]struct {
			Networks    map[string]any `json:"networks"`
			Environment map[string]any `json:"environment"`
		} `json:"services"`
	}
	if err := json.Unmarshal(out, &cfg); err != nil {
		t.Fatalf("parse compose json: %v\n%s", err, out)
	}

	net, ok := cfg.Networks["ghidra-mcp"]
	if !ok {
		t.Fatalf("expected networks.ghidra-mcp, got %+v", cfg.Networks)
	}
	if !net.External {
		t.Fatalf("networks.ghidra-mcp must be external: true (shared with the sidecar project)")
	}
	if net.Internal {
		t.Fatalf("networks.ghidra-mcp must not be internal: isolation is the sidecar project's job")
	}
	if _, ok := cfg.Services["ghidra"]; ok {
		t.Fatalf("the overlay must not define a ghidra service; the sidecar runs in its own project")
	}

	artex, ok := cfg.Services["artex"]
	if !ok {
		t.Fatalf("missing artex service")
	}
	if _, ok := artex.Networks["default"]; !ok {
		t.Fatalf("artex must keep its default network, got %+v", artex.Networks)
	}
	if _, ok := artex.Networks["ghidra-mcp"]; !ok {
		t.Fatalf("artex must attach to ghidra-mcp, got %+v", artex.Networks)
	}
	if got := fmt.Sprint(artex.Environment["ARTEX_GHIDRA_URL"]); got != "http://ghidra:9090" {
		t.Fatalf("artex ARTEX_GHIDRA_URL = %q", got)
	}

	runner, ok := cfg.Services["artex-runner"]
	if !ok {
		t.Fatalf("missing artex-runner service")
	}
	if got := fmt.Sprint(runner.Environment["ARTEX_GHIDRA_URL"]); got != "http://ghidra:9090" {
		t.Fatalf("artex-runner ARTEX_GHIDRA_URL = %q", got)
	}
	if got := fmt.Sprint(runner.Environment["ARTEX_GHIDRA_NET"]); got != "ghidra-mcp" {
		t.Fatalf("artex-runner ARTEX_GHIDRA_NET = %q", got)
	}
}
