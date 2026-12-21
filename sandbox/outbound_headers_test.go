package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/outbound"
)

func TestDockerExecPublishesOutboundHeadersForWorkerProxies(t *testing.T) {
	prev := outbound.Current()
	t.Cleanup(func() { outbound.Set(prev) })
	b, f := newFakeProxyDocker(t)

	first := outbound.Config{Enabled: true, Headers: []outbound.Header{{
		ID: "worker", Name: "X-Worker-Header", Value: "first-value", Enabled: true,
	}}}
	outbound.Set(first)
	if _, err := b.Exec(context.Background(), "n1", ExecRequest{Argv: []string{"true"}, TimeoutMS: 1000}); err != nil {
		t.Fatalf("Exec with headers: %v", err)
	}
	path := filepath.Join(b.cfg.AuditRoot, "n1", OutboundHeadersFileName)
	read := func() outbound.Config {
		t.Helper()
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var cfg outbound.Config
		if err := json.Unmarshal(raw, &cfg); err != nil {
			t.Fatal(err)
		}
		return cfg
	}
	if got := read(); !got.Enabled || len(got.Headers) != 1 || got.Headers[0].Value != "first-value" {
		t.Fatalf("published worker header config = %+v", got)
	}
	if got := f.envValue(EnvOutboundHeadersFile); got != "/audit/"+OutboundHeadersFileName {
		t.Fatalf("egress proxy header config env = %q", got)
	}
	if fi, err := os.Stat(path); err != nil {
		t.Fatal(err)
	} else if fi.Mode().Perm() != 0o600 {
		t.Fatalf("header config file mode = %o, want 600", fi.Mode().Perm())
	}

	// A later setting change rewrites the file for the next request without
	// replacing the proxy container.
	creates := f.creates
	second := outbound.Config{Enabled: true, Headers: []outbound.Header{{
		Name: "X-Worker-Header", Value: "second-value", Enabled: true,
	}}}
	outbound.Set(second)
	if _, err := b.Exec(context.Background(), "n1", ExecRequest{Argv: []string{"true"}, TimeoutMS: 1000}); err != nil {
		t.Fatalf("Exec after header change: %v", err)
	}
	if got := read(); got.Headers[0].Value != "second-value" {
		t.Fatalf("published header config was not updated: %+v", got)
	}
	if f.creates != creates {
		t.Fatalf("header change recreated the proxy (%d -> %d creates)", creates, f.creates)
	}
}

func TestRunnerExecAppliesOutboundHeaderSnapshot(t *testing.T) {
	prev := outbound.Current()
	t.Cleanup(func() { outbound.Set(prev) })
	fb := newFakeBackend()
	rs, err := NewRunnerServer("token", "test", fb)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(rs.Handler())
	defer srv.Close()
	client := NewClient(srv.URL, "token")
	cfg := outbound.Config{Enabled: true, Headers: []outbound.Header{{
		Name: "X-Runner-Header", Value: "from-panel", Enabled: true,
	}}}
	if _, err := client.Exec(context.Background(), "42", ExecRequest{
		Argv: []string{"true"}, TimeoutMS: 1000, OutboundHeaders: &cfg,
	}); err != nil {
		t.Fatal(err)
	}
	if got := outbound.Current(); !got.Enabled || len(got.Headers) != 1 || got.Headers[0].Name != "X-Runner-Header" {
		t.Fatalf("runner did not apply the request snapshot: %+v", got)
	}

	bad := outbound.Config{Enabled: true, Headers: []outbound.Header{{Name: "Host", Value: "no", Enabled: true}}}
	if _, err := client.Exec(context.Background(), "42", ExecRequest{
		Argv: []string{"true"}, TimeoutMS: 1000, OutboundHeaders: &bad,
	}); !errors.Is(err, ErrBadRequest) || !strings.Contains(err.Error(), "outbound headers") {
		t.Fatalf("invalid outbound snapshot error = %v, want ErrBadRequest mentioning outbound headers", err)
	}
}

// The worker's egress proxy and per-task recorder are separate processes. The
// request snapshot cannot reach them directly, so the runner writes it to the
// file their per-request reload reads.
func TestRunnerRequestHeaderSnapshotRoundTrips(t *testing.T) {
	cfg := outbound.Config{Enabled: true, Headers: []outbound.Header{{
		Name: "X-Exec", Value: "value", Enabled: true,
	}}}
	raw, err := json.Marshal(ExecRequest{Argv: []string{"true"}, OutboundHeaders: &cfg})
	if err != nil {
		t.Fatal(err)
	}
	var got ExecRequest
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if got.OutboundHeaders == nil || !got.OutboundHeaders.Enabled || got.OutboundHeaders.Headers[0].Value != "value" {
		t.Fatalf("ExecRequest JSON round trip lost outbound headers: %+v", got.OutboundHeaders)
	}
}

func TestKubeExecPublishesOutboundHeadersForWorkerProxy(t *testing.T) {
	prev := outbound.Current()
	t.Cleanup(func() { outbound.Set(prev) })
	outbound.Set(outbound.Config{Enabled: true, Headers: []outbound.Header{{Name: "X-Worker-Header", Value: "kube", Enabled: true}}})
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv)
	if _, err := b.Exec(context.Background(), "kh1", execReq("true")); err != nil {
		t.Fatalf("Kube Exec: %v", err)
	}
	raw, err := os.ReadFile(filepath.Join(b.cfg.AuditRoot, "kh1", OutboundHeadersFileName))
	if err != nil {
		t.Fatal(err)
	}
	var cfg outbound.Config
	if err := json.Unmarshal(raw, &cfg); err != nil || !cfg.Enabled || len(cfg.Headers) != 1 || cfg.Headers[0].Value != "kube" {
		t.Fatalf("Kube header config = %+v (err=%v)", cfg, err)
	}
	kt := b.getTask("kh1")
	if kt == nil || kt.proxyPod == "" {
		t.Fatalf("Kube task after exec = %+v", kt)
	}
	pod := f.obj("pods", kt.proxyPod)
	if pod == nil {
		t.Fatal("proxy pod is missing")
	}
	encoded, _ := json.Marshal(pod)
	var spec struct {
		Spec struct {
			Containers []struct {
				Name string `json:"name"`
				Env  []struct {
					Name  string `json:"name"`
					Value string `json:"value"`
				} `json:"env"`
			} `json:"containers"`
		} `json:"spec"`
	}
	if err := json.Unmarshal(encoded, &spec); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, c := range spec.Spec.Containers {
		for _, e := range c.Env {
			if e.Name == EnvOutboundHeadersFile {
				found = e.Value == "/audit/"+OutboundHeadersFileName
			}
		}
	}
	if !found {
		t.Fatalf("Kube proxy pod has no %s=/audit/%s env", EnvOutboundHeadersFile, OutboundHeadersFileName)
	}
}

type headerMCPBackend struct {
	*fakeBackend
	got MCPRequest
}

func (b *headerMCPBackend) MCP(_ context.Context, _ string, req MCPRequest) (MCPResponse, error) {
	b.got = req
	return MCPResponse{Tools: []MCPTool{{Name: "mcp__fixture__read", Schema: map[string]any{"type": "object"}}}}, nil
}

func TestRunnerMCPAppliesOutboundHeaderSnapshot(t *testing.T) {
	prev := outbound.Current()
	t.Cleanup(func() { outbound.Set(prev) })
	b := &headerMCPBackend{fakeBackend: newFakeBackend()}
	rs, err := NewRunnerServer("token", "test", b)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(rs.Handler())
	defer srv.Close()
	client := NewClient(srv.URL, "token")
	cfg := outbound.Config{Enabled: true, Headers: []outbound.Header{{Name: "X-MCP-Runner", Value: "mcp-value", Enabled: true}}}
	if _, err := client.MCP(context.Background(), "42", MCPRequest{Server: "fixture", Method: "list", TimeoutMS: 1000, OutboundHeaders: &cfg}); err != nil {
		t.Fatal(err)
	}
	if got := outbound.Current(); !got.Enabled || len(got.Headers) != 1 || got.Headers[0].Value != "mcp-value" {
		t.Fatalf("runner MCP handler did not apply the snapshot: %+v", got)
	}
	if b.got.OutboundHeaders == nil || b.got.OutboundHeaders.Headers[0].Value != "mcp-value" {
		t.Fatalf("MCP backend got no snapshot: %+v", b.got.OutboundHeaders)
	}
}
