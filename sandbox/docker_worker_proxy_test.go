package sandbox

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// TestWorkerProxyFollowsRecorder verifies the traffic-capture wiring: while no
// recorder exists the worker keeps the egress proxy, and once a recorder is up
// (MCP profiles are configured) the existing worker is recreated with HTTP(S)
// pointed at the recorder and its CA mounted, so the panel can ingest what the
// agent actually sent.
func TestWorkerProxyFollowsRecorder(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	recRoot := t.TempDir()
	b := NewDockerBackend(DockerConfig{
		WorkspaceRoot:    root,
		AuditRoot:        root,
		RecorderRoot:     recRoot,
		HostRecorderRoot: recRoot,
		RecorderImage:    "test-recorder:basewarden",
		WorkerImage:      "test-worker:basewarden",
		ProxyImage:       "test-egress:basewarden",
	})

	// ensureRecorder blocks until the CA exists; create it so no test sleeps.
	caPath := filepath.Join(recRoot, "6", "_ca", "mitmproxy-ca-cert.pem")
	if err := os.MkdirAll(filepath.Dir(caPath), 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(caPath, []byte("test-ca"), 0o644); err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	var workerEnvs [][]string
	var workerBinds [][]string
	var workerTmpfs []map[string]string
	var recorderEnvs [][]string
	labels := map[string]map[string]string{} // container ID -> labels
	ids := map[string]string{}               // container name -> ID
	seq := 0

	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/networks/artex-task-6":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"Internal": true,
				"Driver":   "bridge",
				"Options":  map[string]string{bridgeIPv4Mode: "isolated", bridgeIPv6Mode: "isolated", bridgeInhibitIPv4: "true"},
				"Labels":   map[string]string{LabelManagedBy: ManagedByRunner, LabelTask: "6"},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/networks/egress-net":
			_, _ = w.Write([]byte(`{}`))
		case r.Method == http.MethodGet && r.URL.Path == "/networks":
			_, _ = w.Write([]byte(`[{"Name":"egress-net","Driver":"bridge","IPAM":{"Config":[{"Subnet":"172.18.0.0/16"}]}}]`))
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/connect"):
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodPost && r.URL.Path == "/containers/create":
			name := r.URL.Query().Get("name")
			var spec struct {
				Env        []string          `json:"Env"`
				Labels     map[string]string `json:"Labels"`
				HostConfig struct {
					Binds []string          `json:"Binds"`
					Tmpfs map[string]string `json:"Tmpfs"`
				} `json:"HostConfig"`
			}
			_ = json.NewDecoder(r.Body).Decode(&spec)
			seq++
			id := fmt.Sprintf("c%d", seq)
			ids[name] = id
			if spec.Labels != nil {
				labels[id] = spec.Labels
			}
			if name == "artex-worker-6" {
				workerEnvs = append(workerEnvs, spec.Env)
				workerBinds = append(workerBinds, spec.HostConfig.Binds)
				workerTmpfs = append(workerTmpfs, spec.HostConfig.Tmpfs)
			}
			if name == "artex-mcp-recorder-6" {
				recorderEnvs = append(recorderEnvs, spec.Env)
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"Id": id})
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/start"):
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/containers/"):
			ref := strings.TrimPrefix(r.URL.Path, "/containers/")
			if id, ok := ids[ref]; ok {
				delete(labels, id)
				for n, v := range ids {
					if v == id {
						delete(ids, n)
					}
				}
			} else {
				delete(labels, ref)
			}
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/containers/") && strings.HasSuffix(r.URL.Path, "/json"):
			ref := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/containers/"), "/json")
			id := ref
			if mapped, ok := ids[ref]; ok {
				id = mapped
			}
			l, ok := labels[id]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"Config": map[string]any{"Labels": l}})
		case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/containers/") && strings.HasSuffix(r.URL.Path, "/exec"):
			_ = json.NewEncoder(w).Encode(map[string]string{"Id": "exec-1"})
		case r.Method == http.MethodPost && r.URL.Path == "/exec/exec-1/start":
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodGet && r.URL.Path == "/exec/exec-1/json":
			_, _ = w.Write([]byte(`{"ExitCode":0,"Running":false}`))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(fake.Close)

	tr := testDockerTransport(t, b)
	tr.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", fake.Listener.Addr().String())
	}
	t.Cleanup(tr.CloseIdleConnections)

	envVal := func(env []string, key string) string {
		for _, kv := range env {
			if v, ok := strings.CutPrefix(kv, key+"="); ok {
				return v
			}
		}
		return ""
	}

	// 1. No recorder yet: HTTP goes straight to the egress proxy.
	if _, err := b.Exec(ctx, "6", ExecRequest{Argv: []string{"true"}, TimeoutMS: 1000}); err != nil {
		t.Fatalf("Exec #1: %v", err)
	}
	// 2. MCP profiles configured: the recorder starts and the worker is
	//    recreated so HTTP(S) is recorded.
	b.cfg.MCPProfiles = map[string]MCPProfile{"nuclei-task": {Image: "test-mcp:basewarden"}}
	if _, err := b.Exec(ctx, "6", ExecRequest{Argv: []string{"true"}, TimeoutMS: 1000}); err != nil {
		t.Fatalf("Exec #2: %v", err)
	}
	// 3. Already in recorder mode: no further worker recreation.
	if _, err := b.Exec(ctx, "6", ExecRequest{Argv: []string{"true"}, TimeoutMS: 1000}); err != nil {
		t.Fatalf("Exec #3: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(workerEnvs) != 2 {
		t.Fatalf("worker created %d times, want 2 (egress, then recorder)", len(workerEnvs))
	}
	if got := envVal(workerEnvs[0], "HTTP_PROXY"); got != "http://artex-egress-6:3128" {
		t.Fatalf("first worker HTTP_PROXY = %q, want the egress proxy", got)
	}
	if got := envVal(workerEnvs[1], "HTTP_PROXY"); got != "http://artex-mcp-recorder-6:3128" {
		t.Fatalf("second worker HTTP_PROXY = %q, want the recorder", got)
	}
	if got := envVal(workerEnvs[1], "HTTPS_PROXY"); got != "http://artex-mcp-recorder-6:3128" {
		t.Fatalf("second worker HTTPS_PROXY = %q, want the recorder", got)
	}
	if got := envVal(workerEnvs[1], "ARTEX_RECORDER_CA"); got != WorkerCACertPath {
		t.Fatalf("second worker ARTEX_RECORDER_CA = %q, want %q", got, WorkerCACertPath)
	}
	// The bundle variables are set per exec by exec-wrap to a combined file;
	// setting them here would replace the system trust store for SOCKS/direct
	// traffic that presents real certificates.
	if got := envVal(workerEnvs[1], "SSL_CERT_FILE"); got != "" {
		t.Fatalf("second worker SSL_CERT_FILE = %q, want unset", got)
	}
	if got := envVal(workerEnvs[1], "CURL_CA_BUNDLE"); got != "" {
		t.Fatalf("second worker CURL_CA_BUNDLE = %q, want unset", got)
	}
	if got := envVal(workerEnvs[1], "ALL_PROXY"); got != "socks5h://artex-egress-6:1080" {
		t.Fatalf("second worker ALL_PROXY = %q, want the egress SOCKS listener", got)
	}
	if workerTmpfs[1]["/run/artex"] == "" {
		t.Fatalf("second worker has no /run/artex tmpfs for the combined CA bundle")
	}
	wantBind := caPath + ":" + WorkerCACertPath + ":ro"
	found := false
	for _, bnd := range workerBinds[1] {
		if bnd == wantBind {
			found = true
		}
	}
	if !found {
		t.Fatalf("second worker binds = %v, want one entry %q", workerBinds[1], wantBind)
	}
	var recorderLabel, caLabel string
	for id, l := range labels {
		if l[LabelComponent] == ComponentWorker && id == ids["artex-worker-6"] {
			recorderLabel = l[LabelWorkerProxy]
			caLabel = l[LabelWorkerCA]
		}
	}
	if recorderLabel != "recorder" {
		t.Fatalf("worker %s proxy label = %q, want recorder", ids["artex-worker-6"], recorderLabel)
	}
	if caLabel != WorkerCACombined {
		t.Fatalf("worker %s CA label = %q, want %q", ids["artex-worker-6"], caLabel, WorkerCACombined)
	}
	if len(recorderEnvs) != 1 {
		t.Fatalf("recorder created %d times, want 1", len(recorderEnvs))
	}
	if got := envVal(recorderEnvs[0], EnvOutboundHeadersFile); got != "/data/traffic/"+OutboundHeadersFileName {
		t.Fatalf("recorder header config env = %q", got)
	}
	if _, err := os.Stat(filepath.Join(recRoot, "6", OutboundHeadersFileName)); err != nil {
		t.Fatalf("recorder header config file missing: %v", err)
	}
}
