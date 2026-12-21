package agent

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/Autumn-27/artex/outbound"
	"github.com/Autumn-27/artex/sandbox"
)

type captureRunner struct{ got []sandbox.ExecRequest }

func (r *captureRunner) Exec(_ context.Context, _ string, req sandbox.ExecRequest) (sandbox.ExecResponse, error) {
	r.got = append(r.got, req)
	return sandbox.ExecResponse{}, nil
}

// Each exec request carries the recording CA and the capture token while
// capture is on, and no capture state while it is off or without a token.
func TestExecInSandboxCarriesCaptureCA(t *testing.T) {
	caPath := filepath.Join(t.TempDir(), "ca.pem")
	const pem = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"
	if err := os.WriteFile(caPath, []byte(pem), 0o644); err != nil {
		t.Fatal(err)
	}
	captureOn, token := true, "capture-token"
	runner := &captureRunner{}
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired, Runner: runner, CaptureCACert: func() string {
		if captureOn {
			return caPath
		}
		return ""
	}, CaptureToken: func() string { return token }})
	t.Cleanup(func() { SetSandboxExecutor(nil) })
	ctx := WithSandboxRunInfo(context.Background(), SandboxRunInfo{TaskID: "cap-exec"})

	if _, err := ExecInSandbox(ctx, []string{"true"}, "", 1000, nil); err != nil {
		t.Fatal(err)
	}
	captureOn = false
	if _, err := ExecInSandbox(ctx, []string{"true"}, "", 1000, nil); err != nil {
		t.Fatal(err)
	}
	// Capture on without a token: the proxy could not open the chain, so no
	// capture state is sent and the runner keeps it unchained.
	captureOn, token = true, ""
	if _, err := ExecInSandbox(ctx, []string{"true"}, "", 1000, nil); err != nil {
		t.Fatal(err)
	}
	if len(runner.got) != 3 {
		t.Fatalf("%d exec requests", len(runner.got))
	}
	if c := runner.got[0].Capture; c == nil || c.CACertPEM != pem || c.Token != "capture-token" {
		t.Fatalf("capture on: Capture = %+v, want the CA and the token", c)
	}
	if c := runner.got[1].Capture; c != nil {
		t.Fatalf("capture off: Capture = %+v, want none", c)
	}
	if c := runner.got[2].Capture; c != nil {
		t.Fatalf("no capture token: Capture = %+v, want none", c)
	}
}

// Worker-container requests are served by separate proxy processes. The panel
// passes the current header snapshot in every ExecRequest so the runner can
// publish it for those proxies; the pointer is present even when disabled so a
// switch-off clears the runner's previous snapshot.
func TestExecInSandboxCarriesOutboundHeaders(t *testing.T) {
	prev := outbound.Current()
	t.Cleanup(func() { outbound.Set(prev) })
	runner := &captureRunner{}
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired, Runner: runner})
	t.Cleanup(func() { SetSandboxExecutor(nil) })
	ctx := WithSandboxRunInfo(context.Background(), SandboxRunInfo{TaskID: "header-exec"})

	outbound.Set(outbound.Config{Enabled: true, Headers: []outbound.Header{{Name: "X-Worker-Header", Value: "v1", Enabled: true}}})
	if _, err := ExecInSandbox(ctx, []string{"true"}, "", 1000, nil); err != nil {
		t.Fatal(err)
	}
	first := runner.got[len(runner.got)-1].OutboundHeaders
	if first == nil || !first.Enabled || len(first.Headers) != 1 || first.Headers[0].Value != "v1" {
		t.Fatalf("first ExecRequest outbound headers = %+v", first)
	}

	outbound.Set(outbound.Config{})
	if _, err := ExecInSandbox(ctx, []string{"true"}, "", 1000, nil); err != nil {
		t.Fatal(err)
	}
	second := runner.got[len(runner.got)-1].OutboundHeaders
	if second == nil || second.Enabled || len(second.Headers) != 0 {
		t.Fatalf("cleared ExecRequest outbound headers = %+v, want a non-nil disabled snapshot", second)
	}
}
