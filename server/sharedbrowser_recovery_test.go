package server

import (
	"context"
	"encoding/json"
	"io"
	"strings"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

// browserMCPInitTimeout must recognise the playwright-mcp initializeServer
// timeout that a wedged shared-browser CDP session produces, and nothing else.
func TestBrowserMCPInitTimeout(t *testing.T) {
	cases := []struct {
		name string
		text string
		want bool
	}{
		{"initializeServer timeout (observed #60)", "### Error TimeoutError: async initializeServer: Timeout 30000ms exceeded", true},
		{"initializeServer timed out", "async initializeServer: timed out after 30s", true},
		{"selector timeout is not a CDP wedge", "Timeout 30000ms exceeded waiting for locator('#submit')", false},
		{"navigation error is a real answer", "### Error Error: page.goto: net::ERR_CONNECTION_REFUSED", false},
		{"empty", "", false},
	}
	for _, c := range cases {
		if got := browserMCPInitTimeout(actool.Errorf(c.text), nil); got != c.want {
			t.Errorf("%s: got %v want %v", c.name, got, c.want)
		}
	}
	// A plain error return (non-Result) carrying the signature must also match.
	if got := browserMCPInitTimeout(actool.Text(""), context.DeadlineExceeded); got {
		t.Errorf("context.DeadlineExceeded must not be mistaken for an initializeServer timeout")
	}
}

// newRecoveryTestConn builds an inert pipe-backed cdpConn (no real Chromium)
// for recovery state tests. Cleanup closes every pipe end.
func newRecoveryTestConn(t *testing.T) *cdpConn {
	t.Helper()
	c2pR, c2pW := io.Pipe()
	p2cR, p2cW := io.Pipe()
	conn := newPipeCDP(p2cW, c2pR, nil)
	t.Cleanup(func() {
		conn.Close()
		_ = c2pW.Close()
		_ = p2cR.Close()
		_ = c2pR.Close()
		_ = p2cW.Close()
	})
	return conn
}

// recoverStuckBrowser restarts once per recovery sequence, keeps the CDP proxy
// (and its already-minted per-run endpoint tokens) alive, and uses the same
// profile scope for the relaunch.
func TestRecoverStuckBrowserKeepsProxyAndGuardsSeq(t *testing.T) {
	ctx := context.Background()
	b := newSharedBrowser(ctx, sharedBrowserConfig{})
	b.conn = newRecoveryTestConn(t)
	b.profileScope = "task-9"
	b.proxy = "http://127.0.0.1:8788"
	b.caSPKI = "spki-fixture"

	_, _, err := b.IssueMCPEndpoint("holder-1")
	if err != nil {
		t.Fatalf("IssueMCPEndpoint: %v", err)
	}
	prx := b.cdpProxy
	if prx == nil {
		t.Fatal("expected a cdpProxy")
	}
	var token string
	for k := range prx.tokens {
		token = k
	}
	if token == "" {
		t.Fatal("expected an issued endpoint token")
	}

	relaunches := 0
	b.relaunch = func(_ context.Context, scope, proxy, ca string) error {
		relaunches++
		if scope != "task-9" || proxy != "http://127.0.0.1:8788" || ca != "spki-fixture" {
			t.Errorf("relaunch args: scope=%q proxy=%q ca=%q", scope, proxy, ca)
		}
		return nil
	}

	seq := b.recoverySeq()
	restarted, err := b.recoverStuckBrowser(ctx, seq, "test")
	if err != nil || !restarted {
		t.Fatalf("recoverStuckBrowser: restarted=%v err=%v", restarted, err)
	}
	if relaunches != 1 || b.recoverySeq() != seq+1 {
		t.Fatalf("relaunch=%d seq=%d (want 1 / %d)", relaunches, b.recoverySeq(), seq+1)
	}
	if b.cdpProxy != prx {
		t.Fatal("cdpProxy must survive the browser restart: existing endpoint tokens stay valid")
	}
	if _, ok := prx.tokens[token]; !ok {
		t.Fatal("per-run endpoint token was dropped by the recovery")
	}

	// A concurrent caller that snapshotted the old sequence must not trigger a
	// second restart once another caller already did.
	b.conn = newRecoveryTestConn(t)
	restarted, err = b.recoverStuckBrowser(ctx, seq, "stale caller")
	if err != nil || restarted {
		t.Fatalf("stale caller: restarted=%v err=%v (want false,nil)", restarted, err)
	}
	if relaunches != 1 {
		t.Fatalf("stale caller caused another relaunch: %d", relaunches)
	}

	// A fresh sequence snapshot may recover again.
	restarted, err = b.recoverStuckBrowser(ctx, b.recoverySeq(), "second")
	if err != nil || !restarted || relaunches != 2 {
		t.Fatalf("second recovery: restarted=%v err=%v relaunches=%d", restarted, err, relaunches)
	}
}

// The wrapped browser tool restarts the shared browser and retries once on an
// initializeServer timeout; ordinary tool errors are returned untouched.
func TestSharedBrowserToolRecoversFromInitTimeoutOnce(t *testing.T) {
	calls := 0
	inner := actool.Build(actool.Spec{
		Name: "mcp__browser__browser_navigate",
		Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
			calls++
			if calls == 1 {
				return actool.Errorf("### Error TimeoutError: async initializeServer: Timeout 30000ms exceeded"), nil
			}
			return actool.Text("### Page\n- Page URL: http://app.example.com/"), nil
		},
	})
	b := newSharedBrowser(context.Background(), sharedBrowserConfig{})
	b.conn = newRecoveryTestConn(t)
	relaunches := 0
	b.relaunch = func(context.Context, string, string, string) error {
		relaunches++
		return nil
	}
	tool := &sharedBrowserTool{CoreTool: inner, b: b, holder: "t9/i1", label: "work#1"}

	res, err := tool.Call(context.Background(), json.RawMessage(`{}`), &actool.ToolContext{})
	if err != nil {
		t.Fatalf("Call: %v", err)
	}
	if res.IsError || !strings.Contains(res.Flatten(), "Page URL") {
		t.Fatalf("expected the retried call to succeed, got isError=%v text=%q", res.IsError, res.Flatten())
	}
	if calls != 2 || relaunches != 1 || b.recoverySeq() != 1 {
		t.Fatalf("calls=%d relaunches=%d seq=%d (want 2/1/1)", calls, relaunches, b.recoverySeq())
	}
}

func TestSharedBrowserToolNoRecoveryOnPageError(t *testing.T) {
	calls := 0
	inner := actool.Build(actool.Spec{
		Name: "mcp__browser__browser_navigate",
		Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
			calls++
			return actool.Errorf("### Error Error: page.goto: net::ERR_CONNECTION_REFUSED"), nil
		},
	})
	b := newSharedBrowser(context.Background(), sharedBrowserConfig{})
	b.conn = newRecoveryTestConn(t)
	relaunches := 0
	b.relaunch = func(context.Context, string, string, string) error {
		relaunches++
		return nil
	}
	tool := &sharedBrowserTool{CoreTool: inner, b: b, holder: "t9/i1", label: "work#1"}

	res, err := tool.Call(context.Background(), json.RawMessage(`{}`), &actool.ToolContext{})
	if err != nil {
		t.Fatalf("Call: %v", err)
	}
	if !res.IsError || calls != 1 || relaunches != 0 || b.recoverySeq() != 0 {
		t.Fatalf("non-timeout error must be returned untouched: isError=%v calls=%d relaunches=%d seq=%d",
			res.IsError, calls, relaunches, b.recoverySeq())
	}
}
