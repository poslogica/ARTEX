//go:build unix

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestBuildCombinedCAAppendsSystemRoots(t *testing.T) {
	dir := t.TempDir()
	system := filepath.Join(dir, "system.pem")
	ca := filepath.Join(dir, "recorder.pem")
	if err := os.WriteFile(system, []byte("SYSTEM ROOT\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ca, []byte("RECORDER CA\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "run", "ca-bundle.pem")

	got, err := buildCombinedCA(ca, out, []string{filepath.Join(dir, "missing.pem"), system})
	if err != nil {
		t.Fatalf("buildCombinedCA: %v", err)
	}
	if got != out {
		t.Fatalf("path = %q, want %q", got, out)
	}
	body, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != "SYSTEM ROOT\nRECORDER CA\n" {
		t.Fatalf("bundle = %q, want system roots followed by the recorder CA", body)
	}
	info, err := os.Stat(out)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o644 {
		t.Fatalf("mode = %v, want 0644", info.Mode().Perm())
	}
}

func TestBuildCombinedCAReusesFreshBundle(t *testing.T) {
	dir := t.TempDir()
	system := filepath.Join(dir, "system.pem")
	ca := filepath.Join(dir, "recorder.pem")
	for _, p := range []string{system, ca} {
		if err := os.WriteFile(p, []byte("x\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	out := filepath.Join(dir, "ca-bundle.pem")
	if _, err := buildCombinedCA(ca, out, []string{system}); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(out)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(20 * time.Millisecond)
	if _, err := buildCombinedCA(ca, out, []string{system}); err != nil {
		t.Fatal(err)
	}
	after, err := os.Stat(out)
	if err != nil {
		t.Fatal(err)
	}
	if !after.ModTime().Equal(before.ModTime()) {
		t.Fatalf("bundle rewritten although both inputs are older (cache miss)")
	}
}

func TestBuildCombinedCAWithoutSystemBundle(t *testing.T) {
	dir := t.TempDir()
	ca := filepath.Join(dir, "recorder.pem")
	if err := os.WriteFile(ca, []byte("x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := buildCombinedCA(ca, filepath.Join(dir, "out.pem"), []string{filepath.Join(dir, "nope.pem")}); err == nil {
		t.Fatal("expected an error when no system bundle is readable")
	}
}

func TestOverrideEnvReplacesOnlyTheCAVariables(t *testing.T) {
	env := []string{"PATH=/bin", "SSL_CERT_FILE=/etc/artex/ca.pem", "CURL_CA_BUNDLE=/old", "HOME=/home/exec"}
	got := overrideEnv(env, map[string]string{
		"SSL_CERT_FILE":       "/run/artex/ca-bundle.pem",
		"CURL_CA_BUNDLE":      "/run/artex/ca-bundle.pem",
		"REQUESTS_CA_BUNDLE":  "/run/artex/ca-bundle.pem",
		"NODE_EXTRA_CA_CERTS": "/etc/artex/ca.pem",
	})
	joined := strings.Join(got, "\n")
	if strings.Contains(joined, "SSL_CERT_FILE=/etc/artex/ca.pem") || strings.Contains(joined, "CURL_CA_BUNDLE=/old") {
		t.Fatalf("old CA variables survived: %v", got)
	}
	for _, want := range []string{"SSL_CERT_FILE=/run/artex/ca-bundle.pem", "CURL_CA_BUNDLE=/run/artex/ca-bundle.pem", "PATH=/bin", "HOME=/home/exec"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing %q in %v", want, got)
		}
	}
}

func TestProcScanNeedsReadableStatus(t *testing.T) {
	dir := t.TempDir()
	if _, err := findProcessesByUID(filepath.Join(dir, "missing"), 10001, 42); err == nil {
		t.Fatal("missing process table accepted")
	}
	pid := filepath.Join(dir, "123")
	if err := os.Mkdir(pid, 0700); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, status string
		count        int
		wantErr      bool
	}{
		{name: "owned", status: "State: S (sleeping)\nUid: 10001 10001 10001 10001\n", count: 1},
		{name: "zombie", status: "State: Z (zombie)\nUid: 10001 10001 10001 10001\n"},
		{name: "missing uid", status: "State: R (running)\n", wantErr: true},
		{name: "malformed uid", status: "State: R (running)\nUid: ? 1 1 1\n", wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.WriteFile(filepath.Join(pid, "status"), []byte(tc.status), 0600); err != nil {
				t.Fatal(err)
			}
			pids, err := findProcessesByUID(dir, 10001, 42)
			if (err != nil) != tc.wantErr || len(pids) != tc.count {
				t.Fatalf("pids=%v, err=%v", pids, err)
			}
		})
	}
}
