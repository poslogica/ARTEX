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
