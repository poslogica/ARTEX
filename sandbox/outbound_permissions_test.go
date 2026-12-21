package sandbox

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"github.com/Autumn-27/artex/outbound"
)

// chownOnlyRunner reports whether this test process can reproduce the base
// compose runner: root with CAP_CHOWN but without CAP_DAC_OVERRIDE. In that
// shape root cannot create files in a directory owned by uid 10001.
func chownOnlyRunner(t *testing.T) bool {
	t.Helper()
	if runtime.GOOS != "linux" || os.Geteuid() != 0 {
		return false
	}
	status, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(status), "\n") {
		if !strings.HasPrefix(line, "CapEff:") {
			continue
		}
		v, err := strconv.ParseUint(strings.TrimSpace(strings.TrimPrefix(line, "CapEff:")), 16, 64)
		if err != nil {
			return false
		}
		const (
			capChown       = 1 << 0
			capDacOverride = 1 << 1
		)
		return v&capChown != 0 && v&capDacOverride == 0
	}
	return false
}

func statOwner(t *testing.T, path string) (int, int) {
	t.Helper()
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		t.Fatalf("%s: no syscall.Stat_t", path)
	}
	return int(st.Uid), int(st.Gid)
}

// The runner in the base compose has CAP_CHOWN only (no CAP_DAC_OVERRIDE).
// Its task directory is owned by the worker uid, so the header snapshot writer
// must claim the directory while writing and restore worker ownership after.
func TestWriteOutboundHeadersDirUnderChownOnlyRunner(t *testing.T) {
	if !chownOnlyRunner(t) {
		t.Skip("needs Linux root with CAP_CHOWN and without CAP_DAC_OVERRIDE")
	}
	dir := filepath.Join(t.TempDir(), "audit")
	t.Cleanup(func() { _ = os.Chown(dir, os.Geteuid(), os.Getegid()) })
	if err := os.MkdirAll(dir, 0o775); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(dir, WorkerUID, WorkerGID); err != nil {
		t.Fatalf("chown test dir: %v", err)
	}

	cfg := outbound.Config{Enabled: true, Headers: []outbound.Header{{
		ID: "h1", Name: "X-Worker-Header", Value: "first", Enabled: true,
	}}}
	if err := writeOutboundHeadersDir(dir, 0o775, cfg); err != nil {
		t.Fatalf("write with worker-owned directory: %v", err)
	}
	if uid, gid := statOwner(t, dir); uid != WorkerUID || gid != WorkerGID {
		t.Fatalf("directory owner after write = %d:%d, want %d:%d", uid, gid, WorkerUID, WorkerGID)
	}
	file := filepath.Join(dir, OutboundHeadersFileName)
	if uid, gid := statOwner(t, file); uid != WorkerUID || gid != WorkerGID {
		t.Fatalf("header file owner = %d:%d, want %d:%d", uid, gid, WorkerUID, WorkerGID)
	}
	if fi, err := os.Stat(file); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("header file mode = %v (err=%v), want 0600", fi, err)
	}

	// A later Exec rewrites the already worker-owned directory/file.
	cfg.Headers[0].Value = "second"
	if err := writeOutboundHeadersDir(dir, 0o775, cfg); err != nil {
		t.Fatalf("rewrite with worker-owned directory: %v", err)
	}
	// Root without DAC_OVERRIDE cannot read the worker-only file directly;
	// temporarily borrow it via CAP_CHOWN to verify its contents, then restore it.
	if err := os.Chown(file, os.Geteuid(), os.Getegid()); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(file, WorkerUID, WorkerGID); err != nil {
		t.Fatal(err)
	}
	var got outbound.Config
	if err := json.Unmarshal(raw, &got); err != nil || len(got.Headers) != 1 || got.Headers[0].Value != "second" {
		t.Fatalf("header file after rewrite = %s (err=%v)", raw, err)
	}

	// A failed write must not leave the directory owned by the runner uid.
	bad := outbound.Config{Enabled: true, Headers: []outbound.Header{{Name: "Host", Value: "nope", Enabled: true}}}
	if err := writeOutboundHeadersDir(dir, 0o775, bad); err == nil {
		t.Fatal("invalid header config was accepted")
	}
	if uid, gid := statOwner(t, dir); uid != WorkerUID || gid != WorkerGID {
		t.Fatalf("directory owner after failed write = %d:%d, want %d:%d", uid, gid, WorkerUID, WorkerGID)
	}
}
