package sandbox

import (
	"context"
	"testing"
)

// The runner sets the task identity on every command it runs in a worker: the
// agent's skills use it to map /workspace paths to the sidecars' shared mount.
// A caller-supplied value never wins (ARTEX_* is filtered before it gets here,
// and this is the second guard).
func TestWithTaskEnvSetsTheTaskID(t *testing.T) {
	got := withTaskEnv(map[string]string{EnvTaskID: "999", "FOO": "bar"}, "26")
	if got[EnvTaskID] != "26" || got["FOO"] != "bar" {
		t.Fatalf("withTaskEnv = %v, want the task id 26 and FOO=bar", got)
	}
	if _, ok := withTaskEnv(nil, "7")[EnvTaskID]; !ok {
		t.Fatal("withTaskEnv(nil) lost the task id")
	}
}

func TestDockerExecCarriesTaskID(t *testing.T) {
	b, f := newFakeProxyDocker(t)
	if _, err := b.Exec(context.Background(), "n1", ExecRequest{
		Argv:      []string{"true"},
		TimeoutMS: 1000,
		Env:       map[string]string{EnvTaskID: "999", "FOO": "bar"},
	}); err != nil {
		t.Fatalf("Exec: %v", err)
	}
	if got := f.execEnvValue(EnvTaskID); got != "n1" {
		t.Errorf("exec %s = %q, want the request's task n1", EnvTaskID, got)
	}
	if got := f.execEnvValue("FOO"); got != "bar" {
		t.Errorf("exec FOO = %q, want bar", got)
	}
}
