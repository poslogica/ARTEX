package server

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// newSpawnTaskParityServer is the fixture these tests share: a real server + manager
// (the tool creates a task, so there is no lighter fixture).
func newSpawnTaskParityServer(t *testing.T) (*Server, context.Context) {
	t.Helper()
	skipWithoutDSN(t)
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	if m.pg == nil {
		db.SkipNoPG(t)
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := New(ctx, m, "", m.dir, m.dir)
	t.Cleanup(func() { stopTestServer(t, s, cancel) })
	return s, ctx
}

// callSpawnTask invokes the tool with the given args and returns the flattened result.
func callSpawnTask(t *testing.T, s *Server, ctx context.Context, args map[string]any) string {
	t.Helper()
	raw, err := json.Marshal(args)
	if err != nil {
		t.Fatal(err)
	}
	res, callErr := s.toolSpawnTask().Call(ctx, raw, nil)
	if callErr != nil {
		t.Fatalf("spawn_task call error: %v", callErr)
	}
	return res.Flatten()
}

// spawnedTaskID converts "task created: <id>" into the id.
func spawnedTaskID(t *testing.T, out string) string {
	t.Helper()
	id := strings.TrimSpace(strings.TrimPrefix(out, "task created:"))
	if id == "" || id == out {
		t.Fatalf("unexpected spawn_task output: %q", out)
	}
	return id
}

func TestSpawnTaskSchemaExposesName(t *testing.T) {
	s, _ := newSpawnTaskParityServer(t)
	schema := s.toolSpawnTask().InputSchema()
	props, _ := schema["properties"].(map[string]any)
	if _, ok := props["name"]; !ok {
		t.Fatalf("spawn_task schema missing name property: %+v", props)
	}
	goalProps, _ := props["goal"].(map[string]any)
	desc, _ := goalProps["description"].(string)
	if !strings.Contains(desc, "gate") {
		t.Fatalf("goal param does not mention the gate: %q", desc)
	}
}

// TestSpawnTaskAppliesTheCreateGate pins the parity fix: an agent-spawned task used to
// be the one creation path that could hand the goal decomposer a goal naming no
// target, which is the failure the gate exists for. Both refusals must carry the
// gate's own text, because the caller rewrites the goal from it.
func TestSpawnTaskAppliesTheCreateGate(t *testing.T) {
	s, ctx := newSpawnTaskParityServer(t)
	for _, tc := range []struct {
		name string
		goal string
		want string
	}{
		{"too short", "audit the site", "too short"},
		{"no target", strings.Repeat("thoroughly review everything and report anything interesting you find during this engagement. ", 2), "names no target"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := callSpawnTask(t, s, ctx, map[string]any{"description": "gate case", "goal": tc.goal})
			if !strings.Contains(out, tc.want) {
				t.Fatalf("want a gate refusal containing %q, got %q", tc.want, out)
			}
			// The gate text and the corrective sentence must read as two sentences,
			// not as one run-on ("... analysis tasks Rewrite the goal ...").
			if !strings.Contains(out, ". Rewrite the goal and call spawn_task again.") {
				t.Fatalf("refusal does not read as two sentences: %q", out)
			}
			if strings.Contains(out, "task created") {
				t.Fatalf("a rejected goal still produced a task: %q", out)
			}
		})
	}
}

// TestSpawnTaskTargetlessAndName covers the accepting side: the [targetless] opt-out
// passes the gate, an explicit name is stored, and a task created without one gets a
// name derived from the description (before this, agent-spawned tasks were nameless in
// the task list, the findings grouped by task and the archive snapshot).
func TestSpawnTaskTargetlessAndName(t *testing.T) {
	s, ctx := newSpawnTaskParityServer(t)
	const marked = "[targetless] summarise the supplied engagement notes into a prioritised hypothesis list and stop."

	out := callSpawnTask(t, s, ctx, map[string]any{
		"name": "Notes triage", "description": "notes triage", "goal": marked,
	})
	id := spawnedTaskID(t, out)
	t.Cleanup(func() { _, _ = s.m.DeleteTask(id, DeleteTaskOptions{}) })
	task, ok := s.m.Task(id)
	if !ok {
		t.Fatalf("spawned task %q not found", id)
	}
	if got := task.lifecycleSnapshot().Name; got != "Notes triage" {
		t.Fatalf("task name = %q, want %q", got, "Notes triage")
	}

	out = callSpawnTask(t, s, ctx, map[string]any{
		"description": "Quick review of the staging notes", "goal": marked,
	})
	id = spawnedTaskID(t, out)
	t.Cleanup(func() { _, _ = s.m.DeleteTask(id, DeleteTaskOptions{}) })
	task, ok = s.m.Task(id)
	if !ok {
		t.Fatalf("spawned task %q not found", id)
	}
	if got, want := task.lifecycleSnapshot().Name, "Quick review of the staging notes"; got != want {
		t.Fatalf("derived task name = %q, want %q", got, want)
	}
}

func TestAutoTaskName(t *testing.T) {
	long := strings.Repeat("word ", 40)
	cases := []struct {
		in    string
		check func(string) bool
		why   string
	}{
		{"  spaced   out  title ", func(s string) bool { return s == "spaced out title" }, "collapse whitespace"},
		{"", func(s string) bool { return s == "" }, "empty stays empty"},
		{long, func(s string) bool {
			return len([]rune(s)) <= maxAutoTaskNameRunes+1 && strings.HasSuffix(s, "…") && !strings.Contains(s, "  ")
		}, "long descriptions truncate at a word boundary with an ellipsis"},
	}
	for _, tc := range cases {
		if got := autoTaskName(tc.in); !tc.check(got) {
			t.Fatalf("%s: autoTaskName(%q) = %q", tc.why, tc.in, got)
		}
	}
}
