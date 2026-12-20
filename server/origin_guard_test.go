package server

import (
	"context"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/origin"
)

// TestOriginConstraintText pins the code-owned prompt text: it names the
// declared origins and says other ports of the same host are out of scope.
func TestOriginConstraintText(t *testing.T) {
	origins := origin.ParseDeclared("Report for http://192.168.5.242:3000")
	text := originConstraintText(origins)
	if !strings.HasPrefix(text, originConstraintMarker) {
		t.Fatalf("text missing marker: %q", text)
	}
	for _, want := range []string{"http://192.168.5.242:3000", "Other ports on the same host", "OUT OF SCOPE", "never auto-approved"} {
		if !strings.Contains(text, want) {
			t.Errorf("text %q missing %q", text, want)
		}
	}
}

// TestCreateTaskSeedsDeclaredOriginConstraint: creating a task whose goal names
// an origin adds the code-owned constraint once (idempotent), and the task's
// target scope carries the declared origins for the target gate's origin lock.
func TestCreateTaskSeedsDeclaredOriginConstraint(t *testing.T) {
	g := newGateServer(t)
	goal := "Provide a penetration test report for http://127.0.0.1:3000 with proof-of-concept evidence for every finding."
	code, body := g.do(t, "POST", "/api/tasks", `{"description":"origin guard test","goal":"`+goal+`"}`)
	id, _ := body["id"].(string)
	if code != 201 || id == "" {
		t.Fatalf("create: %d %v", code, body)
	}
	g.cleanupTask(t, id)
	task, ok := g.m.Task(id)
	if !ok {
		t.Fatal("task not found")
	}

	// The target gate's scope carries the parsed origins.
	origins := task.targetScope(0).DeclaredOrigins
	if len(origins) != 1 || origins[0].Host != "127.0.0.1" || origins[0].Port != 3000 || origins[0].Scheme != "http" {
		t.Fatalf("DeclaredOrigins = %+v, want http://127.0.0.1:3000", origins)
	}

	rows, err := task.Store.ListConstraints()
	if err != nil {
		t.Fatal(err)
	}
	var found *db.Constraint
	for i := range rows {
		if strings.HasPrefix(strings.TrimSpace(rows[i].Text), originConstraintMarker) {
			found = &rows[i]
		}
	}
	if found == nil {
		t.Fatalf("no declared-origin constraint in %d constraints", len(rows))
	}
	if found.Kind != "deny" || found.Origin != "system" || !strings.Contains(found.Text, "http://127.0.0.1:3000") {
		t.Fatalf("origin constraint = %+v, want kind=deny origin=system naming the origin", found)
	}

	// Seeding again refreshes the same row: no duplicate.
	g.s.seedOriginConstraint(task)
	rows2, err := task.Store.ListConstraints()
	if err != nil {
		t.Fatal(err)
	}
	if len(rows2) != len(rows) {
		t.Fatalf("constraints after reseed = %d rows, want %d", len(rows2), len(rows))
	}
}

// A goal with a target but no http(s) URL declares no origin: no constraint is
// added and the origin lock stays inert.
func TestCreateTaskWithoutOriginAddsNoConstraint(t *testing.T) {
	g := newGateServer(t)
	goal := "Probe the host 127.0.0.1 for unauthenticated data exposure and record one evidence-backed finding."
	code, body := g.do(t, "POST", "/api/tasks", `{"description":"no origin test","goal":"`+goal+`"}`)
	id, _ := body["id"].(string)
	if code != 201 || id == "" {
		t.Fatalf("create: %d %v", code, body)
	}
	g.cleanupTask(t, id)
	task, _ := g.m.Task(id)
	if got := task.targetScope(0).DeclaredOrigins; len(got) != 0 {
		t.Fatalf("DeclaredOrigins = %+v, want none", got)
	}
	rows, _ := task.Store.ListConstraints()
	for _, c := range rows {
		if strings.HasPrefix(strings.TrimSpace(c.Text), originConstraintMarker) {
			t.Fatalf("unexpected origin constraint: %+v", c)
		}
	}
}

// TestTaskOutcomeOriginDriftWarning: a target request for another port of a
// declared host shows up in the task outcome as scope drift; the declared
// origin port itself does not.
func TestTaskOutcomeOriginDriftWarning(t *testing.T) {
	g := newGateServer(t)
	goal := "Provide a penetration test report for http://127.0.0.1:3000 with proof-of-concept evidence for every finding."
	code, body := g.do(t, "POST", "/api/tasks", `{"description":"origin drift outcome","goal":"`+goal+`"}`)
	id, _ := body["id"].(string)
	if code != 201 || id == "" {
		t.Fatalf("create: %d %v", code, body)
	}
	g.cleanupTask(t, id)
	taskNum, _ := strconv.ParseInt(id, 10, 64)
	ref := db.TargetScopeRef{TaskID: taskNum}
	for _, port := range []int{3000, 8787} {
		host := "127.0.0.1"
		_, created, err := g.m.pg.FindOrCreateTargetRequest(db.TargetRequest{
			Scope: ref, Host: host, Port: port, ToolName: "Bash", Reason: "test",
			Audit: &db.InterceptAudit{Targets: []db.InterceptTarget{{Host: host, Port: port, Kind: "ip", Outcome: "requested"}}},
		})
		if err != nil || !created {
			t.Fatalf("insert target request %s:%d: created=%v err=%v", host, port, created, err)
		}
	}
	outcome, err := g.m.PG().TaskOutcome(context.Background(), taskNum)
	if err != nil {
		t.Fatal(err)
	}
	if outcome.OriginDrift == nil {
		t.Fatal("OriginDrift is nil, want the out-of-origin warning")
	}
	if len(outcome.OriginDrift.OutOfOrigin) != 1 || outcome.OriginDrift.OutOfOrigin[0].Target != "127.0.0.1:8787" {
		t.Fatalf("OutOfOrigin = %+v, want only 127.0.0.1:8787", outcome.OriginDrift.OutOfOrigin)
	}
	if len(outcome.Warnings) == 0 || !strings.Contains(outcome.Warnings[0], "scope drift") {
		t.Fatalf("Warnings = %v, want a scope drift warning", outcome.Warnings)
	}
}

// TestTaskSandboxRunInfoCarriesDeclaredOrigins: the per-task sandbox metadata
// (which feeds the egress proxy's port-aware policy) carries the origins the
// task goal declares, including through the refresh closure.
func TestTaskSandboxRunInfoCarriesDeclaredOrigins(t *testing.T) {
	g := newGateServer(t)
	goal := "Provide a penetration test report for http://127.0.0.1:3000 with proof-of-concept evidence for every finding."
	code, body := g.do(t, "POST", "/api/tasks", `{"description":"origin in run info","goal":"`+goal+`"}`)
	id, _ := body["id"].(string)
	if code != 201 || id == "" {
		t.Fatalf("create: %d %v", code, body)
	}
	g.cleanupTask(t, id)
	info, err := taskSandboxRunInfoChecked(g.m.pg, t.TempDir(), id)
	if err != nil {
		t.Fatalf("taskSandboxRunInfoChecked: %v", err)
	}
	if len(info.ScopeOrigins) != 1 || info.ScopeOrigins[0].Host != "127.0.0.1" || info.ScopeOrigins[0].Port != 3000 {
		t.Fatalf("ScopeOrigins = %+v, want http://127.0.0.1:3000", info.ScopeOrigins)
	}
	// The refresh closure reads the same origins from the task's goal.
	ri, err := taskSandboxRunInfoChecked(g.m.pg, t.TempDir(), id)
	if err != nil {
		t.Fatal(err)
	}
	if len(ri.ScopeOrigins) != 1 || ri.ScopeOrigins[0].Port != 3000 {
		t.Fatalf("refreshed ScopeOrigins = %+v", ri.ScopeOrigins)
	}
}
