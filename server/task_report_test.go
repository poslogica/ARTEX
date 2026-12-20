package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// S5: materialiseTaskReport stores the deliverable snapshot; the snapshot
// endpoint serves it (404 before), and the task outcome reports report_generated.
func TestMaterialiseTaskReportAndSnapshotEndpoint(t *testing.T) {
	g := newGateServer(t)
	task := g.newTask(t, db.TaskCreateOptions{})
	taskNum, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	es := g.m.pg.Exploration(task.ExpID)
	if _, err := es.RecordFinding(context.Background(), db.RecordFindingInput{
		TaskID: taskNum, ExplorationID: task.ExpID, VulnClass: "SQLi", Severity: "high",
		Name: "SQL injection on search", Summary: "GET /rest/products/search?q=1 injectable", Worker: "test",
	}); err != nil {
		t.Fatal(err)
	}

	get := func(path string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("Authorization", "Bearer "+g.token)
		rec := httptest.NewRecorder()
		g.s.Handler().ServeHTTP(rec, req)
		return rec
	}
	snapshotPath := "/api/tasks/" + task.ID + "/report"

	if rec := get(snapshotPath); rec.Code != 404 {
		t.Fatalf("snapshot before materialisation: %d, want 404 (%s)", rec.Code, rec.Body.String())
	}

	// Materialise synchronously and check the stored snapshot.
	g.s.materialiseTaskReport(task.ID)
	rep, err := g.m.pg.GetTaskReport(context.Background(), taskNum)
	if err != nil || rep == nil || len(rep.Markdown) == 0 {
		t.Fatalf("GetTaskReport after materialise: %v, %v", rep, err)
	}
	if !strings.Contains(rep.Markdown, "SQL") {
		t.Fatalf("snapshot markdown lacks the finding: %s", rep.Markdown[:min(len(rep.Markdown), 200)])
	}
	if rep.Trigger != "completion" {
		t.Fatalf("snapshot trigger = %q, want completion", rep.Trigger)
	}

	rec := get(snapshotPath)
	if rec.Code != 200 || rec.Body.String() != rep.Markdown {
		t.Fatalf("snapshot endpoint: %d, body len %d (want %d)", rec.Code, rec.Body.Len(), len(rep.Markdown))
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/markdown") {
		t.Fatalf("snapshot content-type = %q", ct)
	}
	if rec.Header().Get("X-Report-Generated-At") == "" {
		t.Fatal("snapshot response lacks X-Report-Generated-At")
	}

	// The outcome card reports the generated snapshot.
	rec = get("/api/tasks/" + task.ID + "/outcome")
	if rec.Code != 200 {
		t.Fatalf("outcome: %d %s", rec.Code, rec.Body.String())
	}
	var outcome map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &outcome); err != nil {
		t.Fatal(err)
	}
	if outcome["report_generated"] != true {
		t.Fatalf("outcome report_generated = %v, want true", outcome["report_generated"])
	}
	if chars, _ := outcome["report_chars"].(float64); int(chars) != len(rep.Markdown) {
		t.Fatalf("outcome report_chars = %v, want %d", outcome["report_chars"], len(rep.Markdown))
	}
}
