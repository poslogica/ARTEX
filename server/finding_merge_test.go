package server

import (
	"context"
	"strconv"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestMergeFindingEndpoint(t *testing.T) {
	g := newGateServer(t)
	task := g.newTask(t, db.TaskCreateOptions{})
	taskNum, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	es := g.m.pg.Exploration(task.ExpID)
	mk := func(name, cls, summary string) *db.RecordedFinding {
		t.Helper()
		rec, err := es.RecordFinding(context.Background(), db.RecordFindingInput{
			TaskID: taskNum, ExplorationID: task.ExpID, VulnClass: cls, Severity: "high",
			Name: name, Summary: summary, Worker: "test",
		})
		if err != nil {
			t.Fatal(err)
		}
		return rec
	}
	canon := mk("Canonical", "SQLi", "GET /api/search?q=1 is injectable")
	dup := mk("Duplicate", "SQL Injection", "GET /api/search?sort=asc is injectable")

	// Bad input: missing duplicate_of.
	if code, _ := g.do(t, "POST", "/api/exploration/findings/"+strconv.FormatInt(dup.FindingID, 10)+"/merge", `{}`); code != 400 {
		t.Fatalf("missing duplicate_of: code=%d, want 400", code)
	}
	// Unknown canonical finding.
	if code, _ := g.do(t, "POST", "/api/exploration/findings/"+strconv.FormatInt(dup.FindingID, 10)+"/merge", `{"duplicate_of":99999999}`); code != 404 {
		t.Fatalf("unknown canonical: code=%d, want 404", code)
	}
	// The merge itself.
	code, body := g.do(t, "POST", "/api/exploration/findings/"+strconv.FormatInt(dup.FindingID, 10)+"/merge",
		`{"duplicate_of":`+strconv.FormatInt(canon.FindingID, 10)+`}`)
	if code != 200 {
		t.Fatalf("merge: code=%d body=%v", code, body)
	}
	if body["status"] != "duplicate" {
		t.Fatalf("merge response = %v, want status duplicate", body)
	}
	var status string
	var dupOf int64
	if err := g.m.pg.QueryRow(`SELECT status, COALESCE(duplicate_of,0) FROM findings WHERE id=$1`, dup.FindingID).Scan(&status, &dupOf); err != nil {
		t.Fatal(err)
	}
	if status != "duplicate" || dupOf != canon.FindingID {
		t.Fatalf("duplicate row: status=%q duplicate_of=%d, want duplicate/%d", status, dupOf, canon.FindingID)
	}
	// Merging into a duplicate is rejected.
	if code, _ := g.do(t, "POST", "/api/exploration/findings/"+strconv.FormatInt(canon.FindingID, 10)+"/merge",
		`{"duplicate_of":`+strconv.FormatInt(dup.FindingID, 10)+`}`); code != 400 {
		t.Fatalf("merge into duplicate: code=%d, want 400", code)
	}
}
