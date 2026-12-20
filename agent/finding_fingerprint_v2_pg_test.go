package agent

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// A report that omitted asset_ids gets the task's primary scoped asset, so its
// fingerprint/family keys are computable (run 13: early reports had asset_ids:[]).
func TestReportFindingDefaultsAssetIDsFromTask(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTaskWithOptions("asset default", "fixture", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.DeleteFindingsByTask(task.ID)
		_ = d.DeleteTask(task.ID)
	})
	var aid int64
	if err := d.QueryRow(`INSERT INTO assets(type, ip, task_ids) VALUES ('ip','10.99.5.5', ARRAY[$1::bigint]) RETURNING id`, task.ID).Scan(&aid); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM assets WHERE id=$1`, aid) })

	ts := NewToolSet(d.Exploration(task.ExplorationID), "worker-1")
	ts.SetTaskID(task.ID)
	ts.SetTriageClient(nil)
	res := callGuardTool(t, ts.addFinding(), `{"vulnclass":"SQLi","severity":"high","name":"Search SQLi","summary":"GET /api/search?q=1 is injectable"}`)
	if res.IsError || !strings.Contains(res.Flatten(), "finding recorded") {
		t.Fatalf("report without asset_ids failed: %s", res.Flatten())
	}
	var raw []byte
	if err := d.QueryRow(`SELECT asset_ids FROM findings WHERE task_id=$1`, task.ID).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var ids []int64
	if err := json.Unmarshal(raw, &ids); err != nil {
		t.Fatal(err)
	}
	if len(ids) != 1 || ids[0] != aid {
		t.Fatalf("asset_ids = %v, want [%d] (task's primary asset)", ids, aid)
	}
}

// Run 13 pair 253/260 pattern: a template path "/api/Users/{id}" in the summary
// vs a concrete "GET /api/Users/1" in the evidence now matches via path templating.
func TestReportFindingPathTemplateDedupe(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTaskWithOptions("path template dedupe", "fixture", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.DeleteFindingsByTask(task.ID)
		_ = d.DeleteTask(task.ID)
	})
	var aid int64
	if err := d.QueryRow(`INSERT INTO assets(type, ip, task_ids) VALUES ('ip','10.99.5.6', ARRAY[$1::bigint]) RETURNING id`, task.ID).Scan(&aid); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM assets WHERE id=$1`, aid) })

	ts := NewToolSet(d.Exploration(task.ExplorationID), "worker-1")
	ts.SetTaskID(task.ID)
	ts.SetTriageClient(nil)

	first := `{"vulnclass":"CWE-639: Insecure Direct Object Reference","severity":"high","name":"IDOR on /api/Users/{id} - Unauthorized Access to All User Profiles","summary":"Any authenticated user can enumerate all user profiles by iterating numeric IDs at /api/Users/{id}, exposing email addresses, roles, deluxe tokens, and last login IPs of all users including administrators."}`
	if res := callGuardTool(t, ts.addFinding(), first); res.IsError {
		t.Fatalf("first report failed: %s", res.Flatten())
	}
	second := `{"vulnclass":"CWE-639: Insecure Direct Object Reference","severity":"high","name":"IDOR on /api/Users/{id} - Unauthorized Access to All User Profiles","summary":"Any authenticated user can enumerate all user profiles by iterating numeric IDs at /api/Users/{id}, exposing email addresses, roles, deluxe tokens, and last login IPs of all users including administrators.","evidence":"1. test@test.com (id=27) can GET /api/Users/1 (admin@juice-sh.op): HTTP 200 returns full profile."}`
	res := callGuardTool(t, ts.addFinding(), second)
	if text := res.Flatten(); res.IsError || !strings.Contains(text, "duplicate_not_registered") {
		t.Fatalf("numeric-vs-template path duplicate should be suppressed, got: %s", text)
	}
}
