package agent

import (
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// S5: the planner's report-readiness line reports verified/unverified finding
// counts and whether a report snapshot exists; empty with no findings.
func TestReportReadinessBlock(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTaskWithOptions("report readiness", "planner block", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.DeleteFindingsByTask(task.ID)
		_ = d.DeleteTask(task.ID)
	})
	ts := NewToolSet(d.Exploration(task.ExplorationID), "planner")
	ts.SetTaskID(task.ID)
	if got := ts.reportReadinessBlock(false); got != "" {
		t.Fatalf("no findings should yield an empty block, got %q", got)
	}
	es := d.Exploration(task.ExplorationID)
	a, err := es.RecordFinding(t.Context(), db.RecordFindingInput{TaskID: task.ID, ExplorationID: task.ExplorationID, VulnClass: "SQLi", Severity: "high", Summary: "a"})
	if err != nil {
		t.Fatal(err)
	}
	got := ts.reportReadinessBlock(false)
	if !strings.Contains(got, "[Report readiness]") || !strings.Contains(got, "verified=0, unverified=1") || !strings.Contains(got, "generated=false") {
		t.Fatalf("readiness block = %q", got)
	}
	if err := d.SetFindingVerification(a.FindingID, db.VerificationVerified, 3, "ok"); err != nil {
		t.Fatal(err)
	}
	if err := d.SaveTaskReport(t.Context(), task.ID, "md", "test"); err != nil {
		t.Fatal(err)
	}
	got = ts.reportReadinessBlock(true)
	if !strings.Contains(got, "verified=1, unverified=0") || !strings.Contains(got, "generated=true") || !strings.Contains(got, "At wrap-up") {
		t.Fatalf("wrap-up readiness block = %q", got)
	}
}
