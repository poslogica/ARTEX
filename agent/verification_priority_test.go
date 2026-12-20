package agent

import (
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// S7: the planner's verification-priority block lists not-yet-verified findings
// highest severity first, drops them when verified, and says not to present
// unverified claims as proven at wrap-up.
func TestVerificationPriorityBlock(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTaskWithOptions("verification priority", "goal", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	es := d.Exploration(task.ExplorationID)
	mk := func(summary, cls, sev string) *db.RecordedFinding {
		t.Helper()
		rec, err := es.RecordFinding(t.Context(), db.RecordFindingInput{TaskID: task.ID, ExplorationID: task.ExplorationID, VulnClass: cls, Severity: sev, Summary: summary})
		if err != nil {
			t.Fatal(err)
		}
		return rec
	}
	low := mk("low one", "XSS", "low")
	high := mk("high one", "SQLi", "high")
	ts := NewToolSet(es, "planner")
	ts.SetTaskID(task.ID)
	env := newDataEnvelope()
	got := ts.verificationPriorityBlock(false, env)
	if !strings.Contains(got, "Verification priority") || !strings.Contains(got, "2 finding(s) not verified") {
		t.Fatalf("block = %q", got)
	}
	hi, li := strings.Index(got, "high | SQLi"), strings.Index(got, "low | XSS")
	if hi < 0 || li < 0 || hi > li {
		t.Fatalf("high-severity finding should come first: hi=%d li=%d block=%q", hi, li, got)
	}
	// Verify the high one: it drops out.
	if err := d.SetFindingVerification(high.FindingID, db.VerificationVerified, 3, "ok"); err != nil {
		t.Fatal(err)
	}
	got = ts.verificationPriorityBlock(true, env)
	if !strings.Contains(got, "1 finding(s) not verified") || strings.Contains(got, "high | SQLi") {
		t.Fatalf("after verifying high: %q", got)
	}
	if !strings.Contains(got, "Wrap-up: do not present unverified findings as proven") {
		t.Fatalf("wrap-up wording missing: %q", got)
	}
	// All verified -> empty block.
	if err := d.SetFindingVerification(low.FindingID, db.VerificationVerified, 3, "ok"); err != nil {
		t.Fatal(err)
	}
	if s := ts.verificationPriorityBlock(false, env); s != "" {
		t.Fatalf("all verified should yield empty block, got %q", s)
	}
}
