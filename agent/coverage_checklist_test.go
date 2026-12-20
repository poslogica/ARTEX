package agent

import (
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// S6: the goal-mode planner gets a class checklist listing classes with no
// coverage entry; recording coverage removes the class from the untested list.
func TestGoalClassChecklistBlock(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTaskWithOptions("goal checklist block", "generic goal", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	ts := NewToolSet(d.Exploration(task.ExplorationID), "planner")
	ts.SetTaskID(task.ID)
	ts.SetAssetStore(d.Assets(), d.Companies())

	got := ts.goalClassChecklistBlock(false)
	if !strings.Contains(got, "Goal-mode class checklist") || !strings.Contains(got, "xss") || !strings.Contains(got, "nosql_injection") {
		t.Fatalf("goal checklist block = %q", got)
	}
	// Recording coverage for xss removes it from the untested list.
	if err := d.Assets().RecordCoverage(task.ID, db.CoverageEntry{Surface: "/search", RiskArea: "xss", Outcome: db.OutcomeNoIssueFound, Evidence: "fact:1"}); err != nil {
		t.Fatal(err)
	}
	got = ts.goalClassChecklistBlock(false)
	if strings.Contains(got, "Untested:") && strings.Contains(got, "xss,") {
		t.Fatalf("xss still listed untested after record_coverage: %q", got)
	}
	if !strings.Contains(got, "Covered so far:") || !strings.Contains(got, "xss") {
		t.Fatalf("xss should appear as covered: %q", got)
	}
	// Coverage-mode tasks use the frontier block, not this checklist.
	cov, err := d.CreateTaskWithOptions("coverage checklist block", "coverage", db.TaskCreateOptions{TaskMode: db.TaskModeCoverage, CoverageProfile: "web_api"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(cov.ID) })
	ts2 := NewToolSet(d.Exploration(cov.ExplorationID), "planner")
	ts2.SetTaskID(cov.ID)
	ts2.SetAssetStore(d.Assets(), d.Companies())
	if s := ts2.goalClassChecklistBlock(false); s != "" {
		t.Fatalf("coverage-mode should not get a goal checklist: %q", s)
	}
}
