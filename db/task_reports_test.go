package db

import (
	"strings"
	"testing"
)

func TestTaskReportSnapshotDB(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	tk, err := d.CreateTask("report snapshot", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(tk.ID)
	ctx := t.Context()

	gen, chars, _, err := d.TaskReportMeta(ctx, tk.ID)
	if err != nil || gen || chars != 0 {
		t.Fatalf("initial meta: generated=%v chars=%d err=%v, want none", gen, chars, err)
	}
	if rep, err := d.GetTaskReport(ctx, tk.ID); err != nil || rep != nil {
		t.Fatalf("initial GetTaskReport = %v, %v; want nil", rep, err)
	}

	if err := d.SaveTaskReport(ctx, tk.ID, "# Penetration Test Report\n\nbody", "completion"); err != nil {
		t.Fatal(err)
	}
	rep, err := d.GetTaskReport(ctx, tk.ID)
	if err != nil || rep == nil {
		t.Fatalf("GetTaskReport after save: %v, %v", rep, err)
	}
	if !strings.Contains(rep.Markdown, "# Penetration Test Report") || rep.Trigger != "completion" || rep.Chars != len(rep.Markdown) || rep.GeneratedAt.IsZero() {
		t.Fatalf("snapshot = %+v", rep)
	}
	gen, chars, at, err := d.TaskReportMeta(ctx, tk.ID)
	if err != nil || !gen || chars != len(rep.Markdown) || at.IsZero() {
		t.Fatalf("meta after save: gen=%v chars=%d err=%v", gen, chars, err)
	}

	// Re-materialising replaces the snapshot.
	if err := d.SaveTaskReport(ctx, tk.ID, "second", "manual"); err != nil {
		t.Fatal(err)
	}
	if rep, _ := d.GetTaskReport(ctx, tk.ID); rep == nil || rep.Markdown != "second" || rep.Trigger != "manual" {
		t.Fatalf("snapshot after overwrite = %+v", rep)
	}
	// Missing task -> no report, no error.
	if rep, err := d.GetTaskReport(ctx, 99999999); err != nil || rep != nil {
		t.Fatalf("missing task report = %v, %v", rep, err)
	}
}

func TestFindingVerificationCountsAndReportFlag(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	tk, err := d.CreateTask("readiness counts", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(tk.ID)
	es := d.Exploration(tk.ExplorationID)

	if total, verified, unverified, err := es.FindingVerificationCounts(); err != nil || total != 0 || verified != 0 || unverified != 0 {
		t.Fatalf("empty counts = %d/%d/%d err=%v", total, verified, unverified, err)
	}
	if gen, err := es.TaskReportGenerated(); err != nil || gen {
		t.Fatalf("TaskReportGenerated initial = %v, %v", gen, err)
	}
	a, err := es.RecordFinding(t.Context(), RecordFindingInput{TaskID: tk.ID, ExplorationID: tk.ExplorationID, VulnClass: "SQLi", Severity: "high", Summary: "a"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := es.RecordFinding(t.Context(), RecordFindingInput{TaskID: tk.ID, ExplorationID: tk.ExplorationID, VulnClass: "XSS", Severity: "high", Summary: "b"}); err != nil {
		t.Fatal(err)
	}
	if total, verified, unverified, err := es.FindingVerificationCounts(); err != nil || total != 2 || verified != 0 || unverified != 2 {
		t.Fatalf("counts before verify = %d/%d/%d err=%v", total, verified, unverified, err)
	}
	if err := d.SetFindingVerification(a.FindingID, VerificationVerified, 3, "ok"); err != nil {
		t.Fatal(err)
	}
	if total, verified, unverified, err := es.FindingVerificationCounts(); err != nil || total != 2 || verified != 1 || unverified != 1 {
		t.Fatalf("counts after verify = %d/%d/%d err=%v", total, verified, unverified, err)
	}
	if err := d.SaveTaskReport(t.Context(), tk.ID, "md", "test"); err != nil {
		t.Fatal(err)
	}
	if gen, err := es.TaskReportGenerated(); err != nil || !gen {
		t.Fatalf("TaskReportGenerated after save = %v, %v", gen, err)
	}
}
