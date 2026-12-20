package db

import (
	"testing"
)

func TestTaskOutcomeVerificationCounters(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	tk, err := d.CreateTask("outcome verification", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(tk.ID)
	es := d.Exploration(tk.ExplorationID)
	mk := func(summary, cls, sev string) *RecordedFinding {
		t.Helper()
		rec, err := es.RecordFinding(t.Context(), RecordFindingInput{TaskID: tk.ID, ExplorationID: tk.ExplorationID, VulnClass: cls, Severity: sev, Summary: summary})
		if err != nil {
			t.Fatal(err)
		}
		return rec
	}
	verified := mk("v", "SQLi", "high")
	_ = mk("unv", "XSS", "medium")
	blocked := mk("blocked", "XXE", "low")
	dup := mk("dup", "SQLi", "high")
	if err := d.SetFindingVerification(verified.FindingID, VerificationVerified, 3, "ok"); err != nil {
		t.Fatal(err)
	}
	if err := d.SetFindingVerification(blocked.FindingID, VerificationBlocked, 0, "blocked"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.SetFindingStatus(dup.FindingID, FindingDuplicate); err != nil {
		t.Fatal(err)
	}
	o, err := d.TaskOutcome(t.Context(), tk.ID)
	if err != nil {
		t.Fatal(err)
	}
	v := o.Verification
	if v.Verified != 1 || v.Unverified != 1 || v.Blocked != 1 || v.NotAssessed != 0 {
		t.Fatalf("verification counters = %+v, want verified1 unverified1 blocked1 (duplicate excluded)", v)
	}
	if v.PoeLevels["3"] != 1 || v.PoeLevels["1"] != 0 || v.PoeLevels["0"] != 2 {
		t.Fatalf("poe levels = %v, want 3:1, 0:2", v.PoeLevels)
	}
}

func TestUnverifiedFindingsOrderAndExclusion(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	tk, err := d.CreateTask("unverified priority", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(tk.ID)
	es := d.Exploration(tk.ExplorationID)
	mk := func(summary, cls, sev string) *RecordedFinding {
		t.Helper()
		rec, err := es.RecordFinding(t.Context(), RecordFindingInput{TaskID: tk.ID, ExplorationID: tk.ExplorationID, VulnClass: cls, Severity: sev, Summary: summary})
		if err != nil {
			t.Fatal(err)
		}
		return rec
	}
	low := mk("low", "XSS", "low")
	high := mk("high", "SQLi", "high")
	crit := mk("crit", "IDOR", "critical")
	med := mk("med", "XXE", "medium")
	verified := mk("verified", "SSRF", "high")
	if err := d.SetFindingVerification(verified.FindingID, VerificationVerified, 3, "ok"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.SetFindingStatus(low.FindingID, FindingFalsePositive); err != nil {
		t.Fatal(err)
	}
	items, total, err := es.UnverifiedFindings(10)
	if err != nil {
		t.Fatal(err)
	}
	if total != 3 || len(items) != 3 {
		t.Fatalf("unverified total=%d len=%d, want 3 (verified + false_positive excluded): %+v", total, len(items), items)
	}
	if items[0].Severity != "critical" || items[1].Severity != "high" || items[2].Severity != "medium" {
		t.Fatalf("order = %s,%s,%s, want critical,high,medium", items[0].Severity, items[1].Severity, items[2].Severity)
	}
	if items[0].FindingID != crit.FindingID || items[1].FindingID != high.FindingID || items[2].FindingID != med.FindingID {
		t.Fatalf("ids out of order: %+v", items)
	}
	if items[1].NodeID == 0 || items[1].Name == "" && items[1].VulnClass == "" {
		t.Fatalf("item missing identity: %+v", items[1])
	}
	// limit applies after the total count.
	items2, total2, err := es.UnverifiedFindings(1)
	if err != nil || total2 != 3 || len(items2) != 1 || items2[0].Severity != "critical" {
		t.Fatalf("limit=1: total=%d items=%+v err=%v", total2, items2, err)
	}
}
