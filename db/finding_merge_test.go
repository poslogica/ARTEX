package db

import (
	"errors"
	"strings"
	"testing"
)

func TestMergeFinding(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	tk, err := d.CreateTask("finding merge", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		d.DeleteTaskCascade(tk.ID, false, true)
		_, _ = d.Exec(`DELETE FROM traffic_evidence_snapshots WHERE id IN ('merge-s1','merge-s2')`)
	})
	es := d.Exploration(tk.ExplorationID)
	mk := func(name, cls, summary string) *RecordedFinding {
		t.Helper()
		rec, err := es.RecordFinding(t.Context(), RecordFindingInput{TaskID: tk.ID, VulnClass: cls, Severity: "high", Name: name, Summary: summary, Worker: "test"})
		if err != nil {
			t.Fatal(err)
		}
		return rec
	}
	canon := mk("Canonical finding", "SQLi", "GET /api/search?q=1 is injectable")
	dup := mk("Duplicate finding", "SQL Injection", "GET /api/search?sort=asc is injectable")

	// Reports on both sides.
	if _, err := d.Exec(`UPDATE findings SET report=$1 WHERE id=$2`, "CANON REPORT BODY", canon.FindingID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE findings SET report=$1 WHERE id=$2`, "DUP REPORT BODY", dup.FindingID); err != nil {
		t.Fatal(err)
	}
	// Two snapshots: s1 is already bound by the canonical (conflict -> dropped),
	// s2 only by the duplicate (must move to the canonical).
	for _, id := range []string{"merge-s1", "merge-s2"} {
		if _, err := d.Exec(`INSERT INTO traffic_evidence_snapshots(id,source_traffic_id,captured_at,url,method,status,req_head,resp_head,req_hash,resp_hash,req_len,resp_len)
VALUES($1,'src-1',1,'http://t/api/search','GET',200,'req','resp','rh','rsh',0,0)`, id); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := d.Exec(`INSERT INTO finding_traffic_bindings(finding_id,snapshot_id,position) VALUES($1,'merge-s1',0)`, canon.FindingID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO finding_traffic_bindings(finding_id,snapshot_id,position) VALUES($1,'merge-s1',0)`, dup.FindingID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO finding_traffic_bindings(finding_id,snapshot_id,position) VALUES($1,'merge-s2',1)`, dup.FindingID); err != nil {
		t.Fatal(err)
	}

	res, err := d.MergeFinding(dup.FindingID, canon.FindingID)
	if err != nil {
		t.Fatalf("MergeFinding: %v", err)
	}
	if res.Status != FindingDuplicate || !res.ReportMerged || res.BindingsMoved != 1 {
		t.Fatalf("merge result = %+v, want status duplicate, report merged, 1 binding moved", res)
	}

	var status, report string
	var dupOf *int64
	if err := d.QueryRow(`SELECT status, COALESCE(report,''), duplicate_of FROM findings WHERE id=$1`, dup.FindingID).Scan(&status, &report, &dupOf); err != nil {
		t.Fatal(err)
	}
	if status != FindingDuplicate || dupOf == nil || *dupOf != canon.FindingID {
		t.Fatalf("duplicate row: status=%q duplicate_of=%v, want duplicate / %d", status, dupOf, canon.FindingID)
	}
	if report != "" {
		t.Fatalf("duplicate report should be cleared after merge, got %q", report)
	}
	var canonReport string
	if err := d.QueryRow(`SELECT report FROM findings WHERE id=$1`, canon.FindingID).Scan(&canonReport); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(canonReport, "CANON REPORT BODY") || !strings.Contains(canonReport, "DUP REPORT BODY") || !strings.Contains(canonReport, "Merged duplicate finding") {
		t.Fatalf("canonical report did not absorb the duplicate report: %q", canonReport)
	}
	var nCanon, nDup int
	_ = d.QueryRow(`SELECT count(*) FROM finding_traffic_bindings WHERE finding_id=$1`, canon.FindingID).Scan(&nCanon)
	_ = d.QueryRow(`SELECT count(*) FROM finding_traffic_bindings WHERE finding_id=$1`, dup.FindingID).Scan(&nDup)
	if nCanon != 2 || nDup != 0 {
		t.Fatalf("bindings after merge: canonical=%d duplicate=%d, want 2 and 0", nCanon, nDup)
	}

	// Invalid merges.
	if _, err := d.MergeFinding(dup.FindingID, dup.FindingID); !errors.Is(err, ErrFindingMergeInvalid) {
		t.Fatalf("self merge err = %v, want ErrFindingMergeInvalid", err)
	}
	if _, err := d.MergeFinding(canon.FindingID, dup.FindingID); !errors.Is(err, ErrFindingMergeInvalid) {
		t.Fatalf("merge into a duplicate err = %v, want ErrFindingMergeInvalid", err)
	}
	if _, err := d.MergeFinding(99999999, canon.FindingID); !errors.Is(err, ErrFindingNotFound) {
		t.Fatalf("missing duplicate err = %v, want ErrFindingNotFound", err)
	}
	// Re-merging the same duplicate is harmless: nothing left to move.
	res2, err := d.MergeFinding(dup.FindingID, canon.FindingID)
	if err != nil || res2.BindingsMoved != 0 || res2.ReportMerged {
		t.Fatalf("repeat merge = %+v err=%v, want no-op", res2, err)
	}
}
