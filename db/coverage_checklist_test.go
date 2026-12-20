package db

import "testing"

func TestWebAPIProfileExpandedAndAliases(t *testing.T) {
	classes, ok := CoverageProfileClasses("web_api")
	if !ok {
		t.Fatal("web_api profile missing")
	}
	have := map[string]bool{}
	for _, c := range classes {
		have[c] = true
	}
	for _, want := range []string{"xss", "xxe", "ssti", "nosql_injection", "insecure_deserialization", "file_upload", "vulnerable_components"} {
		if !have[want] {
			t.Errorf("web_api profile missing %q (have %v)", want, classes)
		}
	}
	// New profile classes must canonicalize to themselves (the alias test also
	// enforces this for every built-in profile class).
	for _, c := range []string{"nosql_injection", "insecure_deserialization", "file_upload", "vulnerable_components"} {
		if got := CanonicalCoverageRiskAreas(c); len(got) != 1 || got[0] != c {
			t.Errorf("CanonicalCoverageRiskAreas(%q) = %v, want [%s]", c, got, c)
		}
	}
	// S6 alias additions: readable labels fold to the new canonical classes.
	cases := map[string]string{
		"NoSQL Injection":                "nosql_injection",
		"Insecure Deserialization":       "insecure_deserialization",
		"Unrestricted File Upload":       "file_upload",
		"Vulnerable Components":          "vulnerable_components",
		"Server-Side Template Injection": "ssti",
		"XML External Entity":            "xxe",
	}
	for raw, want := range cases {
		if got := CanonicalCoverageRiskAreas(raw); len(got) != 1 || got[0] != want {
			t.Errorf("CanonicalCoverageRiskAreas(%q) = %v, want [%s]", raw, got, want)
		}
	}
}

func TestGoalClassChecklist(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	tk, err := d.CreateTask("goal class checklist", "generic goal, no vulnclass", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(tk.ID)
	as := d.Assets()
	items, err := as.GoalClassChecklist(tk.ID)
	if err != nil || len(items) == 0 {
		t.Fatalf("checklist: %v, err %v", items, err)
	}
	find := func(cls string) (GoalClassChecklistItem, bool) {
		for _, it := range items {
			if it.Class == cls {
				return it, true
			}
		}
		return GoalClassChecklistItem{}, false
	}
	if it, ok := find("xss"); !ok || it.Tested || it.Findings != 0 {
		t.Fatalf("xss before any test = %+v (ok=%v), want untested/no findings", it, ok)
	}

	// A coverage entry marks the class tested; a finding backs its class.
	if err := as.RecordCoverage(tk.ID, CoverageEntry{Surface: "/search", RiskArea: "xss", Outcome: OutcomeNoIssueFound, Evidence: "fact:1"}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exploration(tk.ExplorationID).RecordFinding(t.Context(), RecordFindingInput{
		TaskID: tk.ID, ExplorationID: tk.ExplorationID, VulnClass: "SQL Injection", Severity: "high", Summary: "search injectable",
	}); err != nil {
		t.Fatal(err)
	}
	items, err = as.GoalClassChecklist(tk.ID)
	if err != nil {
		t.Fatal(err)
	}
	if it, _ := find("xss"); !it.Tested {
		t.Fatalf("xss after record_coverage = %+v, want tested", it)
	}
	if it, ok := find("injection"); !ok || it.Findings == 0 {
		t.Fatalf("injection after SQL injection finding = %+v (ok=%v), want findings>0", it, ok)
	}
	if it, _ := find("ssti"); it.Tested || it.Findings != 0 {
		t.Fatalf("ssti should still be untested: %+v", it)
	}

	// Coverage-mode tasks have the frontier instead: no goal checklist.
	cov, err := d.CreateTaskWithOptions("coverage checklist", "coverage task", TaskCreateOptions{TaskMode: TaskModeCoverage, CoverageProfile: "web_api"})
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(cov.ID)
	if got, err := as.GoalClassChecklist(cov.ID); err != nil || len(got) != 0 {
		t.Fatalf("coverage-mode checklist = %v err=%v, want none", got, err)
	}
}
