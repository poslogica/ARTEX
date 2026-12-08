package agent

import (
	"testing"

	"github.com/Autumn-27/artex/db"
)

func scanEvidence(target string) string {
	return "run_id 20261207T224627Z-583203   targets: " + target + "\n" +
		"[INFO    ] default-nginx-page  " + target + "\n" +
		"[INFO    ] nginx-version  " + target + "\n" +
		"[INFO    ] tech-detect  " + target + "\n"
}

func TestFindingScanKeyGroupsOneRunTargetAndTemplateSet(t *testing.T) {
	a := db.RecordFindingInput{Name: "Web Server Technology Detection", VulnClass: "information disclosure", Evidence: scanEvidence("http://nuclei-test/")}
	b := db.RecordFindingInput{Name: "Nuclei scan findings - technology detection", VulnClass: "technology detection", Evidence: scanEvidence("http://nuclei-test/")}
	ka, kb := FindingScanKey(a), FindingScanKey(b)
	if ka == "" || kb == "" {
		t.Fatalf("expected scan keys, got %q / %q", ka, kb)
	}
	if ka != kb {
		t.Fatalf("same run/target/template set should match: %q vs %q", ka, kb)
	}
}

func TestFindingScanKeySeparatesTargetAndTemplateSet(t *testing.T) {
	base := db.RecordFindingInput{Name: "x", VulnClass: "x", Evidence: scanEvidence("http://nuclei-test/")}
	otherTarget := db.RecordFindingInput{Name: "x", VulnClass: "x", Evidence: scanEvidence("http://other/")}
	if FindingScanKey(base) == "" || FindingScanKey(otherTarget) == "" {
		t.Fatal("expected keys")
	}
	if FindingScanKey(base) == FindingScanKey(otherTarget) {
		t.Fatal("different target must not dedupe")
	}
	otherTemplate := db.RecordFindingInput{Name: "x", VulnClass: "x", Evidence: "run_id 20261207T224627Z-583203\n[INFO] tech-detect http://nuclei-test/\n"}
	if FindingScanKey(base) == FindingScanKey(otherTemplate) {
		t.Fatal("different template set must not dedupe")
	}
}

func TestFindingScanKeyRequiresTemplateEvidence(t *testing.T) {
	in := db.RecordFindingInput{Name: "x", VulnClass: "x", Evidence: "run_id 20261207T224627Z-583203 targets: http://nuclei-test/"}
	if FindingScanKey(in) != "" {
		t.Fatal("a run without template evidence must not get a scan-group key")
	}
}

func TestFindingActivityReasonRejectsMetaRecords(t *testing.T) {
	for _, tc := range []struct{ name, class, summary string }{
		{"Nuclei scan task completion verification", "info", "Nuclei scan task completed"},
		{"Scan execution verification via trace evidence", "info", "verified via worker trace"},
		{"Evidence retrieval verification", "informational", "run verification"},
	} {
		if findingActivityReason(tc.name, tc.class, tc.summary, "info") == "" {
			t.Errorf("expected activity rejection for %q", tc.name)
		}
	}
	if findingActivityReason("Reflected XSS in search parameter", "xss", "payload reflected in response", "high") != "" {
		t.Fatal("a real vulnerability must not be rejected")
	}
	if findingActivityReason("Web Server Technology Detection", "information disclosure", "nginx version disclosed", "info") != "" {
		t.Fatal("an observation must not be rejected by the activity guard")
	}
}

func scanEvidenceRun(run, target string) string {
	return "run_id " + run + "   targets: " + target + "\n" +
		"[INFO    ] default-nginx-page  " + target + "\n" +
		"[INFO    ] nginx-version  " + target + "\n" +
		"[INFO    ] tech-detect  " + target + "\n" +
		"[INFO    ] waf-detect  " + target + "\n"
}

func TestFindingScanGroupKeyIgnoresRunID(t *testing.T) {
	a := db.RecordFindingInput{Name: "Nuclei scan results", VulnClass: "tech-detect", Evidence: scanEvidenceRun("20261208T015509Z-5101b1", "http://nuclei-test/")}
	b := db.RecordFindingInput{Name: "Nuclei scan results", VulnClass: "recon", Evidence: scanEvidenceRun("20261208T033120Z-611649", "http://nuclei-test/")}
	ga, gb := FindingScanGroupKey(a), FindingScanGroupKey(b)
	if ga == "" || gb == "" {
		t.Fatalf("expected scan group keys, got %q / %q", ga, gb)
	}
	if ga != gb {
		t.Fatalf("same target/template set across runs should share a group: %q vs %q", ga, gb)
	}
	if FindingScanKey(a) == FindingScanKey(b) {
		t.Fatal("run-scoped keys should still differ")
	}
}

func TestFindingScanGroupKeySeparatesTemplates(t *testing.T) {
	a := db.RecordFindingInput{Name: "x", Evidence: scanEvidenceRun("20261208T015509Z-5101b1", "http://nuclei-test/")}
	other := db.RecordFindingInput{Name: "x", Evidence: "run_id 20261208T033120Z-611649 targets: http://nuclei-test/\n[INFO] tech-detect http://nuclei-test/\n"}
	if FindingScanGroupKey(a) == "" || FindingScanGroupKey(other) == "" {
		t.Fatal("expected keys")
	}
	if FindingScanGroupKey(a) == FindingScanGroupKey(other) {
		t.Fatal("different template sets must not share a scan group")
	}
}

func TestFindingActivityReasonRejectsScanSummaries(t *testing.T) {
	for _, name := range []string{
		"Nuclei scan results for http://nuclei-test/",
		"Nuclei Scan Results Complete",
		"Scan summary",
		"Scan report for target",
	} {
		if findingActivityReason(name, "recon", "4 info findings", "info") == "" {
			t.Errorf("expected scan-summary rejection for %q", name)
		}
	}
}

func TestFindingScanRunKeyGroupsInfoTemplates(t *testing.T) {
	a := db.RecordFindingInput{Name: "waf-detection", VulnClass: "waf", Severity: "info", ScanID: "20261208T044837Z-41b0d1", Evidence: "Template: waf-detect. Target: http://nuclei-test/"}
	b := db.RecordFindingInput{Name: "technology-detection", VulnClass: "tech", Severity: "info", ScanID: "20261208T044837Z-41b0d1", Evidence: "Template: tech-detect. Target: http://nuclei-test/"}
	ka, kb := FindingScanRunKey(a), FindingScanRunKey(b)
	if ka == "" || kb == "" {
		t.Fatalf("expected INFO scan-run keys, got %q / %q", ka, kb)
	}
	if ka != kb {
		t.Fatalf("INFO findings from one scan run should share a group: %q vs %q", ka, kb)
	}
	high := db.RecordFindingInput{Name: "x", Severity: "high", ScanID: "20261208T044837Z-41b0d1", Evidence: "Target: http://nuclei-test/"}
	if FindingScanRunKey(high) != "" {
		t.Fatal("high findings must not be collapsed by scan run")
	}
	other := db.RecordFindingInput{Name: "x", Severity: "info", ScanID: "20261208T000000Z-000000", Evidence: "Target: http://nuclei-test/"}
	if FindingScanRunKey(a) == FindingScanRunKey(other) {
		t.Fatal("different runs must not share a scan-run key")
	}
}

func TestFindingScanRunKeyUsesEvidenceRunID(t *testing.T) {
	in := db.RecordFindingInput{Name: "waf-detection", Severity: "info", Evidence: "run_id 20261208T044837Z-41b0d1 targets: http://nuclei-test/\n[INFO] waf-detect http://nuclei-test/"}
	if FindingScanRunKey(in) == "" {
		t.Fatal("expected a scan-run key from evidence")
	}
}
