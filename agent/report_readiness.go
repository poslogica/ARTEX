package agent

import "fmt"

// reportReadinessBlock is the planner's short report-readiness line (S5): how
// many findings exist and how they split by verification status, plus whether
// a deliverable report snapshot exists. It is code-owned and empty when the
// task has no findings.
func (t *ToolSet) reportReadinessBlock(wrapup bool) string {
	if t.ts == nil {
		return ""
	}
	total, verified, unverified, err := t.ts.FindingVerificationCounts()
	if err != nil || total == 0 {
		return ""
	}
	generated, _ := t.ts.TaskReportGenerated()
	line := fmt.Sprintf("\n\n[Report readiness]: %d finding(s) — verified=%d, unverified=%d; deliverable report snapshot generated=%v (the snapshot is materialised automatically when the task completes; GET /api/report renders it live, GET /api/tasks/<id>/report returns the frozen snapshot).",
		total, verified, unverified, generated)
	if wrapup {
		line += " At wrap-up: do not present unverified findings as proven; say which remain unverified rather than omitting them."
	}
	return line
}
