package agent

import (
	"fmt"
	"strings"
)

// goalClassChecklistBlock is the code-owned class checklist for goal-mode
// planners (S6): the generic web_api class set (or the task's own
// coverage_risk_classes) with the classes not yet backed by a finding or a
// coverage entry. Goal-mode mandatory classes only come from goal vulnclass
// values, so a generic goal left "which classes have I not tried" invisible.
// Coverage mode is skipped — its seeded frontier block covers the classes.
func (t *ToolSet) goalClassChecklistBlock(wrapup bool) string {
	if t.coverageDisabled || t.as == nil || t.taskID <= 0 {
		return ""
	}
	items, err := t.as.GoalClassChecklist(t.taskID)
	if err != nil || len(items) == 0 {
		return ""
	}
	var untested, touched []string
	for _, it := range items {
		switch {
		case it.Findings > 0:
			touched = append(touched, fmt.Sprintf("%s (finding x%d)", it.Class, it.Findings))
		case it.Tested:
			touched = append(touched, it.Class)
		default:
			untested = append(untested, it.Class)
		}
	}
	if len(untested) == 0 {
		return ""
	}
	const maxList = 25
	shown := untested
	if len(shown) > maxList {
		shown = shown[:maxList]
	}
	var b strings.Builder
	fmt.Fprintf(&b, "\n\n[Goal-mode class checklist — %d of %d classes not yet examined]: a class with no coverage entry is not clean. "+
		"Record record_coverage(risk_area=<class>, outcome=..., surface=...) for each class you test (no_issue_found needs evidence, ruled_out a reason). "+
		"Untested: %s.", len(untested), len(items), strings.Join(shown, ", "))
	if len(untested) > len(shown) {
		fmt.Fprintf(&b, " (+%d more)", len(untested)-len(shown))
	}
	if len(touched) > 0 {
		b.WriteString(" Covered so far: " + strings.Join(touched, ", ") + ".")
	}
	if wrapup {
		b.WriteString(" At wrap-up, name the classes still unexamined — do not present them as clean.")
	}
	return b.String()
}
