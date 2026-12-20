package db

// GoalClassChecklistItem is one row of the goal-mode class checklist (S6): a
// coverage-relevant risk class and whether anything has been recorded or found
// for it.
type GoalClassChecklistItem struct {
	Class    string `json:"class"`
	Findings int    `json:"findings"` // findings whose class backs this class
	Tested   bool   `json:"tested"`   // a coverage_ledger entry exists for the class
}

// GoalClassChecklist builds the class checklist a goal-mode task carries: the
// task's own coverage_risk_classes when set, else the built-in web_api profile's
// classes (the generic web surface set). For each class it reports how many
// findings back it and whether a coverage_ledger entry was recorded.
//
// It exists because goal-mode mandatory classes only come from goal vulnclass
// values: a generic goal leaves no class obligations at all, so "which classes
// have I not tried" was invisible. Coverage-mode tasks return nil (the seeded
// frontier already covers them).
func (s *AssetStore) GoalClassChecklist(taskID int64) ([]GoalClassChecklistItem, error) {
	if s == nil || s.db == nil || taskID <= 0 {
		return nil, nil
	}
	mode, profile, classes, err := s.TaskCoverageConfig(taskID)
	if err != nil || mode != TaskModeGoal {
		return nil, err
	}
	if len(classes) == 0 {
		if profile != "" {
			classes, _ = CoverageProfileClasses(profile)
		}
		if len(classes) == 0 {
			classes, _ = CoverageProfileClasses("web_api")
		}
	}
	if len(classes) == 0 {
		return nil, nil
	}
	l, err := s.CoverageLedger(taskID)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	for _, e := range l.Entries {
		seen[normRiskArea(e.RiskArea)] = true
		for _, c := range CanonicalCoverageRiskAreas(e.RiskArea) {
			seen[c] = true
		}
	}
	out := make([]GoalClassChecklistItem, 0, len(classes))
	seenClass := map[string]bool{}
	for _, raw := range classes {
		c := normRiskArea(raw)
		if c == "" || seenClass[c] {
			continue
		}
		seenClass[c] = true
		it := GoalClassChecklistItem{Class: c, Tested: mandatoryRiskAreaSeen(seen, c)}
		for label, n := range l.FindingsByClass {
			if n > 0 && findingBacksClass(map[string]int{label: n}, c) {
				it.Findings += n
			}
		}
		out = append(out, it)
	}
	return out, nil
}
