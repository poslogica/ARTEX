package server

import (
	"slices"
	"testing"
)

// Existing databases ran seedSkillVisibilityPolicy once with the pre-S1 skill
// list. The new class playbooks must become visible to the role sets that
// already have execution skills, without widening a role that has no skills or
// touching the report-only reporter.
func TestSeedClassPlaybookSkillVisibility(t *testing.T) {
	s, _, _ := trafficEvidenceServer(t)
	pg := s.m.pg

	const flag = "skill_visibility_class_playbooks_v1"
	prevFlag, _, err := pg.GetSetting(flag)
	if err != nil {
		t.Fatal(err)
	}

	// Simulate an existing deployment's visibility: acting roles have the old
	// execution set, reporter is report-only, planner has no skills.
	seed := map[string][]string{
		"worker":  {"api-recon", "api-security", "finding-evidence", "playwright-cli"},
		"pentest": {"api-recon", "api-security"},
		// mainagent is trimmed below the execution-skill core: it must be left alone.
		"mainagent": {"finding-evidence"},
		"auto":      {"api-recon", "api-security"},
		"reporter":  {"finding-evidence"},
		"planner":   {},
	}
	agents := map[string]int64{}
	for key, names := range seed {
		a, err := pg.GetAgentByKey(key)
		if err != nil || a == nil {
			t.Fatalf("agent %s: %v", key, err)
		}
		agents[key] = a.ID
		orig, err := pg.AgentSkillNames(a.ID)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = pg.SetAgentSkillVisibility(a.ID, orig) })
		if err := pg.SetAgentSkillVisibility(a.ID, names); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := pg.Exec(`DELETE FROM settings WHERE key=$1`, flag); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if prevFlag == "" {
			_, _ = pg.Exec(`DELETE FROM settings WHERE key=$1`, flag)
		} else {
			_ = pg.SetSetting(flag, prevFlag)
		}
	})

	s.seedClassPlaybookSkillVisibility()

	for _, key := range []string{"worker", "pentest", "auto"} {
		names, err := pg.AgentSkillNames(agents[key])
		if err != nil {
			t.Fatal(err)
		}
		for _, want := range classPlaybookSkillNames {
			if !slices.Contains(names, want) {
				t.Errorf("%s: missing class playbook %q after seed (have %v)", key, want, names)
			}
		}
	}
	// A role trimmed below the execution-skill core is left as configured.
	if names, _ := pg.AgentSkillNames(agents["mainagent"]); !slices.Equal(names, []string{"finding-evidence"}) {
		t.Errorf("trimmed mainagent must not be widened, got %v", names)
	}
	// The report-only reporter is not touched either.
	if names, _ := pg.AgentSkillNames(agents["reporter"]); slices.Contains(names, "xss-client-side") {
		t.Errorf("reporter must stay report-only, got %v", names)
	}
	if names, _ := pg.AgentSkillNames(agents["planner"]); len(names) != 0 {
		t.Errorf("planner with no skills must stay empty, got %v", names)
	}

	// The flag makes the widening one-time: a later explicit toggle-off is not
	// resurrected on the next start.
	if err := pg.ToggleSkillVisibility(agents["worker"], "xss-client-side", false); err != nil {
		t.Fatal(err)
	}
	s.seedClassPlaybookSkillVisibility()
	if names, _ := pg.AgentSkillNames(agents["worker"]); slices.Contains(names, "xss-client-side") {
		t.Errorf("one-time seed re-enabled an explicitly disabled skill: %v", names)
	}
}
