package agent

import (
	"strings"
	"testing"
)

// TestWizardPromptForbidsOperatorNarration pins the create-task wizard's description
// rule. The defect it fixes: with a thin operator brief the model padded the
// description with a third-person narration of the conversation and a list of what
// was NOT said ("the operator gave no list of forbidden operations, no rate limits
// and no maintenance window"), which reads like permission and gives workers nothing
// to act on (task #46).
func TestWizardPromptForbidsOperatorNarration(t *testing.T) {
	for _, want := range []string{
		"Never narrate the operator",
		"Never list what the operator did not say",
		"reads like permission",
		"working brief for the agents",
	} {
		if !strings.Contains(taskDraftDefaultTmpl, want) {
			t.Errorf("taskDraftDefaultTmpl missing %q", want)
		}
	}
}

// TestScopeTailRegistersOneKindPerHost pins the scope-kind rule the decomposer
// follows. Task #46 registered both subdomain and root_domain for
// pentest-ground.com because the old text branched on "is it a URL" instead of on
// the hostname's shape; two rows for one host disagree about whether subdomains are
// in scope.
func TestScopeTailRegistersOneKindPerHost(t *testing.T) {
	for _, want := range []string{
		"shape of that hostname",
		"Register exactly ONE entry per target host",
		"gets no second subdomain row",
	} {
		if !strings.Contains(goalsScopeTail, want) {
			t.Errorf("goalsScopeTail missing %q", want)
		}
	}
	// The old wording that caused the double registration must be gone.
	if strings.Contains(goalsScopeTail, "The goal is a URL or a host-bearing address") {
		t.Error("goalsScopeTail still branches on whether the target is written as a URL")
	}
}

// TestGoalsPromptCarriesTheNegativeBranch pins the rule that fixes the clean-target
// dead end (task #48): a goal that quantifies over findings must state its negative
// branch, or it is unsatisfiable when there are zero findings and the task can only
// end by an operator waiver.
func TestGoalsPromptCarriesTheNegativeBranch(t *testing.T) {
	for _, want := range []string{
		"needs its negative branch",
		"or establish with the recorded test results that none exist",
		"unsatisfiable on a clean target",
	} {
		if !strings.Contains(goalsDefaultTmpl, want) {
			t.Errorf("goalsDefaultTmpl missing %q", want)
		}
	}
}

// TestPlannerPromptNamesTheOperatorControl pins the discoverability fix: task #48
// ended in waiting state whose reason said "when the operator accepts closure"
// without naming the control, so a finished assessment looked stuck. The planner must
// name the exact action, and the completion sentence must not claim prove_goal is the
// only way a goal settles (an operator waiver settles one too).
func TestPlannerPromptNamesTheOperatorControl(t *testing.T) {
	for _, want := range []string{
		"name the exact control",
		"waive goal #N",
		"or by an operator waiver",
	} {
		if !strings.Contains(plannerDefaultTmpl, want) {
			t.Errorf("plannerDefaultTmpl missing %q", want)
		}
	}
	if strings.Contains(plannerDefaultTmpl, "completion is driven solely by individual prove_goal calls") {
		t.Error("plannerDefaultTmpl still claims prove_goal is the only way a goal settles")
	}
}

// TestPatchPlannerOperatorAction covers the anchored patch used on a database whose
// planner prompt is an older revision (this deployment's is): it must apply to the old
// sentence, be idempotent, and refuse a body where the operator rewrote that part.
func TestPatchPlannerOperatorAction(t *testing.T) {
	// The current code default already carries the rule, so patching is a no-op.
	if got, ok := PatchPlannerOperatorAction(plannerDefaultTmpl); !ok || got != plannerDefaultTmpl {
		t.Fatal("patching the current default changed it")
	}

	// An older body: the anchor sentence, no rule.
	old := strings.Replace(plannerDefaultTmpl,
		plannerOperatorActionReplacement,
		plannerOperatorActionAnchor, 1)
	old = strings.Replace(old, "name the exact control", "N/A", 1)
	patched, ok := PatchPlannerOperatorAction(old)
	if !ok {
		t.Fatal("the anchor was not found in an older body")
	}
	for _, want := range []string{"or by an operator waiver", "name the exact control", "waive goal #N"} {
		if !strings.Contains(patched, want) {
			t.Errorf("patched body missing %q", want)
		}
	}
	if strings.Contains(patched, plannerOperatorActionAnchor) {
		t.Error("the old completion sentence survived the patch")
	}
	// Idempotent: a second pass changes nothing.
	if again, ok := PatchPlannerOperatorAction(patched); !ok || again != patched {
		t.Error("the patch is not idempotent")
	}

	// A body the operator rewrote in that spot is left alone.
	if got, ok := PatchPlannerOperatorAction("a completely rewritten planner prompt"); ok || got != "a completely rewritten planner prompt" {
		t.Error("a rewritten prompt was patched")
	}
}

// TestPlannerPromptStaleRevision pins the marker that decides a reset rather than a
// patch: naming the removed asset_neighbors tool means the body predates rules the
// current default carries (scoped negative facts, the prove_goal provenance wording),
// so it is stale, not customised.
func TestPlannerPromptStaleRevision(t *testing.T) {
	if PlannerPromptIsStaleRevision(plannerDefaultTmpl) {
		t.Error("the current default was classified as stale")
	}
	stale := strings.Replace(plannerDefaultTmpl, "list_assets (pull:", "asset_neighbors, list_assets (pull:", 1)
	if !PlannerPromptIsStaleRevision(stale) {
		t.Error("a body naming asset_neighbors was not classified as stale")
	}
	if !PlannerPromptIsStaleRevision("custom prompt that still mentions asset_neighbors") {
		t.Error("the marker should match anywhere in the body")
	}
	if PlannerPromptIsStaleRevision("a completely rewritten planner prompt") {
		t.Error("an unrelated body was classified as stale")
	}
}
