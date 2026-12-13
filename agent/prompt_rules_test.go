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
