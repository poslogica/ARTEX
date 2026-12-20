package agent

import "strings"
import "testing"

// The operator-handoff discipline must stay in the executor agents' default
// seeds: environmental failures stop the retry loop and become one
// copy-pastable ask_operator command.
func TestPromptSeedsCarryOperatorHandoff(t *testing.T) {
	for name, tmpl := range BuiltinPromptSeeds() {
		switch name {
		case "worker", "pentest":
			for _, marker := range []string{
				"Operator handoff on environmental blocks",
				"one line, copy-pastable",
				"never batch",
			} {
				if !strings.Contains(tmpl, marker) {
					t.Errorf("%s seed missing operator-handoff marker %q", name, marker)
				}
			}
		}
	}
}

// Browser-tool timeouts must not turn into an ask_operator pause: the platform
// restarts the shared browser and retries once; afterwards the worker records a
// blocker and continues. Keep that instruction in the executor seeds.
func TestPromptSeedsCarryBrowserRecoveryGuidance(t *testing.T) {
	for name, tmpl := range BuiltinPromptSeeds() {
		switch name {
		case "worker", "pentest":
			for _, marker := range []string{
				"Browser tool timeouts are NOT an ask_operator case",
				"initializeServer / CDP timeout",
				"never ask the operator to run a browser proof",
			} {
				if !strings.Contains(tmpl, marker) {
					t.Errorf("%s seed missing browser-recovery marker %q", name, marker)
				}
			}
		}
	}
}

func TestXSSWorkerGuidanceSteersAwayFromOperatorProof(t *testing.T) {
	for _, marker := range []string{
		"shared-browser MCP tools",
		"restarts the shared browser and retries once",
		"do not ask the operator to run a browser proof",
	} {
		if !strings.Contains(findingXSSWorkerGuidance, marker) {
			t.Errorf("findingXSSWorkerGuidance missing %q", marker)
		}
	}
}
