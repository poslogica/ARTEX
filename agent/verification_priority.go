package agent

import (
	"fmt"
	"strings"
)

// verificationPriorityTop caps the planner's unverified-findings list per round.
const verificationPriorityTop = 15

// verificationPriorityBlock is the planner's S7 verification-priority view: the
// task's not-yet-verified findings, highest severity first, so verification
// work can be dispatched while budget remains. The header is code-owned; the
// finding lines are agent-authored and framed with env.
func (t *ToolSet) verificationPriorityBlock(wrapup bool, env dataEnvelope) string {
	if t.ts == nil {
		return ""
	}
	items, total, err := t.ts.UnverifiedFindings(verificationPriorityTop)
	if err != nil || total == 0 {
		return ""
	}
	lines := make([]string, 0, len(items))
	for _, it := range items {
		lines = append(lines, fmt.Sprintf("- %s | %s | %s | finding_id=%d node_id=%d | poe=%d | verification=%s",
			it.Severity, it.VulnClass, it.Name, it.FindingID, it.NodeID, it.POE, it.VerificationStatus))
	}
	var b strings.Builder
	fmt.Fprintf(&b, "\n\n[Verification priority — %d finding(s) not verified, highest severity first]: these are claims without verified proof; do not quote them as proven findings. "+
		"Dispatch verification (update_finding_report with poe_level>=3 and evidence_quotes from a bound proof response; XSS needs execution_evidence from a browser execution step) for the highest-severity items while budget remains.", total)
	b.WriteString(env.wrap("verification_priority", strings.Join(lines, "\n")))
	if n := total - len(items); n > 0 {
		fmt.Fprintf(&b, "\n- and %d more not verified (see /api/exploration/findings)", n)
	}
	if wrapup {
		b.WriteString("\nWrap-up: do not present unverified findings as proven; say which remain unverified, and dispatch verification/retest for high-severity ones while budget allows.")
	}
	return b.String()
}
