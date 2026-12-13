package server

import (
	"errors"
	"regexp"
	"strings"
)

// Ambiguity gate (ouroboros take, #99): a task goal must name a concrete target
// and be long enough to carry a testable objective before any token is spent.
// The live failure this guards against: a benchmark task whose goal named no
// target URL passed creation silently and the planner sent every worker to an
// unrelated asset. A goal that is deliberately target-less (pure analysis over
// provided material) can opt out with the literal marker [targetless].
var (
	goalMinLen = 80

	goalTargetlessRE = regexp.MustCompile(`\[targetless\]`)
	goalURLRE        = regexp.MustCompile(`(?i)\bhttps?://\S+`)
	goalDomainRE     = regexp.MustCompile(`(?i)\b[a-z0-9][a-z0-9-]{1,61}\.[a-z]{2,}(:[0-9]+)?(/\S*)?\b`)
	goalIPv4RE       = regexp.MustCompile(`\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}(:\d+)?\b`)
	goalLocalhostRE  = regexp.MustCompile(`(?i)\blocalhost:[0-9]+\b`)
	goalPathRE       = regexp.MustCompile(`(?i)(^|\s)/[a-z0-9_-]+(/[a-z0-9_.-]+)+`)
)

// goalIssue is one machine-checkable reason a goal cannot be dispatched from.
// goalGateCheck folds the first one into an error for the create path; the
// create-task wizard reports all of them so the operator fixes one draft once
// instead of discovering the second problem after the first 400.
type goalIssue struct {
	Code    string `json:"code"` // too_short | no_target
	Message string `json:"message"`
}

const (
	goalIssueTooShort = "too_short"
	goalIssueNoTarget = "no_target"

	goalMsgTooShort = "goal is too short to carry a testable objective (min 80 chars): name the target and what counts as success; add the literal marker [targetless] only for genuinely target-less analysis tasks."
	goalMsgNoTarget = "goal names no target: include the URL/host/IP/path under test (or the literal marker [targetless] for target-less analysis tasks) so workers cannot be dispatched against an unrelated asset."
)

// goalTargetless reports whether the goal carries the explicit opt-out marker.
func goalTargetless(goal string) bool {
	return goalTargetlessRE.MatchString(strings.TrimSpace(goal))
}

// goalNamesTarget reports whether the goal text names something workers can be
// dispatched against (URL, domain, IPv4, localhost:port or an absolute path).
func goalNamesTarget(goal string) bool {
	g := strings.TrimSpace(goal)
	return goalURLRE.MatchString(g) || goalDomainRE.MatchString(g) ||
		goalIPv4RE.MatchString(g) || goalLocalhostRE.MatchString(g) || goalPathRE.MatchString(g)
}

// goalGateIssues returns every reason the goal is too ambiguous to dispatch
// workers against, in the gate's order: explicit opt-out first, then the length
// floor, then target presence. goalGateCheck reports only the first.
func goalGateIssues(goal string) []goalIssue {
	g := strings.TrimSpace(goal)
	if goalTargetlessRE.MatchString(g) {
		return nil
	}
	var issues []goalIssue
	if len(g) < goalMinLen {
		issues = append(issues, goalIssue{Code: goalIssueTooShort, Message: goalMsgTooShort})
	}
	if !goalNamesTarget(g) {
		issues = append(issues, goalIssue{Code: goalIssueNoTarget, Message: goalMsgNoTarget})
	}
	return issues
}

// goalGateCheck returns a descriptive error when the goal is too ambiguous to
// dispatch workers against. Order: explicit opt-out, length floor, target
// presence (URL, domain, IPv4, localhost:port, or absolute path).
func goalGateCheck(goal string) error {
	if issues := goalGateIssues(goal); len(issues) > 0 {
		return errors.New(issues[0].Message)
	}
	return nil
}
