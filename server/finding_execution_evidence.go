package server

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
)

// findingExecutionEvidence is the optional execution_evidence argument of
// update_finding_report. It points at one tool-result step in the finding's
// task ("activity_id", the trace step_id) and quotes the exact output text
// that shows a browser or JavaScript runtime executed the payload.
//
// Client-side findings (XSS) are verified against this receipt instead of a
// response-body quote: the response body proves reflection, not execution.
type findingExecutionEvidence struct {
	ActivityID int64
	Quote      string
	// Invalid carries a decode problem so the report is still saved and the
	// finding is merely left unverified, instead of losing the whole write on a
	// malformed optional argument.
	Invalid string
}

// decodeFindingExecutionEvidence reads the execution_evidence object. A missing
// or null value returns nil. A malformed value is reported through Invalid.
func decodeFindingExecutionEvidence(raw json.RawMessage) *findingExecutionEvidence {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return nil
	}
	ev := &findingExecutionEvidence{}
	var in struct {
		ActivityID json.RawMessage `json:"activity_id"`
		Quote      string          `json:"quote"`
	}
	if err := json.Unmarshal(raw, &in); err != nil {
		ev.Invalid = "execution_evidence must be an object with activity_id and quote: " + err.Error()
		return ev
	}
	ev.ActivityID = parseProfileID(in.ActivityID)
	ev.Quote = in.Quote
	return ev
}

// browserExecutionToolNames are the Playwright MCP tools whose output can show
// that client-side code actually executed: evaluated JS results, console
// messages, dialogs, network requests or storage readbacks. Navigation,
// snapshot, click and screenshot tools are deliberately excluded — their output
// contains the page (and therefore any reflected payload) whether or not it ran.
var browserExecutionToolNames = map[string]bool{
	"browser_evaluate":            true,
	"browser_run_code":            true,
	"browser_run_code_unsafe":     true,
	"browser_console_messages":    true,
	"browser_handle_dialog":       true,
	"browser_network_requests":    true,
	"browser_network_request":     true,
	"browser_cookie_get":          true,
	"browser_cookie_list":         true,
	"browser_localstorage_get":    true,
	"browser_localstorage_list":   true,
	"browser_sessionstorage_get":  true,
	"browser_sessionstorage_list": true,
}

// playwrightNameRe finds a playwright-cli invocation (or @playwright/cli
// through npx). Only observing/execution subcommands (see
// playwrightExecutionActions) count as a receipt; page-text commands such as
// open/goto/snapshot/click are preamble, not proof that script ran.
var playwrightNameRe = regexp.MustCompile(`(?i)(?:^|[\s;&|("'/])(?:playwright-cli|@playwright/cli|npx\s+(?:-y\s+|--yes\s+)?(?:@playwright/cli|playwright-cli))`)

// playwrightExecutionActions are the playwright-cli subcommands whose output
// can evidence client-side execution: evaluated JS, console messages, dialog
// or network output, or storage readbacks. Page-text commands are excluded.
var playwrightExecutionActions = map[string]bool{
	"eval": true, "run-code": true, "console": true,
	"requests": true, "request": true, "request-headers": true, "request-body": true,
	"response-headers": true, "response-body": true,
	"cookie-get": true, "cookie-list": true,
	"localstorage-get": true, "localstorage-list": true,
	"sessionstorage-get": true, "sessionstorage-list": true,
}

// hasPlaywrightExecutionCommand reports whether text contains a playwright-cli
// invocation (or @playwright/cli through npx) whose subcommand observes
// execution. The name must be the command being run in its shell segment (not
// an argument to grep/echo/cat, a comment, or a quoted string), and the first
// non-flag token after it must be an execution/observation subcommand — not
// --help, "install", or a page-text command like open/snapshot.
func hasPlaywrightExecutionCommand(text string) bool {
	for _, loc := range playwrightNameRe.FindAllStringIndex(text, -1) {
		// The command name must end at a word boundary: "playwright-cli/cli.js"
		// or "playwright-cli.js" is a path, not an invocation.
		if loc[1] < len(text) && text[loc[1]] != ' ' && text[loc[1]] != '\t' && text[loc[1]] != '\r' && text[loc[1]] != '\n' {
			continue
		}
		if !commandPositionBefore(text[:loc[0]]) {
			continue
		}
		rest := text[loc[1]:]
		if i := strings.IndexAny(rest, "\n;|&"); i >= 0 {
			rest = rest[:i]
		}
		sub := ""
		for _, field := range strings.Fields(rest) {
			field = strings.Trim(field, `"\'`)
			if field == "" || strings.HasPrefix(field, "-") {
				continue // options such as --raw / -s=name
			}
			sub = strings.ToLower(field)
			break
		}
		if playwrightExecutionActions[sub] {
			return true
		}
	}
	return false
}

// commandPositionBefore reports whether the text before a command name ends at
// a shell command boundary (start, separator, or an operator prompt), allowing
// only env assignments, a path prefix and common wrappers. It rejects a name
// that is merely an argument to grep/cat/echo/printf, inside a comment, or in
// an unbalanced quoted string.
func commandPositionBefore(prefix string) bool {
	if i := strings.LastIndex(prefix, "❯"); i >= 0 {
		prefix = prefix[i+len("❯"):] // operator terminal prompt "~ ❯ "
	}
	if i := strings.LastIndexAny(prefix, "\n;|&"); i >= 0 {
		prefix = prefix[i+1:]
	}
	if strings.ContainsAny(prefix, "#`") || strings.Count(prefix, "\"")%2 == 1 || strings.Count(prefix, "'")%2 == 1 {
		return false
	}
	fields := strings.Fields(strings.TrimSpace(prefix))
	if len(fields) == 1 && strings.Contains(fields[0], "/") {
		return true // a path invocation such as /usr/local/bin/playwright-cli
	}
	for i := 0; i < len(fields); {
		f := fields[i]
		if strings.Contains(f, "=") && !strings.HasPrefix(f, "-") {
			i++ // VAR=value prefix
			continue
		}
		switch f {
		case "sudo", "command", "exec", "nohup", "env":
			i++
			continue
		case "timeout":
			i += 2 // timeout <duration>
			continue
		}
		return false
	}
	return true
}

// executionEvidenceToolLabel returns a human label when tool/toolInput describe
// a browser or JavaScript execution step whose output can evidence execution,
// and "" otherwise.
//
// Recognised forms:
//   - a browser execution/observation tool called directly (Playwright MCP
//     names such as browser_evaluate / browser_console_messages, or their
//     mcp__browser__ wrapper) — page-text tools such as browser_navigate and
//     browser_snapshot are not execution evidence;
//   - the same browser tool behind the deferred ExecuteExtraTool wrapper;
//   - playwright-cli / @playwright/cli through npx run by a shell command tool.
func executionEvidenceToolLabel(tool, toolInput string) string {
	tool = strings.TrimSpace(tool)
	if tool == "" {
		return ""
	}
	if label := directBrowserToolLabel(tool); label != "" {
		return label
	}
	if tool == "ExecuteExtraTool" {
		var in struct {
			ToolName string          `json:"tool_name"`
			Params   json.RawMessage `json:"params"`
		}
		if json.Unmarshal([]byte(toolInput), &in) == nil {
			inner := strings.TrimSpace(in.ToolName)
			if inner != "" && inner != "ExecuteExtraTool" {
				params := strings.TrimSpace(string(in.Params))
				if params == "null" {
					params = ""
				}
				return executionEvidenceToolLabel(inner, params)
			}
		}
		return ""
	}
	if isShellCommandTool(tool) && hasPlaywrightExecutionCommand(shellCommandText(toolInput)) {
		return "playwright-cli (" + tool + ")"
	}
	return ""
}

// directBrowserToolLabel recognises a browser MCP execution/observation tool by
// name. Browser tool names are either bare (browser_evaluate, the shared
// browser MCP) or prefixed with an MCP server name
// (mcp__browser__browser_evaluate).
func directBrowserToolLabel(tool string) string {
	low := strings.ToLower(strings.TrimSpace(tool))
	browserish := strings.HasPrefix(low, "browser_") || strings.HasPrefix(low, "mcp__browser__") ||
		strings.HasPrefix(low, "mcp__playwright") || strings.HasPrefix(low, "playwright_") ||
		(strings.HasPrefix(low, "mcp__") && strings.Contains(low, "browser"))
	if !browserish {
		return ""
	}
	base := low
	if i := strings.LastIndex(base, "__"); i >= 0 {
		base = base[i+2:]
	}
	base = strings.TrimPrefix(base, "playwright_")
	if !browserExecutionToolNames[base] {
		return ""
	}
	if strings.HasPrefix(low, "mcp__playwright") || strings.HasPrefix(low, "playwright_") {
		return "playwright tool"
	}
	return "browser tool"
}

func isShellCommandTool(tool string) bool {
	switch strings.ToLower(strings.TrimSpace(tool)) {
	case "bash", "shell_open", "shell_send", "monitor":
		return true
	}
	return false
}

// shellCommandText returns the decoded command of a shell tool call when
// toolInput is the tool_use JSON ("command" for Bash/shell_open, "text" for an
// interactive shell_send), and the raw input otherwise.
func shellCommandText(toolInput string) string {
	var in struct {
		Command string `json:"command"`
		Text    string `json:"text"`
		Paste   string `json:"paste"`
	}
	if json.Unmarshal([]byte(toolInput), &in) == nil {
		if cmd := strings.TrimSpace(in.Command); cmd != "" {
			return cmd
		}
		if text := strings.TrimSpace(in.Text); text != "" {
			return text
		}
		if paste := strings.TrimSpace(in.Paste); paste != "" {
			return paste
		}
	}
	return toolInput
}

// validateXSSExecutionEvidence checks a browser-execution receipt against the
// finding's own task: the activity must be a successful tool_result in this
// task, from a browser/JS execution tool (directly or via playwright-cli), and
// the quote must occur verbatim (whitespace-normalised) in that tool output.
//
// A read failure returns not_assessed so a database problem never turns into a
// claim about the finding. Every content mismatch returns unverified with the
// specific reason.
func (s *Server) validateXSSExecutionEvidence(finding *db.DBFinding, ev *findingExecutionEvidence) (status, note string) {
	if ev == nil || ev.ActivityID <= 0 || strings.TrimSpace(ev.Quote) == "" {
		return db.VerificationUnverified, "XSS requires browser-executed evidence: pass execution_evidence {activity_id, quote} from a browser/JS execution step in this task; a reflected response-body quote alone does not show the script ran"
	}
	if finding.TaskID == nil || *finding.TaskID <= 0 {
		return db.VerificationNotAssessed, "execution evidence cannot be checked: the finding has no task"
	}
	act, err := s.m.pg.VerificationReceiptActivity(*finding.TaskID, ev.ActivityID)
	if err != nil {
		return db.VerificationNotAssessed, "execution evidence lookup failed: " + err.Error()
	}
	if act == nil {
		return db.VerificationUnverified, fmt.Sprintf("execution evidence activity %d was not found in this task's activity", ev.ActivityID)
	}
	switch {
	case act.Kind == "tool_result":
		if act.IsError {
			return db.VerificationUnverified, fmt.Sprintf("execution evidence activity %d is a failed tool result", ev.ActivityID)
		}
		if label := executionEvidenceToolLabel(act.Tool, act.ToolInput); label == "" {
			return db.VerificationUnverified, fmt.Sprintf("execution evidence activity %d (tool %q) is not a browser/JS execution step", ev.ActivityID, act.Tool)
		}
	case isOperatorBrowserReply(act):
		// The worker may not have a browser at all (no browser MCP, no
		// playwright-cli in the sandbox image). In that case the operator runs
		// the browser command through ask_operator, and the reply is recorded
		// as a task activity: it is operator input, the same trust level
		// prove_goal gives an operator_input fact.
	default:
		if act.Kind != "user" {
			return db.VerificationUnverified, fmt.Sprintf("execution evidence activity %d is a %q step, not a browser/JS tool_result", ev.ActivityID, act.Kind)
		}
		return db.VerificationUnverified, fmt.Sprintf("execution evidence activity %d is an operator reply without a recorded playwright/browser run", ev.ActivityID)
	}
	quote := normalizeEvidenceText(ev.Quote)
	if utf8.RuneCountInString(quote) < verificationMinQuoteRunes {
		return db.VerificationUnverified, "execution evidence quote too short"
	}
	if !strings.Contains(normalizeEvidenceText(act.Detail), quote) {
		return db.VerificationUnverified, "execution evidence quote not found in the activity output: " + shortQuote(ev.Quote)
	}
	return db.VerificationVerified, ""
}

// isOperatorBrowserReply reports whether act is an operator reply (the `user`
// activity an ask_operator answer produces) that pasted a playwright-cli or
// Playwright browser run with observable output. The worker sandbox may have
// no browser at all; an operator-run browser check is the other legitimate way
// to prove client-side execution, and the operator is the same trusted input
// source prove_goal accepts as an operator_input fact.
func isOperatorBrowserReply(act *db.VerificationReceiptActivity) bool {
	if act == nil || act.Kind != "user" || !strings.EqualFold(strings.TrimSpace(act.Worker), "user") {
		return false
	}
	text := act.Detail
	low := strings.ToLower(text)
	if !hasPlaywrightExecutionCommand(text) {
		return false
	}
	// Require pasted Playwright output structure, not just the words: the real
	// ask_operator reply carries "### Ran Playwright code" plus the page/dialog
	// output. A "command not found" or "try playwright-cli, an alert may
	// appear" reply has neither and must not verify a finding.
	if strings.Contains(low, "ran playwright code") {
		return true
	}
	return strings.Contains(low, "page url:") &&
		(strings.Contains(low, "dialog") || strings.Contains(low, "modal state") ||
			strings.Contains(low, "console") || strings.Contains(low, "snapshot"))
}

// assessXSSVerification is the client-side verification path. The generic path
// (a quote found in a bound response body) proves a reflected payload reached
// the page, not that a browser executed it, so XSS needs the recorded browser
// execution receipt instead:
//   - poe_level must reach the same L3 floor;
//   - execution_evidence must name a browser/JS execution tool result in this
//     task and quote its output verbatim.
//
// It deliberately does not require a bound response body: a DOM XSS may never
// send the payload to the server, and the execution receipt is the stronger
// evidence.
func (s *Server) assessXSSVerification(finding *db.DBFinding, poe int, ev *findingExecutionEvidence) (status, note string) {
	if ev != nil && ev.Invalid != "" {
		return db.VerificationUnverified, ev.Invalid
	}
	if poe < verificationMinPOE {
		return db.VerificationUnverified, fmt.Sprintf("POE L%d below L3", poe)
	}
	return s.validateXSSExecutionEvidence(finding, ev)
}
