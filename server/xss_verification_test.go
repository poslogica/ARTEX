package server

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// xssReceiptSeq keeps the tool_use_id values unique across one test binary run;
// activity.tool_use_id has no uniqueness constraint, but a unique value keeps
// the joined tool_use lookup deterministic.
var xssReceiptSeq atomic.Int64

// markFindingClass rewrites the class of the fixture's finding so the
// class-specific verification path is exercised.
func markFindingClass(t *testing.T, s *Server, findingID int64, vulnClass, name string) {
	t.Helper()
	if _, err := s.m.pg.Exec(`UPDATE findings SET vulnclass=$2, name=$3 WHERE id=$1`, findingID, vulnClass, name); err != nil {
		t.Fatalf("mark finding class: %v", err)
	}
}

// seedXSSActivity inserts one activity row in the task's exploration and
// removes it when the test ends.
func seedXSSActivity(t *testing.T, s *Server, taskID int64, kind, tool, toolUseID, detail string, isError bool) int64 {
	t.Helper()
	var expID int64
	if err := s.m.pg.QueryRow(`SELECT exploration_id FROM tasks WHERE id=$1`, taskID).Scan(&expID); err != nil {
		t.Fatalf("task exploration id: %v", err)
	}
	var id int64
	if err := s.m.pg.QueryRow(`INSERT INTO activity(exploration_id, kind, tool, tool_use_id, is_error, summary, detail)
		VALUES ($1,$2,$3,$4,$5,'',$6) RETURNING id`, expID, kind, tool, toolUseID, isError, detail).Scan(&id); err != nil {
		t.Fatalf("insert activity: %v", err)
	}
	t.Cleanup(func() { _, _ = s.m.pg.Exec(`DELETE FROM activity WHERE id=$1`, id) })
	return id
}

// seedBrowserReceipt inserts the tool_use + tool_result pair a recorded browser
// execution produces and returns the tool_result activity id (the step_id a
// report writer passes as execution_evidence.activity_id).
func seedBrowserReceipt(t *testing.T, s *Server, taskID int64, tool, toolInput, result string, isError bool) int64 {
	t.Helper()
	useID := fmt.Sprintf("xss-receipt-use-%d", xssReceiptSeq.Add(1))
	seedXSSActivity(t, s, taskID, "tool_use", tool, useID, toolInput, false)
	return seedXSSActivity(t, s, taskID, "tool_result", tool, useID, result, isError)
}

// findingTaskID reads the owning task of a standalone finding row.
func findingTaskID(t *testing.T, s *Server, findingID int64) int64 {
	t.Helper()
	var taskID int64
	if err := s.m.pg.QueryRow(`SELECT task_id FROM findings WHERE id=$1`, findingID).Scan(&taskID); err != nil {
		t.Fatalf("finding task id: %v", err)
	}
	return taskID
}

// xssFindingFixture is the standard verificationFixture with the finding
// reclassified as XSS. It returns the server, finding, request helper and the
// standalone finding id.
func xssFindingFixture(t *testing.T, vulnClass, name string) (*Server, *db.RecordedFinding, func(string, string, string) *httptest.ResponseRecorder) {
	t.Helper()
	s, f, request := trafficEvidenceServer(t)
	markFindingClass(t, s, f.FindingID, vulnClass, name)
	return s, f, request
}

func bindXSSProof(t *testing.T, f *db.RecordedFinding, request func(string, string, string) *httptest.ResponseRecorder, trafficID string) {
	t.Helper()
	body := fmt.Sprintf(`{"traffic_refs":[{"traffic_id":%q,"role":"proof"}]}`, trafficID)
	w := request("POST", fmt.Sprintf("/api/exploration/findings/%d/traffic", f.FindingID), body)
	if w.Code != 200 {
		t.Fatalf("bind reflected proof: %d %s", w.Code, w.Body)
	}
}

// A reflected payload in a response body is not proof that a browser executed
// the script: with bound proof traffic whose quote matches, an XSS finding must
// still stay unverified until a browser-execution receipt is supplied.
func TestXSSVerificationReflectedQuoteAloneIsNotVerified(t *testing.T) {
	s, f, request := xssFindingFixture(t, "XSS", "Reflected XSS")
	seedServerEvidenceFlow(t, s, "xss-reflect", []byte(verificationBody))
	bindXSSProof(t, f, request, "xss-reflect")

	msg, isErr := updateReport(t, s, f.NodeID, `,"poe_level":3,"evidence_quotes":["user admin:  x7"]`)
	if isErr || !strings.Contains(msg, "verification: unverified") {
		t.Fatalf("reflected quote alone must not verify XSS: err=%v %q", isErr, msg)
	}
	if !strings.Contains(msg, "browser-executed") {
		t.Fatalf("message must name the browser-execution requirement: %q", msg)
	}
	status, _, note, report := storedVerification(t, s, f.FindingID)
	if status != db.VerificationUnverified || !strings.Contains(note, "browser-executed") || report == "" {
		t.Fatalf("stored: status=%s note=%q report=%q", status, note, report)
	}
}

// A browser_evaluate tool result in this task, with the quoted output, is the
// accepted execution receipt. No response-body quote is needed: a DOM XSS may
// never send the payload to the server.
func TestXSSVerificationBrowserEvaluateReceiptVerifies(t *testing.T) {
	s, f, _ := xssFindingFixture(t, "XSS", "DOM XSS")
	taskID := findingTaskID(t, s, f.FindingID)
	activityID := seedBrowserReceipt(t, s, taskID,
		"mcp__browser__browser_evaluate",
		`{"expression":"() => window.__artex_xss"}`,
		`{"result":"ARTEX_XSS_EXECUTED_42"}`,
		false)

	msg, isErr := updateReport(t, s, f.NodeID,
		fmt.Sprintf(`,"poe_level":3,"execution_evidence":{"activity_id":%d,"quote":"ARTEX_XSS_EXECUTED_42"}`, activityID))
	if isErr || !strings.Contains(msg, "verification: verified (POE L3)") {
		t.Fatalf("browser receipt must verify XSS: err=%v %q", isErr, msg)
	}
	status, poe, note, _ := storedVerification(t, s, f.FindingID)
	if status != db.VerificationVerified || poe != 3 || note != "" {
		t.Fatalf("stored: status=%s poe=%d note=%q", status, poe, note)
	}
}

// The same receipt via the deferred ExecuteExtraTool wrapper, and with the
// step id given as a numeric string, must be accepted too: those are the shapes
// the browser MCP tool actually takes in an activity trace.
func TestXSSVerificationExecuteExtraToolReceiptVerifies(t *testing.T) {
	s, f, _ := xssFindingFixture(t, "XSS", "Stored XSS")
	taskID := findingTaskID(t, s, f.FindingID)
	activityID := seedBrowserReceipt(t, s, taskID,
		"ExecuteExtraTool",
		`{"tool_name":"mcp__browser__browser_console_messages","params":{}}`,
		`[alert] ARTEX_XSS_CONSOLE_7`,
		false)

	msg, isErr := updateReport(t, s, f.NodeID,
		fmt.Sprintf(`,"poe_level":4,"execution_evidence":{"activity_id":"%d","quote":"ARTEX_XSS_CONSOLE_7"}`, activityID))
	if isErr || !strings.Contains(msg, "verification: verified (POE L4)") {
		t.Fatalf("ExecuteExtraTool browser receipt must verify XSS: err=%v %q", isErr, msg)
	}
	if status, _, _, _ := storedVerification(t, s, f.FindingID); status != db.VerificationVerified {
		t.Fatalf("stored status = %s, want verified", status)
	}
}

// playwright-cli is the other supported browser path; a shell step running it
// counts as execution evidence, while a shell step that is not a browser run
// does not.
func TestXSSVerificationPlaywrightCLIShellReceiptVerifies(t *testing.T) {
	s, f, _ := xssFindingFixture(t, "Cross-Site Scripting (XSS)", "Reflected XSS")
	taskID := findingTaskID(t, s, f.FindingID)
	activityID := seedBrowserReceipt(t, s, taskID,
		"Bash",
		`{"command":"playwright-cli eval \"document.body.innerText\" --raw"}`,
		"page text contains ARTEX_XSS_SHELL_9",
		false)

	msg, isErr := updateReport(t, s, f.NodeID,
		fmt.Sprintf(`,"poe_level":3,"execution_evidence":{"activity_id":%d,"quote":"ARTEX_XSS_SHELL_9"}`, activityID))
	if isErr || !strings.Contains(msg, "verification: verified (POE L3)") {
		t.Fatalf("playwright-cli receipt must verify XSS: err=%v %q", isErr, msg)
	}
	if status, _, _, _ := storedVerification(t, s, f.FindingID); status != db.VerificationVerified {
		t.Fatalf("stored status = %s, want verified", status)
	}
}

func TestXSSVerificationRejectsReceiptProblems(t *testing.T) {
	cases := []struct {
		name       string
		tool       string
		toolInput  string
		detail     string
		isError    bool
		quote      string
		wantNote   string
		noActivity bool
	}{
		{
			name:      "non-browser shell step",
			tool:      "Bash",
			toolInput: `{"command":"curl -s http://evidence.local/search?q=probe"}`,
			detail:    "response contains ARTEX_XSS_FAKE_1",
			quote:     "ARTEX_XSS_FAKE_1",
			wantNote:  "not a browser/JS execution step",
		},
		{
			name:      "browser step but quote not in output",
			tool:      "mcp__browser__browser_evaluate",
			toolInput: `{"expression":"() => document.title"}`,
			detail:    `{"result":"some other value"}`,
			quote:     "ARTEX_XSS_ABSENT_1",
			wantNote:  "not found in the activity output",
		},
		{
			name:      "browser step failed",
			tool:      "mcp__browser__browser_evaluate",
			toolInput: `{"expression":"() => window.__xss"}`,
			detail:    "ARTEX_XSS_FAILED_1",
			isError:   true,
			quote:     "ARTEX_XSS_FAILED_1",
			wantNote:  "failed tool result",
		},
		{
			name:      "quote too short",
			tool:      "mcp__browser__browser_evaluate",
			toolInput: `{"expression":"() => window.__xss"}`,
			detail:    "ok x7",
			quote:     "x7",
			wantNote:  "execution evidence quote too short",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s, f, _ := xssFindingFixture(t, "XSS", "Reflected XSS")
			taskID := findingTaskID(t, s, f.FindingID)
			activityID := seedBrowserReceipt(t, s, taskID, tc.tool, tc.toolInput, tc.detail, tc.isError)
			msg, isErr := updateReport(t, s, f.NodeID,
				fmt.Sprintf(`,"poe_level":3,"execution_evidence":{"activity_id":%d,"quote":%q}`, activityID, tc.quote))
			if isErr || !strings.Contains(msg, "verification: unverified") {
				t.Fatalf("unexpected result: err=%v %q", isErr, msg)
			}
			status, _, note, report := storedVerification(t, s, f.FindingID)
			if status != db.VerificationUnverified || !strings.Contains(note, tc.wantNote) || report == "" {
				t.Fatalf("stored: status=%s note=%q report=%q, want note containing %q", status, note, report, tc.wantNote)
			}
		})
	}
}

func TestXSSVerificationRejectsUnknownOrForeignActivity(t *testing.T) {
	s, f, _ := xssFindingFixture(t, "XSS", "Reflected XSS")

	// A real browser step from a different task must not verify this finding.
	otherTask, err := s.m.CreateTask("xss other task", "other", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	otherID := int64(otherTask.ExpID)
	t.Cleanup(func() {
		_, _ = s.m.pg.Exec(`DELETE FROM activity WHERE exploration_id=$1`, otherID)
		if tid, err := strconv.ParseInt(otherTask.ID, 10, 64); err == nil {
			_ = s.m.pg.DeleteTask(tid)
		}
		_, _ = s.m.pg.Exec(`DELETE FROM explorations WHERE id=$1`, otherID)
	})
	var foreignActivity int64
	if err := s.m.pg.QueryRow(`INSERT INTO activity(exploration_id, kind, tool, is_error, summary, detail)
		VALUES ($1,'tool_result','mcp__browser__browser_evaluate',false,'','ARTEX_XSS_FOREIGN_1') RETURNING id`, otherID).Scan(&foreignActivity); err != nil {
		t.Fatal(err)
	}

	for _, activityID := range []int64{foreignActivity, 987654321} {
		msg, isErr := updateReport(t, s, f.NodeID,
			fmt.Sprintf(`,"poe_level":3,"execution_evidence":{"activity_id":%d,"quote":"ARTEX_XSS_FOREIGN_1"}`, activityID))
		if isErr || !strings.Contains(msg, "verification: unverified") {
			t.Fatalf("activity %d: err=%v %q", activityID, isErr, msg)
		}
		_, _, note, _ := storedVerification(t, s, f.FindingID)
		if !strings.Contains(note, "was not found in this task's activity") {
			t.Fatalf("activity %d: note=%q", activityID, note)
		}
	}
}

// A malformed execution_evidence value must leave the report saved and the
// finding unverified; it must not reject the whole write.
func TestXSSVerificationMalformedReceiptStillSavesReport(t *testing.T) {
	s, f, _ := xssFindingFixture(t, "XSS", "Reflected XSS")
	msg, isErr := updateReport(t, s, f.NodeID, `,"poe_level":3,"execution_evidence":"not-an-object"`)
	if isErr || !strings.Contains(msg, "verification: unverified") {
		t.Fatalf("unexpected result: err=%v %q", isErr, msg)
	}
	status, _, note, report := storedVerification(t, s, f.FindingID)
	if status != db.VerificationUnverified || !strings.Contains(note, "execution_evidence must be an object") || report == "" {
		t.Fatalf("stored: status=%s note=%q report=%q", status, note, report)
	}
}

// Non-XSS classes keep the existing quote-based rule: adding the XSS receipt
// rule must not change their verification.
func TestNonXSSVerificationStillUsesResponseQuotes(t *testing.T) {
	s, f, _ := verificationFixture(t, "verification")
	msg, isErr := updateReport(t, s, f.NodeID, `,"poe_level":3,"evidence_quotes":["user admin:  x7"]`)
	if isErr || !strings.Contains(msg, "verification: verified (POE L3)") {
		t.Fatalf("generic finding lost quote-based verification: err=%v %q", isErr, msg)
	}
	if status, _, _, _ := storedVerification(t, s, f.FindingID); status != db.VerificationVerified {
		t.Fatalf("stored status = %s, want verified", status)
	}
}

// XSS still requires POE L3: a browser receipt with a low POE level is not
// enough.
func TestXSSVerificationRequiresPOELevel(t *testing.T) {
	s, f, _ := xssFindingFixture(t, "XSS", "Reflected XSS")
	activityID := seedBrowserReceipt(t, s, findingTaskID(t, s, f.FindingID), "mcp__browser__browser_evaluate",
		`{"expression":"() => window.__xss"}`, `{"result":"ARTEX_XSS_LOWPOE_1"}`, false)
	msg, isErr := updateReport(t, s, f.NodeID,
		fmt.Sprintf(`,"poe_level":2,"execution_evidence":{"activity_id":%d,"quote":"ARTEX_XSS_LOWPOE_1"}`, activityID))
	if isErr || !strings.Contains(msg, "verification: unverified") {
		t.Fatalf("unexpected result: err=%v %q", isErr, msg)
	}
	status, _, note, _ := storedVerification(t, s, f.FindingID)
	if status != db.VerificationUnverified || !strings.Contains(note, "POE L2 below L3") {
		t.Fatalf("stored: status=%s note=%q", status, note)
	}
}

// seedOperatorReply inserts the `user` activity an ask_operator answer produces.
func seedOperatorReply(t *testing.T, s *Server, taskID int64, detail string) int64 {
	t.Helper()
	var expID int64
	if err := s.m.pg.QueryRow(`SELECT exploration_id FROM tasks WHERE id=$1`, taskID).Scan(&expID); err != nil {
		t.Fatalf("task exploration id: %v", err)
	}
	var id int64
	if err := s.m.pg.QueryRow(`INSERT INTO activity(exploration_id, kind, worker, is_error, summary, detail)
		VALUES ($1,'user','user',false,'',$2) RETURNING id`, expID, detail).Scan(&id); err != nil {
		t.Fatalf("insert operator reply: %v", err)
	}
	t.Cleanup(func() { _, _ = s.m.pg.Exec(`DELETE FROM activity WHERE id=$1`, id) })
	return id
}

// The sandbox may have no browser at all; an ask_operator reply that pasted a
// playwright-cli browser run and its observable output is operator input and
// must still verify an XSS finding. This is the exact shape task #6 used for
// its DOM XSS finding.
func TestXSSVerificationOperatorBrowserReplyVerifies(t *testing.T) {
	s, f, _ := xssFindingFixture(t, "DOM_XSS", "DOM-based XSS via search")
	detail := "~ ❯ playwright-cli open \"http://target/#/search?q=<img src=x onerror=alert(document.domain)>\" && sleep 2 && playwright-cli eval \"document.querySelector('#search-result-heading')?.innerHTML\" && playwright-cli close\n" +
		"### Ran Playwright code\n```js\nawait page.goto('http://target/');\n```\n" +
		"- Page URL: http://target/#/search?q=x\n### Error\neval is blocked by an open \"alert\" dialog with message \"target\"; run dialog-accept first.\n"
	activityID := seedOperatorReply(t, s, findingTaskID(t, s, f.FindingID), detail)
	ev, _ := json.Marshal(map[string]any{
		"activity_id": activityID,
		"quote":       `"alert" dialog with message "target"`,
	})
	msg, isErr := updateReport(t, s, f.NodeID, `,"poe_level":3,"execution_evidence":`+string(ev))
	if isErr || !strings.Contains(msg, "verification: verified (POE L3)") {
		t.Fatalf("operator browser reply must verify XSS: err=%v %q", isErr, msg)
	}
	if status, _, _, _ := storedVerification(t, s, f.FindingID); status != db.VerificationVerified {
		t.Fatalf("stored status = %s, want verified", status)
	}
}

func TestXSSVerificationOperatorReplyWithoutBrowserRunRejected(t *testing.T) {
	s, f, _ := xssFindingFixture(t, "XSS", "Reflected XSS")
	activityID := seedOperatorReply(t, s, findingTaskID(t, s, f.FindingID),
		"I looked at the page and I think the alert probably works.")
	ev, _ := json.Marshal(map[string]any{"activity_id": activityID, "quote": "the alert probably works"})
	msg, isErr := updateReport(t, s, f.NodeID, `,"poe_level":3,"execution_evidence":`+string(ev))
	if isErr || !strings.Contains(msg, "verification: unverified") {
		t.Fatalf("operator prose without a browser run must not verify XSS: err=%v %q", isErr, msg)
	}
	status, _, note, _ := storedVerification(t, s, f.FindingID)
	if status != db.VerificationUnverified || !strings.Contains(note, "operator reply without a recorded playwright/browser run") {
		t.Fatalf("stored: status=%s note=%q", status, note)
	}
}

// Operator replies that merely mention the words (or say the command was not
// found) must not verify: both an execution subcommand and pasted Playwright
// output are required.
func TestXSSVerificationOperatorKeywordEchoRejected(t *testing.T) {
	cases := []struct {
		name   string
		detail string
	}{
		{name: "command not found", detail: "playwright-cli: command not found; no alert shown.\nRan Playwright code? no."},
		{name: "echoed output marker", detail: "playwright-cli open http://target/ && echo '### Ran Playwright code'"},
		{name: "page text only", detail: "~ ❯ playwright-cli open http://target/#/search?q=x\n### Page\n- Page URL: http://target/\n### Snapshot\n- text: <img src=x>\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s, f, _ := xssFindingFixture(t, "XSS", "Reflected XSS")
			activityID := seedOperatorReply(t, s, findingTaskID(t, s, f.FindingID), tc.detail)
			quote := "Ran Playwright code"
			if tc.name == "page text only" {
				quote = "Page URL: http://target/"
			}
			if tc.name == "command not found" {
				quote = "no alert shown"
			}
			ev, _ := json.Marshal(map[string]any{"activity_id": activityID, "quote": quote})
			msg, isErr := updateReport(t, s, f.NodeID, `,"poe_level":3,"execution_evidence":`+string(ev))
			if isErr || !strings.Contains(msg, "verification: unverified") {
				t.Fatalf("keyword echo must not verify XSS: err=%v %q", isErr, msg)
			}
			if status, _, _, _ := storedVerification(t, s, f.FindingID); status != db.VerificationUnverified {
				t.Fatalf("stored status = %s, want unverified", status)
			}
		})
	}
}
