package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"iter"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/norma/llm"
)

// wizardFakeProvider answers each Complete with the next scripted reply, so a
// test can assert exactly what the wizard sends on a retry.
type wizardFakeProvider struct {
	replies  []string
	errs     []error
	requests []llm.CompletionRequest
	// delay makes Complete block like a slow model (until the call is cancelled),
	// for the deadline path.
	delay time.Duration
}

func (p *wizardFakeProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(func(llm.StreamEvent, error) bool) {}
}

func (p *wizardFakeProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.requests = append(p.requests, req)
	if p.delay > 0 {
		select {
		case <-time.After(p.delay):
		case <-ctx.Done():
			return llm.Message{}, "", llm.Usage{}, ctx.Err()
		}
	}
	i := len(p.requests) - 1
	if i < len(p.errs) && p.errs[i] != nil {
		return llm.Message{}, "", llm.Usage{}, p.errs[i]
	}
	text := ""
	switch {
	case i < len(p.replies):
		text = p.replies[i]
	case len(p.replies) > 0:
		text = p.replies[len(p.replies)-1]
	}
	msg := llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock(text)}}
	return msg, "end_turn", llm.Usage{InputTokens: 11, OutputTokens: 7}, nil
}

// wizardTestServer is the minimal Server the handler needs: an active provider and
// nothing else (the wizard has no profile parameter and touches no database).
func wizardTestServer(p llm.Provider) *Server {
	s := &Server{ctx: context.Background()}
	if p != nil {
		s.llmOn = true
		s.llmDirect = p
		s.llmCfg = agent.Config{Model: "fixture-model"}
		s.llmProf = "Fixture profile"
	}
	return s
}

func callWizard(t *testing.T, s *Server, body any) (int, taskWizardResp) {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	s.taskWizard(rec, httptest.NewRequest(http.MethodPost, "/api/tasks/wizard", bytes.NewReader(raw)))
	var resp taskWizardResp
	if rec.Body.Len() > 0 {
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("decode response %q: %v", rec.Body.String(), err)
		}
	}
	return rec.Code, resp
}

func wizardIssueCodes(issues []goalIssue) []string {
	out := make([]string, 0, len(issues))
	for _, issue := range issues {
		out = append(out, issue.Code)
	}
	return out
}

func wizardScopePairs(hints []wizardScopeHint) []string {
	out := make([]string, 0, len(hints))
	for _, h := range hints {
		out = append(out, h.Kind+"="+h.Value)
	}
	return out
}

const (
	wizardGoodGoal = "Prove unauthenticated access to the admin console at https://app.example.com/admin by reading another tenant's invoice, and record the request and response as evidence before stopping."
	wizardThinGoal = "check the admin console"
)

func wizardDraftJSON(goal, description string, name string) string {
	return `{"name":"` + name + `","description":"` + description + `","goal":"` + goal + `","goals":[{"text":"` + goal + `","vulnclass":"Broken Access Control"}],"constraints":[{"type":"deny","text":"do not brute force"}],"notes":["added the target"]}`
}

func TestWizardChecksForGoalGate(t *testing.T) {
	cases := []struct {
		name       string
		goal       string
		wantCodes  []string
		wantOK     bool
		wantScope  []string
		targetless bool
	}{
		{
			name:      "good url goal",
			goal:      wizardGoodGoal,
			wantOK:    true,
			wantScope: []string{"subdomain=app.example.com"},
		},
		{
			name:      "thin goal fails both checks",
			goal:      wizardThinGoal,
			wantCodes: []string{goalIssueTooShort, goalIssueNoTarget},
		},
		{
			name:      "bare domain is a root domain",
			goal:      strings.Repeat("probe ", 20) + "example.org for exposed debug endpoints and record what returns.",
			wantOK:    true,
			wantScope: []string{"root_domain=example.org"},
		},
		{
			name:      "ip goal",
			goal:      strings.Repeat("recon ", 15) + "10.0.0.5 and map every listening service before any test runs.",
			wantOK:    true,
			wantScope: []string{"ip=10.0.0.5"},
		},
		{
			name:      "cidr goal is not also recorded as a single ip",
			goal:      strings.Repeat("sweep ", 15) + "the range 10.0.7.0/24 for unauthenticated management endpoints.",
			wantOK:    true,
			wantScope: []string{"cidr=10.0.7.0/24"},
		},
		{
			name:       "targetless marker opts out",
			goal:       "[targetless] " + strings.Repeat("summarize ", 10) + "the attached notes into a prioritized list.",
			wantOK:     true,
			targetless: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			checks := wizardChecksFor("", "", tc.goal)
			if checks.OK != tc.wantOK {
				t.Fatalf("ok = %v, want %v (issues %v)", checks.OK, tc.wantOK, wizardIssueCodes(checks.GoalIssues))
			}
			if got, want := strings.Join(wizardIssueCodes(checks.GoalIssues), ","), strings.Join(tc.wantCodes, ","); got != want {
				t.Fatalf("issue codes = %q, want %q", got, want)
			}
			if got, want := strings.Join(wizardScopePairs(checks.Scope), ","), strings.Join(tc.wantScope, ","); got != want {
				t.Fatalf("scope = %q, want %q", got, want)
			}
			if checks.Targetless != tc.targetless {
				t.Fatalf("targetless = %v, want %v", checks.Targetless, tc.targetless)
			}
		})
	}
}

func TestWizardTargetsIgnoreFileLikeExtensions(t *testing.T) {
	text := "Read app.py, notes.md and deploy.sh, then test the portal at https://portal.example.com:8443/login with user root."
	targets := wizardTargets(text)
	if len(targets) != 1 || targets[0] != "portal.example.com" {
		t.Fatalf("targets = %v, want [portal.example.com]", targets)
	}
	// The file names must not leak into the scope preview either.
	for _, hint := range wizardScopeFromText(text) {
		if strings.HasSuffix(hint.Value, ".py") || strings.HasSuffix(hint.Value, ".md") || strings.HasSuffix(hint.Value, ".sh") {
			t.Fatalf("file name recorded as scope: %+v", hint)
		}
	}
}

func TestTaskWizardCheckOnlyNeedsNoLLM(t *testing.T) {
	code, resp := callWizard(t, wizardTestServer(nil), taskWizardReq{Goal: wizardThinGoal, CheckOnly: true})
	if code != http.StatusOK || resp.Mode != "check" {
		t.Fatalf("code/mode = %d/%q", code, resp.Mode)
	}
	if resp.Draft != nil || resp.Model != nil {
		t.Fatalf("check-only returned a draft or model: %+v %+v", resp.Draft, resp.Model)
	}
	if got := strings.Join(wizardIssueCodes(resp.Checks.GoalIssues), ","); got != goalIssueTooShort+","+goalIssueNoTarget {
		t.Fatalf("issues = %q", got)
	}
}

func TestTaskWizardDraftsWithActiveProfile(t *testing.T) {
	p := &wizardFakeProvider{replies: []string{wizardDraftJSON(wizardGoodGoal, "Test https://app.example.com for unauthenticated admin access. Do not brute force.", "App admin — unauth access")}}
	code, resp := callWizard(t, wizardTestServer(p), taskWizardReq{
		Intent:      "see if the app admin console is open to the internet",
		Description: "https://app.example.com is a customer portal",
	})
	if code != http.StatusOK || resp.Mode != "draft" {
		t.Fatalf("code/mode = %d/%q warnings=%v", code, resp.Mode, resp.Warnings)
	}
	if resp.Draft == nil || resp.Draft.Goal != wizardGoodGoal {
		t.Fatalf("draft = %+v", resp.Draft)
	}
	if !resp.Checks.OK {
		t.Fatalf("draft goal failed the gate: %v", wizardIssueCodes(resp.Checks.GoalIssues))
	}
	if resp.Attempts != 1 {
		t.Fatalf("attempts = %d", resp.Attempts)
	}
	if resp.Model == nil || resp.Model.Name != "Fixture profile" || resp.Model.Model != "fixture-model" {
		t.Fatalf("model = %+v", resp.Model)
	}
	if resp.Usage == nil || resp.Usage.InputTokens == 0 {
		t.Fatalf("usage = %+v", resp.Usage)
	}
	if len(p.requests) != 1 {
		t.Fatalf("provider calls = %d, want 1", len(p.requests))
	}
	// The operator's material must reach the model, and the gate's floor must be
	// stated in the system prompt so the two cannot drift.
	user := p.requests[0].Messages[0].Text()
	if !strings.Contains(user, "customer portal") || !strings.Contains(user, "open to the internet") {
		t.Fatalf("user message missing operator material: %q", user)
	}
	if sys := strings.Join(p.requests[0].System, "\n"); !strings.Contains(sys, "80") {
		t.Fatalf("system prompt does not state the goal-gate floor: %q", sys)
	}
}

func TestTaskWizardRetriesAGoalTheGateRejects(t *testing.T) {
	p := &wizardFakeProvider{replies: []string{
		wizardDraftJSON(wizardThinGoal, "Test the admin console.", "Admin check"),
		wizardDraftJSON(wizardGoodGoal, "Test https://app.example.com for unauthenticated admin access.", "App admin — unauth access"),
	}}
	code, resp := callWizard(t, wizardTestServer(p), taskWizardReq{Goal: wizardGoodGoal})
	if code != http.StatusOK || resp.Mode != "draft" {
		t.Fatalf("code/mode = %d/%q warnings=%v", code, resp.Mode, resp.Warnings)
	}
	if resp.Attempts != 2 || len(p.requests) != 2 {
		t.Fatalf("attempts = %d, provider calls = %d", resp.Attempts, len(p.requests))
	}
	retry := p.requests[1].Messages[0].Text()
	if !strings.Contains(retry, goalMsgTooShort) || !strings.Contains(retry, goalMsgNoTarget) {
		t.Fatalf("retry did not carry the gate messages: %q", retry)
	}
	if !strings.Contains(retry, wizardThinGoal) {
		t.Fatalf("retry did not show the rejected goal back: %q", retry)
	}
}

func TestTaskWizardReportsAGoalThatStillFails(t *testing.T) {
	p := &wizardFakeProvider{replies: []string{
		wizardDraftJSON(wizardThinGoal, "Test the admin console.", "Admin check"),
	}}
	code, resp := callWizard(t, wizardTestServer(p), taskWizardReq{Goal: wizardThinGoal})
	if code != http.StatusOK || resp.Mode != "draft" {
		t.Fatalf("code/mode = %d/%q", code, resp.Mode)
	}
	if resp.Checks.OK || len(resp.Checks.GoalIssues) == 0 {
		t.Fatalf("checks passed a goal the gate rejects: %+v", resp.Checks)
	}
	if len(resp.Warnings) == 0 {
		t.Fatal("no warning for a draft that cannot be created")
	}
}

func TestTaskWizardStripsTargetlessMarkerOnATaskWithATarget(t *testing.T) {
	marked := "[targetless] " + wizardGoodGoal
	p := &wizardFakeProvider{replies: []string{wizardDraftJSON(marked, "Test https://app.example.com for unauthenticated admin access.", "Admin")}}
	_, resp := callWizard(t, wizardTestServer(p), taskWizardReq{Goal: wizardGoodGoal})
	if resp.Draft == nil {
		t.Fatal("no draft")
	}
	if strings.Contains(resp.Draft.Goal, "[targetless]") {
		t.Fatalf("marker survived: %q", resp.Draft.Goal)
	}
	if !containsWarning(resp.Warnings, "targetless") {
		t.Fatalf("no warning about the removed marker: %v", resp.Warnings)
	}
}

func TestTaskWizardWarnsAboutAHostTheOperatorNeverWrote(t *testing.T) {
	invented := strings.Replace(wizardGoodGoal, "app.example.com", "staging.example.net", 1)
	p := &wizardFakeProvider{replies: []string{wizardDraftJSON(invented, "Test https://staging.example.net/admin for unauthenticated access.", "Admin")}}
	_, resp := callWizard(t, wizardTestServer(p), taskWizardReq{Goal: wizardGoodGoal})
	if !containsWarning(resp.Warnings, "staging.example.net") {
		t.Fatalf("no warning about the invented host: %v", resp.Warnings)
	}
}

func TestTaskWizardFallsBackToChecksOnContractFailure(t *testing.T) {
	p := &wizardFakeProvider{replies: []string{"Sure! Here is a task for you.", "Still prose."}}
	code, resp := callWizard(t, wizardTestServer(p), taskWizardReq{Goal: wizardGoodGoal})
	if code != http.StatusOK || resp.Mode != "check" {
		t.Fatalf("code/mode = %d/%q", code, resp.Mode)
	}
	if resp.Draft != nil {
		t.Fatalf("draft returned after a contract failure: %+v", resp.Draft)
	}
	if !containsWarning(resp.Warnings, "did not return a usable draft") {
		t.Fatalf("warnings = %v", resp.Warnings)
	}
	if len(p.requests) != 2 {
		t.Fatalf("provider calls = %d, want 2", len(p.requests))
	}
}

func TestTaskWizardRetriesATransportError(t *testing.T) {
	p := &wizardFakeProvider{
		errs:    []error{errors.New("upstream 502"), nil},
		replies: []string{"", wizardDraftJSON(wizardGoodGoal, "Test https://app.example.com for unauthenticated admin access.", "Admin")},
	}
	_, resp := callWizard(t, wizardTestServer(p), taskWizardReq{Goal: wizardGoodGoal})
	if resp.Draft == nil || resp.Attempts != 2 {
		t.Fatalf("attempts = %d draft = %+v warnings = %v", resp.Attempts, resp.Draft, resp.Warnings)
	}
}

// TestTaskWizardReportsASlowModelHonestly pins the deadline path: a call the
// deadline killed must not be retried (the next attempt would die on the already
// cancelled context and report "failed to resolve endpoint host", which describes
// nothing the operator can act on: llm_records 8158/8159 in the live panel).
func TestTaskWizardReportsASlowModelHonestly(t *testing.T) {
	old := wizardTimeout
	wizardTimeout = 80 * time.Millisecond
	t.Cleanup(func() { wizardTimeout = old })

	p := &wizardFakeProvider{delay: 5 * time.Second}
	code, resp := callWizard(t, wizardTestServer(p), taskWizardReq{Goal: wizardGoodGoal})
	if code != http.StatusOK || resp.Mode != "check" {
		t.Fatalf("code/mode = %d/%q warnings=%v", code, resp.Mode, resp.Warnings)
	}
	if len(p.requests) != 1 || resp.Attempts != 1 {
		t.Fatalf("a timed-out call was retried: calls=%d attempts=%d", len(p.requests), resp.Attempts)
	}
	if !containsWarning(resp.Warnings, "did not answer within") {
		t.Fatalf("warnings do not name the timeout: %v", resp.Warnings)
	}
	if containsWarning(resp.Warnings, "resolve") {
		t.Fatalf("the cancelled-context error leaked to the operator: %v", resp.Warnings)
	}
}

func TestTaskWizardWithoutAnLLMReturnsChecks(t *testing.T) {
	code, resp := callWizard(t, wizardTestServer(nil), taskWizardReq{Goal: wizardGoodGoal})
	if code != http.StatusOK || resp.Mode != "check" {
		t.Fatalf("code/mode = %d/%q", code, resp.Mode)
	}
	if resp.Draft != nil || !resp.Checks.OK {
		t.Fatalf("draft = %+v checks = %+v", resp.Draft, resp.Checks)
	}
	if !containsWarning(resp.Warnings, "no usable LLM profile") {
		t.Fatalf("warnings = %v", resp.Warnings)
	}
}

func TestTaskWizardRejectsAnEmptyRequest(t *testing.T) {
	code, _ := callWizard(t, wizardTestServer(nil), taskWizardReq{})
	if code != http.StatusBadRequest {
		t.Fatalf("code = %d, want 400", code)
	}
}

func containsWarning(warnings []string, needle string) bool {
	for _, w := range warnings {
		if strings.Contains(w, needle) {
			return true
		}
	}
	return false
}
