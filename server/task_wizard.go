package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/norma/llm"
)

// Create-task wizard: POST /api/tasks/wizard.
//
// The wizard exists because every rule that decides whether a task is dispatchable
// is currently checked AFTER the operator has filled the whole create-task drawer:
// goalGateCheck runs on POST /api/tasks (server.go), round-0 decomposition runs
// after the task row commits (server/goals.go), and the asset scope the decomposer
// registers -- the denominator of coverage -- is derived from the goal/description
// text at that same moment. So a goal that names no target, or that is really a
// plan rather than a deliverable, costs the operator a rejected form or a task
// that explores the wrong thing.
//
// Two layers, deliberately kept apart:
//
//   - Checks run first and are pure Go: the goal gate (goalGateIssues), the hosts
//     the text names, and the asset scope the decomposer would register from that
//     text under its minimal-scope rule. Free, instant, exact, and they work with
//     no LLM configured.
//   - The draft runs second: one non-streaming completion (agent.DraftTaskBrief)
//     rewrites the name/description/goal. Its output is then run back through the
//     SAME checks; if the goal still fails the gate the call is repeated once with
//     the gate's own messages as feedback. The response always reports the checks
//     of the DRAFT, so the UI never has to assume the model complied.
//
// The wizard is a proposal engine: it writes nothing, creates nothing, and the
// operator applies what it likes into the ordinary editable form. Scope is never
// taken from the model -- the preview is derived from the text, so a draft cannot
// widen it.

// wizardTimeout bounds one request end to end. It has to cover TWO completions:
// a slow local model takes ~60s for a full draft (measured on a 9B at 56 tok/s),
// and a draft the goal gate rejects is rewritten once. A shorter budget turned a
// cold first call into "context deadline exceeded" plus a second attempt that
// failed instantly on the already-cancelled context, which surfaced as a
// confusing "failed to resolve endpoint host" (llm_records 8158/8159).
var wizardTimeout = 180 * time.Second

// wizardFakeHostTLDs are file-ish "TLDs" that goalDomainRE happily matches in
// ordinary prose ("app.py", "notes.md"). Hosts ending in one of these are not
// reported as targets; a real host in an unusual TLD is still picked up when the
// operator wrote it as a URL.
var wizardFakeHostTLDs = map[string]bool{
	"py": true, "js": true, "ts": true, "go": true, "rs": true, "rb": true, "sh": true, "bash": true,
	"md": true, "txt": true, "log": true, "json": true, "yaml": true, "yml": true, "toml": true,
	"ini": true, "conf": true, "cfg": true, "lock": true, "mod": true, "sum": true, "env": true,
	"pdf": true, "doc": true, "docx": true, "xls": true, "xlsx": true, "ppt": true, "pptx": true,
	"png": true, "jpg": true, "jpeg": true, "gif": true, "svg": true, "webp": true, "bmp": true,
	"zip": true, "tar": true, "gz": true, "bz2": true, "xz": true, "rar": true, "7z": true,
	"csv": true, "tsv": true, "html": true, "htm": true, "css": true, "xml": true, "php": true,
	"sql": true, "db": true, "sqlite": true, "exe": true, "dll": true, "so": true, "bin": true,
	"iso": true, "img": true, "dmg": true, "apk": true, "jar": true, "war": true, "deb": true,
	"rpm": true, "pem": true, "key": true, "crt": true, "cer": true, "bak": true, "tmp": true,
}

var (
	wizardURLRe  = rawHTTPLinkRe
	wizardCIDRRe = regexp.MustCompile(`\b\d{1,3}(?:\.\d{1,3}){3}/\d{1,2}\b`)
	wizardPortRe = regexp.MustCompile(`:\d{1,5}$`)
	// wizardHostRe matches a whole hostname with every label. goalDomainRE (the
	// gate's) stops after the first two labels -- its match on app.example.com is
	// "app.example" -- which is fine for a yes/no target check but wrong for a scope
	// preview, so the wizard matches whole hosts itself.
	wizardHostRe = regexp.MustCompile(`(?i)\b(?:[a-z0-9][a-z0-9-]{0,61}\.)+[a-z]{2,24}(?::\d{1,5})?(?:/[\x21-\x7e]*)?`)
)

// taskWizardReq is the wizard's request: the operator's plain-language brief
// and/or whatever is already in the form. CheckOnly runs the deterministic
// checks alone (the UI re-checks after the operator edits a draft).
type taskWizardReq struct {
	Intent      string `json:"intent"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Goal        string `json:"goal"`
	CheckOnly   bool   `json:"check_only"`
}

// wizardScopeHint is one asset-scope entry the decomposer would register from
// this text, mirroring the kinds add_task_scope accepts.
type wizardScopeHint struct {
	Kind   string `json:"kind"` // subdomain | root_domain | ip | cidr
	Value  string `json:"value"`
	Reason string `json:"reason"`
}

// wizardChecks is the deterministic verdict on the text a create would carry.
type wizardChecks struct {
	OK             bool              `json:"ok"`
	GoalIssues     []goalIssue       `json:"goal_issues"`
	Targetless     bool              `json:"targetless"`
	Targets        []string          `json:"targets"`
	Scope          []wizardScopeHint `json:"scope"`
	NameLen        int               `json:"name_len"`
	DescriptionLen int               `json:"description_len"`
	GoalLen        int               `json:"goal_len"`
}

// wizardModel names the profile that answered, so the operator can tell a local
// 9B from the model the task itself will run on.
type wizardModel struct {
	ProfileID int64  `json:"profile_id"`
	Name      string `json:"name"`
	Model     string `json:"model"`
}

type taskWizardResp struct {
	Mode     string           `json:"mode"` // draft | check
	Draft    *agent.TaskDraft `json:"draft,omitempty"`
	Checks   wizardChecks     `json:"checks"`
	Warnings []string         `json:"warnings"`
	Attempts int              `json:"attempts,omitempty"`
	Model    *wizardModel     `json:"model,omitempty"`
	Usage    *llm.Usage       `json:"usage,omitempty"`
}

// wizardChecksFor lints the text a create would carry: the goal gate, the hosts
// it names, and the asset scope the decomposer would register.
func wizardChecksFor(name, description, goal string) wizardChecks {
	name, description, goal = strings.TrimSpace(name), strings.TrimSpace(description), strings.TrimSpace(goal)
	issues := goalGateIssues(goal)
	if issues == nil {
		issues = []goalIssue{}
	}
	targets := wizardTargets(goal + "\n" + description)
	checks := wizardChecks{
		OK:             len(issues) == 0,
		GoalIssues:     issues,
		Targetless:     goalTargetless(goal),
		Targets:        targets,
		Scope:          wizardScopeFromText(goal + "\n" + description),
		NameLen:        len([]rune(name)),
		DescriptionLen: len([]rune(description)),
		GoalLen:        len([]rune(goal)),
	}
	if checks.Targets == nil {
		checks.Targets = []string{}
	}
	return checks
}

// wizardTargets returns the network hosts a text names, in order of appearance,
// deduplicated: URL hosts first, then bare hostnames, then IPs. It is the
// "is there anything to aim at" view, not the scope.
func wizardTargets(text string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(host string) {
		host = strings.ToLower(strings.Trim(strings.TrimSpace(host), "[]"))
		host = strings.TrimSuffix(host, ".")
		if host == "" || seen[host] || strings.Contains(host, " ") {
			return
		}
		seen[host] = true
		out = append(out, host)
	}
	for _, raw := range wizardURLRe.FindAllString(text, 16) {
		if u, err := url.Parse(strings.TrimRight(raw, `.,;:'")`)); err == nil && u.Hostname() != "" {
			add(u.Hostname())
		}
	}
	for _, raw := range wizardHostRe.FindAllString(text, 32) {
		host := strings.ToLower(raw)
		// Drop the path first, then the port: a match ends with either.
		if i := strings.IndexAny(host, "/?#"); i >= 0 {
			host = host[:i]
		}
		host = wizardPortRe.ReplaceAllString(host, "")
		if tld := host[strings.LastIndex(host, ".")+1:]; !wizardFakeHostTLDs[tld] {
			add(host)
		}
	}
	for _, raw := range goalIPv4RE.FindAllString(text, 16) {
		add(wizardPortRe.ReplaceAllString(raw, ""))
	}
	if out == nil {
		out = []string{}
	}
	return out
}

// wizardScopeFromText derives the asset scope the goal decomposer would register
// from this text, following goalsScopeTail's minimal-scope rule: a host-bearing
// address registers its full hostname, a bare two-label domain registers as a
// root domain, and nothing is ever widened by inference.
func wizardScopeFromText(text string) []wizardScopeHint {
	out := []wizardScopeHint{}
	seen := map[string]bool{}
	record := func(kind, value, reason string) {
		key := kind + "|" + value
		if value == "" || seen[key] {
			return
		}
		seen[key] = true
		out = append(out, wizardScopeHint{Kind: kind, Value: value, Reason: reason})
	}
	// CIDR ranges first: goalIPv4RE also matches the address part of one.
	cidrSpans := make([]string, 0, 4)
	for _, raw := range wizardCIDRRe.FindAllString(text, 16) {
		prefix, err := netip.ParsePrefix(raw)
		if err != nil {
			continue
		}
		value := prefix.Masked().String()
		cidrSpans = append(cidrSpans, raw)
		record("cidr", value, "the text names the network range "+raw)
	}
	for _, host := range wizardTargets(text) {
		if host == "" {
			continue
		}
		if addr, err := netip.ParseAddr(host); err == nil {
			if addr.Is4() && !wizardCIDRCovered(host, cidrSpans) {
				record("ip", addr.String(), "the text names the IP "+addr.String())
			}
			continue
		}
		labels := strings.Split(host, ".")
		if len(labels) < 2 || strings.EqualFold(host, "localhost") {
			continue
		}
		if len(labels) >= 3 {
			record("subdomain", host, "the text names the host "+host+" (registered as that full hostname, never widened to its root domain)")
			continue
		}
		record("root_domain", host, "the text names the bare domain "+host)
	}
	return out
}

// wizardCIDRCovered reports whether ip already falls inside one of the ranges
// the text stated, so a range is not also recorded as a single-IP scope entry.
func wizardCIDRCovered(ip string, ranges []string) bool {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	for _, raw := range ranges {
		if prefix, err := netip.ParsePrefix(raw); err == nil && prefix.Masked().Contains(addr) {
			return true
		}
	}
	return false
}

// wizardActiveProvider resolves the ACTIVE LLM profile -- the one configured in
// Settings and used when a task pins none. The wizard deliberately has no profile
// parameter: drafting with a model other than the one that will run the task would
// format the brief for a different model's habits, and the operator would have no
// way to tell which text came from which model. ok=false means no usable LLM,
// which is not an error: the caller returns the deterministic checks alone.
func (s *Server) wizardActiveProvider() (llm.Provider, agent.Config, wizardModel, bool) {
	s.cfgMu.Lock()
	prov, cfg, on, name := s.llmDirect, s.llmCfg, s.llmOn, s.llmProf
	s.cfgMu.Unlock()
	if !on || prov == nil {
		return nil, agent.Config{}, wizardModel{}, false
	}
	return prov, cfg, wizardModel{Name: name, Model: cfg.Model}, true
}

func (s *Server) taskWizard(w http.ResponseWriter, r *http.Request) {
	var req taskWizardReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	req.Intent = strings.TrimSpace(req.Intent)
	req.Name = strings.TrimSpace(req.Name)
	req.Description = strings.TrimSpace(req.Description)
	req.Goal = strings.TrimSpace(req.Goal)
	if req.Intent == "" && req.Description == "" && req.Goal == "" {
		writeErr(w, 400, "nothing to draft from: describe the engagement, or type a description or goal first")
		return
	}
	resp := taskWizardResp{Warnings: []string{}}
	if req.CheckOnly {
		resp.Mode = "check"
		resp.Checks = wizardChecksFor(req.Name, req.Description, req.Goal)
		writeJSON(w, 200, resp)
		return
	}
	prov, cfg, model, ok := s.wizardActiveProvider()
	if !ok {
		resp.Mode = "check"
		resp.Checks = wizardChecksFor(req.Name, req.Description, req.Goal)
		resp.Warnings = append(resp.Warnings, "no usable LLM profile is configured, so only the built-in checks ran: fix the fields below by hand, or pick a profile and draft again")
		writeJSON(w, 200, resp)
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), wizardTimeout)
	defer cancel()
	in := agent.TaskDraftInput{
		Intent: req.Intent, Name: req.Name, Description: req.Description, Goal: req.Goal,
		GoalMinLen: goalMinLen,
	}
	var usage llm.Usage
	for attempt := 1; attempt <= 2; attempt++ {
		draft, u, err := agent.DraftTaskBrief(ctx, prov, cfg.MaxTokens, in)
		usage.Add(u)
		resp.Attempts = attempt
		if err != nil {
			log.Printf("[wizard] draft attempt %d failed: %v", attempt, err)
			// A retry is only meaningful while there is time left to make the call:
			// past the deadline the next attempt dies on the cancelled context and its
			// error ("failed to resolve endpoint host") describes nothing the operator
			// can act on.
			if attempt == 1 && ctx.Err() == nil {
				in.Feedback = []string{"Return exactly one JSON object with the fields name, description, goal, goals, constraints and notes. No prose, no code fences."}
				continue
			}
			resp.Mode = "check"
			resp.Checks = wizardChecksFor(req.Name, req.Description, req.Goal)
			if ctx.Err() != nil {
				resp.Warnings = append(resp.Warnings, fmt.Sprintf("the model did not answer within %s, so only the built-in checks ran: draft again, or configure a faster LLM profile (a cold local model needs its first call to load)", wizardTimeout))
			} else {
				resp.Warnings = append(resp.Warnings, "the model did not return a usable draft ("+err.Error()+"), so only the built-in checks ran")
			}
			writeJSON(w, 200, resp)
			return
		}
		draft = wizardSanitizeDraft(draft, req, &resp.Warnings)
		if issues := goalGateIssues(draft.Goal); len(issues) > 0 && attempt == 1 {
			in.Feedback = make([]string, 0, len(issues))
			for _, issue := range issues {
				in.Feedback = append(in.Feedback, issue.Message)
			}
			in.PreviousGoal = draft.Goal
			continue
		}
		resp.Mode = "draft"
		resp.Draft = &draft
		resp.Checks = wizardChecksFor(draft.Name, draft.Description, draft.Goal)
		if len(resp.Checks.GoalIssues) > 0 {
			resp.Warnings = append(resp.Warnings, "the drafted goal still fails the platform's goal gate, so this task would be rejected at creation: fix the goal below and re-check before creating")
		}
		break
	}
	if resp.Draft == nil {
		// The loop exited without a draft only if both attempts errored, which the
		// branch above already answered; keep the response shape valid regardless.
		resp.Mode = "check"
		resp.Checks = wizardChecksFor(req.Name, req.Description, req.Goal)
	}
	if resp.Draft != nil || usage.InputTokens > 0 || usage.OutputTokens > 0 {
		resp.Model = &model
		resp.Usage = &usage
	}
	writeJSON(w, 200, resp)
}

// wizardSanitizeDraft removes the two ways a draft can quietly break the task it
// is written for, recording each removal as a warning for the operator:
//
//   - a [targetless] marker on a task whose operator text names a target (that
//     marker switches the goal gate off entirely, and with it target
//     fingerprinting and the asset scope);
//   - a host the draft introduced that appears nowhere in the operator's text.
//
// It never edits the draft's substance: the operator sees the draft as written.
func wizardSanitizeDraft(draft agent.TaskDraft, req taskWizardReq, warnings *[]string) agent.TaskDraft {
	operatorText := strings.ToLower(strings.Join([]string{req.Intent, req.Name, req.Description, req.Goal}, "\n"))
	if goalTargetless(draft.Goal) && wizardNamesTarget(req.Goal+"\n"+req.Description+"\n"+req.Intent) {
		draft.Goal = strings.TrimSpace(strings.ReplaceAll(draft.Goal, "[targetless]", ""))
		*warnings = append(*warnings, "the draft marked the goal [targetless] although your text names a target: the marker was removed, because it would switch off target fingerprinting and asset scope")
	}
	for _, host := range wizardTargets(draft.Goal + "\n" + draft.Description) {
		if !strings.Contains(operatorText, host) {
			*warnings = append(*warnings, "the draft names "+host+", which appears nowhere in what you wrote: check it before creating")
		}
	}
	return draft
}

// wizardNamesTarget reports whether a text names any dispatchable target.
func wizardNamesTarget(text string) bool {
	return len(wizardTargets(text)) > 0
}
