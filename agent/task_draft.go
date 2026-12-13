package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/Autumn-27/norma/llm"
)

// taskDraftDefaultTmpl is the system prompt of the create-task wizard: it turns
// an operator's plain-language brief (and whatever they already typed into the
// form) into a task name, description and goal that the rest of the pipeline can
// dispatch from.
//
// It restates the rules that already govern task creation and round-0 goal
// decomposition (server/goal_gate.go, goalsDefaultTmpl, goalsScopeTail) because
// the wizard's whole point is to satisfy them BEFORE the operator submits:
//   - the goal gate rejects a goal under {{.GoalMinLen}} chars or one naming no
//     concrete target, and it runs at create time, after the form is filled;
//   - the goal decomposer treats recon/steps/exploitation means as non-goals, so
//     a goal phrased as a plan produces thin or invented goal nodes;
//   - the decomposer registers the asset scope out of this text with a
//     minimal-scope rule, so a goal that names a vague or wrong host quietly
//     registers the wrong denominator for coverage.
//
// The model only ever REWRITES operator-supplied text. It is never allowed to
// add a host, a credential or a target the operator did not write: the server
// derives the scope preview from the text deterministically and drops nothing,
// it simply does not trust this prompt with scope.
const taskDraftDefaultTmpl = `You are the create-task wizard for ARTEX, a penetration-testing platform. You receive an operator's brief and/or the half-typed fields of a new task, and you return a task name, description and goal that the platform can dispatch from without further interpretation.

**Hard rules (these are enforced by code — a draft that breaks them is rejected and you will be asked again)**

1. ` + "`goal`" + ` states ONE final, verifiable deliverable. It is not a plan, not a phase, not a tool list.
   - Forbidden as the goal: reconnaissance, endpoint enumeration, "scan and then…", "check whether… and if so…", attack steps, exploitation means, verification steps, report-writing steps, restating the description.
   - Allowed shape: the attacker outcome that ends the engagement — the data actually returned, the access actually obtained, the command actually executed.
2. ` + "`goal`" + ` names the concrete target exactly as the operator wrote it: the URL, host, IP, host:port or absolute path. Copy it verbatim; never shorten a subdomain to its root domain, never translate a host into a description of it.
3. ` + "`goal`" + ` is at least {{.GoalMinLen}} characters. If you cannot reach that without padding, the operator's request is under-specified — say so in ` + "`notes`" + ` instead of padding.
4. If the task is genuinely target-less (pure analysis over material the operator supplied), the goal must contain the literal marker ` + "`[targetless]`" + `. Only use it when the operator's task has no network target at all.
5. ` + "`description`" + ` is a working brief for the agents that will do the work — not a record of the conversation and not a report about the operator.
   - Write it TO the workers, in the imperative or the second person ("Test …", "The target is …", "Start unauthenticated."). Plain prose, no headings.
   - **Never narrate the operator or the request**: no "The operator asked…", "The operator states…", "The operator supplied no…". The operator already knows what they asked for; the agents have never seen the conversation.
   - **Never list what the operator did not say.** An absence is not a constraint, and phrasing one as a fact reads like permission: "the operator gave no list of forbidden operations" invites exactly that. If a limit, a credential or an authorization matters and was not stated, leave it out of the description and raise it once in ` + "`notes`" + `.
   - Include only what changes what a worker does: the target, what it is, what is already known about it, the constraints that WERE stated, and the credentials if any. Two or three sentences is usually right; length is not thoroughness.
   - Never invent facts.
6. ` + "`name`" + ` is a short recognizable label (no more than 80 characters), e.g. "Acme portal — auth bypass". It never carries the target's full URL.
7. ` + "`goals`" + ` lists the final deliverables the goal decomposes into: usually exactly one, more only when the operator named independent deliverables. Each entry is a deliverable, never a step.
8. ` + "`constraints`" + ` lists only operating constraints the operator explicitly stated or unmistakably implied. Quote their wording. If they stated none, return an empty array — never invent a constraint, and never invent a permission.
9. **Never invent anything**: no host, domain, IP, URL, credential, CVE, port or scope entry the operator did not write. Keep the scope minimal — the one target they named, not its whole domain.

**Output**: exactly one JSON object, no prose before or after, no code fences. Fields:

{"name": "...", "description": "...", "goal": "...",
 "goals": [{"text": "...", "vulnclass": "..."}],
 "constraints": [{"type": "deny|allow", "text": "..."}],
 "notes": ["..."]}

` + "`vulnclass`" + ` is the vulnerability class a goal maps to (e.g. "SQL Injection", "IDOR"), empty for business-logic or information goals. ` + "`notes`" + ` holds at most four short bullets: what you changed and why, plus anything the operator still needs to specify. Write every field in the language the operator used.`

// ErrTaskDraftContract reports a reply that did not carry a parseable JSON draft.
var ErrTaskDraftContract = errors.New("the model did not return a JSON task draft")

// TaskDraftGoal is one deliverable the goal decomposes into.
type TaskDraftGoal struct {
	Text      string `json:"text"`
	VulnClass string `json:"vulnclass,omitempty"`
}

// TaskDraftConstraint is one operating constraint the draft recognized.
type TaskDraftConstraint struct {
	Type string `json:"type"` // deny | allow
	Text string `json:"text"`
}

// TaskDraft is what the wizard returns: the three form fields plus the
// interpretation the operator can sanity-check before creating the task.
// It is a proposal only — nothing here is written to the database.
type TaskDraft struct {
	Name        string                `json:"name"`
	Description string                `json:"description"`
	Goal        string                `json:"goal"`
	Goals       []TaskDraftGoal       `json:"goals"`
	Constraints []TaskDraftConstraint `json:"constraints"`
	Notes       []string              `json:"notes"`
}

// TaskDraftInput is one request to the wizard.
type TaskDraftInput struct {
	Intent      string // the operator's plain-language brief, if they wrote one
	Name        string // current form contents (may be empty)
	Description string
	Goal        string
	// GoalMinLen is the server's goal-gate floor, passed in so the prompt and
	// the gate cannot drift apart.
	GoalMinLen int
	// Feedback carries the deterministic problems found in the previous attempt
	// (goal-gate issue messages). Empty on the first call.
	Feedback []string
	// PreviousGoal is the rejected goal of the previous attempt, shown back to the
	// model so the rewrite is a repair rather than a fresh guess.
	PreviousGoal string
}

// TaskDraftVars are the prompt's template variables.
type TaskDraftVars struct {
	GoalMinLen int
}

// draftUserMessage renders the user turn: the operator's material, then any
// feedback from the previous attempt.
func draftUserMessage(in TaskDraftInput) string {
	var b strings.Builder
	write := func(label, value string) {
		if v := strings.TrimSpace(value); v != "" {
			b.WriteString(label)
			b.WriteString("\n")
			b.WriteString(v)
			b.WriteString("\n\n")
		}
	}
	write("Operator brief (plain language, may be rough):", in.Intent)
	write("Task name already in the form:", in.Name)
	write("Description already in the form:", in.Description)
	write("Goal already in the form:", in.Goal)
	if len(in.Feedback) > 0 {
		if prev := strings.TrimSpace(in.PreviousGoal); prev != "" {
			b.WriteString("Your previous goal (rejected):\n")
			b.WriteString(prev)
			b.WriteString("\n\n")
		}
		b.WriteString("That draft was rejected by the platform's goal gate. Problems:\n")
		for _, f := range in.Feedback {
			b.WriteString("- ")
			b.WriteString(strings.TrimSpace(f))
			b.WriteString("\n")
		}
		b.WriteString("\nRewrite it so every problem above is gone. Return the whole JSON object again.\n")
	}
	return strings.TrimSpace(b.String())
}

// DraftTaskBrief makes ONE non-streaming completion and parses the JSON draft.
// It does not retry and does not validate against the goal gate: the caller owns
// both, because the gate lives in the server package and the retry decision needs
// the gate's messages.
func DraftTaskBrief(ctx context.Context, prov llm.Provider, maxTokens int, in TaskDraftInput) (TaskDraft, llm.Usage, error) {
	var draft TaskDraft
	if prov == nil {
		return draft, llm.Usage{}, errors.New("task draft requires an LLM provider")
	}
	minLen := in.GoalMinLen
	if minLen <= 0 {
		minLen = 80
	}
	sys := renderSystem("task_wizard", taskDraftDefaultTmpl, TaskDraftVars{GoalMinLen: minLen})
	temperature := 0.2
	req := llm.CompletionRequest{
		System:      []string{sys},
		Messages:    []llm.Message{llm.UserText(draftUserMessage(in))},
		MaxTokens:   maxTokens,
		Temperature: &temperature,
	}
	msg, _, usage, err := prov.Complete(ctx, req)
	if err != nil {
		return draft, usage, err
	}
	if ctx.Err() != nil {
		return draft, usage, ctx.Err()
	}
	text := msg.Text()
	if strings.TrimSpace(text) == "" {
		return draft, usage, ErrTaskDraftContract
	}
	// Some models wrap the object in a fence or add a sentence despite the
	// instruction; take the outermost object rather than failing the operator.
	if parsed, ok := parseTaskDraftJSON(text); ok {
		return parsed, usage, nil
	}
	return draft, usage, fmt.Errorf("%w: reply began with %q", ErrTaskDraftContract, firstRunes(text, 160))
}

// parseTaskDraftJSON accepts a bare object, a fenced object, or an object
// surrounded by prose. It returns false when no object parses.
func parseTaskDraftJSON(text string) (TaskDraft, bool) {
	var draft TaskDraft
	start := strings.Index(text, "{")
	end := strings.LastIndex(text, "}")
	if start < 0 || end <= start {
		return draft, false
	}
	if err := json.Unmarshal([]byte(text[start:end+1]), &draft); err != nil {
		return draft, false
	}
	draft.Name = strings.TrimSpace(draft.Name)
	draft.Description = strings.TrimSpace(draft.Description)
	draft.Goal = strings.TrimSpace(draft.Goal)
	if draft.Goal == "" && draft.Description == "" {
		return draft, false
	}
	// Drop non-goals rather than letting a blank entry reach the UI.
	goals := make([]TaskDraftGoal, 0, len(draft.Goals))
	for _, g := range draft.Goals {
		if text := strings.TrimSpace(g.Text); text != "" {
			goals = append(goals, TaskDraftGoal{Text: text, VulnClass: strings.TrimSpace(g.VulnClass)})
		}
	}
	draft.Goals = goals
	constraints := make([]TaskDraftConstraint, 0, len(draft.Constraints))
	for _, c := range draft.Constraints {
		text := strings.TrimSpace(c.Text)
		if text == "" {
			continue
		}
		kind := strings.ToLower(strings.TrimSpace(c.Type))
		if kind != "allow" {
			// Unknown or missing type: deny is the conservative reading, the same
			// default the decomposer applies when it cannot tell.
			kind = "deny"
		}
		constraints = append(constraints, TaskDraftConstraint{Type: kind, Text: text})
	}
	draft.Constraints = constraints
	notes := make([]string, 0, len(draft.Notes))
	for _, n := range draft.Notes {
		if text := strings.TrimSpace(n); text != "" {
			notes = append(notes, text)
		}
	}
	if len(notes) > 4 {
		notes = notes[:4]
	}
	draft.Notes = notes
	return draft, true
}

// firstRunes returns at most n leading runes of s, for error text.
func firstRunes(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n])
}
