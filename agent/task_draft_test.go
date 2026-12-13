package agent

import (
	"strings"
	"testing"
)

func TestParseTaskDraftJSON(t *testing.T) {
	good := `{"name":"App admin","description":"Test https://app.example.com/admin.","goal":"` + strings.Repeat("g", 90) + `","goals":[{"text":"a deliverable"}],"constraints":[{"type":"deny","text":"no port scanning"}],"notes":["n1"]}`
	fenced := "```json\n" + good + "\n```"
	draft, ok := parseTaskDraftJSON(fenced)
	if !ok || draft.Name != "App admin" || draft.Goal == "" {
		t.Fatalf("fenced object not parsed: %+v ok=%v", draft, ok)
	}
	// Prose before and after the object is tolerated: the outermost braces win.
	if draft, ok = parseTaskDraftJSON("Here you go:\n" + good + "\nHope that helps."); !ok || draft.Name != "App admin" {
		t.Fatalf("object in prose not parsed: %+v ok=%v", draft, ok)
	}
	// A constraint without a usable type is read as deny, the conservative default.
	draft, ok = parseTaskDraftJSON(`{"goal":"g","constraints":[{"text":"no port scanning"},{"type":"ALLOW","text":"only staging"}]}`)
	if !ok {
		t.Fatal("object not parsed")
	}
	if len(draft.Constraints) != 2 || draft.Constraints[0].Type != "deny" || draft.Constraints[1].Type != "allow" {
		t.Fatalf("constraints = %+v", draft.Constraints)
	}
	if _, ok := parseTaskDraftJSON("no json here"); ok {
		t.Fatal("prose parsed as a draft")
	}
	if _, ok := parseTaskDraftJSON(`{"name":"only a name"}`); ok {
		t.Fatal("an object with neither goal nor description parsed as a draft")
	}
}

func TestDraftUserMessageCarriesFeedbackAndPreviousGoal(t *testing.T) {
	user := draftUserMessage(TaskDraftInput{
		Intent:       "check the portal",
		Goal:         "short goal",
		PreviousGoal: "the rejected goal",
		Feedback:     []string{"goal is too short"},
	})
	for _, want := range []string{"check the portal", "short goal", "the rejected goal", "goal is too short"} {
		if !strings.Contains(user, want) {
			t.Fatalf("user message missing %q: %q", want, user)
		}
	}
	// A first attempt carries no retry scaffolding.
	first := draftUserMessage(TaskDraftInput{Intent: "check the portal"})
	if strings.Contains(first, "rejected") {
		t.Fatalf("first attempt mentions rejection: %q", first)
	}
}
