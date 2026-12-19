package server

import (
	"encoding/json"
	"testing"
)

func TestExecutionEvidenceToolLabel(t *testing.T) {
	cases := []struct {
		name      string
		tool      string
		toolInput string
		want      bool
	}{
		{name: "shared browser evaluate", tool: "browser_evaluate", toolInput: `{"expression":"1+1"}`, want: true},
		{name: "mcp browser navigate is page text, not execution", tool: "mcp__browser__browser_navigate", toolInput: `{"url":"https://x/"}`, want: false},
		{name: "browser snapshot is page text, not execution", tool: "browser_snapshot", toolInput: `{}`, want: false},
		{name: "browser click is not an observable result", tool: "browser_click", toolInput: `{}`, want: false},
		{name: "full mcp browser prefix", tool: "mcp__browser__browser_console_messages", toolInput: `{}`, want: true},
		{name: "browser handle dialog", tool: "browser_handle_dialog", toolInput: `{}`, want: true},
		{name: "browser network requests", tool: "mcp__browser__browser_network_requests", toolInput: `{}`, want: true},
		{name: "browser cookie readback", tool: "browser_cookie_get", toolInput: `{"name":"x"}`, want: true},
		{name: "playwright mcp server", tool: "mcp__playwright__browser_evaluate", toolInput: `{}`, want: true},
		{name: "browser tool through ExecuteExtraTool", tool: "ExecuteExtraTool", toolInput: `{"tool_name":"mcp__browser__browser_evaluate","params":{"expression":"x"}}`, want: true},
		{name: "playwright-cli via Bash", tool: "Bash", toolInput: `{"command":"playwright-cli eval \"document.body.innerText\""}`, want: true},
		{name: "playwright-cli after &&", tool: "Bash", toolInput: `{"command":"cd /workspace && playwright-cli goto https://x/ && playwright-cli eval \"document.title\""}`, want: true},
		{name: "playwright-cli with global flag", tool: "Bash", toolInput: `{"command":"playwright-cli --raw eval \"document.title\""}`, want: true},
		{name: "npx @playwright/cli", tool: "Bash", toolInput: `{"command":"npx -y @playwright/cli eval \"document.title\""}`, want: true},
		{name: "npx playwright test is the test runner", tool: "Bash", toolInput: `{"command":"npx playwright test"}`, want: false},
		{name: "playwright-cli --help is not a run", tool: "Bash", toolInput: `{"command":"playwright-cli --help"}`, want: false},
		{name: "echo playwright-cli open is not a run", tool: "Bash", toolInput: `{"command":"echo playwright-cli open"}`, want: false},
		{name: "shell_open playwright open is page text", tool: "shell_open", toolInput: `{"command":"playwright-cli open https://x/"}`, want: false},
		{name: "shell_open playwright console", tool: "shell_open", toolInput: `{"command":"playwright-cli console"}`, want: true},
		{name: "shell_send playwright text", tool: "shell_send", toolInput: `{"session_id":"s1","text":"playwright-cli eval \"document.title\"\n"}`, want: true},
		{name: "shell_send playwright paste", tool: "shell_send", toolInput: `{"session_id":"s1","paste":"playwright-cli eval \"document.title\""}`, want: true},
		{name: "open only after a preamble does not count", tool: "Bash", toolInput: `{"command":"playwright-cli open https://x/"}`, want: false},
		{name: "snapshot only does not count", tool: "Bash", toolInput: `{"command":"playwright-cli snapshot"}`, want: false},
		{name: "install subcommand is not a run", tool: "Bash", toolInput: `{"command":"playwright-cli install open"}`, want: false},
		{name: "grep argument is not a command", tool: "Bash", toolInput: `{"command":"grep -n \"playwright-cli open\" notes.txt"}`, want: false},
		{name: "cat argument is not a command", tool: "Bash", toolInput: `{"command":"cat -n playwright-cli open"}`, want: false},
		{name: "comment mention is not a command", tool: "Bash", toolInput: `{"command":"true # playwright-cli open http://x/"}`, want: false},
		{name: "python string is not a command", tool: "Bash", toolInput: `{"command":"python3 -c 'print(\"playwright-cli open\")'"}`, want: false},
		{name: "open preamble followed by eval counts", tool: "Bash", toolInput: `{"command":"playwright-cli open https://x/ && playwright-cli eval \"document.title\""}`, want: true},
		{name: "sudo wrapper", tool: "Bash", toolInput: `{"command":"sudo playwright-cli eval \"document.title\""}`, want: true},
		{name: "env assignment prefix", tool: "Bash", toolInput: `{"command":"FOO=bar playwright-cli eval \"document.title\""}`, want: true},
		{name: "timeout wrapper", tool: "Bash", toolInput: `{"command":"timeout 30 playwright-cli eval \"document.title\""}`, want: true},
		{name: "absolute path invocation", tool: "Bash", toolInput: `{"command":"/usr/local/bin/playwright-cli eval \"document.title\""}`, want: true},
		{name: "reading the playwright-cli skill is not a run", tool: "Bash", toolInput: `{"command":"cat skills/playwright-cli/SKILL.md"}`, want: false},
		{name: "path to playwright-cli is not a command", tool: "Bash", toolInput: `{"command":"node node_modules/playwright-cli/cli.js open"}`, want: false},
		{name: "curl is not a browser", tool: "Bash", toolInput: `{"command":"curl -s https://x/?q=probe"}`, want: false},
		{name: "web fetch is not a browser run", tool: "WebFetch", toolInput: `{"url":"https://x/"}`, want: false},
		{name: "ExecuteExtraTool with a non-browser inner", tool: "ExecuteExtraTool", toolInput: `{"tool_name":"shell_open","params":{"command":"curl https://x/"}}`, want: false},
		{name: "empty tool", tool: "", toolInput: ``, want: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := executionEvidenceToolLabel(tc.tool, tc.toolInput) != ""
			if got != tc.want {
				t.Errorf("executionEvidenceToolLabel(%q, %q) labelled=%v, want %v", tc.tool, tc.toolInput, got, tc.want)
			}
		})
	}
}

func TestDecodeFindingExecutionEvidence(t *testing.T) {
	if ev := decodeFindingExecutionEvidence(nil); ev != nil {
		t.Fatalf("nil input: %+v, want nil", ev)
	}
	if ev := decodeFindingExecutionEvidence(json.RawMessage(`null`)); ev != nil {
		t.Fatalf("null input: %+v, want nil", ev)
	}
	ev := decodeFindingExecutionEvidence(json.RawMessage(`{"activity_id":"42","quote":"x"}`))
	if ev == nil || ev.ActivityID != 42 || ev.Quote != "x" || ev.Invalid != "" {
		t.Fatalf("numeric-string activity id: %+v", ev)
	}
	ev = decodeFindingExecutionEvidence(json.RawMessage(`{"activity_id":7,"quote":"y"}`))
	if ev == nil || ev.ActivityID != 7 || ev.Quote != "y" || ev.Invalid != "" {
		t.Fatalf("numeric activity id: %+v", ev)
	}
	ev = decodeFindingExecutionEvidence(json.RawMessage(`"not-an-object"`))
	if ev == nil || ev.Invalid == "" {
		t.Fatalf("malformed receipt must be reported as Invalid: %+v", ev)
	}
}

// Existing databases keep the tool schema they were seeded with. The
// verification schema upgrade must add the new optional execution_evidence
// property without touching the rest of the stored tool row.
func TestSeedFindingVerificationSchemaAddsExecutionEvidence(t *testing.T) {
	s, _, _ := trafficEvidenceServer(t)
	pg := s.m.pg
	tool, err := pg.GetTool("update_finding_report")
	if err != nil || tool == nil {
		t.Fatalf("get update_finding_report: %v", err)
	}
	origSchema, origAgents := tool.Schema, tool.Agents
	var schema map[string]any
	if err := json.Unmarshal(tool.Schema, &schema); err != nil {
		t.Fatal(err)
	}
	props, _ := schema["properties"].(map[string]any)
	if props == nil {
		t.Fatal("stored update_finding_report schema has no properties")
	}
	delete(props, "execution_evidence")
	trimmed, err := json.Marshal(schema)
	if err != nil {
		t.Fatal(err)
	}
	agents, _ := json.Marshal(origAgents)
	if err := pg.UpdateTool(tool.Key, tool.Description, trimmed, agents, tool.Enabled); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = pg.UpdateTool(tool.Key, tool.Description, origSchema, agents, tool.Enabled)
	})

	s.seedFindingVerificationSchema()

	got, err := pg.GetTool("update_finding_report")
	if err != nil || got == nil {
		t.Fatalf("get update_finding_report after seed: %v", err)
	}
	var after map[string]any
	if err := json.Unmarshal(got.Schema, &after); err != nil {
		t.Fatal(err)
	}
	afterProps, _ := after["properties"].(map[string]any)
	if afterProps["execution_evidence"] == nil {
		t.Fatal("seedFindingVerificationSchema did not add execution_evidence to an existing tool schema")
	}
	if afterProps["evidence_quotes"] == nil || afterProps["poe_level"] == nil {
		t.Fatal("seedFindingVerificationSchema dropped existing verification properties")
	}
}
