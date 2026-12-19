---
name: xss-client-side
description: "Invoke this skill when the task is authorized testing for cross-site scripting or client-side script injection in a web application: reflected, stored, and DOM XSS. A reflected payload in an HTML response is only a candidate; a finding becomes verified only with a recorded browser/DOM execution receipt whose output shows the script executed on the target origin, plus POE L3+."
---

# XSS and Client-Side Script Execution

Cross-site scripting is a script-execution finding. A response that echoes your payload is a
reflection candidate, not proof: the browser may escape it, a sanitizer may strip it, a CSP may block
it, or the sink may never feed it to an HTML parser. **Do not report a reflected XSS as confirmed
without executing it in a browser.** ARTEX has a class-specific verification path: XSS cannot reach
`verified` on a response-body quote alone.

## When to use

- User-controlled input is reflected or stored and rendered into HTML, attributes, scripts, templates,
  CSS or a DOM sink; or client-side JS reads URL/hash/storage/postMessage data and writes it to a sink.
- The task involves an XSS payload, a DOM audit, or a scanner flag for reflected, stored or DOM XSS.
- Also read `skills/playwright-cli/SKILL.md`, `skills/finding-evidence/SKILL.md`, and the input
  validation checklist in `skills/api-security/SKILL.md`.

## Boundaries

- In-scope target origins only; do not execute payloads against third-party origins or out-of-scope
  apps.
- No DoS: no alert loops, crypto-mining, infinite loops, or large allocations. No real credential
  theft: use a per-run nonce, your own account, and an inert DOM marker. Do not read or exfiltrate
  other users' cookies or data.
- Stored XSS: write only to data you own or created for the test, use a canary nonce, and remove it
  where possible. Do not persist a payload that would fire for real users unless the engagement
  explicitly authorizes it.
- Blind XSS / review flows: only where the engagement includes that surface; keep the payload inert
  and nonce-bound, and stop once execution is confirmed. Do not attempt privilege escalation beyond
  the authorized minimal proof.
- Self-XSS is not a finding: the victim would have to paste the payload. Social engineering is out of
  scope. A finding needs a delivery path that another user or session reaches.
- The execution receipt must be on an in-scope target origin and in the finding's own task; do not
  point the browser at a local copy or a different host.

## Recon / probe checklist

- [ ] Sources: query/path params, fragment (`location.hash` is never sent to the server), form fields,
      JSON/API responses, cookies, `Referer`/`User-Agent`/other reflected headers, stored fields
      (names, bios, comments, filenames, upload metadata, tickets), `postMessage` data, WebSocket
      frames, `localStorage`/`sessionStorage`/`window.name`.
- [ ] Sinks in client JS: `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `eval`,
      `Function`, string `setTimeout`/`setInterval`, `location`/`src`/`href`, jQuery
      `.html()/.append()/$()`, `dangerouslySetInnerHTML`, `v-html`, `bypassSecurityTrustHtml`,
      template compilation, `srcdoc`. Search bundles and source maps for these and trace the sources.
- [ ] Contexts matter: HTML text, quoted or unquoted attribute, URL attribute (`href`, `src`,
      `action`), inline event handler, `<script>` string or JSON block, CSS, comment, template
      expression. An output safe in HTML text can be unsafe in an attribute or script block.
- [ ] Recon the response: status, Content-Type, `Content-Security-Policy` (header and meta),
      `X-Content-Type-Options`, reflected value position, whether `<`, `>`, `"`, `'`, `&` are HTML
      encoded, and whether the reflection is in a JS string or an attribute.
- [ ] White-box: grep the code/JS for source-to-sink paths; read the sanitizer (DOM/DOMPurify config,
      server HTML sanitizer) and look for a missing sink or permissive option. A sanitizer bypass is
      still only a candidate until executed.
- [ ] Use the browser early: `playwright-cli open <url>`, `snapshot`, `eval`, `console`, `requests`;
      the Playwright MCP tools (`mcp__browser__browser_navigate`, `browser_snapshot`,
      `browser_evaluate`, `browser_console_messages`, `browser_network_requests`).

## Payload families (inert canary)

Use a unique nonce and a harmless effect: set a DOM attribute or log a console line. Prefer a DOM
marker over `alert`; if you use a dialog, put the nonce in its text.

- HTML text context:
  `<svg onload="document.body.dataset.xssCanary='<NONCE>'">`
  `<img src=x onerror="document.body.dataset.xssCanary='<NONCE>'">`
  `<script>document.body.dataset.xssCanary='<NONCE>'</script>`
- Attribute context: `" autofocus onfocus="document.body.dataset.xssCanary='<NONCE>'"`,
  `' onmouseover='document.body.dataset.xssCanary="<NONCE>"'`, or break out with
  `"><img src=x onerror="...">`.
- URL attribute: `javascript:document.body.dataset.xssCanary='<NONCE>'` (needs a click or navigation;
  exercise it in the browser).
- Inside a `<script>` string or JSON: `';document.body.dataset.xssCanary='<NONCE>';//`,
  `</script><script>document.body.dataset.xssCanary='<NONCE>'</script>` (only if the response is
  parsed as HTML; a JSON transport is not).
- DOM XSS: put the payload in the fragment or query that the client source reads, e.g.
  `#<img src=x onerror="document.body.dataset.xssCanary='<NONCE>'">` when `location.hash` reaches
  `innerHTML`; a `postMessage` payload where the listener lacks an origin check; `javascript:` URLs.
- Stored XSS: submit the payload through the stored field, then load the display page in a fresh
  browser context or other role (the victim path) and check the receipt there. Source page and sink
  page may differ.
- Encoding: try the context's encoding variants: HTML entity/numeric, URL encoding (`%3C`), JS
  Unicode escapes, mixed case, null bytes. Do not count a second URL decoding that exists only in
  your notes; the browser must run it.
- CSP: read the policy before tuning. `script-src` with `'unsafe-inline'` allows arbitrary inline;
  a hash or nonce allows only the matching inline script. A strict CSP logs `Refused to execute
  inline script` in the console, and a payload that only runs after disabling CSP is not a finding.
  Allowed script gadgets or JSONP are leads only; confirm with a receipt.
  `Content-Security-Policy-Report-Only` does not block.

## Browser execution: capture the receipt

The receipt is a recorded **browser/DOM execution receipt**: a browser tool result step (or a
`playwright-cli` run via Bash) in this task whose output shows the payload ran on the target origin.
If the sandbox has no browser at all, the operator's `ask_operator` reply that pasted the
playwright-cli / Playwright run and its output is also a valid receipt (it is a `user` activity in
this task's trace).

- `mcp__browser__browser_evaluate` returning the canary: evaluate
  `() => document.body.dataset.xssCanary` or `document.querySelector('[data-xss-canary]')` and get
  your nonce back after the payload fires.
- `mcp__browser__browser_console_messages` showing the console line your payload logged (e.g.
  `XSS_CANARY_<NONCE>`), or the modal-state line of the step that opened a dialog
  (`["alert" dialog with message "<NONCE>"]`).
- `playwright-cli` via Bash: `playwright-cli open "<url with payload>"`, then
  `playwright-cli --raw eval "document.body.dataset.xssCanary"`, or `playwright-cli console` for the
  logged nonce. For a dialog, quote the modal-state output from the step that opened it (before
  `playwright-cli dialog-accept`: the accept step itself returns no result text and is not the
  receipt).
- A cookie readback or an evaluated expression that only the executing script could have produced.
- Only execution/observation tools count as a receipt: evaluate, run-code, console messages,
  dialog, network requests, cookie/local/session storage readbacks. Page-text tools
  (`browser_navigate`, `browser_snapshot`, click) show the reflected page whether or not it ran and
  are not execution receipts.

Steps:

- [ ] **Baseline**: load the page without the payload in a clean browser context and evaluate the
      same expression; it must be empty or absent. Save the output.
- [ ] Deliver the payload through the real route (URL, form, or stored field plus victim load).
- [ ] **Receipt**: run the browser eval or console step; its output must show the nonce, or state that
      only script could create. In the same step check that `location.origin` (or the page URL) is
      the target origin and that the marker is in the intended document or frame, not another tab.
- [ ] Prove the marker is not just the reflected string: evaluate state that only executing JS sets
      (e.g. `document.body.dataset.xssCanary` is absent from the server HTML before execution; a
      cookie set by the script; a console line). "Payload string appears in the DOM/source" is not
      execution.
- [ ] Record the step id (`get_task_worker_trace` or `get_worker_trace`, the `step_id` of the browser
      `tool_result` or of the operator reply) and the exact output text you will quote as the
      receipt. The step must be a successful (`is_error` false) browser/JS tool result in this task,
      or an operator reply (a `user` activity) showing the playwright-cli/browser run and its output.
- [ ] Rerun with a fresh nonce to confirm reproducibility; for stored XSS, reload after the write.
- [ ] Impact extension (optional, bounded): from the same executed context, show what same-origin JS
      can do, e.g. read your own session cookie if not HttpOnly, or call an authenticated endpoint
      for your own account. Do not exfiltrate, do not touch other users, and stop once the receipt
      plus a bounded same-origin effect is recorded.

## Success criteria

A finding is confirmed only when all of these hold:

- [ ] the payload is delivered to an in-scope target origin and reaches an actual sink (reflected,
      stored, or DOM), and
- [ ] a recorded browser/DOM execution receipt in this task shows the script executed in the target
      origin: the browser tool result output contains the nonce, DOM marker or DOM state that only
      the executing script can create (e.g. `mcp__browser__browser_evaluate` returns the canary,
      `browser_console_messages` shows the nonce, `playwright-cli eval` returns it), and
- [ ] a baseline or control run without the payload shows no marker, and
- [ ] the impact is stated as measured, e.g. "1 of 1 clean browser runs executed the payload on the
      target origin; DOM marker present; control absent".

A reflected payload in an HTML response is only a candidate. No browser execution receipt means no
confirmed XSS. If reflection exists but execution is blocked (CSP, encoding, sanitizer, wrong
context), record the candidate or hardening observation and move on; do not call it verified.

## False positives

- **HTML-encoded reflection**: `<` is `&lt;` and the browser shows text; the payload never executes.
- **Wrong context**: payload in `<textarea>`, `<title>`, a comment, JSON `text/plain`, CSS context, or a JS string that is never evaluated; check the actual DOM and caller.
- **Sanitized, blocked, or CSP-enforced**: a sanitizer strips the handler, the CSP logs `Refused to execute inline script`, or the console is clean; CSP report-only and console warnings are not execution.
- **Reflected in an error page or WAF page** not rendered by the app as HTML under the target origin, or escaped; inspect the DOM and origin.
- **Self-XSS**: the payload is entered only by you in your own browser or console (pasted into devtools, evaluated by hand); no victim-reachable path. A payload that only fires after you disable CSP or eval it yourself is not a finding.
- **Payload runs only on a page you control, a `data:` URL, `about:blank`, a local copy, or a spoofed-origin host**, not the target origin; confirm `location.origin` in the receipt.
- **Marker from server HTML, not JS**: the canary value already existed in the raw response or was set by markup rather than by executing script; read a state only JS can create.
- **Dialog, alert, or console line from an unrelated page/frame/extension** or a handler without a nonce; use a unique canary and a negative control.
- **Stale browser state**: a previous test's DOM or localStorage marker survives; use a fresh session and nonce, and a baseline.
- **Stored payload never rendered** on a victim-accessible page (only an admin-only or out-of-scope view); check reachability and authorization.
- **Mutation XSS claims** where the sanitizer output is safe in the real parser; verify in the browser.

## Evidence to reach verified

ARTEX has a class-specific verification path for XSS (vulnclass `xss`, or a finding name containing
XSS or cross-site scripting). To reach `verified`:

- `update_finding_report` requires `poe_level` **3 or 4** (POE L3+ is the minimum) and
  `execution_evidence: {"activity_id": <step_id>, "quote": "<exact text>"}` naming a successful
  browser/JS `tool_result` in this finding's task (a direct browser MCP tool such as
  `mcp__browser__browser_evaluate` or `browser_console_messages`, or `playwright-cli` run through a
  shell tool), with `quote` present verbatim (whitespace-normalized, at least 8 runes) in that
  step's output. The `activity_id` is the trace `step_id` found with `get_task_worker_trace` or
  `get_worker_trace`. When the sandbox has no browser, an operator reply from `ask_operator` (a
  `user` activity) that shows the playwright-cli/Playwright run and its output is accepted the same
  way: cite that reply's `step_id` and quote its output.
- **A reflected response-body quote alone does not verify XSS.** Do not pass only `evidence_quotes`
  from the reflected HTML; that is the candidate. Pass the browser execution receipt as
  `execution_evidence`. Supporting `evidence_quotes` are exact quotes copied verbatim from the
  bound proof or verification response body; they cannot replace the execution receipt.
- Still bind the real traffic with `bind_finding_traffic` (delivery request/response as baseline and
  proof) and report via `report_finding` with `vulnclass: xss` before the report write; this is for
  goal proof and retention, not a verification requirement — XSS verification reads only
  `execution_evidence` plus `poe_level`. A DOM XSS may have no server-side reflection, but the
  browser receipt still has to come from this task's own trace. Read the current `evidence_version`
  via `get_finding_traffic` before `update_finding_report`.
- Record the receipt first when it is a tool result: `record_fact` with `source=tool_output` quoting
  the exact tool output (`provenance` is server-computed). For an operator reply use
  `source=operator_input` and quote the reply — a `tool_output` fact only binds to recorded
  `tool_result` activity. Cite the activity or step id in the report.
- Never fabricate an activity id or quote; if the receipt is weak, leave the finding unverified.
- State the proof basis (`executed-live`) and measured impact (executed in 1 of 1 clean runs; DOM
  marker `<NONCE>`; baseline 0). Do not inflate to account takeover without same-origin action
  evidence; report the script execution you measured.

## Completion self-check

- [ ] baseline and payload runs in a clean browser; negative control recorded
- [ ] browser/DOM execution receipt captured (browser tool result, playwright-cli via Bash, or an
      operator `ask_operator` reply showing the browser run); step id recorded; quote exact; origin
      is in scope
- [ ] `execution_evidence {activity_id, quote}` passed with `poe_level` at least 3; a reflected-body
      quote was not used as the sole proof
- [ ] traffic bound, report written, no real-user data, no DoS, no self-XSS claimed
