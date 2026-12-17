# Target browser User-Agent pool

`ARTEX_TARGET_BROWSER_USER_AGENTS` assigns each task a browser-style User-Agent
from a pool. It complements `ARTEX_TARGET_USER_AGENT`: that variable sets one
fixed User-Agent for every request, while the pool rotates the value across
tasks and keeps one value stable for the whole task.

## Configure

Set the variable in the deployment environment (for Docker, `.env`) and
recreate the `artex` service so the process reads it:

| Value | Effect |
| --- | --- |
| unset, empty or `off` | disabled (default) |
| `default` | the built-in desktop Chrome, Edge, Firefox and Safari pool in `egress/browserua.go` |
| any other text | a custom pool of literal User-Agent values separated by `\|` or a newline |

Each entry is trimmed and must be at most 256 bytes with no control characters.
Invalid entries are dropped; a list with no valid entry disables the pool.

The built-in list uses the latest desktop strings from the
[useragents.me weekly data](https://useragents.me/api) for 2026-12-06 to
2026-12-13 (Chrome, Edge, Firefox and Safari) plus that week's most-observed
Chrome/126 Windows string. Refresh the list with the data, or use a custom list.

## Selection and coverage

A task gets one pool entry chosen from a SHA-256 hash of its task id. The choice
is stable across requests and restarts, and different tasks rotate through the
pool. It is not random per request: a browser normally keeps one User-Agent for
its session.

The value is used by the same egress-wrapped target requests as
`ARTEX_TARGET_USER_AGENT` — HTTP custom tools and the enrichment probe — when
the request has no User-Agent. The shared Chromium browser, when enabled with
`ARTEX_SHARED_BROWSER=true`, also gets the task's variant in its `--user-agent`
launch argument. Operator and chat-session browser scopes do not use the pool.
The pool applies even when the noise profile is `off`; pacing and User-Agent
selection are independent. With a noise profile off, the single
`ARTEX_TARGET_USER_AGENT` still applies only through a profile, as before.

Precedence for a target request:

1. an explicit non-empty `User-Agent` request header
2. the `task_user_agents` assessment label, on a listed origin
3. the task's `ARTEX_TARGET_BROWSER_USER_AGENTS` variant
4. `ARTEX_TARGET_USER_AGENT`, when a noise profile is active
5. the Go transport default

An explicitly empty `User-Agent` header still suppresses the assessment label;
like the existing single target setting, the pool can then fill it.

WebFetch uses Norma's own `norma/0.4` User-Agent. Shell commands, scanners,
MCP, model and search providers, and other direct clients set their own
User-Agents and are outside the pool. A private headless browser (the fallback
when the shared browser is off) is also outside it.

## Limits

A User-Agent is self-declared metadata. Changing it does not change TLS or HTTP/2
fingerprints, `Accept-Language`, or Chromium client hints such as `sec-ch-ua`;
do not treat a matching User-Agent as proof of browser-like traffic or as a
bypass for a WAF or authorization control. Use browser-style values only for
authorized testing where the target's programme permits them.
