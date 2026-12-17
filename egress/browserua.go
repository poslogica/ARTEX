package egress

import (
	"crypto/sha256"
	"encoding/binary"
	"os"
	"strings"
	"unicode"
)

// TargetBrowserUserAgentsEnv enables the per-task browser User-Agent pool on the
// target requests the egress transport carries. Unset, empty or "off" disables
// it; "default" selects defaultTargetBrowserUserAgents; anything else is a list
// of literal User-Agent strings separated by "|" or a newline.
const TargetBrowserUserAgentsEnv = "ARTEX_TARGET_BROWSER_USER_AGENTS"

// defaultTargetBrowserUserAgents are current desktop browser strings from the
// useragents.me weekly data for 2026-12-06..13 (the five latest Chrome, Edge,
// Firefox and Safari variants, plus that week's most-observed Chrome/126
// Windows string). Refresh them together with the source comment when needed;
// an operator can also set a custom list with TargetBrowserUserAgentsEnv.
var defaultTargetBrowserUserAgents = []string{
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36",
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36 Edg/159.0.4402.55",
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:162.0) Gecko/20100101 Firefox/162.0",
	"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36",
	"Mozilla/5.0 (Macintosh; Intel Mac OS X 15_8_3) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/27.0 Safari/605.1.15",
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
}

// targetBrowserUserAgentMaxLen is the same bound agent.ValidateUserAgent
// enforces for the single custom User-Agent setting.
const targetBrowserUserAgentMaxLen = 256

// TargetBrowserUserAgents returns the configured pool, or nil when disabled.
// Invalid entries (empty, over-long, or containing a control character) are
// dropped; a list with no valid entry disables the pool.
func TargetBrowserUserAgents() []string {
	spec := strings.TrimSpace(os.Getenv(TargetBrowserUserAgentsEnv))
	if spec == "" || strings.EqualFold(spec, "off") {
		return nil
	}
	if strings.EqualFold(spec, "default") {
		return append([]string(nil), defaultTargetBrowserUserAgents...)
	}
	var pool []string
	for _, part := range strings.FieldsFunc(spec, func(r rune) bool {
		return r == '|' || r == '\n' || r == '\r'
	}) {
		ua := strings.TrimSpace(part)
		if ua == "" || len(ua) > targetBrowserUserAgentMaxLen || strings.ContainsFunc(ua, unicode.IsControl) {
			continue
		}
		pool = append(pool, ua)
	}
	return pool
}

// TargetBrowserUserAgentForTask returns the pool entry assigned to taskID, or
// "" when the pool is disabled or the task id is empty. The choice is a stable
// hash of the task id, not a per-request choice: a task keeps the same browser
// User-Agent for its whole run and after a restart, while different tasks
// rotate through the pool.
func TargetBrowserUserAgentForTask(taskID string) string {
	if taskID == "" {
		return ""
	}
	pool := TargetBrowserUserAgents()
	if len(pool) == 0 {
		return ""
	}
	sum := sha256.Sum256([]byte("artex-target-browser-ua\x00" + taskID))
	return pool[binary.BigEndian.Uint64(sum[:8])%uint64(len(pool))]
}
