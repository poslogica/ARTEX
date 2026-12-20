package db

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/origin"
)

// The per-task outcome card is the baseline layer for RSI comparisons. It
// consolidates what a task produced and what it cost so a later harness or
// lesson change can be judged against a number instead of an impression.
// Metric selection follows harness2 (Google Research, Apache-2.0,
// arXiv 2610.14224) and the task-gain / retained-gain / improver-gain taxonomy
// used by the awesome-rsi list (lobehub).

// TaskOutcomeFindings is the finding disposition and severity split.
type TaskOutcomeFindings struct {
	Total         int `json:"total"`
	Confirmed     int `json:"confirmed"` // confirmed, resolved, or fixed
	Open          int `json:"open"`      // pending or in_progress
	FalsePositive int `json:"false_positive"`
	Duplicate     int `json:"duplicate"`
	Critical      int `json:"critical"` // confirmed only
	High          int `json:"high"`
	Medium        int `json:"medium"`
	Low           int `json:"low"`
}

// TaskOutcomeRetests is the retest verdict split for this task's findings.
type TaskOutcomeRetests struct {
	Reproduced   int `json:"reproduced"`
	Fixed        int `json:"fixed"`
	Inconclusive int `json:"inconclusive"`
}

// TaskOutcomeTokens is the task's result-row token total.
type TaskOutcomeTokens struct {
	InputTokens      int `json:"input_tokens"`
	OutputTokens     int `json:"output_tokens"`
	CacheReadTokens  int `json:"cache_read_tokens"`
	CacheWriteTokens int `json:"cache_write_tokens"`
}

// TaskOutcomeOriginDrift records port-level scope drift: target requests for a
// host the task goal declares, on a port it does not declare for that host.
type TaskOutcomeOriginDrift struct {
	DeclaredOrigins []string              `json:"declared_origins,omitempty"`
	OutOfOrigin     []TaskOutcomeDriftHit `json:"out_of_origin,omitempty"`
}

// TaskOutcomeDriftHit is one out-of-origin target requested by the task, with
// how its approval requests ended (status -> count).
type TaskOutcomeDriftHit struct {
	Target   string         `json:"target"` // host:port
	Requests int            `json:"requests"`
	Statuses map[string]int `json:"statuses,omitempty"`
}

// TaskOutcomeVerification is the machine-checked verification split of the
// task's findings (S7): verification_status counts plus the POE level histogram.
type TaskOutcomeVerification struct {
	Verified      int            `json:"verified"`
	Unverified    int            `json:"unverified"`
	Blocked       int            `json:"blocked"`
	NotAssessed   int            `json:"not_assessed"`
	FalsePositive int            `json:"false_positive"`
	PoeLevels     map[string]int `json:"poe_levels,omitempty"` // "0".."4" -> count
}

// TaskOutcome is one task's production and cost baseline.
type TaskOutcome struct {
	TaskID     int64               `json:"task_id"`
	Status     string              `json:"status"`
	CategoryID int64               `json:"category_id"`
	CompanyID  int64               `json:"company_id"`
	Findings   TaskOutcomeFindings `json:"findings"`
	Retests    TaskOutcomeRetests  `json:"retests"`
	// Verification is the verification_status/POE split of the task's findings
	// (S7): how many claims are actually verified, not just reported.
	Verification TaskOutcomeVerification `json:"verification"`
	Tokens       TaskOutcomeTokens       `json:"tokens"`
	ToolCalls    int                     `json:"tool_calls"`
	SkillMisses  int                     `json:"skill_misses"`
	WallSeconds  int64                   `json:"wall_seconds"`
	// OriginDrift is set when the task requested targets outside the origins
	// its goal declares (a declared host on a non-declared port).
	OriginDrift *TaskOutcomeOriginDrift `json:"origin_drift,omitempty"`
	// Warnings are human-readable outcome warnings (currently scope drift).
	Warnings []string `json:"warnings,omitempty"`
	// ReportGenerated reports whether a deliverable report snapshot was
	// materialised at completion (S5); ReportChars is its Markdown size.
	ReportGenerated bool `json:"report_generated"`
	ReportChars     int  `json:"report_chars,omitempty"`
}

// TaskOutcome returns the outcome card for one live task. sql.ErrNoRows means
// the task does not exist or is deleted.
func (d *DB) TaskOutcome(ctx context.Context, taskID int64) (TaskOutcome, error) {
	var o TaskOutcome
	var goal, description string
	err := d.QueryRowContext(ctx, `
		SELECT t.id, t.status,
		       COALESCE(t.category_id,0), COALESCE(t.company_id,0),
		       COALESCE(t.goal,''), COALESCE(t.description,''),
		       COALESCE(f.total,0), COALESCE(f.confirmed,0), COALESCE(f.open,0),
		       COALESCE(f.false_positive,0), COALESCE(f.duplicate,0),
		       COALESCE(f.critical,0), COALESCE(f.high,0),
		       COALESCE(f.medium,0), COALESCE(f.low,0),
		       COALESCE(r.reproduced,0), COALESCE(r.fixed,0), COALESCE(r.inconclusive,0),
		       COALESCE(a.input_tokens,0), COALESCE(a.output_tokens,0),
		       COALESCE(a.cache_read_tokens,0), COALESCE(a.cache_write_tokens,0),
		       COALESCE(tu.calls,0), COALESCE(su.misses,0),
		       GREATEST(0, EXTRACT(EPOCH FROM
		           (COALESCE(t.completed_at, now()) - COALESCE(t.first_run_at, t.created_at)))::bigint)
		FROM tasks t
		LEFT JOIN LATERAL (
			SELECT COUNT(*) AS total,
			       COUNT(*) FILTER (WHERE status IN ('confirmed','resolved','fixed')) AS confirmed,
			       COUNT(*) FILTER (WHERE status IN ('pending','in_progress'))       AS open,
			       COUNT(*) FILTER (WHERE status='false_positive')                   AS false_positive,
			       COUNT(*) FILTER (WHERE status='duplicate')                        AS duplicate,
			       COUNT(*) FILTER (WHERE status IN ('confirmed','resolved','fixed') AND severity='critical') AS critical,
			       COUNT(*) FILTER (WHERE status IN ('confirmed','resolved','fixed') AND severity='high')     AS high,
			       COUNT(*) FILTER (WHERE status IN ('confirmed','resolved','fixed') AND severity='medium')   AS medium,
			       COUNT(*) FILTER (WHERE status IN ('confirmed','resolved','fixed') AND severity='low')      AS low
			FROM findings
			WHERE task_id=t.id
		) f ON true
		LEFT JOIN LATERAL (
			SELECT COUNT(*) FILTER (WHERE fr.verdict='reproduced')   AS reproduced,
			       COUNT(*) FILTER (WHERE fr.verdict='fixed')        AS fixed,
			       COUNT(*) FILTER (WHERE fr.verdict='inconclusive') AS inconclusive
			FROM finding_retests fr
			JOIN findings f2 ON f2.id=fr.finding_id
			WHERE f2.task_id=t.id
		) r ON true
		LEFT JOIN LATERAL (
			SELECT SUM(input_tokens) AS input_tokens,
			       SUM(output_tokens) AS output_tokens,
			       SUM(cache_read_tokens) AS cache_read_tokens,
			       SUM(cache_write_tokens) AS cache_write_tokens
			FROM activity
			WHERE exploration_id=t.exploration_id AND kind='result'
		) a ON true
		LEFT JOIN LATERAL (
			SELECT COUNT(*) AS calls FROM tool_usage WHERE task_id=t.id
		) tu ON true
		LEFT JOIN LATERAL (
			SELECT COUNT(*) AS misses FROM skill_usage WHERE task_id=t.id AND NOT found
		) su ON true
		WHERE t.id=$1 AND t.deleted_at IS NULL`, taskID).Scan(
		&o.TaskID, &o.Status,
		&o.CategoryID, &o.CompanyID,
		&goal, &description,
		&o.Findings.Total, &o.Findings.Confirmed, &o.Findings.Open,
		&o.Findings.FalsePositive, &o.Findings.Duplicate,
		&o.Findings.Critical, &o.Findings.High, &o.Findings.Medium, &o.Findings.Low,
		&o.Retests.Reproduced, &o.Retests.Fixed, &o.Retests.Inconclusive,
		&o.Tokens.InputTokens, &o.Tokens.OutputTokens,
		&o.Tokens.CacheReadTokens, &o.Tokens.CacheWriteTokens,
		&o.ToolCalls, &o.SkillMisses, &o.WallSeconds,
	)
	if err != nil {
		return o, err
	}
	o.OriginDrift, o.Warnings = taskOriginDrift(ctx, d, o.TaskID, goal+"\n"+description)
	if gen, chars, _, rerr := d.TaskReportMeta(ctx, o.TaskID); rerr == nil {
		o.ReportGenerated = gen
		o.ReportChars = chars
	}
	if ver, verr := d.taskOutcomeVerification(ctx, o.TaskID); verr == nil {
		o.Verification = ver
	}
	return o, nil
}

// taskOutcomeVerification counts the task's findings by verification_status and
// POE level. Dismissed dispositions (duplicate / false_positive / ignored) are
// excluded: they are not claims that need proving.
func (d *DB) taskOutcomeVerification(ctx context.Context, taskID int64) (TaskOutcomeVerification, error) {
	out := TaskOutcomeVerification{PoeLevels: map[string]int{}}
	rows, err := d.QueryContext(ctx, `SELECT COALESCE(verification_status,'unverified'), COALESCE(poe_level,0), COUNT(*)
FROM findings WHERE task_id=$1 AND COALESCE(status,'') NOT IN ('duplicate','false_positive','ignored')
GROUP BY 1, 2`, taskID)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		var st string
		var poe, n int
		if err := rows.Scan(&st, &poe, &n); err != nil {
			continue
		}
		switch st {
		case VerificationVerified:
			out.Verified += n
		case VerificationBlocked:
			out.Blocked += n
		case VerificationNotAssessed:
			out.NotAssessed += n
		case VerificationFalsePositive:
			out.FalsePositive += n
		default:
			out.Unverified += n
		}
		out.PoeLevels[strconv.Itoa(poe)] += n
	}
	return out, rows.Err()
}

// taskOriginDrift reads the task's target requests and reports those outside
// the origins its goal/description declares. A target on a declared host but a
// non-declared port is out-of-origin (same rule as the target gate's origin
// lock). The scope-drift read is best-effort: a query failure leaves the
// outcome otherwise intact.
func taskOriginDrift(ctx context.Context, d *DB, taskID int64, goalText string) (*TaskOutcomeOriginDrift, []string) {
	origins := origin.ParseDeclared(goalText)
	if len(origins) == 0 {
		return nil, nil
	}
	rows, err := d.QueryContext(ctx, `
		SELECT target_key, COALESCE(status,''), COUNT(*)
		FROM intercept_pending
		WHERE task_id=$1 AND target_key IS NOT NULL
		GROUP BY target_key, status`, strconv.FormatInt(taskID, 10))
	if err != nil {
		return nil, nil
	}
	defer rows.Close()
	byTarget := map[string]*TaskOutcomeDriftHit{}
	for rows.Next() {
		var key, status string
		var n int
		if err := rows.Scan(&key, &status, &n); err != nil {
			continue
		}
		host, port, ok := splitTargetKey(key)
		if !ok || !origin.Drift(origins, host, port) {
			continue
		}
		h := byTarget[key]
		if h == nil {
			h = &TaskOutcomeDriftHit{Target: key}
			byTarget[key] = h
		}
		h.Requests += n
		if status != "" {
			if h.Statuses == nil {
				h.Statuses = map[string]int{}
			}
			h.Statuses[status] += n
		}
	}
	if len(byTarget) == 0 {
		return nil, nil
	}
	keys := make([]string, 0, len(byTarget))
	for k := range byTarget {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := &TaskOutcomeOriginDrift{DeclaredOrigins: make([]string, 0, len(origins))}
	for _, o := range origins {
		out.DeclaredOrigins = append(out.DeclaredOrigins, o.String())
	}
	for _, k := range keys {
		out.OutOfOrigin = append(out.OutOfOrigin, *byTarget[k])
	}
	warn := fmt.Sprintf("scope drift: %d out-of-origin target(s) on declared host(s) (%s); declared origin(s): %s",
		len(out.OutOfOrigin), strings.Join(keys, ", "), origin.List(origins))
	return out, []string{warn}
}

// splitTargetKey splits an intercept target_key "<host>:<port>" (the format
// db.TargetKey writes) at the last colon so IPv6 literals survive.
func splitTargetKey(key string) (string, int, bool) {
	i := strings.LastIndexByte(key, ':')
	if i <= 0 {
		return "", 0, false
	}
	port, err := strconv.Atoi(key[i+1:])
	if err != nil || port <= 0 || port > 65535 {
		return "", 0, false
	}
	return strings.Trim(key[:i], "[]"), port, true
}
