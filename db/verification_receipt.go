package db

import (
	"database/sql"
	"errors"
)

// VerificationReceiptActivity is one tool-result activity in a task, together
// with the tool_use input that produced it. It backs the server-side check of
// an update_finding_report execution_evidence receipt: a client-side finding
// may be marked verified only against a recorded step in the same task where a
// browser/JS execution tool actually ran.
type VerificationReceiptActivity struct {
	ID        int64
	NodeID    int64
	Worker    string
	Kind      string
	Tool      string
	ToolUseID string
	// ToolInput is the detail of the matching tool_use row (the call arguments),
	// used to recognise a browser run invoked through ExecuteExtraTool or the
	// shell (playwright-cli). Empty when no tool_use row is linked. Tool falls
	// back to the tool_use row's tool name when the result row carries none
	// (e.g. after a resume), and the join prefers the tool_use with the same
	// node_id when a tool_use_id was reused.
	ToolInput string
	IsError   bool
	Detail    string
}

// VerificationReceiptActivity returns activityID only when it belongs to a task
// and is a tool result in that task's exploration graph. A missing row returns
// (nil, nil) so the caller can report "not found" without inventing a record;
// a read failure is returned as an error and must fail closed.
func (d *DB) VerificationReceiptActivity(taskID, activityID int64) (*VerificationReceiptActivity, error) {
	if d == nil || taskID <= 0 || activityID <= 0 {
		return nil, nil
	}
	var a VerificationReceiptActivity
	err := d.QueryRow(`
SELECT a.id, COALESCE(a.node_id,0), COALESCE(a.worker,''), COALESCE(a.kind,''),
       COALESCE(NULLIF(a.tool,''), COALESCE(u.tool,'')),
       COALESCE(a.tool_use_id,''), a.is_error, COALESCE(a.detail,''), COALESCE(u.detail,'')
FROM activity a
JOIN tasks t ON t.exploration_id = a.exploration_id
LEFT JOIN LATERAL (
    SELECT u.tool, u.detail
    FROM activity u
    WHERE u.exploration_id = a.exploration_id
      AND u.kind = 'tool_use'
      AND a.tool_use_id <> ''
      AND u.tool_use_id = a.tool_use_id
    ORDER BY (u.node_id IS NOT DISTINCT FROM a.node_id) DESC, u.id DESC
    LIMIT 1
) u ON true
WHERE t.id = $1 AND a.id = $2`, taskID, activityID).Scan(
		&a.ID, &a.NodeID, &a.Worker, &a.Kind, &a.Tool, &a.ToolUseID, &a.IsError, &a.Detail, &a.ToolInput)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &a, nil
}
