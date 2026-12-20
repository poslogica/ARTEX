package db

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// TaskReport is a materialised snapshot of a task's deliverable Markdown report
// (S5): the same document GET /api/report renders on demand, persisted at task
// completion so the deliverable exists after the task ends.
type TaskReport struct {
	TaskID      int64     `json:"task_id"`
	Markdown    string    `json:"markdown,omitempty"`
	Trigger     string    `json:"trigger"` // what materialised it (completion, manual, ...)
	GeneratedAt time.Time `json:"generated_at"`
	Chars       int       `json:"chars"`
}

// SaveTaskReport upserts the task's report snapshot. Re-materialising replaces
// the previous snapshot (e.g. a manual report request after an operator edit).
func (d *DB) SaveTaskReport(ctx context.Context, taskID int64, markdown, trigger string) error {
	if taskID <= 0 {
		return errors.New("task report: invalid task id")
	}
	_, err := d.ExecContext(ctx, `
INSERT INTO task_reports(task_id, markdown, trigger, generated_at)
VALUES($1, $2, $3, now())
ON CONFLICT (task_id) DO UPDATE SET markdown=EXCLUDED.markdown, trigger=EXCLUDED.trigger, generated_at=now()`,
		taskID, markdown, trigger)
	return err
}

// GetTaskReport returns the stored report snapshot, or nil when none exists.
func (d *DB) GetTaskReport(ctx context.Context, taskID int64) (*TaskReport, error) {
	var r TaskReport
	err := d.QueryRowContext(ctx, `SELECT task_id, markdown, trigger, generated_at FROM task_reports WHERE task_id=$1`, taskID).
		Scan(&r.TaskID, &r.Markdown, &r.Trigger, &r.GeneratedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	r.Chars = len(r.Markdown)
	return &r, nil
}

// TaskReportMeta returns whether a snapshot exists and its size/time, without
// loading the Markdown body. It backs the task outcome's report_generated field.
func (d *DB) TaskReportMeta(ctx context.Context, taskID int64) (generated bool, chars int, at time.Time, err error) {
	err = d.QueryRowContext(ctx, `SELECT octet_length(markdown), generated_at FROM task_reports WHERE task_id=$1`, taskID).Scan(&chars, &at)
	if errors.Is(err, sql.ErrNoRows) {
		return false, 0, time.Time{}, nil
	}
	if err != nil {
		return false, 0, time.Time{}, err
	}
	return true, chars, at, nil
}

// FindingVerificationCounts returns how many findings this exploration's task
// has and how they split by verification status (verified vs everything else).
// Used by the planner's report-readiness line (S5).
func (s *ExplorationStore) FindingVerificationCounts() (total, verified, unverified int, err error) {
	row := s.db.QueryRow(`
SELECT count(*),
       count(*) FILTER (WHERE COALESCE(f.verification_status,'unverified')='verified'),
       count(*) FILTER (WHERE COALESCE(f.verification_status,'unverified')<>'verified')
FROM findings f
JOIN exploration_nodes n ON n.id = f.node_id AND n.exploration_id = $1`, s.expID)
	err = row.Scan(&total, &verified, &unverified)
	return total, verified, unverified, err
}

// TaskReportGenerated reports whether this exploration's task has a stored
// report snapshot.
func (s *ExplorationStore) TaskReportGenerated() (bool, error) {
	var n int
	err := s.db.QueryRow(`SELECT count(*) FROM task_reports r JOIN tasks t ON t.id = r.task_id WHERE t.exploration_id = $1`, s.expID).Scan(&n)
	return n > 0, err
}
