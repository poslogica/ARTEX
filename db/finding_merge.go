package db

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
)

// ErrFindingMergeInvalid reports a merge request that cannot be honoured
// (same id twice, a canonical finding that is itself a duplicate, ...).
var ErrFindingMergeInvalid = errors.New("invalid finding merge")

// FindingMergeResult reports what a merge did: the duplicate's status is now
// "duplicate" and it points at the canonical finding, whose report and traffic
// bindings absorbed the duplicate's.
type FindingMergeResult struct {
	DuplicateID   int64  `json:"duplicate_id"`
	CanonicalID   int64  `json:"canonical_id"`
	Status        string `json:"status"`
	BindingsMoved int    `json:"bindings_moved"`
	ReportMerged  bool   `json:"report_merged"`
	ReportChars   int    `json:"report_chars_merged"`
}

// MergeFinding marks duplicateID as a duplicate of canonicalID and folds the
// duplicate's evidence into the canonical finding (S4):
//
//   - status becomes "duplicate" and duplicate_of is set to canonicalID;
//   - finding_traffic_bindings rows are moved to the canonical finding (a
//     snapshot the canonical already binds is skipped, not duplicated);
//   - the duplicate's report is appended to the canonical report (with a
//     "Merged duplicate finding #id" separator) and cleared on the duplicate.
//
// It is transactional and idempotent-ish: merging an already-duplicate row
// into the same canonical finding succeeds and moves nothing further. The
// canonical finding must not itself be a duplicate.
func (d *DB) MergeFinding(duplicateID, canonicalID int64) (FindingMergeResult, error) {
	res := FindingMergeResult{DuplicateID: duplicateID, CanonicalID: canonicalID, Status: FindingDuplicate}
	if duplicateID <= 0 || canonicalID <= 0 || duplicateID == canonicalID {
		return res, fmt.Errorf("%w: duplicate and canonical must be two different positive finding ids", ErrFindingMergeInvalid)
	}
	tx, err := d.Begin()
	if err != nil {
		return res, err
	}
	defer tx.Rollback() //nolint:errcheck

	var dupStatus, dupReport, canStatus, canReport string
	if err := tx.QueryRow(`SELECT COALESCE(status,''), COALESCE(report,'') FROM findings WHERE id=$1 FOR UPDATE`, duplicateID).
		Scan(&dupStatus, &dupReport); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return res, fmt.Errorf("%w: duplicate finding %d", ErrFindingNotFound, duplicateID)
		}
		return res, err
	}
	if err := tx.QueryRow(`SELECT COALESCE(status,''), COALESCE(report,'') FROM findings WHERE id=$1 FOR UPDATE`, canonicalID).
		Scan(&canStatus, &canReport); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return res, fmt.Errorf("%w: canonical finding %d", ErrFindingNotFound, canonicalID)
		}
		return res, err
	}
	if canStatus == FindingDuplicate {
		return res, fmt.Errorf("%w: canonical finding %d is itself a duplicate; merge into its canonical finding instead", ErrFindingMergeInvalid, canonicalID)
	}

	// Move traffic bindings. A (finding_id, snapshot_id) pair is unique: one the
	// canonical already binds is dropped from the duplicate rather than
	// duplicating the binding.
	ins, err := tx.Exec(`INSERT INTO finding_traffic_bindings(finding_id, snapshot_id, role, note, position, created_at)
		SELECT $1, snapshot_id, role, note, position, created_at FROM finding_traffic_bindings WHERE finding_id=$2
		ON CONFLICT (finding_id, snapshot_id) DO NOTHING`, canonicalID, duplicateID)
	if err != nil {
		return res, fmt.Errorf("move traffic bindings: %w", err)
	}
	moved, _ := ins.RowsAffected()
	if _, err := tx.Exec(`DELETE FROM finding_traffic_bindings WHERE finding_id=$1`, duplicateID); err != nil {
		return res, fmt.Errorf("clear duplicate bindings: %w", err)
	}
	res.BindingsMoved = int(moved)

	// Append the duplicate report to the canonical report when there is one.
	newCanonicalReport := canReport
	if s := strings.TrimSpace(dupReport); s != "" {
		section := fmt.Sprintf("## Merged duplicate finding #%d\n\n%s", duplicateID, strings.TrimSpace(dupReport))
		if strings.TrimSpace(canReport) == "" {
			newCanonicalReport = section
		} else {
			newCanonicalReport = strings.TrimRight(canReport, "\n") + "\n\n---\n\n" + section + "\n"
		}
		res.ReportMerged = true
		res.ReportChars = len(dupReport)
	}

	// Mark the duplicate and clear its report (the content now lives on the
	// canonical finding).
	if _, err := tx.Exec(`UPDATE findings SET status=$1, duplicate_of=$2, report='' WHERE id=$3`, FindingDuplicate, canonicalID, duplicateID); err != nil {
		return res, fmt.Errorf("mark duplicate: %w", err)
	}
	if res.ReportMerged {
		if _, err := tx.Exec(`UPDATE findings SET report=$1 WHERE id=$2`, newCanonicalReport, canonicalID); err != nil {
			return res, fmt.Errorf("merge report: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return res, err
	}
	return res, nil
}
