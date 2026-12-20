package server

import (
	"context"
	"errors"
	"log"
	"net/http"
	"strconv"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/report"
)

var (
	errReportFindings = errors.New("report unavailable: could not load findings, retry")
	errReportQuality  = errors.New("report unavailable: the finding quality lookup failed, retry")
)

// buildTaskReport renders the task's deliverable Markdown from the exploration
// graph — the same document GET /api/report returns on demand. Extracted so
// the on-demand handler and the completion-time snapshot share one renderer.
func (s *Server) buildTaskReport(ctx context.Context, t *Task) (string, error) {
	findings, err := t.Store.ListAllByKind(db.KindFinding, 1000) // pure vulnerabilities; facts are a separate Kind
	if err != nil {
		log.Printf("[report] task=%s findings: %v", t.ID, err)
		return "", errReportFindings
	}
	observations, obsErr := t.Store.ListAllByKind(db.KindFact, 1000)
	if obsErr != nil {
		log.Printf("[report] task=%s observations: %v", t.ID, obsErr)
	}
	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	counts, _ := s.m.Assets().CountsByTypeForTask(taskID)
	var ledger *db.CoverageLedger
	if t.CoverageEnabled {
		ledger, _ = s.m.Assets().CoverageLedger(taskID)
	}
	// A lookup failure is not an absence: the report renders proof strength from
	// the standalone findings rows, and a database error must never become a
	// claim that every finding is "not assessed".
	quality := map[int64]db.FindingQuality{} // pg-less deployments have no standalone rows at all
	if s.m.pg != nil {
		quality, err = s.m.pg.FindingQualityByNodeID(taskID)
		if err != nil {
			log.Printf("[report] task=%s finding quality: %v", t.ID, err)
			return "", errReportQuality
		}
	}
	return report.Markdown(report.Input{
		Title: t.Description, Goal: t.Goal, GeneratedAt: time.Now(),
		AssetCounts: counts, Findings: findings, Observations: observations, Coverage: ledger,
		Quality: quality,
	}), nil
}

// materialiseTaskReport stores the task's deliverable report snapshot at task
// completion (S5). Best-effort: a failure is logged, never fails the status
// transition that triggered it. Called from the terminal-cleanup hook in a
// goroutine so a slow report build cannot block the status write.
func (s *Server) materialiseTaskReport(taskID string) {
	t := s.m.ResolveTask(taskID)
	if t == nil {
		return
	}
	taskNum, err := strconv.ParseInt(taskID, 10, 64)
	if err != nil || taskNum <= 0 {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	md, err := s.buildTaskReport(ctx, t)
	if err != nil {
		log.Printf("[report] task %s snapshot failed: %v", taskID, err)
		return
	}
	if err := s.m.pg.SaveTaskReport(ctx, taskNum, md, "completion"); err != nil {
		log.Printf("[report] task %s snapshot save failed: %v", taskID, err)
		return
	}
	log.Printf("[report] task %s snapshot materialised (%d chars)", taskID, len(md))
}

// taskReportSnapshot serves the materialised report snapshot for a task:
//
//	GET /api/tasks/{id}/report  -> text/markdown (404 until a snapshot exists)
//
// Unlike GET /api/report?task=<id>, which renders live, this is the frozen
// deliverable written at completion.
func (s *Server) taskReportSnapshot(w http.ResponseWriter, r *http.Request) {
	taskNum, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || taskNum <= 0 {
		writeErr(w, 400, "bad task id")
		return
	}
	rep, err := s.m.pg.GetTaskReport(r.Context(), taskNum)
	if err != nil {
		writeErr(w, 500, "report snapshot unavailable: "+err.Error())
		return
	}
	if rep == nil {
		writeErr(w, 404, "no report snapshot for this task yet")
		return
	}
	w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	w.Header().Set("X-Report-Generated-At", rep.GeneratedAt.UTC().Format(time.RFC3339))
	w.WriteHeader(200)
	_, _ = w.Write([]byte(rep.Markdown))
}
