package server

import (
	"log"
	"strings"

	"github.com/Autumn-27/artex/origin"
)

// originConstraintMarker prefixes the code-owned constraint derived from the
// origins a task goal/description declares. It is stable so the constraint can
// be found and refreshed (retarget, fresh launch) instead of duplicated.
const originConstraintMarker = "Declared target origin(s):"

// originConstraintText is the code-owned planner/worker constraint that states
// the declared target boundary: other ports on a declared host are separate
// services and out of scope for this task.
func originConstraintText(origins []origin.Origin) string {
	return originConstraintMarker + " " + origin.List(origins) +
		". Only these origins are inside this task's declared target boundary. " +
		"Other ports on the same host are separate services and are OUT OF SCOPE: do not probe, scan or send requests to them. " +
		"An out-of-origin target needs explicit operator approval and is never auto-approved."
}

// seedOriginConstraint adds or refreshes the code-owned declared-origin
// constraint for a task. No-op when the goal/description names no http(s) URL.
// A failure is logged and otherwise ignored: the prompt guidance is a soft
// layer and must never block task launch (the target gate enforces the lock).
func (s *Server) seedOriginConstraint(t *Task) {
	if t == nil || t.Store == nil {
		return
	}
	origins := origin.ParseDeclared(t.Goal + "\n" + t.Description)
	if len(origins) == 0 {
		return
	}
	text := originConstraintText(origins)
	rows, err := t.Store.ListConstraints()
	if err != nil {
		log.Printf("[origin-guard] task %s: list constraints: %v", t.ID, err)
		return
	}
	for _, c := range rows {
		if strings.HasPrefix(strings.TrimSpace(c.Text), originConstraintMarker) {
			if c.Text != text {
				if err := t.Store.UpdateConstraint(c.ID, c.Kind, text); err != nil {
					log.Printf("[origin-guard] task %s: refresh constraint #%d: %v", t.ID, c.ID, err)
				}
			}
			return
		}
	}
	if _, err := t.Store.AddConstraint("deny", text, "system"); err != nil {
		log.Printf("[origin-guard] task %s: add constraint: %v", t.ID, err)
	}
}
