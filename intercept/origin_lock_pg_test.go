package intercept

import (
	"context"
	"strconv"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/origin"
)

// TestOriginLockOutOfOriginRequestIsHumanOnly is the S3 end-to-end gate test
// against PostgreSQL: a task whose goal declares http://198.51.100.9:8095/ and
// holds an operator-approved /24 grant passes on the declared port, but a
// request for another port of the same host is raised and marked human_only —
// so Turbo (on for this task) must not auto-approve it.
func TestOriginLockOutOfOriginRequestIsHumanOnly(t *testing.T) {
	d := targetTestDB(t)
	ic, _ := pgGate(t, d)
	gateOn, turbo := true, true
	task, err := d.CreateTaskWithOptions("origin lock", "Penetration test of http://198.51.100.9:8095/ (API).", db.TaskCreateOptions{
		TargetGate: &gateOn, Turbo: turbo,
	})
	if err != nil {
		t.Fatal(err)
	}
	tid := strconv.FormatInt(task.ID, 10)
	t.Cleanup(func() {
		_ = d.DeleteTask(task.ID)
		_, _ = d.Exec(`DELETE FROM target_pins WHERE task_id=$1`, task.ID)
		_, _ = d.Exec(`DELETE FROM intercept_pending WHERE task_id=$1`, tid)
	})
	// The operator approved the whole /24; the goal declared only :8095.
	if _, err := d.Assets().AddOperatorScope(task.ID, "cidr", "198.51.100.0/24", "test"); err != nil {
		t.Fatal(err)
	}
	scope := TargetScope{
		TaskID: tid, Enabled: func() bool { return true }, Turbo: func() bool { return turbo },
		WaitBound: 400 * time.Millisecond, Interceptor: ic,
		DeclaredOrigins: origin.ParseDeclared(task.Goal + "\n" + task.Description),
	}
	if len(scope.DeclaredOrigins) != 1 || scope.DeclaredOrigins[0].Port != 8095 {
		t.Fatalf("declared origins = %+v, want one origin on 8095", scope.DeclaredOrigins)
	}

	// Declared port: the grant covers it, no request.
	in := []byte(`{"command":"curl http://198.51.100.9:8095/"}`)
	reqs, res := ic.CheckTargets(context.Background(), scope, "Bash", in)
	if res.Code != "" || len(reqs) != 0 {
		t.Fatalf("declared port: requests=%+v result=%+v, want pass", reqs, res)
	}

	// Another port of the same declared host: the grant does not cover it.
	in = []byte(`{"command":"curl http://198.51.100.9:8096/"}`)
	reqs, res = ic.CheckTargets(context.Background(), scope, "Bash", in)
	if res.Code != "" || len(reqs) != 1 || reqs[0].Host != "198.51.100.9" || reqs[0].Port != 8096 {
		t.Fatalf("out-of-origin port: requests=%+v result=%+v, want one request for 198.51.100.9:8096", reqs, res)
	}
	out := ic.RequestTargets(context.Background(), scope, "Bash", in, reqs, nil)
	if out.Code != TargetApprovalPending {
		t.Fatalf("out-of-origin request: %+v, want %s (waiting for the operator)", out, TargetApprovalPending)
	}

	var id int64
	var humanOnly bool
	var status string
	if err := d.QueryRow(`SELECT id, COALESCE(audit->>'human_only','')='true', status
FROM intercept_pending WHERE task_id=$1 AND target_key=$2`, tid, "198.51.100.9:8096").Scan(&id, &humanOnly, &status); err != nil {
		t.Fatalf("out-of-origin row: %v", err)
	}
	if !humanOnly {
		t.Fatal("out-of-origin request was not marked human_only: Turbo could auto-approve the port drift")
	}
	if status != "pending" {
		t.Fatalf("out-of-origin request status = %q, want pending (not auto-decided)", status)
	}
	covers, err := d.TurboCovers(id)
	if err != nil || covers {
		t.Fatalf("TurboCovers(%d) = %v, %v; want false (human-only request)", id, covers, err)
	}
}
