package agent

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/evidence"
)

// A baseline binding is the normal-control request. Even when its host matches
// the finding's asset and the exchange is in the capture, it must not prove a
// goal; a real proof binding on the same host still closes it.
func TestBaselineRoleBindingDoesNotProveGoalPG(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	ensureTestSecrets(t, d)
	task := p43BenchTask(t, d, "baseline-role-proof")
	assetID, err := d.Assets().UpsertHTTPService(db.UpsertHTTPServiceReq{URL: "https://app.p43-bench.example.test/login", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM assets WHERE id=$1`, assetID) })
	store := d.Exploration(task.ExplorationID)
	tr := p43Capture(t)
	ev := evidence.New(d, tr, filepath.Join(t.TempDir(), "evidence"))
	rec, err := ev.Record(context.Background(), db.RecordFindingInput{
		TaskID: task.ID, ExplorationID: task.ExplorationID, Worker: "worker-1",
		VulnClass: "auth_bypass", Name: "Baseline-only proof", Severity: "high",
		Summary: "baseline role must not prove", AssetIDs: []int64{assetID},
	}, nil)
	if err != nil {
		t.Fatalf("record finding: %v", err)
	}

	p43SeedCaptured(t, tr, "ex-baseline-control", "https://app.p43-bench.example.test/login")
	if _, err := ev.Bind(context.Background(), rec.FindingID, []db.TrafficRef{{TrafficID: "ex-baseline-control", Role: "baseline", Note: "normal control"}}); err != nil {
		t.Fatalf("bind baseline: %v", err)
	}
	goal := addGuardNode(t, store, db.KindGoal, map[string]any{"text": "baseline must not prove"}, "open")
	if met, out := p43PlanProve(t, d, task, store, ev, goal, rec.NodeID); met || nodeState(t, store, goal) != "open" || !strings.Contains(out, "baseline") {
		t.Errorf("baseline binding must not close a goal: met=%v state=%q out=%q", met, nodeState(t, store, goal), out)
	}

	// The same host with a real proof binding still proves the goal.
	p43SeedCaptured(t, tr, "ex-real-proof", "https://app.p43-bench.example.test/login")
	if _, err := ev.Bind(context.Background(), rec.FindingID, []db.TrafficRef{{TrafficID: "ex-real-proof", Role: "proof", Note: "reproduced"}}); err != nil {
		t.Fatalf("bind proof: %v", err)
	}
	goal2 := addGuardNode(t, store, db.KindGoal, map[string]any{"text": "proof role closes the goal"}, "open")
	if _, out := p43PlanProve(t, d, task, store, ev, goal2, rec.NodeID); nodeState(t, store, goal2) != "met" || !strings.Contains(out, "marked met") {
		t.Errorf("a proof binding on the same evidence must still close a goal: state=%q out=%q", nodeState(t, store, goal2), out)
	}
}
