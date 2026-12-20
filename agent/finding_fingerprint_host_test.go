package agent

import (
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// S4 follow-up: host-normalized loose identity tiers — asset-id lists differ
// (ip vs service vs empty), some classes carry no endpoint path, and reports
// with no URL/asset must still collide when the family+title/path agree.
func TestLooseFamilyIdentityTiers(t *testing.T) {
	hosts := map[int64]string{10: "192.168.5.242", 11: "192.168.5.242"}
	urlIn := func(id int64, name, summary, cls string) findingLooseIdentity {
		return findingLooseIdentityOf(db.RecordFindingInput{VulnClass: cls, Name: name, Summary: summary, AssetIDs: []int64{id}}, hosts)
	}
	a := urlIn(10, "Product search SQLi", "GET https://app.example.test/api/search?q=1 is injectable", "SQLi")
	b := urlIn(11, "SQLi in search", "GET https://app.example.test/api/search?sort=asc is injectable", "SQL Injection")
	if a.host != "app.example.test" || a.host != b.host || a.path != b.path || a.family != b.family {
		t.Fatalf("identities differ: %+v vs %+v", a, b)
	}
	if fp, ok := looseFamilyFingerprint(a, b); !ok || !strings.HasPrefix(fp, "famh:") {
		t.Fatalf("same host+path family should match, got %q ok=%v", fp, ok)
	}

	// Negative control: same family+host, different endpoint path -> no match.
	c := urlIn(10, "Login SQLi", "GET https://app.example.test/rest/user/login?email=x is injectable", "SQLi")
	if fp, ok := looseFamilyFingerprint(a, c); ok {
		t.Fatalf("different path must not match: %q", fp)
	}

	// Pathless class (CORS): same host from asset ids, same normalized title,
	// no endpoint path in the text -> match.
	cors1 := findingLooseIdentityOf(db.RecordFindingInput{VulnClass: "CORS Misconfiguration", Name: "Open CORS (Access-Control-Allow-Origin: *) on All Responses", Summary: "CORS allows any origin on all responses.", AssetIDs: []int64{10}}, hosts)
	cors2 := findingLooseIdentityOf(db.RecordFindingInput{VulnClass: "CORS Misconfiguration", Name: "Open CORS (Access-Control-Allow-Origin: *) on All Responses", Summary: "CORS allows any origin on all responses.", AssetIDs: []int64{11}}, hosts)
	if cors1.host != "192.168.5.242" || cors1.host != cors2.host || cors1.path != "" {
		t.Fatalf("cors identity: %+v vs %+v", cors1, cors2)
	}
	if fp, ok := looseFamilyFingerprint(cors1, cors2); !ok || !strings.HasPrefix(fp, "famh:") {
		t.Fatalf("pathless same-host same-title should match, got %q ok=%v", fp, ok)
	}

	// Missing asset on one side: same path + same family is the same endpoint bug.
	noAsset := findingLooseIdentityOf(db.RecordFindingInput{VulnClass: "SQL Injection", Name: "Search SQLi", Summary: "The /rest/products/search endpoint is vulnerable to SQL injection."}, hosts)
	withAsset := findingLooseIdentityOf(db.RecordFindingInput{VulnClass: "SQLi", Name: "Search SQLi", Summary: "The /rest/products/search endpoint is vulnerable to SQL injection.", AssetIDs: []int64{10}}, hosts)
	if noAsset.host != "" || withAsset.host == "" || noAsset.path == "" || noAsset.path != withAsset.path {
		t.Fatalf("unknown-asset identity: %+v vs %+v", noAsset, withAsset)
	}
	if fp, ok := looseFamilyFingerprint(noAsset, withAsset); !ok || !strings.HasPrefix(fp, "famh:") {
		t.Fatalf("same path with one side missing asset should match, got %q ok=%v", fp, ok)
	}

	// Pathless + hostless: identical normalized title + family (JWT alg:none).
	jwt1 := findingLooseIdentityOf(db.RecordFindingInput{VulnClass: "Broken Authentication", Name: "JWT Algorithm Confusion - 'alg: none' Authentication Bypass", Summary: "The server accepts JSON Web Tokens with alg none."}, hosts)
	jwt2 := findingLooseIdentityOf(db.RecordFindingInput{VulnClass: "Broken Authentication", Name: "JWT Algorithm Confusion - 'alg: none' Authentication Bypass", Summary: "The server accepts JSON Web Tokens with alg none.", AssetIDs: []int64{10}}, hosts)
	if fp, ok := looseFamilyFingerprint(jwt1, jwt2); !ok || !strings.HasPrefix(fp, "famh:") {
		t.Fatalf("same-title pathless/hostless family should match, got %q ok=%v", fp, ok)
	}

	// Different family never matches even with the same title.
	other := findingLooseIdentityOf(db.RecordFindingInput{VulnClass: "XSS", Name: "JWT Algorithm Confusion - 'alg: none' Authentication Bypass", Summary: "x"}, hosts)
	if fp, ok := looseFamilyFingerprint(jwt2, other); ok {
		t.Fatalf("different family must not match: %q", fp)
	}
}

// PG: report_finding suppresses the same defect reported with a different
// asset id list (host-normalized), a pathless class, and with/without assets.
func TestReportFindingHostNormalizedDedupe(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTaskWithOptions("host-normalized dedupe", "verify S4 follow-up", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.DeleteFindingsByTask(task.ID)
		_ = d.DeleteTask(task.ID)
	})
	ts := NewToolSet(d.Exploration(task.ExplorationID), "worker-1")
	ts.SetTaskID(task.ID)
	ts.SetTriageClient(nil)

	// Real asset rows: the same host as an ip asset and as a service asset on
	// :3000 (the two shapes workers actually attach to findings).
	var ipID, svcID int64
	if err := d.QueryRow(`INSERT INTO assets(type, ip) VALUES ('ip','192.168.5.242') RETURNING id`).Scan(&ipID); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`INSERT INTO assets(type, domain, ip, url, port) VALUES ('service','192.168.5.242','192.168.5.242','http://192.168.5.242:3000',3000) RETURNING id`).Scan(&svcID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM assets WHERE id = ANY($1::bigint[])`, []int64{ipID, svcID}) })

	first := `{"vulnclass":"SQLi","severity":"high","name":"Product search SQLi","summary":"GET /api/search?q=abc is injectable","asset_ids":[` + itoa64(ipID) + `]}`
	if res := callGuardTool(t, ts.addFinding(), first); res.IsError {
		t.Fatalf("first report_finding failed: %s", res.Flatten())
	}
	// Same host (resolved from ip vs service asset) + same path -> host-normalized tier.
	second := `{"vulnclass":"SQL Injection","severity":"high","name":"SQLi in search","summary":"GET /api/search?sort=asc is injectable via the q parameter","asset_ids":[` + itoa64(svcID) + `]}`
	res := callGuardTool(t, ts.addFinding(), second)
	if text := res.Flatten(); res.IsError || !strings.Contains(text, "duplicate_not_registered") || !strings.Contains(text, `"fingerprint":"famh:`) {
		t.Fatalf("host-normalized duplicate should be suppressed, got: %s", text)
	}
	// Negative control: different path on the same host is a distinct finding.
	other := `{"vulnclass":"SQLi","severity":"high","name":"Login SQLi","summary":"GET /rest/user/login?email=x is injectable","asset_ids":[` + itoa64(ipID) + `]}`
	if res := callGuardTool(t, ts.addFinding(), other); res.IsError || strings.Contains(res.Flatten(), "duplicate_not_registered") {
		t.Fatalf("different path must not be suppressed: %s", res.Flatten())
	}
	// Pathless CORS reported twice with different assets: same host + title -> suppressed.
	cors1 := `{"vulnclass":"CORS Misconfiguration","severity":"medium","name":"Open CORS (Access-Control-Allow-Origin: *) on All Responses","summary":"CORS allows any origin on all responses.","asset_ids":[` + itoa64(ipID) + `]}`
	if res := callGuardTool(t, ts.addFinding(), cors1); res.IsError {
		t.Fatalf("cors first report failed: %s", res.Flatten())
	}
	cors2 := `{"vulnclass":"CORS Misconfiguration","severity":"medium","name":"Open CORS (Access-Control-Allow-Origin: *) on All Responses","summary":"CORS allows any origin on all responses.","asset_ids":[` + itoa64(svcID) + `]}`
	res = callGuardTool(t, ts.addFinding(), cors2)
	if text := res.Flatten(); res.IsError || !strings.Contains(text, "duplicate_not_registered") {
		t.Fatalf("pathless same-title duplicate should be suppressed, got: %s", text)
	}
	// Unknown asset on the first report, asset id on the second: same path/family.
	noAsset := `{"vulnclass":"SQL Injection","severity":"high","name":"Search SQLi","summary":"The /rest/products/search endpoint is vulnerable to SQL injection."}`
	if res := callGuardTool(t, ts.addFinding(), noAsset); res.IsError {
		t.Fatalf("no-asset report failed: %s", res.Flatten())
	}
	withAsset := `{"vulnclass":"SQLi","severity":"high","name":"Search SQLi","summary":"The /rest/products/search endpoint is vulnerable to SQL injection.","asset_ids":[` + itoa64(ipID) + `]}`
	res = callGuardTool(t, ts.addFinding(), withAsset)
	if text := res.Flatten(); res.IsError || !strings.Contains(text, "duplicate_not_registered") {
		t.Fatalf("same-path one-side-no-asset duplicate should be suppressed, got: %s", text)
	}
}

func itoa64(v int64) string {
	return strconv.FormatInt(v, 10)
}
