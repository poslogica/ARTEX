package agent

import (
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestEndpointPathTemplateNormalization(t *testing.T) {
	cases := map[string]string{
		"/api/Users/1":            "/api/users/{id}",
		"/api/Users/27":           "/api/users/{id}",
		"/api/Users/{id}":         "/api/users/{id}",
		"/rest/basket/7":          "/rest/basket/{id}",
		"/api/Recycles/123":       "/api/recycles/{id}",
		"/api/v1/products/search": "/api/v1/products/search",
		"/api/Users/123e4567-e89b-12d3-a456-426614174000/profile": "/api/users/{id}/profile",
	}
	for in, want := range cases {
		if got := normalizeEndpointPath(in); got != want {
			t.Errorf("normalizeEndpointPath(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestCWEAndTitleSimilarityDedupe(t *testing.T) {
	hosts := map[int64]string{947: "192.168.5.242", 748: "192.168.5.242"}
	id := func(cls, name, summary, evidence string, assets ...int64) findingLooseIdentity {
		return findingLooseIdentityOf(db.RecordFindingInput{
			VulnClass: cls, Name: name, Summary: summary, Evidence: evidence, AssetIDs: assets,
		}, hosts)
	}

	// Run 13 pair 253/260: template path in the summary vs concrete "GET /api/Users/1"
	// in the evidence; one report has no asset. Path templating makes paths equal.
	a := id("CWE-639: Insecure Direct Object Reference", "IDOR on /api/Users/{id} - Unauthorized Access to All User Profiles",
		"Any authenticated user can enumerate all user profiles by iterating numeric IDs at /api/Users/{id}, exposing email addresses, roles, deluxe tokens, and last login IPs of all users including administrators.", "")
	b := id("CWE-639: Insecure Direct Object Reference", "IDOR on /api/Users/{id} - Unauthorized Access to All User Profiles",
		"Any authenticated user can enumerate all user profiles by iterating numeric IDs at /api/Users/{id}, exposing email addresses, roles, deluxe tokens, and last login IPs of all users including administrators.",
		"1. test@test.com (id=27) can GET /api/Users/1 (admin@juice-sh.op): HTTP 200 returns full profile including email, role=admin.", 947)
	if a.path != "/api/users/{id}" || b.path != "/api/users/{id}" {
		t.Fatalf("paths: %q vs %q", a.path, b.path)
	}
	if fp, ok := looseFamilyFingerprint(a, b); !ok {
		t.Fatalf("numeric-vs-template path should match: %q ok=%v", fp, ok)
	}

	// Run 13 pair 265/269: CWE-942 labels + different wording -> misconfiguration +
	// title similarity (hosts both empty; paths empty).
	cors1 := id("CWE-942: Permissive Cross-domain Policy with Untrusted Domains", "Wildcard CORS configuration on all endpoints", "CORS allows any origin on all responses.", "")
	cors2 := id("CWE-942: Permissive Cross-domain Policy with Untrusted Domains", "Wildcard CORS misconfiguration", "CORS allows any origin on all responses.", "")
	if cors1.family != "misconfiguration" || cors2.family != "misconfiguration" {
		t.Fatalf("CWE-942 families = %q/%q, want misconfiguration", cors1.family, cors2.family)
	}
	if fp, ok := looseFamilyFingerprint(cors1, cors2); !ok {
		t.Fatalf("CORS wording variants should match: %q ok=%v", fp, ok)
	}

	// Run 13 pair 266/270: missing CSP/HSTS headers, different wording.
	csp1 := id("CWE-693: Protection Mechanism Failure", "Missing Content-Security-Policy and Strict-Transport-Security headers", "No CSP or HSTS header on responses.", "", 947)
	csp2 := id("CWE-693: Protection Mechanism Failure", "Missing CSP/HSTS security headers", "No CSP or HSTS header on responses.", "", 947)
	if fp, ok := looseFamilyFingerprint(csp1, csp2); !ok {
		t.Fatalf("CSP/HSTS wording variants should match: %q ok=%v", fp, ok)
	}

	// Run 13 pair 248/252: class "jwt" vs "CWE-287: Improper Authentication" —
	// familyCompatible treats jwt/authentication as one family; titles similar.
	jwt1 := id("jwt", "JWT Authentication Bypass via alg:none", "JWT alg:none authentication bypass - unsigned tokens accepted as valid admin sessions", "Crafted a JWT with header {\"alg\":\"none\"} ... GET /api/Users with alg:none token returned 200", 771)
	jwt2 := id("CWE-287: Improper Authentication", "JWT Algorithm Confusion - alg:none Authentication Bypass", "The server accepts unsigned JSON Web Tokens with alg:none, allowing an attacker to forge arbitrary JWTs and escalate privileges to admin.", "")
	if jwt2.family != "authentication" {
		t.Fatalf("CWE-287 family = %q, want authentication", jwt2.family)
	}
	if fp, ok := looseFamilyFingerprint(jwt1, jwt2); !ok {
		t.Fatalf("JWT/CWE-287 wording variants should match: %q ok=%v", fp, ok)
	}

	// Negative control: two distinct IDOR endpoints on the same host with
	// similar titles but DIFFERENT concrete paths must not match.
	u := id("CWE-639: Insecure Direct Object Reference", "IDOR on /api/Users/{id} - Unauthorized Access to All User Profiles", "Reads any profile at /api/Users/{id}.", "GET /api/Users/1 returns admin profile", 748)
	bk := id("CWE-639: Insecure Direct Object Reference", "IDOR on /rest/basket/{id} - Unauthorized Access to Other Users' Shopping Baskets", "Reads any basket at /rest/basket/{id}.", "GET /rest/basket/1 returns admin basket", 748)
	if u.path == bk.path {
		t.Fatalf("negative-control paths unexpectedly equal: %q", u.path)
	}
	if fp, ok := looseFamilyFingerprint(u, bk); ok {
		t.Fatalf("different concrete paths must not match: %q", fp)
	}
}

// force_register now requires a reason; re-verification must go through
// update_finding_report instead of re-registering the same finding.
func TestForceRegisterRequiresReason(t *testing.T) {
	ts := NewToolSet(nil, "")
	body := `{"force_register":true,"vulnclass":"sqli","severity":"high","summary":"GET /api/search?q=1 is injectable"}`
	res := callGuardTool(t, ts.addFinding(), body)
	if !res.IsError || !strings.Contains(res.Flatten(), "force_register_reason") {
		t.Fatalf("force_register without reason must be rejected mentioning force_register_reason, got: %s", res.Flatten())
	}
	// Schema advertises the reason field.
	schema := ts.addFinding().InputSchema()
	raw := schema["properties"].(map[string]any)
	if _, ok := raw["force_register_reason"]; !ok {
		t.Fatal("report_finding schema must advertise force_register_reason")
	}
}
