package intercept

import (
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/origin"
)

// TestTargetGateOriginLockNotCoveredByGrant is the S3 origin lock: an approved
// scope grant covers the origins the task goal declares. Another port of a
// declared host is out-of-origin: the grant does not cover it and the gate
// raises its own approval request instead of passing it.
func TestTargetGateOriginLockNotCoveredByGrant(t *testing.T) {
	g := newGate(t)
	g.store.grants = []db.ScopeEgress{{Kind: "cidr", Value: "192.0.2.0/24"}}
	g.scope.DeclaredOrigins = origin.ParseDeclared("Penetration test of http://192.0.2.5:8095/ (API).")

	g.passes("declared origin port is covered by the grant", g.check("Bash", `{"command":"curl http://192.0.2.5:8095/api"}`))
	r := g.requests("another port of a declared host", g.check("Bash", `{"command":"curl http://192.0.2.5:8096/"}`))
	if r.Host != "192.0.2.5" || r.Port != 8096 || r.Reason != "no_pin" {
		t.Fatalf("drift request = %+v, want host 192.0.2.5:8096 reason no_pin", r)
	}
	r = g.requests("a third port of a declared host", g.check("Bash", `{"command":"curl http://192.0.2.5:11434/v1/models"}`))
	if r.Port != 11434 {
		t.Fatalf("drift request port = %d, want 11434", r.Port)
	}
	// A host the goal never declares keeps the normal grant path.
	g.passes("host not in the goal is still grant-covered", g.check("Bash", `{"command":"curl http://192.0.2.7:8096/"}`))
}

// A declared https origin covers its scheme default port (443); another port
// of the same name is out-of-origin and requested by name (not resolved).
func TestTargetGateOriginLockDomainDefaultPort(t *testing.T) {
	g := newGate(t)
	g.store.grants = []db.ScopeEgress{{Kind: "domain", Value: "lab.test"}}
	g.res.set("app.lab.test", "203.0.113.7")
	g.scope.DeclaredOrigins = origin.ParseDeclared("Report for https://app.lab.test/")
	g.passes("declared default port", g.fetch("https://app.lab.test/"))
	r := g.requests("other port on the declared name", g.fetch("https://app.lab.test:8443/"))
	if r.Host != "app.lab.test" || r.Port != 8443 {
		t.Fatalf("drift request = %+v, want app.lab.test:8443", r)
	}
}

// Every port a goal declares is inside its origin; a scope grant still covers
// all of them, and a host the goal declares without a port (port 0, unknown)
// is never treated as drift.
func TestTargetGateOriginLockMultipleDeclaredPorts(t *testing.T) {
	g := newGate(t)
	g.store.grants = []db.ScopeEgress{{Kind: "cidr", Value: "192.0.2.0/24"}}
	g.scope.DeclaredOrigins = origin.ParseDeclared("http://192.0.2.5:8095/ and http://192.0.2.5:8080/admin")
	g.passes("first declared port", g.check("Bash", `{"command":"curl http://192.0.2.5:8095/"}`))
	g.passes("second declared port", g.check("Bash", `{"command":"curl http://192.0.2.5:8080/admin"}`))
	g.requests("undeclared port", g.check("Bash", `{"command":"curl http://192.0.2.5:3000/"}`))
	if origin.Drift(g.scope.DeclaredOrigins, "192.0.2.5", 0) {
		t.Fatal("port 0 (unknown) must not be drift")
	}
}

// Without declared origins the behaviour is unchanged: a grant covers every
// port of the granted CIDR.
func TestTargetGateOriginLockNoOriginsUnchanged(t *testing.T) {
	g := newGate(t)
	g.store.grants = []db.ScopeEgress{{Kind: "cidr", Value: "192.0.2.0/24"}}
	g.passes("no declared origins, any port", g.check("Bash", `{"command":"curl http://192.0.2.5:8787/"}`))
}
