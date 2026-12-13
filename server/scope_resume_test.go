package server

import (
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
)

// A scope grant resumes a parked worker only when the audit log shows the worker
// was refused for exactly what the grant now allows.
func TestDeniedByGrant(t *testing.T) {
	deny := func(host, ip string) sandbox.EgressLogEntry {
		return sandbox.EgressLogEntry{Host: host, ResolvedIP: ip, Decision: "deny"}
	}
	allow := func(host, ip string) sandbox.EgressLogEntry {
		return sandbox.EgressLogEntry{Host: host, ResolvedIP: ip, Decision: "allow"}
	}
	cases := []struct {
		name    string
		entries []sandbox.EgressLogEntry
		grant   db.ScopeEgress
		want    bool
	}{
		{
			name:    "domain grant for the denied host",
			entries: []sandbox.EgressLogEntry{deny("pentest-ground.com", "178.79.134.182")},
			grant:   db.ScopeEgress{Kind: "subdomain", Value: "pentest-ground.com"},
			want:    true,
		},
		{
			name:    "cidr grant covering the denied address",
			entries: []sandbox.EgressLogEntry{deny("pentest-ground.com", "178.79.134.182")},
			grant:   db.ScopeEgress{Kind: "cidr", Value: "178.79.134.182/32"},
			want:    true,
		},
		{
			name:    "cidr grant that does not cover the address",
			entries: []sandbox.EgressLogEntry{deny("pentest-ground.com", "178.79.134.182")},
			grant:   db.ScopeEgress{Kind: "cidr", Value: "10.0.0.0/8"},
			want:    false,
		},
		{
			name:    "different host",
			entries: []sandbox.EgressLogEntry{deny("pentest-ground.com", "178.79.134.182")},
			grant:   db.ScopeEgress{Kind: "root_domain", Value: "example.com"},
			want:    false,
		},
		{
			name:    "subdomain of the granted root domain",
			entries: []sandbox.EgressLogEntry{deny("shop.example.com", "203.0.113.9")},
			grant:   db.ScopeEgress{Kind: "root_domain", Value: "example.com"},
			want:    true,
		},
		{
			name:    "the newest decision wins: denied then allowed is not a denial",
			entries: []sandbox.EgressLogEntry{deny("pentest-ground.com", "178.79.134.182"), allow("pentest-ground.com", "178.79.134.182")},
			grant:   db.ScopeEgress{Kind: "subdomain", Value: "pentest-ground.com"},
			want:    false,
		},
		{
			name:    "resolve_failed for an in-scope name still counts",
			entries: []sandbox.EgressLogEntry{{Host: "pentest-ground.com", Decision: "resolve_failed"}},
			grant:   db.ScopeEgress{Kind: "domain", Value: "pentest-ground.com"},
			want:    true,
		},
		{
			name:    "no audit entries",
			entries: nil,
			grant:   db.ScopeEgress{Kind: "domain", Value: "pentest-ground.com"},
			want:    false,
		},
		{
			name:    "empty grant value",
			entries: []sandbox.EgressLogEntry{deny("pentest-ground.com", "178.79.134.182")},
			grant:   db.ScopeEgress{Kind: "domain", Value: " "},
			want:    false,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := deniedByGrant(c.entries, c.grant); got != c.want {
				t.Fatalf("deniedByGrant = %v, want %v", got, c.want)
			}
		})
	}
}

func TestGrantCoversHost(t *testing.T) {
	cases := []struct {
		grant db.ScopeEgress
		host  string
		ip    string
		want  bool
	}{
		{db.ScopeEgress{Kind: "ip", Value: "178.79.134.182"}, "x.example", "178.79.134.182", true},
		{db.ScopeEgress{Kind: "ip", Value: "178.79.134.182"}, "x.example", "178.79.134.183", false},
		{db.ScopeEgress{Kind: "cidr", Value: "10.0.0.0/8"}, "x", "10.1.2.3", true},
		{db.ScopeEgress{Kind: "cidr", Value: "10.0.0.0/8"}, "x", "", false},
		{db.ScopeEgress{Kind: "domain", Value: "*.example.com"}, "a.example.com", "", true},
		{db.ScopeEgress{Kind: "domain", Value: ".example.com"}, "a.example.com", "", true},
		{db.ScopeEgress{Kind: "domain", Value: "example.com"}, "notexample.com", "", false},
	}
	for _, c := range cases {
		if got := grantCoversHost(c.grant, c.host, c.ip); got != c.want {
			t.Errorf("grantCoversHost(%v, %q, %q) = %v, want %v", c.grant, c.host, c.ip, got, c.want)
		}
	}
}
