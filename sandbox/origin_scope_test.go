package sandbox

import (
	"context"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/origin"
)

// TestEgressPolicyOriginPortDriftIP is S3-C: with a declared origin an approved
// /32 scope allows only the declared port; every other port of that host is
// denied even though the address is inside the CIDR.
func TestEgressPolicyOriginPortDriftIP(t *testing.T) {
	pol, err := NewEgressPolicy("origin-scope", nil, []string{"203.0.113.0/24"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	pol.Origins = origin.ParseDeclared("Penetration test of http://203.0.113.5:8080/")
	ctx := context.Background()

	if err := pol.CheckURL(ctx, "http://203.0.113.5:8080/api"); err != nil {
		t.Fatalf("declared origin port denied: %v", err)
	}
	for _, u := range []string{
		"http://203.0.113.5:8081/",
		"http://203.0.113.5:11434/v1/models",
		"https://203.0.113.5:8443/",
	} {
		err := pol.CheckURL(ctx, u)
		if err == nil || !strings.Contains(err.Error(), "out of the task's declared origin") {
			t.Errorf("CheckURL(%s) = %v, want origin-drift denial", u, err)
		}
	}

	if _, err := pol.Check(ctx, "203.0.113.5", 8080, "http-connect"); err != nil {
		t.Fatalf("Check declared port: %v", err)
	}
	if _, err := pol.Check(ctx, "203.0.113.5", 8081, "http-connect"); err == nil || !strings.Contains(err.Error(), "out of the task's declared origin") {
		t.Fatalf("Check undeclared port = %v, want origin-drift denial", err)
	}
	// Hosts the goal does not declare keep the normal CIDR scope.
	if err := pol.CheckURL(ctx, "http://203.0.113.9:8081/"); err != nil {
		t.Fatalf("host not declared by the goal should stay in scope: %v", err)
	}
}

// A declared domain origin is reachable on its default port only; the port
// check runs before the domain scope allowlist.
func TestEgressPolicyOriginPortDriftDomain(t *testing.T) {
	pol, err := NewEgressPolicy("origin-scope", []string{"allowed.example"}, []string{"93.184.216.0/24"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	pol.Resolver = tableResolver(map[string][]string{"allowed.example": {"93.184.216.34"}})
	pol.Origins = origin.ParseDeclared("Report for https://allowed.example/")
	ctx := context.Background()

	if err := pol.CheckURL(ctx, "https://allowed.example/"); err != nil {
		t.Fatalf("declared https origin denied: %v", err)
	}
	for _, u := range []string{"https://allowed.example:8443/", "http://allowed.example/"} {
		err := pol.CheckURL(ctx, u)
		if err == nil || !strings.Contains(err.Error(), "out of the task's declared origin") {
			t.Errorf("CheckURL(%s) = %v, want origin-drift denial", u, err)
		}
	}
	if _, err := pol.Check(ctx, "allowed.example", 8443, "http-connect"); err == nil || !strings.Contains(err.Error(), "out of the task's declared origin") {
		t.Fatalf("Check undeclared port = %v, want origin-drift denial", err)
	}
	if _, err := pol.Check(ctx, "allowed.example", 443, "http-connect"); err != nil {
		t.Fatalf("Check declared port: %v", err)
	}
}

// Without declared origins nothing changes: the whole CIDR stays reachable on
// every port.
func TestEgressPolicyNoOriginsUnchanged(t *testing.T) {
	pol, err := NewEgressPolicy("no-origin", nil, []string{"203.0.113.0/24"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := pol.CheckURL(context.Background(), "http://203.0.113.5:8787/"); err != nil {
		t.Fatalf("no declared origins: %v", err)
	}
}

func TestFormatScopeOrigins(t *testing.T) {
	origins := origin.ParseDeclared("http://h:8080 and https://h/ and http://h:8080")
	if got, want := formatScopeOrigins(origins), "http://h:8080,https://h"; got != want {
		t.Fatalf("formatScopeOrigins = %q want %q", got, want)
	}
	if got := formatScopeOrigins(nil); got != "" {
		t.Fatalf("formatScopeOrigins(nil) = %q", got)
	}
}
