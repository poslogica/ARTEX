package origin

import "testing"

func TestParseDeclaredGoal(t *testing.T) {
	text := "Provide a comprehensive penetration test report for http://192.168.5.242:3000, detailing all identified vulnerabilities."
	got := ParseDeclared(text)
	if len(got) != 1 {
		t.Fatalf("got %d origins, want 1: %+v", len(got), got)
	}
	o := got[0]
	if o.Scheme != "http" || o.Host != "192.168.5.242" || o.Port != 3000 {
		t.Fatalf("origin = %+v", o)
	}
	if o.String() != "http://192.168.5.242:3000" {
		t.Fatalf("String() = %q", o.String())
	}
}

func TestParseDeclaredDefaultsDedupePunctuation(t *testing.T) {
	text := "Test https://App.Example.com. and http://example.org:8080; again: https://app.example.com/"
	got := ParseDeclared(text)
	if len(got) != 2 {
		t.Fatalf("got %+v", got)
	}
	if got[0].Host != "app.example.com" || got[0].Port != 443 || got[0].Scheme != "https" {
		t.Fatalf("first = %+v", got[0])
	}
	if got[0].String() != "https://app.example.com" {
		t.Fatalf("default port should be omitted: %q", got[0].String())
	}
	if got[1].Host != "example.org" || got[1].Port != 8080 {
		t.Fatalf("second = %+v", got[1])
	}
	if got := ParseDeclared("no urls here"); got != nil {
		t.Fatalf("want nil, got %+v", got)
	}
}

func TestDrift(t *testing.T) {
	origins := []Origin{{Scheme: "http", Host: "192.168.5.242", Port: 3000}, {Scheme: "https", Host: "app.example.com", Port: 8443}}
	cases := []struct {
		host string
		port int
		want bool
	}{
		{"192.168.5.242", 3000, false},
		{"192.168.5.242", 8787, true},
		{"192.168.5.242", 11434, true},
		{"192.168.5.242", 0, false},
		{"APP.EXAMPLE.COM", 8443, false},
		{"app.example.com", 443, true},
		{"other.example.com", 8787, false},
		{"192.168.5.242.", 8787, true},
	}
	for _, c := range cases {
		if got := Drift(origins, c.host, c.port); got != c.want {
			t.Errorf("Drift(%q, %d) = %v, want %v", c.host, c.port, got, c.want)
		}
	}
	if Drift(nil, "192.168.5.242", 8787) {
		t.Error("no declared origins must not drift")
	}
}

func TestPortsForHostAndList(t *testing.T) {
	origins := ParseDeclared("http://h:3000 and https://h:8443 and http://h:3000")
	if got := PortsForHost(origins, "h"); len(got) != 2 || got[0] != 3000 || got[1] != 8443 {
		t.Fatalf("ports = %v", got)
	}
	if got, want := List(origins), "http://h:3000, https://h:8443"; got != want {
		t.Fatalf("List = %q want %q", got, want)
	}
}
