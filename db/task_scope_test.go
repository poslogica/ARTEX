package db

import "testing"

func TestCoverageEnabledWithoutTask(t *testing.T) {
	on, err := (&AssetStore{}).CoverageEnabled(0)
	if err != nil || !on {
		t.Fatalf("enabled=%v err=%v", on, err)
	}
}

func TestCoverageEnabledMissingRowStaysOn(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	on, err := d.Assets().CoverageEnabled(9_000_000_000_001)
	if err != nil || !on {
		t.Fatalf("missing task: enabled=%v err=%v, want enabled with no error", on, err)
	}
}

func TestCoverageEnabledQueryErrorStaysOn(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	on, err := d.Assets().CoverageEnabled(1)
	if err == nil || !on {
		t.Fatalf("failed query: enabled=%v err=%v, want enabled and the error", on, err)
	}
}

// TestStripHostPort covers the ip:port / [ipv6]:port stripping used by the
// ip/cidr scope path so a target like "10.0.188.136:3000" no longer 404s.
func TestStripHostPort(t *testing.T) {
	cases := []struct{ in, want string }{
		{"10.0.188.136:3000", "10.0.188.136"},       // the reported IP case
		{"10.0.188.136", "10.0.188.136"},            // bare IPv4 unchanged
		{"[2001:db8::1]:8080", "2001:db8::1"},       // bracketed IPv6 + port
		{"2001:db8::1", "2001:db8::1"},              // bare IPv6 unchanged (has colons)
		{" 1.2.3.4:80 ", "1.2.3.4"},                 // trims surrounding space
		{"example.com:443", "example.com"},          // domain + port → bare host
		{"api.example.com:8080", "api.example.com"}, // subdomain + port
		{"example.com", "example.com"},              // bare domain unchanged
	}
	for _, c := range cases {
		if got := stripHostPort(c.in); got != c.want {
			t.Errorf("stripHostPort(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

// TestAddOperatorScopeReturnsTheStoredRowID pins the operator API contract: the
// POST answers with the stored scope row, and adding a target that is already
// granted returns the existing row's id instead of the zero value (the conflict
// key includes kind, so an ip add and a cidr add stay separate rows).
func TestAddOperatorScopeReturnsTheStoredRowID(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	task, err := d.CreateTaskWithOptions("scope-id-task", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatalf("CreateTaskWithOptions: %v", err)
	}
	as := d.Assets()

	first, err := as.AddOperatorScope(task.ID, "ip", "203.0.113.77", "test")
	if err != nil {
		t.Fatalf("first add: %v", err)
	}
	if first.ID == 0 {
		t.Fatalf("first add returned id 0; want the stored row id")
	}
	again, err := as.AddOperatorScope(task.ID, "ip", "203.0.113.77", "test")
	if err != nil {
		t.Fatalf("duplicate add: %v", err)
	}
	if again.ID != first.ID {
		t.Fatalf("duplicate add id = %d, want the existing row %d", again.ID, first.ID)
	}
	rows, err := as.ListTaskScope(task.ID)
	if err != nil {
		t.Fatalf("ListTaskScope: %v", err)
	}
	if len(rows) != 1 || rows[0].ID != first.ID {
		t.Fatalf("scope rows = %+v, want exactly the one granted row %d", rows, first.ID)
	}
}
