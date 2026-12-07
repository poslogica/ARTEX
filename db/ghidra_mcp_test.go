package db

import "testing"

// The ghidra MCP server is seeded from ARTEX_GHIDRA_URL with /mcp appended,
// unless ARTEX_GHIDRA_MCP_URL names the endpoint directly. It is opt-in and an
// existing row is never rewritten.
func TestSeedGhidraMCPServer(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	cleanupExec(t, d, `DELETE FROM mcp_servers WHERE name='ghidra'`)
	t.Cleanup(func() {
		cleanupExec(t, d, `DELETE FROM mcp_servers WHERE name='ghidra'`)
		d.Close()
	})

	readURL := func() string {
		t.Helper()
		var url string
		if err := d.QueryRow(`SELECT COALESCE(url,'') FROM mcp_servers WHERE name='ghidra'`).Scan(&url); err != nil {
			t.Fatal(err)
		}
		return url
	}

	t.Setenv("ARTEX_GHIDRA_URL", "")
	t.Setenv("ARTEX_GHIDRA_MCP_URL", "")
	if err := d.seedBuiltins(); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM mcp_servers WHERE name='ghidra'`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("seeded %d ghidra row(s) without ARTEX_GHIDRA_URL", n)
	}

	t.Setenv("ARTEX_GHIDRA_URL", "http://ghidra.internal:9090/")
	if err := d.seedBuiltins(); err != nil {
		t.Fatal(err)
	}
	var transport string
	var enabled bool
	var timeout int
	if err := d.QueryRow(`SELECT transport, enabled, COALESCE(timeout_seconds,120) FROM mcp_servers WHERE name='ghidra'`).
		Scan(&transport, &enabled, &timeout); err != nil {
		t.Fatal(err)
	}
	if transport != "http" || !enabled || timeout != 600 {
		t.Fatalf("seeded ghidra = transport %q, enabled %v, timeout %d", transport, enabled, timeout)
	}
	if got := readURL(); got != "http://ghidra.internal:9090/mcp" {
		t.Fatalf("derived url = %q", got)
	}

	cleanupExec(t, d, `DELETE FROM mcp_servers WHERE name='ghidra'`)
	t.Setenv("ARTEX_GHIDRA_MCP_URL", "http://mcp.internal/custom")
	if err := d.seedBuiltins(); err != nil {
		t.Fatal(err)
	}
	if got := readURL(); got != "http://mcp.internal/custom" {
		t.Fatalf("override url = %q", got)
	}

	if _, err := d.Exec(`UPDATE mcp_servers SET url=$1 WHERE name='ghidra'`, "http://edited:1/mcp"); err != nil {
		t.Fatal(err)
	}
	if err := d.seedBuiltins(); err != nil {
		t.Fatal(err)
	}
	if got := readURL(); got != "http://edited:1/mcp" {
		t.Fatalf("seed rewrote the operator's URL to %q", got)
	}
}
