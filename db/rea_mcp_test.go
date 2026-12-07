package db

import "testing"

// The rea MCP server is seeded only when the deployment names it, so a stack
// without the sidecar does not carry a server that always fails to connect.
// An existing row is never rewritten: the operator's URL wins.
func TestSeedREAMCPServer(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	cleanupExec(t, d, `DELETE FROM mcp_servers WHERE name='rea'`)
	t.Cleanup(func() {
		cleanupExec(t, d, `DELETE FROM mcp_servers WHERE name='rea'`)
		d.Close()
	})

	count := func() int {
		t.Helper()
		var n int
		if err := d.QueryRow(`SELECT count(*) FROM mcp_servers WHERE name='rea'`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	t.Setenv("ARTEX_REA_URL", "")
	if err := d.seedBuiltins(); err != nil {
		t.Fatal(err)
	}
	if n := count(); n != 0 {
		t.Fatalf("seeded %d rea row(s) without ARTEX_REA_URL", n)
	}

	t.Setenv("ARTEX_REA_URL", "http://rea:8765/mcp")
	if err := d.seedBuiltins(); err != nil {
		t.Fatal(err)
	}
	var transport, url string
	var enabled bool
	var timeout int
	if err := d.QueryRow(`SELECT transport, COALESCE(url,''), enabled, COALESCE(timeout_seconds,120) FROM mcp_servers WHERE name='rea'`).
		Scan(&transport, &url, &enabled, &timeout); err != nil {
		t.Fatal(err)
	}
	if transport != "http" || url != "http://rea:8765/mcp" || !enabled || timeout != 600 {
		t.Fatalf("seeded rea = transport %q, url %q, enabled %v, timeout %d", transport, url, enabled, timeout)
	}

	if _, err := d.Exec(`UPDATE mcp_servers SET url=$1 WHERE name='rea'`, "http://custom:1/mcp"); err != nil {
		t.Fatal(err)
	}
	if err := d.seedBuiltins(); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT COALESCE(url,'') FROM mcp_servers WHERE name='rea'`).Scan(&url); err != nil {
		t.Fatal(err)
	}
	if url != "http://custom:1/mcp" {
		t.Fatalf("seed rewrote the operator's URL to %q", url)
	}
}
