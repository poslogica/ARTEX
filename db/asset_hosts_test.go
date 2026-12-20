package db

import "testing"

// AssetHostsByIDs resolves ip and service asset rows on the same host to one
// host name (port stripped), which is what host-normalized dedupe compares.
func TestAssetHostsByIDs(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	var ipID, svcID, domID int64
	if err := d.QueryRow(`INSERT INTO assets(type, ip) VALUES ('ip','10.99.0.1') RETURNING id`).Scan(&ipID); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`INSERT INTO assets(type, domain, ip, url, port) VALUES ('service','10.99.0.1','10.99.0.1','http://10.99.0.1:3000',3000) RETURNING id`).Scan(&svcID); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`INSERT INTO assets(type, domain) VALUES ('subdomain','app.example.test') RETURNING id`).Scan(&domID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM assets WHERE id = ANY($1::bigint[])`, []int64{ipID, svcID, domID})
	})
	hosts, err := d.Exploration(0).AssetHostsByIDs([]int64{ipID, svcID, domID, 999999})
	if err != nil {
		t.Fatal(err)
	}
	if hosts[ipID] != "10.99.0.1" || hosts[svcID] != "10.99.0.1" {
		t.Fatalf("ip/service hosts = %q/%q, want one 10.99.0.1", hosts[ipID], hosts[svcID])
	}
	if hosts[domID] != "app.example.test" {
		t.Fatalf("domain host = %q", hosts[domID])
	}
	if _, ok := hosts[999999]; ok {
		t.Fatal("missing id must not resolve")
	}
}
