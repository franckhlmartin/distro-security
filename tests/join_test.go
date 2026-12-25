package tests

import (
	"testing"

	"github.com/franckhlmartin/distro-security/internal/config"
	"github.com/franckhlmartin/distro-security/internal/join"
)

func TestJoinCriticalUnionAndStatuses(t *testing.T) {
	cfg, err := config.Load("../config")
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	releases := cfg.ActiveReleases("prod")
	score := 9.8
	cves := map[string]join.CVEMeta{
		"CVE-2026-0001": {CVEID: "CVE-2026-0001", DisclosedOn: "2026-06-01", DisclosureSource: "cvelistV5", CNACVSS: &score, Title: "Heap overflow in OpenSSL", Description: "Heap overflow in OpenSSL."},
		"CVE-2026-0002": {CVEID: "CVE-2026-0002", DisclosedOn: "2026-06-01", DisclosureSource: "cvelistV5", InKEV: true},
	}
	records := []join.DistroRecord{
		{CVEID: "CVE-2026-0001", Distro: "debian", DistroRelease: "13", SourcePackage: "openssl", Status: "fixed", FixedOn: "2026-06-03", DateSource: "repo"},
		{CVEID: "CVE-2026-0002", Distro: "debian", DistroRelease: "13", SourcePackage: "openssl", Status: "wontfix", DateSource: "repo"},
		{CVEID: "CVE-2026-0002", Distro: "ubuntu", DistroRelease: "24.04", SourcePackage: "openssl", Status: "not_affected", DateSource: "repo"},
	}

	obs, cveRows := join.BuildObservations("2026-06-11T000000Z", "2026-06-11", cfg, releases, cves, records)
	if len(obs) != 3 {
		t.Fatalf("got %d obs, want 3", len(obs))
	}
	var gotDesc, gotTitle bool
	for _, row := range cveRows {
		if row.CVEID == "CVE-2026-0001" && row.Description != nil && *row.Description == "Heap overflow in OpenSSL." {
			gotDesc = true
		}
		if row.CVEID == "CVE-2026-0001" && row.Title != nil && *row.Title == "Heap overflow in OpenSSL" {
			gotTitle = true
		}
	}
	if !gotDesc || !gotTitle {
		t.Fatalf("CVE row missing CNA title or description: %+v", cveRows)
	}
	var gotFixed, gotWontfix, gotNA bool
	for _, o := range obs {
		switch o.Status {
		case "fixed":
			gotFixed = true
			if !o.InCritical || o.Days == nil || *o.Days != 2 || !o.Event {
				t.Errorf("bad fixed obs: %+v", o)
			}
		case "wontfix":
			gotWontfix = true
			if o.Event || o.Days == nil || *o.Days != 10 {
				t.Errorf("wontfix must be censored (event=false, days=10): %+v", o)
			}
		case "not_affected":
			gotNA = true
		}
	}
	if !gotFixed || !gotWontfix || !gotNA {
		t.Fatalf("missing expected statuses: fixed=%v wontfix=%v na=%v", gotFixed, gotWontfix, gotNA)
	}

	metrics := join.ComputeMetrics("2026-06-11T000000Z", "2026-06-11", obs)
	if len(metrics) == 0 {
		t.Fatal("expected computed metrics")
	}
	seenWin := map[int]bool{}
	for _, m := range metrics {
		seenWin[m.WindowMonths] = true
	}
	for _, w := range []int{1, 3, 6, 12, 24} {
		if !seenWin[w] {
			t.Errorf("metrics missing window %d", w)
		}
	}
}

func TestConfigValidation(t *testing.T) {
	if err := config.ValidateHTTPSURL("https://example.org/advisory"); err != nil {
		t.Errorf("valid https rejected: %v", err)
	}
	for _, bad := range []string{"http://example.org", "javascript:alert(1)", "data:text/html,hi"} {
		if err := config.ValidateHTTPSURL(bad); err == nil {
			t.Errorf("unsafe URL %q was accepted", bad)
		}
	}
	cfg, err := config.Load("../config")
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	if len(cfg.Packages.Packages) < 35 {
		t.Errorf("expected ~40 curated packages, got %d", len(cfg.Packages.Packages))
	}
	devPkgs := cfg.ActivePackages("dev")
	if len(devPkgs) != 2 {
		t.Errorf("expected 2 dev packages (linux, openssl), got %d", len(devPkgs))
	}
}
