package tests

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/franckhlmartin/distro-security/internal/collect"
	"github.com/franckhlmartin/distro-security/internal/config"
	"github.com/franckhlmartin/distro-security/internal/join"
)

func TestSSRFGuardAndZipSlip(t *testing.T) {
	c := collect.NewClient(t.TempDir())
	if _, err := c.Get(context.Background(), "http://169.254.169.254/latest/meta-data/", 0); err == nil {
		t.Fatal("expected SSRF guard to reject metadata IP")
	}
	// Plaintext http:// is rejected even for an allowlisted host.
	if _, err := c.Get(context.Background(), "http://github.com/foo", 0); err == nil {
		t.Fatal("expected SSRF guard to reject plaintext http:// by default")
	}
	// Redirects to disallowed hosts must be blocked.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://example.invalid/secret", http.StatusFound)
	}))
	defer srv.Close()
	c.AllowHost("127.0.0.1")
	c.AllowHTTP = true
	c.AllowPrivateIPs = true
	if _, err := c.Get(context.Background(), srv.URL+"/start", 0); err == nil {
		t.Fatal("expected redirect to disallowed host to be rejected")
	}
	// Private IP dial guard rejects loopback when AllowPrivateIPs is false.
	c.AllowPrivateIPs = false
	if _, err := c.Get(context.Background(), srv.URL+"/start", 0); err == nil {
		t.Fatal("expected dialer to reject loopback IP when AllowPrivateIPs is false")
	}
	if err := collect.SafeArchiveMember("../../etc/passwd"); err == nil {
		t.Fatal("expected SafeArchiveMember to reject traversal")
	}
	if err := collect.SafeArchiveMember("/etc/passwd"); err == nil {
		t.Fatal("expected SafeArchiveMember to reject absolute path")
	}
	if err := collect.SafeArchiveMember("APKINDEX"); err != nil {
		t.Fatalf("valid member rejected: %v", err)
	}
	for _, bad := range []string{"CVE-2024-../../etc/passwd", "CVE-2024-1234?x=1", "CVE-2024-1234#frag", "CVE-abcd-1234", "CVE-2024-123"} {
		if got := collect.CVEListRelPath(bad); got != "" {
			t.Fatalf("expected CVEListRelPath(%q) to return empty, got %q", bad, got)
		}
	}
	if got := collect.CVEListRelPath("CVE-2024-6387"); got != "cves/2024/6xxx/CVE-2024-6387.json" {
		t.Fatalf("unexpected CVEListRelPath: %q", got)
	}
}

func TestParsers(t *testing.T) {
	cveJSON := `{"cveMetadata":{"cveId":"CVE-2026-1234","datePublished":"2026-05-10T12:00:00Z"},"containers":{"cna":{"title":"Heap overflow in OpenSSL","descriptions":[{"lang":"es","value":"texto"},{"lang":"en","value":"Heap overflow in OpenSSL.\n\nRemote crash."}],"metrics":[{"cvssV3_1":{"baseScore":8.1}},{"cvssV4_0":{"baseScore":9.3}}]}}}`
	rec, err := collect.ParseCVEJSON([]byte(cveJSON))
	if err != nil || rec.CVEID != "CVE-2026-1234" || rec.DisclosedOn != "2026-05-10" || rec.CNACVSS == nil || *rec.CNACVSS != 9.3 || rec.Title != "Heap overflow in OpenSSL" || rec.Description != "Heap overflow in OpenSSL.\n\nRemote crash." {
		t.Fatalf("unexpected ParseCVEJSON result: %+v err=%v", rec, err)
	}

	cfg, err := config.Load("../config")
	if err != nil {
		t.Fatal(err)
	}
	uct := "Candidate: CVE-2026-1234\nPriority: critical\nPublicDate: 2026-05-10\nnoble_openssl: released (3.0.13-0ubuntu3.5)\n"
	uRecs := collect.ParseUbuntuCVE(uct, cfg.Releases.Releases)
	if len(uRecs) != 1 || uRecs[0].Status != "fixed" || uRecs[0].FixedVersion != "3.0.13-0ubuntu3.5" || uRecs[0].Severity != "critical" {
		t.Fatalf("unexpected ParseUbuntuCVE: %+v", uRecs)
	}

	otherXML := `<otherdata><package name="openssl"><version ver="3.2.2" rel="6.el10"/><changelog>Fix CVE-2026-1234</changelog></package></otherdata>`
	fixes, err := collect.ParseOtherXML(strings.NewReader(otherXML), map[string]bool{"openssl": true})
	if err != nil || len(fixes) != 1 || fixes[0].CVEID != "CVE-2026-1234" {
		t.Fatalf("unexpected ParseOtherXML: %+v err=%v", fixes, err)
	}

	kernelXML := `<otherdata>
	  <package name="kernel-core"><version ver="5.14.0" rel="741.37.2.el9_9"/>
	    <changelog date="1797508802">- tls: set the copy cursor before cloning plaintext {CVE-2026-145930}</changelog>
	    <changelog date="1797400000">- earlier rebuild mentioning {CVE-2026-145930}</changelog>
	  </package>
	  <package name="unrelated"><version ver="1" rel="1"/><changelog date="1797508802">CVE-2026-145930</changelog></package>
	</otherdata>`
	kFixes, err := collect.ParseOtherXML(strings.NewReader(kernelXML), map[string]bool{"kernel": true})
	if err != nil || len(kFixes) != 1 || kFixes[0].SourcePackage != "kernel" || kFixes[0].CVEID != "CVE-2026-145930" || kFixes[0].ChangelogOn != "2026-12-16" {
		t.Fatalf("unexpected kernel changelog parse: %+v err=%v", kFixes, err)
	}

	merged := collect.MergeAlmaLinuxFixes(
		[]join.DistroRecord{{CVEID: "CVE-2026-1", Distro: "almalinux", DistroRelease: "9", SourcePackage: "openssl", Status: "fixed", DateSource: "alsa"}},
		[]join.DistroRecord{
			{CVEID: "CVE-2026-1", Distro: "almalinux", DistroRelease: "9", SourcePackage: "openssl", Status: "fixed", DateSource: "changelog"},
			{CVEID: "CVE-2026-145930", Distro: "almalinux", DistroRelease: "9", SourcePackage: "kernel", Status: "fixed", FixedOn: "2026-12-17", DateSource: "changelog"},
		},
	)
	if len(merged) != 2 || merged[0].DateSource != "alsa" || merged[1].CVEID != "CVE-2026-145930" {
		t.Fatalf("unexpected MergeAlmaLinuxFixes: %+v", merged)
	}

	apk := "P:openssl\nV:3.3.2-r0\n\nP:curl\nV:8.11.0-r0\n"
	pkgs := collect.ParseAlpineAPKINDEX(apk)
	if pkgs["openssl"] != "3.3.2-r0" || pkgs["curl"] != "8.11.0-r0" {
		t.Fatalf("unexpected ParseAlpineAPKINDEX: %+v", pkgs)
	}

	msrcVEX := `{
		"document": {
			"tracking": {"initial_release_date": "2026-11-20T00:00:00Z"},
			"aggregate_severity": {"text": "Critical"}
		},
		"product_tree": {
			"full_product_names": [
				{"product_id": "azl4-ssl", "name": "azl4 openssl 3.5.4-1.azl4"},
				{"product_id": "azl4-curl", "name": "Azure Linux 4.0:curl-8.15.0-2.azl4"},
				{"product_id": "azl3-ssl", "name": "azl3 openssl 3.3.0-1.azl3"}
			]
		},
		"vulnerabilities": [{
			"cve": "CVE-2026-99999",
			"product_status": {
				"fixed": ["azl4-ssl", "azl3-ssl"],
				"under_investigation": ["azl4-curl"]
			},
			"remediations": [
				{"category": "vendor_fix", "date": "2026-11-22T00:00:00Z", "product_ids": ["azl4-ssl"]}
			]
		}]
	}`
	azRecs, err := collect.ParseAzureLinux4VEX([]byte(msrcVEX))
	if err != nil || len(azRecs) != 2 {
		t.Fatalf("unexpected ParseAzureLinux4VEX: %+v err=%v", azRecs, err)
	}
	if azRecs[0].SourcePackage != "openssl" || azRecs[0].Status != "fixed" || azRecs[0].FixedOn != "2026-11-22" || azRecs[0].DistroRelease != "4.0" {
		t.Fatalf("unexpected fixed azl4 rec: %+v", azRecs[0])
	}
	if azRecs[1].SourcePackage != "curl" || azRecs[1].Status != "open" || azRecs[1].DistroRelease != "4.0" {
		t.Fatalf("unexpected open azl4 rec: %+v", azRecs[1])
	}

	azOVAL := `<oval_definitions>
	  <definitions>
	    <definition class="vulnerability" id="oval:com.microsoft.azurelinux:def:1">
	      <metadata>
	        <reference ref_id="CVE-2026-145928" source="CVE"/>
	        <patchable>true</patchable>
	        <advisory_date>2026-12-16T11:47:45Z</advisory_date>
	        <severity>Medium</severity>
	      </metadata>
	      <criteria><criterion comment="Package kernel is earlier than 6.6.164.1-1, affected by CVE-2026-145928"/></criteria>
	    </definition>
	    <definition class="vulnerability" id="oval:com.microsoft.azurelinux:def:2">
	      <metadata>
	        <reference ref_id="CVE-2024-12797" source="CVE"/>
	        <patchable>Not Applicable</patchable>
	        <severity>High</severity>
	      </metadata>
	      <criteria><criterion comment="Package openssl is earlier than 3.0.0-1, affected by CVE-2024-12797"/></criteria>
	    </definition>
	  </definitions>
	</oval_definitions>`
	az3Recs, err := collect.ParseAzureLinuxOVAL(strings.NewReader(azOVAL), "3.0")
	if err != nil || len(az3Recs) != 2 {
		t.Fatalf("unexpected ParseAzureLinuxOVAL: %+v err=%v", az3Recs, err)
	}
	if az3Recs[0].SourcePackage != "kernel" || az3Recs[0].Status != "fixed" || az3Recs[0].FixedOn != "2026-12-16" || az3Recs[0].FixedVersion != "6.6.164.1-1" || az3Recs[0].Severity != "medium" {
		t.Fatalf("unexpected azl3 fixed rec: %+v", az3Recs[0])
	}
	if az3Recs[1].SourcePackage != "openssl" || az3Recs[1].Status != "not_affected" || az3Recs[1].FixedOn != "" {
		t.Fatalf("unexpected azl3 not_affected rec: %+v", az3Recs[1])
	}

	if got := collect.SUSEVEXURL("", "CVE-2024-6119"); got != "https://ftp.suse.com/pub/projects/security/csaf-vex/2024/cve-2024-6119.json" {
		t.Fatalf("unexpected SUSE VEX URL: %s", got)
	}
	suseVEX := `{
		"document": {"tracking": {"initial_release_date": "2024-09-04T03:30:46Z"}, "aggregate_severity": {"text": "Moderate"}},
		"vulnerabilities": [{
			"cve": "CVE-2024-6119",
			"product_status": {
				"recommended": [
					"openSUSE Leap 15.6:openssl-3-3.1.4-150600.5.15.1",
					"openSUSE Leap 15.6:openssl-3-doc-3.1.4-150600.5.15.1",
					"SUSE Linux Enterprise Server 15 SP6:openssl-3-3.1.4-150600.5.15.1",
					"SUSE Linux Enterprise Server for SAP Applications 15 SP6:openssl-3-3.1.4-150600.5.15.1",
					"openSUSE Tumbleweed:kernel-source-7.3.8-1.1"
				],
				"known_affected": ["openSUSE Leap 16.0:openssl-3"],
				"known_not_affected": ["openSUSE Leap 16.1:openssl"]
			}
		}]
	}`
	suseAllow := map[string]bool{"openssl-3": true, "openssl": true, "kernel-default": true}
	suseRecs, err := collect.ParseSUSEVEX([]byte(suseVEX), cfg.Releases.Releases, suseAllow)
	if err != nil {
		t.Fatalf("ParseSUSEVEX: %v", err)
	}
	var leapFixed, sleFixed, twKernel, leapOpen, leapNA bool
	for _, rec := range suseRecs {
		if rec.DistroRelease == "leap-15.6" && rec.SourcePackage == "openssl-3" && rec.Status == "fixed" && rec.FixedOn == "2024-09-04" {
			leapFixed = true
		}
		if rec.DistroRelease == "sle-15-sp6" && rec.SourcePackage == "openssl-3" && rec.Status == "fixed" {
			sleFixed = true
		}
		if rec.DistroRelease == "tumbleweed" && rec.SourcePackage == "kernel-default" && rec.Status == "fixed" {
			twKernel = true
		}
		if rec.DistroRelease == "leap-16.0" && rec.SourcePackage == "openssl-3" && rec.Status == "open" {
			leapOpen = true
		}
		if rec.DistroRelease == "leap-16.1" && rec.SourcePackage == "openssl" && rec.Status == "not_affected" {
			leapNA = true
		}
		if strings.Contains(rec.SourcePackage, "doc") || strings.Contains(rec.DistroRelease, "sap") {
			t.Fatalf("unexpected SUSE record: %+v", rec)
		}
	}
	if !leapFixed || !sleFixed || !twKernel || !leapOpen || !leapNA {
		t.Fatalf("SUSE VEX records incomplete: %+v", suseRecs)
	}

	azlFixWins := `{
		"document": {"tracking": {"initial_release_date": "2026-11-20T00:00:00Z"}, "aggregate_severity": {"text": "Critical"}},
		"product_tree": {"full_product_names": [
			{"product_id": "fixed-kernel", "name": "azl4 kernel 0:6.18.64-1.1.azl4 as a component of Azure Linux 4.0"},
			{"product_id": "range-kernel", "name": "<azl4 kernel 0:6.18.64-1.1.azl4 as a component of Azure Linux 4.0"},
			{"product_id": "old-kernel", "name": "azl4 kernel 0:6.18.62-1.1.azl4 as a component of Azure Linux 4.0"},
			{"product_id": "fixed-httpd", "name": "azl4 httpd 0:2.4.71-1.2.1.azl4 as a component of Azure Linux 4.0"},
			{"product_id": "range-httpd", "name": "<azl4 httpd 0:2.4.71-1.2.1.azl4 as a component of Azure Linux 4.0"}
		]},
		"vulnerabilities": [{
			"cve": "CVE-2026-99679",
			"product_status": {
				"fixed": ["fixed-kernel", "fixed-httpd"],
				"known_affected": ["range-kernel", "range-httpd"],
				"under_investigation": ["old-kernel"]
			},
			"remediations": [
				{"category": "vendor_fix", "date": "2026-11-20T18:08:55Z", "product_ids": ["range-kernel"]}
			]
		}]
	}`
	azlFixRecs, err := collect.ParseAzureLinux4VEX([]byte(azlFixWins))
	if err != nil {
		t.Fatalf("ParseAzureLinux4VEX fix-wins: %v", err)
	}
	gotKernel, gotHttpd := "", ""
	for _, rec := range azlFixRecs {
		if rec.SourcePackage == "kernel" {
			gotKernel = rec.Status
		}
		if rec.SourcePackage == "httpd" {
			gotHttpd = rec.Status
		}
		if rec.SourcePackage != "kernel" && rec.SourcePackage != "httpd" {
			t.Fatalf("unexpected Azure 4 collapsed package: %+v", rec)
		}
	}
	if gotKernel != "fixed" || gotHttpd != "fixed" || len(azlFixRecs) != 2 {
		t.Fatalf("Azure 4 VEX fix did not win over older/range products: %+v", azlFixRecs)
	}

	azlStillOpen := `{
		"document": {"tracking": {"initial_release_date": "2026-12-03T00:00:00Z"}},
		"product_tree": {"full_product_names": [
			{"product_id": "cur-kernel", "name": "azl4 kernel 0:6.18.66-2.1.azl4 as a component of Azure Linux 4.0"},
			{"product_id": "old-kernel", "name": "azl4 kernel 0:6.18.64-1.1.azl4 as a component of Azure Linux 4.0"}
		]},
		"vulnerabilities": [{
			"cve": "CVE-2026-143156",
			"product_status": {
				"known_affected": ["cur-kernel"],
				"under_investigation": ["old-kernel"]
			}
		}]
	}`
	azlOpenRecs, err := collect.ParseAzureLinux4VEX([]byte(azlStillOpen))
	if err != nil || len(azlOpenRecs) != 1 || azlOpenRecs[0].SourcePackage != "kernel" || azlOpenRecs[0].Status != "open" {
		t.Fatalf("Azure 4 current kernel should stay open: %+v err=%v", azlOpenRecs, err)
	}

	suseFixWins := `{
		"document": {"tracking": {"initial_release_date": "2024-11-07T00:00:00Z"}, "aggregate_severity": {"text": "Important"}},
		"vulnerabilities": [{
			"cve": "CVE-2024-50162",
			"product_status": {
				"recommended": [
					"SUSE Linux Enterprise Server 15 SP6:kernel-default-6.4.0-150600.23.50.1",
					"SUSE Linux Enterprise Server 15 SP6:kernel-source-6.4.0-150600.23.50.1",
					"SUSE Linux Enterprise Server 16.0:MozillaFirefox-153.5.1-160000.1.1"
				],
				"known_affected": [
					"SUSE Linux Enterprise Server 15 SP6:kernel-default",
					"SUSE Linux Enterprise Server 15 SP6:kernel-source",
					"SUSE Linux Enterprise Server 16.0:MozillaFirefox",
					"SUSE Linux Enterprise Server 15 SP6:kernel-default"
				]
			}
		}]
	}`
	suseFixRecs, err := collect.ParseSUSEVEX([]byte(suseFixWins), cfg.Releases.Releases, map[string]bool{"kernel-default": true, "MozillaFirefox": true})
	if err != nil {
		t.Fatalf("ParseSUSEVEX fix-wins: %v", err)
	}
	var sleKernel, sleFirefox string
	for _, rec := range suseFixRecs {
		if rec.DistroRelease == "sle-15-sp6" && rec.SourcePackage == "kernel-default" {
			sleKernel = rec.Status
		}
		if rec.DistroRelease == "sle-16.0" && rec.SourcePackage == "MozillaFirefox" {
			sleFirefox = rec.Status
		}
	}
	if sleKernel != "fixed" || sleFirefox != "fixed" {
		t.Fatalf("SUSE recommended fix did not win over unversioned known_affected: %+v", suseFixRecs)
	}

	suseStillOpen := `{
		"document": {"tracking": {"initial_release_date": "2025-09-01T00:00:00Z"}},
		"vulnerabilities": [{
			"cve": "CVE-2025-38728",
			"product_status": {
				"known_affected": [
					"SUSE Linux Enterprise Server 15 SP6:kernel-default",
					"SUSE Linux Enterprise Server 15 SP6:kernel-source"
				]
			}
		}]
	}`
	suseOpenRecs, err := collect.ParseSUSEVEX([]byte(suseStillOpen), cfg.Releases.Releases, map[string]bool{"kernel-default": true})
	if err != nil || len(suseOpenRecs) != 1 || suseOpenRecs[0].Status != "open" || suseOpenRecs[0].SourcePackage != "kernel-default" {
		t.Fatalf("SUSE unfixed kernel should stay open: %+v err=%v", suseOpenRecs, err)
	}

	suseLTSS := `{
		"document": {"tracking": {"initial_release_date": "2025-09-04T00:00:00Z"}, "aggregate_severity": {"text": "Important"}},
		"vulnerabilities": [{
			"cve": "CVE-2025-38728",
			"product_status": {
				"recommended": [
					"SUSE Linux Enterprise Server 15 SP6-LTSS:kernel-default-6.4.0-150600.23.84.1",
					"SUSE Linux Enterprise Server 15 SP6-LTSS:kernel-source-6.4.0-150600.23.84.1"
				],
				"known_affected": [
					"SUSE Linux Enterprise Server 15 SP6:kernel-default",
					"SUSE Linux Enterprise Server 15 SP6:kernel-source"
				]
			}
		}]
	}`
	suseLTSSRecs, err := collect.ParseSUSEVEX([]byte(suseLTSS), cfg.Releases.Releases, map[string]bool{"kernel-default": true})
	if err != nil || len(suseLTSSRecs) != 1 || suseLTSSRecs[0].DistroRelease != "sle-15-sp6" || suseLTSSRecs[0].SourcePackage != "kernel-default" || suseLTSSRecs[0].Status != "fixed" {
		t.Fatalf("SUSE SP6-LTSS recommended fix should close the SP6 kernel row: %+v err=%v", suseLTSSRecs, err)
	}

	if got := collect.SUSEAdvisoryCSAFPath("SUSE-SU-2025:01614-1"); got != "2025/suse-su-2025_01614-1.json" {
		t.Fatalf("unexpected SUSE advisory CSAF path: %s", got)
	}
	if got := collect.SUSEAdvisoryCSAFPath("openSUSE-SU-2024:14500-1"); got != "2024/opensuse-su-2024_14500-1.json" {
		t.Fatalf("unexpected openSUSE advisory CSAF path: %s", got)
	}
	if got := collect.SUSEAdvisoryCSAFPath("SUSE-IU-2026:9226-1"); got != "" {
		t.Fatalf("interactive updates should not map to CSAF: %s", got)
	}

	ids := collect.ParseGentooIndex(`<a href="/glsa/202611-07">curl</a><a href="glsa/202611-07">again</a><a href="/glsa/202512-01">old</a>`)
	if len(ids) != 2 || ids[0] != "202611-07" || ids[1] != "202512-01" {
		t.Fatalf("unexpected Gentoo index ids: %v", ids)
	}
	glsa := `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE glsa SYSTEM "http://www.gentoo.org/dtd/glsa.dtd">
<!-- Licensed under CC-BY-SA-4.0 -->
<glsa id="202611-07"><announced>2026-11-12</announced><affected><package name="net-misc/curl" arch="*" auto="yes"><unaffected range="ge">8.23.0</unaffected></package><package name="sys-kernel/gentoo-sources" arch="*" auto="yes"></package></affected><references><uri link="https://nvd.nist.gov/vuln/detail/CVE-2026-1965">CVE-2026-1965</uri></references></glsa>`
	gRecs, err := collect.ParseGentooGLSA([]byte(glsa), "rolling", map[string]bool{"net-misc/curl": true, "sys-kernel/gentoo-sources": true})
	if err != nil || len(gRecs) != 2 || gRecs[0].FixedOn != "2026-11-12" || gRecs[0].DateSource != "glsa" || gRecs[0].Status != "fixed" {
		t.Fatalf("unexpected ParseGentooGLSA: %+v err=%v", gRecs, err)
	}
	notes := `<section class="releases"><h2 id="December_18_2026" data-text="December 18, 2026">December 18, 2026</h2><div class="devsite-release-note"><p>Fixed CVE-2026-145930 (Dirty Wrap) in the Linux kernel</p></div><div class="devsite-release-note"><p>Fixed CVE-2026-73283 in net-misc/openssh.</p></div><div class="devsite-release-note"><p>Fixed CVE-2026-85280, CVE-2026-116591 in docker.</p></div><div class="devsite-release-note"><p>Fixed CVE-2026-10001 in sys-kernel/lakitu-kernel-6_18.</p></div></section>`
	cRecs, err := collect.ParseCOSNotes(notes, "133", map[string]bool{"sys-kernel/cos-kernel": true, "net-misc/openssh": true, "app-containers/docker": true})
	if err != nil || len(cRecs) != 5 || cRecs[0].FixedOn != "2026-12-18" || cRecs[0].SourcePackage != "sys-kernel/cos-kernel" || cRecs[1].SourcePackage != "net-misc/openssh" || cRecs[2].SourcePackage != "app-containers/docker" || cRecs[4].SourcePackage != "sys-kernel/cos-kernel" {
		t.Fatalf("unexpected ParseCOSNotes: %+v err=%v", cRecs, err)
	}
	oval := `<definition class="vulnerability"><metadata><title>CVE-2026-145930</title></metadata><criterion comment="Check if the sys-kernel/lakitu-kernel-6_18 package is installed"></criterion></definition>`
	if !collect.ParseCOSOVALKernelCVEs(oval)["CVE-2026-145930"] {
		t.Fatal("expected COS OVAL kernel CVE")
	}

	archIssues := `[{"name":"AVG-2910","packages":["php"],"status":"Fixed","severity":"Critical","fixed":"8.3.36-1","issues":["CVE-2026-109618"],"advisories":["ASA-202610-2"]}]`
	archAdvs := `[{"name":"ASA-202610-2","date":"2026-10-21","group":"AVG-2910","package":"php"}]`
	archRecs, err := collect.ParseArchIssues([]byte(archIssues), []byte(archAdvs))
	if err != nil || len(archRecs) != 1 || archRecs[0].CVEID != "CVE-2026-109618" || archRecs[0].SourcePackage != "php" || archRecs[0].FixedOn != "2026-10-21" || archRecs[0].Status != "fixed" {
		t.Fatalf("unexpected ParseArchIssues: %+v err=%v", archRecs, err)
	}
}

func TestArchArchiveDateFallback(t *testing.T) {
	linuxIndex := `<a href="linux-6.19.11.arch1-1-x86_64.pkg.tar.zst">linux-6.19.11.arch1-1-x86_64.pkg.tar.zst</a>           03-Apr-2026 00:15    145M
<a href="linux-6.19.12.arch1-1-x86_64.pkg.tar.zst">linux-6.19.12.arch1-1-x86_64.pkg.tar.zst</a>           12-Apr-2026 00:58    145M
<a href="linux-6.19.12.arch1-1-x86_64.pkg.tar.zst.sig">linux-6.19.12.arch1-1-x86_64.pkg.tar.zst.sig</a>       12-Apr-2026 00:58     119
<a href="linux-6.19.13.arch1-1-x86_64.pkg.tar.zst">linux-6.19.13.arch1-1-x86_64.pkg.tar.zst</a>           22-Apr-2026 02:08    145M
`
	if day := collect.ArchArchiveFixedOn("6.19.12-1", collect.ParseArchArchiveIndex("linux", linuxIndex)); day != "2026-04-12" {
		t.Fatalf("linux archive day = %q", day)
	}
	if day := collect.ArchArchiveFixedOn("6.19.1-1", collect.ParseArchArchiveIndex("linux", linuxIndex)); day != "" {
		t.Fatalf("short kernel version matched %q", day)
	}

	libxmlIndex := `<a href="libxml2-2.14.4-1-x86_64.pkg.tar.zst">libxml2-2.14.4-1-x86_64.pkg.tar.zst</a>                16-Jun-2025 18:13    795K
<a href="libxml2-2.14.5-1-x86_64.pkg.tar.zst">libxml2-2.14.5-1-x86_64.pkg.tar.zst</a>                15-Jul-2025 16:45    795K
<a href="libxml2-2.15.4-1-x86_64.pkg.tar.zst">libxml2-2.15.4-1-x86_64.pkg.tar.zst</a>                04-Sep-2026 17:30    803K
`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/issues":
			_, _ = w.Write([]byte(`[
				{"name":"AVG-2908","packages":["linux"],"status":"Fixed","severity":"High","fixed":"6.19.12-1","issues":["CVE-2026-31431"],"advisories":[]},
				{"name":"AVG-2898","packages":["libxml2"],"status":"Vulnerable","severity":"High","fixed":null,"issues":["CVE-2025-49794","CVE-2025-49796"],"advisories":[]},
				{"name":"AVG-2909","packages":["php"],"status":"Fixed","severity":"Critical","fixed":"8.5.12-1","issues":["CVE-2026-109618"],"advisories":["ASA-202610-1"]}
			]`))
		case "/advisories":
			_, _ = w.Write([]byte(`[{"name":"ASA-202610-1","date":"2026-10-21","group":"AVG-2909","package":"php"}]`))
		case "/packages/l/linux/":
			_, _ = w.Write([]byte(linuxIndex))
		case "/packages/l/libxml2/":
			_, _ = w.Write([]byte(libxmlIndex))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	c := collect.NewClient(t.TempDir())
	c.AllowHost("127.0.0.1")
	c.AllowHTTP = true
	c.AllowPrivateIPs = true
	recs, err := collect.FetchArch(context.Background(), c, srv.URL+"/issues", srv.URL+"/advisories", srv.URL+"/packages", map[string]bool{"linux": true, "libxml2": true, "php": true})
	if err != nil {
		t.Fatalf("FetchArch: %v", err)
	}
	got := map[string]join.DistroRecord{}
	for _, rec := range recs {
		got[rec.CVEID] = rec
	}
	kernel := got["CVE-2026-31431"]
	if kernel.Status != "fixed" || kernel.FixedOn != "2026-04-12" || kernel.DateSource != "repo" || kernel.AdvisoryOn != "" || kernel.FixedVersion != "6.19.12-1" {
		t.Fatalf("kernel fallback: %+v", kernel)
	}
	php := got["CVE-2026-109618"]
	if php.Status != "fixed" || php.FixedOn != "2026-10-21" || php.DateSource != "asa" || php.AdvisoryOn != "2026-10-21" {
		t.Fatalf("php ASA date: %+v", php)
	}
	for _, id := range []string{"CVE-2025-49794", "CVE-2025-49796"} {
		rec := got[id]
		if rec.Status != "open" || rec.FixedOn != "" || rec.SourcePackage != "libxml2" {
			t.Fatalf("%s should stay open from tracker status: %+v", id, rec)
		}
	}
}

func TestSUSEAdvisoryFixDates(t *testing.T) {
	cfg, err := config.Load("../config")
	if err != nil {
		t.Fatal(err)
	}
	vex := `{
		"document": {
			"tracking": {"initial_release_date": "2024-11-08T03:48:51Z"},
			"aggregate_severity": {"text": "Important"},
			"references": [
				{"summary": "Advisory link for SUSE-SU-2025:01614-1", "url": "https://lists.suse.com/pipermail/sle-updates/2025-May/039292.html"},
				{"summary": "Advisory link for SUSE-SU-2025:01707-1", "url": "https://lists.suse.com/pipermail/sle-updates/2025-May/039343.html"}
			]
		},
		"vulnerabilities": [{
			"cve": "CVE-2024-50162",
			"product_status": {
				"recommended": [
					"SUSE Linux Enterprise Server 15 SP6:kernel-default-6.4.0-150600.23.50.1",
					"SUSE Linux Enterprise Server 15 SP7:kernel-default-6.4.0-150700.53.31.1"
				],
				"known_affected": [
					"SUSE Linux Enterprise Server 15 SP6:kernel-default",
					"SUSE Linux Enterprise Server 15 SP7:kernel-default"
				]
			}
		}]
	}`
	laterSP6 := `{
		"document": {"tracking": {"id": "SUSE-SU-2025:01707-1", "initial_release_date": "2025-05-26T11:35:17Z"}},
		"vulnerabilities": [{
			"cve": "CVE-2024-50162",
			"product_status": {"recommended": ["SUSE Linux Enterprise Server 15 SP6:kernel-default-0:6.4.0-150600.23.50.1.x86_64"]}
		}]
	}`
	firstSP6 := `{
		"document": {"tracking": {"id": "SUSE-SU-2025:01614-1", "initial_release_date": "2025-05-21T09:52:35Z"}},
		"vulnerabilities": [{
			"cve": "CVE-2024-50162",
			"product_status": {"recommended": ["SUSE Linux Enterprise Server 15 SP6:kernel-default-0:6.4.0-150600.23.50.1.x86_64"]},
			"remediations": [{"category": "vendor_fix", "product_ids": ["SUSE Linux Enterprise Server 15 SP6:kernel-default-0:6.4.0-150600.23.50.1.x86_64"]}]
		}]
	}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/csaf-vex/2024/cve-2024-50162.json":
			_, _ = w.Write([]byte(vex))
		case "/csaf/index.txt":
			_, _ = w.Write([]byte("2025/suse-su-2025_01614-1.json\n2025/suse-su-2025_01707-1.json\n"))
		case "/csaf/2025/suse-su-2025_01614-1.json":
			_, _ = w.Write([]byte(firstSP6))
		case "/csaf/2025/suse-su-2025_01707-1.json":
			_, _ = w.Write([]byte(laterSP6))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	c := collect.NewClient(t.TempDir())
	c.AllowHost("127.0.0.1")
	c.AllowHTTP = true
	c.AllowPrivateIPs = true
	recs, err := collect.FetchSUSEFrom(context.Background(), c, srv.URL+"/csaf-vex", srv.URL+"/csaf", cfg.Releases.Releases, []string{"CVE-2024-50162"}, map[string]bool{"kernel-default": true})
	if err != nil {
		t.Fatalf("FetchSUSEFrom: %v", err)
	}
	got := map[string]join.DistroRecord{}
	for _, rec := range recs {
		got[rec.DistroRelease] = rec
	}
	sp6 := got["sle-15-sp6"]
	if sp6.Status != "fixed" || sp6.FixedOn != "2025-05-21" || sp6.AdvisoryOn != "2025-05-21" || sp6.DateSource != "csaf" {
		t.Fatalf("SP6 kernel should take the earliest matching advisory day: %+v", sp6)
	}
	sp7 := got["sle-15-sp7"]
	if sp7.Status != "fixed" || sp7.FixedOn != "2024-11-08" {
		t.Fatalf("SP7 kernel should keep the VEX day when no advisory lists that product: %+v", sp7)
	}
}
