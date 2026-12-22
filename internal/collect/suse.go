package collect

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"strings"
	"time"
	"unicode"

	"github.com/franckhlmartin/distro-security/internal/config"
	"github.com/franckhlmartin/distro-security/internal/join"
)

const SUSECSAFVEXBase = "https://ftp.suse.com/pub/projects/security/csaf-vex"

type suseVEX struct {
	Document struct {
		Tracking struct {
			InitialReleaseDate string `json:"initial_release_date"`
		} `json:"tracking"`
		AggregateSeverity struct {
			Text string `json:"text"`
		} `json:"aggregate_severity"`
	} `json:"document"`
	Vulnerabilities []struct {
		CVE           string `json:"cve"`
		ProductStatus struct {
			Fixed              []string `json:"fixed"`
			Recommended        []string `json:"recommended"`
			KnownAffected      []string `json:"known_affected"`
			KnownNotAffected   []string `json:"known_not_affected"`
			UnderInvestigation []string `json:"under_investigation"`
		} `json:"product_status"`
	} `json:"vulnerabilities"`
}

// SUSEVEXURL returns the year-prefixed CSAF VEX URL for a CVE ID.
func SUSEVEXURL(base, cveID string) string {
	if base == "" {
		base = SUSECSAFVEXBase
	}
	id := strings.ToLower(strings.TrimSpace(cveID))
	year := ""
	if len(id) >= 8 && strings.HasPrefix(id, "cve-") {
		year = id[4:8]
	}
	return fmt.Sprintf("%s/%s/%s.json", strings.TrimSuffix(base, "/"), year, id)
}

func matchSUSEProduct(prodID string, releases []config.Release) (relName, pkg string) {
	// SUSE VEX product IDs look like "openSUSE Leap 15.6:openssl-3-3.1.4-150600.5.15.1".
	parts := strings.SplitN(prodID, ":", 2)
	if len(parts) != 2 {
		return "", ""
	}
	prefix, pkgName := parts[0], parts[1]
	for _, r := range releases {
		if r.Distro != "suse" || r.VEXProduct == "" {
			continue
		}
		if strings.EqualFold(prefix, r.VEXProduct) {
			return r.Release, pkgName
		}
	}
	return "", ""
}

func versionedSUSEPackage(pkg, source string) bool {
	if pkg == source {
		return true
	}
	if !strings.HasPrefix(pkg, source+"-") {
		return false
	}
	rest := pkg[len(source)+1:]
	return rest != "" && unicode.IsDigit(rune(rest[0]))
}

// NormalizeSUSEPackage reduces a VEX package id to the configured source name.
// kernel-source maps to the configured kernel source. A version suffix is kept
// only when the character after the source name is a digit, so openssl-3-doc
// does not collapse to openssl-3.
func NormalizeSUSEPackage(pkg string, allow map[string]bool) string {
	pkg = strings.TrimSpace(pkg)
	if pkg == "" {
		return ""
	}
	if pkg == "kernel-source" || versionedSUSEPackage(pkg, "kernel-source") {
		if allow == nil || allow["kernel-default"] || allow["kernel-source"] {
			return "kernel-default"
		}
	}
	best := ""
	for source := range allow {
		if versionedSUSEPackage(pkg, source) && len(source) > len(best) {
			best = source
		}
	}
	if best != "" {
		return best
	}
	if len(allow) == 0 {
		return pkg
	}
	return ""
}

// ParseSUSEVEX parses a SUSE CSAF VEX JSON document restricted to pinned releases.
// When allow is non-nil, package ids are reduced to those source names.
func ParseSUSEVEX(raw []byte, releases []config.Release, allow map[string]bool) ([]join.DistroRecord, error) {
	return parseSUSEVEX(raw, releases, allow)
}

func parseSUSEVEX(raw []byte, releases []config.Release, allow map[string]bool) ([]join.DistroRecord, error) {
	var doc suseVEX
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	day := ""
	if len(doc.Document.Tracking.InitialReleaseDate) >= 10 {
		day = doc.Document.Tracking.InitialReleaseDate[:10]
	}
	sev := strings.ToLower(strings.TrimSpace(doc.Document.AggregateSeverity.Text))
	var hits []vexHit
	for _, v := range doc.Vulnerabilities {
		add := func(ids []string, status string) {
			for _, pid := range ids {
				rel, rawPkg := matchSUSEProduct(pid, releases)
				if rel == "" || rawPkg == "" {
					continue
				}
				pkg := rawPkg
				if allow != nil {
					pkg = NormalizeSUSEPackage(rawPkg, allow)
					if pkg == "" {
						continue
					}
				}
				ver := suseProductVersion(rawPkg, pkg)
				if ver == "" && pkg == "kernel-default" {
					ver = suseProductVersion(rawPkg, "kernel-source")
				}
				rec := join.DistroRecord{
					CVEID:         v.CVE,
					Distro:        "suse",
					DistroRelease: rel,
					SourcePackage: pkg,
					Status:        status,
					Severity:      sev,
					DateSource:    "csaf",
				}
				if status == "fixed" {
					rec.FixedOn = day
					rec.AdvisoryOn = day
					rec.FixedVersion = ver
				}
				hits = append(hits, vexHit{rec: rec, version: ver})
			}
		}
		add(v.ProductStatus.Fixed, "fixed")
		add(v.ProductStatus.Recommended, "fixed")
		add(v.ProductStatus.KnownAffected, "open")
		add(v.ProductStatus.UnderInvestigation, "open")
		add(v.ProductStatus.KnownNotAffected, "not_affected")
	}
	return collapseVEXHits(hits), nil
}

// FetchSUSE fetches per-CVE CSAF VEX documents (paced 2 req/s).
func FetchSUSE(ctx context.Context, c *Client, base string, releases []config.Release, cveIDs []string, allowPkg map[string]bool) ([]join.DistroRecord, error) {
	if base == "" {
		base = SUSECSAFVEXBase
	}
	var out []join.DistroRecord
	var fetchFail, parseFail int
	for i, id := range cveIDs {
		if (i+1)%25 == 0 || i+1 == len(cveIDs) {
			log.Printf("suse: progress %d/%d", i+1, len(cveIDs))
		}
		if !config.CVERe.MatchString(id) {
			continue
		}
		u := SUSEVEXURL(base, id)
		res, err := c.Get(ctx, u, 500*time.Millisecond)
		if err != nil {
			fetchFail++
			if fetchFail <= 5 {
				log.Printf("suse: fetch %s: %v", id, err)
			}
			continue
		}
		recs, err := ParseSUSEVEX(res.Body, releases, allowPkg)
		if err != nil {
			parseFail++
			if parseFail <= 5 {
				log.Printf("suse: parse %s: %v", id, err)
			}
			continue
		}
		out = append(out, recs...)
	}
	if fetchFail > 5 || parseFail > 5 {
		log.Printf("suse: fetch failures %d, parse failures %d", fetchFail, parseFail)
	}
	log.Printf("suse: produced %d records", len(out))
	return out, nil
}
