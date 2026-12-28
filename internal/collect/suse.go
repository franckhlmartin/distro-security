package collect

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"regexp"
	"strings"
	"time"
	"unicode"

	"github.com/franckhlmartin/distro-security/internal/config"
	"github.com/franckhlmartin/distro-security/internal/join"
)

const (
	SUSECSAFVEXBase = "https://ftp.suse.com/pub/projects/security/csaf-vex"
	SUSECSAFBase    = "https://ftp.suse.com/pub/projects/security/csaf"
)

var (
	suseAdvisoryIDRe   = regexp.MustCompile(`(?i)\b((?:open)?SUSE-(?:SU|RU|FU|OU)-\d{4}:\d+-\d+)\b`)
	suseAdvisoryFileRe = regexp.MustCompile(`(?i)^(opensuse|suse)-(su|ru|fu|ou)-(\d{4}):(\d+)-(\d+)$`)
)

type suseVEX struct {
	Document struct {
		Tracking struct {
			InitialReleaseDate string `json:"initial_release_date"`
		} `json:"tracking"`
		AggregateSeverity struct {
			Text string `json:"text"`
		} `json:"aggregate_severity"`
		References []suseRef `json:"references"`
	} `json:"document"`
	Vulnerabilities []struct {
		CVE           string    `json:"cve"`
		References    []suseRef `json:"references"`
		ProductStatus struct {
			Fixed              []string `json:"fixed"`
			Recommended        []string `json:"recommended"`
			KnownAffected      []string `json:"known_affected"`
			KnownNotAffected   []string `json:"known_not_affected"`
			UnderInvestigation []string `json:"under_investigation"`
		} `json:"product_status"`
	} `json:"vulnerabilities"`
}

type suseRef struct {
	Summary string `json:"summary"`
	URL     string `json:"url"`
}

type suseAdvisory struct {
	Document struct {
		Tracking struct {
			ID                 string `json:"id"`
			InitialReleaseDate string `json:"initial_release_date"`
		} `json:"tracking"`
	} `json:"document"`
	Vulnerabilities []struct {
		CVE           string `json:"cve"`
		ProductStatus struct {
			Fixed       []string `json:"fixed"`
			Recommended []string `json:"recommended"`
		} `json:"product_status"`
		Remediations []struct {
			Category   string   `json:"category"`
			ProductIDs []string `json:"product_ids"`
		} `json:"remediations"`
	} `json:"vulnerabilities"`
}

type suseFixKey struct {
	cve, release, pkg string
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

// SUSEAdvisoryCSAFPath maps a SUSE advisory id such as SUSE-SU-2025:01614-1
// onto the year-prefixed CSAF JSON path. Interactive updates (SUSE-IU) are omitted
// because they are not published in the CSAF advisory feed.
func SUSEAdvisoryCSAFPath(id string) string {
	m := suseAdvisoryFileRe.FindStringSubmatch(strings.TrimSpace(id))
	if m == nil {
		return ""
	}
	kind := strings.ToLower(m[1] + "-" + m[2])
	year, num, rev := m[3], m[4], m[5]
	return fmt.Sprintf("%s/%s-%s_%s-%s.json", year, kind, year, num, rev)
}

func SUSEAdvisoryCSAFURL(base, id string) string {
	path := SUSEAdvisoryCSAFPath(id)
	if path == "" {
		return ""
	}
	if base == "" {
		base = SUSECSAFBase
	}
	return strings.TrimSuffix(base, "/") + "/" + path
}

func matchSUSEProduct(prodID string, releases []config.Release) (relName, pkg string) {
	// SUSE VEX and advisory product IDs look like
	// "openSUSE Leap 15.6:openssl-3-3.1.4-150600.5.15.1" or
	// "SUSE Linux Enterprise Server 15 SP6:kernel-default-0:6.4.0-....x86_64".
	parts := strings.SplitN(prodID, ":", 2)
	if len(parts) != 2 {
		return "", ""
	}
	prefix, pkgName := parts[0], parts[1]
	for _, r := range releases {
		if r.Distro != "suse" || r.VEXProduct == "" {
			continue
		}
		if strings.EqualFold(prefix, r.VEXProduct) || strings.EqualFold(prefix, r.VEXProduct+"-LTSS") {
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

func suseMappedPackage(rawPkg string, allow map[string]bool) string {
	pkg := rawPkg
	if allow != nil {
		pkg = NormalizeSUSEPackage(rawPkg, allow)
	}
	return pkg
}

// ParseSUSEVEX parses a SUSE CSAF VEX JSON document restricted to pinned releases.
// When allow is non-nil, package ids are reduced to those source names.
// Fixed rows keep the VEX document day until FetchSUSE replaces it with a matching
// SUSE CSAF advisory day.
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
				pkg := suseMappedPackage(rawPkg, allow)
				if pkg == "" {
					continue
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

// SUSEVEXAdvisoryIDs returns SUSE and openSUSE advisory ids referenced by a VEX document.
func SUSEVEXAdvisoryIDs(raw []byte) []string {
	var doc suseVEX
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil
	}
	seen := make(map[string]bool)
	var out []string
	addText := func(s string) {
		for _, id := range suseAdvisoryIDRe.FindAllString(s, -1) {
			key := strings.ToUpper(id)
			if seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, id)
		}
	}
	for _, ref := range doc.Document.References {
		addText(ref.Summary)
		addText(ref.URL)
	}
	for _, v := range doc.Vulnerabilities {
		for _, ref := range v.References {
			addText(ref.Summary)
			addText(ref.URL)
		}
	}
	return out
}

func parseSUSEAdvisoryDates(raw []byte, releases []config.Release, allow map[string]bool) (string, map[suseFixKey]string, error) {
	var doc suseAdvisory
	if err := json.Unmarshal(raw, &doc); err != nil {
		return "", nil, err
	}
	day := ""
	if len(doc.Document.Tracking.InitialReleaseDate) >= 10 {
		day = doc.Document.Tracking.InitialReleaseDate[:10]
	}
	out := make(map[suseFixKey]string)
	if day == "" {
		return "", out, nil
	}
	add := func(cve, pid string) {
		rel, rawPkg := matchSUSEProduct(pid, releases)
		if rel == "" || rawPkg == "" || cve == "" {
			return
		}
		pkg := suseMappedPackage(rawPkg, allow)
		if pkg == "" {
			return
		}
		key := suseFixKey{cve: cve, release: rel, pkg: pkg}
		if prev, ok := out[key]; !ok || day < prev {
			out[key] = day
		}
	}
	for _, v := range doc.Vulnerabilities {
		for _, pid := range v.ProductStatus.Fixed {
			add(v.CVE, pid)
		}
		for _, pid := range v.ProductStatus.Recommended {
			add(v.CVE, pid)
		}
		for _, rem := range v.Remediations {
			if rem.Category != "" && rem.Category != "vendor_fix" {
				continue
			}
			for _, pid := range rem.ProductIDs {
				add(v.CVE, pid)
			}
		}
	}
	return day, out, nil
}

func applySUSEAdvisoryDates(recs []join.DistroRecord, dates map[suseFixKey]string) {
	for i := range recs {
		if recs[i].Status != "fixed" {
			continue
		}
		key := suseFixKey{cve: recs[i].CVEID, release: recs[i].DistroRelease, pkg: recs[i].SourcePackage}
		day, ok := dates[key]
		if !ok || day == "" {
			continue
		}
		recs[i].FixedOn = day
		recs[i].AdvisoryOn = day
	}
}

func mergeSUSEAdvisoryDates(dst map[suseFixKey]string, src map[suseFixKey]string) {
	for key, day := range src {
		if day == "" {
			continue
		}
		if prev, ok := dst[key]; !ok || day < prev {
			dst[key] = day
		}
	}
}

func loadSUSECSAFIndex(ctx context.Context, c *Client, advisoryBase string) map[string]bool {
	u := strings.TrimSuffix(advisoryBase, "/") + "/index.txt"
	res, err := c.Get(ctx, u, 500*time.Millisecond)
	if err != nil {
		log.Printf("suse: advisory index: %v", err)
		return nil
	}
	indexed := make(map[string]bool)
	for _, line := range strings.Split(string(res.Body), "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			indexed[line] = true
		}
	}
	return indexed
}

// FetchSUSE fetches per-CVE CSAF VEX documents (paced 2 req/s) and dates fixed
// rows from matching SUSE CSAF advisories.
func FetchSUSE(ctx context.Context, c *Client, base string, releases []config.Release, cveIDs []string, allowPkg map[string]bool) ([]join.DistroRecord, error) {
	return FetchSUSEFrom(ctx, c, base, "", releases, cveIDs, allowPkg)
}

// FetchSUSEFrom is FetchSUSE with an explicit CSAF advisory base URL.
func FetchSUSEFrom(ctx context.Context, c *Client, vexBase, advisoryBase string, releases []config.Release, cveIDs []string, allowPkg map[string]bool) ([]join.DistroRecord, error) {
	if vexBase == "" {
		vexBase = SUSECSAFVEXBase
	}
	if advisoryBase == "" {
		advisoryBase = SUSECSAFBase
	}
	var out []join.DistroRecord
	advisoryIDs := make(map[string]bool)
	var fetchFail, parseFail int
	for i, id := range cveIDs {
		if (i+1)%25 == 0 || i+1 == len(cveIDs) {
			log.Printf("suse: progress %d/%d", i+1, len(cveIDs))
		}
		if !config.CVERe.MatchString(id) {
			continue
		}
		u := SUSEVEXURL(vexBase, id)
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
		for _, adv := range SUSEVEXAdvisoryIDs(res.Body) {
			advisoryIDs[adv] = true
		}
	}
	if fetchFail > 5 || parseFail > 5 {
		log.Printf("suse: fetch failures %d, parse failures %d", fetchFail, parseFail)
	}

	dates := make(map[suseFixKey]string)
	indexed := loadSUSECSAFIndex(ctx, c, advisoryBase)
	ids := make([]string, 0, len(advisoryIDs))
	for id := range advisoryIDs {
		ids = append(ids, id)
	}
	var advFail, advSkip int
	for i, id := range ids {
		if (i+1)%25 == 0 || i+1 == len(ids) {
			log.Printf("suse: advisory progress %d/%d", i+1, len(ids))
		}
		path := SUSEAdvisoryCSAFPath(id)
		if path == "" {
			advSkip++
			continue
		}
		if indexed != nil && !indexed[path] {
			advSkip++
			continue
		}
		u := SUSEAdvisoryCSAFURL(advisoryBase, id)
		res, err := c.Get(ctx, u, 500*time.Millisecond)
		if err != nil {
			advFail++
			if advFail <= 5 {
				log.Printf("suse: advisory fetch %s: %v", id, err)
			}
			continue
		}
		_, got, err := parseSUSEAdvisoryDates(res.Body, releases, allowPkg)
		if err != nil {
			advFail++
			if advFail <= 5 {
				log.Printf("suse: advisory parse %s: %v", id, err)
			}
			continue
		}
		mergeSUSEAdvisoryDates(dates, got)
	}
	if advFail > 0 || advSkip > 0 {
		log.Printf("suse: advisory fetch/parse failures %d, skipped %d", advFail, advSkip)
	}
	applySUSEAdvisoryDates(out, dates)
	log.Printf("suse: produced %d records", len(out))
	return out, nil
}
