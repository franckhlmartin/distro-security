package collect

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/franckhlmartin/distro-security/internal/config"
	"github.com/franckhlmartin/distro-security/internal/join"
)

const (
	ArchIssuesURL     = "https://security.archlinux.org/issues/all.json"
	ArchAdvisoriesURL = "https://security.archlinux.org/advisory/json"
	ArchArchiveBase   = "https://archive.archlinux.org/packages"
)

var (
	archPkgName     = regexp.MustCompile(`^[A-Za-z0-9@._+-]+$`)
	archArchiveLine = regexp.MustCompile(`<a href="([^"]+\.pkg\.tar\.(?:zst|xz))">[^<]*</a>\s+(\d{2}-[A-Za-z]{3}-\d{4})`)
)

type archIssue struct {
	Name       string   `json:"name"`       // AVG-NNNN
	Packages   []string `json:"packages"`   // e.g. ["php-legacy"]
	Issues     []string `json:"issues"`     // e.g. ["CVE-2026-109618"]
	Advisories []string `json:"advisories"` // e.g. ["ASA-202610-2"]
	Status     string   `json:"status"`     // Fixed|Vulnerable|Not affected|Unknown
	Severity   string   `json:"severity"`   // Critical|High|...
	Fixed      string   `json:"fixed"`
}

type archAdvisory struct {
	Name    string `json:"name"`  // ASA-YYYYMM-N
	Date    string `json:"date"`  // YYYY-MM-DD
	Group   string `json:"group"` // AVG-NNNN
	Package string `json:"package"`
}

// ParseArchIssues joins Arch Security Tracker AVG groups with ASA advisory dates.
func ParseArchIssues(issuesRaw, advRaw []byte) ([]join.DistroRecord, error) {
	var issues []archIssue
	if err := json.Unmarshal(issuesRaw, &issues); err != nil {
		return nil, err
	}
	var advs []archAdvisory
	if len(advRaw) > 0 {
		_ = json.Unmarshal(advRaw, &advs)
	}
	asaByName := make(map[string]string, len(advs))
	asaByGroupPkg := make(map[string]string, len(advs))
	for _, a := range advs {
		d := a.Date
		if len(d) >= 10 {
			d = d[:10]
		}
		if d == "" {
			continue
		}
		if a.Name != "" {
			if prev := asaByName[a.Name]; prev == "" || d < prev {
				asaByName[a.Name] = d
			}
		}
		if a.Group != "" && a.Package != "" {
			k := a.Group + "|" + a.Package
			if prev := asaByGroupPkg[k]; prev == "" || d < prev {
				asaByGroupPkg[k] = d
			}
		}
	}
	var out []join.DistroRecord
	for _, is := range issues {
		st := "open"
		switch strings.ToLower(is.Status) {
		case "fixed":
			st = "fixed"
		case "not affected":
			st = "not_affected"
		default:
			st = "open"
		}
		sev := strings.ToLower(is.Severity)
		for _, pkg := range is.Packages {
			if pkg == "" {
				continue
			}
			day := asaByGroupPkg[is.Name+"|"+pkg]
			if day == "" {
				for _, advName := range is.Advisories {
					if d := asaByName[advName]; d != "" && (day == "" || d < day) {
						day = d
					}
				}
			}
			for _, cve := range is.Issues {
				cve = strings.TrimSpace(cve)
				if !config.CVERe.MatchString(cve) {
					continue
				}
				out = append(out, join.DistroRecord{
					CVEID:         cve,
					Distro:        "arch",
					DistroRelease: "rolling",
					SourcePackage: pkg,
					Status:        st,
					Severity:      sev,
					FixedVersion:  is.Fixed,
					FixedOn:       day,
					AdvisoryOn:    day,
					DateSource:    "asa",
				})
			}
		}
	}
	return out, nil
}

// ArchArchivePkg is one package file on archive.archlinux.org.
type ArchArchivePkg struct {
	Version string
	Day     string
}

// ParseArchArchiveIndex reads an archive.archlinux.org package directory listing.
func ParseArchArchiveIndex(pkg, html string) []ArchArchivePkg {
	var out []ArchArchivePkg
	for _, m := range archArchiveLine.FindAllStringSubmatch(html, -1) {
		ver, day, ok := archArchiveFile(pkg, m[1], m[2])
		if !ok {
			continue
		}
		out = append(out, ArchArchivePkg{Version: ver, Day: day})
	}
	return out
}

func archArchiveFile(pkg, filename, stamp string) (string, string, bool) {
	name := filename
	switch {
	case strings.HasSuffix(name, ".pkg.tar.zst"):
		name = strings.TrimSuffix(name, ".pkg.tar.zst")
	case strings.HasSuffix(name, ".pkg.tar.xz"):
		name = strings.TrimSuffix(name, ".pkg.tar.xz")
	default:
		return "", "", false
	}
	cut := strings.LastIndex(name, "-")
	if cut < 0 {
		return "", "", false
	}
	name = name[:cut]
	prefix := pkg + "-"
	if !strings.HasPrefix(name, prefix) {
		return "", "", false
	}
	rest := strings.TrimPrefix(name, prefix)
	relCut := strings.LastIndex(rest, "-")
	if relCut <= 0 || relCut == len(rest)-1 {
		return "", "", false
	}
	day, err := time.Parse("02-Jan-2006", stamp)
	if err != nil {
		return "", "", false
	}
	return rest[:relCut] + "-" + rest[relCut+1:], day.Format("2006-01-02"), true
}

func archStripEpoch(ver string) string {
	if i := strings.Index(ver, ":"); i >= 0 {
		return ver[i+1:]
	}
	return ver
}

func archSplitVersion(ver string) (string, string, bool) {
	ver = archStripEpoch(strings.TrimSpace(ver))
	i := strings.LastIndex(ver, "-")
	if i <= 0 || i == len(ver)-1 {
		return "", "", false
	}
	return ver[:i], ver[i+1:], true
}

// archFixedMatches reports whether an archive package version is the tracker fixed version.
// Arch tracker versions sometimes omit a trailing .archN pkgver suffix.
func archFixedMatches(fixed, archiveVer string) bool {
	fixedVer, fixedRel, ok := archSplitVersion(fixed)
	if !ok {
		return false
	}
	archVer, archRel, ok := archSplitVersion(archiveVer)
	if !ok || archRel != fixedRel {
		return false
	}
	if archVer == fixedVer {
		return true
	}
	suffix := strings.TrimPrefix(archVer, fixedVer)
	if suffix == archVer || !strings.HasPrefix(suffix, ".arch") {
		return false
	}
	n := strings.TrimPrefix(suffix, ".arch")
	if n == "" {
		return false
	}
	for _, c := range n {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// ArchArchiveFixedOn returns the earliest archive day for the tracker fixed version.
func ArchArchiveFixedOn(fixed string, pkgs []ArchArchivePkg) string {
	day := ""
	for _, p := range pkgs {
		if !archFixedMatches(fixed, p.Version) {
			continue
		}
		if day == "" || p.Day < day {
			day = p.Day
		}
	}
	return day
}

func archArchiveURL(base, pkg string) (string, error) {
	if !archPkgName.MatchString(pkg) {
		return "", fmt.Errorf("invalid Arch package name %q", pkg)
	}
	if base == "" {
		base = ArchArchiveBase
	}
	letter := strings.ToLower(pkg[:1])
	return strings.TrimSuffix(base, "/") + "/" + letter + "/" + pkg + "/", nil
}

// FillArchArchiveDates dates Fixed rows that have no ASA, using the first archive day of the tracker fixed version.
// A missing package directory leaves those rows undated. Other fetch errors are returned after the successful lookups.
func FillArchArchiveDates(ctx context.Context, c *Client, archiveBase string, recs []join.DistroRecord) error {
	need := map[string]bool{}
	for _, r := range recs {
		if r.Status == "fixed" && r.FixedOn == "" && r.FixedVersion != "" && r.SourcePackage != "" {
			need[r.SourcePackage] = true
		}
	}
	index := make(map[string][]ArchArchivePkg, len(need))
	var firstErr error
	for pkg := range need {
		u, err := archArchiveURL(archiveBase, pkg)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		res, err := c.Get(ctx, u, time.Second)
		if err != nil {
			if res.Status == 404 {
				index[pkg] = nil
				continue
			}
			if firstErr == nil {
				firstErr = fmt.Errorf("arch archive %s: %w", pkg, err)
			}
			continue
		}
		index[pkg] = ParseArchArchiveIndex(pkg, string(res.Body))
	}
	for i, r := range recs {
		if r.Status != "fixed" || r.FixedOn != "" || r.FixedVersion == "" {
			continue
		}
		day := ArchArchiveFixedOn(r.FixedVersion, index[r.SourcePackage])
		if day == "" {
			continue
		}
		recs[i].FixedOn = day
		recs[i].DateSource = "repo"
	}
	return firstErr
}

// FetchArch downloads Arch issues and advisories JSON.
// Fixed groups with no ASA take the fix day from archive.archlinux.org.
func FetchArch(ctx context.Context, c *Client, issuesURL, advURL, archiveBase string, allowPkg map[string]bool) ([]join.DistroRecord, error) {
	if issuesURL == "" {
		issuesURL = ArchIssuesURL
	}
	if advURL == "" {
		advURL = ArchAdvisoriesURL
	}
	ir, err := c.Get(ctx, issuesURL, time.Second)
	if err != nil {
		return nil, err
	}
	ar, err := c.Get(ctx, advURL, time.Second)
	if err != nil {
		return nil, err
	}
	recs, err := ParseArchIssues(ir.Body, ar.Body)
	if err != nil {
		return nil, err
	}
	var out []join.DistroRecord
	for _, r := range recs {
		if len(allowPkg) > 0 && !allowPkg[r.SourcePackage] {
			continue
		}
		out = append(out, r)
	}
	if err := FillArchArchiveDates(ctx, c, archiveBase, out); err != nil {
		return out, err
	}
	return out, nil
}
