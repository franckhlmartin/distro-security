package collect

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/franckhlmartin/distro-security/internal/config"
	"github.com/franckhlmartin/distro-security/internal/join"
	"github.com/franckhlmartin/distro-security/internal/store"
)

const (
	DebianTrackerURL = "https://security-tracker.debian.org/tracker/data/json"
	DebianSnapshotMR = "https://snapshot.debian.org/mr/package"
)

type debianReleaseEntry struct {
	Status       string            `json:"status"` // resolved|open|undetermined
	FixedVersion string            `json:"fixed_version"`
	Repositories map[string]string `json:"repositories"`
	Urgency      string            `json:"urgency"`
}

type debianCVEEntry struct {
	Releases map[string]debianReleaseEntry `json:"releases"`
}

// ParseDebianTracker parses the Debian Security Tracker JSON for tracked releases.
func ParseDebianTracker(raw []byte, releases []config.Release) ([]join.DistroRecord, error) {
	var data map[string]map[string]debianCVEEntry
	if err := json.Unmarshal(raw, &data); err != nil {
		return nil, fmt.Errorf("parse debian tracker: %w", err)
	}
	codenameToRel := make(map[string]string)
	for _, r := range releases {
		if r.Distro == "debian" && r.Codename != "" {
			codenameToRel[r.Codename] = r.Release
		}
	}
	var out []join.DistroRecord
	for srcPkg, cveMap := range data {
		for cveID, entry := range cveMap {
			if !strings.HasPrefix(cveID, "CVE-") {
				continue
			}
			for codename, rel := range entry.Releases {
				relNum, ok := codenameToRel[codename]
				if !ok {
					continue
				}
				st := "open"
				if rel.Status == "resolved" {
					if rel.FixedVersion == "0" {
						st = "not_affected"
					} else {
						st = "fixed"
					}
				} else if rel.Urgency == "ignored" || rel.Urgency == "end-of-life" || rel.Urgency == "unimportant" {
					st = "wontfix"
				}
				out = append(out, join.DistroRecord{
					CVEID:         cveID,
					Distro:        "debian",
					DistroRelease: relNum,
					SourcePackage: srcPkg,
					Status:        st,
					Severity:      strings.ToLower(strings.TrimSuffix(strings.TrimSpace(rel.Urgency), "**")),
					FixedVersion:  rel.FixedVersion,
					DateSource:    "repo",
				})
			}
		}
	}
	return out, nil
}

// CVEYear returns the 4-digit year from "CVE-YYYY-NNNN", or 0 if invalid.
func CVEYear(cveID string) int {
	if !strings.HasPrefix(cveID, "CVE-") || len(cveID) < 8 {
		return 0
	}
	y, _ := strconv.Atoi(cveID[4:8])
	return y
}

// FetchDebian downloads the Debian tracker JSON and resolves repo dates via
// snapshot.debian.org (paced 1 req/s, cached permanently in version_dates).
// CVEs older than max(minYear, release support_start year) are skipped unless
// present in alwaysInclude (e.g. featured CVEs), avoiding thousands of
// historical kernel lookups that join would discard anyway.
func FetchDebian(ctx context.Context, c *Client, db *store.DB, trackerURL, snapshotBase string, releases []config.Release, allowPkg map[string]bool, minYear int, alwaysInclude map[string]bool) ([]join.DistroRecord, string, error) {
	if trackerURL == "" {
		trackerURL = DebianTrackerURL
	}
	if snapshotBase == "" {
		snapshotBase = DebianSnapshotMR
	}
	log.Printf("debian: fetching tracker JSON (%s)", trackerURL)
	res, err := c.Get(ctx, trackerURL, time.Second)
	if err != nil {
		return nil, "", err
	}
	log.Printf("debian: parsing tracker JSON (%d bytes, not_modified=%v)", len(res.Body), res.NotMod)
	recs, err := ParseDebianTracker(res.Body, releases)
	if err != nil {
		return nil, "", err
	}
	relStartYear := make(map[string]int)
	for _, r := range releases {
		if r.Distro == "debian" && len(r.SupportStart) >= 4 {
			if y, err := strconv.Atoi(r.SupportStart[:4]); err == nil {
				relStartYear[r.Release] = y
			}
		}
	}

	var filtered []join.DistroRecord
	type pkgVer struct{ pkg, ver string }
	needLookup := make(map[pkgVer]bool)
	for _, r := range recs {
		if len(allowPkg) > 0 && !allowPkg[r.SourcePackage] {
			continue
		}
		if !alwaysInclude[r.CVEID] {
			y := CVEYear(r.CVEID)
			floor := minYear
			if ry := relStartYear[r.DistroRelease]; ry > floor {
				floor = ry
			}
			if y > 0 && y < floor {
				continue
			}
		}
		filtered = append(filtered, r)
		if r.Status == "fixed" && r.FixedVersion != "" {
			needLookup[pkgVer{r.SourcePackage, r.FixedVersion}] = true
		}
	}

	log.Printf("debian: %d in-scope rows, resolving %d unique (package, version) dates via snapshot.debian.org", len(filtered), len(needLookup))
	type resolved struct {
		day   string
		isSec bool
		ok    bool
	}
	cache := make(map[pkgVer]resolved, len(needLookup))
	done := 0
	for pv := range needLookup {
		d, isSec, ok := LookupDebianSnapshotDate(ctx, c, db, snapshotBase, pv.pkg, pv.ver)
		cache[pv] = resolved{d, isSec, ok}
		done++
		if done%10 == 0 || done == len(needLookup) {
			log.Printf("debian: snapshot.debian.org progress %d/%d", done, len(needLookup))
		}
	}

	for i := range filtered {
		if filtered[i].Status == "fixed" && filtered[i].FixedVersion != "" {
			if rv := cache[pkgVer{filtered[i].SourcePackage, filtered[i].FixedVersion}]; rv.ok {
				filtered[i].FixedOn = rv.day
				if !rv.isSec {
					filtered[i].Status = "point_release"
				}
			}
		}
	}
	return filtered, res.SHA256, nil
}

type snapSrcFiles struct {
	Result []struct {
		Hash string `json:"hash"`
	} `json:"result"`
}

type snapFileInfo struct {
	Result []struct {
		ArchiveName string `json:"archive_name"`
		FirstSeen   string `json:"first_seen"` // YYYYMMDDTHHMMSSZ
	} `json:"result"`
}

// LookupDebianSnapshotDate returns the earliest UTC day a (src, version) appeared
// in snapshot.debian.org, preferring debian-security.
func LookupDebianSnapshotDate(ctx context.Context, c *Client, db *store.DB, base, srcPkg, version string) (day string, inSecurity bool, ok bool) {
	if db != nil {
		if d, _, found := db.GetVersionDate(ctx, "debian", srcPkg, version, "debian-security"); found {
			return d, true, true
		}
		if d, _, found := db.GetVersionDate(ctx, "debian", srcPkg, version, "debian"); found {
			return d, false, true
		}
	}
	u := fmt.Sprintf("%s/%s/%s/srcfiles", strings.TrimSuffix(base, "/"), url.PathEscape(srcPkg), url.PathEscape(version))
	res, err := c.Get(ctx, u, time.Second)
	if err != nil {
		return "", false, false
	}
	var sf snapSrcFiles
	if err := json.Unmarshal(res.Body, &sf); err != nil || len(sf.Result) == 0 {
		return "", false, false
	}
	infoURL := fmt.Sprintf("%s/file/%s/info", strings.TrimSuffix(strings.TrimSuffix(base, "/package"), "/"), url.PathEscape(sf.Result[0].Hash))
	ires, err := c.Get(ctx, infoURL, time.Second)
	if err != nil {
		return "", false, false
	}
	var fi snapFileInfo
	if err := json.Unmarshal(ires.Body, &fi); err != nil {
		return "", false, false
	}
	var bestSec, bestMain string
	for _, item := range fi.Result {
		if len(item.FirstSeen) < 8 {
			continue
		}
		d := item.FirstSeen[:4] + "-" + item.FirstSeen[4:6] + "-" + item.FirstSeen[6:8]
		switch item.ArchiveName {
		case "debian-security":
			if bestSec == "" || d < bestSec {
				bestSec = d
			}
		case "debian":
			if bestMain == "" || d < bestMain {
				bestMain = d
			}
		}
	}
	if bestSec != "" {
		if db != nil {
			_ = db.PutVersionDate(ctx, "debian", srcPkg, version, "debian-security", bestSec, "repo")
		}
		return bestSec, true, true
	}
	if bestMain != "" {
		if db != nil {
			_ = db.PutVersionDate(ctx, "debian", srcPkg, version, "debian", bestMain, "repo")
		}
		return bestMain, false, true
	}
	return "", false, false
}
