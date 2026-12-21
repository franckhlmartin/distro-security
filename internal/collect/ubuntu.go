package collect

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/franckhlmartin/distro-security/internal/config"
	"github.com/franckhlmartin/distro-security/internal/join"
	"github.com/franckhlmartin/distro-security/internal/store"
)

const (
	UbuntuUCTBase    = "https://git.launchpad.net/ubuntu-cve-tracker/plain"
	LaunchpadAPIBase = "https://api.launchpad.net/devel"
)

// ParseUbuntuCVE parses one Ubuntu CVE Tracker plaintext file.
func ParseUbuntuCVE(raw string, releases []config.Release) []join.DistroRecord {
	codenameToRel := make(map[string]string)
	for _, r := range releases {
		if r.Distro == "ubuntu" && r.Codename != "" {
			codenameToRel[r.Codename] = r.Release
		}
	}
	var cveID, priority, pubDate string
	var out []join.DistroRecord
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "Candidate:") {
			cveID = strings.TrimSpace(strings.TrimPrefix(line, "Candidate:"))
			continue
		}
		if strings.HasPrefix(line, "Priority:") && priority == "" {
			priority = strings.ToLower(strings.Fields(strings.TrimSpace(strings.TrimPrefix(line, "Priority:")))[0])
			continue
		}
		if strings.HasPrefix(line, "PublicDate:") {
			v := strings.TrimSpace(strings.TrimPrefix(line, "PublicDate:"))
			if len(v) >= 10 {
				pubDate = v[:10]
			}
			continue
		}
		lhs, rhs, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		codename, srcPkg, ok := strings.Cut(strings.TrimSpace(lhs), "_")
		if !ok {
			continue
		}
		relNum, ok := codenameToRel[codename]
		if !ok || cveID == "" {
			continue
		}
		rhs = strings.TrimSpace(rhs)
		st := "open"
		fixedVer := ""
		switch {
		case strings.HasPrefix(rhs, "released"):
			st = "fixed"
			if i := strings.IndexByte(rhs, '('); i >= 0 {
				if j := strings.IndexByte(rhs[i+1:], ')'); j >= 0 {
					fixedVer = strings.TrimSpace(rhs[i+1 : i+1+j])
				}
			}
		case strings.HasPrefix(rhs, "not-affected"):
			st = "not_affected"
		case strings.HasPrefix(rhs, "DNE"):
			st = "not_shipped"
		case strings.HasPrefix(rhs, "ignored"), strings.HasPrefix(rhs, "deferred"):
			st = "wontfix"
		case strings.HasPrefix(rhs, "needed"), strings.HasPrefix(rhs, "needs-triage"), strings.HasPrefix(rhs, "pending"):
			st = "open"
		default:
			continue
		}
		out = append(out, join.DistroRecord{
			CVEID:         cveID,
			Distro:        "ubuntu",
			DistroRelease: relNum,
			SourcePackage: srcPkg,
			Status:        st,
			Severity:      priority,
			FixedVersion:  fixedVer,
			DateSource:    "repo",
			DisclosedOn:   pubDate,
		})
	}
	return out
}

type lpPublished struct {
	Entries []struct {
		DatePublished string `json:"date_published"`
		Pocket        string `json:"pocket"`
	} `json:"entries"`
}

// LookupLaunchpadDate finds the earliest date_published in Ubuntu primary archive
// Security or Updates pocket (paced 1 req/s, cached permanently in version_dates).
func LookupLaunchpadDate(ctx context.Context, c *Client, db *store.DB, apiBase, codename, srcPkg, version string) (string, bool) {
	if db != nil {
		if d, _, found := db.GetVersionDate(ctx, "ubuntu", srcPkg, version, codename); found {
			return d, true
		}
	}
	if apiBase == "" {
		apiBase = LaunchpadAPIBase
	}
	best := ""
	for _, pocket := range []string{"Security", "Updates"} {
		u := fmt.Sprintf("%s/ubuntu/+archive/primary?ws.op=getPublishedSources&exact_match=true&source_name=%s&version=%s&pocket=%s&distro_series=%s",
			strings.TrimSuffix(apiBase, "/"),
			url.QueryEscape(srcPkg),
			url.QueryEscape(version),
			url.QueryEscape(pocket),
			url.QueryEscape("https://api.launchpad.net/devel/ubuntu/"+codename),
		)
		res, err := c.Get(ctx, u, time.Second)
		if err != nil {
			continue
		}
		var lp lpPublished
		if err := json.Unmarshal(res.Body, &lp); err != nil {
			continue
		}
		for _, e := range lp.Entries {
			if len(e.DatePublished) >= 10 {
				d := e.DatePublished[:10]
				if best == "" || d < best {
					best = d
				}
			}
		}
	}
	if best != "" {
		if db != nil {
			_ = db.PutVersionDate(ctx, "ubuntu", srcPkg, version, codename, best, "repo")
		}
		return best, true
	}
	return "", false
}

// FetchUbuntu fetches per-CVE UCT files (active then retired) and resolves Launchpad dates.
func FetchUbuntu(ctx context.Context, c *Client, db *store.DB, uctBase, lpBase string, releases []config.Release, cveIDs []string, allowPkg map[string]bool) ([]join.DistroRecord, error) {
	if uctBase == "" {
		uctBase = UbuntuUCTBase
	}
	relToCodename := make(map[string]string)
	for _, r := range releases {
		if r.Distro == "ubuntu" {
			relToCodename[r.Release] = r.Codename
		}
	}
	var (
		mu   sync.Mutex
		out  []join.DistroRecord
		done atomic.Int64
		wg   sync.WaitGroup
		jobs = make(chan string, len(cveIDs))
	)
	for _, id := range cveIDs {
		jobs <- id
	}
	close(jobs)
	workers := 4
	if len(cveIDs) < workers {
		workers = len(cveIDs)
	}
	log.Printf("ubuntu: fetching UCT files for %d candidate CVEs (%d workers, paced per-host)", len(cveIDs), workers)
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for id := range jobs {
				if !config.CVERe.MatchString(id) {
					continue
				}
				var body []byte
				var err error
				for _, folder := range []string{"active", "retired"} {
					u := fmt.Sprintf("%s/%s/%s", strings.TrimSuffix(uctBase, "/"), folder, id)
					res, gerr := c.Get(ctx, u, 200*time.Millisecond)
					if gerr == nil {
						body = res.Body
						err = nil
						break
					}
					err = gerr
				}
				if err == nil && len(body) > 0 {
					var local []join.DistroRecord
					for _, r := range ParseUbuntuCVE(string(body), releases) {
						if len(allowPkg) > 0 && !allowPkg[r.SourcePackage] {
							continue
						}
						if r.Status == "fixed" && r.FixedVersion != "" {
							if d, ok := LookupLaunchpadDate(ctx, c, db, lpBase, relToCodename[r.DistroRelease], r.SourcePackage, r.FixedVersion); ok {
								r.FixedOn = d
							}
						}
						local = append(local, r)
					}
					if len(local) > 0 {
						mu.Lock()
						out = append(out, local...)
						mu.Unlock()
					}
				}
				n := int(done.Add(1))
				if n%25 == 0 || n == len(cveIDs) {
					log.Printf("ubuntu: UCT progress %d/%d", n, len(cveIDs))
				}
			}
		}()
	}
	wg.Wait()
	log.Printf("ubuntu: produced %d records", len(out))
	return out, nil
}
