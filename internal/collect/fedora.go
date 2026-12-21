package collect

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/franckhlmartin/distro-security/internal/join"
)

const BodhiUpdatesURL = "https://bodhi.fedoraproject.org/updates/"

type bodhiResp struct {
	Updates []struct {
		DateStable string `json:"date_stable"`
		Release    struct {
			Name string `json:"name"` // e.g. F44
		} `json:"release"`
		Builds []struct {
			NVR string `json:"nvr"`
		} `json:"builds"`
		Bugs []struct {
			Title string `json:"title"`
		} `json:"bugs"`
	} `json:"updates"`
	Pages int `json:"pages"`
}

// FetchFedoraBodhi fetches stable security updates from Fedora Bodhi for release (e.g. "44").
// Fedora remains off the leaderboard unless the coverage check reaches >= 90%.
func FetchFedoraBodhi(ctx context.Context, c *Client, base, release string, maxPages int, allowPkg map[string]bool) ([]join.DistroRecord, error) {
	if base == "" {
		base = BodhiUpdatesURL
	}
	if maxPages <= 0 {
		maxPages = 5
	}
	var out []join.DistroRecord
	for page := 1; page <= maxPages; page++ {
		u := fmt.Sprintf("%s?type=security&status=stable&releases=%s&rows_per_page=100&page=%d",
			strings.TrimSuffix(base, "/"), url.QueryEscape("F"+release), page)
		res, err := c.Get(ctx, u, time.Second)
		if err != nil {
			return out, err
		}
		var br bodhiResp
		if err := json.Unmarshal(res.Body, &br); err != nil {
			return out, err
		}
		for _, upd := range br.Updates {
			if len(upd.DateStable) < 10 {
				continue
			}
			day := upd.DateStable[:10]
			var cves []string
			for _, bug := range upd.Bugs {
				cves = append(cves, cveInlineRe.FindAllString(bug.Title, -1)...)
			}
			if len(cves) == 0 {
				continue
			}
			for _, b := range upd.Builds {
				pkg := rpmNameFromNEVRA(b.NVR)
				if len(allowPkg) > 0 && !allowPkg[pkg] {
					continue
				}
				for _, id := range cves {
					out = append(out, join.DistroRecord{
						CVEID:         id,
						Distro:        "fedora",
						DistroRelease: release,
						SourcePackage: pkg,
						Status:        "fixed",
						FixedVersion:  b.NVR,
						FixedOn:       day,
						DateSource:    "repo",
					})
				}
			}
		}
		if page >= br.Pages {
			break
		}
	}
	return out, nil
}
