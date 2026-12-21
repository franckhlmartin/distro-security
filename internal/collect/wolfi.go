package collect

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/franckhlmartin/distro-security/internal/join"
)

const WolfiOSVURL = "https://advisories.cgr.dev/chainguard/v3/osv/all.json"

type wolfiOSVDoc struct {
	ID        string   `json:"id"`
	Aliases   []string `json:"aliases"`
	Published string   `json:"published"`
	Affected  []struct {
		Package struct {
			Ecosystem string `json:"ecosystem"`
			Name      string `json:"name"`
		} `json:"package"`
		Ranges []struct {
			Events []struct {
				Fixed string `json:"fixed"`
			} `json:"events"`
		} `json:"ranges"`
	} `json:"affected"`
}

// FetchWolfiOSV parses Chainguard's Wolfi OSV feed when explicitly opted in.
// Wolfi is off by default because the feed carries CC-BY-NC-ND-4.0 terms.
// When enabled, never republish raw records (excluded from observations.csv).
func FetchWolfiOSV(ctx context.Context, c *Client, url string, allowNCND bool, allowPkg map[string]bool) ([]join.DistroRecord, error) {
	if !allowNCND {
		return nil, fmt.Errorf("wolfi collector is disabled by default (CC-BY-NC-ND-4.0); set track=true and pass -allow-nc-nd only after license review")
	}
	if url == "" {
		url = WolfiOSVURL
	}
	res, err := c.Get(ctx, url, time.Second)
	if err != nil {
		return nil, err
	}
	var docs []wolfiOSVDoc
	if err := json.Unmarshal(res.Body, &docs); err != nil {
		return nil, err
	}
	var out []join.DistroRecord
	for _, d := range docs {
		pub := ""
		if len(d.Published) >= 10 {
			pub = d.Published[:10]
		}
		for _, aff := range d.Affected {
			if aff.Package.Ecosystem != "Wolfi" {
				continue
			}
			pkg := aff.Package.Name
			if len(allowPkg) > 0 && !allowPkg[pkg] {
				continue
			}
			fixedVer := ""
			for _, rg := range aff.Ranges {
				for _, ev := range rg.Events {
					if ev.Fixed != "" {
						fixedVer = ev.Fixed
					}
				}
			}
			st := "open"
			if fixedVer != "" {
				st = "fixed"
			}
			for _, alias := range d.Aliases {
				if !strings.HasPrefix(alias, "CVE-") {
					continue
				}
				rec := join.DistroRecord{
					CVEID:         alias,
					Distro:        "wolfi",
					DistroRelease: "rolling",
					SourcePackage: pkg,
					Status:        st,
					FixedVersion:  fixedVer,
					DateSource:    "advisory",
				}
				if st == "fixed" {
					rec.FixedOn = pub
					rec.AdvisoryOn = pub
				}
				out = append(out, rec)
			}
		}
	}
	return out, nil
}
