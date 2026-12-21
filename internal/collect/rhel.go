package collect

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/franckhlmartin/distro-security/internal/config"
	"github.com/franckhlmartin/distro-security/internal/join"
)

const RedHatAPIBase = "https://access.redhat.com/hydra/rest/securitydata/cve"

type rhCVEDoc struct {
	ThreatSeverity  string `json:"threat_severity"`
	PublicDate      string `json:"public_date"`
	AffectedRelease []struct {
		ProductName string `json:"product_name"`
		ReleaseDate string `json:"release_date"`
		Advisory    string `json:"advisory"`
		CPE         string `json:"cpe"`
		Package     string `json:"package"`
	} `json:"affected_release"`
	PackageState []struct {
		ProductName string `json:"product_name"`
		FixState    string `json:"fix_state"`
		PackageName string `json:"package_name"`
		CPE         string `json:"cpe"`
	} `json:"package_state"`
}

func matchRHELMajor(cpe string, releases []config.Release) string {
	for _, r := range releases {
		if r.Distro != "rhel" {
			continue
		}
		for _, want := range r.CPEs {
			if strings.HasPrefix(cpe, want) {
				return r.Release
			}
		}
	}
	return ""
}

func rpmNameFromNEVRA(pkg string) string {
	// e.g. openssl-1:3.0.7-27.el9_4 -> openssl
	parts := strings.Split(pkg, "-")
	if len(parts) <= 2 {
		return pkg
	}
	return strings.Join(parts[:len(parts)-2], "-")
}

// ParseRedHatCVE parses one Red Hat Security Data API CVE JSON document.
func ParseRedHatCVE(cveID string, raw []byte, releases []config.Release) ([]join.DistroRecord, error) {
	var doc rhCVEDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	sev := strings.ToLower(strings.TrimSpace(doc.ThreatSeverity))
	pub := ""
	if len(doc.PublicDate) >= 10 {
		pub = doc.PublicDate[:10]
	}
	var out []join.DistroRecord
	for _, ar := range doc.AffectedRelease {
		major := matchRHELMajor(ar.CPE, releases)
		if major == "" {
			continue
		}
		day := ""
		if len(ar.ReleaseDate) >= 10 {
			day = ar.ReleaseDate[:10]
		}
		out = append(out, join.DistroRecord{
			CVEID:         cveID,
			Distro:        "rhel",
			DistroRelease: major,
			SourcePackage: rpmNameFromNEVRA(ar.Package),
			Status:        "fixed",
			Severity:      sev,
			FixedVersion:  ar.Package,
			FixedOn:       day,
			AdvisoryOn:    day,
			DateSource:    "advisory",
			DisclosedOn:   pub,
		})
	}
	for _, ps := range doc.PackageState {
		major := matchRHELMajor(ps.CPE, releases)
		if major == "" {
			continue
		}
		st := "open"
		switch strings.ToLower(ps.FixState) {
		case "not affected":
			st = "not_affected"
		case "will not fix", "out of support scope":
			st = "wontfix"
		case "affected", "fix deferred", "under investigation", "new":
			st = "open"
		default:
			continue
		}
		out = append(out, join.DistroRecord{
			CVEID:         cveID,
			Distro:        "rhel",
			DistroRelease: major,
			SourcePackage: ps.PackageName,
			Status:        st,
			Severity:      sev,
			DateSource:    "advisory",
			DisclosedOn:   pub,
		})
	}
	return out, nil
}

// FetchRHEL queries the Red Hat Security Data API for each in-scope CVE (paced 2 req/s).
func FetchRHEL(ctx context.Context, c *Client, apiBase string, releases []config.Release, cveIDs []string, allowPkg map[string]bool) ([]join.DistroRecord, error) {
	if apiBase == "" {
		apiBase = RedHatAPIBase
	}
	var out []join.DistroRecord
	for i, id := range cveIDs {
		if (i+1)%25 == 0 || i+1 == len(cveIDs) {
			log.Printf("rhel: progress %d/%d", i+1, len(cveIDs))
		}
		if !config.CVERe.MatchString(id) {
			continue
		}
		u := fmt.Sprintf("%s/%s.json", strings.TrimSuffix(apiBase, "/"), id)
		res, err := c.Get(ctx, u, 500*time.Millisecond)
		if err != nil {
			continue
		}
		recs, err := ParseRedHatCVE(id, res.Body, releases)
		if err != nil {
			continue
		}
		for _, r := range recs {
			if len(allowPkg) > 0 && !allowPkg[r.SourcePackage] {
				continue
			}
			out = append(out, r)
		}
	}
	log.Printf("rhel: produced %d records", len(out))
	return out, nil
}
