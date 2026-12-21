package collect

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/franckhlmartin/distro-security/internal/join"
	"github.com/franckhlmartin/distro-security/internal/store"
)

const (
	AlpineSecDBBase  = "https://secdb.alpinelinux.org"
	AlpineMirrorBase = "https://dl-cdn.alpinelinux.org/alpine"
)

type alpineSecDB struct {
	Packages []struct {
		Pkg struct {
			Name     string              `json:"name"`
			Secfixes map[string][]string `json:"secfixes"` // fixed_version -> [CVE-...]
		} `json:"pkg"`
	} `json:"packages"`
}

// ParseAlpineAPKINDEX extracts (package -> version) pairs from an APKINDEX text file.
func ParseAlpineAPKINDEX(raw string) map[string]string {
	out := make(map[string]string)
	var name, ver string
	flush := func() {
		if name != "" && ver != "" {
			out[name] = ver
		}
		name, ver = "", ""
	}
	for _, line := range strings.Split(raw, "\n") {
		if line == "" {
			flush()
			continue
		}
		if strings.HasPrefix(line, "P:") {
			name = strings.TrimPrefix(line, "P:")
		} else if strings.HasPrefix(line, "V:") {
			ver = strings.TrimPrefix(line, "V:")
		}
	}
	flush()
	return out
}

// SnapshotAlpineAPKINDEX downloads APKINDEX.tar.gz for a branch/repo and records
// first-seen dates for each package version in version_dates (filtered to allowPkg when non-empty).
func SnapshotAlpineAPKINDEX(ctx context.Context, c *Client, db *store.DB, mirrorBase, branch, repo, today string, allowPkg map[string]bool) (int, error) {
	if mirrorBase == "" {
		mirrorBase = AlpineMirrorBase
	}
	u := fmt.Sprintf("%s/%s/%s/x86_64/APKINDEX.tar.gz", strings.TrimSuffix(mirrorBase, "/"), branch, repo)
	res, err := c.Get(ctx, u, time.Second)
	if err != nil {
		return 0, err
	}
	idx, err := ReadTarGzFile(res.Body, "APKINDEX", 64<<20)
	if err != nil {
		return 0, err
	}
	pkgs := ParseAlpineAPKINDEX(string(idx))
	recorded := 0
	for name, ver := range pkgs {
		if len(allowPkg) > 0 && !allowPkg[name] {
			continue
		}
		if db != nil {
			if err := db.PutVersionDate(ctx, "alpine", name, ver, branch+"/"+repo, today, "repo"); err == nil {
				recorded++
			}
		}
	}
	return recorded, nil
}

// FetchAlpineSecDB reads Alpine secdb JSON and resolves dates from locally
// collected APKINDEX snapshots in version_dates.
func FetchAlpineSecDB(ctx context.Context, c *Client, db *store.DB, secdbBase, branch, release string, allowPkg map[string]bool) ([]join.DistroRecord, error) {
	if secdbBase == "" {
		secdbBase = AlpineSecDBBase
	}
	var out []join.DistroRecord
	for _, repo := range []string{"main", "community"} {
		u := fmt.Sprintf("%s/%s/%s.json", strings.TrimSuffix(secdbBase, "/"), branch, repo)
		res, err := c.Get(ctx, u, time.Second)
		if err != nil {
			continue
		}
		var doc alpineSecDB
		if err := json.Unmarshal(res.Body, &doc); err != nil {
			continue
		}
		for _, entry := range doc.Packages {
			pkg := entry.Pkg.Name
			if len(allowPkg) > 0 && !allowPkg[pkg] {
				continue
			}
			for ver, cves := range entry.Pkg.Secfixes {
				for _, rawID := range cves {
					id := strings.Fields(rawID)[0]
					if !strings.HasPrefix(id, "CVE-") {
						continue
					}
					if ver == "0" {
						out = append(out, join.DistroRecord{
							CVEID:         id,
							Distro:        "alpine",
							DistroRelease: release,
							SourcePackage: pkg,
							Status:        "not_affected",
							DateSource:    "repo",
						})
						continue
					}
					fixedOn := ""
					if db != nil {
						if d, _, ok := db.GetVersionDate(ctx, "alpine", pkg, ver, branch+"/"+repo); ok {
							fixedOn = d
						}
					}
					out = append(out, join.DistroRecord{
						CVEID:         id,
						Distro:        "alpine",
						DistroRelease: release,
						SourcePackage: pkg,
						Status:        "fixed",
						FixedVersion:  ver,
						FixedOn:       fixedOn,
						DateSource:    "repo",
					})
				}
			}
		}
	}
	return out, nil
}
