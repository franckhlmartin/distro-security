package collect

import (
	"bytes"
	"context"
	"encoding/xml"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/franckhlmartin/distro-security/internal/config"
	"github.com/franckhlmartin/distro-security/internal/join"
)

const AlmaRepoBase = "https://repo.almalinux.org/almalinux"

// MergeAlmaLinuxFixes keeps ALSA/OVAL rows and adds repo changelog fixes that
// OVAL has not published yet. AlmaLinux can ship a patched RPM before the
// matching ALSA exists, because ALSA generation follows RHEL advisory timing.
func MergeAlmaLinuxFixes(oval, repo []join.DistroRecord) []join.DistroRecord {
	fixed := make(map[string]bool, len(oval))
	out := make([]join.DistroRecord, 0, len(oval)+len(repo))
	for _, rec := range oval {
		out = append(out, rec)
		if rec.Status == "fixed" {
			fixed[rec.CVEID+"|"+rec.DistroRelease+"|"+rec.SourcePackage] = true
		}
	}
	for _, rec := range repo {
		k := rec.CVEID + "|" + rec.DistroRelease + "|" + rec.SourcePackage
		if fixed[k] {
			continue
		}
		out = append(out, rec)
		fixed[k] = rec.Status == "fixed"
	}
	return out
}

// FetchAlmaLinuxRepo reads BaseOS and AppStream other.xml changelogs from
// repo.almalinux.org. A CVE named in the RPM changelog of a package currently
// in the production repo counts as fixed even when security.almalinux.org OVAL
// (ALSA-only) has not listed it.
func FetchAlmaLinuxRepo(ctx context.Context, c *Client, repoBase string, releases []config.Release, allowPkg map[string]bool) ([]join.DistroRecord, error) {
	if repoBase == "" {
		repoBase = AlmaRepoBase
	}
	type key struct {
		cve, rel, src string
	}
	best := make(map[key]join.DistroRecord)
	for _, rel := range releases {
		if rel.Distro != "almalinux" || !rel.Track {
			continue
		}
		for _, repo := range []string{"BaseOS", "AppStream"} {
			base := fmt.Sprintf("%s/%s/%s/x86_64/os", strings.TrimSuffix(repoBase, "/"), rel.Release, repo)
			log.Printf("almalinux %s %s: fetching repodata changelog", rel.Release, repo)
			mdRes, err := c.Get(ctx, base+"/repodata/repomd.xml", time.Second)
			if err != nil {
				log.Printf("almalinux %s %s repomd: %v", rel.Release, repo, err)
				continue
			}
			var md repomdDoc
			if err := xml.Unmarshal(mdRes.Body, &md); err != nil {
				log.Printf("almalinux %s %s repomd parse: %v", rel.Release, repo, err)
				continue
			}
			var otherHref string
			for _, d := range md.Data {
				if d.Type == "other" {
					otherHref = d.Location.Href
					break
				}
			}
			if otherHref == "" || strings.ContainsAny(otherHref, "?#\\") || SafeArchiveMember(otherHref) != nil {
				continue
			}
			oRes, err := c.Get(ctx, base+"/"+otherHref, time.Second)
			if err != nil {
				log.Printf("almalinux %s %s other.xml: %v", rel.Release, repo, err)
				continue
			}
			var xmlBytes []byte
			switch {
			case strings.HasSuffix(otherHref, ".gz"):
				xmlBytes, err = GunzipLimited(oRes.Body, c.MaxDecompBytes)
			case strings.HasSuffix(otherHref, ".zst"):
				xmlBytes, err = ZstdLimited(oRes.Body, c.MaxDecompBytes)
			default:
				xmlBytes = oRes.Body
			}
			if err != nil {
				log.Printf("almalinux %s %s other.xml decompress: %v", rel.Release, repo, err)
				continue
			}
			fixes, err := ParseOtherXML(bytes.NewReader(xmlBytes), allowPkg)
			if err != nil {
				log.Printf("almalinux %s %s other.xml parse: %v", rel.Release, repo, err)
				continue
			}
			for _, fx := range fixes {
				if fx.ChangelogOn == "" {
					continue
				}
				k := key{fx.CVEID, rel.Release, fx.SourcePackage}
				prev, ok := best[k]
				if ok && prev.FixedOn != "" && prev.FixedOn <= fx.ChangelogOn {
					continue
				}
				best[k] = join.DistroRecord{
					CVEID:         fx.CVEID,
					Distro:        "almalinux",
					DistroRelease: rel.Release,
					SourcePackage: fx.SourcePackage,
					Status:        "fixed",
					FixedVersion:  fx.NVR,
					FixedOn:       fx.ChangelogOn,
					DateSource:    "changelog",
				}
			}
		}
	}
	out := make([]join.DistroRecord, 0, len(best))
	for _, rec := range best {
		out = append(out, rec)
	}
	log.Printf("almalinux repo changelog: produced %d records", len(out))
	return out, nil
}
