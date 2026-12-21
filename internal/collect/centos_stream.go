package collect

import (
	"bytes"
	"context"
	"encoding/xml"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/franckhlmartin/distro-security/internal/config"
	"github.com/franckhlmartin/distro-security/internal/join"
	"github.com/franckhlmartin/distro-security/internal/store"
)

const CentOSStreamMirrorBase = "https://mirror.stream.centos.org"

var cveInlineRe = regexp.MustCompile(`CVE-\d{4}-\d{4,}`)

type repomdDoc struct {
	Data []struct {
		Type     string `xml:"type,attr"`
		Location struct {
			Href string `xml:"href,attr"`
		} `xml:"location"`
	} `xml:"data"`
}

// CentOSFix links a source package and NVR to a CVE mentioned in RPM %changelog.
type CentOSFix struct {
	SourcePackage string
	NVR           string
	CVEID         string
	ChangelogOn   string // YYYY-MM-DD UTC from the RPM changelog unix timestamp
}

// rpmSourcePackage maps an RPM binary name onto a tracked source package.
// Kernel and library subpackages (kernel-core, openssl-libs) inherit the source name.
func rpmSourcePackage(binary string, allowPkg map[string]bool) string {
	if binary == "" {
		return ""
	}
	if len(allowPkg) == 0 {
		return binary
	}
	if allowPkg[binary] {
		return binary
	}
	best := ""
	for src := range allowPkg {
		if src == "" {
			continue
		}
		if binary == src || strings.HasPrefix(binary, src+"-") {
			if len(src) > len(best) {
				best = src
			}
		}
	}
	return best
}

func changelogDay(unix string) string {
	n, err := strconv.ParseInt(strings.TrimSpace(unix), 10, 64)
	if err != nil || n <= 0 {
		return ""
	}
	return time.Unix(n, 0).UTC().Format("2006-01-02")
}

// ParseOtherXML streams RPM repodata other.xml and extracts CVE references per package changelog.
func ParseOtherXML(r io.Reader, allowPkg map[string]bool) ([]CentOSFix, error) {
	dec := xml.NewDecoder(r)
	dec.Strict = false
	var curPkg, curSrc, curNVR string
	idx := make(map[string]int)
	var out []CentOSFix

	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return out, err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			switch t.Name.Local {
			case "package":
				curPkg = ""
				curSrc = ""
				curNVR = ""
				for _, a := range t.Attr {
					if a.Name.Local == "name" {
						curPkg = a.Value
					}
				}
				curSrc = rpmSourcePackage(curPkg, allowPkg)
			case "version":
				var ver, rel string
				for _, a := range t.Attr {
					switch a.Name.Local {
					case "ver":
						ver = a.Value
					case "rel":
						rel = a.Value
					}
				}
				if curPkg != "" && ver != "" {
					curNVR = curPkg + "-" + ver + "-" + rel
				}
			case "changelog":
				if curSrc == "" {
					_ = dec.Skip()
					continue
				}
				day := ""
				for _, a := range t.Attr {
					if a.Name.Local == "date" {
						day = changelogDay(a.Value)
					}
				}
				var text string
				if err := dec.DecodeElement(&text, &t); err == nil {
					for _, cve := range cveInlineRe.FindAllString(text, -1) {
						k := cve + "|" + curSrc + "|" + curNVR
						if i, ok := idx[k]; ok {
							if day != "" && (out[i].ChangelogOn == "" || day < out[i].ChangelogOn) {
								out[i].ChangelogOn = day
							}
							continue
						}
						idx[k] = len(out)
						out = append(out, CentOSFix{SourcePackage: curSrc, NVR: curNVR, CVEID: cve, ChangelogOn: day})
					}
				}
			}
		}
	}
	return out, nil
}

// FetchCentOSStream fetches BaseOS and AppStream repodata for CentOS Stream 9/10,
// records first-seen NVR dates in version_dates (date_source=mirror), and extracts
// CVE fixes from other.xml.zst changelogs. Exposure is inherited via RHEL proxy in join.
func FetchCentOSStream(ctx context.Context, c *Client, db *store.DB, mirrorBase string, releases []config.Release, allowPkg map[string]bool, today string) ([]join.DistroRecord, error) {
	if mirrorBase == "" {
		mirrorBase = CentOSStreamMirrorBase
	}
	var out []join.DistroRecord
	for _, rel := range releases {
		if rel.Distro != "centos-stream" || !rel.Track {
			continue
		}
		for _, repo := range []string{"BaseOS", "AppStream"} {
			base := fmt.Sprintf("%s/%s/%s/x86_64/os", strings.TrimSuffix(mirrorBase, "/"), rel.Codename, repo)
			mdRes, err := c.Get(ctx, base+"/repodata/repomd.xml", 500*time.Millisecond)
			if err != nil {
				return nil, fmt.Errorf("centos-stream %s %s repomd: %w", rel.Release, repo, err)
			}
			var md repomdDoc
			if err := xml.Unmarshal(mdRes.Body, &md); err != nil {
				return nil, err
			}
			var otherHref string
			for _, d := range md.Data {
				if d.Type == "other" || d.Type == "other_zck" {
					otherHref = d.Location.Href
					if d.Type == "other" {
						break
					}
				}
			}
			if otherHref == "" || strings.ContainsAny(otherHref, "?#\\") || SafeArchiveMember(otherHref) != nil {
				continue
			}
			oRes, err := c.Get(ctx, base+"/"+otherHref, 500*time.Millisecond)
			if err != nil {
				continue
			}
			var xmlBytes []byte
			switch {
			case strings.HasSuffix(otherHref, ".zst"):
				xmlBytes, err = ZstdLimited(oRes.Body, c.MaxDecompBytes)
			case strings.HasSuffix(otherHref, ".gz"):
				xmlBytes, err = GunzipLimited(oRes.Body, c.MaxDecompBytes)
			default:
				xmlBytes = oRes.Body
			}
			if err != nil {
				continue
			}
			fixes, err := ParseOtherXML(bytes.NewReader(xmlBytes), allowPkg)
			if err != nil {
				continue
			}
			for _, fx := range fixes {
				seenDay := today
				if db != nil {
					if d, _, ok := db.GetVersionDate(ctx, "centos-stream", fx.SourcePackage, fx.NVR, rel.Codename); ok {
						seenDay = d
					} else {
						_ = db.PutVersionDate(ctx, "centos-stream", fx.SourcePackage, fx.NVR, rel.Codename, today, "mirror")
					}
				}
				out = append(out, join.DistroRecord{
					CVEID:         fx.CVEID,
					Distro:        "centos-stream",
					DistroRelease: rel.Release,
					SourcePackage: fx.SourcePackage,
					Status:        "fixed",
					FixedVersion:  fx.NVR,
					FixedOn:       seenDay,
					DateSource:    "mirror",
				})
			}
		}
	}
	return out, nil
}
