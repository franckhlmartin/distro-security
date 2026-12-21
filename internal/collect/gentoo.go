package collect

import (
	"context"
	"encoding/xml"
	"fmt"
	"log"
	"regexp"
	"strings"
	"time"

	"github.com/franckhlmartin/distro-security/internal/config"
	"github.com/franckhlmartin/distro-security/internal/join"
)

const GentooGLSABase = "https://security.gentoo.org/glsa"

var glsaIDRe = regexp.MustCompile(`\b(\d{6}-\d+)\b`)

type gentooGLSA struct {
	XMLName   xml.Name `xml:"glsa"`
	ID        string   `xml:"id,attr"`
	Announced string   `xml:"announced"`
	Affected  struct {
		Packages []struct {
			Name string `xml:"name,attr"`
		} `xml:"package"`
	} `xml:"affected"`
	References struct {
		URIs []string `xml:"uri"`
	} `xml:"references"`
}

// ParseGentooIndex extracts GLSA ids from a yearly index page.
func ParseGentooIndex(html string) []string {
	seen := map[string]bool{}
	var ids []string
	for _, m := range glsaIDRe.FindAllStringSubmatch(html, -1) {
		id := m[1]
		if seen[id] {
			continue
		}
		seen[id] = true
		ids = append(ids, id)
	}
	return ids
}

// ParseGentooGLSA parses one GLSA XML advisory into fixed records.
func ParseGentooGLSA(raw []byte, release string, allow map[string]bool) ([]join.DistroRecord, error) {
	var doc gentooGLSA
	if err := xml.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	if doc.ID == "" || !glsaIDRe.MatchString(doc.ID) {
		return nil, fmt.Errorf("glsa xml missing id")
	}
	day := strings.TrimSpace(doc.Announced)
	if len(day) >= 10 {
		day = day[:10]
	}
	if _, err := time.Parse("2006-01-02", day); err != nil {
		return nil, fmt.Errorf("glsa %s announced date: %w", doc.ID, err)
	}
	var cves []string
	seenCVE := map[string]bool{}
	for _, uri := range doc.References.URIs {
		for _, id := range config.CVERe.FindAllString(uri, -1) {
			if !seenCVE[id] {
				seenCVE[id] = true
				cves = append(cves, id)
			}
		}
	}
	var pkgs []string
	seenPkg := map[string]bool{}
	for _, p := range doc.Affected.Packages {
		name := strings.TrimSpace(p.Name)
		if name == "" {
			continue
		}
		if strings.HasPrefix(name, "sys-kernel/") {
			name = "sys-kernel/gentoo-sources"
		}
		if len(allow) > 0 && !allow[name] {
			continue
		}
		if !seenPkg[name] {
			seenPkg[name] = true
			pkgs = append(pkgs, name)
		}
	}
	var out []join.DistroRecord
	for _, cve := range cves {
		for _, pkg := range pkgs {
			out = append(out, join.DistroRecord{
				CVEID:         cve,
				Distro:        "gentoo",
				DistroRelease: release,
				SourcePackage: pkg,
				Status:        "fixed",
				FixedOn:       day,
				AdvisoryOn:    day,
				DateSource:    "glsa",
			})
		}
	}
	return out, nil
}

// FetchGentoo downloads yearly GLSA indexes and each advisory XML.
func FetchGentoo(ctx context.Context, c *Client, base, release string, years []int, allow map[string]bool) ([]join.DistroRecord, error) {
	if base == "" {
		base = GentooGLSABase
	}
	if release == "" {
		release = "rolling"
	}
	var ids []string
	seen := map[string]bool{}
	for _, year := range years {
		u := fmt.Sprintf("%s/?year=%d", strings.TrimSuffix(base, "/"), year)
		res, err := c.Get(ctx, u, 500*time.Millisecond)
		if err != nil {
			return nil, fmt.Errorf("gentoo index %d: %w", year, err)
		}
		for _, id := range ParseGentooIndex(string(res.Body)) {
			if !strings.HasPrefix(id, fmt.Sprintf("%d", year)) || seen[id] {
				continue
			}
			seen[id] = true
			ids = append(ids, id)
		}
	}
	var out []join.DistroRecord
	var fail int
	for i, id := range ids {
		if (i+1)%25 == 0 || i+1 == len(ids) {
			log.Printf("gentoo: progress %d/%d", i+1, len(ids))
		}
		u := fmt.Sprintf("%s/%s.xml", strings.TrimSuffix(base, "/"), id)
		res, err := c.Get(ctx, u, 200*time.Millisecond)
		if err != nil {
			fail++
			if fail <= 5 {
				log.Printf("gentoo: fetch %s: %v", id, err)
			}
			continue
		}
		recs, err := ParseGentooGLSA(res.Body, release, allow)
		if err != nil {
			fail++
			if fail <= 5 {
				log.Printf("gentoo: parse %s: %v", id, err)
			}
			continue
		}
		out = append(out, recs...)
	}
	if fail > 5 {
		log.Printf("gentoo: advisory failures %d", fail)
	}
	log.Printf("gentoo: produced %d records from %d advisories", len(out), len(ids))
	return out, nil
}
