package collect

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"html"
	"io"
	"log"
	"regexp"
	"strings"
	"time"

	"github.com/franckhlmartin/distro-security/internal/config"
	"github.com/franckhlmartin/distro-security/internal/join"
)

const (
	COSNotesBase = "https://docs.cloud.google.com/container-optimized-os/docs/release-notes"
	COSOVALBase  = "https://storage.googleapis.com/cos-oval-vulnerability-feed"
	COSKernelPkg = "sys-kernel/cos-kernel"
)

var (
	cosDateRe  = regexp.MustCompile(`(?is)<h2[^>]*data-text="([A-Za-z]+ \d{1,2}, \d{4})"`)
	cosParaRe  = regexp.MustCompile(`(?is)<p>(.*?)</p>`)
	cosCVERe   = regexp.MustCompile(`CVE-\d{4}-\d{4,}`)
	cosAtomRe  = regexp.MustCompile(`\b([a-z0-9+_.-]+/[a-z0-9+_.-]+)\b`)
	cosOvalCVE = regexp.MustCompile(`<title>(CVE-\d{4}-\d{4,})</title>`)
	cosOvalPkg = regexp.MustCompile(`Check if the ([^ ]+) package is installed`)
)

var cosShortPackage = map[string]string{
	"linux kernel":     COSKernelPkg,
	"the linux kernel": COSKernelPkg,
	"docker":           "app-containers/docker",
	"containerd":       "app-containers/containerd",
	"runc":             "app-containers/runc",
	"openssl":          "dev-libs/openssl",
	"openssh":          "net-misc/openssh",
	"glibc":            "sys-libs/glibc",
	"curl":             "net-misc/curl",
	"wget":             "net-misc/wget",
	"python":           "dev-lang/python",
	"go":               "dev-lang/go",
}

// ParseCOSNotes extracts fixed CVE rows from a milestone release-notes page.
func ParseCOSNotes(page, release string, allow map[string]bool) ([]join.DistroRecord, error) {
	if !strings.Contains(page, "devsite-release-note") || !cosDateRe.MatchString(page) {
		return nil, fmt.Errorf("cos notes page %s missing expected release-note structure", release)
	}
	type mark struct {
		at  int
		day string
	}
	var dates []mark
	for _, m := range cosDateRe.FindAllStringSubmatchIndex(page, -1) {
		raw := page[m[2]:m[3]]
		t, err := time.Parse("January 2, 2006", raw)
		if err != nil {
			continue
		}
		dates = append(dates, mark{at: m[0], day: t.Format("2006-01-02")})
	}
	if len(dates) == 0 {
		return nil, fmt.Errorf("cos notes page %s has no dated headings", release)
	}
	dayAt := func(pos int) string {
		day := ""
		for _, d := range dates {
			if d.at <= pos {
				day = d.day
			}
		}
		return day
	}
	var out []join.DistroRecord
	seen := map[string]bool{}
	for _, loc := range cosParaRe.FindAllStringSubmatchIndex(page, -1) {
		para := html.UnescapeString(page[loc[2]:loc[3]])
		if !strings.Contains(strings.ToLower(para), "fixed") {
			continue
		}
		pkg := cosPackageFromNote(para)
		if pkg == "" {
			continue
		}
		if len(allow) > 0 && !allow[pkg] {
			continue
		}
		day := dayAt(loc[0])
		if day == "" {
			continue
		}
		for _, cve := range cosCVERe.FindAllString(para, -1) {
			if !config.CVERe.MatchString(cve) {
				continue
			}
			key := cve + "|" + pkg + "|" + day
			if seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, join.DistroRecord{
				CVEID:         cve,
				Distro:        "cos",
				DistroRelease: release,
				SourcePackage: pkg,
				Status:        "fixed",
				FixedOn:       day,
				AdvisoryOn:    day,
				DateSource:    "advisory",
			})
		}
	}
	return out, nil
}

func cosPackageFromNote(window string) string {
	low := strings.ToLower(window)
	if strings.Contains(low, "linux kernel") {
		return COSKernelPkg
	}
	if m := cosAtomRe.FindStringSubmatch(window); len(m) == 2 {
		if strings.HasPrefix(m[1], "sys-kernel/") {
			return COSKernelPkg
		}
		return m[1]
	}
	for short, atom := range cosShortPackage {
		re := regexp.MustCompile(`(?i)\bin ` + regexp.QuoteMeta(short) + `\b`)
		if re.MatchString(window) {
			return atom
		}
	}
	return ""
}

// ParseCOSOVALKernelCVEs returns CVEs whose OVAL definition names a kernel package.
func ParseCOSOVALKernelCVEs(xmlText string) map[string]bool {
	out := map[string]bool{}
	parts := strings.Split(xmlText, "<definition")
	for _, part := range parts[1:] {
		if strings.HasPrefix(part, "s") {
			continue
		}
		cve := ""
		if m := cosOvalCVE.FindStringSubmatch(part); len(m) == 2 {
			cve = m[1]
		}
		if cve == "" {
			continue
		}
		for _, m := range cosOvalPkg.FindAllStringSubmatch(part, -1) {
			if strings.HasPrefix(m[1], "sys-kernel/") {
				out[cve] = true
				break
			}
		}
	}
	return out
}

func extractCOSOVALXML(raw []byte, milestone string) ([]byte, error) {
	zr, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	defer zr.Close()
	tr := tar.NewReader(io.LimitReader(zr, DefaultMaxDecompBytes))
	want := "cos-" + milestone + ".oval.xml"
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		if err := SafeArchiveMember(hdr.Name); err != nil {
			return nil, err
		}
		name := strings.TrimPrefix(hdr.Name, "./")
		if name == want || strings.HasSuffix(name, ".oval.xml") {
			return io.ReadAll(io.LimitReader(tr, DefaultMaxDecompBytes+1))
		}
	}
	return nil, fmt.Errorf("cos oval archive missing %s", want)
}

// FetchCOS downloads milestone release notes and confirms kernel fixes against OVAL.
func FetchCOS(ctx context.Context, c *Client, notesBase, ovalBase string, releases []config.Release, allow map[string]bool) ([]join.DistroRecord, error) {
	if notesBase == "" {
		notesBase = COSNotesBase
	}
	if ovalBase == "" {
		ovalBase = COSOVALBase
	}
	var out []join.DistroRecord
	for _, rel := range releases {
		if rel.Distro != "cos" || !rel.Track {
			continue
		}
		notesURL := fmt.Sprintf("%s/m%s", strings.TrimSuffix(notesBase, "/"), rel.Release)
		notes, err := c.Get(ctx, notesURL, time.Second)
		if err != nil {
			log.Printf("cos %s: notes: %v", rel.Release, err)
			continue
		}
		recs, err := ParseCOSNotes(string(notes.Body), rel.Release, allow)
		if err != nil {
			log.Printf("cos %s: %v", rel.Release, err)
			continue
		}
		ovalURL := fmt.Sprintf("%s/cos-%s.oval.xml.tar.gz", strings.TrimSuffix(ovalBase, "/"), rel.Release)
		kernelCVEs := map[string]bool{}
		ovalOK := false
		if oval, err := c.Get(ctx, ovalURL, time.Second); err != nil {
			log.Printf("cos %s: oval: %v", rel.Release, err)
		} else if xmlBytes, err := extractCOSOVALXML(oval.Body, rel.Release); err != nil {
			log.Printf("cos %s: oval archive: %v", rel.Release, err)
		} else {
			kernelCVEs = ParseCOSOVALKernelCVEs(string(xmlBytes))
			ovalOK = true
		}
		kept := recs[:0]
		for _, rec := range recs {
			if rec.SourcePackage == COSKernelPkg && ovalOK && !kernelCVEs[rec.CVEID] {
				continue
			}
			kept = append(kept, rec)
		}
		log.Printf("cos %s: produced %d records", rel.Release, len(kept))
		out = append(out, kept...)
	}
	return out, nil
}
