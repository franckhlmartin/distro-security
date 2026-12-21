package collect

import (
	"context"
	"encoding/xml"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/franckhlmartin/distro-security/internal/join"
)

const OracleOVALBase = "https://linux.oracle.com/security/oval"

// ParseOVALErrata streams an OVAL XML document (Oracle ELSA or Azure Linux)
// and extracts (CVE, severity, issued_date, packages) definitions without
// buffering the full 200+ MB XML tree in memory.
func ParseOVALErrata(r io.Reader, distro, release, dateSource string) ([]join.DistroRecord, error) {
	dec := xml.NewDecoder(r)
	dec.Strict = false
	var out []join.DistroRecord

	inDef := false
	var cves []string
	var sev, issued string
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
			case "definition":
				inDef = true
				cves = cves[:0]
				sev = ""
				issued = ""
			case "severity":
				if inDef {
					_ = dec.DecodeElement(&sev, &t)
					sev = strings.ToLower(strings.TrimSpace(sev))
				}
			case "issued":
				if inDef {
					for _, a := range t.Attr {
						if a.Name.Local == "date" && len(a.Value) >= 10 {
							issued = a.Value[:10]
						}
					}
				}
			case "cve":
				if inDef {
					var id string
					if err := dec.DecodeElement(&id, &t); err == nil {
						id = strings.TrimSpace(id)
						if strings.HasPrefix(id, "CVE-") {
							cves = append(cves, id)
						}
					}
				}
			case "criterion":
				if inDef && len(cves) > 0 {
					for _, a := range t.Attr {
						if a.Name.Local == "comment" && strings.Contains(a.Value, " is earlier than ") {
							pkg := strings.Fields(a.Value)[0]
							// Keep kernel-uek separate from main kernel proxy.
							if pkg == "kernel-uek" || pkg == "" {
								continue
							}
							for _, id := range cves {
								out = append(out, join.DistroRecord{
									CVEID:         id,
									Distro:        distro,
									DistroRelease: release,
									SourcePackage: pkg,
									Status:        "fixed",
									Severity:      sev,
									FixedOn:       issued,
									AdvisoryOn:    issued,
									DateSource:    dateSource,
								})
							}
						}
					}
				}
			}
		case xml.EndElement:
			if t.Name.Local == "definition" {
				inDef = false
			}
		}
	}
	return out, nil
}

// FetchOracle downloads Oracle Linux OVAL bzip2 feeds for OL8/OL9/OL10.
func FetchOracle(ctx context.Context, c *Client, base string, majors []string, allowPkg map[string]bool) ([]join.DistroRecord, error) {
	if base == "" {
		base = OracleOVALBase
	}
	var out []join.DistroRecord
	for _, maj := range majors {
		u := fmt.Sprintf("%s/com.oracle.elsa-ol%s.xml.bz2", strings.TrimSuffix(base, "/"), maj)
		res, err := c.Get(ctx, u, time.Second)
		if err != nil {
			continue
		}
		br, err := Bunzip2Limited(res.Body, c.MaxDecompBytes)
		if err != nil {
			continue
		}
		recs, err := ParseOVALErrata(br, "oracle", maj, "elsa")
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
	return out, nil
}
