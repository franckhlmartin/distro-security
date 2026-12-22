package collect

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"log"
	"strings"
	"time"

	"github.com/franckhlmartin/distro-security/internal/config"
	"github.com/franckhlmartin/distro-security/internal/join"
)

const (
	AzureOVAL30URL  = "https://raw.githubusercontent.com/microsoft/AzureLinuxVulnerabilityData/main/azurelinux-3.0-oval.xml"
	MSRCCSAFVEXBase = "https://msrc.microsoft.com/csaf/vex"
)

// FetchAzureLinux downloads and parses the Azure Linux OVAL XML feed (3.0 and earlier).
// Azure Linux 3.0 remains off the leaderboard until the open-state verification check passes.
func FetchAzureLinux(ctx context.Context, c *Client, ovalURL, release string, allowPkg map[string]bool) ([]join.DistroRecord, error) {
	if ovalURL == "" {
		ovalURL = AzureOVAL30URL
	}
	res, err := c.Get(ctx, ovalURL, time.Second)
	if err != nil {
		return nil, err
	}
	recs, err := ParseAzureLinuxOVAL(bytes.NewReader(res.Body), release)
	if err != nil {
		return nil, err
	}
	var out []join.DistroRecord
	for _, r := range recs {
		if len(allowPkg) > 0 && !allowPkg[r.SourcePackage] {
			continue
		}
		if config.CVERe.MatchString(r.CVEID) {
			out = append(out, r)
		}
	}
	return out, nil
}

// ParseAzureLinuxOVAL streams an Azure Linux OVAL 5.11 XML file (3.0 and earlier).
// Unlike Red Hat/Oracle errata OVAL, Azure Linux stores CVEs in <reference source="CVE" ref_id="..."/>,
// dates in <advisory_date>, status in <patchable>, and package names as "Package <pkg> is earlier than ...".
func ParseAzureLinuxOVAL(r io.Reader, release string) ([]join.DistroRecord, error) {
	dec := xml.NewDecoder(r)
	dec.Strict = false
	var out []join.DistroRecord

	inDef := false
	var cves []string
	var sev, issued, patchable string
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
				patchable = ""
			case "severity":
				if inDef {
					_ = dec.DecodeElement(&sev, &t)
					sev = strings.ToLower(strings.TrimSpace(sev))
				}
			case "advisory_date":
				if inDef {
					var d string
					if err := dec.DecodeElement(&d, &t); err == nil {
						d = strings.TrimSpace(d)
						if len(d) >= 10 {
							issued = d[:10]
						}
					}
				}
			case "patchable":
				if inDef {
					_ = dec.DecodeElement(&patchable, &t)
					patchable = strings.ToLower(strings.TrimSpace(patchable))
				}
			case "reference":
				if inDef {
					var src, refID string
					for _, a := range t.Attr {
						switch a.Name.Local {
						case "source":
							src = a.Value
						case "ref_id":
							refID = strings.TrimSpace(a.Value)
						}
					}
					if strings.EqualFold(src, "CVE") && config.CVERe.MatchString(refID) {
						cves = append(cves, refID)
					}
				}
			case "criterion":
				if !inDef || len(cves) == 0 {
					continue
				}
				var comment string
				for _, a := range t.Attr {
					if a.Name.Local == "comment" {
						comment = a.Value
						break
					}
				}
				const marker = " is earlier than "
				idx := strings.Index(comment, marker)
				if idx < 0 {
					continue
				}
				pkgPart := strings.TrimSpace(comment[:idx])
				pkgPart = strings.TrimPrefix(pkgPart, "Package ")
				pkg := strings.TrimSpace(pkgPart)
				if pkg == "" || strings.ContainsAny(pkg, " \t") {
					continue
				}
				var status, fixedVer, fixedOn, advisoryOn string
				switch patchable {
				case "not applicable":
					status = "not_affected"
				case "false":
					status = "open"
				case "true", "":
					status = "fixed"
					rest := comment[idx+len(marker):]
					if comma := strings.IndexByte(rest, ','); comma >= 0 {
						rest = rest[:comma]
					}
					fixedVer = strings.TrimSpace(rest)
					fixedOn = issued
					advisoryOn = issued
				default:
					continue
				}
				for _, id := range cves {
					out = append(out, join.DistroRecord{
						CVEID:         id,
						Distro:        "azure",
						DistroRelease: release,
						SourcePackage: pkg,
						Status:        status,
						Severity:      sev,
						FixedVersion:  fixedVer,
						FixedOn:       fixedOn,
						AdvisoryOn:    advisoryOn,
						DateSource:    "advisory",
					})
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

type msrcCSAFDoc struct {
	Document struct {
		Tracking struct {
			InitialReleaseDate string `json:"initial_release_date"`
			CurrentReleaseDate string `json:"current_release_date"`
		} `json:"tracking"`
		AggregateSeverity struct {
			Text string `json:"text"`
		} `json:"aggregate_severity"`
	} `json:"document"`
	ProductTree struct {
		Branches         []msrcBranch       `json:"branches"`
		FullProductNames []msrcProductEntry `json:"full_product_names"`
		Relationships    []msrcRelationship `json:"relationships"`
	} `json:"product_tree"`
	Vulnerabilities []struct {
		CVE           string `json:"cve"`
		ProductStatus struct {
			Fixed              []string `json:"fixed"`
			KnownAffected      []string `json:"known_affected"`
			KnownNotAffected   []string `json:"known_not_affected"`
			UnderInvestigation []string `json:"under_investigation"`
		} `json:"product_status"`
		Remediations []struct {
			Category   string   `json:"category"`
			Date       string   `json:"date"`
			ProductIDs []string `json:"product_ids"`
		} `json:"remediations"`
	} `json:"vulnerabilities"`
}

type msrcBranch struct {
	Category string            `json:"category"`
	Name     string            `json:"name"`
	Product  *msrcProductEntry `json:"product,omitempty"`
	Branches []msrcBranch      `json:"branches,omitempty"`
}

type msrcProductEntry struct {
	ProductID string `json:"product_id"`
	Name      string `json:"name"`
}

type msrcRelationship struct {
	FullProductName msrcProductEntry `json:"full_product_name"`
}

func collectMSRCProductNames(branches []msrcBranch, names map[string]string) {
	for _, b := range branches {
		if b.Product != nil && b.Product.ProductID != "" {
			names[b.Product.ProductID] = b.Product.Name
		}
		collectMSRCProductNames(b.Branches, names)
	}
}

// extractAzure4Pkg extracts the source/package name from an MSRC CSAF product label
// when it refers to Azure Linux 4.0 (e.g. "azl4 openssl 3.5.4-1.azl4",
// "<azl4 kernel 0:6.18.64-1.1.azl4 as a component of Azure Linux 4.0",
// "Azure Linux 4.0:openssl", or "openssl-3.5.4-1.azl4").
func extractAzure4Pkg(name string) string {
	name = strings.TrimSpace(name)
	name = strings.TrimPrefix(name, "<=")
	name = strings.TrimPrefix(name, "<")
	name = strings.TrimSpace(name)
	low := strings.ToLower(name)
	if !strings.Contains(low, "azl4") && !strings.Contains(low, "azure linux 4") {
		return ""
	}
	if strings.HasPrefix(low, "azl4 ") {
		fields := strings.Fields(name)
		if len(fields) >= 2 {
			return fields[1]
		}
	}
	if idx := strings.LastIndex(name, ":"); idx >= 0 && idx+1 < len(name) {
		cand := strings.TrimSpace(name[idx+1:])
		if pkg := rpmNameFromNEVRA(cand); pkg != "" {
			return pkg
		}
	}
	if fields := strings.Fields(name); len(fields) > 0 {
		last := fields[len(fields)-1]
		if strings.Contains(last, ".azl4") {
			if pkg := rpmNameFromNEVRA(last); pkg != "" {
				return pkg
			}
		}
	}
	return ""
}

// ParseAzureLinux4VEX parses an MSRC CSAF 2.0 VEX document for Azure Linux 4.0.
func ParseAzureLinux4VEX(raw []byte) ([]join.DistroRecord, error) {
	var doc msrcCSAFDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	names := make(map[string]string)
	collectMSRCProductNames(doc.ProductTree.Branches, names)
	for _, p := range doc.ProductTree.FullProductNames {
		if p.ProductID != "" {
			names[p.ProductID] = p.Name
		}
	}
	for _, rel := range doc.ProductTree.Relationships {
		if rel.FullProductName.ProductID != "" {
			names[rel.FullProductName.ProductID] = rel.FullProductName.Name
		}
	}
	fallbackDay := ""
	if len(doc.Document.Tracking.InitialReleaseDate) >= 10 {
		fallbackDay = doc.Document.Tracking.InitialReleaseDate[:10]
	} else if len(doc.Document.Tracking.CurrentReleaseDate) >= 10 {
		fallbackDay = doc.Document.Tracking.CurrentReleaseDate[:10]
	}
	sev := strings.ToLower(strings.TrimSpace(doc.Document.AggregateSeverity.Text))

	var hits []vexHit
	for _, v := range doc.Vulnerabilities {
		if !strings.HasPrefix(v.CVE, "CVE-") {
			continue
		}
		remDate := make(map[string]string)
		for _, rem := range v.Remediations {
			if len(rem.Date) < 10 {
				continue
			}
			d := rem.Date[:10]
			for _, pid := range rem.ProductIDs {
				if prev, ok := remDate[pid]; !ok || d < prev {
					remDate[pid] = d
				}
			}
		}
		add := func(ids []string, status string) {
			for _, pid := range ids {
				label := names[pid]
				if label == "" {
					label = pid
				}
				pkg := extractAzure4Pkg(label)
				if pkg == "" {
					continue
				}
				ver, rangeLT := azure4ProductVersion(label)
				rec := join.DistroRecord{
					CVEID:         v.CVE,
					Distro:        "azure",
					DistroRelease: "4.0",
					SourcePackage: pkg,
					Status:        status,
					Severity:      sev,
					DateSource:    "csaf",
				}
				if status == "fixed" {
					day := remDate[pid]
					if day == "" {
						day = fallbackDay
					}
					rec.FixedOn = day
					rec.AdvisoryOn = day
					rec.FixedVersion = ver
				}
				hits = append(hits, vexHit{rec: rec, version: ver, rangeLT: rangeLT})
			}
		}
		add(v.ProductStatus.Fixed, "fixed")
		add(v.ProductStatus.KnownAffected, "open")
		add(v.ProductStatus.UnderInvestigation, "open")
		add(v.ProductStatus.KnownNotAffected, "not_affected")
	}
	return collapseVEXHits(hits), nil
}

// FetchAzureLinux4VEX fetches per-CVE MSRC CSAF VEX JSON documents for Azure Linux 4.0.
// MSRC publishes files at {base}/{year}/msrc_{cve_lower}.json (GET only; HEAD returns 404).
func FetchAzureLinux4VEX(ctx context.Context, c *Client, base string, cveIDs []string, allowPkg map[string]bool) ([]join.DistroRecord, error) {
	if base == "" {
		base = MSRCCSAFVEXBase
	}
	log.Printf("azure 4.0: fetching MSRC CSAF VEX for %d candidate CVEs", len(cveIDs))
	var out []join.DistroRecord
	for i, id := range cveIDs {
		if (i+1)%25 == 0 || i+1 == len(cveIDs) {
			log.Printf("azure 4.0: progress %d/%d", i+1, len(cveIDs))
		}
		if !config.CVERe.MatchString(id) {
			continue
		}
		yr := CVEYear(id)
		if yr < 2024 {
			continue
		}
		u := fmt.Sprintf("%s/%d/msrc_%s.json", strings.TrimSuffix(base, "/"), yr, strings.ToLower(id))
		res, err := c.Get(ctx, u, 500*time.Millisecond)
		if err != nil {
			continue
		}
		recs, err := ParseAzureLinux4VEX(res.Body)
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
	log.Printf("azure 4.0: produced %d records", len(out))
	return out, nil
}
