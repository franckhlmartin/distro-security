package collect

import (
	"bytes"
	"context"
	"encoding/xml"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/franckhlmartin/distro-security/internal/join"
)

// ParseUpdateInfoXML streams RPM updateinfo.xml (e.g. Amazon Linux 2023 ALAS)
// and extracts fixed CVE advisories.
func ParseUpdateInfoXML(r io.Reader, distro, release string) ([]join.DistroRecord, error) {
	dec := xml.NewDecoder(r)
	dec.Strict = false
	var out []join.DistroRecord

	inUpdate := false
	var sev, issued string
	var cves, pkgs []string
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
			case "update":
				inUpdate = true
				sev, issued = "", ""
				cves, pkgs = cves[:0], pkgs[:0]
			case "severity":
				if inUpdate {
					_ = dec.DecodeElement(&sev, &t)
					sev = strings.ToLower(strings.TrimSpace(sev))
				}
			case "issued":
				if inUpdate {
					for _, a := range t.Attr {
						if a.Name.Local == "date" && len(a.Value) >= 10 {
							issued = a.Value[:10]
						}
					}
				}
			case "reference":
				if inUpdate {
					var typ, id string
					for _, a := range t.Attr {
						switch a.Name.Local {
						case "type":
							typ = a.Value
						case "id":
							id = a.Value
						}
					}
					if typ == "cve" && strings.HasPrefix(id, "CVE-") {
						cves = append(cves, id)
					}
				}
			case "package":
				if inUpdate {
					for _, a := range t.Attr {
						if a.Name.Local == "name" && a.Value != "" {
							pkgs = append(pkgs, a.Value)
						}
					}
				}
			}
		case xml.EndElement:
			if t.Name.Local == "update" && inUpdate {
				inUpdate = false
				for _, id := range cves {
					for _, pkg := range pkgs {
						out = append(out, join.DistroRecord{
							CVEID:         id,
							Distro:        distro,
							DistroRelease: release,
							SourcePackage: pkg,
							Status:        "fixed",
							Severity:      sev,
							FixedOn:       issued,
							AdvisoryOn:    issued,
							DateSource:    "advisory",
						})
					}
				}
			}
		}
	}
	return out, nil
}

const AmazonAL2023MirrorListURL = "https://cdn.amazonlinux.com/al2023/core/mirrors/latest/x86_64/mirror.list"

// resolveAL2023UpdateInfoURL fetches mirror.list -> repodata/repomd.xml and returns
// the latest updateinfo.xml.gz URL on cdn.amazonlinux.com.
func resolveAL2023UpdateInfoURL(ctx context.Context, c *Client) (string, error) {
	mr, err := c.Get(ctx, AmazonAL2023MirrorListURL, time.Second)
	if err != nil {
		return "", fmt.Errorf("AL2023 mirror.list: %w", err)
	}
	var base string
	for _, line := range strings.Split(string(mr.Body), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "https://") {
			base = strings.TrimSuffix(line, "/")
			break
		}
	}
	if base == "" {
		return "", fmt.Errorf("AL2023 mirror.list contained no https:// mirror URL")
	}
	mdRes, err := c.Get(ctx, base+"/repodata/repomd.xml", time.Second)
	if err != nil {
		return "", fmt.Errorf("AL2023 repomd.xml: %w", err)
	}
	var md struct {
		Data []struct {
			Type     string `xml:"type,attr"`
			Location struct {
				Href string `xml:"href,attr"`
			} `xml:"location"`
		} `xml:"data"`
	}
	if err := xml.Unmarshal(mdRes.Body, &md); err != nil {
		return "", fmt.Errorf("AL2023 repomd.xml parse: %w", err)
	}
	for _, d := range md.Data {
		if d.Type == "updateinfo" {
			href := strings.TrimSpace(d.Location.Href)
			if href == "" || strings.ContainsAny(href, "?#\\") || SafeArchiveMember(href) != nil {
				return "", fmt.Errorf("AL2023 repomd.xml unsafe updateinfo href %q", href)
			}
			return base + "/" + href, nil
		}
	}
	return "", fmt.Errorf("AL2023 repomd.xml missing updateinfo entry")
}

// FetchAmazonAL2023 fetches updateinfo.xml.gz from the configured AL2023 repo URL,
// or auto-discovers the latest release via AmazonAL2023MirrorListURL when empty.
func FetchAmazonAL2023(ctx context.Context, c *Client, updateInfoGZURL string, allowPkg map[string]bool) ([]join.DistroRecord, error) {
	if updateInfoGZURL == "" {
		var err error
		updateInfoGZURL, err = resolveAL2023UpdateInfoURL(ctx, c)
		if err != nil {
			return nil, err
		}
	}
	res, err := c.Get(ctx, updateInfoGZURL, time.Second)
	if err != nil {
		return nil, err
	}
	raw, err := GunzipLimited(res.Body, c.MaxDecompBytes)
	if err != nil {
		return nil, err
	}
	recs, err := ParseUpdateInfoXML(bytes.NewReader(raw), "amazon", "2023")
	if err != nil {
		return nil, err
	}
	var out []join.DistroRecord
	for _, r := range recs {
		if len(allowPkg) > 0 && !allowPkg[r.SourcePackage] {
			continue
		}
		out = append(out, r)
	}
	return out, nil
}
