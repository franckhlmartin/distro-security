package collect

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log"
	"strings"
	"time"

	"github.com/franckhlmartin/distro-security/internal/join"
)

const (
	AlmaOVALBase  = "https://security.almalinux.org/oval"
	RockyOVALBase = "https://errata.rockylinux.org/api/v3/oval/rocky-linux"
)

// FetchAlmaLinux downloads AlmaLinux OVAL bzip2 feeds for requested majors (e.g. 8, 9, 10).
func FetchAlmaLinux(ctx context.Context, c *Client, base string, majors []string, allowPkg map[string]bool) ([]join.DistroRecord, error) {
	if base == "" {
		base = AlmaOVALBase
	}
	var out []join.DistroRecord
	for _, maj := range majors {
		u := fmt.Sprintf("%s/org.almalinux.alsa-%s.xml.bz2", strings.TrimSuffix(base, "/"), maj)
		log.Printf("almalinux: fetching %s", u)
		res, err := c.Get(ctx, u, time.Second)
		if err != nil {
			log.Printf("almalinux %s: %v", maj, err)
			continue
		}
		br, err := Bunzip2Limited(res.Body, c.MaxDecompBytes)
		if err != nil {
			continue
		}
		recs, err := ParseOVALErrata(br, "almalinux", maj, "alsa")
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
	log.Printf("almalinux: produced %d records", len(out))
	return out, nil
}

// FetchRockyLinux downloads Rocky Linux Apollo OVAL feeds for requested majors (e.g. 8, 9, 10).
func FetchRockyLinux(ctx context.Context, c *Client, base string, majors []string, allowPkg map[string]bool) ([]join.DistroRecord, error) {
	if base == "" {
		base = RockyOVALBase
	}
	var out []join.DistroRecord
	for _, maj := range majors {
		u := fmt.Sprintf("%s/%s?compress=true", strings.TrimSuffix(base, "/"), maj)
		log.Printf("rocky: fetching %s", u)
		res, err := c.Get(ctx, u, time.Second)
		if err != nil {
			log.Printf("rocky %s: %v", maj, err)
			continue
		}
		var r io.Reader = bytes.NewReader(res.Body)
		if len(res.Body) >= 2 && res.Body[0] == 0x1f && res.Body[1] == 0x8b {
			decomp, err := GunzipLimited(res.Body, c.MaxDecompBytes)
			if err != nil {
				continue
			}
			r = bytes.NewReader(decomp)
		}
		recs, err := ParseOVALErrata(r, "rocky", maj, "rlsa")
		if err != nil {
			continue
		}
		for _, rec := range recs {
			if len(allowPkg) > 0 && !allowPkg[rec.SourcePackage] {
				continue
			}
			out = append(out, rec)
		}
	}
	log.Printf("rocky: produced %d records", len(out))
	return out, nil
}
