package config

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

var (
	SlugRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	CVERe  = regexp.MustCompile(`^CVE-\d{4}-\d{4,}$`)
)

type DistroMeta struct {
	Label         string   `json:"label"`
	TopSeverities []string `json:"top_severities"`
	DateSource    string   `json:"date_source"`
	License       string   `json:"license"`
	NCND          bool     `json:"nc_nd"`
}

type Release struct {
	Distro        string   `json:"distro"`
	Release       string   `json:"release"`
	Codename      string   `json:"codename"`
	Label         string   `json:"label"`
	SupportStart  string   `json:"support_start"`
	SupportEnd    string   `json:"support_end"`
	Track         bool     `json:"track"`
	DevTrack      bool     `json:"dev_track"`
	Leaderboard   bool     `json:"leaderboard"`
	DateSource    string   `json:"date_source"`
	ProxyOf       string   `json:"proxy_of,omitempty"`
	Badges        []string `json:"badges,omitempty"`
	KernelPackage string   `json:"kernel_package,omitempty"`
	CPEs          []string `json:"cpes,omitempty"`
	VEXProduct    string   `json:"vex_product,omitempty"`
}

type ReleasesFile struct {
	Distros  map[string]DistroMeta `json:"distros"`
	Releases []Release             `json:"releases"`
}

type Package struct {
	Canonical string            `json:"canonical"`
	Category  string            `json:"category"`
	DevTrack  bool              `json:"dev_track"`
	Sources   map[string]string `json:"sources"`
}

type PackagesFile struct {
	Packages []Package `json:"packages"`
}

type FeaturedCVE struct {
	CVEID           string   `json:"cve_id"`
	Name            string   `json:"name"`
	Website         string   `json:"website,omitempty"`
	Summary         string   `json:"summary"`
	UpstreamFixedOn string   `json:"upstream_fixed_on,omitempty"`
	Tags            []string `json:"tags,omitempty"`
	AddedOn         string   `json:"added_on"`
}

type FeaturedFile struct {
	Featured []FeaturedCVE `json:"featured"`
}

type EmbargoDistro struct {
	InLinuxDistros bool     `json:"in_linux_distros"`
	Lists          []string `json:"lists"`
}

type EmbargoFile struct {
	SourceURL  string                   `json:"source_url"`
	VerifiedOn string                   `json:"verified_on"`
	Note       string                   `json:"note"`
	Distros    map[string]EmbargoDistro `json:"distros"`
}

type Bundle struct {
	Releases ReleasesFile
	Packages PackagesFile
	Featured FeaturedFile
	Embargo  EmbargoFile

	// SourceToCanonical maps distro -> source_package -> canonical_package.
	SourceToCanonical map[string]map[string]string
	// FeaturedByID indexes featured CVEs by CVE ID.
	FeaturedByID map[string]FeaturedCVE
	// TopSeveritySet maps distro -> lowercased top severity -> true.
	TopSeveritySet map[string]map[string]bool
}

// ValidateHTTPSURL allows empty strings or strict https:// URLs with a non-empty host.
func ValidateHTTPSURL(raw string) error {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("invalid URL %q: %w", raw, err)
	}
	if !strings.EqualFold(u.Scheme, "https") || u.Host == "" {
		return fmt.Errorf("URL %q must use https:// with a host", raw)
	}
	return nil
}

func readJSON(path string, dst any) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(b, dst); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}

// Load reads and validates all four JSON config files from dir.
func Load(dir string) (*Bundle, error) {
	b := &Bundle{
		SourceToCanonical: make(map[string]map[string]string),
		FeaturedByID:      make(map[string]FeaturedCVE),
		TopSeveritySet:    make(map[string]map[string]bool),
	}
	if err := readJSON(filepath.Join(dir, "releases.json"), &b.Releases); err != nil {
		return nil, err
	}
	if err := readJSON(filepath.Join(dir, "packages.json"), &b.Packages); err != nil {
		return nil, err
	}
	if err := readJSON(filepath.Join(dir, "featured_cves.json"), &b.Featured); err != nil {
		return nil, err
	}
	if err := readJSON(filepath.Join(dir, "embargo_lists.json"), &b.Embargo); err != nil {
		return nil, err
	}

	for d, meta := range b.Releases.Distros {
		if !SlugRe.MatchString(d) {
			return nil, fmt.Errorf("releases.json: invalid distro slug %q", d)
		}
		set := make(map[string]bool, len(meta.TopSeverities))
		for _, s := range meta.TopSeverities {
			set[strings.ToLower(strings.TrimSpace(s))] = true
		}
		b.TopSeveritySet[d] = set
	}
	for _, r := range b.Releases.Releases {
		if !SlugRe.MatchString(r.Distro) || !SlugRe.MatchString(r.Release) {
			return nil, fmt.Errorf("releases.json: invalid slug %q/%q", r.Distro, r.Release)
		}
		if _, ok := b.Releases.Distros[r.Distro]; !ok {
			return nil, fmt.Errorf("releases.json: release %s/%s references unknown distro", r.Distro, r.Release)
		}
	}
	for _, p := range b.Packages.Packages {
		if !SlugRe.MatchString(p.Canonical) {
			return nil, fmt.Errorf("packages.json: invalid canonical package %q", p.Canonical)
		}
		for d, src := range p.Sources {
			if b.SourceToCanonical[d] == nil {
				b.SourceToCanonical[d] = make(map[string]string)
			}
			b.SourceToCanonical[d][src] = p.Canonical
		}
	}
	for _, f := range b.Featured.Featured {
		if !CVERe.MatchString(f.CVEID) {
			return nil, fmt.Errorf("featured_cves.json: invalid CVE ID %q", f.CVEID)
		}
		if err := ValidateHTTPSURL(f.Website); err != nil {
			return nil, fmt.Errorf("featured_cves.json (%s): %w", f.CVEID, err)
		}
		b.FeaturedByID[f.CVEID] = f
	}
	if err := ValidateHTTPSURL(b.Embargo.SourceURL); err != nil {
		return nil, fmt.Errorf("embargo_lists.json: %w", err)
	}
	return b, nil
}

// ActiveReleases returns tracked releases for mode ("dev" or "prod").
func (b *Bundle) ActiveReleases(mode string) []Release {
	dev := strings.EqualFold(mode, "dev")
	var out []Release
	for _, r := range b.Releases.Releases {
		if dev {
			if r.DevTrack {
				out = append(out, r)
			}
		} else if r.Track {
			out = append(out, r)
		}
	}
	return out
}

// ActivePackages returns tracked packages for mode ("dev" or "prod").
func (b *Bundle) ActivePackages(mode string) []Package {
	if !strings.EqualFold(mode, "dev") {
		out := make([]Package, len(b.Packages.Packages))
		copy(out, b.Packages.Packages)
		return out
	}
	var out []Package
	for _, p := range b.Packages.Packages {
		if p.DevTrack {
			out = append(out, p)
		}
	}
	return out
}

// IsTopSeverity reports whether severity is in distro's configured top severity class.
func (b *Bundle) IsTopSeverity(distro, severity string) bool {
	s := strings.ToLower(strings.TrimSpace(severity))
	if s == "" {
		return false
	}
	return b.TopSeveritySet[distro][s]
}
