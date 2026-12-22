package collect

import (
	"strings"
	"unicode"

	"github.com/franckhlmartin/distro-security/internal/join"
)

// vexHit is one CSAF product status mapped onto a tracked source package.
type vexHit struct {
	rec     join.DistroRecord
	version string
	rangeLT bool
}

func collapseVEXHits(hits []vexHit) []join.DistroRecord {
	groups := make(map[string][]vexHit)
	var keys []string
	for _, h := range hits {
		k := h.rec.CVEID + "|" + h.rec.Distro + "|" + h.rec.DistroRelease + "|" + h.rec.SourcePackage
		if _, ok := groups[k]; !ok {
			keys = append(keys, k)
		}
		groups[k] = append(groups[k], h)
	}
	out := make([]join.DistroRecord, 0, len(keys))
	for _, k := range keys {
		out = append(out, collapseVEXGroup(groups[k]))
	}
	return out
}

func collapseVEXGroup(hits []vexHit) join.DistroRecord {
	var fixed, open, other []vexHit
	for _, h := range hits {
		switch h.rec.Status {
		case "fixed":
			fixed = append(fixed, h)
		case "open":
			open = append(open, h)
		default:
			other = append(other, h)
		}
	}
	if len(fixed) > 0 {
		maxFixed := ""
		best := fixed[0]
		for _, h := range fixed {
			if h.version != "" && (maxFixed == "" || comparePkgVersion(h.version, maxFixed) > 0) {
				maxFixed = h.version
			}
			if h.rec.FixedOn != "" && (best.rec.FixedOn == "" || h.rec.FixedOn < best.rec.FixedOn) {
				best = h
			}
		}
		stillOpen := false
		for _, h := range open {
			if openStillCurrent(h, maxFixed) {
				stillOpen = true
				best = h
				break
			}
		}
		if stillOpen {
			rec := best.rec
			rec.Status = "open"
			rec.FixedOn = ""
			rec.AdvisoryOn = ""
			rec.FixedVersion = ""
			return rec
		}
		rec := best.rec
		rec.Status = "fixed"
		return rec
	}
	if len(open) > 0 {
		return open[0].rec
	}
	if len(other) > 0 {
		return other[0].rec
	}
	return hits[0].rec
}

// openStillCurrent reports whether an open VEX product still describes the
// current tracked package after a fix has been published.
func openStillCurrent(h vexHit, maxFixed string) bool {
	if h.rangeLT {
		if h.version == "" || maxFixed == "" {
			return true
		}
		return comparePkgVersion(h.version, maxFixed) > 0
	}
	if h.version == "" {
		// Unversioned known_affected ids are the SUSE product-family form.
		// A recommended or fixed NEVRA for the same source package is the fix.
		return maxFixed == ""
	}
	if maxFixed == "" {
		return true
	}
	return comparePkgVersion(h.version, maxFixed) >= 0
}

func azure4ProductVersion(name string) (version string, rangeLT bool) {
	name = strings.TrimSpace(name)
	switch {
	case strings.HasPrefix(name, "<="):
		rangeLT = true
		name = strings.TrimSpace(name[2:])
	case strings.HasPrefix(name, "<"):
		rangeLT = true
		name = strings.TrimSpace(name[1:])
	}
	for _, field := range strings.Fields(name) {
		if strings.Contains(strings.ToLower(field), ".azl4") {
			return stripPkgEpoch(field), rangeLT
		}
	}
	if idx := strings.LastIndex(name, ":"); idx >= 0 && idx+1 < len(name) {
		cand := strings.TrimSpace(name[idx+1:])
		if i := strings.LastIndex(cand, "-"); i > 0 {
			return stripPkgEpoch(cand), rangeLT
		}
	}
	return "", rangeLT
}

func suseProductVersion(pkg, source string) string {
	pkg = strings.TrimSpace(pkg)
	source = strings.TrimSpace(source)
	if pkg == "" || source == "" || pkg == source {
		return ""
	}
	prefix := source + "-"
	if !strings.HasPrefix(pkg, prefix) {
		return ""
	}
	rest := pkg[len(prefix):]
	if rest == "" || !unicode.IsDigit(rune(rest[0])) {
		return ""
	}
	return rest
}

func stripPkgEpoch(ver string) string {
	ver = strings.TrimSpace(ver)
	if i := strings.IndexByte(ver, ':'); i >= 0 {
		epoch := ver[:i]
		digits := epoch != ""
		for _, c := range epoch {
			if c < '0' || c > '9' {
				digits = false
				break
			}
		}
		if digits {
			return ver[i+1:]
		}
	}
	return ver
}

func comparePkgVersion(a, b string) int {
	a = stripPkgEpoch(a)
	b = stripPkgEpoch(b)
	if a == b {
		return 0
	}
	ta, tb := versionTokens(a), versionTokens(b)
	n := len(ta)
	if len(tb) < n {
		n = len(tb)
	}
	for i := 0; i < n; i++ {
		if ta[i] == tb[i] {
			continue
		}
		aNum, bNum := isVersionNumber(ta[i]), isVersionNumber(tb[i])
		switch {
		case aNum && bNum:
			return compareVersionNumber(ta[i], tb[i])
		case aNum:
			return 1
		case bNum:
			return -1
		default:
			if ta[i] < tb[i] {
				return -1
			}
			return 1
		}
	}
	switch {
	case len(ta) < len(tb):
		return -1
	case len(ta) > len(tb):
		return 1
	default:
		return 0
	}
}

func versionTokens(v string) []string {
	var out []string
	var b strings.Builder
	var digit bool
	flush := func() {
		if b.Len() == 0 {
			return
		}
		out = append(out, b.String())
		b.Reset()
	}
	for i, r := range v {
		isDigit := r >= '0' && r <= '9'
		if i == 0 {
			digit = isDigit
			b.WriteRune(r)
			continue
		}
		if isDigit != digit || (!isDigit && !unicode.IsLetter(r) && r != '_') {
			flush()
			digit = isDigit
			if !isDigit && !unicode.IsLetter(r) && r != '_' {
				continue
			}
		}
		b.WriteRune(r)
	}
	flush()
	return out
}

func isVersionNumber(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

func compareVersionNumber(a, b string) int {
	a = strings.TrimLeft(a, "0")
	b = strings.TrimLeft(b, "0")
	if a == "" {
		a = "0"
	}
	if b == "" {
		b = "0"
	}
	if len(a) != len(b) {
		if len(a) < len(b) {
			return -1
		}
		return 1
	}
	if a < b {
		return -1
	}
	if a > b {
		return 1
	}
	return 0
}
