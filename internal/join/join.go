package join

import (
	"fmt"
	"sort"
	"time"

	"github.com/franckhlmartin/distro-security/internal/config"
	"github.com/franckhlmartin/distro-security/internal/store"
	"github.com/franckhlmartin/distro-security/internal/survival"
)

// DistroRecord is a normalized raw triage row produced by a distro collector.
type DistroRecord struct {
	CVEID         string
	Distro        string
	DistroRelease string
	SourcePackage string
	Status        string // fixed|open|wontfix|not_affected|not_shipped|point_release
	Severity      string // raw vendor severity string (optional)
	FixedVersion  string
	FixedOn       string // YYYY-MM-DD (UTC)
	AdvisoryOn    string // YYYY-MM-DD (UTC)
	DateSource    string // repo|advisory|csaf|asa|elsa|alsa|rlsa|proxy|mirror|compose|changelog
	DisclosedOn   string // fallback only when cvelistV5 lacks datePublished
}

// CVEMeta holds merged CVE-level metadata (cvelistV5 + KEV + featured + Openwall).
type CVEMeta struct {
	CVEID             string
	DisclosedOn       string
	DisclosureSource  string
	UpstreamFixedOn   string
	CNACVSS           *float64
	ADPCVSS           *float64
	EnteredCriticalOn string // existing non-retroactive entry date, if any
	InKEV             bool
	KEVDateAdded      string
	InFeatured        bool
	WasEmbargoed      *bool
	DistrosNotifiedOn string
	EmbargoDays       *int
	Description       string
	Title             string
}

func parseDay(s string) (time.Time, bool) {
	if len(s) < 10 {
		return time.Time{}, false
	}
	t, err := time.Parse("2006-01-02", s[:10])
	if err != nil {
		return time.Time{}, false
	}
	return t.UTC(), true
}

func diffDays(a, b time.Time) int {
	return int(a.UTC().Sub(b.UTC()).Hours() / 24)
}

func strPtr(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func intPtr(v int) *int {
	return &v
}

// ClassifyCritical evaluates the multi-authority Critical rule:
// CNA CVSS >= 9.0 OR ADP CVSS >= 9.0 OR any tracked distro's top severity class.
func ClassifyCritical(meta CVEMeta, distroSeverities map[string]string, cfg *config.Bundle) (bool, string, string) {
	if meta.CNACVSS != nil && *meta.CNACVSS >= 9.0 {
		return true, "cna", fmt.Sprintf("%.1f", *meta.CNACVSS)
	}
	if meta.ADPCVSS != nil && *meta.ADPCVSS >= 9.0 {
		return true, "adp", fmt.Sprintf("%.1f", *meta.ADPCVSS)
	}
	distros := make([]string, 0, len(distroSeverities))
	for d := range distroSeverities {
		distros = append(distros, d)
	}
	sort.Strings(distros)
	for _, d := range distros {
		sev := distroSeverities[d]
		if cfg.IsTopSeverity(d, sev) {
			return true, "distro:" + d, sev
		}
	}
	return false, "", ""
}

// BuildObservations joins CVE metadata with normalized distro records for one snapshot.
func BuildObservations(
	snapshotID string,
	censorOn string,
	cfg *config.Bundle,
	releases []config.Release,
	cves map[string]CVEMeta,
	records []DistroRecord,
) ([]store.ObservationRow, []store.CVERow) {
	censorDay, _ := parseDay(censorOn)
	relByKey := make(map[string]config.Release, len(releases))
	for _, r := range releases {
		relByKey[r.Distro+"/"+r.Release] = r
	}

	// Collect per-CVE distro severities for the multi-authority Critical union.
	sevByCVE := make(map[string]map[string]string)
	for _, rec := range records {
		if rec.Severity == "" {
			continue
		}
		if sevByCVE[rec.CVEID] == nil {
			sevByCVE[rec.CVEID] = make(map[string]string)
		}
		if sevByCVE[rec.CVEID][rec.Distro] == "" {
			sevByCVE[rec.CVEID][rec.Distro] = rec.Severity
		}
	}

	// Index existing observations to support RHEL exposure proxy expansion.
	recByKey := make(map[string]DistroRecord, len(records))
	for _, rec := range records {
		k := rec.CVEID + "|" + rec.Distro + "|" + rec.DistroRelease + "|" + rec.SourcePackage
		recByKey[k] = rec
	}

	// Expand proxy releases (CentOS Stream, Oracle Linux) where no explicit row exists.
	var expanded []DistroRecord
	expanded = append(expanded, records...)
	for _, rel := range releases {
		if rel.ProxyOf == "" {
			continue
		}
		var proxyDistro, proxyRel string
		for i := 0; i < len(rel.ProxyOf); i++ {
			if rel.ProxyOf[i] == ':' {
				proxyDistro = rel.ProxyOf[:i]
				proxyRel = rel.ProxyOf[i+1:]
				break
			}
		}
		if proxyDistro == "" || proxyRel == "" {
			continue
		}
		for _, rec := range records {
			if rec.Distro != proxyDistro || rec.DistroRelease != proxyRel {
				continue
			}
			k := rec.CVEID + "|" + rel.Distro + "|" + rel.Release + "|" + rec.SourcePackage
			if _, exists := recByKey[k]; exists {
				continue
			}
			// Oracle/CentOS inherit exposure; if RHEL fixed it, proxy stays open until
			// the distro's own feed (ELSA or mirror repodata) confirms a fix.
			st := rec.Status
			if st == "fixed" {
				st = "open"
			}
			expanded = append(expanded, DistroRecord{
				CVEID:         rec.CVEID,
				Distro:        rel.Distro,
				DistroRelease: rel.Release,
				SourcePackage: rec.SourcePackage,
				Status:        st,
				Severity:      rec.Severity,
				DateSource:    "proxy",
			})
		}
	}

	var obs []store.ObservationRow
	cveRowsMap := make(map[string]store.CVERow)

	for _, rec := range expanded {
		rel, ok := relByKey[rec.Distro+"/"+rec.DistroRelease]
		if !ok {
			continue
		}
		canonical := cfg.SourceToCanonical[rec.Distro][rec.SourcePackage]
		meta, hasMeta := cves[rec.CVEID]
		_, isFeatured := cfg.FeaturedByID[rec.CVEID]
		if isFeatured {
			meta.InFeatured = true
		}
		if canonical == "" && !meta.InKEV && !meta.InFeatured {
			continue
		}
		if canonical == "" {
			canonical = rec.SourcePackage
		}

		disclosedStr := meta.DisclosedOn
		discSrc := meta.DisclosureSource
		if disclosedStr == "" {
			disclosedStr = rec.DisclosedOn
			discSrc = rec.Distro
		}
		discDay, ok := parseDay(disclosedStr)
		if !ok {
			continue
		}
		if supStart, ok := parseDay(rel.SupportStart); ok && discDay.Before(supStart) {
			continue
		}

		inCrit, sevSrc, sevVal := false, "", ""
		if cfg.SourceToCanonical[rec.Distro][rec.SourcePackage] != "" {
			inCrit, sevSrc, sevVal = ClassifyCritical(meta, sevByCVE[rec.CVEID], cfg)
		}
		if !meta.InKEV && !inCrit && !meta.InFeatured {
			continue
		}

		if inCrit && meta.EnteredCriticalOn == "" {
			meta.EnteredCriticalOn = censorOn
		}
		if _, exists := cveRowsMap[rec.CVEID]; !exists && (hasMeta || disclosedStr != "") {
			cveRowsMap[rec.CVEID] = store.CVERow{
				CVEID:             rec.CVEID,
				DisclosedOn:       disclosedStr,
				DisclosureSource:  discSrc,
				UpstreamFixedOn:   strPtr(meta.UpstreamFixedOn),
				CNACVSS:           meta.CNACVSS,
				ADPCVSS:           meta.ADPCVSS,
				EnteredCriticalOn: strPtr(meta.EnteredCriticalOn),
				KEVDateAdded:      strPtr(meta.KEVDateAdded),
				WasEmbargoed:      meta.WasEmbargoed,
				DistrosNotifiedOn: strPtr(meta.DistrosNotifiedOn),
				EmbargoDays:       meta.EmbargoDays,
				Description:       strPtr(meta.Description),
				Title:             strPtr(meta.Title),
			}
		}

		if sevSrc == "" {
			if meta.InKEV {
				sevSrc = "kev"
				sevVal = "KEV"
			} else if meta.InFeatured {
				sevSrc = "featured"
				sevVal = "featured"
			}
		}

		status := rec.Status
		if status == "under_investigation" || status == "fix_deferred" {
			status = "open"
		}
		if status == "ignored" || status == "end_of_life" || status == "will_not_fix" {
			status = "wontfix"
		}
		if status == "dne" {
			status = "not_affected"
		}

		var days *int
		event := false
		switch status {
		case "fixed", "point_release":
			if fixDay, ok := parseDay(rec.FixedOn); ok {
				d := diffDays(fixDay, discDay)
				if d < -1 && status == "fixed" {
					status = "pre_disclosure"
				} else if status == "fixed" {
					if d < 0 {
						d = 0
					}
					days = intPtr(d)
					event = true
				} else {
					if d < 0 {
						d = 0
					}
					days = intPtr(d)
				}
			} else {
				status = "open"
				d := diffDays(censorDay, discDay)
				if d < 0 {
					d = 0
				}
				days = intPtr(d)
			}
		case "open", "wontfix":
			d := diffDays(censorDay, discDay)
			if d < 0 {
				d = 0
			}
			days = intPtr(d)
		}

		dateSrc := rec.DateSource
		if dateSrc == "" {
			dateSrc = rel.DateSource
		}

		obs = append(obs, store.ObservationRow{
			SnapshotID:       snapshotID,
			CVEID:            rec.CVEID,
			Distro:           rec.Distro,
			DistroRelease:    rec.DistroRelease,
			SourcePackage:    rec.SourcePackage,
			CanonicalPackage: canonical,
			InKEV:            meta.InKEV,
			InCritical:       inCrit,
			InFeatured:       meta.InFeatured,
			SeveritySource:   strPtr(sevSrc),
			SeverityValue:    strPtr(sevVal),
			Status:           status,
			DisclosedOn:      disclosedStr,
			FixedOn:          strPtr(rec.FixedOn),
			AdvisoryOn:       strPtr(rec.AdvisoryOn),
			FixedVersion:     strPtr(rec.FixedVersion),
			DateSource:       strPtr(dateSrc),
			CensorOn:         censorOn,
			Days:             days,
			Event:            event,
		})
	}

	cveRows := make([]store.CVERow, 0, len(cveRowsMap))
	for _, r := range cveRowsMap {
		cveRows = append(cveRows, r)
	}
	return obs, cveRows
}

// metricWindows are the disclosure lookbacks scored for each snapshot.
var metricWindows = []int{1, 3, 6, 12, 24}

// ComputeMetrics computes release rollups and per-package metrics across
// slices (kev, critical), windows (1, 3, 6, 12, 24), and sensitivities (default,
// exclude_wontfix, include_point_release).
func ComputeMetrics(snapshotID, censorOn string, obs []store.ObservationRow) []store.MetricRow {
	censorDay, _ := parseDay(censorOn)
	slices := []string{"kev", "critical"}
	windows := metricWindows
	sensitivities := []string{"default", "exclude_wontfix", "include_point_release"}

	type groupKey struct {
		distro string
		rel    string
		pkg    string
	}

	var out []store.MetricRow
	for _, sl := range slices {
		for _, win := range windows {
			cutoff := censorDay.AddDate(0, -win, 0)
			groups := make(map[groupKey][]store.ObservationRow)
			for _, o := range obs {
				if sl == "kev" && !o.InKEV {
					continue
				}
				if sl == "critical" && !o.InCritical {
					continue
				}
				if discDay, ok := parseDay(o.DisclosedOn); !ok || discDay.Before(cutoff) {
					continue
				}
				rk := groupKey{o.Distro, o.DistroRelease, "*"}
				groups[rk] = append(groups[rk], o)
				pk := groupKey{o.Distro, o.DistroRelease, o.CanonicalPackage}
				groups[pk] = append(groups[pk], o)
			}
			for gk, rows := range groups {
				for _, sens := range sensitivities {
					// Only compute sensitivity variants for release rollups to keep table compact.
					if sens != "default" && gk.pkg != "*" {
						continue
					}
					out = append(out, computeOneMetric(snapshotID, gk.distro, gk.rel, gk.pkg, sl, win, sens, rows))
				}
			}
		}
	}
	return out
}

func computeOneMetric(snapshotID, distro, rel, pkg, slice string, win int, sens string, rows []store.ObservationRow) store.MetricRow {
	m := store.MetricRow{
		SnapshotID:       snapshotID,
		Distro:           distro,
		DistroRelease:    rel,
		CanonicalPackage: pkg,
		Slice:            slice,
		WindowMonths:     win,
		Sensitivity:      sens,
		P50Status:        "insufficient",
		P90Status:        "insufficient",
		P95Status:        "insufficient",
		P99Status:        "insufficient",
	}
	var samples []survival.Sample
	for _, o := range rows {
		switch o.Status {
		case "not_affected", "not_shipped":
			m.NNotAffected++
		case "pre_disclosure":
			m.NPreDisclosure++
		case "point_release":
			m.NPointRelease++
			if sens == "include_point_release" && o.Days != nil {
				m.NFixed++
				if *o.Days <= 0 {
					m.NDay0Ready++
				}
				if *o.Days <= 1 {
					m.NDay1Ready++
				}
				samples = append(samples, survival.Sample{Days: *o.Days, Event: true})
			}
		case "wontfix":
			m.NWontfix++
			if sens != "exclude_wontfix" && o.Days != nil {
				samples = append(samples, survival.Sample{Days: *o.Days, Event: false})
			}
		case "open":
			m.NOpen++
			if o.Days != nil {
				samples = append(samples, survival.Sample{Days: *o.Days, Event: false})
			}
		case "fixed":
			m.NFixed++
			if o.Days != nil {
				if *o.Days <= 0 {
					m.NDay0Ready++
				}
				if *o.Days <= 1 {
					m.NDay1Ready++
				}
				samples = append(samples, survival.Sample{Days: *o.Days, Event: true})
			}
		}
	}
	res := survival.Estimate(samples)
	m.N = res.N
	m.P50, m.P50Lo, m.P50Hi, m.P50Status = res.P50.Value, res.P50.Low, res.P50.High, res.P50.Status
	m.P90, m.P90Lo, m.P90Hi, m.P90Status = res.P90.Value, res.P90.Low, res.P90.High, res.P90.Status
	m.P95, m.P95Lo, m.P95Hi, m.P95Status = res.P95.Value, res.P95.Low, res.P95.High, res.P95.Status
	m.P99, m.P99Lo, m.P99Hi, m.P99Status = res.P99.Value, res.P99.Low, res.P99.High, res.P99.Status
	return m
}

// ComputePackageCoordination computes Day-0/Day-1 coordinated-disclosure shares
// and median days to first distro per canonical package.
func ComputePackageCoordination(snapshotID, censorOn string, obs []store.ObservationRow, upstreamFixed map[string]string) []store.PackageCoordRow {
	censorDay, _ := parseDay(censorOn)
	var out []store.PackageCoordRow
	for _, sl := range []string{"kev", "critical"} {
		for _, win := range metricWindows {
			cutoff := censorDay.AddDate(0, -win, 0)
			// pkg -> cve -> best (earliest) fixed day per distro
			byPkg := make(map[string]map[string]map[string]*int)
			discByCVE := make(map[string]time.Time)
			for _, o := range obs {
				if sl == "kev" && !o.InKEV {
					continue
				}
				if sl == "critical" && !o.InCritical {
					continue
				}
				if o.Status == "not_affected" || o.Status == "not_shipped" {
					continue
				}
				discDay, ok := parseDay(o.DisclosedOn)
				if !ok || discDay.Before(cutoff) {
					continue
				}
				discByCVE[o.CVEID] = discDay
				if byPkg[o.CanonicalPackage] == nil {
					byPkg[o.CanonicalPackage] = make(map[string]map[string]*int)
				}
				if byPkg[o.CanonicalPackage][o.CVEID] == nil {
					byPkg[o.CanonicalPackage][o.CVEID] = make(map[string]*int)
				}
				if o.Status == "fixed" && o.Days != nil {
					prev := byPkg[o.CanonicalPackage][o.CVEID][o.Distro]
					if prev == nil || *o.Days < *prev {
						v := *o.Days
						byPkg[o.CanonicalPackage][o.CVEID][o.Distro] = &v
					}
				} else if _, exists := byPkg[o.CanonicalPackage][o.CVEID][o.Distro]; !exists {
					byPkg[o.CanonicalPackage][o.CVEID][o.Distro] = nil
				}
			}
			for pkg, cveMap := range byPkg {
				nCVEs := len(cveMap)
				if nCVEs == 0 {
					continue
				}
				halfD0, halfD1 := 0, 0
				var firstDays []float64
				var upToFirst []float64
				for cveID, distroMap := range cveMap {
					exposed := len(distroMap)
					d0, d1 := 0, 0
					best := -1
					for _, dv := range distroMap {
						if dv == nil {
							continue
						}
						if *dv <= 0 {
							d0++
						}
						if *dv <= 1 {
							d1++
						}
						if best < 0 || *dv < best {
							best = *dv
						}
					}
					if d0*2 >= exposed {
						halfD0++
					}
					if d1*2 >= exposed {
						halfD1++
					}
					if best >= 0 {
						firstDays = append(firstDays, float64(best))
						if upStr := upstreamFixed[cveID]; upStr != "" {
							if upDay, ok := parseDay(upStr); ok {
								firstFixDay := discByCVE[cveID].AddDate(0, 0, best)
								upToFirst = append(upToFirst, float64(diffDays(firstFixDay, upDay)))
							}
						}
					}
				}
				row := store.PackageCoordRow{
					SnapshotID:         snapshotID,
					CanonicalPackage:   pkg,
					Slice:              sl,
					WindowMonths:       win,
					NCVEs:              nCVEs,
					PctHalfDistrosDay0: 100.0 * float64(halfD0) / float64(nCVEs),
					PctHalfDistrosDay1: 100.0 * float64(halfD1) / float64(nCVEs),
				}
				if m := medianFloat(firstDays); m != nil {
					row.MedianDaysToFirstDistro = m
				}
				if m := medianFloat(upToFirst); m != nil {
					row.MedianDaysUpstreamToFirstDistro = m
				}
				out = append(out, row)
			}
		}
	}
	return out
}

func medianFloat(vals []float64) *float64 {
	if len(vals) == 0 {
		return nil
	}
	sort.Float64s(vals)
	n := len(vals)
	var m float64
	if n%2 == 1 {
		m = vals[n/2]
	} else {
		m = (vals[n/2-1] + vals[n/2]) / 2.0
	}
	return &m
}
