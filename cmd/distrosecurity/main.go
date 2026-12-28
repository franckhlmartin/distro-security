package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/joho/godotenv"

	"github.com/franckhlmartin/distro-security/internal/collect"
	"github.com/franckhlmartin/distro-security/internal/config"
	"github.com/franckhlmartin/distro-security/internal/join"
	"github.com/franckhlmartin/distro-security/internal/store"
)

var version = "dev"

func main() {
	_ = godotenv.Load(".env")
	if ua := strings.TrimSpace(os.Getenv("DISTRO_SECURITY_USER_AGENT")); ua != "" {
		collect.DefaultUserAgent = ua
	}

	var (
		cfgDir              string
		migDir              string
		mode                string
		cacheDir            string
		snapID              string
		distroFlag          string
		packageFlag         string
		allowNCND           bool
		allowPartialPublish bool
		mergeLatest         bool
		months              int
	)

	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	sub := os.Args[1]
	fs := flag.NewFlagSet(sub, flag.ExitOnError)
	fs.StringVar(&cfgDir, "config", "config", "path to JSON config directory")
	fs.StringVar(&migDir, "migrations", "migrations", "path to SQL migrations directory")
	fs.StringVar(&mode, "mode", envOr("DISTRO_SECURITY_MODE", "dev"), "run mode: dev or prod")
	fs.StringVar(&cacheDir, "cache", envOr("DISTRO_SECURITY_CACHE_DIR", "var/distro-security"), "raw feed cache directory")
	fs.StringVar(&snapID, "snapshot", "", "snapshot ID (for compute/publish)")
	fs.StringVar(&distroFlag, "distro", "", "optional comma-separated distro filter (e.g. debian or debian,ubuntu)")
	fs.StringVar(&packageFlag, "package", "", "optional comma-separated canonical package filter (e.g. openssl or linux,openssl)")
	fs.BoolVar(&allowNCND, "allow-nc-nd", false, "opt in to CC-BY-NC-ND feeds such as Wolfi")
	fs.BoolVar(&allowPartialPublish, "allow-partial-publish", false, "allow run to update publish_log when -distro or -package is set")
	fs.BoolVar(&mergeLatest, "merge", false, "with -distro/-package, carry over unchanged rows from the latest published snapshot and publish")
	fs.IntVar(&months, "months", 12, "months to backfill (for backfill subcommand)")
	_ = fs.Parse(os.Args[2:])

	opts := fetchOpts{
		mode:      mode,
		cacheDir:  cacheDir,
		allowNCND: allowNCND,
		distros:   parseCSVSet(distroFlag),
		packages:  parseCSVSet(packageFlag),
		merge:     mergeLatest,
	}

	ctx := context.Background()
	if sub == "list" {
		cfg, err := config.Load(cfgDir)
		if err != nil {
			log.Fatalf("load config: %v", err)
		}
		printConfigList(cfg)
		return
	}
	dsn := strings.TrimSpace(os.Getenv("DISTRO_SECURITY_DSN_WRITE"))
	db, err := store.Open(dsn)
	if err != nil {
		log.Fatalf("open db: %v", err)
	}
	defer db.Close()

	release, err := db.AcquireLock(ctx, 10)
	if err != nil {
		log.Fatalf("lock: %v", err)
	}
	defer release()

	if err := db.Migrate(ctx, migDir, version); err != nil {
		log.Fatalf("migrate: %v", err)
	}

	if sub == "migrate" {
		log.Printf("migrations applied (schema %d.%d)", store.SchemaMajor, store.SchemaMinor)
		return
	}

	cfg, err := config.Load(cfgDir)
	if err != nil {
		log.Fatalf("load config: %v", err)
	}
	if err := db.SyncConfig(ctx, cfg); err != nil {
		log.Fatalf("sync config: %v", err)
	}

	client := collect.NewClient(cacheDir)

	switch sub {
	case "fetch":
		if strings.EqualFold(mode, "prod") {
			if err := collect.CheckFreeDisk(cacheDir, collect.MinFreeDiskBytes); err != nil {
				log.Fatalf("disk guard: %v", err)
			}
		}
		id, err := runFetch(ctx, db, client, cfg, opts)
		if err != nil {
			log.Fatalf("fetch failed: %v", err)
		}
		log.Printf("fetched snapshot %s", id)

	case "compute":
		if snapID == "" {
			log.Fatal("compute requires -snapshot=<id>")
		}
		if err := runCompute(ctx, db, cfg, snapID); err != nil {
			log.Fatalf("compute failed: %v", err)
		}
		log.Printf("computed metrics for %s", snapID)

	case "publish":
		if snapID == "" {
			log.Fatal("publish requires -snapshot=<id>")
		}
		if err := db.PublishSnapshot(ctx, snapID); err != nil {
			log.Fatalf("publish failed: %v", err)
		}
		log.Printf("published snapshot %s", snapID)

	case "run":
		if strings.EqualFold(mode, "prod") {
			if err := collect.CheckFreeDisk(cacheDir, collect.MinFreeDiskBytes); err != nil {
				log.Fatalf("disk guard: %v", err)
			}
			if !opts.isFiltered() {
				if err := db.CheckRequiredFeedStaleness(ctx, time.Now().UTC(), []string{"kev", "debian"}, 14); err != nil {
					log.Fatalf("stale-feed guard: %v", err)
				}
			}
		}
		id, err := runFetch(ctx, db, client, cfg, opts)
		if err != nil {
			log.Fatalf("run fetch failed: %v", err)
		}
		if err := runCompute(ctx, db, cfg, id); err != nil {
			_ = db.SetSnapshotStatus(ctx, id, "failed")
			log.Fatalf("run compute failed: %v", err)
		}
		if opts.isFiltered() && !allowPartialPublish && !mergeLatest {
			_ = db.SetSnapshotStatus(ctx, id, "ok")
			log.Printf("run complete: stored filtered snapshot %s (skipped publish_log update; pass -merge to update the live snapshot or -allow-partial-publish to publish standalone)", id)
		} else {
			if err := db.PublishSnapshot(ctx, id); err != nil {
				log.Fatalf("run publish failed: %v", err)
			}
			log.Printf("run complete: published %s", id)
		}

	case "prune":
		keepDaily, keepWeeklyMonths := 35, 24
		if strings.EqualFold(mode, "dev") {
			keepDaily, keepWeeklyMonths = 2, 0
		}
		n, err := db.PruneRetention(ctx, time.Now().UTC(), keepDaily, keepWeeklyMonths)
		if err != nil {
			log.Fatalf("prune failed: %v", err)
		}
		log.Printf("pruned %d aged-out observation rows", n)

	case "backfill":
		if err := runBackfill(ctx, db, mode, months); err != nil {
			log.Fatalf("backfill failed: %v", err)
		}
		log.Printf("backfill complete (%d months)", months)

	case "verify":
		if err := runVerify(ctx, db); err != nil {
			log.Fatalf("verify failed: %v", err)
		}
		log.Printf("verification records updated")

	default:
		usage()
		os.Exit(2)
	}
}

type fetchOpts struct {
	mode      string
	cacheDir  string
	allowNCND bool
	distros   map[string]bool
	packages  map[string]bool
	merge     bool
}

func (o fetchOpts) isFiltered() bool {
	return len(o.distros) > 0 || len(o.packages) > 0
}

func parseCSVSet(raw string) map[string]bool {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	out := make(map[string]bool)
	for _, part := range strings.Split(raw, ",") {
		p := strings.ToLower(strings.TrimSpace(part))
		if p != "" {
			out[p] = true
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func runFetch(ctx context.Context, db *store.DB, client *collect.Client, cfg *config.Bundle, opts fetchOpts) (string, error) {
	mode, cacheDir, allowNCND := opts.mode, opts.cacheDir, opts.allowNCND
	now := time.Now().UTC()
	today := now.Format("2006-01-02")
	snapID := now.Format("2006-01-02T150405Z")
	if err := db.CreateSnapshot(ctx, snapID, now, mode, version, false); err != nil {
		return "", err
	}

	releases := cfg.ActiveReleases(mode)
	pkgs := cfg.ActivePackages(mode)

	if len(opts.distros) > 0 {
		for d := range opts.distros {
			if _, ok := cfg.Releases.Distros[d]; !ok {
				_ = db.SetSnapshotStatus(ctx, snapID, "failed")
				return "", fmt.Errorf("unknown distro in -distro filter: %q", d)
			}
		}
		var kept []config.Release
		matchedDistro := make(map[string]bool)
		for _, r := range releases {
			if opts.distros[r.Distro] {
				kept = append(kept, r)
				matchedDistro[r.Distro] = true
			}
		}
		// Fall back per requested distro to all tracked releases if dev_track excluded it.
		for _, r := range cfg.Releases.Releases {
			if opts.distros[r.Distro] && !matchedDistro[r.Distro] && r.Track {
				kept = append(kept, r)
			}
		}
		if len(kept) == 0 {
			_ = db.SetSnapshotStatus(ctx, snapID, "failed")
			return "", fmt.Errorf("no tracked releases match -distro filter in mode=%s", mode)
		}
		releases = kept
	}

	if len(opts.packages) > 0 {
		var kept []config.Package
		for _, p := range cfg.Packages.Packages {
			if opts.packages[strings.ToLower(p.Canonical)] {
				kept = append(kept, p)
			}
		}
		if len(kept) == 0 {
			_ = db.SetSnapshotStatus(ctx, snapID, "failed")
			return "", fmt.Errorf("no configured packages match -package filter")
		}
		pkgs = kept
	}

	wantDistroSet := make(map[string]bool)
	for _, r := range releases {
		wantDistroSet[r.Distro] = true
		// CentOS Stream and Oracle Linux proxy exposure from RHEL.
		if strings.HasPrefix(r.ProxyOf, "rhel:") {
			wantDistroSet["rhel"] = true
		}
	}
	wantDistro := func(d string) bool { return wantDistroSet[d] }

	log.Printf("snapshot %s: mode=%s releases=%d packages=%d filtered=%v", snapID, mode, len(releases), len(pkgs), opts.isFiltered())
	allowByDistro := make(map[string]map[string]bool)
	for _, p := range pkgs {
		for d, src := range p.Sources {
			if allowByDistro[d] == nil {
				allowByDistro[d] = make(map[string]bool)
			}
			allowByDistro[d][src] = true
		}
	}

	log.Printf("kev: fetching CISA KEV catalog")
	kevMap, kevVer, err := collect.FetchKEV(ctx, client, "")
	if err != nil {
		_ = db.SetSnapshotStatus(ctx, snapID, "failed")
		return "", err
	}
	if kevVer != "" {
		_ = db.SetFeedState(ctx, "kev", kevVer)
	}
	log.Printf("kev: loaded %d CVEs (catalog %s)", len(kevMap), kevVer)

	featuredSet := make(map[string]bool, len(cfg.FeaturedByID))
	cves := make(map[string]join.CVEMeta)
	cveProducts := make(map[string][]string)
	isCriticalMeta := func(m join.CVEMeta) bool {
		return m.InFeatured || m.InKEV || (m.CNACVSS != nil && *m.CNACVSS >= 9.0) || (m.ADPCVSS != nil && *m.ADPCVSS >= 9.0)
	}
	for id, k := range kevMap {
		cves[id] = join.CVEMeta{CVEID: id, InKEV: true, KEVDateAdded: k.DateAdded}
	}
	for id, f := range cfg.FeaturedByID {
		featuredSet[id] = true
		m := cves[id]
		m.CVEID = id
		m.InFeatured = true
		if f.UpstreamFixedOn != "" {
			m.UpstreamFixedOn = f.UpstreamFixedOn
		}
		cves[id] = m
	}

	var parsedCVE map[string]collect.CVERecord
	if strings.EqualFold(mode, "prod") {
		years := []string{
			fmt.Sprintf("cves/%d", now.Year()-2),
			fmt.Sprintf("cves/%d", now.Year()-1),
			fmt.Sprintf("cves/%d", now.Year()),
		}
		repoDir := filepath.Join(cacheDir, "cvelistV5")
		log.Printf("cvelistV5: syncing %v", years)
		// Pass empty lastSHA so all checked-out JSON files for the target years
		// are loaded into the in-memory cves map (even when HEAD is unchanged).
		parsed, headSHA, err := collect.SyncCVEListGit(ctx, repoDir, years, "")
		if err != nil {
			_ = db.SetSnapshotStatus(ctx, snapID, "failed")
			return "", fmt.Errorf("cvelistV5: %w", err)
		}
		log.Printf("cvelistV5: loaded %d CVEs (HEAD %.12s)", len(parsed), headSHA)
		_ = db.SetFeedState(ctx, "cvelistV5", headSHA)
		parsedCVE = parsed
		for id, r := range parsed {
			m := cves[id]
			m.CVEID = id
			m.DisclosedOn = r.DisclosedOn
			m.DisclosureSource = "cvelistV5"
			m.Description = r.Description
			m.Title = r.Title
			m.CNACVSS = r.CNACVSS
			m.ADPCVSS = r.ADPCVSS
			if m.UpstreamFixedOn == "" {
				m.UpstreamFixedOn = r.UpstreamFixedOn
			}
			cves[id] = m
			if isCriticalMeta(m) && len(r.Products) > 0 {
				cveProducts[id] = r.Products
			}
		}
		if ow, err := collect.FetchOpenwallStats(ctx, client, ""); err == nil {
			for id, st := range ow {
				m := cves[id]
				m.CVEID = id
				t := true
				m.WasEmbargoed = &t
				m.DistrosNotifiedOn = st.NotifiedOn
				d := st.Days
				m.EmbargoDays = &d
				cves[id] = m
			}
		}
	}

	var records []join.DistroRecord

	// Debian (skip CVEs older than trailing 2 years / support_start, except featured)
	minYear := now.Year() - 2
	if strings.EqualFold(mode, "dev") {
		minYear = now.Year() - 1
	}
	var debRecs []join.DistroRecord
	if wantDistro("debian") {
		var debSHA string
		debRecs, debSHA, err = collect.FetchDebian(ctx, client, db, "", "", releases, allowByDistro["debian"], minYear, featuredSet)
		if err != nil {
			_ = db.SetSnapshotStatus(ctx, snapID, "failed")
			return "", fmt.Errorf("debian: %w", err)
		}
		if !opts.isFiltered() {
			_ = db.SetFeedState(ctx, "debian", debSHA)
		}
		records = append(records, debRecs...)
	}

	// In dev mode, fetch cvelistV5 metadata only for featured CVEs, KEV entries matching
	// the active packages, and high-urgency or recent non-kernel Debian rows (skipping
	// thousands of low/medium Linux kernel CNA CVEs).
	if strings.EqualFold(mode, "dev") {
		metaSet := make(map[string]bool)
		for id := range featuredSet {
			metaSet[id] = true
		}
		for id, k := range kevMap {
			vp := strings.ToLower(k.VendorProject + " " + k.Product)
			for _, p := range pkgs {
				if strings.Contains(vp, strings.ToLower(p.Canonical)) {
					metaSet[id] = true
					break
				}
			}
		}
		for _, r := range debRecs {
			if cves[r.CVEID].InKEV || featuredSet[r.CVEID] || r.Severity == "high" || (r.SourcePackage != "linux" && collect.CVEYear(r.CVEID) >= now.Year()) {
				metaSet[r.CVEID] = true
			}
		}
		metaIDs := make([]string, 0, len(metaSet))
		for id := range metaSet {
			metaIDs = append(metaIDs, id)
		}
		log.Printf("cvelistV5 (dev): fetching metadata for %d candidate CVEs", len(metaIDs))
		var (
			cveMu sync.Mutex
			done  atomic.Int64
			mwg   sync.WaitGroup
			jobs  = make(chan string, len(metaIDs))
		)
		for _, id := range metaIDs {
			if cves[id].DisclosedOn == "" || cves[id].Description == "" || cves[id].Title == "" {
				jobs <- id
			} else {
				done.Add(1)
			}
		}
		close(jobs)
		workers := 4
		if len(metaIDs) < workers {
			workers = len(metaIDs)
		}
		for w := 0; w < workers; w++ {
			mwg.Add(1)
			go func() {
				defer mwg.Done()
				for id := range jobs {
					if r, err := collect.FetchCVEIndividual(ctx, client, "", id); err == nil {
						cveMu.Lock()
						m := cves[id]
						m.CVEID = id
						m.DisclosedOn = r.DisclosedOn
						m.DisclosureSource = "cvelistV5"
						m.Description = r.Description
						m.Title = r.Title
						m.CNACVSS = r.CNACVSS
						m.ADPCVSS = r.ADPCVSS
						if m.UpstreamFixedOn == "" {
							m.UpstreamFixedOn = r.UpstreamFixedOn
						}
						cves[id] = m
						if isCriticalMeta(m) && len(r.Products) > 0 {
							cveProducts[id] = r.Products
						}
						cveMu.Unlock()
					}
					n := int(done.Add(1))
					if n%25 == 0 || n == len(metaIDs) {
						log.Printf("cvelistV5 (dev): progress %d/%d", n, len(metaIDs))
					}
				}
			}()
		}
		mwg.Wait()
	}

	// Restrict per-CVE feeds (Ubuntu UCT, RHEL, SUSE, Azure 4.0) to Critical CVEs
	// (featured, KEV, or CVSS >= 9.0) that also match one of the active tracked
	// packages (via cvelistV5 affected product/package/CPE, KEV vendor/product,
	// Debian tracker rows from this run, or observations in the latest published
	// snapshot). This skips unrelated Windows/WordPress/router CVEs.
	pkgMatcher := buildPackageMatcher(pkgs)
	bulkSeen := make(map[string]bool, len(debRecs))
	for _, r := range debRecs {
		bulkSeen[r.CVEID] = true
	}
	if prevID, _, err := db.LatestPublishedSnapshot(ctx); err == nil {
		if prevObs, err := db.LoadObservations(ctx, prevID); err == nil {
			for _, o := range prevObs {
				bulkSeen[o.CVEID] = true
			}
		}
	}

	candSet := make(map[string]bool)
	totalCritical := 0
	for id, m := range cves {
		if !isCriticalMeta(m) {
			continue
		}
		totalCritical++
		if m.InFeatured || bulkSeen[id] {
			candSet[id] = true
			continue
		}
		matched := false
		for _, prod := range cveProducts[id] {
			if pkgMatcher(prod) {
				matched = true
				break
			}
		}
		if !matched {
			if k, ok := kevMap[id]; ok {
				if pkgMatcher(strings.ToLower(k.VendorProject + " " + k.Product)) {
					matched = true
				}
			}
		}
		if matched {
			candSet[id] = true
		}
	}
	log.Printf("candidates: %d Critical CVEs match tracked packages (of %d total Critical)", len(candSet), totalCritical)
	candIDs := make([]string, 0, len(candSet))
	for id := range candSet {
		candIDs = append(candIDs, id)
	}

	// candForSupportStart filters candidate CVEs to those disclosed on or after
	// (supportStart - 3 months), always keeping featured CVEs. This avoids
	// fetching years of pre-GA CVEs for newly released distros (e.g. Azure 4.0).
	candForSupportStart := func(supportStart string) []string {
		t, err := time.Parse("2006-01-02", supportStart)
		if err != nil {
			return candIDs
		}
		cutoff := t.AddDate(0, -3, 0)
		cutoffStr := cutoff.Format("2006-01-02")
		cutoffYear := cutoff.Year()
		out := make([]string, 0, len(candIDs))
		for _, id := range candIDs {
			m := cves[id]
			if m.InFeatured {
				out = append(out, id)
				continue
			}
			if m.DisclosedOn != "" {
				if m.DisclosedOn >= cutoffStr {
					out = append(out, id)
				}
				continue
			}
			if yr := collect.CVEYear(id); yr == 0 || yr >= cutoffYear {
				out = append(out, id)
			}
		}
		return out
	}

	// Run independent distro collectors concurrently; collect.Client enforces per-host
	// QPS pacing across all goroutines.
	var (
		recMu sync.Mutex
		fwg   sync.WaitGroup
	)
	goFetch := func(fn func() []join.DistroRecord) {
		fwg.Add(1)
		go func() {
			defer fwg.Done()
			if recs := fn(); len(recs) > 0 {
				recMu.Lock()
				records = append(records, recs...)
				recMu.Unlock()
			}
		}()
	}

	if wantDistro("ubuntu") {
		goFetch(func() []join.DistroRecord {
			recs, _ := collect.FetchUbuntu(ctx, client, db, "", "", releases, candIDs, allowByDistro["ubuntu"])
			return recs
		})
	}
	if wantDistro("rhel") && (strings.EqualFold(mode, "prod") || len(opts.distros) > 0) {
		goFetch(func() []join.DistroRecord {
			log.Printf("rhel: fetching Security Data API for %d candidate CVEs", len(candIDs))
			recs, _ := collect.FetchRHEL(ctx, client, "", cfg.Releases.Releases, candIDs, allowByDistro["rhel"])
			return recs
		})
	}
	if wantDistro("centos-stream") {
		goFetch(func() []join.DistroRecord {
			log.Printf("centos-stream: fetching repodata")
			recs, _ := collect.FetchCentOSStream(ctx, client, db, "", releases, allowByDistro["centos-stream"], today)
			return recs
		})
	}
	if wantDistro("suse") {
		goFetch(func() []join.DistroRecord {
			log.Printf("suse: fetching CSAF VEX for %d candidate CVEs", len(candIDs))
			recs, _ := collect.FetchSUSE(ctx, client, "", releases, candIDs, allowByDistro["suse"])
			return recs
		})
	}
	if wantDistro("gentoo") {
		goFetch(func() []join.DistroRecord {
			year := time.Now().UTC().Year()
			years := []int{year - 2, year - 1, year}
			log.Printf("gentoo: fetching GLSA indexes for %v", years)
			recs, err := collect.FetchGentoo(ctx, client, "", "rolling", years, allowByDistro["gentoo"])
			if err != nil {
				log.Printf("gentoo: %v", err)
				return nil
			}
			return recs
		})
	}
	if wantDistro("cos") {
		goFetch(func() []join.DistroRecord {
			log.Printf("cos: fetching release notes and OVAL")
			recs, err := collect.FetchCOS(ctx, client, "", "", releases, allowByDistro["cos"])
			if err != nil {
				log.Printf("cos: %v", err)
				return nil
			}
			return recs
		})
	}
	if wantDistro("arch") {
		goFetch(func() []join.DistroRecord {
			log.Printf("arch: fetching issues, advisories, and package archive dates")
			recs, err := collect.FetchArch(ctx, client, "", "", "", allowByDistro["arch"])
			if err != nil {
				log.Printf("arch: %v", err)
			}
			log.Printf("arch: produced %d records", len(recs))
			return recs
		})
	}
	if wantDistro("oracle") {
		var majors []string
		for _, r := range releases {
			if r.Distro == "oracle" && r.Track {
				majors = append(majors, r.Release)
			}
		}
		goFetch(func() []join.DistroRecord {
			log.Printf("oracle: fetching OVAL errata for releases %v", majors)
			recs, _ := collect.FetchOracle(ctx, client, "", majors, allowByDistro["oracle"])
			return recs
		})
	}
	if wantDistro("almalinux") {
		var majors []string
		for _, r := range releases {
			if r.Distro == "almalinux" && r.Track {
				majors = append(majors, r.Release)
			}
		}
		goFetch(func() []join.DistroRecord {
			recs, _ := collect.FetchAlmaLinux(ctx, client, "", majors, allowByDistro["almalinux"])
			repo, err := collect.FetchAlmaLinuxRepo(ctx, client, "", releases, allowByDistro["almalinux"])
			if err != nil {
				log.Printf("almalinux repo changelog: %v", err)
			}
			return collect.MergeAlmaLinuxFixes(recs, repo)
		})
	}
	if wantDistro("rocky") {
		var majors []string
		for _, r := range releases {
			if r.Distro == "rocky" && r.Track {
				majors = append(majors, r.Release)
			}
		}
		goFetch(func() []join.DistroRecord {
			recs, _ := collect.FetchRockyLinux(ctx, client, "", majors, allowByDistro["rocky"])
			return recs
		})
	}
	if wantDistro("amazon") {
		alURL := strings.TrimSpace(os.Getenv("DISTRO_SECURITY_AL2023_UPDATEINFO_URL"))
		goFetch(func() []join.DistroRecord {
			log.Printf("amazon 2023: fetching ALAS updateinfo.xml.gz")
			recs, err := collect.FetchAmazonAL2023(ctx, client, alURL, allowByDistro["amazon"])
			if err != nil {
				log.Printf("amazon 2023: %v", err)
				return nil
			}
			log.Printf("amazon 2023: produced %d records", len(recs))
			return recs
		})
	}
	if wantDistro("azure") {
		for _, r := range releases {
			if r.Distro != "azure" || !r.Track {
				continue
			}
			rel := r.Release
			switch rel {
			case "3.0":
				goFetch(func() []join.DistroRecord {
					log.Printf("azure 3.0: fetching OVAL XML")
					recs, err := collect.FetchAzureLinux(ctx, client, "", "3.0", allowByDistro["azure"])
					if err != nil {
						log.Printf("azure 3.0: %v", err)
						return nil
					}
					log.Printf("azure 3.0: produced %d records", len(recs))
					return recs
				})
			case "4.0":
				az4Cand := candForSupportStart(r.SupportStart)
				goFetch(func() []join.DistroRecord {
					recs, _ := collect.FetchAzureLinux4VEX(ctx, client, "", az4Cand, allowByDistro["azure"])
					return recs
				})
			}
		}
	}
	if wantDistro("alpine") {
		goFetch(func() []join.DistroRecord {
			var out []join.DistroRecord
			for _, r := range releases {
				if r.Distro == "alpine" && r.Track {
					log.Printf("alpine %s: syncing APKINDEX and secdb", r.Release)
					_, _ = collect.SnapshotAlpineAPKINDEX(ctx, client, db, "", r.Codename, "main", today, allowByDistro["alpine"])
					_, _ = collect.SnapshotAlpineAPKINDEX(ctx, client, db, "", r.Codename, "community", today, allowByDistro["alpine"])
					if apRecs, err := collect.FetchAlpineSecDB(ctx, client, db, "", r.Codename, r.Release, allowByDistro["alpine"]); err == nil {
						log.Printf("alpine %s: produced %d records", r.Release, len(apRecs))
						out = append(out, apRecs...)
					} else {
						log.Printf("alpine %s: %v", r.Release, err)
					}
				}
			}
			return out
		})
	}
	if wantDistro("fedora") {
		goFetch(func() []join.DistroRecord {
			var out []join.DistroRecord
			for _, r := range releases {
				if r.Distro == "fedora" && r.Track {
					log.Printf("fedora %s: fetching Bodhi updates", r.Release)
					if fRecs, err := collect.FetchFedoraBodhi(ctx, client, "", r.Release, 5, allowByDistro["fedora"]); err == nil {
						log.Printf("fedora %s: produced %d records", r.Release, len(fRecs))
						out = append(out, fRecs...)
					} else {
						log.Printf("fedora %s: %v", r.Release, err)
					}
				}
			}
			return out
		})
	}
	if allowNCND && wantDistro("wolfi") {
		goFetch(func() []join.DistroRecord {
			recs, _ := collect.FetchWolfiOSV(ctx, client, "", true, allowByDistro["wolfi"])
			return recs
		})
	}
	fwg.Wait()

	log.Printf("join: building observations from %d raw distro records and %d CVEs", len(records), len(cves))
	obs, cveRows := join.BuildObservations(snapID, today, cfg, releases, cves, records)
	cveRows = fillMissingCVEText(ctx, client, parsedCVE, cveRows)
	log.Printf("join: produced %d observations and %d CVE rows", len(obs), len(cveRows))

	if opts.merge && opts.isFiltered() {
		if prevID, _, err := db.LatestPublishedSnapshot(ctx); err == nil {
			prevObs, err := db.LoadObservations(ctx, prevID)
			if err != nil {
				_ = db.SetSnapshotStatus(ctx, snapID, "failed")
				return "", fmt.Errorf("merge: load previous snapshot %s: %w", prevID, err)
			}
			type obsKey struct{ cve, distro, rel, pkg string }
			newKeys := make(map[obsKey]bool, len(obs))
			for _, o := range obs {
				newKeys[obsKey{o.CVEID, o.Distro, o.DistroRelease, o.SourcePackage}] = true
			}
			var kept int
			for _, o := range prevObs {
				matchDistro := len(opts.distros) == 0 || opts.distros[o.Distro]
				matchPkg := len(opts.packages) == 0 || opts.packages[strings.ToLower(o.CanonicalPackage)]
				if matchDistro && matchPkg {
					continue
				}
				if newKeys[obsKey{o.CVEID, o.Distro, o.DistroRelease, o.SourcePackage}] {
					continue
				}
				cp := o
				cp.SnapshotID = snapID
				obs = append(obs, cp)
				kept++
			}
			log.Printf("merge: carried over %d unchanged observations from %s (total %d)", kept, prevID, len(obs))
		} else {
			log.Printf("merge: no previous published snapshot; starting with collected rows only")
		}
	}

	// Row-drop guard: abort if parsed row count drops > 20% from previous published snapshot (full runs only).
	if !opts.isFiltered() {
		if prevID, _, err := db.LatestPublishedSnapshot(ctx); err == nil {
			if prevCount, err := db.CountObservations(ctx, prevID); err == nil && prevCount >= 20 {
				if len(obs)*100 < prevCount*80 {
					_ = db.SetSnapshotStatus(ctx, snapID, "failed")
					return "", fmt.Errorf("row-drop guard: %d observations vs %d in previous snapshot %s (>20%% drop)", len(obs), prevCount, prevID)
				}
			}
		}
	}

	if err := db.UpsertCVEs(ctx, cveRows); err != nil {
		_ = db.SetSnapshotStatus(ctx, snapID, "failed")
		return "", err
	}
	if err := db.InsertObservations(ctx, obs); err != nil {
		_ = db.SetSnapshotStatus(ctx, snapID, "failed")
		return "", err
	}
	return snapID, nil
}

func fillMissingCVEText(ctx context.Context, client *collect.Client, parsed map[string]collect.CVERecord, rows []store.CVERow) []store.CVERow {
	missing := 0
	for i := range rows {
		needDesc := rows[i].Description == nil || strings.TrimSpace(*rows[i].Description) == ""
		needTitle := rows[i].Title == nil || strings.TrimSpace(*rows[i].Title) == ""
		if !needDesc && !needTitle {
			continue
		}
		var rec collect.CVERecord
		var ok bool
		if rec, ok = parsed[rows[i].CVEID]; !ok && client != nil {
			if fetched, err := collect.FetchCVEIndividual(ctx, client, "", rows[i].CVEID); err == nil {
				rec = fetched
				ok = true
			}
		}
		if ok {
			if needDesc && rec.Description != "" {
				d := rec.Description
				rows[i].Description = &d
				needDesc = false
			}
			if needTitle && rec.Title != "" {
				t := rec.Title
				rows[i].Title = &t
			}
		}
		if needDesc {
			missing++
		}
	}
	if missing > 0 {
		log.Printf("cvelistV5: %d CVE rows still have no CNA description", missing)
	}
	return rows
}

func runCompute(ctx context.Context, db *store.DB, cfg *config.Bundle, snapID string) error {
	obs, err := db.LoadObservations(ctx, snapID)
	if err != nil {
		return err
	}
	censorOn := ""
	for _, o := range obs {
		if o.CensorOn > censorOn {
			censorOn = o.CensorOn
		}
	}
	if censorOn == "" {
		censorOn = time.Now().UTC().Format("2006-01-02")
	}
	metrics := join.ComputeMetrics(snapID, censorOn, obs)
	if err := db.InsertMetrics(ctx, metrics); err != nil {
		return err
	}
	upstream := make(map[string]string)
	for id, f := range cfg.FeaturedByID {
		if f.UpstreamFixedOn != "" {
			upstream[id] = f.UpstreamFixedOn
		}
	}
	coord := join.ComputePackageCoordination(snapID, censorOn, obs, upstream)
	return db.InsertPackageCoordination(ctx, coord)
}

func runBackfill(ctx context.Context, db *store.DB, mode string, months int) error {
	latestID, _, err := db.LatestPublishedSnapshot(ctx)
	if err != nil {
		return fmt.Errorf("need at least one published snapshot to backfill from: %w", err)
	}
	baseObs, err := db.LoadObservations(ctx, latestID)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	for m := months; m >= 1; m-- {
		firstOfMonth := time.Date(now.Year(), now.Month()-time.Month(m)+1, 1, 0, 0, 0, 0, time.UTC)
		monthEnd := firstOfMonth.AddDate(0, 0, -1)
		censorStr := monthEnd.Format("2006-01-02")
		id := monthEnd.Format("2006-01-02") + "T235959Z"
		if err := db.CreateSnapshot(ctx, id, monthEnd, mode, version, true); err != nil {
			continue // already exists
		}
		var synth []store.ObservationRow
		for _, o := range baseObs {
			if o.DisclosedOn > censorStr {
				continue
			}
			cp := o
			cp.SnapshotID = id
			cp.CensorOn = censorStr
			if cp.Status == "fixed" && cp.FixedOn != nil && *cp.FixedOn > censorStr {
				cp.Status = "open"
				cp.FixedOn = nil
				cp.Event = false
				tDisc, _ := time.Parse("2006-01-02", cp.DisclosedOn)
				d := int(monthEnd.Sub(tDisc).Hours() / 24)
				cp.Days = &d
			}
			synth = append(synth, cp)
		}
		metrics := join.ComputeMetrics(id, censorStr, synth)
		if err := db.InsertMetrics(ctx, metrics); err != nil {
			_ = db.SetSnapshotStatus(ctx, id, "failed")
			return err
		}
		_ = db.SetSnapshotStatus(ctx, id, "ok")
	}
	return nil
}

func runVerify(ctx context.Context, db *store.DB) error {
	// Record initial verification gate statuses for conditional distros.
	checks := map[string]struct {
		passed  bool
		summary string
	}{
		"almalinux": {false, "Uses RHEL exposure proxy with AlmaLinux OVAL errata (ALSA); pending spot-check verification."},
		"rocky":     {false, "Uses RHEL exposure proxy with Rocky Linux OVAL errata (RLSA); pending spot-check verification."},
		"oracle":    {false, "Uses RHEL exposure proxy with Oracle Linux OVAL errata (ELSA); pending spot-check verification."},
		"amazon":    {false, "AL2023 publishes fixed advisories (ALAS) only; no machine-readable open-CVE feed verified yet."},
		"azure":     {false, "Azure Linux 3.0 uses OVAL and 4.0 uses MSRC CSAF VEX; pending open-CVE and date spot check."},
		"alpine":    {false, "Prospective APKINDEX snapshots collecting; requires 12 months of history before scoring."},
		"fedora":    {false, "Pending >= 90% Bodhi + Bugzilla coverage check."},
		"wolfi":     {false, "Excluded by default due to CC-BY-NC-ND-4.0 license terms."},
		"gentoo":    {false, "GLSA lists published fixes only; still-open CVEs are not in the feed."},
		"cos":       {false, "COS release notes list published fixes only; still-open CVEs are not in the feed."},
	}
	for d, c := range checks {
		if err := db.RecordVerification(ctx, d, c.passed, c.summary); err != nil {
			return err
		}
	}
	return nil
}

func envOr(k, def string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return def
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: distrosecurity <run|fetch|compute|publish|migrate|prune|backfill|verify|list> [flags]")
}

func printConfigList(cfg *config.Bundle) {
	fmt.Println("Distros (releases):")
	byDistro := make(map[string][]string)
	for _, r := range cfg.Releases.Releases {
		tag := r.Release
		if !r.Track {
			tag += " [off]"
		} else if !r.Leaderboard {
			tag += " [unscored]"
		}
		byDistro[r.Distro] = append(byDistro[r.Distro], tag)
	}
	distros := make([]string, 0, len(cfg.Releases.Distros))
	for d := range cfg.Releases.Distros {
		distros = append(distros, d)
	}
	// simple insertion sort to avoid extra import if needed
	for i := 1; i < len(distros); i++ {
		for j := i; j > 0 && distros[j] < distros[j-1]; j-- {
			distros[j], distros[j-1] = distros[j-1], distros[j]
		}
	}
	for _, d := range distros {
		fmt.Printf("  %-14s %s\n", d, strings.Join(byDistro[d], ", "))
	}

	fmt.Printf("\nPackages (%d canonical):\n", len(cfg.Packages.Packages))
	for _, p := range cfg.Packages.Packages {
		dev := ""
		if p.DevTrack {
			dev = " [dev]"
		}
		fmt.Printf("  %-14s (%s)%s\n", p.Canonical, p.Category, dev)
	}
}

var upstreamPkgAliases = map[string][]string{
	"linux":      {"linux kernel", "kernel"},
	"httpd":      {"apache http server", "http server", "apache2"},
	"python3":    {"python", "cpython"},
	"nodejs":     {"node.js", "nodejs"},
	"golang":     {"go", "go standard library"},
	"glibc":      {"gnu c library", "glibc"},
	"openjdk":    {"openjdk", "jdk"},
	"postgresql": {"postgresql", "postgres"},
	"chromium":   {"chromium", "chrome"},
	"firefox":    {"firefox"},
	"xz":         {"xz", "xz utils", "liblzma"},
	"gnupg":      {"gnupg", "gpg"},
	"bind":       {"bind", "bind 9"},
	"polkit":     {"polkit", "policykit"},
	"docker":     {"docker", "moby"},
	"dbus":       {"dbus", "d-bus"},
	"cups":       {"cups", "cups-filters", "cups-browsed"},
	"sqlite":     {"sqlite", "sqlite3"},
}

func buildPackageMatcher(pkgs []config.Package) func(string) bool {
	seen := make(map[string]bool)
	var longTerms []string
	shortTerms := make(map[string]bool)
	add := func(t string) {
		t = strings.ToLower(strings.TrimSpace(t))
		if len(t) < 2 || seen[t] {
			return
		}
		seen[t] = true
		if len(t) <= 3 {
			shortTerms[t] = true
		} else {
			longTerms = append(longTerms, t)
		}
	}
	for _, p := range pkgs {
		c := strings.ToLower(p.Canonical)
		add(c)
		for _, src := range p.Sources {
			add(src)
		}
		for _, alias := range upstreamPkgAliases[c] {
			add(alias)
		}
	}
	isSep := func(r rune) bool {
		return !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9'))
	}
	return func(s string) bool {
		for _, t := range longTerms {
			if strings.Contains(s, t) {
				return true
			}
		}
		if len(shortTerms) > 0 {
			for _, tok := range strings.FieldsFunc(s, isSep) {
				if shortTerms[tok] {
					return true
				}
			}
		}
		return false
	}
}
