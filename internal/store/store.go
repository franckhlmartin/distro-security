package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	_ "github.com/go-sql-driver/mysql"

	"github.com/franckhlmartin/distro-security/internal/config"
)

const (
	SchemaMajor = 1
	SchemaMinor = 2
	lockName    = "distrosecurity_collector_lock"
)

type DB struct {
	sql *sql.DB
}

func Open(dsn string) (*DB, error) {
	if strings.TrimSpace(dsn) == "" {
		return nil, fmt.Errorf("DISTRO_SECURITY_DSN_WRITE is required")
	}
	if !strings.Contains(dsn, "parseTime=") {
		sep := "?"
		if strings.Contains(dsn, "?") {
			sep = "&"
		}
		dsn += sep + "parseTime=true&loc=UTC"
	}
	conn, err := sql.Open("mysql", dsn)
	if err != nil {
		return nil, err
	}
	conn.SetMaxOpenConns(4)
	conn.SetMaxIdleConns(2)
	conn.SetConnMaxLifetime(5 * time.Minute)
	if err := conn.Ping(); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return &DB{sql: conn}, nil
}

func (d *DB) Close() error {
	if d == nil || d.sql == nil {
		return nil
	}
	return d.sql.Close()
}

// AcquireLock obtains a MariaDB advisory lock so concurrent runs never overlap.
func (d *DB) AcquireLock(ctx context.Context, timeoutSec int) (func(), error) {
	conn, err := d.sql.Conn(ctx)
	if err != nil {
		return nil, err
	}
	var got sql.NullInt64
	if err := conn.QueryRowContext(ctx, `SELECT GET_LOCK(?, ?)`, lockName, timeoutSec).Scan(&got); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("acquire lock: %w", err)
	}
	if !got.Valid || got.Int64 != 1 {
		_ = conn.Close()
		return nil, fmt.Errorf("another collector run holds lock %q", lockName)
	}
	release := func() {
		_, _ = conn.ExecContext(context.Background(), `SELECT RELEASE_LOCK(?)`, lockName)
		_ = conn.Close()
	}
	return release, nil
}

// Migrate applies pending *.sql migrations from dir and updates schema_meta.
// Refuses to run if the database schema_major is newer than this binary.
func (d *DB) Migrate(ctx context.Context, dir, collectorVersion string) error {
	if _, err := d.sql.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (
		version INT PRIMARY KEY,
		applied_at DATETIME(6) NOT NULL
	) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`); err != nil {
		return fmt.Errorf("ensure schema_migrations: %w", err)
	}

	// If schema_meta exists, refuse downgrade across major versions.
	var dbMajor, dbMinor int
	err := d.sql.QueryRowContext(ctx, `SELECT schema_major, schema_minor FROM schema_meta WHERE id = 1`).Scan(&dbMajor, &dbMinor)
	if err == nil && dbMajor > SchemaMajor {
		return fmt.Errorf("database schema %d.%d is newer than collector binary %d.%d", dbMajor, dbMinor, SchemaMajor, SchemaMinor)
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("read migrations dir %s: %w", dir, err)
	}
	type mig struct {
		ver  int
		path string
	}
	var migs []mig
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".sql") {
			continue
		}
		prefix, _, ok := strings.Cut(e.Name(), "_")
		if !ok {
			continue
		}
		v, err := strconv.Atoi(prefix)
		if err != nil {
			continue
		}
		migs = append(migs, mig{ver: v, path: filepath.Join(dir, e.Name())})
	}
	sort.Slice(migs, func(i, j int) bool { return migs[i].ver < migs[j].ver })

	for _, m := range migs {
		var exists int
		err := d.sql.QueryRowContext(ctx, `SELECT 1 FROM schema_migrations WHERE version = ?`, m.ver).Scan(&exists)
		if err == nil {
			continue
		}
		raw, err := os.ReadFile(m.path)
		if err != nil {
			return err
		}
		for _, stmt := range splitSQL(string(raw)) {
			if _, err := d.sql.ExecContext(ctx, stmt); err != nil {
				return fmt.Errorf("migration %d: %w", m.ver, err)
			}
		}
		if _, err := d.sql.ExecContext(ctx, `INSERT INTO schema_migrations (version, applied_at) VALUES (?, UTC_TIMESTAMP(6))`, m.ver); err != nil {
			return fmt.Errorf("record migration %d: %w", m.ver, err)
		}
	}

	if strings.TrimSpace(collectorVersion) == "" {
		collectorVersion = "dev"
	}
	_, err = d.sql.ExecContext(ctx, `INSERT INTO schema_meta (id, schema_major, schema_minor, collector_version, updated_at)
		VALUES (1, ?, ?, ?, UTC_TIMESTAMP(6))
		ON DUPLICATE KEY UPDATE
			schema_major = GREATEST(schema_major, VALUES(schema_major)),
			schema_minor = IF(VALUES(schema_major) > schema_major, VALUES(schema_minor), GREATEST(schema_minor, VALUES(schema_minor))),
			collector_version = VALUES(collector_version),
			updated_at = UTC_TIMESTAMP(6)`, SchemaMajor, SchemaMinor, collectorVersion)
	return err
}

func splitSQL(raw string) []string {
	var out []string
	var cur strings.Builder
	for _, line := range strings.Split(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "--") || trimmed == "" {
			continue
		}
		cur.WriteString(line)
		cur.WriteByte('\n')
		if strings.HasSuffix(trimmed, ";") {
			s := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(cur.String()), ";"))
			if s != "" {
				out = append(out, s)
			}
			cur.Reset()
		}
	}
	if rest := strings.TrimSpace(cur.String()); rest != "" {
		out = append(out, rest)
	}
	return out
}

func (d *DB) SyncConfig(ctx context.Context, b *config.Bundle) error {
	for distro, emb := range b.Embargo.Distros {
		listsJSON, _ := json.Marshal(emb.Lists)
		inLD := 0
		if emb.InLinuxDistros {
			inLD = 1
		}
		if _, err := d.sql.ExecContext(ctx, `INSERT INTO distros (distro, in_linux_distros, embargo_lists_json, membership_verified_on, membership_source_url)
			VALUES (?, ?, ?, NULLIF(?, ''), NULLIF(?, ''))
			ON DUPLICATE KEY UPDATE
				in_linux_distros = VALUES(in_linux_distros),
				embargo_lists_json = VALUES(embargo_lists_json),
				membership_verified_on = VALUES(membership_verified_on),
				membership_source_url = VALUES(membership_source_url)`,
			distro, inLD, string(listsJSON), b.Embargo.VerifiedOn, b.Embargo.SourceURL); err != nil {
			return err
		}
	}
	for _, f := range b.Featured.Featured {
		if err := config.ValidateHTTPSURL(f.Website); err != nil {
			return err
		}
	}
	if _, err := d.sql.ExecContext(ctx, `DELETE FROM featured_cves`); err != nil {
		return err
	}
	for _, f := range b.Featured.Featured {
		tagsJSON, _ := json.Marshal(f.Tags)
		if _, err := d.sql.ExecContext(ctx, `INSERT INTO featured_cves (cve_id, name, website, summary, upstream_fixed_on, tags_json, added_on)
			VALUES (?, ?, NULLIF(?, ''), ?, NULLIF(?, ''), ?, ?)
			ON DUPLICATE KEY UPDATE
				name = VALUES(name),
				website = VALUES(website),
				summary = VALUES(summary),
				upstream_fixed_on = VALUES(upstream_fixed_on),
				tags_json = VALUES(tags_json),
				added_on = VALUES(added_on)`,
			f.CVEID, f.Name, f.Website, f.Summary, f.UpstreamFixedOn, string(tagsJSON), f.AddedOn); err != nil {
			return err
		}
	}
	return nil
}

func (d *DB) CreateSnapshot(ctx context.Context, id string, takenAt time.Time, mode, gitSHA string, isBackfill bool) error {
	bf := 0
	if isBackfill {
		bf = 1
	}
	_, err := d.sql.ExecContext(ctx, `INSERT INTO snapshots (id, taken_at, mode, git_sha, status, is_backfill)
		VALUES (?, ?, ?, ?, 'running', ?)`, id, takenAt.UTC(), mode, gitSHA, bf)
	return err
}

func (d *DB) SetSnapshotStatus(ctx context.Context, id, status string) error {
	_, err := d.sql.ExecContext(ctx, `UPDATE snapshots SET status = ? WHERE id = ?`, status, id)
	return err
}

func (d *DB) PublishSnapshot(ctx context.Context, snapshotID string) error {
	tx, err := d.sql.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `UPDATE snapshots SET status = 'ok' WHERE id = ?`, snapshotID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO publish_log (snapshot_id, published_at) VALUES (?, UTC_TIMESTAMP(6))`, snapshotID); err != nil {
		return err
	}
	return tx.Commit()
}

func (d *DB) LatestPublishedSnapshot(ctx context.Context) (string, time.Time, error) {
	var id string
	var at time.Time
	err := d.sql.QueryRowContext(ctx, `SELECT snapshot_id, published_at FROM publish_log ORDER BY id DESC LIMIT 1`).Scan(&id, &at)
	return id, at, err
}

func (d *DB) GetFeedState(ctx context.Context, source string) (string, time.Time, error) {
	var cur string
	var at time.Time
	err := d.sql.QueryRowContext(ctx, `SELECT last_cursor, updated_at FROM feed_state WHERE source = ?`, source).Scan(&cur, &at)
	return cur, at, err
}

func (d *DB) SetFeedState(ctx context.Context, source, cursor string) error {
	_, err := d.sql.ExecContext(ctx, `INSERT INTO feed_state (source, last_cursor, updated_at)
		VALUES (?, ?, UTC_TIMESTAMP(6))
		ON DUPLICATE KEY UPDATE
			updated_at = IF(last_cursor <> VALUES(last_cursor), UTC_TIMESTAMP(6), updated_at),
			last_cursor = VALUES(last_cursor)`, source, cursor)
	return err
}

func (d *DB) GetVersionDate(ctx context.Context, distro, pkg, version, archive string) (string, string, bool) {
	var dt time.Time
	var src string
	err := d.sql.QueryRowContext(ctx, `SELECT first_seen_on, source FROM version_dates
		WHERE distro = ? AND source_package = ? AND version = ? AND archive = ?`,
		distro, pkg, version, archive).Scan(&dt, &src)
	if err != nil {
		return "", "", false
	}
	return dt.UTC().Format("2006-01-02"), src, true
}

func (d *DB) PutVersionDate(ctx context.Context, distro, pkg, version, archive, firstSeenOn, source string) error {
	_, err := d.sql.ExecContext(ctx, `INSERT IGNORE INTO version_dates (distro, source_package, version, archive, first_seen_on, source)
		VALUES (?, ?, ?, ?, ?, ?)`, distro, pkg, version, archive, firstSeenOn, source)
	return err
}

type CVERow struct {
	CVEID             string
	DisclosedOn       string
	DisclosureSource  string
	UpstreamFixedOn   *string
	CNACVSS           *float64
	ADPCVSS           *float64
	EnteredCriticalOn *string
	KEVDateAdded      *string
	WasEmbargoed      *bool
	DistrosNotifiedOn *string
	EmbargoDays       *int
	Description       *string
	Title             *string
}

func (d *DB) UpsertCVEs(ctx context.Context, rows []CVERow) error {
	const batch = 250
	for i := 0; i < len(rows); i += batch {
		end := i + batch
		if end > len(rows) {
			end = len(rows)
		}
		chunk := rows[i:end]
		var sb strings.Builder
		sb.WriteString(`INSERT INTO cves (cve_id, disclosed_on, disclosure_source, upstream_fixed_on, cna_cvss_score, adp_cvss_score, entered_critical_on, kev_date_added, was_embargoed, distros_notified_on, embargo_days, description, title) VALUES `)
		args := make([]any, 0, len(chunk)*13)
		for j, r := range chunk {
			if j > 0 {
				sb.WriteByte(',')
			}
			sb.WriteString(`(?,?,?,?,?,?,?,?,?,?,?,?,?)`)
			args = append(args, r.CVEID, r.DisclosedOn, r.DisclosureSource, r.UpstreamFixedOn, r.CNACVSS, r.ADPCVSS, r.EnteredCriticalOn, r.KEVDateAdded, r.WasEmbargoed, r.DistrosNotifiedOn, r.EmbargoDays, r.Description, r.Title)
		}
		sb.WriteString(` ON DUPLICATE KEY UPDATE
			disclosed_on = VALUES(disclosed_on),
			disclosure_source = VALUES(disclosure_source),
			upstream_fixed_on = COALESCE(VALUES(upstream_fixed_on), upstream_fixed_on),
			cna_cvss_score = COALESCE(VALUES(cna_cvss_score), cna_cvss_score),
			adp_cvss_score = COALESCE(VALUES(adp_cvss_score), adp_cvss_score),
			entered_critical_on = COALESCE(entered_critical_on, VALUES(entered_critical_on)),
			kev_date_added = COALESCE(kev_date_added, VALUES(kev_date_added)),
			was_embargoed = COALESCE(VALUES(was_embargoed), was_embargoed),
			distros_notified_on = COALESCE(VALUES(distros_notified_on), distros_notified_on),
			embargo_days = COALESCE(VALUES(embargo_days), embargo_days),
			description = COALESCE(VALUES(description), description),
			title = COALESCE(VALUES(title), title)`)
		if _, err := d.sql.ExecContext(ctx, sb.String(), args...); err != nil {
			return err
		}
	}
	return nil
}

type ObservationRow struct {
	SnapshotID       string
	CVEID            string
	Distro           string
	DistroRelease    string
	SourcePackage    string
	CanonicalPackage string
	InKEV            bool
	InCritical       bool
	InFeatured       bool
	SeveritySource   *string
	SeverityValue    *string
	Status           string
	DisclosedOn      string
	FixedOn          *string
	AdvisoryOn       *string
	FixedVersion     *string
	DateSource       *string
	CensorOn         string
	Days             *int
	Event            bool
}

func (d *DB) InsertObservations(ctx context.Context, rows []ObservationRow) error {
	const batch = 250
	for i := 0; i < len(rows); i += batch {
		end := i + batch
		if end > len(rows) {
			end = len(rows)
		}
		chunk := rows[i:end]
		var sb strings.Builder
		sb.WriteString(`REPLACE INTO observations (snapshot_id, cve_id, distro, distro_release, source_package, canonical_package, in_kev, in_critical, in_featured, severity_source, severity_value, status, disclosed_on, fixed_on, advisory_on, fixed_version, date_source, censor_on, days, event) VALUES `)
		args := make([]any, 0, len(chunk)*20)
		for j, r := range chunk {
			if j > 0 {
				sb.WriteByte(',')
			}
			sb.WriteString(`(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`)
			args = append(args, r.SnapshotID, r.CVEID, r.Distro, r.DistroRelease, r.SourcePackage, r.CanonicalPackage,
				boolInt(r.InKEV), boolInt(r.InCritical), boolInt(r.InFeatured),
				r.SeveritySource, r.SeverityValue, r.Status, r.DisclosedOn, r.FixedOn, r.AdvisoryOn, r.FixedVersion, r.DateSource, r.CensorOn, r.Days, boolInt(r.Event))
		}
		if _, err := d.sql.ExecContext(ctx, sb.String(), args...); err != nil {
			return err
		}
	}
	return nil
}

func (d *DB) CountObservations(ctx context.Context, snapshotID string) (int, error) {
	var n int
	err := d.sql.QueryRowContext(ctx, `SELECT COUNT(*) FROM observations WHERE snapshot_id = ?`, snapshotID).Scan(&n)
	return n, err
}

func (d *DB) LoadObservations(ctx context.Context, snapshotID string) ([]ObservationRow, error) {
	rows, err := d.sql.QueryContext(ctx, `SELECT snapshot_id, cve_id, distro, distro_release, source_package, canonical_package,
		in_kev, in_critical, in_featured, severity_source, severity_value, status,
		disclosed_on, fixed_on, advisory_on, fixed_version, date_source, censor_on, days, event
		FROM observations WHERE snapshot_id = ?`, snapshotID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ObservationRow
	for rows.Next() {
		var r ObservationRow
		var inK, inC, inF, ev int
		var disc, cens time.Time
		var fix, adv sql.NullTime
		var sevSrc, sevVal, fixVer, dateSrc sql.NullString
		var days sql.NullInt64
		if err := rows.Scan(&r.SnapshotID, &r.CVEID, &r.Distro, &r.DistroRelease, &r.SourcePackage, &r.CanonicalPackage,
			&inK, &inC, &inF, &sevSrc, &sevVal, &r.Status, &disc, &fix, &adv, &fixVer, &dateSrc, &cens, &days, &ev); err != nil {
			return nil, err
		}
		r.InKEV = inK == 1
		r.InCritical = inC == 1
		r.InFeatured = inF == 1
		r.Event = ev == 1
		r.DisclosedOn = disc.UTC().Format("2006-01-02")
		r.CensorOn = cens.UTC().Format("2006-01-02")
		if fix.Valid {
			s := fix.Time.UTC().Format("2006-01-02")
			r.FixedOn = &s
		}
		if adv.Valid {
			s := adv.Time.UTC().Format("2006-01-02")
			r.AdvisoryOn = &s
		}
		if sevSrc.Valid {
			s := sevSrc.String
			r.SeveritySource = &s
		}
		if sevVal.Valid {
			s := sevVal.String
			r.SeverityValue = &s
		}
		if fixVer.Valid {
			s := fixVer.String
			r.FixedVersion = &s
		}
		if dateSrc.Valid {
			s := dateSrc.String
			r.DateSource = &s
		}
		if days.Valid {
			v := int(days.Int64)
			r.Days = &v
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

type MetricRow struct {
	SnapshotID        string
	Distro            string
	DistroRelease     string
	CanonicalPackage  string
	Slice             string
	WindowMonths      int
	Sensitivity       string
	N                 int
	NFixed            int
	NOpen             int
	NWontfix          int
	NNotAffected      int
	NPreDisclosure    int
	NPointRelease     int
	NDay0Ready        int
	NDay1Ready        int
	P50, P50Lo, P50Hi *int
	P50Status         string
	P90, P90Lo, P90Hi *int
	P90Status         string
	P95, P95Lo, P95Hi *int
	P95Status         string
	P99, P99Lo, P99Hi *int
	P99Status         string
}

func (d *DB) InsertMetrics(ctx context.Context, rows []MetricRow) error {
	const batch = 200
	for i := 0; i < len(rows); i += batch {
		end := i + batch
		if end > len(rows) {
			end = len(rows)
		}
		chunk := rows[i:end]
		var sb strings.Builder
		sb.WriteString(`REPLACE INTO metrics (snapshot_id, distro, distro_release, canonical_package, slice, window_months, sensitivity,
			n, n_fixed, n_open, n_wontfix, n_not_affected, n_pre_disclosure, n_point_release, n_day0_ready, n_day1_ready,
			p50, p50_lo, p50_hi, p50_status, p90, p90_lo, p90_hi, p90_status,
			p95, p95_lo, p95_hi, p95_status, p99, p99_lo, p99_hi, p99_status) VALUES `)
		args := make([]any, 0, len(chunk)*32)
		for j, r := range chunk {
			if j > 0 {
				sb.WriteByte(',')
			}
			sb.WriteString(`(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`)
			args = append(args, r.SnapshotID, r.Distro, r.DistroRelease, r.CanonicalPackage, r.Slice, r.WindowMonths, r.Sensitivity,
				r.N, r.NFixed, r.NOpen, r.NWontfix, r.NNotAffected, r.NPreDisclosure, r.NPointRelease, r.NDay0Ready, r.NDay1Ready,
				r.P50, r.P50Lo, r.P50Hi, r.P50Status, r.P90, r.P90Lo, r.P90Hi, r.P90Status,
				r.P95, r.P95Lo, r.P95Hi, r.P95Status, r.P99, r.P99Lo, r.P99Hi, r.P99Status)
		}
		if _, err := d.sql.ExecContext(ctx, sb.String(), args...); err != nil {
			return err
		}
	}
	return nil
}

type PackageCoordRow struct {
	SnapshotID                      string
	CanonicalPackage                string
	Slice                           string
	WindowMonths                    int
	NCVEs                           int
	PctHalfDistrosDay0              float64
	PctHalfDistrosDay1              float64
	MedianDaysToFirstDistro         *float64
	MedianDaysUpstreamToFirstDistro *float64
}

func (d *DB) InsertPackageCoordination(ctx context.Context, rows []PackageCoordRow) error {
	for _, r := range rows {
		if _, err := d.sql.ExecContext(ctx, `REPLACE INTO package_coordination (
			snapshot_id, canonical_package, slice, window_months, n_cves,
			pct_half_distros_day0, pct_half_distros_day1, median_days_to_first_distro, median_days_upstream_to_first_distro)
			VALUES (?,?,?,?,?,?,?,?,?)`,
			r.SnapshotID, r.CanonicalPackage, r.Slice, r.WindowMonths, r.NCVEs,
			r.PctHalfDistrosDay0, r.PctHalfDistrosDay1, r.MedianDaysToFirstDistro, r.MedianDaysUpstreamToFirstDistro); err != nil {
			return err
		}
	}
	return nil
}

func (d *DB) RecordVerification(ctx context.Context, distro string, passed bool, summary string) error {
	_, err := d.sql.ExecContext(ctx, `REPLACE INTO distro_verification (distro, passed, checked_at, summary)
		VALUES (?, ?, UTC_TIMESTAMP(6), ?)`, distro, boolInt(passed), summary)
	return err
}

// PruneRetention deletes raw observations older than keepDaily days (except
// one weekly snapshot per ISO week for keepWeeklyMonths months). Monthly
// snapshot stub rows and all metrics/package_coordination rows are kept forever.
func (d *DB) PruneRetention(ctx context.Context, now time.Time, keepDaily, keepWeeklyMonths int) (int64, error) {
	rows, err := d.sql.QueryContext(ctx, `SELECT id, taken_at FROM snapshots WHERE status = 'ok' ORDER BY taken_at DESC`)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	type snap struct {
		id string
		at time.Time
	}
	var all []snap
	for rows.Next() {
		var s snap
		if err := rows.Scan(&s.id, &s.at); err != nil {
			return 0, err
		}
		all = append(all, s)
	}
	if err := rows.Err(); err != nil {
		return 0, err
	}

	dailyCutoff := now.UTC().AddDate(0, 0, -keepDaily)
	weeklyCutoff := now.UTC().AddDate(0, -keepWeeklyMonths, 0)
	keptWeek := make(map[string]bool)
	var totalDeleted int64

	for i, s := range all {
		if i < 2 || !s.at.Before(dailyCutoff) {
			continue
		}
		if !s.at.Before(weeklyCutoff) {
			y, w := s.at.UTC().ISOWeek()
			wk := fmt.Sprintf("%04d-W%02d", y, w)
			if !keptWeek[wk] {
				keptWeek[wk] = true
				continue
			}
		}
		res, err := d.sql.ExecContext(ctx, `DELETE FROM observations WHERE snapshot_id = ?`, s.id)
		if err != nil {
			return totalDeleted, err
		}
		if n, err := res.RowsAffected(); err == nil {
			totalDeleted += n
		}
	}
	return totalDeleted, nil
}

// CheckRequiredFeedStaleness returns an error if any required feed's cursor
// has not changed in more than maxAgeDays.
func (d *DB) CheckRequiredFeedStaleness(ctx context.Context, now time.Time, sources []string, maxAgeDays int) error {
	cutoff := now.UTC().AddDate(0, 0, -maxAgeDays)
	for _, src := range sources {
		_, at, err := d.GetFeedState(ctx, src)
		if err != nil {
			continue
		}
		if at.Before(cutoff) {
			return fmt.Errorf("required feed %q unchanged since %s (>%d days)", src, at.UTC().Format("2006-01-02"), maxAgeDays)
		}
	}
	return nil
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
