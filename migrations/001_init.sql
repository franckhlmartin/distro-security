-- Initial schema for distrosecurity (schema contract 1.0).
-- Owned and applied exclusively by cmd/distrosecurity.

CREATE TABLE IF NOT EXISTS schema_migrations (
  version    INT PRIMARY KEY,
  applied_at DATETIME(6) NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS schema_meta (
  id                TINYINT PRIMARY KEY,
  schema_major      INT NOT NULL,
  schema_minor      INT NOT NULL,
  collector_version VARCHAR(64) NOT NULL,
  updated_at        DATETIME(6) NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS snapshots (
  id          VARCHAR(32) PRIMARY KEY,
  taken_at    DATETIME(6) NOT NULL,
  mode        ENUM('dev','prod') NOT NULL,
  git_sha     VARCHAR(40) NOT NULL,
  status      ENUM('running','ok','failed') NOT NULL,
  is_backfill TINYINT(1) NOT NULL DEFAULT 0
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS distros (
  distro                 VARCHAR(32) PRIMARY KEY,
  in_linux_distros       TINYINT(1) NOT NULL DEFAULT 0,
  embargo_lists_json     TEXT NOT NULL,
  membership_verified_on DATE NULL,
  membership_source_url  VARCHAR(512) NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS featured_cves (
  cve_id            VARCHAR(32) PRIMARY KEY,
  name              VARCHAR(128) NOT NULL,
  website           VARCHAR(512) NULL,
  summary           TEXT NOT NULL,
  upstream_fixed_on DATE NULL,
  tags_json         TEXT NOT NULL,
  added_on          DATE NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS feed_blobs (
  sha256     CHAR(64) PRIMARY KEY,
  source     VARCHAR(64) NOT NULL,
  fetched_at DATETIME(6) NOT NULL,
  byte_len   BIGINT NOT NULL,
  path       VARCHAR(512) NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS feed_state (
  source      VARCHAR(64) PRIMARY KEY,
  last_cursor VARCHAR(256) NOT NULL,
  updated_at  DATETIME(6) NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS cves (
  cve_id              VARCHAR(32) PRIMARY KEY,
  disclosed_on        DATE NOT NULL,
  disclosure_source   VARCHAR(32) NOT NULL,
  upstream_fixed_on   DATE NULL,
  cna_cvss_score      DECIMAL(3,1) NULL,
  adp_cvss_score      DECIMAL(3,1) NULL,
  entered_critical_on DATE NULL,
  kev_date_added      DATE NULL,
  was_embargoed       TINYINT(1) NULL,
  distros_notified_on DATE NULL,
  embargo_days        INT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS version_dates (
  distro         VARCHAR(32) NOT NULL,
  source_package VARCHAR(128) NOT NULL,
  version        VARCHAR(128) NOT NULL,
  archive        VARCHAR(64) NOT NULL,
  first_seen_on  DATE NOT NULL,
  source         VARCHAR(32) NOT NULL,
  PRIMARY KEY (distro, source_package, version, archive)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS observations (
  snapshot_id       VARCHAR(32) NOT NULL,
  cve_id            VARCHAR(32) NOT NULL,
  distro            VARCHAR(32) NOT NULL,
  distro_release    VARCHAR(32) NOT NULL,
  source_package    VARCHAR(128) NOT NULL,
  canonical_package VARCHAR(128) NOT NULL,
  in_kev            TINYINT(1) NOT NULL DEFAULT 0,
  in_critical       TINYINT(1) NOT NULL DEFAULT 0,
  in_featured       TINYINT(1) NOT NULL DEFAULT 0,
  severity_source   VARCHAR(64) NULL,
  severity_value    VARCHAR(32) NULL,
  status            ENUM('fixed','open','wontfix','not_affected','not_shipped','pre_disclosure','point_release') NOT NULL,
  disclosed_on      DATE NOT NULL,
  fixed_on          DATE NULL,
  advisory_on       DATE NULL,
  fixed_version     VARCHAR(128) NULL,
  date_source       VARCHAR(32) NULL,
  censor_on         DATE NOT NULL,
  days              INT NULL,
  event             TINYINT(1) NOT NULL DEFAULT 0,
  PRIMARY KEY (snapshot_id, cve_id, distro, distro_release, source_package),
  INDEX idx_obs_slice (snapshot_id, distro, distro_release, canonical_package, status),
  INDEX idx_obs_cve (snapshot_id, cve_id),
  CONSTRAINT fk_obs_snapshot FOREIGN KEY (snapshot_id) REFERENCES snapshots(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS metrics (
  snapshot_id       VARCHAR(32) NOT NULL,
  distro            VARCHAR(32) NOT NULL,
  distro_release    VARCHAR(32) NOT NULL,
  canonical_package VARCHAR(128) NOT NULL,
  slice             VARCHAR(16) NOT NULL,
  window_months     INT NOT NULL,
  sensitivity       ENUM('default','exclude_wontfix','include_point_release') NOT NULL DEFAULT 'default',
  n                 INT NOT NULL,
  n_fixed           INT NOT NULL,
  n_open            INT NOT NULL,
  n_wontfix         INT NOT NULL,
  n_not_affected    INT NOT NULL,
  n_pre_disclosure  INT NOT NULL,
  n_point_release   INT NOT NULL DEFAULT 0,
  n_day0_ready      INT NOT NULL,
  n_day1_ready      INT NOT NULL,
  p50               INT NULL,
  p50_lo            INT NULL,
  p50_hi            INT NULL,
  p50_status        ENUM('ok','insufficient') NOT NULL,
  p90               INT NULL,
  p90_lo            INT NULL,
  p90_hi            INT NULL,
  p90_status        ENUM('ok','insufficient') NOT NULL,
  p95               INT NULL,
  p95_lo            INT NULL,
  p95_hi            INT NULL,
  p95_status        ENUM('ok','insufficient') NOT NULL,
  p99               INT NULL,
  p99_lo            INT NULL,
  p99_hi            INT NULL,
  p99_status        ENUM('ok','insufficient') NOT NULL,
  PRIMARY KEY (snapshot_id, distro, distro_release, canonical_package, slice, window_months, sensitivity),
  CONSTRAINT fk_metrics_snapshot FOREIGN KEY (snapshot_id) REFERENCES snapshots(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS package_coordination (
  snapshot_id                          VARCHAR(32) NOT NULL,
  canonical_package                    VARCHAR(128) NOT NULL,
  slice                                VARCHAR(16) NOT NULL,
  window_months                        INT NOT NULL,
  n_cves                               INT NOT NULL,
  pct_half_distros_day0                DOUBLE NOT NULL,
  pct_half_distros_day1                DOUBLE NOT NULL,
  median_days_to_first_distro          DOUBLE NULL,
  median_days_upstream_to_first_distro DOUBLE NULL,
  PRIMARY KEY (snapshot_id, canonical_package, slice, window_months),
  CONSTRAINT fk_pkgcoord_snapshot FOREIGN KEY (snapshot_id) REFERENCES snapshots(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS publish_log (
  id           BIGINT AUTO_INCREMENT PRIMARY KEY,
  snapshot_id  VARCHAR(32) NOT NULL,
  published_at DATETIME(6) NOT NULL,
  CONSTRAINT fk_pub_snapshot FOREIGN KEY (snapshot_id) REFERENCES snapshots(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS distro_verification (
  distro      VARCHAR(32) PRIMARY KEY,
  passed      TINYINT(1) NOT NULL DEFAULT 0,
  checked_at  DATETIME(6) NOT NULL,
  summary     TEXT NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

INSERT INTO schema_meta (id, schema_major, schema_minor, collector_version, updated_at)
VALUES (1, 1, 0, 'dev', UTC_TIMESTAMP(6))
ON DUPLICATE KEY UPDATE id = id;
