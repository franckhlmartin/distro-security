# Methodology

## Unit of observation

Each row represents one `(CVE, source package, distro-release)` triple in a point-in-time snapshot. A CVE affecting two tracked source packages counts twice in a release rollup. Package pages show one canonical package. CVE pages show each release and source package separately without averaging. The collector stores `containers.cna.title` and the English CNA description from `CVEProject/cvelistV5`. The site CVE page uses that CNA title when the record has one. Featured CVEs keep the curated name and summary. The page shows the CNA English description below the release table whenever the record has one. ADP titles are unused.

## Clocks

- **Start:** `cveMetadata.datePublished` (UTC calendar day) from `CVEProject/cvelistV5`. A distro's own public date is used only when `cvelistV5` lacks one.
- **End:** the UTC calendar day the fixed package enters the repository users install from (e.g. `debian-security`, Ubuntu Security/Updates). Advisory days are stored beside the repo day. When a feed publishes only an advisory, mirror, GLSA, or RPM changelog date, `date_source` is recorded as `advisory`, `csaf`, `alsa`, `rlsa`, `elsa`, `asa`, `glsa`, `mirror`, or `changelog` and badged on the page. Gentoo GLSA and Container-Optimized OS release notes list published fixes and do not list CVEs that are still unfixed, so those releases stay off the ranked leaderboard.
- Same-day fixes count as 0 days.

## Inclusion and censoring

- Rows whose CVE was disclosed before `support_start` are dropped from the scored curve. For newly released per-CVE feeds (such as Azure Linux 4.0 CSAF VEX), the collector fetches starting 3 months before `support_start` to capture pre-GA or re-dated advisories, while still scoring only CVEs disclosed on or after `support_start`.
- `pre_disclosure` (`fixed_on < disclosed_on - 1`): counted, omitted from the curve.
- `not_affected` and `not_shipped` (e.g. Ubuntu Chromium/Firefox snaps, or packages unmapped for a distro in `config/packages.json`): counted beside the curve, omitted from it.
- `open`, `under_investigation`, `wontfix`, `ignored`, and `end_of_life`: remain in the curve as right-censored at the snapshot date. A second sensitivity table (`exclude_wontfix`) drops `wontfix`.
- The overview and distro tables show `Open` and `Wontfix` separately. `n` includes fixed, open, and wontfix rows. A Wontfix count above 0 links to the release page list of those rows. The curve can finish below 100% when Open is 0 and Wontfix is not.
- Debian `point_release` fixes (landed in main archive only, not `debian-security`): counted and omitted from the default curve; an `include_point_release` sensitivity table includes them.

## Sample counts

`n` is the Kaplan-Meier sample for the selected slice and window: fixed, open, and wontfix rows whose CVE was disclosed on or after `support_start` and whose source package maps to a tracked canonical package. `Open` counts status `open`. Join maps `under_investigation` and `fix_deferred` to `open`, and a `fixed` row with no fix date becomes `open`. `Wontfix` counts status `wontfix`. Join maps `ignored`, `end_of_life`, and `will_not_fix` to `wontfix`. `not_affected` and `not_shipped` increment `n_not_affected` and stay out of `n`.

## Date sources

CVE pages and release badges show the fix-date clock:

- `repo`: first day the fixed package appeared in the install repository (Debian `snapshot.debian.org`, Ubuntu Launchpad Security or Updates, Alpine daily `APKINDEX`, Fedora Bodhi stable day).
- `advisory`: vendor advisory or OVAL errata day (RHEL, Amazon Linux, Azure Linux 3.0, Container-Optimized OS).
- `csaf`: CSAF day. Azure Linux 4.0 uses the VEX document or per-product remediation day. SUSE and openSUSE use the earliest matching SUSE CSAF advisory `initial_release_date` for that CVE, release, and source package, and fall back to the VEX document day when no advisory matches.
- `alsa`: AlmaLinux Security Advisory day.
- `changelog`: AlmaLinux RPM changelog day, used when the production package names the CVE before the matching ALSA.
- `rlsa`: Rocky Linux Security Advisory day.
- `elsa`: Oracle Linux Security Advisory day.
- `asa`: Arch Linux Security Advisory day.
- Arch `repo`: first `archive.archlinux.org` day of the tracker fixed version, used when the group is `Fixed` and no ASA exists. A tracker version such as `6.19.12-1` matches an archive package whose pkgver adds `.archN`.
- `glsa`: Gentoo Linux Security Advisory announcement day.
- `mirror`: first day the CentOS Stream package was seen on the Stream mirror.
- `proxy`: row inherited from the matching RHEL release while the rebuild has no row of its own.

## Counts by distribution family

- **Debian.** Source: Debian Security Tracker, date source `repo`. Tracker `resolved` with a fixed version is `fixed`. `resolved` with fixed version `0` is `not_affected`. An unresolved row with urgency `ignored`, `end-of-life`, or `unimportant` is `wontfix`. Any other unresolved status, including `open` and `undetermined`, is `open`.
- **Ubuntu.** Source: Ubuntu CVE Tracker and Launchpad, date source `repo`. `released` is `fixed`. `needed`, `needs-triage`, and `pending` are `open`. `ignored` and `deferred` are `wontfix`. `not-affected` is `not_affected`. `DNE` is `not_shipped`. Other UCT statuses are omitted.
- **RHEL.** Source: Red Hat Security Data, date source `advisory`. `affected_release` is `fixed` on the advisory `release_date`. `package_state` `affected`, `fix deferred`, `under investigation`, and `new` are `open`. `will not fix` and `out of support scope` are `wontfix`. `not affected` is `not_affected`.
- **CentOS Stream, AlmaLinux, Rocky Linux, Oracle Linux.** Sources: Stream mirror changelogs (`mirror`), AlmaLinux OVAL and repository changelogs (`alsa` or `changelog`), Rocky Linux OVAL (`rlsa`), and Oracle Linux OVAL (`elsa`). Each rebuild publishes its own fixes. Where the rebuild has no row, join copies the matching RHEL row. A RHEL `fixed` row becomes `open` on the rebuild until the rebuild feed confirms the fix. RHEL `open`, `wontfix`, and `not_affected` are inherited. Inherited rows use date source `proxy`.
- **SUSE and openSUSE.** Source: SUSE CSAF VEX for status, SUSE CSAF advisories for the fix day, date source `csaf`. `fixed` and `recommended` are `fixed`. `known_affected` and `under_investigation` are `open`. `known_not_affected` is `not_affected`. SLE 15 SP6 also matches `SUSE Linux Enterprise Server 15 SP6-LTSS` product ids, so the tracked SP6 release scores the maintained LTSS stream. One source package keeps one status: a recommended or fixed NEVRA wins over an unversioned `known_affected` id for that same package, and a newer versioned `known_affected` product keeps the row open. The fix day is the earliest matching SUSE or openSUSE CSAF advisory day for that CVE, release, and package. When no advisory matches, the VEX document day is kept. Wontfix is 0.
- **Arch Linux.** Source: Arch Security Tracker, ASA records, and `archive.archlinux.org`. Date source `asa`, or `repo` when a `Fixed` group has no ASA. Tracker `Fixed` is `fixed`. When the group is `Fixed` and no ASA exists, the fix day is the first archive day of the tracker fixed version. `Not affected` is `not_affected`. Every other tracker status is `open`. A `Vulnerable` group stays `open` even when a later package is already in the archive. Wontfix is 0.
- **Azure Linux.** Sources: 3.0 OVAL, date source `advisory`; 4.0 CSAF VEX, date source `csaf`. 3.0 `patchable` true or empty is `fixed`, `false` is `open`, and `not applicable` is `not_affected`. 4.0 `fixed` is `fixed`, `known_affected` and `under_investigation` are `open`, and `known_not_affected` is `not_affected`. Product labels such as `<azl4 kernel 0:6.18.64-1.1.azl4 ...` map to the source package. One source package keeps one status: a published fix wins over older specific versions and over the matching `<` affected range, and a current version listed as `known_affected` or `under_investigation` keeps the row open. Wontfix is 0.
- **Amazon Linux, Alpine Linux, Fedora, Gentoo, and Container-Optimized OS.** Sources: ALAS (`advisory`), Alpine `secdb` and `APKINDEX` (`repo`), Bodhi (`repo`), GLSA (`glsa`), and COS release notes (`advisory`). Those feeds emit `fixed` rows. Alpine `secdb` version `0` is `not_affected`. A CVE and package with no row from the feed produces no observation, so it stays out of `n`, Open, and Wontfix. Wontfix is 0. Gentoo and COS stay unscored because those feeds list published fixes.

## Windows

Each snapshot scores CVEs disclosed in the last 1, 3, 6, 12, and 24 months. The dashboard window toggles select 3, 6, 12, or 24 months. The default view is 24 months. A request for the 1-month window uses the 24-month view.

## Slices

- **KEV:** CISA Known Exploited Vulnerabilities (CC0), restricted to CVEs with a mapped source package.
- **Critical (multi-authority union):** restricted to the curated package list in `config/packages.json`. A CVE qualifies when CNA CVSS >= 9.0, OR any ADP CVSS >= 9.0, OR any tracked distro rates it in its configured top severity class (`config/releases.json`). The triggering authority is stored in `severity_source` and `severity_value`. Cohort entry is non-retroactive (`entered_critical_on`).
- **Featured:** curated press-covered CVEs in `config/featured_cves.json`, always collected regardless of KEV or CVSS score.
- **Per-CVE feed pre-filtering:** Feeds queried one CVE at a time (Ubuntu UCT, RHEL, SUSE, and Azure Linux 4.0 CSAF VEX) are restricted to featured, KEV, or Critical CVEs that match an active tracked package (via `cvelistV5` affected `product`, `packageName`, or CPE product segment, KEV `vendorProject`/`product`, Debian tracker rows, or observations already in the latest published snapshot). Short terms (3 characters or fewer, such as `go`, `xz`, `php`, `git`, `gpg`, and `jdk`) match whole tokens only.

## Kaplan-Meier estimator

We use the product-limit estimator with Greenwood variance and Kalbfleisch-Prentice log-log 95% confidence intervals. Percentiles (`p50`, `p90`, `p95`, `p99`) are the smallest day `t` where `S(t)` reaches or drops below `0.50`, `0.10`, `0.05`, and `0.01`.

**Truncation:** a percentile is reported as `insufficient` (`n/a*`) when its crossing occurs after the risk set drops below `min(10, ceil(0.05 * n))` (minimum 1), unless every observation is fixed. Collected releases with `n = 0` in the selected slice and window still appear in the overview table with `n = 0`, `n/a` for Day-0/Day-1, and `n/a*` percentiles, and are omitted from the cumulative chart because `S(t)` is undefined when `n = 0`.

## Progress over time

The overview Dataset structured data names Franck Martin as creator and points `license` at the methodology license section, because the published CSV combines upstream feeds that each keep their own license.

The overview `Δp50` column compares the current median with the latest snapshot from as many months earlier as the selected window. A 6-month view compares with the snapshot from 6 months earlier. An improvement or regression is flagged only when the two 95% confidence intervals do not overlap; otherwise the delta is labeled `flat`. Until live snapshots cover that month, the baseline is the reconstructed month-end backfill.
