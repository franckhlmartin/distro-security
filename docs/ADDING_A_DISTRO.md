# Adding a Distribution

1. Add the distro metadata and `top_severities` (leave empty if the distro publishes no severity ratings) to `config/releases.json`.
2. Add release entries with `support_start`, `support_end`, `track: true`, and `leaderboard: false` (or `leaderboard: true` with an `"unverified"` badge) initially. If you introduce a new badge label, add its description in the site that publishes the dashboard.
3. Add source package mappings in `config/packages.json` and embargo-list status in `config/embargo_lists.json`.
4. Implement a collector in `internal/collect/` using `Client` (HTTPS-only, redirect-checked SSRF allowlist, private-IP dial blocking, `io.LimitReader` caps, pacing, retries), validate any interpolated CVE IDs with `config.CVERe`, and register any new host in `DefaultAllowedHosts`. For offline `httptest` tests, opt in via `AllowHost`, `AllowHTTP`, and `AllowPrivateIPs`.
5. Add offline fixture tests in `tests/`.
6. Run `distrosecurity verify` and confirm both:
   - Open (unfixed) CVEs are visible in a machine-readable feed (or explicitly proxied and badged).
   - Reported fix dates match actual repository availability within 1 day.
7. Flip `leaderboard: true` only after verification passes.
8. Copy `config/releases.json` and `config/packages.json` into the site data directory with `./scripts/sync-site-json.sh`, then commit those two files in the site repo. Deploy the collector, then deploy the site if labels or badges changed.

