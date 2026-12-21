package collect

import (
	"context"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const OpenwallStatsURL = "https://oss-security.openwall.org/wiki/mailing-lists/distros/stats"

type EmbargoStat struct {
	CVEID      string
	NotifiedOn string // YYYY-MM-DD
	Days       int
}

var (
	dateRe = regexp.MustCompile(`\b\d{4}-\d{2}-\d{2}\b`)
	intRe  = regexp.MustCompile(`\b(\d{1,2})\s*(?:d|day|days)\b`)
)

// ParseOpenwallStats scans Openwall linux-distros wiki table text for CVE IDs,
// notification dates, and embargo durations.
func ParseOpenwallStats(raw string) map[string]EmbargoStat {
	out := make(map[string]EmbargoStat)
	for _, line := range strings.Split(raw, "\n") {
		cves := cveInlineRe.FindAllString(line, -1)
		if len(cves) == 0 {
			continue
		}
		dates := dateRe.FindAllString(line, -1)
		notified := ""
		if len(dates) > 0 {
			notified = dates[0]
		}
		days := 0
		if m := intRe.FindStringSubmatch(strings.ToLower(line)); len(m) == 2 {
			days, _ = strconv.Atoi(m[1])
		} else if len(dates) >= 2 {
			t1, e1 := time.Parse("2006-01-02", dates[0])
			t2, e2 := time.Parse("2006-01-02", dates[1])
			if e1 == nil && e2 == nil && !t2.Before(t1) {
				days = int(t2.Sub(t1).Hours() / 24)
			}
		}
		for _, id := range cves {
			out[id] = EmbargoStat{CVEID: id, NotifiedOn: notified, Days: days}
		}
	}
	return out
}

// FetchOpenwallStats downloads the Openwall linux-distros embargo stats page.
func FetchOpenwallStats(ctx context.Context, c *Client, url string) (map[string]EmbargoStat, error) {
	if url == "" {
		url = OpenwallStatsURL
	}
	res, err := c.Get(ctx, url, time.Second)
	if err != nil {
		return nil, err
	}
	return ParseOpenwallStats(string(res.Body)), nil
}
