package collect

import (
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/franckhlmartin/distro-security/internal/config"
)

const (
	CVEListRepoURL = "https://github.com/CVEProject/cvelistV5.git"
	CVEListRawBase = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main"
)

type CVERecord struct {
	CVEID           string
	DisclosedOn     string
	UpstreamFixedOn string
	Title           string // CNA title, single line
	Description     string // CNA English description, newlines preserved
	CNACVSS         *float64
	ADPCVSS         *float64
	Products        []string // lowercased product, packageName, and CPE product tokens
}

type cveDesc struct {
	Lang  string `json:"lang"`
	Value string `json:"value"`
}

type cvssMetric struct {
	CVSSV40 *struct {
		BaseScore float64 `json:"baseScore"`
	} `json:"cvssV4_0"`
	CVSSV31 *struct {
		BaseScore float64 `json:"baseScore"`
	} `json:"cvssV3_1"`
	CVSSV30 *struct {
		BaseScore float64 `json:"baseScore"`
	} `json:"cvssV3_0"`
}

func maxCVSS(metrics []cvssMetric) *float64 {
	var best *float64
	update := func(v float64) {
		if v <= 0 {
			return
		}
		if best == nil || v > *best {
			cp := v
			best = &cp
		}
	}
	for _, m := range metrics {
		if m.CVSSV40 != nil {
			update(m.CVSSV40.BaseScore)
		}
		if m.CVSSV31 != nil {
			update(m.CVSSV31.BaseScore)
		}
		if m.CVSSV30 != nil {
			update(m.CVSSV30.BaseScore)
		}
	}
	return best
}

type cveAffected struct {
	Product     string   `json:"product"`
	PackageName string   `json:"packageName"`
	CPEs        []string `json:"cpes"`
}

type cveV5Doc struct {
	Metadata struct {
		CVEID         string `json:"cveId"`
		DatePublished string `json:"datePublished"`
	} `json:"cveMetadata"`
	Containers struct {
		CNA struct {
			Title        string        `json:"title"`
			Affected     []cveAffected `json:"affected"`
			Descriptions []cveDesc     `json:"descriptions"`
			Metrics      []cvssMetric  `json:"metrics"`
			Timeline     []struct {
				Time  string `json:"time"`
				Value string `json:"value"`
			} `json:"timeline"`
		} `json:"cna"`
		ADP []struct {
			Affected []cveAffected `json:"affected"`
			Metrics  []cvssMetric  `json:"metrics"`
		} `json:"adp"`
	} `json:"containers"`
}

func extractProducts(affected []cveAffected, seen map[string]bool, out *[]string) {
	add := func(s string) {
		s = strings.ToLower(strings.TrimSpace(s))
		if s == "" || s == "n/a" || s == "unknown" || seen[s] {
			return
		}
		seen[s] = true
		*out = append(*out, s)
	}
	for _, a := range affected {
		add(a.Product)
		add(a.PackageName)
		for _, cpe := range a.CPEs {
			parts := strings.Split(cpe, ":")
			if len(parts) > 4 {
				add(parts[4])
			}
		}
	}
}

// ParseCVEJSON parses a single cvelistV5 JSON 5.1 document.
func ParseCVEJSON(raw []byte) (CVERecord, error) {
	var doc cveV5Doc
	if err := json.Unmarshal(raw, &doc); err != nil {
		return CVERecord{}, err
	}
	rec := CVERecord{
		CVEID:       doc.Metadata.CVEID,
		Title:       strings.Join(strings.Fields(doc.Containers.CNA.Title), " "),
		Description: cnaDescription(doc.Containers.CNA.Descriptions),
		CNACVSS:     maxCVSS(doc.Containers.CNA.Metrics),
	}
	if len(doc.Metadata.DatePublished) >= 10 {
		rec.DisclosedOn = doc.Metadata.DatePublished[:10]
	}
	var allADP []cvssMetric
	seenProd := make(map[string]bool)
	extractProducts(doc.Containers.CNA.Affected, seenProd, &rec.Products)
	for _, adp := range doc.Containers.ADP {
		allADP = append(allADP, adp.Metrics...)
		extractProducts(adp.Affected, seenProd, &rec.Products)
	}
	rec.ADPCVSS = maxCVSS(allADP)
	for _, tl := range doc.Containers.CNA.Timeline {
		lv := strings.ToLower(tl.Value)
		if (strings.Contains(lv, "fix") || strings.Contains(lv, "patch") || strings.Contains(lv, "release")) && len(tl.Time) >= 10 {
			rec.UpstreamFixedOn = tl.Time[:10]
			break
		}
	}
	return rec, nil
}

func cnaDescription(descs []cveDesc) string {
	var fallback string
	for _, d := range descs {
		v := normalizeCVEDescription(d.Value)
		if v == "" {
			continue
		}
		lang := strings.ToLower(strings.TrimSpace(d.Lang))
		if lang == "en" || strings.HasPrefix(lang, "en-") || strings.HasPrefix(lang, "en_") {
			return v
		}
		if fallback == "" {
			fallback = v
		}
	}
	return fallback
}

func normalizeCVEDescription(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	raw := strings.Split(s, "\n")
	lines := make([]string, 0, len(raw))
	blank := 0
	for _, line := range raw {
		line = strings.Join(strings.Fields(line), " ")
		if line == "" {
			blank++
			if blank == 1 && len(lines) > 0 {
				lines = append(lines, "")
			}
			continue
		}
		blank = 0
		lines = append(lines, line)
	}
	for len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	return strings.Join(lines, "\n")
}

// CVEListRelPath returns e.g. "cves/2024/6xxx/CVE-2024-6387.json".
func CVEListRelPath(cveID string) string {
	if !config.CVERe.MatchString(cveID) {
		return ""
	}
	parts := strings.Split(cveID, "-")
	year, num := parts[1], parts[2]
	bucket := num[:len(num)-3] + "xxx"
	return fmt.Sprintf("cves/%s/%s/%s.json", year, bucket, cveID)
}

// FetchCVEIndividual fetches one CVE JSON file from raw GitHub (used in dev mode).
func FetchCVEIndividual(ctx context.Context, c *Client, baseURL, cveID string) (CVERecord, error) {
	if baseURL == "" {
		baseURL = CVEListRawBase
	}
	rel := CVEListRelPath(cveID)
	if rel == "" {
		return CVERecord{}, fmt.Errorf("invalid CVE ID %q", cveID)
	}
	res, err := c.Get(ctx, strings.TrimSuffix(baseURL, "/")+"/"+rel, 100*time.Millisecond)
	if err != nil {
		return CVERecord{}, err
	}
	return ParseCVEJSON(res.Body)
}

func runGit(ctx context.Context, dir string, args ...string) (string, error) {
	full := append([]string{"-c", "core.hooksPath=/dev/null"}, args...)
	cmd := exec.CommandContext(ctx, "git", full...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("git %s: %w (%s)", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return strings.TrimSpace(string(out)), nil
}

// SyncCVEListGit updates a shallow, sparse clone of CVEProject/cvelistV5 and
// parses changed JSON files (falling back to a full scan of years if git diff fails).
func SyncCVEListGit(ctx context.Context, repoDir string, years []string, lastSHA string) (map[string]CVERecord, string, error) {
	if _, err := os.Stat(filepath.Join(repoDir, ".git")); os.IsNotExist(err) {
		if err := os.MkdirAll(filepath.Dir(repoDir), 0o755); err != nil {
			return nil, "", err
		}
		if _, err := runGit(ctx, filepath.Dir(repoDir), "clone", "--depth=1", "--filter=blob:none", "--sparse", CVEListRepoURL, repoDir); err != nil {
			return nil, "", err
		}
		sparseArgs := append([]string{"sparse-checkout", "set"}, years...)
		if _, err := runGit(ctx, repoDir, sparseArgs...); err != nil {
			return nil, "", err
		}
	} else {
		// Depth-1 clones cannot fast-forward across new commits (git reports a
		// forced update against the grafted history), so fetch and hard-reset.
		if _, err := runGit(ctx, repoDir, "fetch", "--depth=1", "--no-tags", "origin", "main"); err != nil {
			return nil, "", err
		}
		if _, err := runGit(ctx, repoDir, "reset", "--hard", "FETCH_HEAD"); err != nil {
			return nil, "", err
		}
	}

	headSHA, err := runGit(ctx, repoDir, "rev-parse", "HEAD")
	if err != nil {
		return nil, "", err
	}

	var files []string
	fullScan := lastSHA == ""
	if !fullScan && lastSHA != headSHA {
		diffOut, derr := runGit(ctx, repoDir, "diff", "--name-only", lastSHA, headSHA)
		if derr != nil {
			fullScan = true
		} else {
			for _, line := range strings.Split(diffOut, "\n") {
				line = strings.TrimSpace(line)
				if strings.HasPrefix(line, "cves/") && strings.HasSuffix(line, ".json") {
					files = append(files, filepath.Join(repoDir, line))
				}
			}
		}
	}

	if fullScan {
		for _, y := range years {
			root := filepath.Join(repoDir, y)
			_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, werr error) error {
				if werr == nil && !d.IsDir() && strings.HasSuffix(d.Name(), ".json") {
					files = append(files, p)
				}
				return nil
			})
		}
	}

	out := make(map[string]CVERecord, len(files))
	for _, f := range files {
		raw, rerr := os.ReadFile(f)
		if rerr != nil {
			continue
		}
		rec, perr := ParseCVEJSON(raw)
		if perr == nil && rec.CVEID != "" {
			out[rec.CVEID] = rec
		}
	}
	return out, headSHA, nil
}
