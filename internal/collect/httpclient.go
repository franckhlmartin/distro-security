package collect

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/bzip2"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/klauspost/compress/zstd"
)

const (
	DefaultMaxBodyBytes   = 256 << 20 // 256 MiB raw response cap
	DefaultMaxDecompBytes = 512 << 20 // 512 MiB decompressed cap
	MinFreeDiskBytes      = 5 << 30   // 5 GiB prod free-disk guard
)

// DefaultUserAgent is sent on outbound feed requests. Override with DISTRO_SECURITY_USER_AGENT.
var DefaultUserAgent = "distro-security/1.0"

// DefaultAllowedHosts restricts HTTP fetches to known public vulnerability feed hosts.
var DefaultAllowedHosts = []string{
	"www.cisa.gov",
	"raw.githubusercontent.com",
	"github.com",
	"security-tracker.debian.org",
	"snapshot.debian.org",
	"git.launchpad.net",
	"api.launchpad.net",
	"access.redhat.com",
	"mirror.stream.centos.org",
	"composes.stream.centos.org",
	"ftp.suse.com",
	"security.archlinux.org",
	"archive.archlinux.org",
	"linux.oracle.com",
	"cdn.amazonlinux.com",
	"alas.aws.amazon.com",
	"secdb.alpinelinux.org",
	"dl-cdn.alpinelinux.org",
	"bodhi.fedoraproject.org",
	"bugzilla.redhat.com",
	"advisories.cgr.dev",
	"oss-security.openwall.org",
	"storage.googleapis.com",
	"msrc.microsoft.com",
	"security.almalinux.org",
	"repo.almalinux.org",
	"errata.rockylinux.org",
	"security.gentoo.org",
	"docs.cloud.google.com",
}

// Client performs rate-limited, retrying, ETag-cached, SSRF-guarded HTTP fetches.
type Client struct {
	HTTP            *http.Client
	CacheDir        string
	MaxBodyBytes    int64
	MaxDecompBytes  int64
	UserAgent       string
	RetryDelays     []time.Duration
	AllowHTTP       bool // test-only opt-in for plaintext http://
	AllowPrivateIPs bool // test-only opt-in for loopback/private/link-local targets

	mu           sync.Mutex
	allowedHosts map[string]bool
	lastByHost   map[string]time.Time
}

var errDisallowedURL = errors.New("disallowed URL")

func isPrivateOrSpecialIP(ip net.IP) bool {
	return ip == nil || ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified()
}

func NewClient(cacheDir string) *Client {
	allowed := make(map[string]bool, len(DefaultAllowedHosts))
	for _, h := range DefaultAllowedHosts {
		allowed[strings.ToLower(h)] = true
	}
	c := &Client{
		CacheDir:       cacheDir,
		MaxBodyBytes:   DefaultMaxBodyBytes,
		MaxDecompBytes: DefaultMaxDecompBytes,
		UserAgent:      DefaultUserAgent,
		RetryDelays:    []time.Duration{2 * time.Second, 8 * time.Second, 30 * time.Second},
		allowedHosts:   allowed,
		lastByHost:     make(map[string]time.Time),
	}
	dialer := &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if c.AllowPrivateIPs {
			return dialer.DialContext(ctx, network, addr)
		}
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
		if err != nil {
			return nil, err
		}
		var lastErr error
		for _, ip := range ips {
			if isPrivateOrSpecialIP(ip.IP) {
				lastErr = fmt.Errorf("%w: host %q resolved to private/special IP %s", errDisallowedURL, host, ip.IP)
				continue
			}
			conn, derr := dialer.DialContext(ctx, network, net.JoinHostPort(ip.IP.String(), port))
			if derr == nil {
				return conn, nil
			}
			lastErr = derr
		}
		if lastErr == nil {
			lastErr = fmt.Errorf("no IP addresses found for %q", host)
		}
		return nil, lastErr
	}
	c.HTTP = &http.Client{
		Timeout:   60 * time.Second,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return fmt.Errorf("%w: stopped after 10 redirects", errDisallowedURL)
			}
			_, err := c.checkURL(req.URL.String())
			return err
		},
	}
	return c
}

// AllowHost adds a hostname (e.g. 127.0.0.1 in offline tests) to the SSRF allowlist.
func (c *Client) AllowHost(host string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.allowedHosts[strings.ToLower(host)] = true
}

func (c *Client) checkURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, err
	}
	if u.Scheme != "https" && !(c.AllowHTTP && u.Scheme == "http") {
		return nil, fmt.Errorf("%w: scheme %q", errDisallowedURL, u.Scheme)
	}
	host := strings.ToLower(u.Hostname())
	c.mu.Lock()
	ok := c.allowedHosts[host]
	c.mu.Unlock()
	if !ok {
		return nil, fmt.Errorf("%w: host %q (SSRF guard)", errDisallowedURL, host)
	}
	return u, nil
}

func (c *Client) pace(ctx context.Context, host string, minInterval time.Duration) error {
	if minInterval <= 0 {
		return nil
	}
	c.mu.Lock()
	last := c.lastByHost[host]
	now := time.Now()
	wait := time.Until(last.Add(minInterval))
	if wait < 0 {
		wait = 0
	}
	c.lastByHost[host] = now.Add(wait)
	c.mu.Unlock()
	if wait > 0 {
		t := time.NewTimer(wait)
		defer t.Stop()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
		}
	}
	return nil
}

// FetchResult holds a fetched or cached HTTP body.
type FetchResult struct {
	Body     []byte
	SHA256   string
	ETag     string
	NotMod   bool
	CacheKey string
	Status   int
}

// Get fetches rawURL with ETag caching, pacing, retries, and body-size cap.
// If not-modified, it returns the previously cached body with NotMod=true.
func (c *Client) Get(ctx context.Context, rawURL string, minInterval time.Duration) (FetchResult, error) {
	u, err := c.checkURL(rawURL)
	if err != nil {
		return FetchResult{}, err
	}
	keyBytes := sha256.Sum256([]byte(rawURL))
	cacheKey := hex.EncodeToString(keyBytes[:])
	var bodyPath, etagPath, prevETag string
	if c.CacheDir != "" {
		sub := filepath.Join(c.CacheDir, "http", cacheKey[:2])
		_ = os.MkdirAll(sub, 0o700)
		bodyPath = filepath.Join(sub, cacheKey+".body")
		etagPath = filepath.Join(sub, cacheKey+".etag")
		if b, err := os.ReadFile(etagPath); err == nil {
			prevETag = strings.TrimSpace(string(b))
		}
	}

	var lastErr error
	attempts := len(c.RetryDelays) + 1
	if attempts < 1 {
		attempts = 1
	}
	for attempt := 0; attempt < attempts; attempt++ {
		if err := c.pace(ctx, strings.ToLower(u.Hostname()), minInterval); err != nil {
			return FetchResult{}, err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
		if err != nil {
			return FetchResult{}, err
		}
		req.Header.Set("User-Agent", c.UserAgent)
		if prevETag != "" && fileExists(bodyPath) {
			req.Header.Set("If-None-Match", prevETag)
		}
		resp, err := c.HTTP.Do(req)
		if err != nil {
			if errors.Is(err, errDisallowedURL) {
				return FetchResult{}, err
			}
			lastErr = err
			if !c.sleepRetry(ctx, attempt, "") {
				break
			}
			continue
		}
		if resp.StatusCode == http.StatusNotModified && bodyPath != "" {
			_ = resp.Body.Close()
			b, rerr := os.ReadFile(bodyPath)
			if rerr == nil {
				sum := sha256.Sum256(b)
				return FetchResult{
					Body:     b,
					SHA256:   hex.EncodeToString(sum[:]),
					ETag:     prevETag,
					NotMod:   true,
					CacheKey: cacheKey,
					Status:   http.StatusNotModified,
				}, nil
			}
		}
		if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 {
			ra := resp.Header.Get("Retry-After")
			_ = resp.Body.Close()
			lastErr = fmt.Errorf("HTTP %d for %s", resp.StatusCode, rawURL)
			if !c.sleepRetry(ctx, attempt, ra) {
				break
			}
			continue
		}
		if resp.StatusCode == http.StatusNotFound {
			_ = resp.Body.Close()
			return FetchResult{Status: http.StatusNotFound}, fmt.Errorf("HTTP 404 for %s", rawURL)
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			_ = resp.Body.Close()
			return FetchResult{Status: resp.StatusCode}, fmt.Errorf("HTTP %d for %s", resp.StatusCode, rawURL)
		}
		limit := c.MaxBodyBytes
		if limit <= 0 {
			limit = DefaultMaxBodyBytes
		}
		data, rerr := io.ReadAll(io.LimitReader(resp.Body, limit+1))
		_ = resp.Body.Close()
		if rerr != nil {
			lastErr = rerr
			if !c.sleepRetry(ctx, attempt, "") {
				break
			}
			continue
		}
		if int64(len(data)) > limit {
			return FetchResult{}, fmt.Errorf("response exceeds %d byte cap for %s", limit, rawURL)
		}
		etag := resp.Header.Get("ETag")
		if bodyPath != "" {
			writeFileAtomic(bodyPath, data)
			if etag != "" {
				writeFileAtomic(etagPath, []byte(etag))
			}
		}
		sum := sha256.Sum256(data)
		return FetchResult{
			Body:     data,
			SHA256:   hex.EncodeToString(sum[:]),
			ETag:     etag,
			CacheKey: cacheKey,
			Status:   resp.StatusCode,
		}, nil
	}
	return FetchResult{}, lastErr
}

func (c *Client) sleepRetry(ctx context.Context, attempt int, retryAfter string) bool {
	if attempt >= len(c.RetryDelays) {
		return false
	}
	d := c.RetryDelays[attempt]
	if secs, err := strconv.Atoi(strings.TrimSpace(retryAfter)); err == nil && secs > 0 {
		ra := time.Duration(secs) * time.Second
		if ra > d && ra <= 120*time.Second {
			d = ra
		}
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

func fileExists(p string) bool {
	if p == "" {
		return false
	}
	_, err := os.Stat(p)
	return err == nil
}

func writeFileAtomic(path string, data []byte) {
	f, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return
	}
	tmp := f.Name()
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return
	}
	_ = os.Chmod(tmp, 0o600)
	_ = os.Rename(tmp, path)
}

// CheckFreeDisk aborts if fewer than minBytes are available on the filesystem holding dir.
func CheckFreeDisk(dir string, minBytes uint64) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return fmt.Errorf("statfs %s: %w", dir, err)
	}
	avail := st.Bavail * uint64(st.Bsize)
	if avail < minBytes {
		return fmt.Errorf("insufficient free disk on %s: %d bytes available, need at least %d", dir, avail, minBytes)
	}
	return nil
}

// GunzipLimited decompresses gzip data up to maxBytes.
func GunzipLimited(raw []byte, maxBytes int64) ([]byte, error) {
	zr, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	defer zr.Close()
	out, err := io.ReadAll(io.LimitReader(zr, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(out)) > maxBytes {
		return nil, fmt.Errorf("gzip stream exceeds %d byte cap", maxBytes)
	}
	return out, nil
}

// Bunzip2Limited decompresses bzip2 data up to maxBytes.
func Bunzip2Limited(raw []byte, maxBytes int64) (io.Reader, error) {
	return io.LimitReader(bzip2.NewReader(bytes.NewReader(raw)), maxBytes), nil
}

// ZstdLimited decompresses zstd data up to maxBytes.
func ZstdLimited(raw []byte, maxBytes int64) ([]byte, error) {
	dec, err := zstd.NewReader(bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	defer dec.Close()
	out, err := io.ReadAll(io.LimitReader(dec, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(out)) > maxBytes {
		return nil, fmt.Errorf("zstd stream exceeds %d byte cap", maxBytes)
	}
	return out, nil
}

// SafeArchiveMember rejects absolute paths and directory traversal ("..").
func SafeArchiveMember(name string) error {
	cleaned := filepath.ToSlash(filepath.Clean(name))
	if strings.HasPrefix(cleaned, "/") || cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.Contains(name, "\x00") {
		return fmt.Errorf("unsafe archive member path %q", name)
	}
	return nil
}

// ReadZipEntries iterates a zip archive safely with per-entry size limits.
func ReadZipEntries(raw []byte, maxEntryBytes int64, fn func(name string, body []byte) error) error {
	zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		return err
	}
	for _, f := range zr.File {
		if err := SafeArchiveMember(f.Name); err != nil {
			return err
		}
		if f.FileInfo().IsDir() {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return err
		}
		b, rerr := io.ReadAll(io.LimitReader(rc, maxEntryBytes+1))
		_ = rc.Close()
		if rerr != nil {
			return rerr
		}
		if int64(len(b)) > maxEntryBytes {
			return fmt.Errorf("zip member %q exceeds %d byte cap", f.Name, maxEntryBytes)
		}
		if err := fn(f.Name, b); err != nil {
			return err
		}
	}
	return nil
}

// ReadTarGzFile extracts a single named file safely from a .tar.gz buffer.
func ReadTarGzFile(raw []byte, target string, maxBytes int64) ([]byte, error) {
	zr, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	defer zr.Close()
	tr := tar.NewReader(io.LimitReader(zr, maxBytes))
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		if err := SafeArchiveMember(hdr.Name); err != nil {
			return nil, err
		}
		if hdr.Name == target || strings.TrimPrefix(hdr.Name, "./") == target {
			b, err := io.ReadAll(io.LimitReader(tr, maxBytes+1))
			if err != nil {
				return nil, err
			}
			if int64(len(b)) > maxBytes {
				return nil, fmt.Errorf("tar member %q exceeds cap", hdr.Name)
			}
			return b, nil
		}
	}
	return nil, fmt.Errorf("tar member %q not found", target)
}
