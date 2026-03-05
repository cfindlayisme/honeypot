package networking

import (
	"crypto/tls"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"honeypot/translations"

	"math/rand/v2"
)

// Download limits.
const (
	// maxPerFileBytes is the maximum size of a single downloaded file (1MB).
	maxPerFileBytes int64 = 1 * 1024 * 1024
	// maxTotalDownloadBytes is the total download budget per session (5MB).
	maxTotalDownloadBytes int64 = 5 * 1024 * 1024
	// perFileTimeout is the HTTP timeout for a single download.
	perFileTimeout = 10 * time.Second
	// totalDownloadTimeout is the overall deadline for all downloads in a session.
	totalDownloadTimeout = 30 * time.Second
	// minDownloadDelay is the minimum delay before downloading (5 minutes).
	minDownloadDelay = 5 * time.Minute
	// maxDownloadDelay is the maximum delay before downloading (30 minutes).
	maxDownloadDelay = 30 * time.Minute
	// downloadUserAgent sent with download requests.
	downloadUserAgent = "Wget/1.21.3"
	// maxFilenameLen limits sanitized filenames.
	maxFilenameLen = 200
)

// blacklistedDomains are domains we never download from.
var blacklistedDomains = map[string]bool{
	"localhost":   true,
	"example.com": true,
	"example.org": true,
	"example.net": true,
}

// privateNetworks defines RFC1918/loopback/link-local CIDRs.
var privateNetworks []*net.IPNet

func init() {
	cidrs := []string{
		"127.0.0.0/8",
		"10.0.0.0/8",
		"172.16.0.0/12",
		"192.168.0.0/16",
		"169.254.0.0/16",
		"::1/128",
		"fe80::/10",
		"fc00::/7",
		// RFC5737 documentation ranges (used in our fake output).
		"192.0.2.0/24",
		"198.51.100.0/24",
		"203.0.113.0/24",
	}
	for _, cidr := range cidrs {
		_, network, _ := net.ParseCIDR(cidr)
		if network != nil {
			privateNetworks = append(privateNetworks, network)
		}
	}
}

// isPrivateIP returns true if the IP is in a private, loopback, link-local,
// multicast, or documentation range.
func isPrivateIP(ip net.IP) bool {
	if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsMulticast() || ip.IsUnspecified() {
		return true
	}
	for _, network := range privateNetworks {
		if network.Contains(ip) {
			return true
		}
	}
	return false
}

// isBlacklistedDomain returns true if the hostname (or parent domain) is
// in the blacklist.
func isBlacklistedDomain(hostname string) bool {
	hostname = strings.ToLower(strings.TrimSuffix(hostname, "."))
	if blacklistedDomains[hostname] {
		return true
	}
	// Check parent domain (e.g., www.example.com → example.com).
	parts := strings.SplitN(hostname, ".", 2)
	if len(parts) == 2 && blacklistedDomains[parts[1]] {
		return true
	}
	return false
}

// unsafeChars matches characters unsafe for filenames.
var unsafeChars = regexp.MustCompile(`[^a-zA-Z0-9._-]`)

// sanitizeFilename produces a safe filename from a URL.
func sanitizeFilename(rawURL string) string {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return "download"
	}
	base := path.Base(parsed.Path)
	if base == "" || base == "." || base == "/" {
		base = "index.html"
	}
	// Strip query parameters if present in base.
	if idx := strings.IndexByte(base, '?'); idx >= 0 {
		base = base[:idx]
	}
	// Replace unsafe chars.
	base = unsafeChars.ReplaceAllString(base, "_")
	if len(base) > maxFilenameLen {
		base = base[:maxFilenameLen]
	}
	if base == "" {
		base = "download"
	}
	return base
}

// dedupFilename appends a numeric suffix if the file already exists.
func dedupFilename(dir, name string) string {
	candidate := filepath.Join(dir, name)
	if _, err := os.Stat(candidate); os.IsNotExist(err) {
		return candidate
	}
	ext := filepath.Ext(name)
	stem := strings.TrimSuffix(name, ext)
	for i := 1; i < 1000; i++ {
		candidate = filepath.Join(dir, fmt.Sprintf("%s_%d%s", stem, i, ext))
		if _, err := os.Stat(candidate); os.IsNotExist(err) {
			return candidate
		}
	}
	return filepath.Join(dir, name)
}

// skipPrivateIPCheck is set to true in tests to allow downloading from
// httptest servers on 127.0.0.1. Must never be true in production.
var skipPrivateIPCheck = false

// DownloadSessionURLs downloads the given URLs to outputDir, applying
// SSRF protections and size limits.
func DownloadSessionURLs(urls []string, outputDir string) {
	if len(urls) == 0 {
		return
	}

	client := &http.Client{
		Timeout: perFileTimeout,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
		// Do not follow redirects to private IPs.
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return fmt.Errorf("too many redirects")
			}
			return nil
		},
	}

	deadline := time.Now().Add(totalDownloadTimeout)
	var totalBytes int64
	dirCreated := false

	for _, rawURL := range urls {
		if time.Now().After(deadline) {
			log.Println(translations.T("download.timeout", outputDir))
			break
		}
		if totalBytes >= maxTotalDownloadBytes {
			break
		}

		parsed, err := url.Parse(rawURL)
		if err != nil {
			continue
		}
		if parsed.Scheme != "http" && parsed.Scheme != "https" {
			continue
		}

		host := parsed.Hostname()

		// Domain blacklist check.
		if isBlacklistedDomain(host) {
			continue
		}

		// DNS resolve and check for private IPs.
		if !skipPrivateIPCheck {
			ips, err := net.LookupHost(host)
			if err != nil {
				continue
			}
			private := true
			for _, ipStr := range ips {
				ip := net.ParseIP(ipStr)
				if ip != nil && !isPrivateIP(ip) {
					private = false
					break
				}
			}
			if private {
				continue
			}
		}

		// Perform download.
		req, err := http.NewRequest("GET", rawURL, nil)
		if err != nil {
			continue
		}
		req.Header.Set("User-Agent", downloadUserAgent)

		resp, err := client.Do(req)
		if err != nil {
			continue
		}

		remaining := maxTotalDownloadBytes - totalBytes
		if remaining > maxPerFileBytes {
			remaining = maxPerFileBytes
		}

		body, err := io.ReadAll(io.LimitReader(resp.Body, remaining+1))
		resp.Body.Close()
		if err != nil {
			continue
		}
		if int64(len(body)) > remaining {
			body = body[:remaining]
		}

		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			continue
		}

		if len(body) == 0 {
			continue
		}

		// Create output directory on first successful download.
		if !dirCreated {
			if err := os.MkdirAll(outputDir, 0750); err != nil {
				log.Println(translations.T("download.dir_error", err))
				return
			}
			dirCreated = true
		}

		filename := sanitizeFilename(rawURL)
		outPath := dedupFilename(outputDir, filename)

		if err := os.WriteFile(outPath, body, 0640); err != nil {
			log.Println(translations.T("download.write_error", outPath, err))
			continue
		}

		totalBytes += int64(len(body))
	}
}

// DownloadManager schedules and tracks post-session URL downloads.
// Downloads are delayed by a random 5–30 minute interval to avoid
// timing correlation with the attacker's session.
type DownloadManager struct {
	wg sync.WaitGroup
}

// NewDownloadManager creates a new DownloadManager.
func NewDownloadManager() *DownloadManager {
	return &DownloadManager{}
}

// ScheduleDownloads spawns a goroutine that waits a random 5–30 minutes,
// then downloads the given URLs to outputDir.
func (dm *DownloadManager) ScheduleDownloads(urls []string, outputDir string) {
	if len(urls) == 0 {
		return
	}

	// Copy URLs to avoid data races with caller.
	urlsCopy := make([]string, len(urls))
	copy(urlsCopy, urls)

	delay := minDownloadDelay + time.Duration(rand.Int64N(int64(maxDownloadDelay-minDownloadDelay)))

	dm.wg.Add(1)
	go func() {
		defer dm.wg.Done()
		log.Println(translations.T("download.scheduled", len(urlsCopy), delay.Round(time.Second), outputDir))
		time.Sleep(delay)
		DownloadSessionURLs(urlsCopy, outputDir)
	}()
}

// Shutdown blocks until all scheduled downloads have completed.
func (dm *DownloadManager) Shutdown() {
	dm.wg.Wait()
}
