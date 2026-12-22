package main

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

var (
	cfIPv4URL  = "https://www.cloudflare.com/ips-v4/"
	cfIPv6URL  = "https://www.cloudflare.com/ips-v6/"
	cfCIDRFile = "cloudflare_ips.json"
	cfCIDRsMu  sync.RWMutex
)

// CloudflareCIDRCache stores fetched Cloudflare IPv4/IPv6 CIDRs separately from config.json.
type CloudflareCIDRCache struct {
	LastChecked time.Time `json:"last_checked"`
	UpdatedAt   time.Time `json:"updated_at"`
	IPv4        []string  `json:"ipv4"`
	IPv6        []string  `json:"ipv6"`
}

// Fallback Cloudflare IPv4 & IPv6 CIDR ranges used only if no cache file exists and fetch fails.
var cloudflareCIDRs = []string{
	"173.245.48.0/20",
	"103.21.244.0/22",
	"103.22.200.0/22",
	"103.31.4.0/22",
	"141.101.64.0/18",
	"108.162.192.0/18",
	"190.93.240.0/20",
	"188.114.96.0/20",
	"197.234.240.0/22",
	"198.41.128.0/17",
	"162.158.0.0/15",
	"104.16.0.0/13",
	"104.24.0.0/14",
	"172.64.0.0/13",
	"131.0.72.0/22",
	"2400:cb00::/32",
	"2606:4700::/32",
	"2803:f800::/32",
	"2405:b500::/32",
	"2405:8100::/32",
	"2a06:98c0::/29",
	"2c0f:f248::/32",
}

// fetchCIDRList downloads and validates newline-separated CIDRs from urlStr.
func fetchCIDRList(urlStr string) ([]string, error) {
	client := &http.Client{Timeout: 8 * time.Second}
	resp, err := client.Get(urlStr)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d from %s", resp.StatusCode, urlStr)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}

	var cidrs []string
	for _, line := range strings.Split(string(body), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if _, _, err := net.ParseCIDR(line); err == nil {
			cidrs = append(cidrs, line)
		}
	}
	if len(cidrs) == 0 {
		return nil, fmt.Errorf("no valid CIDRs returned from %s", urlStr)
	}
	return cidrs, nil
}

func equalStringSlices(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	ca := append([]string(nil), a...)
	cb := append([]string(nil), b...)
	sort.Strings(ca)
	sort.Strings(cb)
	for i := range ca {
		if ca[i] != cb[i] {
			return false
		}
	}
	return true
}

// ensureCloudflareCIDRs loads cached Cloudflare CIDRs from cfCIDRFile and checks
// Cloudflare's ips-v4/ips-v6 endpoints every 24h (or immediately if force is true).
// Writes/updates cfCIDRFile when newly created or when CIDRs change.
func ensureCloudflareCIDRs(force bool) error {
	var cache CloudflareCIDRCache
	hasCache := false

	if data, err := os.ReadFile(cfCIDRFile); err == nil {
		if err := json.Unmarshal(data, &cache); err == nil && (len(cache.IPv4)+len(cache.IPv6) > 0) {
			hasCache = true
			combined := make([]string, 0, len(cache.IPv4)+len(cache.IPv6))
			combined = append(combined, cache.IPv4...)
			combined = append(combined, cache.IPv6...)
			cfCIDRsMu.Lock()
			cloudflareCIDRs = combined
			cfCIDRsMu.Unlock()
		}
	}

	if hasCache && !force && time.Since(cache.LastChecked) < 24*time.Hour {
		return nil
	}

	if force {
		info("🔄 Forcibly checking Cloudflare IPv4 & IPv6 CIDR lists...")
	} else {
		info("☁️ Checking Cloudflare IPv4 & IPv6 CIDR lists (24h schedule)...")
	}

	v4, err4 := fetchCIDRList(cfIPv4URL)
	v6, err6 := fetchCIDRList(cfIPv6URL)
	if err4 != nil || err6 != nil {
		if hasCache {
			warning(fmt.Sprintf("Could not refresh Cloudflare CIDRs (using cached %s): v4=%v, v6=%v", cfCIDRFile, err4, err6))
			return nil
		}
		return fmt.Errorf("failed to fetch Cloudflare CIDRs (using built-in fallback): v4=%v, v6=%v", err4, err6)
	}

	now := time.Now()
	changed := !hasCache || !equalStringSlices(cache.IPv4, v4) || !equalStringSlices(cache.IPv6, v6)

	newCache := CloudflareCIDRCache{
		LastChecked: now,
		UpdatedAt:   cache.UpdatedAt,
		IPv4:        v4,
		IPv6:        v6,
	}
	if changed || newCache.UpdatedAt.IsZero() {
		newCache.UpdatedAt = now
	}

	encoded, err := json.MarshalIndent(newCache, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to marshal Cloudflare CIDR cache: %w", err)
	}
	if err := os.WriteFile(cfCIDRFile, encoded, 0644); err != nil {
		return fmt.Errorf("failed to write %s: %w", cfCIDRFile, err)
	}

	combined := make([]string, 0, len(v4)+len(v6))
	combined = append(combined, v4...)
	combined = append(combined, v6...)
	cfCIDRsMu.Lock()
	cloudflareCIDRs = combined
	cfCIDRsMu.Unlock()

	if !hasCache {
		success(fmt.Sprintf("Created %s with %d IPv4 and %d IPv6 Cloudflare CIDRs", cfCIDRFile, len(v4), len(v6)))
	} else if changed {
		success(fmt.Sprintf("Cloudflare CIDRs changed! Updated %s (%d IPv4, %d IPv6)", cfCIDRFile, len(v4), len(v6)))
	} else {
		info(fmt.Sprintf("Cloudflare CIDRs unchanged (%d IPv4, %d IPv6); next check in 24h", len(v4), len(v6)))
	}
	return nil
}

// isCloudflareIP checks whether ip falls within known Cloudflare edge ranges.
func isCloudflareIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	cfCIDRsMu.RLock()
	cidrs := make([]string, len(cloudflareCIDRs))
	copy(cidrs, cloudflareCIDRs)
	cfCIDRsMu.RUnlock()

	for _, cidr := range cidrs {
		_, ipNet, err := net.ParseCIDR(cidr)
		if err != nil {
			continue
		}
		if ipNet.Contains(ip) {
			return true
		}
	}
	return false
}

// runCloudflareAudit inspects NS, A/AAAA, MX records, and HTTP security/CDN headers
// to verify whether traffic goes through Cloudflare or if an origin IP is exposed.
func runCloudflareAudit(target string) {
	if err := ensureCloudflareCIDRs(false); err != nil {
		warning(err.Error())
	}

	host := extractHost(target)
	if host == "" {
		errorMsg("Invalid target for Cloudflare/Origin audit")
		return
	}

	info(fmt.Sprintf("☁️ Running Cloudflare & Origin Exposure Audit for %s...", host))
	addResult(fmt.Sprintf("Cloudflare audit started: %s", host))

	// 1. NS Records
	nsRecords, err := net.LookupNS(host)
	if err != nil {
		warning(fmt.Sprintf("  NS lookup failed: %v", err))
	} else {
		var cfNS, customNS []string
		for _, ns := range nsRecords {
			h := strings.TrimSuffix(strings.ToLower(ns.Host), ".")
			if strings.Contains(h, "cloudflare.com") {
				cfNS = append(cfNS, h)
			} else {
				customNS = append(customNS, h)
			}
		}
		if len(cfNS) > 0 {
			success(fmt.Sprintf("  NS (Cloudflare): %s", strings.Join(cfNS, ", ")))
		}
		if len(customNS) > 0 {
			warning(fmt.Sprintf("  NS (Custom/Non-Cloudflare): %s", strings.Join(customNS, ", ")))
		}
	}

	// 2. A / AAAA Records vs Cloudflare IP Ranges
	ips, err := net.LookupIP(host)
	var webIPs []string
	if err != nil {
		warning(fmt.Sprintf("  A/AAAA lookup failed: %v", err))
	} else {
		cfCount := 0
		exposedCount := 0
		for _, ip := range ips {
			webIPs = append(webIPs, ip.String())
			if isCloudflareIP(ip) {
				cfCount++
				fmt.Printf("  %s[CF Edge]%s %s\n", colorGreen, colorReset, ip.String())
			} else {
				exposedCount++
				fmt.Printf("  %s[Non-CF / Direct IP]%s %s\n", colorRed, colorReset, ip.String())
			}
		}
		if exposedCount > 0 {
			warning(fmt.Sprintf("  ⚠️ %d non-Cloudflare IP(s) returned for %s (origin may be directly reachable!)", exposedCount, host))
			addResult(fmt.Sprintf("Audit WARNING: %s has %d non-Cloudflare IPs", host, exposedCount))
		} else if cfCount > 0 {
			success(fmt.Sprintf("  All %d resolved IP(s) belong to Cloudflare edge ranges.", cfCount))
		}
	}

	// 3. MX Record Origin Leak Check
	mxs, err := net.LookupMX(host)
	if err == nil && len(mxs) > 0 {
		for _, mx := range mxs {
			mxHost := strings.TrimSuffix(mx.Host, ".")
			mxIPs, _ := net.LookupIP(mxHost)
			var mxStrs []string
			for _, mip := range mxIPs {
				mxStrs = append(mxStrs, mip.String())
				if !isCloudflareIP(mip) {
					for _, wip := range webIPs {
						if wip == mip.String() {
							warning(fmt.Sprintf("  ⚠️ MX %s shares IP %s with web record!", mxHost, mip.String()))
						}
					}
				}
			}
			if len(mxStrs) > 0 {
				fmt.Printf("  MX %s -> %s\n", mxHost, strings.Join(mxStrs, ", "))
			}
		}
	}

	// 4. HTTP/HTTPS CDN & Security Headers Check
	client := &http.Client{
		Timeout: 6 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}
	probeURL := target
	if !strings.HasPrefix(probeURL, "http://") && !strings.HasPrefix(probeURL, "https://") {
		probeURL = "https://" + host
	}
	resp, err := client.Head(probeURL)
	if err != nil {
		warning(fmt.Sprintf("  HTTPS HEAD probe failed: %v", err))
		return
	}
	defer resp.Body.Close()

	cfRay := resp.Header.Get("Cf-Ray")
	server := resp.Header.Get("Server")
	fmt.Printf("  HTTP Status: %d | Server: %s | Cf-Ray: %s\n", resp.StatusCode, server, cfRay)
	if cfRay != "" || strings.EqualFold(server, "cloudflare") {
		success("  Cloudflare proxy header confirmed on HTTP response.")
	} else {
		warning("  No Cloudflare proxy headers (Cf-Ray / Server: cloudflare) on HTTP response.")
	}

	secHeaders := []string{
		"Strict-Transport-Security",
		"X-Content-Type-Options",
		"X-Frame-Options",
		"Content-Security-Policy",
	}
	var missing []string
	for _, h := range secHeaders {
		if resp.Header.Get(h) == "" {
			missing = append(missing, h)
		}
	}
	if len(missing) > 0 {
		warning(fmt.Sprintf("  Missing security headers: %s", strings.Join(missing, ", ")))
	} else {
		success("  All core security headers present.")
	}
	addResult(fmt.Sprintf("Cloudflare audit completed for %s (Status %d, Cf-Ray=%s)", host, resp.StatusCode, cfRay))
}
