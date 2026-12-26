package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	maxProxyConsecutiveFails = 3
	proxyCooldown            = 30 * time.Second
)

var (
	proxyClientCache      = make(map[string]*http.Client)
	proxyClientMu         sync.Mutex
	failClosedProxyClient = &http.Client{
		Transport: failClosedTransport{err: errors.New("proxy enabled but no working proxies available")},
		Timeout:   6 * time.Second,
	}
)

type failClosedTransport struct {
	err error
}

func (f failClosedTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, f.err
}

// dialSOCKS4 establishes a TCP connection to targetAddr through a SOCKS4 or SOCKS4a proxy.
func dialSOCKS4(ctx context.Context, dialer *net.Dialer, proxyURL *url.URL, targetAddr string) (net.Conn, error) {
	host, portStr, err := net.SplitHostPort(targetAddr)
	if err != nil {
		return nil, fmt.Errorf("socks4 invalid target address %q: %w", targetAddr, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return nil, fmt.Errorf("socks4 invalid target port %q", portStr)
	}

	conn, err := dialer.DialContext(ctx, "tcp", proxyURL.Host)
	if err != nil {
		return nil, err
	}

	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	} else {
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	}

	ip := net.ParseIP(host).To4()
	if ip == nil && strings.ToLower(proxyURL.Scheme) != "socks4a" {
		if ips, lerr := net.DefaultResolver.LookupIP(ctx, "ip4", host); lerr == nil && len(ips) > 0 {
			ip = ips[0].To4()
		}
	}

	var userID string
	if proxyURL.User != nil {
		userID = proxyURL.User.Username()
	}

	req := make([]byte, 0, 9+len(userID)+len(host)+1)
	req = append(req, 0x04, 0x01, byte(port>>8), byte(port))
	if ip != nil {
		req = append(req, ip[0], ip[1], ip[2], ip[3])
		req = append(req, userID...)
		req = append(req, 0x00)
	} else {
		req = append(req, 0x00, 0x00, 0x00, 0x01)
		req = append(req, userID...)
		req = append(req, 0x00)
		req = append(req, host...)
		req = append(req, 0x00)
	}

	if _, err := conn.Write(req); err != nil {
		_ = conn.Close()
		return nil, err
	}

	var resp [8]byte
	if _, err := io.ReadFull(conn, resp[:]); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if resp[1] != 0x5a {
		_ = conn.Close()
		return nil, fmt.Errorf("socks4 proxy rejected connection (code 0x%02x)", resp[1])
	}

	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

func buildHTTPTransport(proxyURL *url.URL, connectIP string, maxConnsPerHost int) *http.Transport {
	dialer := &net.Dialer{
		Timeout:   5 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	t := &http.Transport{
		MaxIdleConns:        500,
		MaxIdleConnsPerHost: 500,
		IdleConnTimeout:     30 * time.Second,
		ForceAttemptHTTP2:   true,
	}
	if maxConnsPerHost > 0 {
		t.MaxConnsPerHost = maxConnsPerHost
		t.MaxIdleConnsPerHost = maxConnsPerHost
	}
	if proxyURL != nil {
		scheme := strings.ToLower(proxyURL.Scheme)
		switch scheme {
		case "socks4", "socks4a":
			pURL := *proxyURL
			t.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
				return dialSOCKS4(ctx, dialer, &pURL, addr)
			}
		case "http", "https", "socks5", "socks5h":
			t.Proxy = http.ProxyURL(proxyURL)
			t.DialContext = dialer.DialContext
		default:
			t.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
				return nil, fmt.Errorf("unsupported proxy scheme %q", scheme)
			}
		}
		return t
	}
	if connectIP != "" {
		t.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			_, port, err := net.SplitHostPort(addr)
			if err != nil || port == "" {
				port = "443"
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(connectIP, port))
		}
		t.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	} else {
		t.DialContext = dialer.DialContext
	}
	return t
}

// loadProxiesFromProxifly downloads a public proxy list from Proxifly.
func loadProxiesFromProxifly(protocol string) ([]string, error) {
	var rawURL string

	switch protocol {
	case "all":
		rawURL = "https://cdn.jsdelivr.net/gh/proxifly/free-proxy-list@main/proxies/all/data.txt"
	case "http":
		rawURL = "https://cdn.jsdelivr.net/gh/proxifly/free-proxy-list@main/proxies/protocols/http/data.txt"
	case "socks4":
		rawURL = "https://cdn.jsdelivr.net/gh/proxifly/free-proxy-list@main/proxies/protocols/socks4/data.txt"
	case "socks5":
		rawURL = "https://cdn.jsdelivr.net/gh/proxifly/free-proxy-list@main/proxies/protocols/socks5/data.txt"
	default:
		return nil, fmt.Errorf("unknown proxy type: %s", protocol)
	}

	info("Downloading proxies from Proxifly...")

	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Get(rawURL)
	if err != nil {
		return nil, fmt.Errorf("failed to download proxies: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("server error: %s", resp.Status)
	}

	scanner := bufio.NewScanner(resp.Body)
	var proxies []string
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line != "" && !strings.HasPrefix(line, "#") {
			proxies = append(proxies, line)
		}
	}

	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("failed to read data: %v", err)
	}

	return proxies, nil
}

var (
	proxySourceKind  string
	proxySourceValue string
)

// updateProxyList refreshes the in-memory proxyList from Proxifly.
func updateProxyList(protocol string) error {
	proxies, err := loadProxiesFromProxifly(protocol)
	if err != nil {
		return err
	}

	parsedList := make([]Proxy, 0, len(proxies))
	for _, p := range proxies {
		candidate := p
		if !strings.Contains(candidate, "://") {
			if protocol == "socks4" || protocol == "socks5" || protocol == "http" || protocol == "https" {
				candidate = protocol + "://" + candidate
			}
		}
		parsed, ok := parseProxyLine(candidate)
		if !ok {
			continue
		}
		parsedList = append(parsedList, parsed)
	}
	if len(parsedList) == 0 {
		return fmt.Errorf("no valid proxies found in Proxifly list (type: %s)", protocol)
	}

	proxyMutex.Lock()
	proxyList = parsedList
	lastUpdate = time.Now()
	useProxy = true
	proxySourceKind = "proxifly"
	proxySourceValue = protocol
	count := len(proxyList)
	proxyMutex.Unlock()

	proxyClientMu.Lock()
	for _, c := range proxyClientCache {
		c.CloseIdleConnections()
	}
	proxyClientCache = make(map[string]*http.Client)
	proxyClientMu.Unlock()

	success(fmt.Sprintf("Loaded %d proxies (type: %s)", count, protocol))
	addResult(fmt.Sprintf("Loaded %d proxies (type: %s)", count, protocol))
	return nil
}

// isProxyEnabled safely checks whether proxy mode is enabled.
func isProxyEnabled() bool {
	proxyMutex.Lock()
	defer proxyMutex.Unlock()
	return useProxy
}

// hasActiveProxies safely checks whether proxy mode is enabled and at least one proxy is loaded.
func hasActiveProxies() bool {
	proxyMutex.Lock()
	defer proxyMutex.Unlock()
	return useProxy && len(proxyList) > 0
}

// getNextProxy returns the next working proxy using round-robin,
// or revives a cooled-down proxy for a half-open retry if all are marked down.
func getNextProxy() *Proxy {
	proxyMutex.Lock()
	defer proxyMutex.Unlock()

	if !useProxy || len(proxyList) == 0 {
		return nil
	}

	for i := 0; i < len(proxyList); i++ {
		idx := int(atomic.AddInt32(&proxyIndex, 1)) % len(proxyList)
		if idx < 0 {
			idx = -idx
		}
		if proxyList[idx].Working {
			return &proxyList[idx]
		}
	}

	now := time.Now()
	for i := 0; i < len(proxyList); i++ {
		idx := int(atomic.AddInt32(&proxyIndex, 1)) % len(proxyList)
		if idx < 0 {
			idx = -idx
		}
		if !proxyList[idx].LastTest.IsZero() && now.Sub(proxyList[idx].LastTest) >= proxyCooldown {
			proxyList[idx].Working = true
			proxyList[idx].FailCount = 0
			proxyList[idx].LastTest = now
			return &proxyList[idx]
		}
	}
	return nil
}

// recordProxyResult implements a circuit breaker: after maxProxyConsecutiveFails
// consecutive failures, a proxy is automatically marked Working = false with a cooldown timestamp.
func recordProxyResult(p *Proxy, ok bool) {
	if p == nil {
		return
	}
	proxyMutex.Lock()
	defer proxyMutex.Unlock()

	if ok {
		p.FailCount = 0
		p.Working = true
		return
	}
	p.FailCount++
	if p.FailCount >= maxProxyConsecutiveFails && p.Working {
		p.Working = false
		p.LastTest = time.Now()
	}
}

// getHTTPClientWithProxy builds or reuses a cached high-concurrency HTTP client and returns the chosen proxy (if any).
// When proxy mode is enabled and no working proxy is available, it fails closed rather than falling back to direct IP.
func getHTTPClientWithProxy() (*http.Client, *Proxy) {
	connectIP := strings.TrimSpace(config.ConnectIP)
	if isProxyEnabled() {
		proxyMutex.Lock()
		attempts := len(proxyList)
		proxyMutex.Unlock()

		for i := 0; i < attempts; i++ {
			proxy := getNextProxy()
			if proxy == nil {
				break
			}
			proxyMutex.Lock()
			addr := proxy.Address
			user := proxy.Username
			pass := proxy.Password
			proxyMutex.Unlock()

			proxyURL, err := url.Parse(addr)
			if err != nil || proxyURL.Host == "" {
				proxyMutex.Lock()
				proxy.Working = false
				proxyMutex.Unlock()
				continue
			}
			if user != "" && pass != "" {
				proxyURL.User = url.UserPassword(user, pass)
			}
			cacheKey := proxyURL.String() + "|ip=" + connectIP
			proxyClientMu.Lock()
			cached, ok := proxyClientCache[cacheKey]
			if !ok {
				cached = &http.Client{
					Transport: buildHTTPTransport(proxyURL, connectIP, 0),
					Timeout:   6 * time.Second,
				}
				proxyClientCache[cacheKey] = cached
			}
			proxyClientMu.Unlock()
			return cached, proxy
		}
		return failClosedProxyClient, nil
	}

	cacheKey := "direct|ip=" + connectIP
	proxyClientMu.Lock()
	cached, ok := proxyClientCache[cacheKey]
	if !ok {
		cached = &http.Client{
			Transport: buildHTTPTransport(nil, connectIP, 0),
			Timeout:   6 * time.Second,
		}
		proxyClientCache[cacheKey] = cached
	}
	proxyClientMu.Unlock()
	return cached, nil
}

// getHTTPClient returns a high-concurrency HTTP client (with optional proxy).
func getHTTPClient() *http.Client {
	client, _ := getHTTPClientWithProxy()
	return client
}

// testProxy checks whether a proxy is reachable and responsive.
func testProxy(proxy Proxy) bool {
	proxyURL, err := url.Parse(proxy.Address)
	if err != nil {
		return false
	}
	if proxy.Username != "" && proxy.Password != "" {
		proxyURL.User = url.UserPassword(proxy.Username, proxy.Password)
	}
	client := &http.Client{
		Timeout:   5 * time.Second,
		Transport: buildHTTPTransport(proxyURL, "", 0),
	}

	start := time.Now()
	resp, err := client.Get("http://httpbin.org/ip")
	if err != nil {
		return false
	}
	defer resp.Body.Close()

	return time.Since(start) <= 3*time.Second
}

// checkProxyHealth concurrently probes all loaded proxies against checkURL,
// removes dead proxies, sorts live ones by lowest latency, and returns (alive, total).
func checkProxyHealth(checkURL string, workers int, timeout time.Duration) (int, int) {
	if strings.TrimSpace(checkURL) == "" {
		checkURL = "https://cp.cloudflare.com/generate_204"
	}
	if workers <= 0 {
		workers = 50
	}
	if timeout <= 0 {
		timeout = 4 * time.Second
	}

	proxyMutex.Lock()
	if len(proxyList) == 0 {
		proxyMutex.Unlock()
		warning("No proxies loaded to check.")
		return 0, 0
	}
	snapshot := make([]Proxy, len(proxyList))
	copy(snapshot, proxyList)
	proxyMutex.Unlock()

	info(fmt.Sprintf("🩺 Checking health of %d proxies (%d workers, target: %s)...", len(snapshot), workers, checkURL))

	type probeRes struct {
		proxy   Proxy
		ok      bool
		latency time.Duration
	}
	results := make([]probeRes, len(snapshot))
	sem := make(chan struct{}, workers)
	var wg sync.WaitGroup

	for i := range snapshot {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			p := snapshot[idx]
			proxyURL, err := url.Parse(p.Address)
			if err != nil {
				results[idx] = probeRes{proxy: p, ok: false}
				return
			}
			if p.Username != "" && p.Password != "" {
				proxyURL.User = url.UserPassword(p.Username, p.Password)
			}
			tr := buildHTTPTransport(proxyURL, "", 0)
			tr.DisableKeepAlives = true
			client := &http.Client{
				Timeout:   timeout,
				Transport: tr,
			}
			start := time.Now()
			resp, err := client.Get(checkURL)
			lat := time.Since(start)
			if err != nil {
				results[idx] = probeRes{proxy: p, ok: false}
				return
			}
			_ = resp.Body.Close()
			ok := resp.StatusCode >= 200 && resp.StatusCode < 500
			p.Working = ok
			p.FailCount = 0
			p.LastTest = time.Now()
			results[idx] = probeRes{proxy: p, ok: ok, latency: lat}
		}(i)
	}
	wg.Wait()

	var alive []probeRes
	for _, r := range results {
		if r.ok {
			alive = append(alive, r)
		}
	}
	sort.Slice(alive, func(i, j int) bool {
		return alive[i].latency < alive[j].latency
	})

	liveProxies := make([]Proxy, len(alive))
	for i, r := range alive {
		liveProxies[i] = r.proxy
	}

	proxyMutex.Lock()
	proxyList = liveProxies
	useProxy = len(liveProxies) > 0
	proxyMutex.Unlock()

	proxyClientMu.Lock()
	for _, c := range proxyClientCache {
		c.CloseIdleConnections()
	}
	proxyClientCache = make(map[string]*http.Client)
	proxyClientMu.Unlock()

	if len(alive) > 0 {
		success(fmt.Sprintf("Proxy health check: %d/%d alive (fastest: %dms, slowest: %dms)",
			len(alive), len(snapshot), alive[0].latency.Milliseconds(), alive[len(alive)-1].latency.Milliseconds()))
	} else {
		warning(fmt.Sprintf("Proxy health check: 0/%d proxies alive (proxies disabled)", len(snapshot)))
	}
	addResult(fmt.Sprintf("Proxy health check: %d/%d alive", len(alive), len(snapshot)))
	return len(alive), len(snapshot)
}

// validateAllProxies tests all loaded proxies concurrently.
func validateAllProxies() {
	checkProxyHealth("http://httpbin.org/ip", 50, 4*time.Second)
}

// parseProxyLine parses a single proxy line in formats:
// ip:port, http://ip:port, https://ip:port, socks5://ip:port,
// user:pass@ip:port, http://user:pass@ip:port, or ip:port:user:pass.
func parseProxyLine(raw string) (Proxy, bool) {
	line := strings.TrimSpace(raw)
	if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") {
		return Proxy{}, false
	}

	if !strings.Contains(line, "://") && !strings.Contains(line, "@") {
		parts := strings.Split(line, ":")
		if len(parts) == 4 {
			return Proxy{
				Address:  "http://" + parts[0] + ":" + parts[1],
				Username: parts[2],
				Password: parts[3],
				Type:     "http",
				Working:  true,
			}, true
		}
	}

	if !strings.Contains(line, "://") {
		line = "http://" + line
	}

	u, err := url.Parse(line)
	if err != nil || u.Host == "" {
		return Proxy{}, false
	}

	var user, pass string
	if u.User != nil {
		user = u.User.Username()
		pass, _ = u.User.Password()
		u.User = nil
	}

	pType := strings.ToLower(u.Scheme)
	if pType == "" {
		pType = "http"
	}

	return Proxy{
		Address:  u.String(),
		Username: user,
		Password: pass,
		Type:     pType,
		Working:  true,
	}, true
}

// parseProxiesData parses raw .txt or .json proxy payload into a slice of Proxy.
func parseProxiesData(data []byte, sourceHint string) ([]Proxy, error) {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" {
		return nil, fmt.Errorf("proxy source '%s' is empty", sourceHint)
	}

	var loaded []Proxy
	isJSON := strings.EqualFold(filepath.Ext(sourceHint), ".json") ||
		strings.HasPrefix(trimmed, "[") || strings.HasPrefix(trimmed, "{")

	if isJSON {
		type jsonProxy struct {
			Address  string `json:"address"`
			Username string `json:"username,omitempty"`
			Password string `json:"password,omitempty"`
			Type     string `json:"type"`
			Country  string `json:"country,omitempty"`
			Working  *bool  `json:"working,omitempty"`
		}
		convert := func(jp jsonProxy) (Proxy, bool) {
			if strings.TrimSpace(jp.Address) == "" {
				return Proxy{}, false
			}
			p, ok := parseProxyLine(jp.Address)
			if !ok {
				return Proxy{}, false
			}
			if jp.Username != "" {
				p.Username = jp.Username
			}
			if jp.Password != "" {
				p.Password = jp.Password
			}
			if jp.Type != "" {
				p.Type = jp.Type
			}
			p.Country = jp.Country
			if jp.Working != nil {
				p.Working = *jp.Working
			} else {
				p.Working = true
			}
			return p, true
		}

		var arr []jsonProxy
		if err := json.Unmarshal([]byte(trimmed), &arr); err == nil {
			for _, jp := range arr {
				if p, ok := convert(jp); ok {
					loaded = append(loaded, p)
				}
			}
		} else {
			var strArr []string
			if err := json.Unmarshal([]byte(trimmed), &strArr); err == nil {
				for _, s := range strArr {
					if p, ok := parseProxyLine(s); ok {
						loaded = append(loaded, p)
					}
				}
			} else {
				var wrapper struct {
					Proxies []jsonProxy `json:"proxies"`
				}
				if err := json.Unmarshal([]byte(trimmed), &wrapper); err != nil {
					return nil, fmt.Errorf("invalid JSON proxy data: %v", err)
				}
				for _, jp := range wrapper.Proxies {
					if p, ok := convert(jp); ok {
						loaded = append(loaded, p)
					}
				}
			}
		}
	} else {
		lines := strings.Split(string(data), "\n")
		for _, line := range lines {
			if p, ok := parseProxyLine(line); ok {
				loaded = append(loaded, p)
			}
		}
	}

	if len(loaded) == 0 {
		return nil, fmt.Errorf("no valid proxies found in '%s'", sourceHint)
	}
	return loaded, nil
}

func appendLoadedProxies(loaded []Proxy, source string) {
	proxyMutex.Lock()
	proxyList = append(proxyList, loaded...)
	useProxy = true
	total := len(proxyList)
	proxyMutex.Unlock()

	success(fmt.Sprintf("Loaded %d proxies from '%s' (total: %d)", len(loaded), source, total))
	addResult(fmt.Sprintf("Loaded %d proxies from %s (total: %d)", len(loaded), source, total))
}

// loadProxiesFromURL downloads and parses a .txt or .json proxy list directly from an HTTP/HTTPS URL.
func loadProxiesFromURL(rawURL string) error {
	rawURL = strings.TrimSpace(rawURL)
	parsed, err := url.Parse(rawURL)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return fmt.Errorf("invalid proxy URL '%s': must start with http:// or https://", rawURL)
	}

	info(fmt.Sprintf("Downloading proxies from %s...", rawURL))
	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Get(rawURL)
	if err != nil {
		return fmt.Errorf("failed to download proxies: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("server returned HTTP %d from %s", resp.StatusCode, rawURL)
	}

	data, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return fmt.Errorf("failed to read response body: %v", err)
	}

	loaded, err := parseProxiesData(data, parsed.Path)
	if err != nil {
		return err
	}
	appendLoadedProxies(loaded, rawURL)
	proxyMutex.Lock()
	proxySourceKind = "url"
	proxySourceValue = rawURL
	proxyMutex.Unlock()
	return nil
}

// refreshActiveProxies reloads proxies from the most recently configured source (Proxifly, URL, or file).
func refreshActiveProxies() error {
	proxyMutex.Lock()
	kind := proxySourceKind
	val := proxySourceValue
	proxyMutex.Unlock()

	switch kind {
	case "url":
		if val == "" {
			return nil
		}
		proxyMutex.Lock()
		proxyList = nil
		proxyMutex.Unlock()
		return loadProxiesFromURL(val)
	case "file":
		if val == "" {
			return nil
		}
		proxyMutex.Lock()
		proxyList = nil
		proxyMutex.Unlock()
		return loadProxiesFromFile(val)
	case "manual":
		return nil
	default:
		proto := val
		if proto == "" {
			proto = protocolType
		}
		return updateProxyList(proto)
	}
}

// loadProxiesFromFile loads proxies from a .txt or .json file (or URL if prefixed with http(s)://).
func loadProxiesFromFile(filename string) error {
	trimmedName := strings.TrimSpace(filename)
	if strings.HasPrefix(strings.ToLower(trimmedName), "http://") || strings.HasPrefix(strings.ToLower(trimmedName), "https://") {
		return loadProxiesFromURL(trimmedName)
	}

	if !Exists(filename) {
		return fmt.Errorf("file '%s' not found", filename)
	}

	data, err := os.ReadFile(filename)
	if err != nil {
		return fmt.Errorf("failed to read file: %v", err)
	}

	loaded, err := parseProxiesData(data, filename)
	if err != nil {
		return err
	}
	appendLoadedProxies(loaded, filename)
	proxyMutex.Lock()
	proxySourceKind = "file"
	proxySourceValue = filename
	proxyMutex.Unlock()
	return nil
}

// disableProxies clears active proxies, closes cached proxy clients, and persists disabled state.
func disableProxies() {
	proxyMutex.Lock()
	useProxy = false
	proxyList = nil
	proxyMutex.Unlock()

	proxyClientMu.Lock()
	for _, c := range proxyClientCache {
		c.CloseIdleConnections()
	}
	proxyClientCache = make(map[string]*http.Client)
	proxyClientMu.Unlock()

	if len(config.ProxyList) > 0 {
		config.ProxyList = nil
		if activeConfigPath != "" {
			_ = saveConfig(activeConfigPath)
		}
	}
	info("Proxies disabled.")
}

// configureProxy shows the interactive proxy configuration menu.
func configureProxy() {
	for {
		proxyMutex.Lock()
		active := useProxy && len(proxyList) > 0
		count := len(proxyList)
		proxyMutex.Unlock()

		printColor(colorYellow, "\nProxy Configuration:\n")
		if active {
			printColor(colorGreen, fmt.Sprintf("Status: ENABLED (%d proxies active)\n", count))
		} else {
			printColor(colorRed, "Status: DISABLED (0 active proxies)\n")
		}
		printColor(colorYellow, "1. Auto-load from Proxifly\n")
		printColor(colorYellow, "2. Manual proxy input\n")
		printColor(colorYellow, "3. Load from file (.txt / .json)\n")
		printColor(colorYellow, "4. Load from URL (http/https .txt / .json)\n")
		if active {
			printColor(colorYellow, "5. Disable proxies\n")
			printColor(colorYellow, "6. Back to Main Menu\n")
		} else {
			printColor(colorYellow, "5. Back to Main Menu\n")
		}

		maxChoice := 5
		if active {
			maxChoice = 6
		}
		choice := validateInt(fmt.Sprintf("Choice (1-%d): ", maxChoice), 1, maxChoice)

		switch choice {
		case 1:
			printColor(colorYellow, "Select proxy type:\n")
			printColor(colorYellow, "1. All\n2. HTTP\n3. SOCKS4\n4. SOCKS5\n")
			pChoice := validateInt("Choice (1-4): ", 1, 4)
			types := []string{"all", "http", "socks4", "socks5"}
			protocolType = types[pChoice-1]
			if err := updateProxyList(protocolType); err != nil {
				errorMsg(fmt.Sprintf("Failed to load proxies: %v", err))
			} else {
				hc := strings.ToLower(strings.TrimSpace(readLine("Run health check on loaded proxies now? (y/n): ")))
				if hc == "y" || hc == "yes" {
					checkProxyHealth("https://cp.cloudflare.com/generate_204", 50, 4*time.Second)
				}
			}

		case 2:
			addr := readLine("Proxy address (e.g. 127.0.0.1:8080 or socks5://user:pass@127.0.0.1:1080): ")
			p, ok := parseProxyLine(addr)
			if !ok {
				errorMsg("Invalid proxy address")
				continue
			}
			proxyMutex.Lock()
			proxyList = append(proxyList, p)
			useProxy = true
			proxySourceKind = "manual"
			proxyMutex.Unlock()
			success("Proxy added.")

		case 3:
			filename := readLine("Filename (.txt or .json): ")
			if err := loadProxiesFromFile(filename); err != nil {
				errorMsg(fmt.Sprintf("Failed to load proxies: %v", err))
			}

		case 4:
			rawURL := readLine("Proxy list URL (http/https): ")
			if err := loadProxiesFromURL(rawURL); err != nil {
				errorMsg(fmt.Sprintf("Failed to load proxies from URL: %v", err))
			}

		case 5:
			if active {
				disableProxies()
				continue
			}
			return

		case 6:
			return
		}
	}
}
