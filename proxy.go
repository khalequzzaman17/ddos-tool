package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const maxProxyConsecutiveFails = 3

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

// updateProxyList refreshes the in-memory proxyList from Proxifly.
func updateProxyList(protocol string) error {
	proxies, err := loadProxiesFromProxifly(protocol)
	if err != nil {
		return err
	}

	proxyMutex.Lock()
	defer proxyMutex.Unlock()

	proxyList = make([]Proxy, 0, len(proxies))
	for _, p := range proxies {
		proxy := Proxy{
			Address: p,
			Type:    protocol,
			Working: true,
		}
		if protocol == "socks4" || protocol == "socks5" {
			proxy.Address = protocol + "://" + p
		} else if !strings.Contains(p, "://") {
			proxy.Address = "http://" + p
		}
		proxyList = append(proxyList, proxy)
	}

	lastUpdate = time.Now()
	useProxy = true
	success(fmt.Sprintf("Loaded %d proxies (type: %s)", len(proxyList), protocol))
	addResult(fmt.Sprintf("Loaded %d proxies (type: %s)", len(proxyList), protocol))
	return nil
}

// hasActiveProxies safely checks whether proxy mode is enabled and at least one proxy is loaded.
func hasActiveProxies() bool {
	proxyMutex.Lock()
	defer proxyMutex.Unlock()
	return useProxy && len(proxyList) > 0
}

// getNextProxy returns the next working proxy using round-robin, or nil if none are working.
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
	return nil
}

// recordProxyResult implements a circuit breaker: after maxProxyConsecutiveFails
// consecutive failures, a proxy is automatically marked Working = false.
func recordProxyResult(p *Proxy, ok bool) {
	if p == nil {
		return
	}
	proxyMutex.Lock()
	defer proxyMutex.Unlock()

	if ok {
		p.FailCount = 0
		return
	}
	p.FailCount++
	if p.FailCount >= maxProxyConsecutiveFails && p.Working {
		p.Working = false
	}
}

// getHTTPClientWithProxy builds a high-concurrency HTTP client and returns the chosen proxy (if any).
func getHTTPClientWithProxy() (*http.Client, *Proxy) {
	dialer := &net.Dialer{
		Timeout:   5 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	transport := &http.Transport{
		DialContext:         dialer.DialContext,
		MaxIdleConns:        500,
		MaxIdleConnsPerHost: 500,
		IdleConnTimeout:     30 * time.Second,
		ForceAttemptHTTP2:   true,
	}

	var chosen *Proxy
	if useProxy && len(proxyList) > 0 {
		if proxy := getNextProxy(); proxy != nil {
			proxyMutex.Lock()
			addr := proxy.Address
			user := proxy.Username
			pass := proxy.Password
			proxyMutex.Unlock()

			if proxyURL, err := url.Parse(addr); err == nil {
				if user != "" && pass != "" {
					proxyURL.User = url.UserPassword(user, pass)
				}
				transport.Proxy = http.ProxyURL(proxyURL)
				chosen = proxy
			}
		}
	}

	return &http.Client{
		Transport: transport,
		Timeout:   5 * time.Second,
	}, chosen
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
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			Proxy: http.ProxyURL(proxyURL),
		},
	}

	start := time.Now()
	resp, err := client.Get("http://httpbin.org/ip")
	if err != nil {
		return false
	}
	defer resp.Body.Close()

	return time.Since(start) <= 3*time.Second
}

// validateAllProxies tests all loaded proxies concurrently.
func validateAllProxies() {
	proxyMutex.Lock()
	if len(proxyList) == 0 {
		proxyMutex.Unlock()
		warning("No proxies loaded to validate.")
		return
	}
	snapshot := make([]Proxy, len(proxyList))
	copy(snapshot, proxyList)
	proxyMutex.Unlock()

	info(fmt.Sprintf("Validating %d proxies...", len(snapshot)))

	results := make([]bool, len(snapshot))
	checkedAt := make([]time.Time, len(snapshot))
	var wg sync.WaitGroup
	var validCount int32 = 0

	for i := range snapshot {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			ok := testProxy(snapshot[idx])
			results[idx] = ok
			checkedAt[idx] = time.Now()
			if ok {
				atomic.AddInt32(&validCount, 1)
			}
		}(i)
	}

	wg.Wait()

	proxyMutex.Lock()
	for i := range snapshot {
		if i < len(proxyList) && proxyList[i].Address == snapshot[i].Address {
			proxyList[i].Working = results[i]
			proxyList[i].LastTest = checkedAt[i]
			if results[i] {
				proxyList[i].FailCount = 0
			}
		}
	}
	proxyMutex.Unlock()

	success(fmt.Sprintf("%d/%d proxies are working", validCount, len(snapshot)))
	addResult(fmt.Sprintf("Proxy validation: %d/%d working", validCount, len(snapshot)))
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

// loadProxiesFromFile loads proxies from a .txt or .json file.
func loadProxiesFromFile(filename string) error {
	if !Exists(filename) {
		return fmt.Errorf("file '%s' not found", filename)
	}

	data, err := os.ReadFile(filename)
	if err != nil {
		return fmt.Errorf("failed to read file: %v", err)
	}

	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" {
		return fmt.Errorf("proxy file '%s' is empty", filename)
	}

	var loaded []Proxy
	isJSON := strings.EqualFold(filepath.Ext(filename), ".json") ||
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
					return fmt.Errorf("invalid JSON proxy file: %v", err)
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
		return fmt.Errorf("no valid proxies found in '%s'", filename)
	}

	proxyMutex.Lock()
	proxyList = append(proxyList, loaded...)
	useProxy = true
	total := len(proxyList)
	proxyMutex.Unlock()

	success(fmt.Sprintf("Loaded %d proxies from '%s' (total: %d)", len(loaded), filename, total))
	return nil
}

// configureProxy shows the interactive proxy configuration menu.
func configureProxy() {
	printColor(colorYellow, "\nProxy Configuration:\n")
	printColor(colorYellow, "1. Auto-load from Proxifly\n")
	printColor(colorYellow, "2. Manual proxy input\n")
	printColor(colorYellow, "3. Load from file (.txt / .json)\n")
	printColor(colorYellow, "4. Disable proxies\n")

	choice := validateInt("Choice (1-4): ", 1, 4)

	switch choice {
	case 1:
		printColor(colorYellow, "Select proxy type:\n")
		printColor(colorYellow, "1. All\n2. HTTP\n3. SOCKS4\n4. SOCKS5\n")
		pChoice := validateInt("Choice (1-4): ", 1, 4)
		types := []string{"all", "http", "socks4", "socks5"}
		protocolType = types[pChoice-1]
		if err := updateProxyList(protocolType); err != nil {
			errorMsg(fmt.Sprintf("Failed to load proxies: %v", err))
		}

	case 2:
		addr := readLine("Proxy address (e.g. 127.0.0.1:8080 or socks5://user:pass@127.0.0.1:1080): ")
		p, ok := parseProxyLine(addr)
		if !ok {
			errorMsg("Invalid proxy address")
			return
		}
		proxyMutex.Lock()
		proxyList = append(proxyList, p)
		useProxy = true
		proxyMutex.Unlock()
		success("Proxy added.")

	case 3:
		filename := readLine("Filename (.txt or .json): ")
		if err := loadProxiesFromFile(filename); err != nil {
			errorMsg(fmt.Sprintf("Failed to load proxies: %v", err))
		}

	case 4:
		proxyMutex.Lock()
		useProxy = false
		proxyList = nil
		proxyMutex.Unlock()
		info("Proxies disabled.")
	}
}
