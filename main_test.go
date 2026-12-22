package main

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestScopeGuardDisabledByDefault(t *testing.T) {
	orig := config
	defer func() { config = orig }()

	config = Config{ScopeGuardEnabled: false}
	if ok, _ := isTargetAllowed("8.8.8.8"); !ok {
		t.Fatal("expected public IP to be allowed when ScopeGuardEnabled is false")
	}
	if ok, _ := isTargetAllowed("https://example.com/api"); !ok {
		t.Fatal("expected URL to be allowed when ScopeGuardEnabled is false")
	}
}

func TestScopeGuardEnabledAllowlistAndPrivate(t *testing.T) {
	orig := config
	defer func() { config = orig }()

	config = Config{
		ScopeGuardEnabled: true,
		AllowPrivateOnly:  true,
		AllowedCIDRs:      []string{"203.0.113.0/24", "198.51.100.5"},
	}

	if ok, reason := isTargetAllowed("192.168.1.50"); !ok {
		t.Fatalf("expected private IP to be allowed, got: %s", reason)
	}
	if ok, reason := isTargetAllowed("http://203.0.113.42:8080/test"); !ok {
		t.Fatalf("expected allowlisted client IP URL to be allowed, got: %s", reason)
	}
	if ok, reason := isTargetAllowed("198.51.100.5"); !ok {
		t.Fatalf("expected single allowlisted IP to be allowed, got: %s", reason)
	}
	if ok, _ := isTargetAllowed("8.8.8.8"); ok {
		t.Fatal("expected non-allowlisted public IP to be blocked when ScopeGuardEnabled is true")
	}
}

func TestParsePortsSpec(t *testing.T) {
	ports, err := parsePortsSpec("80, 443, 20-22")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	want := []int{20, 21, 22, 80, 443}
	if len(ports) != len(want) {
		t.Fatalf("got %v, want %v", ports, want)
	}
	for i := range want {
		if ports[i] != want[i] {
			t.Fatalf("got %v, want %v", ports, want)
		}
	}

	common, err := parsePortsSpec("common")
	if err != nil || len(common) == 0 {
		t.Fatalf("expected common ports, got err=%v len=%d", err, len(common))
	}

	if _, err := parsePortsSpec("100-50"); err == nil {
		t.Fatal("expected error for inverted port range")
	}
}

func TestComputeLatencySummary(t *testing.T) {
	samples := []float64{10, 20, 30, 40, 50, 60, 70, 80, 90, 100}
	s := computeLatencySummary(samples)
	if s.Count != 10 {
		t.Fatalf("expected count 10, got %d", s.Count)
	}
	if s.MinMs != 10 || s.MaxMs != 100 || s.AvgMs != 55 {
		t.Fatalf("unexpected min/avg/max: %+v", s)
	}
	if s.P50Ms != 50 || s.P95Ms != 100 || s.P99Ms != 100 {
		t.Fatalf("unexpected percentiles: %+v", s)
	}
}

func TestRateLimiterRampAndCancel(t *testing.T) {
	rl := NewRateLimiter(100, 10)
	initial := rl.currentTargetRPS()
	if initial < 9 || initial > 20 {
		t.Fatalf("expected initial ramped RPS near 10%% of 100, got %.2f", initial)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if rl.Wait(ctx) {
		t.Fatal("expected Wait to return false on cancelled context")
	}
}

func TestExportReportFormats(t *testing.T) {
	tmp := t.TempDir()

	resetLiveMetrics("127.0.0.1:8080", "http")
	updateStats(5, 2560)
	recordLatency(12 * time.Millisecond)
	recordHTTPStatus(200)
	finishLiveMetrics()

	scanResultsMu.Lock()
	lastScanResults = []PortScanResult{{Target: "127.0.0.1", Port: 8080, State: "open", Service: "HTTP-Proxy", Banner: "HTTP/1.1 200 OK"}}
	scanResultsMu.Unlock()

	jsonPath := filepath.Join(tmp, "report.json")
	if err := exportReport(jsonPath); err != nil {
		t.Fatalf("json export failed: %v", err)
	}
	data, err := os.ReadFile(jsonPath)
	if err != nil {
		t.Fatalf("read json failed: %v", err)
	}
	var parsed FullTestReport
	if err := json.Unmarshal(data, &parsed); err != nil {
		t.Fatalf("invalid json report: %v", err)
	}
	if parsed.Metrics == nil || parsed.Metrics.PacketsSent != 5 {
		t.Fatalf("unexpected metrics in json report: %+v", parsed.Metrics)
	}

	csvPath := filepath.Join(tmp, "report.csv")
	if err := exportReport(csvPath); err != nil {
		t.Fatalf("csv export failed: %v", err)
	}
	csvBytes, _ := os.ReadFile(csvPath)
	if !strings.Contains(string(csvBytes), "PortScan,127.0.0.1:8080") {
		t.Fatalf("csv missing port scan row: %s", string(csvBytes))
	}

	mdPath := filepath.Join(tmp, "report.md")
	if err := exportReport(mdPath); err != nil {
		t.Fatalf("md export failed: %v", err)
	}
	mdBytes, _ := os.ReadFile(mdPath)
	if !strings.Contains(string(mdBytes), "# Network Test Report") {
		t.Fatalf("md missing heading: %s", string(mdBytes))
	}
}

func TestHTTPProfilesAndWAFMetrics(t *testing.T) {
	req, _ := http.NewRequest(http.MethodGet, "https://example.com", nil)
	applyHTTPProfile(req, ProfileBrowser, "", 0)
	if !strings.Contains(req.Header.Get("User-Agent"), "Mozilla/5.0") {
		t.Fatalf("expected browser UA, got %q", req.Header.Get("User-Agent"))
	}

	reqSEO, _ := http.NewRequest(http.MethodGet, "https://example.com", nil)
	applyHTTPProfile(reqSEO, ProfileSEOBot, "", 0)
	if reqSEO.Header.Get("User-Agent") == "" {
		t.Fatal("expected non-empty SEO bot UA")
	}

	reqAI, _ := http.NewRequest(http.MethodGet, "https://example.com", nil)
	applyHTTPProfile(reqAI, ProfileAIBot, "", 0)
	if reqAI.Header.Get("User-Agent") == "" {
		t.Fatal("expected non-empty AI bot UA")
	}

	reqCustom, _ := http.NewRequest(http.MethodGet, "https://example.com", nil)
	applyHTTPProfile(reqCustom, ProfileCustom, "MyCustomAgent/1.0", 0)
	if reqCustom.Header.Get("User-Agent") != "MyCustomAgent/1.0" {
		t.Fatalf("expected custom UA, got %q", reqCustom.Header.Get("User-Agent"))
	}

	// Test parseAgentSelection with mixed numbers and IDs
	ids, err := parseAgentSelection("1, gptbot, claudebot")
	if err != nil || len(ids) != 3 {
		t.Fatalf("expected 3 parsed agent IDs, got ids=%v err=%v", ids, err)
	}
	if _, err := parseAgentSelection("nonexistent-bot"); err == nil {
		t.Fatal("expected error for unknown agent ID")
	}

	// Test multi-agent round-robin selection
	orig := config
	defer func() { config = orig }()
	config.SelectedAgents = []string{"gptbot", "googlebot"}
	config.AgentOrder = "round-robin"

	req0, _ := http.NewRequest(http.MethodGet, "https://example.com", nil)
	applyHTTPProfile(req0, ProfileMulti, "", 0)
	req1, _ := http.NewRequest(http.MethodGet, "https://example.com", nil)
	applyHTTPProfile(req1, ProfileMulti, "", 1)
	if !strings.Contains(req0.Header.Get("User-Agent"), "Googlebot") || !strings.Contains(req1.Header.Get("User-Agent"), "GPTBot") {
		t.Fatalf("unexpected round-robin UAs: %q, %q", req0.Header.Get("User-Agent"), req1.Header.Get("User-Agent"))
	}

	// Test random-all pool size
	allPool := resolveAgentPool(ProfileRandomAll, nil)
	if len(allPool) < 40 {
		t.Fatalf("expected at least 40 agents in random-all pool, got %d", len(allPool))
	}

	resetLiveMetrics("https://example.com", "http")
	recordHTTPResponse(&http.Response{
		StatusCode: 429,
		Header: http.Header{
			"Cf-Ray":       []string{"8abc123-DAC"},
			"Cf-Mitigated": []string{"challenge"},
			"Server":       []string{"cloudflare"},
		},
	})
	recordHTTPResponse(&http.Response{
		StatusCode: 403,
		Header:     http.Header{"Server": []string{"cloudflare"}},
	})
	snap := finishLiveMetrics()
	if snap.Status429 != 1 || snap.Status403 != 1 || snap.CFMitigated != 1 || snap.CloudflareHits != 2 {
		t.Fatalf("unexpected WAF/CF counters: %+v", snap)
	}
}

func TestResolveTargetAndCacheBust(t *testing.T) {
	ip, err := resolveTargetToIP("127.0.0.1")
	if err != nil || ip != "127.0.0.1" {
		t.Fatalf("expected 127.0.0.1, got %q err=%v", ip, err)
	}
	ip2, err := resolveTargetToIP("http://127.0.0.1:8080/health")
	if err != nil || ip2 != "127.0.0.1" {
		t.Fatalf("expected 127.0.0.1 from URL, got %q err=%v", ip2, err)
	}

	u1 := buildHTTPTargetURL("https://example.com/api", nil, false, 1)
	if u1 != "https://example.com/api" {
		t.Fatalf("unexpected URL without cacheBust: %q", u1)
	}
	u2 := buildHTTPTargetURL("https://example.com/api", nil, true, 7)
	if !strings.HasPrefix(u2, "https://example.com/api?_cb=") || !strings.HasSuffix(u2, "_7") {
		t.Fatalf("unexpected cache-busted URL: %q", u2)
	}
	u3 := buildHTTPTargetURL("https://example.com/api?v=1", nil, true, 9)
	if !strings.Contains(u3, "&_cb=") {
		t.Fatalf("expected &_cb= for URL with existing query, got %q", u3)
	}

	paths, err := parsePathsSpec("/, login, /api?v=2")
	if err != nil || len(paths) != 3 {
		t.Fatalf("unexpected parsePathsSpec: %v err=%v", paths, err)
	}
	u4 := buildHTTPTargetURL("https://example.com", paths, false, 1)
	if u4 != "https://example.com/login" {
		t.Fatalf("expected rotated /login path, got %q", u4)
	}
	u5 := buildHTTPTargetURL("https://example.com", paths, true, 2)
	if !strings.Contains(u5, "https://example.com/api?v=2&_cb=") {
		t.Fatalf("expected /api?v=2&_cb=..., got %q", u5)
	}
}

func TestProxyFileParsingAndLoading(t *testing.T) {
	tmp := t.TempDir()

	// Reset global proxy state
	origList := proxyList
	origUse := useProxy
	defer func() {
		proxyList = origList
		useProxy = origUse
	}()

	proxyList = nil
	useProxy = false

	txtPath := filepath.Join(tmp, "proxies.txt")
	txtContent := strings.Join([]string{
		"# comment line",
		"// another comment",
		"192.168.1.10:8080",
		"https://10.0.0.2:8443",
		"socks5://user1:pass1@127.0.0.1:1080",
		"203.0.113.5:3128:alice:secret",
	}, "\n")
	if err := os.WriteFile(txtPath, []byte(txtContent), 0644); err != nil {
		t.Fatal(err)
	}
	if err := loadProxiesFromFile(txtPath); err != nil {
		t.Fatalf("loadProxiesFromFile txt failed: %v", err)
	}
	if len(proxyList) != 4 || !useProxy {
		t.Fatalf("expected 4 proxies and useProxy=true, got %d (useProxy=%t)", len(proxyList), useProxy)
	}
	if proxyList[0].Address != "http://192.168.1.10:8080" || proxyList[0].Type != "http" {
		t.Fatalf("unexpected proxy[0]: %+v", proxyList[0])
	}
	if proxyList[2].Address != "socks5://127.0.0.1:1080" || proxyList[2].Username != "user1" || proxyList[2].Password != "pass1" || proxyList[2].Type != "socks5" {
		t.Fatalf("unexpected proxy[2]: %+v", proxyList[2])
	}
	if proxyList[3].Address != "http://203.0.113.5:3128" || proxyList[3].Username != "alice" || proxyList[3].Password != "secret" {
		t.Fatalf("unexpected proxy[3]: %+v", proxyList[3])
	}

	proxyList = nil
	useProxy = false
	jsonPath := filepath.Join(tmp, "proxies.json")
	jsonContent := `[{"address":"http://198.51.100.10:8080","username":"u","password":"p","type":"http"}]`
	if err := os.WriteFile(jsonPath, []byte(jsonContent), 0644); err != nil {
		t.Fatal(err)
	}
	if err := loadProxiesFromFile(jsonPath); err != nil {
		t.Fatalf("loadProxiesFromFile json failed: %v", err)
	}
	if len(proxyList) != 1 || !proxyList[0].Working || proxyList[0].Username != "u" {
		t.Fatalf("unexpected json proxy: %+v", proxyList)
	}
}

func TestCloudflareIPAndProxyCircuitBreaker(t *testing.T) {
	if !isCloudflareIP(net.ParseIP("104.16.1.1")) {
		t.Fatal("expected 104.16.1.1 to be recognized as Cloudflare IP")
	}
	if !isCloudflareIP(net.ParseIP("2606:4700::1")) {
		t.Fatal("expected 2606:4700::1 to be recognized as Cloudflare IPv6")
	}
	if isCloudflareIP(net.ParseIP("8.8.8.8")) {
		t.Fatal("expected 8.8.8.8 not to be a Cloudflare IP")
	}

	origList := proxyList
	origUse := useProxy
	defer func() {
		proxyList = origList
		useProxy = origUse
	}()

	proxyList = []Proxy{
		{Address: "http://127.0.0.1:9001", Working: true},
		{Address: "http://127.0.0.1:9002", Working: true},
	}
	useProxy = true

	// 3 consecutive failures should trip the circuit breaker on proxyList[0]
	for i := 0; i < maxProxyConsecutiveFails; i++ {
		recordProxyResult(&proxyList[0], false)
	}
	if proxyList[0].Working {
		t.Fatal("expected proxyList[0] to be marked Working=false after 3 failures")
	}
	next := getNextProxy()
	if next == nil || next.Address != "http://127.0.0.1:9002" {
		t.Fatalf("expected getNextProxy to skip dead proxy and return :9002, got %+v", next)
	}
}

func TestCloudflareCIDRAutoFetchAnd24hCache(t *testing.T) {
	tmp := t.TempDir()
	origV4, origV6, origFile := cfIPv4URL, cfIPv6URL, cfCIDRFile
	cfCIDRsMu.RLock()
	origCIDRs := append([]string(nil), cloudflareCIDRs...)
	cfCIDRsMu.RUnlock()
	defer func() {
		cfIPv4URL, cfIPv6URL, cfCIDRFile = origV4, origV6, origFile
		cfCIDRsMu.Lock()
		cloudflareCIDRs = origCIDRs
		cfCIDRsMu.Unlock()
	}()

	var hits int32
	v4Body := "198.51.100.0/24\n"
	srvV4 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		_, _ = w.Write([]byte(v4Body))
	}))
	defer srvV4.Close()

	srvV6 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("2001:db8:cf::/48\n"))
	}))
	defer srvV6.Close()

	cfIPv4URL = srvV4.URL
	cfIPv6URL = srvV6.URL
	cfCIDRFile = filepath.Join(tmp, "cloudflare_ips.json")

	// 1. First call creates cache file
	if err := ensureCloudflareCIDRs(false); err != nil {
		t.Fatalf("initial ensureCloudflareCIDRs failed: %v", err)
	}
	if atomic.LoadInt32(&hits) != 1 {
		t.Fatalf("expected 1 fetch hit, got %d", hits)
	}
	if !isCloudflareIP(net.ParseIP("198.51.100.42")) {
		t.Fatal("expected fetched CIDR 198.51.100.0/24 to be active")
	}

	// 2. Within 24h and force=false, should NOT hit HTTP server
	if err := ensureCloudflareCIDRs(false); err != nil {
		t.Fatalf("cached ensureCloudflareCIDRs failed: %v", err)
	}
	if atomic.LoadInt32(&hits) != 1 {
		t.Fatalf("expected cached call not to fetch, got %d hits", hits)
	}

	// 3. Force refresh with updated CIDR updates file and active list
	v4Body = "198.51.100.0/24\n203.0.113.0/24\n"
	if err := ensureCloudflareCIDRs(true); err != nil {
		t.Fatalf("forced ensureCloudflareCIDRs failed: %v", err)
	}
	if atomic.LoadInt32(&hits) != 2 {
		t.Fatalf("expected 2 fetch hits after force, got %d", hits)
	}
	if !isCloudflareIP(net.ParseIP("203.0.113.10")) {
		t.Fatal("expected updated CIDR 203.0.113.0/24 to be active")
	}
}

func TestHTMLExportAndReportDiff(t *testing.T) {
	tmp := t.TempDir()

	resetLiveMetrics("https://example.com", "http-get")
	updateStats(10, 5120)
	recordLatency(20 * time.Millisecond)
	recordHTTPStatus(200)
	finishLiveMetrics()

	oldJSON := filepath.Join(tmp, "old.json")
	if err := exportReport(oldJSON); err != nil {
		t.Fatalf("old json export failed: %v", err)
	}

	htmlPath := filepath.Join(tmp, "report.html")
	if err := exportReport(htmlPath); err != nil {
		t.Fatalf("html export failed: %v", err)
	}
	htmlBytes, _ := os.ReadFile(htmlPath)
	if !strings.Contains(string(htmlBytes), "<!DOCTYPE html>") || !strings.Contains(string(htmlBytes), "Network Test Report") {
		t.Fatalf("unexpected HTML export: %s", string(htmlBytes))
	}

	resetLiveMetrics("https://example.com", "http-get")
	updateStats(25, 12800)
	recordLatency(10 * time.Millisecond)
	recordHTTPStatus(429)
	finishLiveMetrics()

	newJSON := filepath.Join(tmp, "new.json")
	if err := exportReport(newJSON); err != nil {
		t.Fatalf("new json export failed: %v", err)
	}

	if err := diffReports(oldJSON, newJSON); err != nil {
		t.Fatalf("diffReports failed: %v", err)
	}
}

func TestLoadModesHelpers(t *testing.T) {
	// Weighted scenario
	steps, err := parseWeightedScenario("60:GET:/,30:GET:/api,10:POST:/login")
	if err != nil || len(steps) != 3 {
		t.Fatalf("unexpected scenario parse: %v err=%v", steps, err)
	}
	if s := pickWeightedStep(steps, 0); s.Path != "/" || s.Method != http.MethodGet {
		t.Fatalf("expected / GET at seq 0, got %+v", s)
	}
	if s := pickWeightedStep(steps, 65); s.Path != "/api" {
		t.Fatalf("expected /api at seq 65, got %+v", s)
	}
	if s := pickWeightedStep(steps, 95); s.Path != "/login" || s.Method != http.MethodPost {
		t.Fatalf("expected /login POST at seq 95, got %+v", s)
	}
	if _, err := parseWeightedScenario("bad"); err == nil {
		t.Fatal("expected error for invalid scenario spec")
	}

	// DNS query builder
	pkt := buildDNSQuery("example.com", parseDNSQType("AAAA"), 0x1234)
	if len(pkt) < 17 || pkt[0] != 0x12 || pkt[1] != 0x34 {
		t.Fatalf("unexpected DNS query packet: len=%d", len(pkt))
	}

	// WebSocket masked text frame
	frame := buildWSMaskedTextFrame([]byte("hello"))
	if len(frame) != 2+4+5 || frame[0] != 0x81 || (frame[1]&0x80) == 0 {
		t.Fatalf("unexpected WS frame header: %v", frame)
	}

	// Burst rate limiter
	orig := config
	defer func() { config = orig }()
	config.BurstEnabled = true
	config.BurstWindowSec = 5
	config.BurstCooldownSec = 10
	rl := NewRateLimiter(100, 0)
	if got := rl.currentTargetRPS(); got != 100 {
		t.Fatalf("expected burst peak 100 RPS, got %.2f", got)
	}
}
