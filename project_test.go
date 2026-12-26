package main

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// 1. scope_guard.go
func TestProjectScopeGuard(t *testing.T) {
	orig := config
	defer func() { config = orig }()

	config = Config{ScopeGuardEnabled: false}
	if ok, _ := isTargetAllowed("8.8.8.8"); !ok {
		t.Fatal("expected public IP allowed when ScopeGuard disabled")
	}

	config = Config{
		ScopeGuardEnabled: true,
		AllowPrivateOnly:  true,
		AllowedCIDRs:      []string{"203.0.113.0/24", "198.51.100.5"},
	}
	if ok, reason := isTargetAllowed("192.168.1.50"); !ok {
		t.Fatalf("expected private IP allowed: %s", reason)
	}
	if ok, reason := isTargetAllowed("http://203.0.113.42:8080/test"); !ok {
		t.Fatalf("expected allowlisted CIDR URL allowed: %s", reason)
	}
	if ok, _ := isTargetAllowed("8.8.8.8"); ok {
		t.Fatal("expected non-allowlisted public IP blocked")
	}
	if ok, _ := checkTargetsAllowed([]string{"127.0.0.1", "8.8.8.8"}); ok {
		t.Fatal("expected batch check to fail when one target is outside scope")
	}
	// CIDR containment check: network IP is inside 203.0.113.0/24, last IP is outside
	config.AllowPrivateOnly = false
	config.AllowedCIDRs = []string{"203.0.113.0/24"}
	if ok, _ := isTargetAllowed("203.0.113.0/16"); ok {
		t.Fatal("expected oversized CIDR 203.0.113.0/16 to be blocked when only /24 is allowlisted")
	}
}

// 2. proxy.go
func TestProjectProxyLoadingHealthAndCircuitBreaker(t *testing.T) {
	origList := proxyList
	origUse := useProxy
	origConnectIP := config.ConnectIP
	defer func() {
		proxyList = origList
		useProxy = origUse
		config.ConnectIP = origConnectIP
	}()

	tmp := t.TempDir()
	txtPath := filepath.Join(tmp, "proxies.txt")
	if err := os.WriteFile(txtPath, []byte("# comment\n192.168.1.10:8080\nsocks5://u:p@127.0.0.1:1080\n203.0.113.5:3128:alice:secret\n"), 0644); err != nil {
		t.Fatal(err)
	}
	proxyList = nil
	useProxy = false
	if err := loadProxiesFromFile(txtPath); err != nil {
		t.Fatalf("loadProxiesFromFile txt failed: %v", err)
	}
	if len(proxyList) != 3 || !useProxy {
		t.Fatalf("expected 3 proxies, got %d", len(proxyList))
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/list.json":
			_, _ = w.Write([]byte(`["http://198.51.100.20:3128", "socks4://198.51.100.21:1080"]`))
		case "/204":
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	proxyList = nil
	useProxy = false
	if err := loadProxiesFromURL(srv.URL + "/list.json"); err != nil {
		t.Fatalf("loadProxiesFromURL json failed: %v", err)
	}
	if len(proxyList) != 2 {
		t.Fatalf("expected 2 proxies from URL, got %d", len(proxyList))
	}

	// Circuit breaker
	p := &proxyList[0]
	for i := 0; i < maxProxyConsecutiveFails; i++ {
		recordProxyResult(p, false)
	}
	if p.Working {
		t.Fatal("expected proxy to be marked Working=false after consecutive failures")
	}

	// Health check with unreachable proxy
	proxyList = []Proxy{{Address: "http://127.0.0.1:1", Type: "http", Working: true}}
	useProxy = true
	alive, total := checkProxyHealth(srv.URL+"/204", 2, 300*time.Millisecond)
	if total != 1 || alive != 0 || useProxy {
		t.Fatalf("expected 0/1 alive, got %d/%d (useProxy=%t)", alive, total, useProxy)
	}

	// Cached client with ConnectIP
	config.ConnectIP = "127.0.0.1"
	c1, _ := getHTTPClientWithProxy()
	c2, _ := getHTTPClientWithProxy()
	if c1 == nil || c1 != c2 {
		t.Fatal("expected cached HTTP client reuse")
	}

	// Fail-closed: when proxy mode is enabled and no working proxies remain, NEVER fall back to direct IP
	config.ConnectIP = ""
	var directHits int32
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&directHits, 1)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer targetSrv.Close()

	proxyList = []Proxy{{Address: "http://127.0.0.1:1", Type: "http", Working: false}}
	useProxy = true
	fcClient, usedP := getHTTPClientWithProxy()
	if usedP != nil {
		t.Fatalf("expected nil proxy when none working, got %+v", usedP)
	}
	if resp, err := fcClient.Get(targetSrv.URL); err == nil {
		_ = resp.Body.Close()
		t.Fatal("expected fail-closed error when proxy enabled and no working proxies")
	}
	if atomic.LoadInt32(&directHits) != 0 {
		t.Fatalf("expected 0 direct hits when proxy enabled, got %d", directHits)
	}

	// SOCKS4 proxy transport & health check
	socksLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer socksLn.Close()
	go func() {
		for {
			c, aerr := socksLn.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				var hdr [8]byte
				if _, rerr := io.ReadFull(conn, hdr[:]); rerr != nil {
					return
				}
				if hdr[0] != 0x04 || hdr[1] != 0x01 {
					return
				}
				// Read null-terminated userID
				b := make([]byte, 1)
				for {
					if _, rerr := conn.Read(b); rerr != nil || b[0] == 0x00 {
						break
					}
				}
				dstPort := int(hdr[2])<<8 | int(hdr[3])
				dstIP := net.IPv4(hdr[4], hdr[5], hdr[6], hdr[7]).String()
				upstream, derr := net.DialTimeout("tcp", fmt.Sprintf("%s:%d", dstIP, dstPort), 2*time.Second)
				if derr != nil {
					_, _ = conn.Write([]byte{0x00, 0x5b, 0, 0, 0, 0, 0, 0})
					return
				}
				defer upstream.Close()
				_, _ = conn.Write([]byte{0x00, 0x5a, 0, 0, 0, 0, 0, 0})
				done := make(chan struct{}, 2)
				go func() { _, _ = io.Copy(upstream, conn); done <- struct{}{} }()
				go func() { _, _ = io.Copy(conn, upstream); done <- struct{}{} }()
				<-done
			}(c)
		}
	}()

	proxyList = []Proxy{{Address: "socks4://" + socksLn.Addr().String(), Type: "socks4", Working: true}}
	useProxy = true
	alive, total = checkProxyHealth(targetSrv.URL, 2, 2*time.Second)
	if total != 1 || alive != 1 || !useProxy {
		t.Fatalf("expected 1/1 alive for socks4 proxy, got %d/%d (useProxy=%t)", alive, total, useProxy)
	}
}

// 3. cf_audit.go
func TestProjectCloudflareAuditHelpers(t *testing.T) {
	if !isCloudflareIP(net.ParseIP("104.16.1.1")) {
		t.Fatal("expected 104.16.1.1 to be Cloudflare IPv4")
	}
	if !isCloudflareIP(net.ParseIP("2606:4700::1")) {
		t.Fatal("expected 2606:4700::1 to be Cloudflare IPv6")
	}
	if isCloudflareIP(net.ParseIP("8.8.8.8")) {
		t.Fatal("expected 8.8.8.8 not to be Cloudflare IP")
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("# comment\n104.16.0.0/13\ninvalid-cidr\n"))
	}))
	defer srv.Close()
	cidrs, err := fetchCIDRList(srv.URL)
	if err != nil || len(cidrs) != 1 || cidrs[0] != "104.16.0.0/13" {
		t.Fatalf("unexpected fetchCIDRList result: %v, err=%v", cidrs, err)
	}
}

// 4. scanner.go
func TestProjectPortScanner(t *testing.T) {
	ports, err := parsePortsSpec("80, 443, 20-22")
	if err != nil || !reflect.DeepEqual(ports, []int{20, 21, 22, 80, 443}) {
		t.Fatalf("unexpected parsePortsSpec: %v, err=%v", ports, err)
	}
	if _, err := parsePortsSpec("100-50"); err == nil {
		t.Fatal("expected error for inverted range")
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_, _ = c.Write([]byte("SSH-2.0-TestBanner\r\n"))
			_ = c.Close()
		}
	}()

	_, portStr, _ := net.SplitHostPort(ln.Addr().String())
	pList, _ := parsePortsSpec(portStr)
	origSG := config.ScopeGuardEnabled
	config.ScopeGuardEnabled = false
	defer func() { config.ScopeGuardEnabled = origSG }()

	results := scanPorts("127.0.0.1", pList, 1, 2)
	if len(results) != 1 || results[0].Port != pList[0] {
		t.Fatalf("expected 1 open port %v, got %+v", pList, results)
	}
}

// 5. http_profiles.go & 6. load_modes.go
func TestProjectHTTPProfilesAndLoadModes(t *testing.T) {
	if got := normalizeHTTPProfile("AI-BOT"); got != "ai-bot" {
		t.Fatalf("normalizeHTTPProfile = %q", got)
	}
	ids, err := parseAgentSelection("gptbot,claudebot")
	if err != nil || len(ids) != 2 {
		t.Fatalf("parseAgentSelection failed: %v, err=%v", ids, err)
	}
	req, _ := http.NewRequest(http.MethodGet, "https://example.com/", nil)
	applyHTTPProfile(req, "browser", "", 1)
	if req.Header.Get("User-Agent") == "" {
		t.Fatal("expected User-Agent set by applyHTTPProfile")
	}

	steps, err := parseWeightedScenario("60:GET:/,30:POST:/api,10:PATCH:/item")
	if err != nil || len(steps) != 3 {
		t.Fatalf("parseWeightedScenario failed: %v, err=%v", steps, err)
	}
	if s := pickWeightedStep(steps, 65); s.Method != http.MethodPost {
		t.Fatalf("expected POST at weight 65, got %+v", s)
	}

	expanded := expandRequestTemplate(`{"seq":{{seq}},"id":"{{uuid}}","r":"{{rand}}"}`, 42)
	if strings.Contains(expanded, "{{") || !strings.Contains(expanded, `"seq":42`) {
		t.Fatalf("unexpected template expansion: %s", expanded)
	}

	pkt := buildDNSQuery("example.com", parseDNSQType("AAAA"), 0x1234)
	if len(pkt) < 17 || binary.BigEndian.Uint16(pkt[:2]) != 0x1234 {
		t.Fatalf("unexpected DNS query packet len=%d", len(pkt))
	}
	wsFrame := buildWSMaskedTextFrame([]byte("hello"))
	if len(wsFrame) != 11 {
		t.Fatalf("expected 11-byte WS frame, got %d", len(wsFrame))
	}
}

// 7. metrics.go
func TestProjectMetricsAndRateLimiter(t *testing.T) {
	sum := computeLatencySummary([]float64{10, 20, 30, 40, 50, 60, 70, 80, 90, 100})
	if sum.Count != 10 || sum.MinMs != 10 || sum.MaxMs != 100 || sum.P50Ms != 50 {
		t.Fatalf("unexpected latency summary: %+v", sum)
	}

	resetLiveMetrics("https://example.com", "http")
	resp := &http.Response{
		StatusCode: 429,
		Header:     http.Header{"Retry-After": []string{"30"}, "Cf-Ray": []string{"abc-DAC"}},
	}
	recordHTTPResponse(resp)
	snap := finishLiveMetrics()
	if snap.Status429 != 1 || snap.CloudflareHits != 1 || snap.WAFTriggerCode != 429 || snap.WAFRetryAfter != "30" {
		t.Fatalf("unexpected WAF trigger metrics: %+v", snap)
	}
	// Verify resetLiveMetrics clears stale WAF trigger state
	resetLiveMetrics("https://other.example", "http")
	snap2 := finishLiveMetrics()
	if snap2.WAFTriggerCode != 0 || snap2.WAFRetryAfter != "" || snap2.WAFTriggerSec != 0 {
		t.Fatalf("expected WAF trigger state reset, got %+v", snap2)
	}

	origStep := config.StepRPS
	origInterval := config.StepIntervalSec
	defer func() {
		config.StepRPS = origStep
		config.StepIntervalSec = origInterval
	}()
	config.StepRPS = 50
	config.StepIntervalSec = 10
	rl := NewRateLimiter(100, 0)
	if r := rl.currentTargetRPS(); r != 100 {
		t.Fatalf("expected initial step rate 100, got %.1f", r)
	}
}

// 8. export.go
func TestProjectExportAndDiff(t *testing.T) {
	tmp := t.TempDir()
	resetLiveMetrics("https://example.com", "http")
	atomic := finishLiveMetrics()
	_ = atomic

	subResultsMu.Lock()
	lastSubdomainResults = []SubdomainResult{{Subdomain: "api.example.com", IPs: []string{"1.2.3.4"}, OriginIPs: []string{"1.2.3.4"}, Sources: []string{"crt.sh"}}}
	lastDNSRecords = []DNSRecordResult{{Name: "example.com", Type: "A", TTL: 300, Value: "1.2.3.4"}}
	subResultsMu.Unlock()

	for _, ext := range []string{".json", ".csv", ".md", ".html", ".txt"} {
		out := filepath.Join(tmp, "report"+ext)
		if err := exportReport(out); err != nil {
			t.Fatalf("exportReport(%s) failed: %v", ext, err)
		}
		if _, err := os.Stat(out); err != nil {
			t.Fatalf("missing exported file %s", out)
		}
	}

	oldSub := filepath.Join(tmp, "old.json")
	newSub := filepath.Join(tmp, "new.json")
	oldData, _ := json.Marshal(FullTestReport{Subdomains: []SubdomainResult{{Subdomain: "a.example.com", IPs: []string{"104.16.1.1"}}}})
	newData, _ := json.Marshal(FullTestReport{Subdomains: []SubdomainResult{{Subdomain: "a.example.com"}, {Subdomain: "origin.example.com", OriginIPs: []string{"203.0.113.5"}}}})
	_ = os.WriteFile(oldSub, oldData, 0644)
	_ = os.WriteFile(newSub, newData, 0644)
	if err := diffSubdomains(oldSub, newSub); err != nil {
		t.Fatalf("diffSubdomains failed: %v", err)
	}
}

// 9. subdomain.go
func TestProjectSubdomainAndDNSParser(t *testing.T) {
	if err := isValidDomainSyntax("a.b.c.d.e.abc.pp.ua"); err != nil {
		t.Fatalf("expected 5-level .pp.ua domain valid: %v", err)
	}
	if err := isValidDomainSyntax("invalid-single-label"); err == nil {
		t.Fatal("expected single-label domain invalid")
	}
	if d := subdomainDepth("a.b.c.d.e.abc.pp.ua", "abc.pp.ua"); d != 5 {
		t.Fatalf("expected depth 5, got %d", d)
	}

	tags := parseDMARCTags("v=DMARC1; p=reject; sp=quarantine; rua=mailto:a@b.com")
	if tags["p"] != "reject" || tags["sp"] != "quarantine" {
		t.Fatalf("unexpected DMARC tags: %+v", tags)
	}
	if spf := extractDomainsFromSPF("v=spf1 include:_spf.google.com redirect=other.org ~all"); len(spf) != 2 {
		t.Fatalf("unexpected SPF domains: %v", spf)
	}

	if subs := parseRapidDNSHTML([]byte(`<td>api.example.com</td><td>other.org</td>`), "example.com"); len(subs) != 1 {
		t.Fatalf("unexpected RapidDNS parse: %v", subs)
	}
	if subs := parseCrtShJSON([]byte(`[{"name_value":"*.dev.example.com","common_name":"example.com"}]`), "example.com"); len(subs) != 2 {
		t.Fatalf("unexpected crt.sh parse: %v", subs)
	}

	// Wire DNS NXDOMAIN response (RCODE = 3)
	pkt := make([]byte, 12)
	binary.BigEndian.PutUint16(pkt[0:2], 0x1111)
	binary.BigEndian.PutUint16(pkt[2:4], 0x8183) // QR=1, RCODE=3 (NXDOMAIN)
	_, _, rcode, err := parseDNSResponseWithRCode(pkt)
	if err != nil || rcode != 3 {
		t.Fatalf("expected RCODE=3, got rcode=%d err=%v", rcode, err)
	}
}

// 10. web_presets.go
func TestProjectWebPresetsStackAndSitemap(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/wp":
			_, _ = w.Write([]byte(`<html><link rel="stylesheet" href="/wp-content/themes/a/style.css"></html>`))
		case "/laravel":
			http.SetCookie(w, &http.Cookie{Name: "laravel_session", Value: "xyz"})
			http.SetCookie(w, &http.Cookie{Name: "XSRF-TOKEN", Value: "tok"})
			_, _ = w.Write([]byte(`<html>Laravel</html>`))
		case "/dle":
			_, _ = w.Write([]byte(`<html><script src="/engine/classes/js/dle_js.js"></script>DataLife Engine</html>`))
		case "/robots.txt":
			_, _ = w.Write([]byte("User-agent: *\nSitemap: http://" + r.Host + "/sitemap.xml\n"))
		case "/sitemap.xml":
			_, _ = w.Write([]byte(`<urlset><url><loc>http://` + r.Host + `/post-1</loc></url><url><loc>http://` + r.Host + `/post-2</loc></url></urlset>`))
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer srv.Close()

	if rep := detectTechStack(srv.URL + "/wp"); rep.RecommendedPreset != "wordpress" {
		t.Fatalf("expected wordpress preset, got %+v", rep)
	}
	if rep := detectTechStack(srv.URL + "/laravel"); rep.RecommendedPreset != "laravel" {
		t.Fatalf("expected laravel preset, got %+v", rep)
	}
	if rep := detectTechStack(srv.URL + "/dle"); rep.RecommendedPreset != "dle" {
		t.Fatalf("expected dle preset, got %+v", rep)
	}

	paths, err := crawlSitemapPaths(srv.URL, 10)
	if err != nil || len(paths) != 2 {
		t.Fatalf("expected 2 sitemap paths, got %v, err=%v", paths, err)
	}
	if _, p95 := measureBaseline(srv.URL); p95 <= 0 {
		t.Fatal("expected positive baseline P95 latency")
	}
}

// 11. extra_methods.go & 12. main.go
func TestProjectLoadRunAndExtraMethods(t *testing.T) {
	orig := config
	defer func() { config = orig }()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "XSRF-TOKEN", Value: "abc123"})
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	config = Config{
		ThreadCount:      2,
		RateLimitRPS:     50,
		HTTPMethod:       http.MethodPost,
		CookieJarEnabled: true,
		ExpectStatus:     200,
		ExpectText:       `"ok":true`,
	}
	httpFlood(srv.URL, 1)
	if liveMetrics.Status2xx == 0 || liveMetrics.Errors != 0 {
		t.Fatalf("expected successful assertions in httpFlood, got 2xx=%d err=%d", liveMetrics.Status2xx, liveMetrics.Errors)
	}

	if q := buildQUICInitialPacket(); len(q) != 1200 {
		t.Fatalf("expected 1200-byte QUIC initial packet, got %d", len(q))
	}
	if c := icmpChecksum([]byte{8, 0, 0, 0, 0, 1, 0, 1}); c == 0 {
		t.Fatal("expected non-zero ICMP checksum")
	}
}

func TestProjectMultiThreadUDPFlood(t *testing.T) {
	orig := config
	defer func() { config = orig }()

	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()

	var received int64
	go func() {
		buf := make([]byte, 2048)
		for {
			n, _, rerr := pc.ReadFrom(buf)
			if rerr != nil {
				return
			}
			if n > 0 {
				atomic.AddInt64(&received, 1)
			}
		}
	}()

	udpAddr := pc.LocalAddr().(*net.UDPAddr)
	config = Config{
		MultiThreadEnabled: true,
		ThreadCount:        4,
		RateLimitRPS:       100,
	}
	udpPlainFlood("127.0.0.1", udpAddr.Port, 1, 64)
	if atomic.LoadInt64(&received) == 0 {
		t.Fatal("expected multi-threaded udpPlainFlood to deliver packets")
	}

	// Verify default single-thread and multi-thread config persistence
	cfgPath := filepath.Join(t.TempDir(), "config.json")
	if err := loadConfig(cfgPath); err != nil {
		t.Fatalf("loadConfig default failed: %v", err)
	}
	if config.MultiThreadEnabled {
		t.Fatal("expected MultiThreadEnabled=false by default")
	}
	if got := getWorkerCount(); got != 1 {
		t.Fatalf("expected getWorkerCount()=1 when single-thread default, got %d", got)
	}

	config.MultiThreadEnabled = true
	config.ThreadCount = 16
	if err := saveConfig(cfgPath); err != nil {
		t.Fatalf("saveConfig failed: %v", err)
	}
	config = Config{}
	if err := loadConfig(cfgPath); err != nil {
		t.Fatalf("loadConfig reload failed: %v", err)
	}
	if !config.MultiThreadEnabled || config.ThreadCount != 16 || getWorkerCount() != 16 {
		t.Fatalf("expected MultiThreadEnabled=true and ThreadCount=16 after reload, got %+v (workers=%d)", config, getWorkerCount())
	}
}

func TestProjectServerSpecsAndCapacity(t *testing.T) {
	specs := getServerSpecs()
	if specs.CPUCores < 1 || specs.RecommendedThreads < 2 || specs.MaxSafeThreads < specs.RecommendedThreads {
		t.Fatalf("unexpected server specs: %+v", specs)
	}
	if specs.ThreadArch == "" || specs.BottleneckReason == "" {
		t.Fatalf("expected thread architecture and bottleneck reason, got %+v", specs)
	}

	// Verify FD bottleneck calculation
	rec, maxSafe, reason := computeThreadCapacity(16, 32768, 256)
	if maxSafe != 96 || rec != 96 || !strings.Contains(reason, "File Descriptor") {
		t.Fatalf("expected FD bottleneck at 96, got rec=%d max=%d reason=%q", rec, maxSafe, reason)
	}

	// Verify RAM bottleneck calculation
	rec, maxSafe, reason = computeThreadCapacity(16, 512, 65536)
	if maxSafe != 128 || rec != 128 || !strings.Contains(reason, "RAM") {
		t.Fatalf("expected RAM bottleneck at 128, got rec=%d max=%d reason=%q", rec, maxSafe, reason)
	}
}
