package main

import (
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// StackReport holds detected CMS/framework, server, CDN, and recommended preset.
type StackReport struct {
	URL               string   `json:"url"`
	DetectedStack     string   `json:"detected_stack"`
	RecommendedPreset string   `json:"recommended_preset"`
	Server            string   `json:"server,omitempty"`
	PoweredBy         string   `json:"powered_by,omitempty"`
	CDN               string   `json:"cdn,omitempty"`
	Evidence          []string `json:"evidence,omitempty"`
}

var (
	sitemapLocRe    = regexp.MustCompile(`(?is)<loc>\s*([^<\s]+)\s*</loc>`)
	lastStackReport *StackReport
)

// detectTechStack inspects HTTP headers, cookies, and HTML signatures to classify Static, WordPress, Laravel, DLE, or CMS.
func detectTechStack(urlStr string) StackReport {
	if !strings.HasPrefix(urlStr, "http://") && !strings.HasPrefix(urlStr, "https://") {
		urlStr = "https://" + urlStr
	}
	report := StackReport{
		URL:               urlStr,
		DetectedStack:     "static",
		RecommendedPreset: "static",
	}

	client := &http.Client{
		Timeout: 8 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}
	req, err := http.NewRequest(http.MethodGet, urlStr, nil)
	if err != nil {
		errorMsg(fmt.Sprintf("Invalid URL for stack detection: %v", err))
		return report
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; ddos-tool-stack/1.0)")

	resp, err := client.Do(req)
	if err != nil {
		errorMsg(fmt.Sprintf("Stack detection request failed: %v", err))
		return report
	}
	defer resp.Body.Close()

	bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	bodyLower := strings.ToLower(string(bodyBytes))

	report.Server = resp.Header.Get("Server")
	report.PoweredBy = resp.Header.Get("X-Powered-By")
	if resp.Header.Get("Cf-Ray") != "" || strings.EqualFold(report.Server, "cloudflare") {
		report.CDN = "Cloudflare"
	} else if resp.Header.Get("X-Vercel-Id") != "" {
		report.CDN = "Vercel"
	} else if resp.Header.Get("X-Nf-Request-Id") != "" {
		report.CDN = "Netlify"
	} else if resp.Header.Get("X-Amz-Cf-Id") != "" {
		report.CDN = "AWS CloudFront"
	}

	var cookieNames []string
	for _, c := range resp.Cookies() {
		cookieNames = append(cookieNames, strings.ToLower(c.Name))
	}
	cookieJoined := strings.Join(cookieNames, ",")

	wpScore, laravelScore, dleScore, nextScore, wooScore, drupalScore, joomlaScore, cmsScore := 0, 0, 0, 0, 0, 0, 0, 0
	var wpEv, larEv, dleEv, nextEv, wooEv, drupalEv, joomlaEv, cmsEv []string

	// WordPress signatures
	if strings.Contains(bodyLower, "/wp-content/") || strings.Contains(bodyLower, "/wp-includes/") {
		wpScore += 3
		wpEv = append(wpEv, "html:/wp-content/ or /wp-includes/")
	}
	if strings.Contains(bodyLower, "wp-json") || strings.Contains(resp.Header.Get("Link"), "wp-json") {
		wpScore += 2
		wpEv = append(wpEv, "wp-json REST API")
	}
	if strings.Contains(bodyLower, `name="generator" content="wordpress`) {
		wpScore += 3
		wpEv = append(wpEv, "meta:generator=WordPress")
	}
	if strings.Contains(cookieJoined, "wordpress_") || strings.Contains(cookieJoined, "wp-settings") {
		wpScore += 2
		wpEv = append(wpEv, "cookie:wordpress")
	}

	// WooCommerce & Next.js signatures
	if strings.Contains(bodyLower, "woocommerce") || strings.Contains(bodyLower, "wc-ajax") || strings.Contains(cookieJoined, "woocommerce_") {
		wooScore = wpScore + 4
		wooEv = append(append([]string{}, wpEv...), "woocommerce/wc-ajax")
	}
	if strings.Contains(bodyLower, "__next_data__") || strings.Contains(bodyLower, "/_next/static/") || resp.Header.Get("X-Nextjs-Cache") != "" {
		nextScore += 5
		nextEv = append(nextEv, "__NEXT_DATA__ or /_next/static/")
	}

	// Laravel signatures
	if strings.Contains(cookieJoined, "laravel_session") {
		laravelScore += 4
		larEv = append(larEv, "cookie:laravel_session")
	}
	if strings.Contains(cookieJoined, "xsrf-token") {
		laravelScore += 3
		larEv = append(larEv, "cookie:XSRF-TOKEN")
	}
	if strings.Contains(bodyLower, "/livewire/") || strings.Contains(bodyLower, "wire:id") {
		laravelScore += 3
		larEv = append(larEv, "html:livewire")
	}
	if strings.Contains(bodyLower, "/build/assets/") && strings.Contains(bodyLower, "csrf-token") {
		laravelScore += 2
		larEv = append(larEv, "html:vite+csrf-token")
	}

	// DLE (DataLife Engine) signatures
	if strings.Contains(cookieJoined, "dle_user_id") || strings.Contains(cookieJoined, "dle_password") || strings.Contains(cookieJoined, "dle_newpm") {
		dleScore += 4
		dleEv = append(dleEv, "cookie:dle_*")
	}
	if strings.Contains(bodyLower, "datalife engine") {
		dleScore += 4
		dleEv = append(dleEv, "html:DataLife Engine")
	}
	if strings.Contains(bodyLower, "/engine/classes/") || strings.Contains(bodyLower, "/engine/ajax/") || strings.Contains(bodyLower, "dle_root") {
		dleScore += 3
		dleEv = append(dleEv, "html:/engine/ or dle_root")
	}
	if strings.Contains(bodyLower, "index.php?do=") {
		dleScore += 2
		dleEv = append(dleEv, "html:index.php?do=")
	}

	// Drupal & Joomla signatures
	if strings.Contains(bodyLower, "drupal.settings") || strings.Contains(bodyLower, "/sites/default/files/") || strings.Contains(strings.ToLower(resp.Header.Get("X-Generator")), "drupal") {
		drupalScore += 4
		drupalEv = append(drupalEv, "Drupal signature")
	}
	if strings.Contains(bodyLower, "/media/jui/") || strings.Contains(bodyLower, "joomla!") {
		joomlaScore += 4
		joomlaEv = append(joomlaEv, "Joomla signature")
	}

	// Generic PHP/CMS signatures
	if strings.Contains(cookieJoined, "phpsessid") || strings.Contains(strings.ToLower(report.PoweredBy), "php") {
		cmsScore += 2
		cmsEv = append(cmsEv, "PHP/PHPSESSID")
	}
	if strings.Contains(bodyLower, "drupal") || strings.Contains(bodyLower, "joomla") || strings.Contains(bodyLower, "shopify") {
		cmsScore += 3
		cmsEv = append(cmsEv, "html:CMS signature")
	}

	maxScore := 0
	if wpScore > maxScore {
		maxScore = wpScore
		report.DetectedStack = "WordPress"
		report.RecommendedPreset = "wordpress"
		report.Evidence = wpEv
	}
	if wooScore > maxScore {
		maxScore = wooScore
		report.DetectedStack = "WooCommerce (WordPress)"
		report.RecommendedPreset = "woocommerce"
		report.Evidence = wooEv
	}
	if nextScore > maxScore {
		maxScore = nextScore
		report.DetectedStack = "Next.js"
		report.RecommendedPreset = "nextjs"
		report.Evidence = nextEv
	}
	if laravelScore > maxScore {
		maxScore = laravelScore
		report.DetectedStack = "Laravel"
		report.RecommendedPreset = "laravel"
		report.Evidence = larEv
	}
	if dleScore > maxScore {
		maxScore = dleScore
		report.DetectedStack = "DLE (DataLife Engine)"
		report.RecommendedPreset = "dle"
		report.Evidence = dleEv
	}
	if drupalScore > maxScore {
		maxScore = drupalScore
		report.DetectedStack = "Drupal"
		report.RecommendedPreset = "drupal"
		report.Evidence = drupalEv
	}
	if joomlaScore > maxScore {
		maxScore = joomlaScore
		report.DetectedStack = "Joomla"
		report.RecommendedPreset = "joomla"
		report.Evidence = joomlaEv
	}
	if cmsScore > maxScore {
		report.DetectedStack = "Generic PHP/CMS"
		report.RecommendedPreset = "cms"
		report.Evidence = cmsEv
	}
	if maxScore == 0 {
		report.DetectedStack = "Static / Custom"
		report.RecommendedPreset = "static"
		report.Evidence = []string{"no CMS cookies or framework signatures found"}
	}
	cp := report
	lastStackReport = &cp

	info(fmt.Sprintf("🔎 Stack Detection for %s (HTTP %d):", urlStr, resp.StatusCode))
	fmt.Printf("  Stack:       %s%s%s\n", colorGreen, report.DetectedStack, colorReset)
	fmt.Printf("  Preset:      %s\n", report.RecommendedPreset)
	if report.Server != "" {
		fmt.Printf("  Server:      %s\n", report.Server)
	}
	if report.PoweredBy != "" {
		fmt.Printf("  Powered-By:  %s\n", report.PoweredBy)
	}
	if report.CDN != "" {
		fmt.Printf("  CDN/WAF:     %s\n", report.CDN)
	}
	fmt.Printf("  Evidence:    %s\n", strings.Join(report.Evidence, ", "))
	addResult(fmt.Sprintf("Stack detected for %s: %s (preset=%s)", urlStr, report.DetectedStack, report.RecommendedPreset))
	return report
}

// applyWebsitePreset configures realistic TargetPaths, ScenarioSpec, and CacheBust for a website stack.
func applyWebsitePreset(preset string, targetURL string) error {
	p := strings.ToLower(strings.TrimSpace(preset))
	if p == "auto" {
		rep := detectTechStack(targetURL)
		p = rep.RecommendedPreset
	}

	switch p {
	case "static":
		if len(config.TargetPaths) == 0 {
			config.TargetPaths = []string{"/", "/index.html", "/robots.txt", "/sitemap.xml", "/favicon.ico"}
		}
		if config.ScenarioSpec == "" {
			config.ScenarioSpec = "50:GET:/,20:GET:/index.html,15:GET:/sitemap.xml,10:GET:/robots.txt,5:GET:/favicon.ico"
		}
	case "wordpress", "wp":
		if len(config.TargetPaths) == 0 {
			config.TargetPaths = []string{
				"/",
				"/?s={{rand}}",
				"/wp-json/wp/v2/posts?per_page=10&page={{num}}",
				"/wp-login.php",
				"/wp-admin/admin-ajax.php?action=heartbeat",
				"/feed/",
			}
		}
		if config.ScenarioSpec == "" {
			config.ScenarioSpec = "30:GET:/,25:GET:/?s={{rand}},20:GET:/wp-json/wp/v2/posts?per_page=10,10:GET:/wp-login.php,10:GET:/wp-admin/admin-ajax.php,5:GET:/feed/"
		}
		config.CacheBust = true
	case "laravel":
		if len(config.TargetPaths) == 0 {
			config.TargetPaths = []string{"/", "/up", "/login", "/sanctum/csrf-cookie", "/api/health"}
		}
		if config.ScenarioSpec == "" {
			config.ScenarioSpec = "40:GET:/,20:GET:/login,15:GET:/sanctum/csrf-cookie,15:GET:/api/health,10:GET:/up"
		}
		config.CookieJarEnabled = true
	case "dle", "datalife":
		if len(config.TargetPaths) == 0 {
			config.TargetPaths = []string{
				"/",
				"/index.php?do=search&subaction=search&story={{rand}}",
				"/index.php?do=lastnews",
				"/rss.xml",
				"/engine/ajax/controller.php?mod=search",
				"/tags/{{rand}}/",
			}
		}
		if config.ScenarioSpec == "" {
			config.ScenarioSpec = "30:GET:/,30:GET:/index.php?do=search&subaction=search&story={{rand}},15:GET:/index.php?do=lastnews,10:GET:/rss.xml,15:GET:/tags/{{rand}}/"
		}
		config.CacheBust = true
		config.CookieJarEnabled = true
	case "cms":
		if len(config.TargetPaths) == 0 {
			config.TargetPaths = []string{"/", "/search?q={{rand}}", "/api", "/login", "/rss.xml", "/sitemap.xml"}
		}
		config.CacheBust = true
		config.CookieJarEnabled = true
	case "nextjs", "spa":
		if len(config.TargetPaths) == 0 {
			config.TargetPaths = []string{"/", "/api/health", "/manifest.json", "/robots.txt", "/sitemap.xml"}
		}
		config.CacheBust = true
	case "woocommerce", "woo", "ecommerce":
		if len(config.TargetPaths) == 0 {
			config.TargetPaths = []string{"/", "/shop/", "/cart/", "/?wc-ajax=get_refreshed_fragments", "/?s={{rand}}&post_type=product"}
		}
		config.CacheBust = true
		config.CookieJarEnabled = true
	case "drupal":
		if len(config.TargetPaths) == 0 {
			config.TargetPaths = []string{"/", "/node", "/search/node?keys={{rand}}", "/rss.xml"}
		}
		config.CacheBust = true
	case "joomla":
		if len(config.TargetPaths) == 0 {
			config.TargetPaths = []string{"/", "/index.php?option=com_search&searchword={{rand}}", "/index.php?format=feed&type=rss"}
		}
		config.CacheBust = true
	default:
		return fmt.Errorf("unknown preset %q (use: auto, static, wordpress, woocommerce, laravel, dle, nextjs, drupal, joomla, cms)", preset)
	}

	success(fmt.Sprintf("Applied '%s' website preset (%d paths, cacheBust=%t, cookieJar=%t)",
		p, len(config.TargetPaths), config.CacheBust, config.CookieJarEnabled))
	return nil
}

// crawlSitemapPaths fetches robots.txt and sitemap.xml/sitemap_index.xml to populate real target paths.
func crawlSitemapPaths(baseURL string, maxURLs int) ([]string, error) {
	if !strings.HasPrefix(baseURL, "http://") && !strings.HasPrefix(baseURL, "https://") {
		baseURL = "https://" + baseURL
	}
	u, err := url.Parse(baseURL)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("invalid base URL for sitemap crawl: %s", baseURL)
	}
	if maxURLs <= 0 {
		maxURLs = 200
	}

	rootBase := u.Scheme + "://" + u.Host
	client := &http.Client{
		Timeout: 8 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}

	fetchText := func(target string) string {
		resp, err := client.Get(target)
		if err != nil {
			return ""
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return ""
		}
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
		return string(b)
	}

	var sitemapQueue []string
	seenSM := make(map[string]bool)
	addSM := func(sm string) {
		sm = strings.TrimSpace(sm)
		if sm != "" && !seenSM[sm] {
			seenSM[sm] = true
			sitemapQueue = append(sitemapQueue, sm)
		}
	}

	if robots := fetchText(rootBase + "/robots.txt"); robots != "" {
		for _, line := range strings.Split(robots, "\n") {
			low := strings.ToLower(strings.TrimSpace(line))
			if strings.HasPrefix(low, "sitemap:") {
				smURL := strings.TrimSpace(line[len("sitemap:"):])
				addSM(smURL)
			}
		}
	}
	addSM(rootBase + "/sitemap.xml")
	addSM(rootBase + "/sitemap_index.xml")

	seenPaths := make(map[string]bool)
	var paths []string
	childFetched := 0

	for i := 0; i < len(sitemapQueue) && len(paths) < maxURLs; i++ {
		xmlBody := fetchText(sitemapQueue[i])
		if xmlBody == "" {
			continue
		}
		matches := sitemapLocRe.FindAllStringSubmatch(xmlBody, -1)
		for _, m := range matches {
			if len(m) < 2 {
				continue
			}
			loc := strings.TrimSpace(m[1])
			if strings.HasSuffix(strings.ToLower(loc), ".xml") && childFetched < 5 {
				addSM(loc)
				childFetched++
				continue
			}
			parsed, perr := url.Parse(loc)
			if perr != nil || (parsed.Host != "" && !strings.EqualFold(parsed.Host, u.Host)) {
				continue
			}
			p := parsed.RequestURI()
			if p == "" {
				p = "/"
			}
			if !seenPaths[p] {
				seenPaths[p] = true
				paths = append(paths, p)
				if len(paths) >= maxURLs {
					break
				}
			}
		}
	}

	if len(paths) == 0 {
		return nil, fmt.Errorf("no URLs found in sitemap.xml or robots.txt for %s", rootBase)
	}
	success(fmt.Sprintf("🗺️ Crawled %d real path(s) from sitemap for %s", len(paths), u.Host))
	addResult(fmt.Sprintf("Sitemap crawl: %d paths from %s", len(paths), u.Host))
	return paths, nil
}

// measureBaseline sends 5 clean pre-flight requests to record idle P50/P95 latency before load testing.
func measureBaseline(urlStr string) (float64, float64) {
	if !strings.HasPrefix(urlStr, "http://") && !strings.HasPrefix(urlStr, "https://") {
		urlStr = "https://" + urlStr
	}
	client := &http.Client{
		Timeout:   6 * time.Second,
		Transport: buildHTTPTransport(nil, strings.TrimSpace(config.ConnectIP), 0),
	}
	var samples []float64
	for i := 0; i < 5; i++ {
		t0 := time.Now()
		resp, err := client.Get(urlStr)
		ms := float64(time.Since(t0).Microseconds()) / 1000.0
		if err == nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			samples = append(samples, ms)
		}
	}
	if len(samples) == 0 {
		warning("Baseline probe failed (0/5 responses)")
		return 0, 0
	}
	sum := computeLatencySummary(samples)
	info(fmt.Sprintf("📏 Pre-flight Baseline (5 reqs): P50=%.2fms | P95=%.2fms", sum.P50Ms, sum.P95Ms))
	addResult(fmt.Sprintf("Baseline: P50=%.2fms, P95=%.2fms", sum.P50Ms, sum.P95Ms))
	return sum.P50Ms, sum.P95Ms
}

func printBaselineDelta(idleP50, idleP95 float64) {
	if idleP95 <= 0 {
		return
	}
	reportMu.Lock()
	snap := lastReport
	reportMu.Unlock()
	if snap == nil || snap.Latency.Count == 0 {
		return
	}
	ratio := snap.Latency.P95Ms / idleP95
	fmt.Printf("  %sBaseline Delta:%s Idle P50=%.2fms/P95=%.2fms -> Under-Load P50=%.2fms/P95=%.2fms (%.2fx)\n",
		colorCyan, colorReset, idleP50, idleP95, snap.Latency.P50Ms, snap.Latency.P95Ms, ratio)
}

// runSecurityAudit inspects HTTP security headers, cookie flags, CORS reflection, and risky HTTP methods.
func runSecurityAudit(urlStr string) {
	if !strings.HasPrefix(urlStr, "http://") && !strings.HasPrefix(urlStr, "https://") {
		urlStr = "https://" + urlStr
	}
	info(fmt.Sprintf("🛡️ Running Web Security & Header Audit for %s...", urlStr))
	addResult(fmt.Sprintf("Security audit started: %s", urlStr))

	client := &http.Client{
		Timeout: 8 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}

	req, err := http.NewRequest(http.MethodGet, urlStr, nil)
	if err != nil {
		errorMsg(err.Error())
		return
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; ddos-tool-secaudit/1.0)")
	req.Header.Set("Origin", "https://evil.example")

	resp, err := client.Do(req)
	if err != nil {
		errorMsg(fmt.Sprintf("Security audit request failed: %v", err))
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 32*1024))
	_ = resp.Body.Close()

	fmt.Printf("  HTTP Status: %d | Server: %s\n", resp.StatusCode, resp.Header.Get("Server"))

	headersToCheck := []string{
		"Strict-Transport-Security",
		"Content-Security-Policy",
		"X-Frame-Options",
		"X-Content-Type-Options",
		"Referrer-Policy",
		"Permissions-Policy",
	}
	for _, h := range headersToCheck {
		if val := resp.Header.Get(h); val != "" {
			success(fmt.Sprintf("  [PASS] %-28s %s", h+":", val))
		} else {
			warning(fmt.Sprintf("  [MISS] %-28s missing", h))
		}
	}

	// CORS check
	acao := resp.Header.Get("Access-Control-Allow-Origin")
	acac := resp.Header.Get("Access-Control-Allow-Credentials")
	if acao == "https://evil.example" || (acao == "*" && strings.EqualFold(acac, "true")) {
		warning(fmt.Sprintf("  [WARN] Risky CORS: Allow-Origin=%q Allow-Credentials=%q", acao, acac))
	} else if acao != "" {
		info(fmt.Sprintf("  [INFO] CORS Allow-Origin=%q Allow-Credentials=%q", acao, acac))
	}

	// Cookie flags check
	for _, ck := range resp.Cookies() {
		var issues []string
		if !ck.HttpOnly {
			issues = append(issues, "no HttpOnly")
		}
		if !ck.Secure && strings.HasPrefix(urlStr, "https://") {
			issues = append(issues, "no Secure")
		}
		if ck.SameSite == http.SameSiteDefaultMode {
			issues = append(issues, "no SameSite")
		}
		if len(issues) > 0 {
			warning(fmt.Sprintf("  [COOKIE] %s: %s", ck.Name, strings.Join(issues, ", ")))
		} else {
			success(fmt.Sprintf("  [COOKIE] %s: HttpOnly+Secure+SameSite OK", ck.Name))
		}
	}

	// OPTIONS Allow header check
	if optReq, err := http.NewRequest(http.MethodOptions, urlStr, nil); err == nil {
		if optResp, oerr := client.Do(optReq); oerr == nil {
			_ = optResp.Body.Close()
			if allowHdr := optResp.Header.Get("Allow"); allowHdr != "" {
				info(fmt.Sprintf("  [INFO] OPTIONS Allow: %s", allowHdr))
			}
		}
	}
	addResult(fmt.Sprintf("Security audit completed for %s", urlStr))
}
