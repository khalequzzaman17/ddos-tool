package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"os"
	"runtime"
	"strings"
	"time"
)

// headerList implements flag.Value for repeatable -header "Key: Value" flags.
type headerList []string

func (h *headerList) String() string { return strings.Join(*h, ", ") }
func (h *headerList) Set(val string) error {
	*h = append(*h, val)
	return nil
}

const appVersion = "2.1.0"

// parseAndRunCLI checks for non-interactive CLI flags.
// Returns true if a CLI action was executed (or dry-run printed) and main should exit.
func parseAndRunCLI() bool {
	if len(os.Args) <= 1 {
		return false
	}

	fs := flag.NewFlagSet("ddos-tool", flag.ContinueOnError)
	versionFlag := fs.Bool("version", false, "Print version and build info")
	configFile := fs.String("config", "config.json", "Path to client config JSON file")
	target := fs.String("target", "", "Target IP, hostname, or URL")
	cidr := fs.String("cidr", "", "Target CIDR subnet (e.g. 192.168.1.0/24)")
	port := fs.Int("port", 80, "Target port (1-65535)")
	portsSpec := fs.String("ports", "common", "Port scan spec ('common', '80,443', or '1-1024')")
	method := fs.String("method", "", "Method: udp, udp-random, udp-spoof, tcp-syn, tcp-data, http, http2, http3, ws, dns, tls-handshake, slow-http, slow-read, http-range, sse, grpc, icmp, graphql, smtp, ssh-kex, mixed, scan, diag, cf-audit, subenum, stack-detect, sec-audit")
	duration := fs.Int("duration", 10, "Test duration in seconds")
	threads := fs.Int("threads", 0, "Worker thread count (overrides config)")
	serverSpecsFlag := fs.Bool("server-specs", false, "Display source server hardware, NIC, kernel, and thread capacity")
	optimizeFlag := fs.Bool("optimize", false, "Inspect current vs recommended kernel, swap, and server optimizations")
	optimizeApplyFlag := fs.Bool("optimize-apply", false, "Apply available process/kernel/swap optimizations for this server")
	optimizePersistFlag := fs.Bool("optimize-persist", false, "Persist Linux kernel optimizations across reboots (/etc/sysctl.d/99-ddos-tool.conf)")
	optimizeRollbackFlag := fs.Bool("optimize-rollback", false, "Rollback persisted Linux kernel optimizations using saved backup")
	packetSize := fs.Int("packet-size", 1024, "Packet size in bytes")
	rps := fs.Int("rps", -1, "Rate limit in requests/packets per second (0 = unlimited, -1 = use config)")
	ramp := fs.Int("ramp", -1, "Ramp-up duration in seconds (0 = none, -1 = use config)")
	scopeGuard := fs.String("scope-guard", "", "Override Scope Guard for this run ('on' or 'off')")
	allow := fs.String("allow", "", "Comma-separated CIDRs/IPs to add to allowlist for this run")
	profile := fs.String("profile", "", "HTTP request profile: normal, random-all, browser, seo-bot, ai-bot, social-bot, multi, custom")
	agents := fs.String("agents", "", "Comma-separated agent IDs or numbers (e.g. gptbot,claudebot,chrome-mac)")
	agentOrder := fs.String("agent-order", "", "Agent selection order: random (default) or round-robin")
	listAgents := fs.Bool("list-agents", false, "List all available browser and bot agents and exit")
	customUA := fs.String("ua", "", "Custom User-Agent string when -profile=custom")
	httpMethod := fs.String("http-method", "", "HTTP method for -method=http/http2: GET, HEAD, POST, PUT, or PATCH")
	reqBody := fs.String("body", "", "Request body for POST/PUT/PATCH (supports {{rand}}, {{num}}, {{ts}}, {{uuid}}, {{seq}})")
	reqBodyFile := fs.String("body-file", "", "Load request body from file for POST/PUT/PATCH")
	connectIP := fs.String("connect-ip", "", "Pin TCP/TLS dial to a specific Origin IP while keeping Host & SNI")
	stepRPS := fs.Int("step-rps", 0, "Step-load RPS increment per interval (0 = disabled)")
	stepInterval := fs.Int("step-interval", 10, "Step-load interval in seconds")
	maxErrorRate := fs.Float64("max-error-rate", 0, "Auto-stop test when (errors+5xx)% >= threshold (0 = disabled)")
	maxP95Ms := fs.Float64("max-p95-ms", 0, "Auto-stop test when P95 latency ms >= threshold (0 = disabled)")
	preset := fs.String("preset", "", "Website/CMS preset: auto, static, wordpress, woocommerce, laravel, dle, nextjs, drupal, joomla, cms")
	crawlSitemap := fs.Bool("crawl-sitemap", false, "Crawl robots.txt / sitemap.xml to populate real target paths")
	cookieJar := fs.Bool("cookie-jar", false, "Enable per-worker CookieJar & X-XSRF-TOKEN header for Laravel/WordPress/DLE")
	baseline := fs.Bool("baseline", false, "Measure 5-request idle baseline latency before test and print degradation delta")
	jsonOut := fs.Bool("json", false, "Print machine-readable JSON report to stdout at completion")
	targetsFile := fs.String("targets-file", "", "Path to .txt file of target domains/URLs for batch execution")
	cacheBust := fs.Bool("cache-bust", false, "Append cache-busting query param (?_cb=...) on HTTP requests")
	pathsSpec := fs.String("paths", "", "Comma-separated paths or path file for HTTP rotation (e.g. /,/login,/api)")
	scenario := fs.String("scenario", "", "Weighted HTTP scenario (e.g. 60:GET:/,30:GET:/api,10:POST:/login)")
	burst := fs.Bool("burst", false, "Enable burst/spike load profile")
	burstWindow := fs.Int("burst-window", 5, "Burst active window in seconds")
	burstCooldown := fs.Int("burst-cooldown", 10, "Burst cooldown window in seconds")
	dnsDomain := fs.String("dns-domain", "example.com", "Domain to query when -method=dns")
	dnsType := fs.String("dns-type", "A", "DNS record type (A, AAAA, MX, TXT, NS) when -method=dns")
	wordlist := fs.String("wordlist", "", "Custom subdomain wordlist file path for -method=subenum")
	noPassive := fs.Bool("no-passive", false, "Disable passive OSINT sources for -method=subenum")
	noBrute := fs.Bool("no-bruteforce", false, "Disable DNS wordlist brute-force for -method=subenum")
	probeHTTP := fs.Bool("probe-http", false, "Probe HTTP/HTTPS status, server, and title on discovered subdomains")
	verifyOrigin := fs.Bool("verify-origin", false, "Verify whether non-Cloudflare IPs serve the root domain directly")
	maxDepth := fs.Int("max-depth", 5, "Maximum active subdomain depth below target (default 5; passive keeps all depths)")
	forceScan := fs.Bool("force", false, "Continue passive scan even if target domain returns NXDOMAIN")
	cookie := fs.String("cookie", "", "Cookie header value for HTTP requests")
	var headers headerList
	fs.Var(&headers, "header", "Custom HTTP header 'Key: Value' (repeatable)")
	proxyFile := fs.String("proxy-file", "", "Load proxies from a .txt or .json file (or URL)")
	proxyURL := fs.String("proxy-url", "", "Load proxies directly from an HTTP/HTTPS URL (.txt or .json)")
	noProxy := fs.Bool("no-proxy", false, "Disable proxies for this run (ignores proxies in config.json)")
	proxyCheck := fs.Bool("proxy-check", false, "Health-check loaded proxies, drop dead ones, and sort by lowest latency")
	proxyCheckURL := fs.String("proxy-check-url", "https://cp.cloudflare.com/generate_204", "Target URL for -proxy-check")
	updateCF := fs.Bool("update-cf", false, "Force check & update Cloudflare IPv4/IPv6 CIDR cache file")
	diffFlag := fs.String("diff", "", "Compare two JSON reports: -diff old.json,new.json")
	diffSubs := fs.String("diff-subdomains", "", "Compare two subenum JSON reports: -diff-subdomains old.json,new.json")
	examplesFlag := fs.Bool("examples", false, "Print ready-to-copy CLI examples and exit")
	expectStatus := fs.Int("expect-status", 0, "Assert expected HTTP status code (mismatches count as errors)")
	expectText := fs.String("expect-text", "", "Assert expected substring in HTTP response body (missing counts as error)")
	exportPath := fs.String("export", "", "Export report to file (.json, .csv, .md, .html, .txt)")
	dryRun := fs.Bool("dry-run", false, "Validate target, Scope Guard, and print plan without sending traffic")
	yes := fs.Bool("yes", false, "Confirm authorization non-interactively")

	if err := fs.Parse(os.Args[1:]); err != nil {
		os.Exit(2)
	}

	// Route human-readable logs to stderr when -json is set so stdout stays pure JSON for piping (e.g. | jq).
	origStdout := os.Stdout
	if *jsonOut {
		os.Stdout = os.Stderr
	}

	if *listAgents {
		printAgentCatalog()
		return true
	}

	if *examplesFlag {
		printCLIExamples()
		return true
	}

	if *versionFlag {
		fmt.Printf("ddos-tool v%s (%s/%s, %s)\n", appVersion, runtime.GOOS, runtime.GOARCH, runtime.Version())
		return true
	}

	if *diffSubs != "" {
		parts := strings.SplitN(*diffSubs, ",", 2)
		if len(parts) != 2 {
			errorMsg("Usage: -diff-subdomains old.json,new.json")
			os.Exit(1)
		}
		if err := diffSubdomains(strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1])); err != nil {
			errorMsg(err.Error())
			os.Exit(1)
		}
		return true
	}

	if *diffFlag != "" {
		parts := strings.SplitN(*diffFlag, ",", 2)
		if len(parts) != 2 {
			errorMsg("Usage: -diff old.json,new.json")
			os.Exit(1)
		}
		if err := diffReports(strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1])); err != nil {
			errorMsg(err.Error())
			os.Exit(1)
		}
		return true
	}

	if *updateCF {
		if err := ensureCloudflareCIDRs(true); err != nil {
			errorMsg(err.Error())
			if *target == "" && *cidr == "" && *method == "" {
				os.Exit(1)
			}
		}
		if *target == "" && *cidr == "" && *method == "" {
			return true
		}
	}

	// If no action flags were provided, fall back to interactive menu
	if *target == "" && *cidr == "" && *method == "" && *targetsFile == "" && !*serverSpecsFlag && !*optimizeFlag && !*optimizeApplyFlag && !*optimizePersistFlag && !*optimizeRollbackFlag && !(*proxyCheck && (*proxyFile != "" || *proxyURL != "")) {
		return false
	}

	if *optimizeRollbackFlag {
		msg, err := rollbackServerOptimizations()
		if err != nil {
			errorMsg(err.Error())
			os.Exit(1)
		}
		success(msg)
		if *target == "" && *cidr == "" && *method == "" && *targetsFile == "" {
			return true
		}
	}

	if *optimizeFlag || *optimizeApplyFlag || *optimizePersistFlag {
		var rep OptimizationReport
		if *optimizeApplyFlag || *optimizePersistFlag {
			rep = applyServerOptimizations()
		} else {
			rep = buildOptimizationReport()
		}
		if *optimizePersistFlag {
			if msg, err := persistLinuxOptimizations(); err != nil {
				errorMsg(err.Error())
			} else {
				success(msg)
			}
		}
		if *jsonOut {
			if data, err := json.MarshalIndent(rep, "", "  "); err == nil {
				fmt.Println(string(data))
			}
		} else {
			printOptimizationReport(rep)
		}
		if *target == "" && *cidr == "" && *method == "" && *targetsFile == "" {
			return true
		}
	}

	if *serverSpecsFlag {
		specs := getServerSpecs()
		if *jsonOut {
			if data, err := json.MarshalIndent(specs, "", "  "); err == nil {
				fmt.Println(string(data))
			}
		} else {
			printServerSpecs(specs)
		}
		if *target == "" && *cidr == "" && *method == "" && *targetsFile == "" {
			return true
		}
	}

	activeConfigPath = *configFile
	loadConfig(activeConfigPath)

	// Apply per-run overrides without mutating saved config.json
	if *threads > 0 {
		if *threads == 1 {
			config.MultiThreadEnabled = false
		} else {
			config.MultiThreadEnabled = true
			config.ThreadCount = *threads
		}
	}
	if w := getWorkerCount(); w > 1 {
		specs := getServerSpecs()
		if w > specs.MaxSafeThreads {
			warning(fmt.Sprintf("Requested %d threads exceeds server safe max (%d) — limiting factor: %s", w, specs.MaxSafeThreads, specs.BottleneckReason))
		}
	}
	if *rps >= 0 {
		config.RateLimitRPS = *rps
	}
	if *ramp >= 0 {
		config.RampUpSeconds = *ramp
	}
	if *profile != "" {
		config.HTTPProfile = normalizeHTTPProfile(*profile)
	}
	if *agents != "" {
		ids, err := parseAgentSelection(*agents)
		if err != nil {
			errorMsg(err.Error())
			os.Exit(1)
		}
		config.SelectedAgents = ids
		config.HTTPProfile = ProfileMulti
	}
	if *agentOrder != "" {
		config.AgentOrder = strings.ToLower(strings.TrimSpace(*agentOrder))
	}
	if config.AgentOrder == "" {
		config.AgentOrder = "random"
	}
	if *customUA != "" {
		config.CustomUserAgent = *customUA
		if config.HTTPProfile == "" || config.HTTPProfile == ProfileNormal {
			config.HTTPProfile = ProfileCustom
		}
	}
	if *httpMethod != "" {
		config.HTTPMethod = strings.ToUpper(strings.TrimSpace(*httpMethod))
	}
	if *cacheBust {
		config.CacheBust = true
	}
	if *pathsSpec != "" {
		parsedPaths, err := parsePathsSpec(*pathsSpec)
		if err != nil {
			errorMsg(err.Error())
			os.Exit(1)
		}
		config.TargetPaths = parsedPaths
	}
	if *scenario != "" {
		config.ScenarioSpec = *scenario
	}
	if *burst {
		config.BurstEnabled = true
		config.BurstWindowSec = *burstWindow
		config.BurstCooldownSec = *burstCooldown
	}
	if *threads < 0 {
		errorMsg(fmt.Sprintf("Invalid -threads %d (must be >= 0)", *threads))
		os.Exit(1)
	}
	if *maxDepth < 1 {
		errorMsg(fmt.Sprintf("Invalid -max-depth %d (must be >= 1)", *maxDepth))
		os.Exit(1)
	}
	if *stepRPS > 0 && *stepInterval <= 0 {
		errorMsg(fmt.Sprintf("Invalid -step-interval %d (must be > 0 when -step-rps is set)", *stepInterval))
		os.Exit(1)
	}
	if *burst && (*burstWindow <= 0 || *burstCooldown <= 0) {
		errorMsg("Invalid burst settings: -burst-window and -burst-cooldown must be > 0")
		os.Exit(1)
	}
	if *port < 1 || *port > 65535 {
		errorMsg(fmt.Sprintf("Invalid -port %d (must be 1-65535)", *port))
		os.Exit(1)
	}
	if *duration <= 0 {
		errorMsg(fmt.Sprintf("Invalid -duration %d (must be > 0)", *duration))
		os.Exit(1)
	}
	if *packetSize < 1 || *packetSize > 65507 {
		errorMsg(fmt.Sprintf("Invalid -packet-size %d (must be 1-65507)", *packetSize))
		os.Exit(1)
	}
	if *connectIP != "" {
		ipStr := strings.TrimSpace(*connectIP)
		if net.ParseIP(ipStr) == nil {
			errorMsg(fmt.Sprintf("Invalid -connect-ip %q (must be a valid IPv4/IPv6 address)", ipStr))
			os.Exit(1)
		}
		config.ConnectIP = ipStr
	}
	if *reqBody != "" {
		config.RequestBody = *reqBody
	}
	if *reqBodyFile != "" {
		data, err := os.ReadFile(*reqBodyFile)
		if err != nil {
			errorMsg(fmt.Sprintf("Failed to read -body-file '%s': %v", *reqBodyFile, err))
			os.Exit(1)
		}
		config.RequestBody = string(data)
	}
	if *stepRPS > 0 {
		config.StepRPS = *stepRPS
		config.StepIntervalSec = *stepInterval
	}
	if *maxErrorRate < 0 || *maxErrorRate > 100 {
		errorMsg(fmt.Sprintf("Invalid -max-error-rate %.1f (must be 0-100)", *maxErrorRate))
		os.Exit(1)
	}
	if *maxErrorRate > 0 {
		config.MaxErrorRate = *maxErrorRate
	}
	if *maxP95Ms < 0 {
		errorMsg(fmt.Sprintf("Invalid -max-p95-ms %.1f (must be >= 0)", *maxP95Ms))
		os.Exit(1)
	}
	if *maxP95Ms > 0 {
		config.MaxP95Ms = *maxP95Ms
	}
	if *expectStatus > 0 {
		config.ExpectStatus = *expectStatus
	}
	if *expectText != "" {
		config.ExpectText = *expectText
	}
	if *cookieJar {
		config.CookieJarEnabled = true
	}
	if len(headers) > 0 || *cookie != "" {
		if config.CustomHeaders == nil {
			config.CustomHeaders = make(map[string]string)
		}
		for _, h := range headers {
			if idx := strings.Index(h, ":"); idx > 0 {
				k := strings.TrimSpace(h[:idx])
				v := strings.TrimSpace(h[idx+1:])
				if k != "" {
					config.CustomHeaders[k] = v
				}
			}
		}
		if *cookie != "" {
			config.CustomHeaders["Cookie"] = *cookie
		}
	}
	if *noProxy {
		disableProxies()
	}
	if *proxyFile != "" {
		if err := loadProxiesFromFile(*proxyFile); err != nil {
			errorMsg(err.Error())
			os.Exit(1)
		}
	}
	if *proxyURL != "" {
		if err := loadProxiesFromURL(*proxyURL); err != nil {
			errorMsg(err.Error())
			os.Exit(1)
		}
	}
	if *proxyCheck {
		alive, _ := checkProxyHealth(*proxyCheckURL, 50, 4*time.Second)
		if *target == "" && *cidr == "" && *method == "" && *targetsFile == "" {
			return true
		}
		if alive == 0 {
			errorMsg("Aborting: -proxy-check found 0 working proxies (refusing to fall back to direct IP)")
			os.Exit(1)
		}
	}
	switch strings.ToLower(strings.TrimSpace(*scopeGuard)) {
	case "on", "true", "1":
		config.ScopeGuardEnabled = true
	case "off", "false", "0":
		config.ScopeGuardEnabled = false
	}
	if *allow != "" {
		for _, entry := range strings.Split(*allow, ",") {
			entry = strings.TrimSpace(entry)
			if entry != "" {
				config.AllowedCIDRs = append(config.AllowedCIDRs, entry)
			}
		}
	}

	if !*yes && !*dryRun {
		confirmation := readLine("Do you have proper authorization to test? (yes/no): ")
		if strings.ToLower(confirmation) != "yes" && strings.ToLower(confirmation) != "y" {
			errorMsg("Authorization required. Exiting.")
			os.Exit(1)
		}
	}

	// Validate Scope Guard before doing anything
	checkTarget := *target
	if checkTarget == "" {
		checkTarget = *cidr
	}
	if checkTarget != "" {
		if ok, reason := isTargetAllowed(checkTarget); !ok {
			errorMsg(fmt.Sprintf("Scope Guard blocked target %s: %s", checkTarget, reason))
			os.Exit(1)
		}
	}

	m := strings.ToLower(strings.TrimSpace(*method))
	if m == "" {
		if *cidr != "" {
			m = "udp"
		} else {
			m = "http"
		}
	}

	if *dryRun {
		info("🧪 DRY RUN — No traffic will be sent.")
		fmt.Printf("  Target:      %s\n", checkTarget)
		fmt.Printf("  Method:      %s\n", m)
		fmt.Printf("  Port:        %d\n", *port)
		fmt.Printf("  Duration:    %ds\n", *duration)
		specs := getServerSpecs()
		fmt.Printf("  Threads:     %d (multi-thread: %t, server rec/max: %d/%d)\n",
			getWorkerCount(), config.MultiThreadEnabled, specs.RecommendedThreads, specs.MaxSafeThreads)
		fmt.Printf("  PacketSize:  %d\n", *packetSize)
		fmt.Printf("  RateLimit:   %d/s (Ramp-up: %ds)\n", config.RateLimitRPS, config.RampUpSeconds)
		fmt.Printf("  HTTPProfile: %s (order: %s, agents: %v)\n",
			normalizeHTTPProfile(config.HTTPProfile), config.AgentOrder, config.SelectedAgents)
		fmt.Printf("  HTTPMethod:  %s (CacheBust: %t, Paths: %v)\n", config.HTTPMethod, config.CacheBust, config.TargetPaths)
		fmt.Printf("  Scenario:    %s (Burst: %t, Window: %ds, Cooldown: %ds)\n",
			config.ScenarioSpec, config.BurstEnabled, config.BurstWindowSec, config.BurstCooldownSec)
		fmt.Printf("  ConfigFile:  %s\n", activeConfigPath)
		fmt.Printf("  ScopeGuard:  %t (AllowPrivate=%t, AllowedCIDRs=%v)\n",
			config.ScopeGuardEnabled, config.AllowPrivateOnly, config.AllowedCIDRs)
		return true
	}

	if *targetsFile == "" && *target == "" && *cidr == "" {
		errorMsg("Target required: provide -target, -cidr, or -targets-file")
		os.Exit(1)
	}

	var batchTargets []string
	if *targetsFile != "" {
		raw, err := os.ReadFile(*targetsFile)
		if err != nil {
			errorMsg(fmt.Sprintf("Failed to read -targets-file '%s': %v", *targetsFile, err))
			os.Exit(1)
		}
		for _, line := range strings.Split(string(raw), "\n") {
			line = strings.TrimSpace(line)
			if line != "" && !strings.HasPrefix(line, "#") {
				batchTargets = append(batchTargets, line)
			}
		}
		if len(batchTargets) == 0 {
			errorMsg(fmt.Sprintf("No targets found in '%s'", *targetsFile))
			os.Exit(1)
		}
	} else {
		batchTargets = []string{*target}
	}

	if *crawlSitemap && len(batchTargets) > 0 && batchTargets[0] != "" {
		if paths, err := crawlSitemapPaths(batchTargets[0], 200); err != nil {
			warning(err.Error())
		} else {
			config.TargetPaths = append(config.TargetPaths, paths...)
		}
	}
	if *preset != "" && len(batchTargets) > 0 {
		if err := applyWebsitePreset(*preset, batchTargets[0]); err != nil {
			errorMsg(err.Error())
			os.Exit(1)
		}
	}

	var idleP50, idleP95 float64
	if *baseline && len(batchTargets) > 0 && batchTargets[0] != "" {
		idleP50, idleP95 = measureBaseline(batchTargets[0])
	}

	for _, currentTarget := range batchTargets {
		*target = currentTarget
		if currentTarget != "" {
			if ok, reason := isTargetAllowed(currentTarget); !ok {
				errorMsg(fmt.Sprintf("Scope Guard blocked target %s: %s", currentTarget, reason))
				continue
			}
		}

		switch m {
	case "scan":
		ports, err := parsePortsSpec(*portsSpec)
		if err != nil {
			errorMsg(err.Error())
			os.Exit(1)
		}
		scanPorts(*target, ports, config.ScanTimeout, config.MaxSubnetThreads)

	case "diag":
		runCloudflareAudit(*target)
		runDNSCheck(*target)
		runTLSCheck(*target, *port)
		networkDiagnostics(*target)

	case "cf-audit":
		runCloudflareAudit(*target)

	case "stack-detect", "cms-detect":
		detectTechStack(*target)

	case "sec-audit", "security-audit":
		runSecurityAudit(*target)

	case "subenum", "subdomain", "subfinder":
		runSubdomainFinder(*target, SubdomainScanOptions{
			WordlistPath: *wordlist,
			UsePassive:   !*noPassive,
			UseBrute:     !*noBrute,
			ProbeHTTP:    *probeHTTP,
			VerifyOrigin: *verifyOrigin,
			Force:        *forceScan,
			MaxDepth:     *maxDepth,
			Threads:      *threads,
		})

	case "http":
		urlStr := *target
		if !strings.HasPrefix(urlStr, "http://") && !strings.HasPrefix(urlStr, "https://") {
			urlStr = "https://" + urlStr
		}
		httpFlood(urlStr, *duration)

	case "http2":
		urlStr := *target
		if !strings.HasPrefix(urlStr, "http://") && !strings.HasPrefix(urlStr, "https://") {
			urlStr = "https://" + urlStr
		}
		http2StreamLoadTest(urlStr, *duration)

	case "http3", "quic":
		quicInitialLoadTest(*target, *port, *duration)

	case "tls-handshake", "tls":
		tlsHandshakeLoadTest(*target, *port, *duration)

	case "slow-http", "tcp-hold":
		urlStr := *target
		if !strings.HasPrefix(urlStr, "http://") && !strings.HasPrefix(urlStr, "https://") {
			urlStr = "https://" + urlStr
		}
		slowHTTPLoadTest(urlStr, *duration)

	case "grpc":
		urlStr := *target
		if !strings.HasPrefix(urlStr, "http://") && !strings.HasPrefix(urlStr, "https://") {
			urlStr = "https://" + urlStr
		}
		grpcLoadTest(urlStr, *duration)

	case "icmp":
		icmpLoadTest(*target, *duration, *packetSize)

	case "graphql":
		urlStr := *target
		if !strings.HasPrefix(urlStr, "http://") && !strings.HasPrefix(urlStr, "https://") {
			urlStr = "https://" + urlStr
		}
		graphqlLoadTest(urlStr, *duration)

	case "slow-read":
		urlStr := *target
		if !strings.HasPrefix(urlStr, "http://") && !strings.HasPrefix(urlStr, "https://") {
			urlStr = "https://" + urlStr
		}
		slowReadLoadTest(urlStr, *duration)

	case "http-range", "range":
		urlStr := *target
		if !strings.HasPrefix(urlStr, "http://") && !strings.HasPrefix(urlStr, "https://") {
			urlStr = "https://" + urlStr
		}
		httpRangeLoadTest(urlStr, *duration)

	case "sse":
		urlStr := *target
		if !strings.HasPrefix(urlStr, "http://") && !strings.HasPrefix(urlStr, "https://") {
			urlStr = "https://" + urlStr
		}
		sseLoadTest(urlStr, *duration)

	case "smtp":
		smtpLoadTest(*target, *port, *duration)

	case "ssh-kex", "ssh":
		sshKexLoadTest(*target, *port, *duration)

	case "mixed":
		mixedLoadTest(*target, *port, *duration, *packetSize)

	case "ws":
		wsURL := *target
		if !strings.HasPrefix(wsURL, "ws://") && !strings.HasPrefix(wsURL, "wss://") {
			wsURL = "wss://" + wsURL
		}
		webSocketLoadTest(wsURL, *duration)

	case "dns":
		dnsPort := *port
		if dnsPort == 80 {
			dnsPort = 53
		}
		dnsQueryLoadTest(*target, dnsPort, *dnsDomain, *dnsType, *duration)

	case "udp":
		if *cidr != "" {
			SubnetAttack(*cidr, *port, *duration, *packetSize, "udp", config.MaxSubnetThreads)
		} else {
			ip, err := resolveTargetToIP(*target)
			if err != nil {
				errorMsg(err.Error())
				os.Exit(1)
			}
			udpPlainFlood(ip, *port, *duration, *packetSize)
		}

	case "udp-random":
		if *cidr != "" {
			SubnetAttack(*cidr, *port, *duration, *packetSize, "udp-random", config.MaxSubnetThreads)
		} else {
			ip, err := resolveTargetToIP(*target)
			if err != nil {
				errorMsg(err.Error())
				os.Exit(1)
			}
			udpRandomFlood(ip, *port, *duration, *packetSize)
		}

	case "udp-spoof":
		ip, err := resolveTargetToIP(*target)
		if err != nil {
			errorMsg(err.Error())
			os.Exit(1)
		}
		udpSpoofFlood(ip, *port, *duration, *packetSize)

	case "tcp-syn":
		ip, err := resolveTargetToIP(*target)
		if err != nil {
			errorMsg(err.Error())
			os.Exit(1)
		}
		tcpSynFloodMulti(ip, *port, *duration)

	case "tcp-data":
		ip, err := resolveTargetToIP(*target)
		if err != nil {
			errorMsg(err.Error())
			os.Exit(1)
		}
		tcpDataFloodMulti(ip, *port, *duration, *packetSize)

	default:
		errorMsg(fmt.Sprintf("Unknown method: %s", m))
		os.Exit(1)
	}
	}

	if *baseline && idleP95 > 0 {
		printBaselineDelta(idleP50, idleP95)
	}

	if *exportPath != "" {
		if err := exportReport(*exportPath); err != nil {
			errorMsg(err.Error())
			os.Exit(1)
		}
	}

	if *jsonOut {
		os.Stdout = origStdout
		if data, err := json.MarshalIndent(buildFullReport(), "", "  "); err == nil {
			fmt.Println(string(data))
		}
	}

	if isSLABreached() {
		os.Exit(1)
	}

	return true
}

func printCLIExamples() {
	printColor(colorCyan, "\n=== ddos-tool Ready-to-Copy CLI Examples ===\n\n")
	fmt.Println("# 1. c99-style Subdomain Finder + Full DNS + HTTP Probe + Origin Verify:")
	fmt.Println("  ./bin/ddos-tool -target example.com -method subenum -probe-http -verify-origin -export subs.json -yes")
	fmt.Println("# 2. Subdomain Diff (compare old vs new):")
	fmt.Println("  ./bin/ddos-tool -diff-subdomains old.json,new.json")
	fmt.Println("# 3. Tech Stack & Security Header Audit:")
	fmt.Println("  ./bin/ddos-tool -target https://example.com -method stack-detect -yes")
	fmt.Println("  ./bin/ddos-tool -target https://example.com -method sec-audit -yes")
	fmt.Println("# 4. Load Proxies from URL + Health Check + HTTP Load Test:")
	fmt.Println("  ./bin/ddos-tool -target https://example.com -method http -proxy-url https://example.com/proxies.txt -proxy-check -duration 30 -yes")
	fmt.Println("# 5. Website/CMS Preset (WordPress / Laravel / DLE / Static) + Sitemap + CookieJar:")
	fmt.Println("  ./bin/ddos-tool -target https://example.com -method http -preset auto -crawl-sitemap -cookie-jar -baseline -duration 30 -yes")
	fmt.Println("# 6. Origin IP Pinning + Dynamic POST Body + Step-Load + SLA Auto-Stop:")
	fmt.Println(`  ./bin/ddos-tool -target https://example.com -method http -http-method POST -body '{"id":"{{uuid}}"}' -connect-ip 203.0.113.10 -rps 50 -step-rps 50 -max-error-rate 25 -max-p95-ms 1500 -duration 60 -yes`)
	fmt.Println("# 7. TLS Handshake / Slow-HTTP / HTTP3 / gRPC / Mixed:")
	fmt.Println("  ./bin/ddos-tool -target https://example.com -method tls-handshake -threads 50 -duration 15 -yes")
	fmt.Println("  ./bin/ddos-tool -target https://example.com -method slow-http -threads 200 -duration 30 -yes")
	fmt.Println("  ./bin/ddos-tool -target https://example.com -method mixed -duration 20 -yes")
	fmt.Println()
}
