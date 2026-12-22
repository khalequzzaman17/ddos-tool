package main

import (
	"flag"
	"fmt"
	"os"
	"strings"
)

// headerList implements flag.Value for repeatable -header "Key: Value" flags.
type headerList []string

func (h *headerList) String() string { return strings.Join(*h, ", ") }
func (h *headerList) Set(val string) error {
	*h = append(*h, val)
	return nil
}

// parseAndRunCLI checks for non-interactive CLI flags.
// Returns true if a CLI action was executed (or dry-run printed) and main should exit.
func parseAndRunCLI() bool {
	if len(os.Args) <= 1 {
		return false
	}

	fs := flag.NewFlagSet("ddos-tool", flag.ContinueOnError)
	configFile := fs.String("config", "config.json", "Path to client config JSON file")
	target := fs.String("target", "", "Target IP, hostname, or URL")
	cidr := fs.String("cidr", "", "Target CIDR subnet (e.g. 192.168.1.0/24)")
	port := fs.Int("port", 80, "Target port (1-65535)")
	portsSpec := fs.String("ports", "common", "Port scan spec ('common', '80,443', or '1-1024')")
	method := fs.String("method", "", "Method: udp, udp-random, udp-spoof, tcp-syn, tcp-data, http, http2, ws, dns, scan, diag, cf-audit")
	duration := fs.Int("duration", 10, "Test duration in seconds")
	threads := fs.Int("threads", 0, "Worker thread count (overrides config)")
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
	httpMethod := fs.String("http-method", "", "HTTP method for -method=http: GET, HEAD, or POST")
	cacheBust := fs.Bool("cache-bust", false, "Append cache-busting query param (?_cb=...) on HTTP requests")
	pathsSpec := fs.String("paths", "", "Comma-separated paths or path file for HTTP rotation (e.g. /,/login,/api)")
	scenario := fs.String("scenario", "", "Weighted HTTP scenario (e.g. 60:GET:/,30:GET:/api,10:POST:/login)")
	burst := fs.Bool("burst", false, "Enable burst/spike load profile")
	burstWindow := fs.Int("burst-window", 5, "Burst active window in seconds")
	burstCooldown := fs.Int("burst-cooldown", 10, "Burst cooldown window in seconds")
	dnsDomain := fs.String("dns-domain", "example.com", "Domain to query when -method=dns")
	dnsType := fs.String("dns-type", "A", "DNS record type (A, AAAA, MX, TXT, NS) when -method=dns")
	cookie := fs.String("cookie", "", "Cookie header value for HTTP requests")
	var headers headerList
	fs.Var(&headers, "header", "Custom HTTP header 'Key: Value' (repeatable)")
	proxyFile := fs.String("proxy-file", "", "Load proxies from a .txt or .json file")
	updateCF := fs.Bool("update-cf", false, "Force check & update Cloudflare IPv4/IPv6 CIDR cache file")
	diffFlag := fs.String("diff", "", "Compare two JSON reports: -diff old.json,new.json")
	exportPath := fs.String("export", "", "Export report to file (.json, .csv, .md, .html, .txt)")
	dryRun := fs.Bool("dry-run", false, "Validate target, Scope Guard, and print plan without sending traffic")
	yes := fs.Bool("yes", false, "Confirm authorization non-interactively")

	if err := fs.Parse(os.Args[1:]); err != nil {
		os.Exit(2)
	}

	if *listAgents {
		printAgentCatalog()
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
	if *target == "" && *cidr == "" && *method == "" {
		return false
	}

	activeConfigPath = *configFile
	loadConfig(activeConfigPath)

	// Apply per-run overrides without mutating saved config.json
	if *threads > 0 {
		config.ThreadCount = *threads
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
	if *proxyFile != "" {
		if err := loadProxiesFromFile(*proxyFile); err != nil {
			errorMsg(err.Error())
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
		fmt.Printf("  Threads:     %d\n", config.ThreadCount)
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

	if *exportPath != "" {
		if err := exportReport(*exportPath); err != nil {
			errorMsg(err.Error())
			os.Exit(1)
		}
	}

	return true
}
