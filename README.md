# ddos-tool

> **Go-based network traffic testing, diagnostics, and security research utility for authorized environments.**

`ddos-tool` is an interactive and scriptable command-line network testing utility written in Go.

It provides TCP, UDP, HTTP, **HTTP/2 multiplexed**, **HTTP/3 QUIC**, **WebSocket**, **TLS Handshake**, **Slow-HTTP / Slow-Read**, **gRPC**, **GraphQL**, **SSE**, **ICMP**, **SMTP/SSH**, **Mixed L4+L7**, and **DNS** traffic-generation methods, **c99-style Subdomain Finder & Full Dynamic DNS Enumerator**, **CMS/Website stack detection & presets** (`static`, `wordpress`, `woocommerce`, `laravel`, `dle`, `nextjs`, `drupal`, `joomla`), **Web Security & Header Audit**, **non-interactive CLI automation** (`-json`, `-targets-file`, `-baseline`, `-step-rps`, `-max-error-rate`, `-max-p95-ms`), **Authorized Scope Guard**, **HTTP browser & bot User-Agent profiles**, **concurrent port scanning & banner grabbing**, **Cloudflare & Origin exposure audit**, **multi-format report export & diffing**, **URL/file proxy loading & health checking**, and **subnet-based testing**.

The project is intended only for **authorized penetration testing, security research, network performance testing, education, and controlled laboratory environments**.

> ⚠️ **Only test systems and networks that you own or have explicit authorization to test.**

---

## Features

> ⚠️ These capabilities can generate substantial traffic. Define a written scope, approved test window, and conservative resource limits before running a test.

### Traffic Testing

* **UDP testing**: plain payload (`udp`), random payload (`udp-random`), spoof-source (`udp-spoof`), and multi-target UDP
* **TCP testing**: single-threaded and multi-threaded TCP SYN (`tcp-syn`) and persistent-connection TCP data (`tcp-data`)
* **HTTP testing**: `GET`, `HEAD`, and `POST` requests with configurable profiles, **weighted route+method scenarios** (`-scenario`), custom headers/cookies, path rotation, cache-busting (`?_cb=...`), and proxy rotation
* **HTTP/2 & HTTP/3 QUIC testing** (`http2`, `http3`): concurrent HTTP/2 multiplexed streams and RFC 9000 QUIC v1 Initial UDP probes
* **TLS, Slow-Connection & Protocol testing**: `tls-handshake`, `slow-http` (connection hold), `slow-read` (small-window read), `http-range`, `sse`, `grpc`, `graphql`, `smtp`, `ssh-kex`, `icmp`, and `mixed` (L4 + L7 combined)
* **Website / CMS Presets & Sitemap Crawler**: `-preset` (`auto`, `static`, `wordpress`, `woocommerce`, `laravel`, `dle`, `nextjs`, `drupal`, `joomla`, `cms`), `-crawl-sitemap`, `-cookie-jar` (`X-XSRF-TOKEN`), `-connect-ip`, `-body`/`-body-file` templates, and `-expect-status`/`-expect-text` assertions
* **WebSocket load testing** (`ws`): concurrent `ws://` / `wss://` connections sending masked RFC 6455 text frames
* **DNS query load testing** (`dns`): concurrent RFC 1035 UDP DNS queries (`A`, `AAAA`, `MX`, `TXT`, `NS`) against local resolvers or authoritative servers
* **Subnet-based testing**: CIDR parsing, active host discovery, and concurrent subnet testing
* **Rate Limiting, Step-Load, Burst & SLA Auto-Stop**: configurable RPS/PPS (`-rps`), linear ramp-up (`-ramp`), step-load increments (`-step-rps`, `-step-interval`), burst/cooldown cycles (`-burst`), pre-flight baseline delta (`-baseline`), and SLA auto-stop (`-max-error-rate`, `-max-p95-ms`)

### Reconnaissance, Security, Diagnostics & Reporting

* **c99-Style Subdomain Finder & Full DNS Enumerator** (`subenum`): validates any global TLD/ccTLD/IDN (including `.pp.ua`, `.com.bd`), detects `NXDOMAIN`, queries 6 passive OSINT sources (`crt.sh`, `HackerTarget`, `AnubisDB`, `AlienVault OTX`, `Wayback CDX`, `RapidDNS`) + wildcard-filtered recursive discovery up to 5 levels (`-max-depth`), enumerates all DNS records (`A`, `AAAA`, `CNAME`, `NS`, `MX`, `TXT/SPF`, `DMARC`, `DKIM`, `BIMI`, `MTA-STS`, `SRV`, `SOA`, `CAA`, `DS`, `DNSKEY`), probes HTTP (`-probe-http`), and verifies Origin IPs (`-verify-origin`)
* **Website Stack & Security Audits**: `stack-detect` (WordPress, WooCommerce, Laravel, DLE, Next.js, Drupal, Joomla, Static) and `sec-audit` (HSTS, CSP, XFO, CORS, cookie flags, `OPTIONS Allow`)
* **Proxy URL Loader, SOCKS4/SOCKS5 & Fail-Closed Failover**: load proxies from Proxifly, local `.txt`/`.json` files, or HTTP/HTTPS URLs (`-proxy-url`), health-check & sort by latency (`-proxy-check`), with `http`/`https`/`socks4`/`socks4a`/`socks5` transport support, source-aware auto-refresh, 30s cooldown circuit-breaker recovery, and fail-closed protection (never falls back to direct/server IP when proxy mode is enabled)
* **Source Server Specs & Capacity Limits** (`-server-specs`): inspects CPU cores, `GOMAXPROCS`, RAM, active NICs/link speed, kernel stack (`somaxconn`, ephemeral ports, `RLIMIT_NOFILE`), recommends safe thread limits, auto-raises `RLIMIT_NOFILE` in multi-thread mode, and auto-throttles on OS socket/FD exhaustion
* **Kernel, Swap & Server Optimization** (`-optimize`, `-optimize-apply`, `-optimize-persist`, `-optimize-rollback`): compares current vs recommended `RLIMIT_NOFILE`, Swap, `vm.swappiness`, and kernel networking `sysctl` parameters (`somaxconn`, `netdev_max_backlog`, `tcp_max_syn_backlog`, `rmem_max`, `wmem_max`, `file-max`, `ip_local_port_range`, `tcp_tw_reuse`, `tcp_fin_timeout`), applies safe/root tuning, and supports reboot persistence & rollback on Linux
* **Persistent Sub-Menus & Safe Ctrl+C Confirmation**: sub-menus stay active until `Back to Main Menu` is chosen, and accidental `Ctrl+C` in interactive menus prompts for `yes`/`no` confirmation before terminating

* **Authorized Scope Guard**: optional allowlist enforcement (`AllowedCIDRs`, `AllowPrivateOnly`) that blocks out-of-scope IPs, CIDRs, and hostnames before any traffic is sent
* **Non-Interactive CLI & Dry-Run**: full flag-driven execution (`-target`, `-method`, `-dry-run`, `-yes`, `-config`, etc.) for repeatable runs and automation
* **Port Scanner & Banner Grabber**: concurrent port scanning (`common`, `80,443`, or `1-1024`) with service identification (including cPanel, WHM, Webmail, DirectAdmin, CyberPanel, Webuzo, Plesk, Webmin, databases, and common infra ports) and banner grabbing
* **Extended Network Diagnostics**: Ping, Traceroute, DNS & Reverse DNS, TLS/SSL certificate & cipher inspection, local interfaces & ARP neighbors, and **Cloudflare & Origin Exposure Audit**
* **HTTP Request Profiles**: built-in catalog of browser, SEO crawler, AI/LLM bot, and social/monitoring User-Agents (`random` or `round-robin` order, or custom UA)
* **Live Metrics, Generator Health & Latency Percentiles**: tracks RPS/PPS, Mbps, errors, timeouts, HTTP status codes (`2xx`/`3xx`/`4xx`/`5xx`, `403`, `429`, `503`), Cloudflare hits/mitigations, `min`/`avg`/`p50`/`p95`/`p99`/`max` latency, and live goroutine/heap/socket-warning telemetry
* **Full Protocol Coverage in Both CLI & Interactive Modes**: `More Protocols` interactive sub-menu (`HTTP/3`, `TLS Handshake`, `Slow-HTTP`, `Slow-Read`, `HTTP-Range`, `SSE`, `gRPC`, `GraphQL`, `SMTP`, `SSH-KEX`, `ICMP`, `Mixed`), optional interactive baseline latency probe, and `-version` CLI flag
* **Multi-Format Export & Report Diff**: export results to `.txt`, `.json`, `.csv`, `.md`, or `.html`, and compare two JSON reports with `-diff old.json,new.json`

---

## Interactive CLI

The application provides a 12-option menu-driven terminal interface:

```text
📋 Main Menu:

1. 🚀 Start Attack (Single Target)
2. 🌐 Subnet Attack
3. 🔍 Port Scanner & Banner Grabber
4. 🩺 Extended Network Diagnostics
5. 🔧 Configure Proxy
6. 📊 View Statistics
7. 💾 Save / Export Results (TXT/JSON/CSV/MD)
8. 🛠️ Advanced Features
9. 🧹 Validate Proxies
10. ⚙️ Config & Scope Guard Settings
11. 📋 Show Authorization Guidelines
12. 🚪 Exit
```

The single-target traffic-testing menu provides:

```text
=== Attack / Load Test Configuration ===

1. UDP Flood
2. TCP SYN Flood
3. TCP Data Flood
4. HTTP Flood (Domain/URL, Profiles, Weighted Scenario)
5. UDP Spoof Flood
6. Multi-Target Attack
7. DNS Query Load Test (ns1/ns2 / Local DNS)
8. WebSocket Load Test (ws:// / wss://)
9. HTTP/2 Multiplexed Stream Test
```

---

## Non-Interactive CLI Usage

Passing flags runs `ddos-tool` directly without entering the interactive menu.

### Common Flags

| Flag | Default | Description |
| ---- | ------- | ----------- |
| `-target` | `""` | Target IP, hostname, or URL |
| `-cidr` | `""` | Target CIDR subnet (e.g. `192.168.1.0/24`) |
| `-method` | `""` | `udp`, `udp-random`, `udp-spoof`, `tcp-syn`, `tcp-data`, `http`, `http2`, `http3`, `ws`, `dns`, `tls-handshake`, `slow-http`, `slow-read`, `http-range`, `sse`, `grpc`, `icmp`, `graphql`, `smtp`, `ssh-kex`, `mixed`, `scan`, `diag`, `cf-audit`, `subenum`, `stack-detect`, `sec-audit` |
| `-port` | `80` | Target port (`1-65535`) |
| `-ports` | `common` | Port scan spec (`common`, `80,443`, or `1-1024`) |
| `-duration` | `10` | Test duration in seconds |
| `-threads` | `0` | Worker thread count (overrides config) |
| `-packet-size` | `1024` | Packet size in bytes |
| `-rps` | `-1` | Rate limit in requests/packets per second (`0` = unlimited, `-1` = use config) |
| `-ramp` | `-1` | Ramp-up duration in seconds (`0` = none, `-1` = use config) |
| `-config` | `config.json` | Path to client config JSON file |
| `-scope-guard` | `""` | Override Scope Guard (`on` or `off`) |
| `-allow` | `""` | Comma-separated CIDRs/IPs to add to allowlist for this run |
| `-profile` | `""` | HTTP profile: `normal`, `random-all`, `browser`, `seo-bot`, `ai-bot`, `social-bot`, `multi`, `custom` |
| `-agents` | `""` | Comma-separated agent IDs or numbers (e.g. `gptbot,claudebot,chrome-mac`) |
| `-agent-order` | `""` | Agent selection order: `random` (default) or `round-robin` |
| `-list-agents` | `false` | List all available browser and bot agents and exit |
| `-ua` | `""` | Custom User-Agent string when `-profile=custom` |
| `-http-method` | `""` | HTTP method for `-method=http/http2`: `GET`, `HEAD`, `POST`, `PUT`, or `PATCH` |
| `-body` | `""` | Request body for POST/PUT/PATCH (supports `{{rand}}`, `{{num}}`, `{{ts}}`, `{{uuid}}`, `{{seq}}`) |
| `-body-file` | `""` | Load request body from file |
| `-connect-ip` | `""` | Pin TCP/TLS dial to an Origin IP while keeping `Host` & TLS SNI |
| `-expect-status` | `0` | Assert expected HTTP status code (mismatches count as errors) |
| `-expect-text` | `""` | Assert expected substring in response body |
| `-preset` | `""` | Website/CMS preset: `auto`, `static`, `wordpress`, `woocommerce`, `laravel`, `dle`, `nextjs`, `drupal`, `joomla`, `cms` |
| `-crawl-sitemap` | `false` | Crawl `robots.txt` / `sitemap.xml` to populate real target paths |
| `-cookie-jar` | `false` | Enable per-worker `CookieJar` & `X-XSRF-TOKEN` header |
| `-baseline` | `false` | Measure 5-request idle baseline latency before test and print degradation delta |
| `-step-rps` | `0` | Step-load RPS increment per interval |
| `-step-interval` | `10` | Step-load interval in seconds |
| `-max-error-rate` | `0` | Auto-stop & exit non-zero when `(errors+5xx)% >= threshold` |
| `-max-p95-ms` | `0` | Auto-stop & exit non-zero when P95 latency ms `>= threshold` |
| `-cache-bust` | `false` | Append cache-busting query param (`?_cb=...`) on HTTP requests |
| `-paths` | `""` | Comma-separated paths or path file for HTTP rotation (e.g. `/,/login,/api`) |
| `-scenario` | `""` | Weighted HTTP scenario (e.g. `60:GET:/,30:GET:/api,10:POST:/login`) |
| `-burst` | `false` | Enable burst/spike load profile |
| `-burst-window` | `5` | Burst active window in seconds |
| `-burst-cooldown` | `10` | Burst cooldown window in seconds |
| `-dns-domain` | `example.com` | Domain to query when `-method=dns` |
| `-dns-type` | `A` | DNS record type (`A`, `AAAA`, `MX`, `TXT`, `NS`) when `-method=dns` |
| `-cookie` | `""` | Cookie header value for HTTP requests |
| `-header` | — | Custom HTTP header `'Key: Value'` (repeatable) |
| `-proxy-file` | `""` | Load proxies from a `.txt` or `.json` file (or URL) |
| `-proxy-url` | `""` | Load proxies directly from an HTTP/HTTPS URL (`.txt` or `.json`) |
| `-proxy-check` | `false` | Health-check loaded proxies, drop dead ones, and sort by lowest latency |
| `-proxy-check-url` | `https://cp.cloudflare.com/generate_204` | Target URL for `-proxy-check` |
| `-wordlist` | `""` | Custom subdomain wordlist file for `-method=subenum` |
| `-no-passive` | `false` | Disable passive OSINT sources for `-method=subenum` |
| `-no-bruteforce` | `false` | Disable DNS wordlist brute-force for `-method=subenum` |
| `-probe-http` | `false` | Probe HTTP/HTTPS status, server, and title on discovered subdomains |
| `-verify-origin` | `false` | Verify whether non-Cloudflare IPs serve the root domain directly |
| `-max-depth` | `5` | Maximum active subdomain depth below target |
| `-force` | `false` | Continue passive scan even if target domain returns `NXDOMAIN` |
| `-targets-file` | `""` | Path to `.txt` file of target domains/URLs for batch execution |
| `-json` | `false` | Print pure machine-readable JSON report to `stdout` (logs go to `stderr`) |
| `-examples` | `false` | Print ready-to-copy CLI examples and exit |
| `-diff-subdomains` | `""` | Compare two `subenum` JSON reports: `-diff-subdomains old.json,new.json` |
| `-update-cf` | `false` | Force check & update Cloudflare IPv4/IPv6 CIDR cache file |
| `-export` | `""` | Export report to file (`.json`, `.csv`, `.md`, `.html`, `.txt`) |
| `-diff` | `""` | Compare two JSON reports: `-diff old.json,new.json` |
| `-dry-run` | `false` | Validate target, Scope Guard, and print plan without sending traffic |
| `-yes` | `false` | Confirm authorization non-interactively |

### Examples

```bash
# Dry-run with Scope Guard enabled on a private lab target
./bin/ddos-tool -target http://192.168.1.10:8080 -method http -rps 100 -ramp 5 -scope-guard on -allow 192.168.1.0/24 -dry-run

# HTTP load test with AI/browser User-Agent rotation, cache-busting, and JSON export
./bin/ddos-tool -target https://example.local -method http -duration 30 -threads 20 -rps 200 -profile browser -cache-bust -export report.json -yes

# Port scan and banner grab on common ports
./bin/ddos-tool -target 192.168.1.10 -method scan -ports common -export scan.md -yes

# Run full diagnostics + Cloudflare origin audit
./bin/ddos-tool -target example.com -method diag -yes

# Weighted HTTP scenario with burst/spike profile
./bin/ddos-tool -target https://example.local -method http -scenario "60:GET:/,30:GET:/api,10:POST:/login" -burst -burst-window 5 -burst-cooldown 10 -duration 30 -yes

# HTTP/2 multiplexed stream test
./bin/ddos-tool -target https://example.local -method http2 -threads 20 -duration 15 -yes

# WebSocket load test
./bin/ddos-tool -target wss://example.local/ws -method ws -threads 10 -duration 15 -yes

# DNS query load test (A/AAAA/MX/TXT/NS)
./bin/ddos-tool -target 127.0.0.1 -port 53 -method dns -dns-domain example.com -dns-type AAAA -duration 15 -yes

# Compare two exported JSON reports
./bin/ddos-tool -diff baseline.json,after.json
```

---

## Authorized Scope Guard

`scope_guard.go` provides an optional allowlist safety mechanism (`scope_guard_enabled`, `false` by default):

* Validates single IPs, CIDR ranges, host:port strings, URLs, and resolved DNS hostnames.
* Supports `allow_private_only` (RFC1918, loopback, link-local, and CGNAT `100.64.0.0/10`) and explicit `allowed_cidrs`.
* Can be configured interactively under **Config & Scope Guard Settings** or per run via `-scope-guard on -allow 192.168.1.0/24`.

---

## HTTP Request Profiles

`http_profiles.go` supports realistic HTTP traffic simulation:

* **Profiles**: `normal`, `random-all`, `browser`, `seo-bot`, `ai-bot`, `social-bot`, `multi`, `custom`
* **Agent Catalog**: includes desktop/mobile browsers (Chrome, Firefox, Safari, Edge, Opera, Samsung Internet), SEO crawlers (Googlebot, Bingbot, DuckDuckBot, YandexBot, Baiduspider, Applebot, etc.), AI/LLM bots (GPTBot, ClaudeBot, PerplexityBot, Google-Extended, CCBot, etc.), and social/monitoring bots (Facebook, Twitter/X, LinkedIn, Slack, Discord, Telegram, WhatsApp, UptimeRobot, Pingdom).
* Run `./bin/ddos-tool -list-agents` to print the full catalog.

---

## Extended Diagnostics & Cloudflare Audit

Available via Main Menu option **4** or `-method diag` / `-method cf-audit`:

1. **Ping & Traceroute**
2. **DNS & Reverse DNS Lookup**
3. **TLS/SSL Certificate & Cipher Check**
4. **Local Interfaces & ARP Neighbors**
5. **Cloudflare & Origin Exposure Audit** (checks whether resolved IPs fall within Cloudflare IPv4/IPv6 ranges, cached in `cloudflare_ips.json` and refreshable via `-update-cf`)
6. **Full Diagnostics Suite**

---

## Subnet Testing

`ddos-tool` supports testing entire subnets in a single operation:

1. **Parse CIDR** — expand a CIDR (e.g., `192.168.1.0/24`) into target IPs
2. **Scan for Active Hosts** — check which hosts respond on the specified port
3. **Test Active Hosts** — run concurrent tests (`udp`, `udp-random`, `udp-spoof`, `tcp-syn`, `tcp-data`) against discovered hosts

---

## Proxy Management

Proxy options include:

1. Auto-load from Proxifly
2. Manual proxy input
3. Load from `.txt` or `.json` file (including authenticated `user:pass@host:port` entries)
4. Disable proxies

Supported proxy types: **HTTP**, **SOCKS4**, **SOCKS5**, and mixed lists, with proxy validation and round-robin selection.

---

## Configuration

The application uses `config.json` (or a custom path via `-config`). If the file does not exist, a default configuration is created automatically:

```json
{
  "proxies": null,
  "attack_timeout": 60,
  "thread_count": 10,
  "packet_size": 1024,
  "auto_refresh": true,
  "save_logs": true,
  "bypass_firewall": false,
  "max_subnet_threads": 20,
  "scan_timeout": 1000,
  "scope_guard_enabled": false,
  "allow_private_only": false,
  "rate_limit_rps": 0,
  "ramp_up_seconds": 0,
  "http_profile": "normal",
  "agent_order": "random",
  "http_method": "GET",
  "cache_bust": false
}
```

### Configuration Options

| Option | Default | Description |
| ------ | ------: | ----------- |
| `attack_timeout` | `60` | Configured testing timeout (seconds) |
| `thread_count` | `10` | Number of concurrent workers (`1-100`) |
| `packet_size` | `1024` | Default packet size (bytes) |
| `auto_refresh` | `true` | Auto-refresh proxy lists / live dashboard |
| `save_logs` | `true` | Enable result logging |
| `bypass_firewall` | `false` | Configuration field |
| `max_subnet_threads` | `20` | Max concurrent subnet workers |
| `scan_timeout` | `1000` | Host/port scan timeout in milliseconds |
| `scope_guard_enabled` | `false` | Enforce `allowed_cidrs` / `allow_private_only` |
| `allow_private_only` | `false` | Allow RFC1918, loopback, link-local, CGNAT ranges |
| `allowed_cidrs` | `[]` | Explicit allowlisted IPs or CIDRs |
| `rate_limit_rps` | `0` | Global rate limit in RPS/PPS (`0` = unlimited) |
| `ramp_up_seconds` | `0` | Linear ramp-up duration in seconds |
| `multi_thread_enabled` | `false` | Enable multi-threaded workers (defaults to single-thread `1` worker) |
| `thread_count` | `10` | Worker thread count when `multi_thread_enabled` is `true` |
| `http_profile` | `"normal"` | HTTP User-Agent profile mode |
| `selected_agents` | `[]` | Selected agent IDs for `multi` profile |
| `agent_order` | `"random"` | Agent selection order (`random` or `round-robin`) |
| `custom_user_agent` | `""` | Custom User-Agent for `custom` profile |
| `http_method` | `"GET"` | HTTP method (`GET`, `HEAD`, `POST`) |
| `cache_bust` | `false` | Append `?_cb=` cache-busting parameter |
| `target_paths` | `[]` | Paths to rotate during HTTP tests |
| `custom_headers` | `{}` | Custom HTTP headers map |
| `burst_enabled` | `false` | Enable periodic burst/cooldown load profile |
| `burst_window_sec` | `5` | Active burst window duration in seconds |
| `burst_cooldown_sec` | `10` | Cooldown window duration in seconds |
| `scenario_spec` | `""` | Weighted HTTP scenario spec (`weight:METHOD:/path`) |

---

## Installation & Build

### Requirements

* Go **1.26.2** or newer (see [`go.mod`](go.mod))
* Linux, macOS, or Windows
* Optional system utilities: `ping`, `traceroute`

### Build with Make

```bash
# Run go vet, tests (-race), and build ./bin/ddos-tool
make all

# Or individual targets
make vet
make test
make build
make build-all   # Cross-compile for darwin/linux/windows
make docs        # Generate documentation.pdf via scripts/generate_pdf.sh
make clean
```

### Build & Run with Go

```bash
go build -o bin/ddos-tool .
./bin/ddos-tool
```

Or run directly:

```bash
go run .
```

---

## Project Structure

```text
ddos-tool/
├── Makefile
├── go.mod
├── main.go             # Interactive CLI, UDP/TCP/HTTP/Multi-target/Subnet testing, config
├── cli.go              # Non-interactive CLI flag parser, validation & batch runner
├── subdomain.go        # c99-style subdomain finder, RFC 1035 DNS parser & origin check
├── web_presets.go      # Stack detector, CMS presets, sitemap crawler, baseline & sec-audit
├── extra_methods.go    # TLS handshake, slow-http/read, HTTP/3, gRPC, GraphQL, SSE, SMTP, SSH, ICMP, mixed
├── load_modes.go       # HTTP/2 streams, WebSocket, DNS load test, weighted scenarios & templates
├── scope_guard.go      # Scope Guard & CIDR/IP allowlist enforcement
├── http_profiles.go    # Browser, SEO, AI, and social User-Agent profiles
├── cf_audit.go         # Cloudflare IP range cache & origin exposure audit
├── diagnostics.go      # DNS, TLS, Ping/Traceroute, local interfaces & ARP
├── scanner.go          # Concurrent port scanner & banner grabber
├── metrics.go          # Live metrics, WAF trigger tracking, rate limiter, step-load & SLA monitor
├── export.go           # TXT/JSON/CSV/MD/HTML report export, report diff & subdomain diff
├── proxy.go            # Proxifly, file, URL proxy loading, health check & cached rotation
├── project_test.go     # Comprehensive race-tested project suite
├── scripts/
│   ├── documentation.html
│   └── generate_pdf.sh # On-demand PDF documentation generator (make docs)
├── README.md
└── LICENSE
```

### Runtime Files

The application may generate local files during execution:

* `config.json` — persisted runtime configuration
* `cloudflare_ips.json` — cached Cloudflare IPv4/IPv6 CIDRs
* `attack_results.txt` / `report.{json,csv,md,html}` — exported test reports

These runtime files should not be committed to Git.

---

## Technology

Built with Go and the Go standard library (`net`, `net/http`, `crypto/tls`, `crypto/rand`, `encoding/json`, `encoding/csv`, `flag`, `sync`, `sync/atomic`, `context`, etc.) with zero external module dependencies.

---

## Security & Legal Notice

This software can generate substantial network traffic.

You are responsible for ensuring that every test is authorized and within the agreed testing scope.

Do not use this software against:

* Third-party systems without permission
* Public infrastructure without authorization
* Production systems outside an approved testing window
* Networks where traffic generation is prohibited
* Systems belonging to other individuals or organizations without explicit authorization

Unauthorized denial-of-service activity may cause service disruption and may violate applicable laws, contracts, or acceptable-use policies.

**The authorization prompt in the application (or `-yes` flag) does not itself grant permission to test a target. You must obtain authorization independently.**

---

## Disclaimer

This software is provided for security research, education, authorized testing, and controlled network-performance testing.

The author does not authorize or encourage unauthorized attacks or disruption of third-party systems.

The user is solely responsible for determining whether their use of this software is lawful and authorized.

The software is provided **"as is"**, without warranties of any kind.

---

## License

This project is distributed under the **MIT License**.

See [`LICENSE`](LICENSE) for the complete terms.
