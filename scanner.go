package main

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// PortScanResult represents an open port and any grabbed service banner.
type PortScanResult struct {
	Target  string `json:"target"`
	Port    int    `json:"port"`
	State   string `json:"state"`
	Service string `json:"service"`
	Banner  string `json:"banner,omitempty"`
}

var (
	commonPorts = []int{
		21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143,
		443, 445, 465, 587, 993, 995, 1433, 1521,
		2002, 2003, 2004, 2005, 2077, 2078,
		2082, 2083, 2086, 2087, 2095, 2096, 2222,
		3000, 3306, 3389, 5000, 5432, 5900, 6379, 7080,
		8000, 8080, 8081, 8090, 8443, 8880, 8888, 9000, 9090, 9200,
		10000, 11211, 27017,
	}
	portServiceMap = map[int]string{
		21:    "FTP",
		22:    "SSH",
		23:    "Telnet",
		25:    "SMTP",
		53:    "DNS",
		80:    "HTTP",
		110:   "POP3",
		111:   "RPCBind",
		135:   "MSRPC",
		139:   "NetBIOS",
		143:   "IMAP",
		443:   "HTTPS",
		445:   "SMB",
		465:   "SMTPS",
		587:   "SMTP/Submission",
		993:   "IMAPS",
		995:   "POP3S",
		1433:  "MSSQL",
		1521:  "Oracle",
		2002:  "Webuzo-HTTP",
		2003:  "Webuzo-HTTPS",
		2004:  "Webuzo-Admin",
		2005:  "Webuzo-Admin-SSL",
		2077:  "cPanel-WebDAV",
		2078:  "cPanel-WebDAV-SSL",
		2082:  "cPanel",
		2083:  "cPanel-SSL",
		2086:  "WHM",
		2087:  "WHM-SSL",
		2095:  "Webmail",
		2096:  "Webmail-SSL",
		2222:  "DirectAdmin",
		3000:  "HTTP-Dev",
		3306:  "MySQL",
		3389:  "RDP",
		5000:  "HTTP-Alt",
		5432:  "PostgreSQL",
		5900:  "VNC",
		6379:  "Redis",
		7080:  "LiteSpeed-Admin",
		8000:  "HTTP-Alt",
		8080:  "HTTP-Proxy",
		8081:  "HTTP-Alt",
		8090:  "CyberPanel",
		8443:  "HTTPS-Alt",
		8880:  "Plesk-HTTP",
		8888:  "HTTP-Alt",
		9000:  "HTTP-Alt",
		9090:  "Prometheus/Cockpit",
		9200:  "Elasticsearch",
		10000: "Webmin",
		11211: "Memcached",
		27017: "MongoDB",
	}
	lastScanResults []PortScanResult
	scanResultsMu   sync.Mutex
)

// parsePortsSpec parses "common", "80,443", "1-1024", or mixed specs.
func parsePortsSpec(spec string) ([]int, error) {
	spec = strings.TrimSpace(strings.ToLower(spec))
	if spec == "" || spec == "common" {
		out := make([]int, len(commonPorts))
		copy(out, commonPorts)
		return out, nil
	}

	seen := make(map[int]bool)
	var ports []int
	parts := strings.Split(spec, ",")
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if strings.Contains(p, "-") {
			bounds := strings.SplitN(p, "-", 2)
			start, err1 := strconv.Atoi(strings.TrimSpace(bounds[0]))
			end, err2 := strconv.Atoi(strings.TrimSpace(bounds[1]))
			if err1 != nil || err2 != nil || start < 1 || end > 65535 || start > end {
				return nil, fmt.Errorf("invalid port range: %s", p)
			}
			for port := start; port <= end; port++ {
				if !seen[port] {
					seen[port] = true
					ports = append(ports, port)
				}
			}
		} else {
			port, err := strconv.Atoi(p)
			if err != nil || port < 1 || port > 65535 {
				return nil, fmt.Errorf("invalid port: %s", p)
			}
			if !seen[port] {
				seen[port] = true
				ports = append(ports, port)
			}
		}
	}
	if len(ports) == 0 {
		return nil, fmt.Errorf("no valid ports specified")
	}
	sort.Ints(ports)
	return ports, nil
}

// grabBanner connects to an open port and attempts to read an initial banner or HTTP Server header.
func grabBanner(host string, port int, timeout time.Duration) (string, string) {
	service := portServiceMap[port]
	if service == "" {
		service = "unknown"
	}

	addr := net.JoinHostPort(host, strconv.Itoa(port))

	// TLS ports: probe TLS handshake + HTTP HEAD
	switch port {
	case 443, 2003, 2005, 2078, 2083, 2087, 2096, 2222, 8090, 8443, 10000:
		dialer := &net.Dialer{Timeout: timeout}
		conn, err := tls.DialWithDialer(dialer, "tcp", addr, &tls.Config{
			InsecureSkipVerify: true,
			ServerName:         host,
		})
		if err == nil {
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(timeout))
			fmt.Fprintf(conn, "HEAD / HTTP/1.0\r\nHost: %s\r\n\r\n", host)
			banner := readHTTPBanner(conn)
			return service, banner
		}
	}

	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return service, ""
	}
	defer conn.Close()

	// Try passive banner read first (SSH, FTP, SMTP, Redis, etc.)
	conn.SetReadDeadline(time.Now().Add(timeout))
	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	if err == nil && n > 0 {
		banner := cleanBanner(string(buf[:n]))
		if strings.HasPrefix(banner, "SSH-") {
			service = "SSH"
		} else if strings.HasPrefix(banner, "220") {
			if port == 21 {
				service = "FTP"
			} else if port == 25 || port == 587 {
				service = "SMTP"
			}
		}
		return service, banner
	}

	// If no passive banner, try HTTP HEAD probe
	conn.SetDeadline(time.Now().Add(timeout))
	fmt.Fprintf(conn, "HEAD / HTTP/1.0\r\nHost: %s\r\n\r\n", host)
	banner := readHTTPBanner(conn)
	if banner != "" && service == "unknown" {
		service = "HTTP"
	}
	return service, banner
}

func readHTTPBanner(conn net.Conn) string {
	scanner := bufio.NewScanner(conn)
	var statusLine, serverHeader string
	lines := 0
	for scanner.Scan() && lines < 15 {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			break
		}
		if lines == 0 && strings.HasPrefix(line, "HTTP/") {
			statusLine = line
		} else if strings.HasPrefix(strings.ToLower(line), "server:") {
			serverHeader = strings.TrimSpace(line[len("server:"):])
		}
		lines++
	}
	if serverHeader != "" && statusLine != "" {
		return cleanBanner(statusLine + " | Server: " + serverHeader)
	}
	if statusLine != "" {
		return cleanBanner(statusLine)
	}
	return cleanBanner(serverHeader)
}

func cleanBanner(s string) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.TrimSpace(s)
	if len(s) > 120 {
		return s[:120] + "..."
	}
	return s
}

// scanPorts scans the given ports on target concurrently and returns open ports with banners.
func scanPorts(target string, ports []int, timeoutMs int, workers int) []PortScanResult {
	if ok, reason := isTargetAllowed(target); !ok {
		errorMsg(fmt.Sprintf("Scope Guard blocked scan on %s: %s", target, reason))
		return nil
	}

	host := extractHost(target)
	if host == "" {
		errorMsg("Invalid target for port scan")
		return nil
	}
	if timeoutMs <= 0 {
		timeoutMs = 800
	}
	if workers <= 0 {
		workers = 20
	}
	timeout := time.Duration(timeoutMs) * time.Millisecond

	info(fmt.Sprintf("🔍 Scanning %d ports on %s (timeout: %dms, workers: %d)...", len(ports), host, timeoutMs, workers))

	portCh := make(chan int, len(ports))
	for _, p := range ports {
		portCh <- p
	}
	close(portCh)

	var (
		wg      sync.WaitGroup
		mu      sync.Mutex
		results []PortScanResult
	)

	if workers > len(ports) {
		workers = len(ports)
	}

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for port := range portCh {
				addr := net.JoinHostPort(host, strconv.Itoa(port))
				conn, err := net.DialTimeout("tcp", addr, timeout)
				if err != nil {
					continue
				}
				conn.Close()

				service, banner := grabBanner(host, port, timeout)
				res := PortScanResult{
					Target:  host,
					Port:    port,
					State:   "open",
					Service: service,
					Banner:  banner,
				}
				mu.Lock()
				results = append(results, res)
				mu.Unlock()
			}
		}()
	}

	wg.Wait()
	sort.Slice(results, func(i, j int) bool {
		return results[i].Port < results[j].Port
	})

	scanResultsMu.Lock()
	lastScanResults = results
	scanResultsMu.Unlock()

	if len(results) == 0 {
		warning(fmt.Sprintf("No open ports found on %s", host))
	} else {
		success(fmt.Sprintf("Found %d open port(s) on %s:", len(results), host))
		fmt.Printf("%-8s %-16s %s\n", "PORT", "SERVICE", "BANNER")
		fmt.Println(strings.Repeat("-", 65))
		for _, r := range results {
			fmt.Printf("%-8d %-16s %s\n", r.Port, r.Service, r.Banner)
			addResult(fmt.Sprintf("Open port %s:%d (%s) %s", r.Target, r.Port, r.Service, r.Banner))
		}
	}
	return results
}

func portScannerMenu() {
	target := readLine("Target IP or Hostname: ")
	spec := readLine("Ports ('common', '80,443', or '1-1024'): ")

	ports, err := parsePortsSpec(spec)
	if err != nil {
		errorMsg(fmt.Sprintf("Invalid port spec: %v", err))
		return
	}

	scanPorts(target, ports, config.ScanTimeout, config.MaxSubnetThreads)
}
