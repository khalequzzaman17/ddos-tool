package main

import (
	"crypto/tls"
	"fmt"
	"net"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// runDNSCheck performs forward and reverse DNS lookups for a target host or IP.
func runDNSCheck(target string) {
	host := extractHost(target)
	if host == "" {
		errorMsg("Invalid target for DNS check")
		return
	}

	info(fmt.Sprintf("🔎 Running DNS diagnostics for %s...", host))
	addResult(fmt.Sprintf("DNS check started: %s", host))

	if ip := net.ParseIP(host); ip != nil {
		names, err := net.LookupAddr(host)
		if err != nil {
			warning(fmt.Sprintf("Reverse DNS (PTR): %v", err))
		} else {
			success(fmt.Sprintf("Reverse DNS (PTR): %v", names))
			addResult(fmt.Sprintf("PTR %s -> %v", host, names))
		}
		return
	}

	ips, err := net.LookupHost(host)
	if err != nil {
		warning(fmt.Sprintf("A/AAAA Lookup failed: %v", err))
	} else {
		success(fmt.Sprintf("A/AAAA Records: %v", ips))
		addResult(fmt.Sprintf("DNS %s -> %v", host, ips))
		for _, ip := range ips {
			if ptrs, err := net.LookupAddr(ip); err == nil && len(ptrs) > 0 {
				fmt.Printf("  PTR %s -> %v\n", ip, ptrs)
			}
		}
	}

	if cname, err := net.LookupCNAME(host); err == nil && cname != "" && cname != host+"." {
		fmt.Printf("  CNAME: %s\n", cname)
	}
	if mxs, err := net.LookupMX(host); err == nil && len(mxs) > 0 {
		fmt.Println("  MX Records:")
		for _, mx := range mxs {
			fmt.Printf("    %s (pref %d)\n", mx.Host, mx.Pref)
		}
	}
	if txts, err := net.LookupTXT(host); err == nil && len(txts) > 0 {
		fmt.Println("  TXT Records:")
		hasSPF := false
		for _, txt := range txts {
			fmt.Printf("    %s\n", txt)
			if strings.HasPrefix(strings.ToLower(txt), "v=spf1") {
				hasSPF = true
			}
		}
		if hasSPF {
			success("  SPF record present.")
		} else {
			warning("  No SPF (v=spf1) record found.")
		}
	}
	if dmarc, err := net.LookupTXT("_dmarc." + host); err == nil && len(dmarc) > 0 {
		success(fmt.Sprintf("  DMARC (_dmarc.%s): %v", host, dmarc))
	} else {
		warning(fmt.Sprintf("  No DMARC record found at _dmarc.%s", host))
	}

	// Full dynamic DNS enumeration (SOA, CAA, SRV, DS, DNSKEY, DKIM selectors, BIMI, MTA-STS, TLS-RPT, CNAME-delegated DMARC)
	fullRecs := enumerateAllDNSRecords(host, nil)
	printFullDNSRecords(host, fullRecs)
}

// runTLSCheck inspects the TLS handshake, cipher suite, and certificate expiry of host:port.
func runTLSCheck(target string, port int) {
	host := extractHost(target)
	if host == "" {
		errorMsg("Invalid target for TLS check")
		return
	}
	if port <= 0 {
		port = 443
	}
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	info(fmt.Sprintf("🔐 Checking TLS certificate on %s...", addr))

	dialer := &net.Dialer{Timeout: 5 * time.Second}
	conn, err := tls.DialWithDialer(dialer, "tcp", addr, &tls.Config{
		InsecureSkipVerify: true, // Inspection only: we report validity/expiry ourselves
		ServerName:         host,
		NextProtos:         []string{"h2", "http/1.1"},
	})
	if err != nil {
		errorMsg(fmt.Sprintf("TLS connection failed: %v", err))
		return
	}
	defer conn.Close()

	state := conn.ConnectionState()
	versionStr := tlsVersionName(state.Version)
	cipherStr := tls.CipherSuiteName(state.CipherSuite)
	alpn := state.NegotiatedProtocol
	if alpn == "" {
		alpn = "none"
	}
	success(fmt.Sprintf("TLS Handshake OK: %s | Cipher: %s | ALPN: %s | Chain: %d cert(s)",
		versionStr, cipherStr, alpn, len(state.PeerCertificates)))

	if len(state.PeerCertificates) == 0 {
		warning("No peer certificates presented")
		return
	}

	cert := state.PeerCertificates[0]
	daysLeft := int(time.Until(cert.NotAfter).Hours() / 24)
	fmt.Printf("  Subject: %s\n", cert.Subject.CommonName)
	fmt.Printf("  Issuer:  %s\n", cert.Issuer.CommonName)
	fmt.Printf("  Valid:   %s -> %s (%d days remaining)\n",
		cert.NotBefore.Format("2006-01-02"), cert.NotAfter.Format("2006-01-02"), daysLeft)
	if len(cert.DNSNames) > 0 {
		fmt.Printf("  SANs:    %s\n", strings.Join(cert.DNSNames, ", "))
	}
	if time.Now().After(cert.NotAfter) {
		errorMsg("  ⚠️ Certificate is EXPIRED!")
	} else if daysLeft < 15 {
		warning(fmt.Sprintf("  ⚠️ Certificate expires soon (%d days)!", daysLeft))
	}
	if cert.Issuer.CommonName == cert.Subject.CommonName {
		warning("  ℹ️ Certificate appears self-signed")
	}

	addResult(fmt.Sprintf("TLS %s (%s, %s, expires %s, %dd left)",
		addr, versionStr, cipherStr, cert.NotAfter.Format("2006-01-02"), daysLeft))
}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "TLS 1.3"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS10:
		return "TLS 1.0"
	default:
		return fmt.Sprintf("0x%04x", v)
	}
}

// runLocalInterfacesAndARP lists active local network interfaces and ARP neighbors.
func runLocalInterfacesAndARP() {
	info("🌐 Local Network Interfaces:")
	ifaces, err := net.Interfaces()
	if err != nil {
		errorMsg(fmt.Sprintf("Failed to list interfaces: %v", err))
	} else {
		for _, iface := range ifaces {
			if iface.Flags&net.FlagUp == 0 {
				continue
			}
			addrs, _ := iface.Addrs()
			var addrStrs []string
			for _, a := range addrs {
				addrStrs = append(addrStrs, a.String())
			}
			mac := iface.HardwareAddr.String()
			if mac == "" {
				mac = "-"
			}
			fmt.Printf("  %-12s MAC: %-17s Addrs: %s\n", iface.Name, mac, strings.Join(addrStrs, ", "))
		}
	}

	info("📡 ARP Neighbor Table:")
	var cmd string
	if runtime.GOOS == "windows" {
		cmd = "arp -a"
	} else {
		cmd = "arp -a"
	}
	out, err := Shellout(cmd)
	if err != nil {
		warning(fmt.Sprintf("ARP lookup failed: %v", err))
		return
	}
	fmt.Println(strings.TrimSpace(out))
	addResult("Local interfaces & ARP neighbor discovery completed")
}

// extendedDiagnosticsMenu provides an interactive menu for DNS, TLS, Ping/Traceroute, and ARP.
func extendedDiagnosticsMenu() {
	for {
		printColor(colorPurple, "\n🩺 Extended Network Diagnostics:\n")
		printColor(colorPurple, "1. Ping & Traceroute\n")
		printColor(colorPurple, "2. DNS & Reverse DNS Lookup\n")
		printColor(colorPurple, "3. TLS/SSL Certificate & Cipher Check\n")
		printColor(colorPurple, "4. Local Interfaces & ARP Neighbors\n")
		printColor(colorPurple, "5. ☁️ Cloudflare & Origin Exposure Audit\n")
		printColor(colorPurple, "6. 🔍 Subdomain Finder & Full DNS Enumerator (c99-style)\n")
		printColor(colorPurple, "7. 🔄 Force Refresh Cloudflare IP Ranges (ips-v4 / ips-v6)\n")
		printColor(colorPurple, "8. Full Diagnostics Suite on Target\n")
		printColor(colorPurple, "9. Back to Main Menu\n")

		choice := validateInt("Choice (1-9): ", 1, 9)
		switch choice {
		case 1:
			target := readLine("Target IP or Domain: ")
			networkDiagnostics(target)
		case 2:
			target := readLine("Target IP or Domain: ")
			runDNSCheck(target)
		case 3:
			target := readLine("Target Host or Domain: ")
			port := validateInt("TLS Port (usually 443): ", 1, 65535)
			runTLSCheck(target, port)
		case 4:
			runLocalInterfacesAndARP()
		case 5:
			target := readLine("Target Domain or URL: ")
			runCloudflareAudit(target)
		case 6:
			target := readLine("Target Domain (e.g. example.com): ")
			wl := readLine("Optional custom wordlist path (Enter for built-in): ")
			runSubdomainFinder(target, SubdomainScanOptions{
				WordlistPath: wl,
				UsePassive:   true,
				UseBrute:     true,
				Threads:      getWorkerCount(),
			})
		case 7:
			if err := ensureCloudflareCIDRs(true); err != nil {
				errorMsg(err.Error())
			}
		case 8:
			target := readLine("Target Host or Domain: ")
			runCloudflareAudit(target)
			runSubdomainFinder(target, SubdomainScanOptions{
				UsePassive: true,
				UseBrute:   true,
				Threads:    getWorkerCount(),
			})
			runTLSCheck(target, 443)
			networkDiagnostics(target)
		case 9:
			return
		}
	}
}
