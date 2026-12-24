package main

import (
	"fmt"
	"net"
	"net/url"
	"strings"
)

// extractHost normalizes a URL, host:port, CIDR, or bare IP/hostname to its host part.
func extractHost(target string) string {
	t := strings.TrimSpace(target)
	if t == "" {
		return ""
	}
	if strings.Contains(t, "://") {
		if u, err := url.Parse(t); err == nil && u.Hostname() != "" {
			return u.Hostname()
		}
	}
	if strings.Contains(t, "/") {
		if ip, _, err := net.ParseCIDR(t); err == nil {
			return ip.String()
		}
	}
	if host, _, err := net.SplitHostPort(t); err == nil {
		return host
	}
	return strings.Trim(t, "[]")
}

// isPrivateOrLocalIP returns true for RFC1918, loopback, link-local, and CGNAT/ULA ranges.
func isPrivateOrLocalIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
		return true
	}
	// CGNAT 100.64.0.0/10
	if ip4 := ip.To4(); ip4 != nil {
		if ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127 {
			return true
		}
	}
	return false
}

// parseCIDROrIP parses either a CIDR ("10.0.0.0/8") or a single IP ("203.0.113.5").
func parseCIDROrIP(entry string) (*net.IPNet, error) {
	entry = strings.TrimSpace(entry)
	if entry == "" {
		return nil, fmt.Errorf("empty CIDR/IP entry")
	}
	if strings.Contains(entry, "/") {
		_, ipNet, err := net.ParseCIDR(entry)
		if err != nil {
			return nil, err
		}
		return ipNet, nil
	}
	ip := net.ParseIP(entry)
	if ip == nil {
		return nil, fmt.Errorf("invalid IP or CIDR: %s", entry)
	}
	bits := 128
	if ip.To4() != nil {
		ip = ip.To4()
		bits = 32
	}
	return &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)}, nil
}

// isIPInAllowlist checks if an IP matches any configured AllowedCIDRs or private ranges.
func isIPInAllowlist(ip net.IP, allowedCIDRs []string, allowPrivate bool) bool {
	if allowPrivate && isPrivateOrLocalIP(ip) {
		return true
	}
	for _, entry := range allowedCIDRs {
		ipNet, err := parseCIDROrIP(entry)
		if err != nil {
			continue
		}
		if ipNet.Contains(ip) {
			return true
		}
	}
	return false
}

// isTargetAllowed enforces the Authorized Scope Guard when ScopeGuardEnabled is true.
// When ScopeGuardEnabled is false (the default), all targets are permitted.
func isTargetAllowed(target string) (bool, string) {
	if !config.ScopeGuardEnabled {
		return true, "Scope Guard disabled"
	}

	// If target is a CIDR, check both network IP and broadcast/last IP for containment
	trimmed := strings.TrimSpace(target)
	if _, ipNet, err := net.ParseCIDR(trimmed); err == nil {
		lastIP := make(net.IP, len(ipNet.IP))
		for i := range ipNet.IP {
			lastIP[i] = ipNet.IP[i] | ^ipNet.Mask[i]
		}
		if !isIPInAllowlist(ipNet.IP, config.AllowedCIDRs, config.AllowPrivateOnly) ||
			!isIPInAllowlist(lastIP, config.AllowedCIDRs, config.AllowPrivateOnly) {
			return false, fmt.Sprintf("CIDR %s is not fully within AllowedCIDRs (and AllowPrivateOnly=%t)", trimmed, config.AllowPrivateOnly)
		}
		return true, "CIDR allowed by Scope Guard"
	}

	host := extractHost(trimmed)
	if host == "" {
		return false, "empty target"
	}

	if ip := net.ParseIP(host); ip != nil {
		if isIPInAllowlist(ip, config.AllowedCIDRs, config.AllowPrivateOnly) {
			return true, "IP allowed by Scope Guard"
		}
		return false, fmt.Sprintf("target IP %s is outside the authorized allowlist", ip.String())
	}

	// Resolve hostname and verify all resolved IPs are allowed
	ips, err := net.LookupIP(host)
	if err != nil || len(ips) == 0 {
		return false, fmt.Sprintf("could not resolve hostname %q for Scope Guard verification", host)
	}
	for _, ip := range ips {
		if !isIPInAllowlist(ip, config.AllowedCIDRs, config.AllowPrivateOnly) {
			return false, fmt.Sprintf("resolved IP %s for %s is outside the authorized allowlist", ip.String(), host)
		}
	}
	return true, "Hostname allowed by Scope Guard"
}

// checkTargetsAllowed validates a slice of targets against Scope Guard.
func checkTargetsAllowed(targets []string) (bool, string) {
	if !config.ScopeGuardEnabled {
		return true, "Scope Guard disabled"
	}
	for _, t := range targets {
		if ok, reason := isTargetAllowed(t); !ok {
			return false, reason
		}
	}
	return true, "All targets allowed"
}

// configureScopeGuardMenu lets the user toggle Scope Guard and manage AllowedCIDRs.
func configureScopeGuardMenu() {
	for {
		printColor(colorYellow, "\n🛡️ Authorized Scope Guard Settings:\n")
		fmt.Printf("1. Scope Guard Enabled: %t (default: false)\n", config.ScopeGuardEnabled)
		fmt.Printf("2. Allow Private/Local Ranges (RFC1918/Loopback): %t\n", config.AllowPrivateOnly)
		fmt.Printf("3. Add Allowed CIDR or IP (current: %v)\n", config.AllowedCIDRs)
		fmt.Println("4. Remove Allowed CIDR or IP")
		fmt.Println("5. Clear All Allowed CIDRs")
		fmt.Println("6. Back")

		choice := validateInt("Choice (1-6): ", 1, 6)
		switch choice {
		case 1:
			config.ScopeGuardEnabled = !config.ScopeGuardEnabled
			saveConfig(activeConfigPath)
			success(fmt.Sprintf("Scope Guard Enabled: %t", config.ScopeGuardEnabled))
		case 2:
			config.AllowPrivateOnly = !config.AllowPrivateOnly
			saveConfig(activeConfigPath)
			success(fmt.Sprintf("Allow Private Ranges: %t", config.AllowPrivateOnly))
		case 3:
			entry := readLine("Enter CIDR or IP (e.g. 192.168.1.0/24 or 203.0.113.10): ")
			if _, err := parseCIDROrIP(entry); err != nil {
				errorMsg(fmt.Sprintf("Invalid CIDR/IP: %v", err))
				continue
			}
			config.AllowedCIDRs = append(config.AllowedCIDRs, strings.TrimSpace(entry))
			saveConfig(activeConfigPath)
			success(fmt.Sprintf("Added %s to AllowedCIDRs", strings.TrimSpace(entry)))
		case 4:
			if len(config.AllowedCIDRs) == 0 {
				warning("AllowedCIDRs is empty.")
				continue
			}
			for i, c := range config.AllowedCIDRs {
				fmt.Printf("  %d. %s\n", i+1, c)
			}
			idx := validateInt(fmt.Sprintf("Remove index (1-%d): ", len(config.AllowedCIDRs)), 1, len(config.AllowedCIDRs))
			removed := config.AllowedCIDRs[idx-1]
			config.AllowedCIDRs = append(config.AllowedCIDRs[:idx-1], config.AllowedCIDRs[idx:]...)
			saveConfig(activeConfigPath)
			success(fmt.Sprintf("Removed %s", removed))
		case 5:
			config.AllowedCIDRs = nil
			saveConfig(activeConfigPath)
			success("Cleared AllowedCIDRs")
		case 6:
			return
		}
	}
}
