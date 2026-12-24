package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// DNS type constants beyond what load_modes.go defines.
const (
	dnsTypeSOA    uint16 = 6
	dnsTypePTR    uint16 = 12
	dnsTypeSRV    uint16 = 33
	dnsTypeDS     uint16 = 43
	dnsTypeDNSKEY uint16 = 48
	dnsTypeCAA    uint16 = 257
)

// DNSRecordResult represents a single resolved DNS record for any query type.
type DNSRecordResult struct {
	Name  string `json:"name"`
	Type  string `json:"type"`
	TTL   uint32 `json:"ttl"`
	Value string `json:"value"`
}

// SubdomainResult represents a discovered subdomain with its resolved records and origin status.
type SubdomainResult struct {
	Subdomain        string   `json:"subdomain"`
	Sources          []string `json:"sources"`
	CNAMEs           []string `json:"cnames,omitempty"`
	IPs              []string `json:"ips,omitempty"`
	CloudflareIPs    []string `json:"cloudflare_ips,omitempty"`
	OriginIPs        []string `json:"origin_ips,omitempty"`
	DMARC            string   `json:"dmarc,omitempty"`
	SPF              string   `json:"spf,omitempty"`
	HTTPStatus       int      `json:"http_status,omitempty"`
	HTTPServer       string   `json:"http_server,omitempty"`
	HTTPTitle        string   `json:"http_title,omitempty"`
	OriginVerified   bool     `json:"origin_verified,omitempty"`
	OriginVerifyNote string   `json:"origin_verify_note,omitempty"`
}

// SubdomainScanOptions controls passive/active subdomain discovery behavior.
type SubdomainScanOptions struct {
	WordlistPath string
	UsePassive   bool
	UseBrute     bool
	ProbeHTTP    bool
	VerifyOrigin bool
	Force        bool
	MaxDepth     int
	Threads      int
}

// recursiveSubLabels are probed at levels 2..MaxDepth on discovered non-wildcard subdomains.
var recursiveSubLabels = []string{
	"www", "api", "dev", "staging", "stage", "test", "admin", "mail",
	"app", "v1", "v2", "internal", "auth", "portal", "cdn", "origin",
	"db", "panel", "beta", "mobile", "webmail", "sso", "docs", "status",
}

var (
	lastSubdomainResults []SubdomainResult
	lastDNSRecords       []DNSRecordResult
	subResultsMu         sync.Mutex
)

// builtinSubdomainWordlist covers common infrastructure, mail, admin, API, dev, and origin subdomains.
var builtinSubdomainWordlist = []string{
	"www", "mail", "webmail", "smtp", "pop", "pop3", "imap", "mx", "mx1", "mx2",
	"ns1", "ns2", "ns3", "ns4", "dns", "dns1", "dns2",
	"api", "api-v1", "api-v2", "v1", "v2", "graphql", "rest", "gateway", "gw",
	"app", "web", "portal", "dashboard", "panel", "admin", "administrator", "cp", "cpanel", "whm", "plesk", "webmin",
	"dev", "develop", "development", "staging", "stage", "stg", "test", "testing", "qa", "uat", "sandbox", "beta", "alpha", "demo", "preview",
	"prod", "production", "internal", "intranet", "extranet", "corp", "office",
	"blog", "news", "forum", "community", "docs", "doc", "wiki", "help", "support", "status", "kb",
	"shop", "store", "cart", "checkout", "pay", "payment", "billing", "invoice",
	"auth", "login", "sso", "oauth", "accounts", "account", "id", "identity", "keycloak",
	"cdn", "static", "assets", "media", "img", "images", "files", "download", "downloads", "upload", "uploads", "storage", "s3", "bucket",
	"origin", "direct", "direct-connect", "backend", "server", "srv", "node1", "node2", "lb", "proxy", "edge",
	"ftp", "sftp", "ssh", "vpn", "remote", "rdp", "bastion", "jump",
	"db", "mysql", "postgres", "redis", "mongo", "elastic", "kibana", "grafana", "prometheus", "metrics", "logs",
	"git", "gitlab", "github", "ci", "cd", "jenkins", "runner", "build", "repo", "registry", "docker", "k8s",
	"m", "mobile", "wap", "amp", "ws", "wss", "socket", "stream", "video", "live",
	"crm", "erp", "hr", "jobs", "careers", "partner", "partners", "affiliate", "track", "analytics", "ads",
	"autodiscover", "autoconfig", "lyncdiscover", "sip", "meet", "conference", "chat",
	"cloud", "vps", "host", "hosting", "client", "clients", "my", "user", "users",
	"verify", "secure", "ssl", "waf", "monitor", "health", "ping",
	"_dmarc", "_mta-sts", "mta-sts", "_smtp._tls", "default._bimi", "_domainkey",
}

// commonDKIMSelectors are probed dynamically in addition to any selectors found via passive sources.
var commonDKIMSelectors = []string{
	"default", "selector1", "selector2", "google", "k1", "k2", "k3",
	"s1", "s2", "dkim", "mail", "smtp", "sendgrid", "amazonses",
	"mandrill", "mailgun", "postmark", "protonmail", "protonmail2", "protonmail3",
	"zoho", "fm1", "fm2", "fm3", "sig1", "cm", "m1", "everlytickey1", "turbo-smtp",
}

// commonSRVPrefixes are probed to discover service records dynamically.
var commonSRVPrefixes = []string{
	"_autodiscover._tcp", "_imap._tcp", "_imaps._tcp", "_pop3._tcp", "_pop3s._tcp",
	"_submission._tcp", "_smtp._tcp", "_caldav._tcp", "_carddav._tcp",
	"_sip._tcp", "_sip._tls", "_sips._tcp", "_xmpp-client._tcp", "_xmpp-server._tcp",
	"_ldap._tcp", "_kerberos._tcp",
}

// getSystemDNSServers reads nameservers from /etc/resolv.conf with public DNS fallbacks.
func getSystemDNSServers() []string {
	var servers []string
	seen := make(map[string]bool)
	add := func(s string) {
		s = strings.TrimSpace(s)
		if s == "" {
			return
		}
		if _, _, err := net.SplitHostPort(s); err != nil {
			s = net.JoinHostPort(s, "53")
		}
		if !seen[s] {
			seen[s] = true
			servers = append(servers, s)
		}
	}

	if f, err := os.Open("/etc/resolv.conf"); err == nil {
		defer f.Close()
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if strings.HasPrefix(line, "#") || line == "" {
				continue
			}
			fields := strings.Fields(line)
			if len(fields) >= 2 && fields[0] == "nameserver" {
				if ip := net.ParseIP(fields[1]); ip != nil {
					add(fields[1])
				}
			}
		}
	}
	add("1.1.1.1")
	add("8.8.8.8")
	return servers
}

func dnsQTypeName(qtype uint16) string {
	switch qtype {
	case 1:
		return "A"
	case 2:
		return "NS"
	case 5:
		return "CNAME"
	case dnsTypeSOA:
		return "SOA"
	case dnsTypePTR:
		return "PTR"
	case 15:
		return "MX"
	case 16:
		return "TXT"
	case 28:
		return "AAAA"
	case dnsTypeSRV:
		return "SRV"
	case dnsTypeDS:
		return "DS"
	case dnsTypeDNSKEY:
		return "DNSKEY"
	case dnsTypeCAA:
		return "CAA"
	default:
		return fmt.Sprintf("TYPE%d", qtype)
	}
}

// decodeDNSName decodes a compressed RFC 1035 domain name starting at offset.
// Returns the decoded name, the next unread offset after the name field, and any error.
func decodeDNSName(msg []byte, offset int) (string, int, error) {
	var labels []string
	visited := make(map[int]bool)
	origOffset := offset
	jumped := false
	nextOffset := offset

	for {
		if offset < 0 || offset >= len(msg) {
			return "", origOffset, fmt.Errorf("dns name offset out of bounds")
		}
		if visited[offset] {
			return "", origOffset, fmt.Errorf("dns compression pointer loop")
		}
		visited[offset] = true

		length := int(msg[offset])
		if length == 0 {
			if !jumped {
				nextOffset = offset + 1
			}
			break
		}
		// Compression pointer (top 2 bits == 11)
		if length&0xC0 == 0xC0 {
			if offset+1 >= len(msg) {
				return "", origOffset, fmt.Errorf("truncated dns pointer")
			}
			ptr := int(binary.BigEndian.Uint16(msg[offset:offset+2]) & 0x3FFF)
			if !jumped {
				nextOffset = offset + 2
				jumped = true
			}
			offset = ptr
			continue
		}
		if length&0xC0 != 0 {
			return "", origOffset, fmt.Errorf("invalid dns label flags")
		}
		offset++
		if offset+length > len(msg) {
			return "", origOffset, fmt.Errorf("truncated dns label")
		}
		labels = append(labels, string(msg[offset:offset+length]))
		offset += length
		if !jumped {
			nextOffset = offset
		}
	}

	if len(labels) == 0 {
		return ".", nextOffset, nil
	}
	return strings.Join(labels, "."), nextOffset, nil
}

// parseDNSResponse parses an RFC 1035 DNS wire response into DNSRecordResult items and truncated flag.
func parseDNSResponse(msg []byte) ([]DNSRecordResult, bool, error) {
	recs, truncated, _, err := parseDNSResponseWithRCode(msg)
	return recs, truncated, err
}

// parseDNSResponseWithRCode parses an RFC 1035 DNS wire response and returns records, truncated flag, and RCODE.
func parseDNSResponseWithRCode(msg []byte) ([]DNSRecordResult, bool, int, error) {
	if len(msg) < 12 {
		return nil, false, -1, fmt.Errorf("dns response too short (%d bytes)", len(msg))
	}
	flags := binary.BigEndian.Uint16(msg[2:4])
	truncated := (flags & 0x0200) != 0
	rcode := int(flags & 0x000F)
	qdCount := int(binary.BigEndian.Uint16(msg[4:6]))
	anCount := int(binary.BigEndian.Uint16(msg[6:8]))

	offset := 12
	for i := 0; i < qdCount; i++ {
		_, next, err := decodeDNSName(msg, offset)
		if err != nil {
			return nil, truncated, rcode, err
		}
		if next+4 > len(msg) {
			return nil, truncated, rcode, fmt.Errorf("truncated dns question")
		}
		offset = next + 4
	}

	var records []DNSRecordResult
	for i := 0; i < anCount; i++ {
		name, next, err := decodeDNSName(msg, offset)
		if err != nil {
			return records, truncated, rcode, err
		}
		if next+10 > len(msg) {
			return records, truncated, rcode, fmt.Errorf("truncated dns rr header")
		}
		rtype := binary.BigEndian.Uint16(msg[next : next+2])
		ttl := binary.BigEndian.Uint32(msg[next+4 : next+8])
		rdlen := int(binary.BigEndian.Uint16(msg[next+8 : next+10]))
		rdataStart := next + 10
		rdataEnd := rdataStart + rdlen
		if rdataEnd > len(msg) {
			return records, truncated, rcode, fmt.Errorf("truncated dns rdata")
		}
		rdata := msg[rdataStart:rdataEnd]
		offset = rdataEnd

		val := formatDNSRData(msg, rtype, rdataStart, rdata)
		records = append(records, DNSRecordResult{
			Name:  strings.TrimSuffix(strings.ToLower(name), "."),
			Type:  dnsQTypeName(rtype),
			TTL:   ttl,
			Value: val,
		})
	}
	return records, truncated, rcode, nil
}

func formatDNSRData(msg []byte, rtype uint16, rdataStart int, rdata []byte) string {
	switch rtype {
	case 1: // A
		if len(rdata) == 4 {
			return net.IP(rdata).String()
		}
	case 28: // AAAA
		if len(rdata) == 16 {
			return net.IP(rdata).String()
		}
	case 2, 5, dnsTypePTR: // NS, CNAME, PTR
		if name, _, err := decodeDNSName(msg, rdataStart); err == nil {
			return strings.TrimSuffix(strings.ToLower(name), ".")
		}
	case 15: // MX
		if len(rdata) >= 3 {
			pref := binary.BigEndian.Uint16(rdata[:2])
			if exch, _, err := decodeDNSName(msg, rdataStart+2); err == nil {
				return fmt.Sprintf("%d %s", pref, strings.TrimSuffix(strings.ToLower(exch), "."))
			}
		}
	case 16: // TXT
		var parts []string
		pos := 0
		for pos < len(rdata) {
			l := int(rdata[pos])
			pos++
			if pos+l > len(rdata) {
				break
			}
			parts = append(parts, string(rdata[pos:pos+l]))
			pos += l
		}
		return strings.Join(parts, "")
	case dnsTypeSOA:
		mname, next, err1 := decodeDNSName(msg, rdataStart)
		rname, next2, err2 := decodeDNSName(msg, next)
		if err1 == nil && err2 == nil && next2+20 <= len(msg) {
			serial := binary.BigEndian.Uint32(msg[next2 : next2+4])
			refresh := binary.BigEndian.Uint32(msg[next2+4 : next2+8])
			retry := binary.BigEndian.Uint32(msg[next2+8 : next2+12])
			expire := binary.BigEndian.Uint32(msg[next2+12 : next2+16])
			minimum := binary.BigEndian.Uint32(msg[next2+16 : next2+20])
			return fmt.Sprintf("%s %s (serial=%d refresh=%d retry=%d expire=%d min=%d)",
				strings.TrimSuffix(mname, "."), strings.TrimSuffix(rname, "."),
				serial, refresh, retry, expire, minimum)
		}
	case dnsTypeSRV:
		if len(rdata) >= 7 {
			prio := binary.BigEndian.Uint16(rdata[0:2])
			weight := binary.BigEndian.Uint16(rdata[2:4])
			port := binary.BigEndian.Uint16(rdata[4:6])
			if target, _, err := decodeDNSName(msg, rdataStart+6); err == nil {
				return fmt.Sprintf("%d %d %d %s", prio, weight, port, strings.TrimSuffix(strings.ToLower(target), "."))
			}
		}
	case dnsTypeCAA:
		if len(rdata) >= 2 {
			flags := rdata[0]
			tagLen := int(rdata[1])
			if 2+tagLen <= len(rdata) {
				tag := string(rdata[2 : 2+tagLen])
				val := string(rdata[2+tagLen:])
				return fmt.Sprintf("%d %s %q", flags, tag, val)
			}
		}
	case dnsTypeDS:
		if len(rdata) >= 4 {
			keyTag := binary.BigEndian.Uint16(rdata[0:2])
			alg := rdata[2]
			digestType := rdata[3]
			return fmt.Sprintf("keytag=%d alg=%d digest=%d (%x)", keyTag, alg, digestType, rdata[4:])
		}
	case dnsTypeDNSKEY:
		if len(rdata) >= 4 {
			flags := binary.BigEndian.Uint16(rdata[0:2])
			proto := rdata[2]
			alg := rdata[3]
			return fmt.Sprintf("flags=%d proto=%d alg=%d keylen=%d", flags, proto, alg, len(rdata)-4)
		}
	}
	return fmt.Sprintf("%x", rdata)
}

// queryDNSRaw sends an RFC 1035 query over UDP (falling back to TCP if truncated) to available resolvers.
func queryDNSRaw(domain string, qtype uint16, servers []string, timeout time.Duration) ([]DNSRecordResult, error) {
	recs, _, err := queryDNSRawWithRCode(domain, qtype, servers, timeout)
	return recs, err
}

// queryDNSRawWithRCode sends an RFC 1035 query and also returns the DNS response RCODE (0=NOERROR, 3=NXDOMAIN).
func queryDNSRawWithRCode(domain string, qtype uint16, servers []string, timeout time.Duration) ([]DNSRecordResult, int, error) {
	if len(servers) == 0 {
		servers = []string{"1.1.1.1:53", "8.8.8.8:53"}
	}
	var idBuf [2]byte
	_, _ = rand.Read(idBuf[:])
	id := binary.BigEndian.Uint16(idBuf[:])
	pkt := buildDNSQuery(domain, qtype, id)

	var lastErr error
	for _, srv := range servers {
		conn, err := net.DialTimeout("udp", srv, timeout)
		if err != nil {
			lastErr = err
			continue
		}
		_ = conn.SetDeadline(time.Now().Add(timeout))
		_, err = conn.Write(pkt)
		if err != nil {
			conn.Close()
			lastErr = err
			continue
		}
		buf := make([]byte, 4096)
		n, err := conn.Read(buf)
		conn.Close()
		if err != nil {
			lastErr = err
			continue
		}

		records, truncated, rcode, err := parseDNSResponseWithRCode(buf[:n])
		if truncated {
			if tcpRecs, tcpErr := queryDNSTCP(srv, pkt, timeout); tcpErr == nil {
				return tcpRecs, 0, nil
			}
		}
		if err != nil {
			lastErr = err
			continue
		}
		return records, rcode, nil
	}
	return nil, -1, lastErr
}

func queryDNSTCP(server string, udpPkt []byte, timeout time.Duration) ([]DNSRecordResult, error) {
	conn, err := net.DialTimeout("tcp", server, timeout)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))

	framed := make([]byte, 2+len(udpPkt))
	binary.BigEndian.PutUint16(framed[:2], uint16(len(udpPkt)))
	copy(framed[2:], udpPkt)
	if _, err := conn.Write(framed); err != nil {
		return nil, err
	}

	var lenBuf [2]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return nil, err
	}
	respLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if respLen <= 0 || respLen > 65535 {
		return nil, fmt.Errorf("invalid tcp dns response length: %d", respLen)
	}
	respBuf := make([]byte, respLen)
	if _, err := io.ReadFull(conn, respBuf); err != nil {
		return nil, err
	}
	records, _, err := parseDNSResponse(respBuf)
	return records, err
}

// parseDMARCTags extracts key=value tags from a DMARC TXT record regardless of tag ordering.
func parseDMARCTags(txt string) map[string]string {
	tags := make(map[string]string)
	for _, part := range strings.Split(txt, ";") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		kv := strings.SplitN(part, "=", 2)
		if len(kv) != 2 {
			continue
		}
		k := strings.ToLower(strings.TrimSpace(kv[0]))
		v := strings.TrimSpace(kv[1])
		tags[k] = v
	}
	return tags
}

// extractDomainsFromSPF parses include: and redirect= targets from an SPF TXT record.
func extractDomainsFromSPF(txt string) []string {
	var out []string
	for _, tok := range strings.Fields(txt) {
		low := strings.ToLower(tok)
		if strings.HasPrefix(low, "include:") {
			d := strings.TrimPrefix(low, "include:")
			if d != "" {
				out = append(out, d)
			}
		} else if strings.HasPrefix(low, "redirect=") {
			d := strings.TrimPrefix(low, "redirect=")
			if d != "" {
				out = append(out, d)
			}
		}
	}
	return out
}

// enumerateAllDNSRecords queries all standard DNS record types + dynamic DMARC, SPF, DKIM, BIMI, MTA-STS, TLS-RPT, and SRV records.
func enumerateAllDNSRecords(domain string, extraDKIMSelectors []string) []DNSRecordResult {
	domain = normalizeSubdomainCandidate(domain)
	if domain == "" {
		return nil
	}

	servers := getSystemDNSServers()
	timeout := 3 * time.Second

	qtypes := []uint16{1, 28, 5, 2, 15, 16, dnsTypeSOA, dnsTypeCAA, dnsTypeDS, dnsTypeDNSKEY}
	var (
		mu      sync.Mutex
		wg      sync.WaitGroup
		results []DNSRecordResult
	)
	addRecs := func(recs []DNSRecordResult) {
		if len(recs) == 0 {
			return
		}
		mu.Lock()
		results = append(results, recs...)
		mu.Unlock()
	}

	// 1. Query all standard record types on the root/target domain concurrently
	for _, qt := range qtypes {
		wg.Add(1)
		go func(qtype uint16) {
			defer wg.Done()
			if recs, err := queryDNSRaw(domain, qtype, servers, timeout); err == nil {
				addRecs(recs)
			}
		}(qt)
	}

	// 2. Dynamic DMARC check on _dmarc.<domain> (queries CNAME + TXT so delegated DMARC works too)
	dmarcHost := "_dmarc." + domain
	for _, qt := range []uint16{5, 16} {
		wg.Add(1)
		go func(qtype uint16) {
			defer wg.Done()
			if recs, err := queryDNSRaw(dmarcHost, qtype, servers, timeout); err == nil {
				addRecs(recs)
			}
		}(qt)
	}

	// 3. BIMI, MTA-STS, TLS-RPT checks
	specialHosts := []string{
		"default._bimi." + domain,
		"_mta-sts." + domain,
		"_smtp._tls." + domain,
	}
	for _, sh := range specialHosts {
		wg.Add(1)
		go func(h string) {
			defer wg.Done()
			if recs, err := queryDNSRaw(h, 16, servers, timeout); err == nil {
				addRecs(recs)
			}
		}(sh)
	}

	// 4. Dynamic DKIM selector probing (built-in selectors + any selectors discovered passively)
	selSeen := make(map[string]bool)
	var selectors []string
	for _, s := range append(append([]string{}, commonDKIMSelectors...), extraDKIMSelectors...) {
		s = strings.TrimSpace(strings.ToLower(s))
		if s != "" && !selSeen[s] {
			selSeen[s] = true
			selectors = append(selectors, s)
		}
	}
	sem := make(chan struct{}, 20)
	for _, sel := range selectors {
		wg.Add(1)
		go func(selector string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			dkimHost := selector + "._domainkey." + domain
			for _, qt := range []uint16{5, 16} {
				if recs, err := queryDNSRaw(dkimHost, qt, servers, timeout); err == nil && len(recs) > 0 {
					addRecs(recs)
				}
			}
		}(sel)
	}

	// 5. SRV record discovery
	for _, prefix := range commonSRVPrefixes {
		wg.Add(1)
		go func(p string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			srvHost := p + "." + domain
			if recs, err := queryDNSRaw(srvHost, dnsTypeSRV, servers, timeout); err == nil && len(recs) > 0 {
				addRecs(recs)
			}
		}(prefix)
	}

	wg.Wait()

	// Deduplicate and sort deterministically
	seen := make(map[string]bool)
	var unique []DNSRecordResult
	for _, r := range results {
		key := r.Name + "|" + r.Type + "|" + r.Value
		if !seen[key] {
			seen[key] = true
			unique = append(unique, r)
		}
	}
	sort.Slice(unique, func(i, j int) bool {
		if unique[i].Type != unique[j].Type {
			return unique[i].Type < unique[j].Type
		}
		if unique[i].Name != unique[j].Name {
			return unique[i].Name < unique[j].Name
		}
		return unique[i].Value < unique[j].Value
	})

	subResultsMu.Lock()
	lastDNSRecords = unique
	subResultsMu.Unlock()

	return unique
}

// normalizeSubdomainCandidate cleans a raw hostname/URL/wildcard entry into a lowercase domain name.
func normalizeSubdomainCandidate(raw string) string {
	s := strings.TrimSpace(strings.ToLower(raw))
	if s == "" {
		return ""
	}
	if strings.Contains(s, "://") {
		if u, err := url.Parse(s); err == nil && u.Hostname() != "" {
			s = u.Hostname()
		}
	}
	s = strings.TrimPrefix(s, "*.")
	s = strings.TrimSuffix(s, ".")
	if host, _, err := net.SplitHostPort(s); err == nil {
		s = host
	}
	if strings.ContainsAny(s, " /\\@") {
		return ""
	}
	return s
}

func isSubdomainOf(candidate, rootDomain string) bool {
	return candidate == rootDomain || strings.HasSuffix(candidate, "."+rootDomain)
}

// subdomainDepth returns how many label levels sub sits below rootDomain (e.g. a.b.example.com -> 2).
func subdomainDepth(sub, rootDomain string) int {
	if sub == rootDomain {
		return 0
	}
	prefix := strings.TrimSuffix(sub, "."+rootDomain)
	if prefix == sub || prefix == "" {
		return 0
	}
	return len(strings.Split(prefix, "."))
}

// isValidDomainSyntax validates RFC 1035/1123 domain syntax for any global TLD/ccTLD/IDN (including .pp.ua, .com.bd, xn--*).
func isValidDomainSyntax(domain string) error {
	if domain == "" || len(domain) > 253 {
		return fmt.Errorf("invalid domain length: %q", domain)
	}
	labels := strings.Split(domain, ".")
	if len(labels) < 2 {
		return fmt.Errorf("domain %q must include a TLD/extension (e.g. example.com or abc.pp.ua)", domain)
	}
	for _, lbl := range labels {
		if len(lbl) == 0 || len(lbl) > 63 {
			return fmt.Errorf("invalid label %q in domain %q", lbl, domain)
		}
		if lbl[0] == '-' || lbl[len(lbl)-1] == '-' {
			return fmt.Errorf("label %q cannot start or end with '-'", lbl)
		}
		for i := 0; i < len(lbl); i++ {
			c := lbl[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
				return fmt.Errorf("invalid character %q in domain %q", c, domain)
			}
		}
	}
	tld := labels[len(labels)-1]
	if len(tld) < 2 {
		return fmt.Errorf("invalid TLD %q in domain %q", tld, domain)
	}
	if !strings.HasPrefix(tld, "xn--") {
		for i := 0; i < len(tld); i++ {
			if tld[i] < 'a' || tld[i] > 'z' {
				return fmt.Errorf("invalid TLD %q in domain %q", tld, domain)
			}
		}
	}
	return nil
}

// checkDomainRegistered verifies via DNS whether a domain exists/is registered (handles NXDOMAIN vs NOERROR).
func checkDomainRegistered(domain string, servers []string) (bool, string) {
	nxCount := 0
	queried := 0
	for _, qt := range []uint16{dnsTypeSOA, 2, 1, 28, 15, 16} {
		recs, rcode, err := queryDNSRawWithRCode(domain, qt, servers, 2*time.Second)
		if err != nil {
			continue
		}
		queried++
		if len(recs) > 0 {
			return true, "active DNS records found"
		}
		if rcode == 0 {
			// NOERROR with 0 answers means the name exists in DNS (e.g. empty non-terminal or delegated zone)
			return true, "DNS zone exists (NOERROR)"
		}
		if rcode == 3 {
			nxCount++
		}
	}
	if queried > 0 && nxCount == queried {
		return false, "NXDOMAIN (domain does not exist or is not registered)"
	}
	return true, "DNS check inconclusive (proceeding)"
}

// parseCrtShJSON parses Certificate Transparency JSON output from crt.sh.
func parseCrtShJSON(body []byte, rootDomain string) []string {
	var entries []struct {
		NameValue  string `json:"name_value"`
		CommonName string `json:"common_name"`
	}
	if err := json.Unmarshal(body, &entries); err != nil {
		return nil
	}
	seen := make(map[string]bool)
	var out []string
	add := func(raw string) {
		for _, line := range strings.Split(raw, "\n") {
			c := normalizeSubdomainCandidate(line)
			if c != "" && isSubdomainOf(c, rootDomain) && !seen[c] {
				seen[c] = true
				out = append(out, c)
			}
		}
	}
	for _, e := range entries {
		add(e.NameValue)
		add(e.CommonName)
	}
	return out
}

// parseHackerTargetResponse parses comma-separated "subdomain,ip" lines from HackerTarget.
func parseHackerTargetResponse(body []byte, rootDomain string) []string {
	text := strings.TrimSpace(string(body))
	if text == "" || strings.HasPrefix(strings.ToLower(text), "error") || strings.Contains(text, "API count exceeded") {
		return nil
	}
	seen := make(map[string]bool)
	var out []string
	for _, line := range strings.Split(text, "\n") {
		parts := strings.SplitN(strings.TrimSpace(line), ",", 2)
		if len(parts) == 0 {
			continue
		}
		c := normalizeSubdomainCandidate(parts[0])
		if c != "" && isSubdomainOf(c, rootDomain) && !seen[c] {
			seen[c] = true
			out = append(out, c)
		}
	}
	return out
}

// parseAnubisResponse parses JSON string array output from jldc.me AnubisDB.
func parseAnubisResponse(body []byte, rootDomain string) []string {
	var items []string
	if err := json.Unmarshal(body, &items); err != nil {
		return nil
	}
	seen := make(map[string]bool)
	var out []string
	for _, item := range items {
		c := normalizeSubdomainCandidate(item)
		if c != "" && isSubdomainOf(c, rootDomain) && !seen[c] {
			seen[c] = true
			out = append(out, c)
		}
	}
	return out
}

// parseOTXResponse parses AlienVault OTX passive_dns JSON output.
func parseOTXResponse(body []byte, rootDomain string) []string {
	var payload struct {
		PassiveDNS []struct {
			Hostname string `json:"hostname"`
		} `json:"passive_dns"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return nil
	}
	seen := make(map[string]bool)
	var out []string
	for _, rec := range payload.PassiveDNS {
		c := normalizeSubdomainCandidate(rec.Hostname)
		if c != "" && isSubdomainOf(c, rootDomain) && !seen[c] {
			seen[c] = true
			out = append(out, c)
		}
	}
	return out
}

// parseWaybackCDXResponse parses Wayback Machine CDX JSON array-of-arrays output.
func parseWaybackCDXResponse(body []byte, rootDomain string) []string {
	var rows [][]string
	if err := json.Unmarshal(body, &rows); err != nil {
		return nil
	}
	seen := make(map[string]bool)
	var out []string
	for i, row := range rows {
		if i == 0 || len(row) == 0 {
			continue
		}
		c := normalizeSubdomainCandidate(row[0])
		if c != "" && isSubdomainOf(c, rootDomain) && !seen[c] {
			seen[c] = true
			out = append(out, c)
		}
	}
	return out
}

var rapidDNSCellRe = regexp.MustCompile(`(?i)<td>([a-z0-9._-]+\.[a-z]{2,})</td>`)

// parseRapidDNSHTML extracts subdomain candidates from rapiddns.io HTML table output.
func parseRapidDNSHTML(body []byte, rootDomain string) []string {
	matches := rapidDNSCellRe.FindAllSubmatch(body, -1)
	seen := make(map[string]bool)
	var out []string
	for _, m := range matches {
		if len(m) < 2 {
			continue
		}
		c := normalizeSubdomainCandidate(string(m[1]))
		if c != "" && isSubdomainOf(c, rootDomain) && !seen[c] {
			seen[c] = true
			out = append(out, c)
		}
	}
	return out
}

func fetchPassiveURL(ctx context.Context, client *http.Client, targetURL string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "ddos-tool-subenum/1.0")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 8<<20))
}

func gatherPassiveSubdomains(rootDomain string) map[string][]string {
	ctx, cancel := context.WithTimeout(context.Background(), 18*time.Second)
	defer cancel()
	client := &http.Client{Timeout: 15 * time.Second}

	type sourceDef struct {
		name  string
		url   string
		parse func([]byte, string) []string
	}
	sources := []sourceDef{
		{
			name:  "crt.sh",
			url:   fmt.Sprintf("https://crt.sh/?q=%%25.%s&output=json", url.QueryEscape(rootDomain)),
			parse: parseCrtShJSON,
		},
		{
			name:  "hackertarget",
			url:   fmt.Sprintf("https://api.hackertarget.com/hostsearch/?q=%s", url.QueryEscape(rootDomain)),
			parse: parseHackerTargetResponse,
		},
		{
			name:  "anubis",
			url:   fmt.Sprintf("https://jldc.me/anubis/subdomains/%s", url.PathEscape(rootDomain)),
			parse: parseAnubisResponse,
		},
		{
			name:  "otx",
			url:   fmt.Sprintf("https://otx.alienvault.com/api/v1/indicators/domain/%s/passive_dns", url.PathEscape(rootDomain)),
			parse: parseOTXResponse,
		},
		{
			name:  "wayback",
			url:   fmt.Sprintf("https://web.archive.org/cdx/search/cdx?url=*.%s/*&output=json&fl=original&collapse=urlkey&limit=2000", url.QueryEscape(rootDomain)),
			parse: parseWaybackCDXResponse,
		},
		{
			name:  "rapiddns",
			url:   fmt.Sprintf("https://rapiddns.io/subdomain/%s?full=1", url.PathEscape(rootDomain)),
			parse: parseRapidDNSHTML,
		},
	}

	var (
		mu      sync.Mutex
		wg      sync.WaitGroup
		found   = make(map[string][]string)
	)
	for _, src := range sources {
		wg.Add(1)
		go func(s sourceDef) {
			defer wg.Done()
			body, err := fetchPassiveURL(ctx, client, s.url)
			if err != nil {
				return
			}
			subs := s.parse(body, rootDomain)
			if len(subs) == 0 {
				return
			}
			mu.Lock()
			for _, sub := range subs {
				found[sub] = append(found[sub], s.name)
			}
			mu.Unlock()
			fmt.Printf("  %s[+]%s %-13s -> %d subdomain(s)\n", colorGreen, colorReset, s.name, len(subs))
		}(src)
	}
	wg.Wait()
	return found
}

// resolveHostFast queries A and AAAA records via direct UDP DNS with a tight timeout.
func resolveHostFast(host string, servers []string, timeout time.Duration) ([]string, []string) {
	var ips, cnames []string
	seenIP := make(map[string]bool)
	seenCNAME := make(map[string]bool)

	for _, qt := range []uint16{1, 28} {
		recs, err := queryDNSRaw(host, qt, servers, timeout)
		if err != nil {
			continue
		}
		for _, r := range recs {
			switch r.Type {
			case "A", "AAAA":
				if !seenIP[r.Value] {
					seenIP[r.Value] = true
					ips = append(ips, r.Value)
				}
			case "CNAME":
				if r.Value != "" && r.Value != host && !seenCNAME[r.Value] {
					seenCNAME[r.Value] = true
					cnames = append(cnames, r.Value)
				}
			}
		}
	}
	return ips, cnames
}

// resolveTXTFast queries TXT records via direct UDP DNS with a tight timeout.
func resolveTXTFast(host string, servers []string, timeout time.Duration) []string {
	recs, err := queryDNSRaw(host, 16, servers, timeout)
	if err != nil {
		return nil
	}
	var out []string
	for _, r := range recs {
		if r.Type == "TXT" && r.Value != "" {
			out = append(out, r.Value)
		}
	}
	return out
}

var htmlTitleRe = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)

func extractHTMLTitle(body []byte) string {
	m := htmlTitleRe.FindSubmatch(body)
	if len(m) < 2 {
		return ""
	}
	t := strings.Join(strings.Fields(string(m[1])), " ")
	if len(t) > 80 {
		t = t[:77] + "..."
	}
	return t
}

// probeSubdomainHTTP probes HTTPS then HTTP on host to capture status, Server header, and <title>.
func probeSubdomainHTTP(host string, timeout time.Duration) (int, string, string) {
	client := &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
			DisableKeepAlives: true,
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}
	for _, scheme := range []string{"https://", "http://"} {
		req, err := http.NewRequest(http.MethodGet, scheme+host, nil)
		if err != nil {
			continue
		}
		req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; ddos-tool-subenum/1.0)")
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 16*1024))
		_ = resp.Body.Close()
		return resp.StatusCode, resp.Header.Get("Server"), extractHTMLTitle(body)
	}
	return 0, "", ""
}

// verifyOriginIP tests whether a non-Cloudflare IP serves rootDomain directly when sent Host: rootDomain.
func verifyOriginIP(ipStr, rootDomain, rootTitle string, rootStatus int, timeout time.Duration) (bool, string) {
	dialer := &net.Dialer{Timeout: timeout}
	for _, scheme := range []string{"https", "http"} {
		port := "443"
		if scheme == "http" {
			port = "80"
		}
		targetAddr := net.JoinHostPort(ipStr, port)
		client := &http.Client{
			Timeout: timeout,
			Transport: &http.Transport{
				DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
					return dialer.DialContext(ctx, network, targetAddr)
				},
				TLSClientConfig: &tls.Config{
					InsecureSkipVerify: true,
					ServerName:         rootDomain,
				},
				DisableKeepAlives: true,
			},
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
		req, err := http.NewRequest(http.MethodGet, scheme+"://"+rootDomain+"/", nil)
		if err != nil {
			continue
		}
		req.Host = rootDomain
		req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; ddos-tool-subenum/1.0)")
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 16*1024))
		_ = resp.Body.Close()
		title := extractHTMLTitle(body)
		if rootTitle != "" && title != "" && strings.EqualFold(title, rootTitle) {
			return true, fmt.Sprintf("%s %d title match (%s)", scheme, resp.StatusCode, title)
		}
		if rootStatus > 0 && resp.StatusCode == rootStatus && resp.StatusCode < 500 {
			return true, fmt.Sprintf("%s %d status match", scheme, resp.StatusCode)
		}
		if resp.StatusCode >= 200 && resp.StatusCode < 400 {
			return true, fmt.Sprintf("%s %d direct response", scheme, resp.StatusCode)
		}
	}
	return false, ""
}

// detectWildcardIPs probes random non-existent labels to identify wildcard DNS IPs.
func detectWildcardIPs(rootDomain string, servers []string) map[string]bool {
	wildcards := make(map[string]bool)
	for i := 0; i < 2; i++ {
		var rnd [6]byte
		_, _ = rand.Read(rnd[:])
		probe := fmt.Sprintf("nonexistent-%x.%s", rnd, rootDomain)
		ips, _ := resolveHostFast(probe, servers, 1500*time.Millisecond)
		for _, ip := range ips {
			wildcards[ip] = true
		}
	}
	return wildcards
}

func loadSubdomainWordlist(path string) []string {
	seen := make(map[string]bool)
	var words []string
	add := func(w string) {
		w = strings.TrimSpace(strings.ToLower(w))
		w = strings.TrimSuffix(w, ".")
		if w != "" && !strings.HasPrefix(w, "#") && !seen[w] {
			seen[w] = true
			words = append(words, w)
		}
	}
	for _, w := range builtinSubdomainWordlist {
		add(w)
	}
	if path != "" {
		if f, err := os.Open(path); err == nil {
			defer f.Close()
			sc := bufio.NewScanner(f)
			for sc.Scan() {
				add(sc.Text())
			}
		} else {
			warning(fmt.Sprintf("Could not open wordlist '%s': %v (using built-in wordlist)", path, err))
		}
	}
	return words
}

// runSubdomainFinder performs c99-style passive + active subdomain discovery, full DNS enumeration,
// dynamic DMARC/SPF/DKIM inspection, and Cloudflare vs Direct/Origin IP classification.
func runSubdomainFinder(target string, opts SubdomainScanOptions) []SubdomainResult {
	rootDomain := extractHost(target)
	rootDomain = normalizeSubdomainCandidate(rootDomain)
	if rootDomain == "" || net.ParseIP(rootDomain) != nil {
		errorMsg("Invalid domain target for Subdomain Finder (provide a domain name, not an IP)")
		return nil
	}

	if err := ensureCloudflareCIDRs(false); err != nil {
		warning(err.Error())
	}

	if opts.Threads <= 0 {
		opts.Threads = 40
	}
	if opts.MaxDepth <= 0 {
		opts.MaxDepth = 5
	}
	dnsServers := getSystemDNSServers()
	dnsTimeout := 1500 * time.Millisecond

	if err := isValidDomainSyntax(rootDomain); err != nil {
		errorMsg(fmt.Sprintf("Invalid domain: %v", err))
		return nil
	}

	if ok, reason := checkDomainRegistered(rootDomain, dnsServers); !ok {
		if !opts.Force {
			errorMsg(fmt.Sprintf("Domain '%s' is not registered or has no DNS zone: %s (use -force to scan passive history anyway)", rootDomain, reason))
			return nil
		}
		warning(fmt.Sprintf("⚠️ %s — continuing passive scan because -force is set", reason))
	}

	info(fmt.Sprintf("🔍 Starting c99-style Subdomain Finder & Full DNS Enumerator for %s (active max-depth: %d)...", rootDomain, opts.MaxDepth))
	addResult(fmt.Sprintf("Subdomain Finder started: %s", rootDomain))

	// Step 1: Passive OSINT Discovery
	candidates := make(map[string]map[string]bool)
	var candMu sync.Mutex
	addCandidate := func(sub, source string) {
		sub = normalizeSubdomainCandidate(sub)
		if sub == "" || !isSubdomainOf(sub, rootDomain) {
			return
		}
		candMu.Lock()
		if candidates[sub] == nil {
			candidates[sub] = make(map[string]bool)
		}
		candidates[sub][source] = true
		candMu.Unlock()
	}

	addCandidate(rootDomain, "root")

	if opts.UsePassive {
		info("🌐 Querying passive OSINT sources (crt.sh, HackerTarget, Anubis, AlienVault OTX, Wayback, RapidDNS)...")
		passive := gatherPassiveSubdomains(rootDomain)
		for sub, srcs := range passive {
			for _, src := range srcs {
				addCandidate(sub, src)
			}
		}
	}

	// Extract any extra DKIM selectors discovered passively (e.g., foo._domainkey.domain)
	var extraSelectors []string
	dkimSuffix := "._domainkey." + rootDomain
	for sub := range candidates {
		if strings.HasSuffix(sub, dkimSuffix) {
			sel := strings.TrimSuffix(sub, dkimSuffix)
			if sel != "" && !strings.Contains(sel, ".") {
				extraSelectors = append(extraSelectors, sel)
			}
		}
	}

	// Step 2: Full Dynamic DNS Record Enumeration on Root Domain
	info("📡 Enumerating all DNS record types (A, AAAA, CNAME, NS, MX, TXT/SPF, DMARC, DKIM, BIMI, MTA-STS, SRV, SOA, CAA, DS, DNSKEY)...")
	dnsRecs := enumerateAllDNSRecords(rootDomain, extraSelectors)
	printFullDNSRecords(rootDomain, dnsRecs)

	// Extract any subdomains referenced inside DNS records (MX, NS, CNAME, SRV, SPF)
	for _, r := range dnsRecs {
		for _, tok := range strings.Fields(r.Value) {
			if c := normalizeSubdomainCandidate(tok); c != "" && isSubdomainOf(c, rootDomain) {
				addCandidate(c, "dns-"+strings.ToLower(r.Type))
			}
		}
		if r.Type == "TXT" && strings.Contains(strings.ToLower(r.Value), "v=spf1") {
			for _, inc := range extractDomainsFromSPF(r.Value) {
				if isSubdomainOf(inc, rootDomain) {
					addCandidate(inc, "spf")
				}
			}
		}
	}

	// Step 3: Wildcard detection + Active DNS Brute-Force
	wildcards := detectWildcardIPs(rootDomain, dnsServers)
	if len(wildcards) > 0 {
		var wList []string
		for ip := range wildcards {
			wList = append(wList, ip)
		}
		sort.Strings(wList)
		warning(fmt.Sprintf("⚠️ Wildcard DNS detected (*.%s -> %s); filtering wildcard-only hits", rootDomain, strings.Join(wList, ", ")))
	}

	if opts.UseBrute {
		words := loadSubdomainWordlist(opts.WordlistPath)
		info(fmt.Sprintf("⚡ Brute-forcing %d wordlist entries (level 1, %d workers)...", len(words), opts.Threads))
		var wg sync.WaitGroup
		sem := make(chan struct{}, opts.Threads)
		var level1Hits []string
		var l1Mu sync.Mutex

		for _, w := range words {
			sub := w + "." + rootDomain
			candMu.Lock()
			_, already := candidates[sub]
			candMu.Unlock()
			if already {
				continue
			}
			wg.Add(1)
			go func(host string) {
				defer wg.Done()
				sem <- struct{}{}
				defer func() { <-sem }()
				ips, _ := resolveHostFast(host, dnsServers, dnsTimeout)
				if len(ips) == 0 {
					return
				}
				// Filter pure wildcard matches
				if len(wildcards) > 0 {
					allWildcard := true
					for _, ip := range ips {
						if !wildcards[ip] {
							allWildcard = false
							break
						}
					}
					if allWildcard {
						return
					}
				}
				addCandidate(host, "wordlist")
				l1Mu.Lock()
				level1Hits = append(level1Hits, host)
				l1Mu.Unlock()
			}(sub)
		}
		wg.Wait()

		// Multi-level recursive active discovery up to opts.MaxDepth (default 5: *.*.*.*.*.domain)
		if opts.MaxDepth > 1 {
			frontier := level1Hits
			// Also seed with any non-wildcard passive candidates at depth 1
			candMu.Lock()
			for sub := range candidates {
				if subdomainDepth(sub, rootDomain) == 1 {
					frontier = append(frontier, sub)
				}
			}
			candMu.Unlock()

			for depth := 2; depth <= opts.MaxDepth && len(frontier) > 0; depth++ {
				// Deduplicate frontier and cap per-depth expansion to keep scans fast
				fSeen := make(map[string]bool)
				var uniqueFrontier []string
				for _, p := range frontier {
					if !fSeen[p] {
						fSeen[p] = true
						uniqueFrontier = append(uniqueFrontier, p)
					}
				}
				if len(uniqueFrontier) > 30 {
					uniqueFrontier = uniqueFrontier[:30]
				}

				var nextFrontier []string
				var nfMu sync.Mutex
				for _, parent := range uniqueFrontier {
					parentWildcards := detectWildcardIPs(parent, dnsServers)
					var pWG sync.WaitGroup
					for _, lbl := range recursiveSubLabels {
						sub := lbl + "." + parent
						candMu.Lock()
						_, already := candidates[sub]
						candMu.Unlock()
						if already {
							continue
						}
						pWG.Add(1)
						go func(host string) {
							defer pWG.Done()
							sem <- struct{}{}
							defer func() { <-sem }()
							ips, _ := resolveHostFast(host, dnsServers, dnsTimeout)
							if len(ips) == 0 {
								return
							}
							allWC := len(wildcards) > 0 || len(parentWildcards) > 0
							if allWC {
								for _, ip := range ips {
									if !wildcards[ip] && !parentWildcards[ip] {
										allWC = false
										break
									}
								}
								if allWC {
									return
								}
							}
							addCandidate(host, fmt.Sprintf("wordlist-L%d", depth))
							nfMu.Lock()
							nextFrontier = append(nextFrontier, host)
							nfMu.Unlock()
						}(sub)
					}
					pWG.Wait()
				}
				frontier = nextFrontier
			}
		}
	}

	// Step 4: Live Resolution, Origin/Cloudflare Classification & Subdomain DMARC/SPF Check
	var allSubs []string
	for sub := range candidates {
		allSubs = append(allSubs, sub)
	}
	sort.Strings(allSubs)

	var rootHTTPStatus int
	var rootHTTPTitle string
	if opts.VerifyOrigin {
		rootHTTPStatus, _, rootHTTPTitle = probeSubdomainHTTP(rootDomain, 4*time.Second)
	}

	info(fmt.Sprintf("🔎 Resolving %d unique candidate(s) & checking Cloudflare/Origin exposure...", len(allSubs)))
	var (
		resMu   sync.Mutex
		resWG   sync.WaitGroup
		results []SubdomainResult
		sem     = make(chan struct{}, opts.Threads)
	)

	for _, sub := range allSubs {
		resWG.Add(1)
		go func(host string) {
			defer resWG.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			var srcs []string
			for s := range candidates[host] {
				srcs = append(srcs, s)
			}
			sort.Strings(srcs)

			ips, cnames := resolveHostFast(host, dnsServers, dnsTimeout)

			var cfIPs, originIPs []string
			for _, ipStr := range ips {
				ip := net.ParseIP(ipStr)
				if ip == nil {
					continue
				}
				if isCloudflareIP(ip) {
					cfIPs = append(cfIPs, ipStr)
				} else {
					originIPs = append(originIPs, ipStr)
				}
			}

			// Dynamic per-subdomain TXT/DMARC/SPF inspection
			var dmarcVal, spfVal string
			for _, t := range resolveTXTFast(host, dnsServers, dnsTimeout) {
				low := strings.ToLower(t)
				if strings.HasPrefix(low, "v=spf1") {
					spfVal = t
				} else if strings.HasPrefix(low, "v=dmarc1") {
					dmarcVal = t
				}
			}

			// Skip dead passive-only subdomains unless they have CNAME or TXT records
			if len(ips) == 0 && len(cnames) == 0 && dmarcVal == "" && spfVal == "" {
				return
			}

			var httpStatus int
			var httpServer, httpTitle string
			if opts.ProbeHTTP && len(ips) > 0 {
				httpStatus, httpServer, httpTitle = probeSubdomainHTTP(host, 4*time.Second)
			}

			var originVerified bool
			var originNote string
			if opts.VerifyOrigin && len(originIPs) > 0 {
				for _, oip := range originIPs {
					if ok, note := verifyOriginIP(oip, rootDomain, rootHTTPTitle, rootHTTPStatus, 4*time.Second); ok {
						originVerified = true
						originNote = oip + ": " + note
						break
					}
				}
			}

			resMu.Lock()
			results = append(results, SubdomainResult{
				Subdomain:        host,
				Sources:          srcs,
				CNAMEs:           cnames,
				IPs:              ips,
				CloudflareIPs:    cfIPs,
				OriginIPs:        originIPs,
				DMARC:            dmarcVal,
				SPF:              spfVal,
				HTTPStatus:       httpStatus,
				HTTPServer:       httpServer,
				HTTPTitle:        httpTitle,
				OriginVerified:   originVerified,
				OriginVerifyNote: originNote,
			})
			resMu.Unlock()
		}(sub)
	}
	resWG.Wait()

	sort.Slice(results, func(i, j int) bool {
		return results[i].Subdomain < results[j].Subdomain
	})

	subResultsMu.Lock()
	lastSubdomainResults = results
	subResultsMu.Unlock()

	printSubdomainResults(rootDomain, results)
	addResult(fmt.Sprintf("Subdomain Finder finished for %s: %d live subdomain(s) found", rootDomain, len(results)))
	return results
}

func printFullDNSRecords(domain string, recs []DNSRecordResult) {
	if len(recs) == 0 {
		warning(fmt.Sprintf("No DNS records returned for %s", domain))
		return
	}
	fmt.Printf("\n%s═══ Full DNS Records for %s (%d records) ═══%s\n", colorCyan, domain, len(recs), colorReset)
	for _, r := range recs {
		fmt.Printf("  %-7s %-36s TTL=%-6d %s\n", r.Type, r.Name, r.TTL, r.Value)
		if r.Type == "TXT" && strings.HasPrefix(strings.ToLower(r.Value), "v=dmarc1") {
			tags := parseDMARCTags(r.Value)
			fmt.Printf("    %s↳ DMARC Parsed:%s policy=%s | subdomain_policy=%s | pct=%s | rua=%s | ruf=%s\n",
				colorGreen, colorReset,
				valueOrDash(tags["p"]), valueOrDash(tags["sp"]),
				valueOrDash(tags["pct"]), valueOrDash(tags["rua"]), valueOrDash(tags["ruf"]))
		}
	}
}

func valueOrDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func printSubdomainResults(rootDomain string, results []SubdomainResult) {
	fmt.Printf("\n%s═══ Live Subdomains for %s (%d found) ═══%s\n", colorCyan, rootDomain, len(results), colorReset)
	originExposedCount := 0
	for _, r := range results {
		ipSummary := strings.Join(r.IPs, ", ")
		if ipSummary == "" {
			ipSummary = "-"
		}
		tag := colorGreen + "[CF Edge]" + colorReset
		if len(r.OriginIPs) > 0 && len(r.CloudflareIPs) == 0 {
			tag = colorRed + "[Direct/Origin]" + colorReset
			originExposedCount++
		} else if len(r.OriginIPs) > 0 && len(r.CloudflareIPs) > 0 {
			tag = colorYellow + "[Mixed CF+Origin]" + colorReset
			originExposedCount++
		} else if len(r.IPs) == 0 {
			tag = colorYellow + "[DNS/CNAME Only]" + colorReset
		}

		cnamePart := ""
		if len(r.CNAMEs) > 0 {
			cnamePart = " -> CNAME: " + strings.Join(r.CNAMEs, ", ")
		}
		httpPart := ""
		if r.HTTPStatus > 0 {
			httpPart = fmt.Sprintf(" [HTTP %d", r.HTTPStatus)
			if r.HTTPTitle != "" {
				httpPart += " | " + r.HTTPTitle
			}
			httpPart += "]"
		}
		originPart := ""
		if r.OriginVerified {
			originPart = fmt.Sprintf(" %s[ORIGIN BYPASS: %s]%s", colorRed, r.OriginVerifyNote, colorReset)
		}
		fmt.Printf("  %-36s %-22s IPs: [%s]%s%s%s (%s)\n",
			r.Subdomain, tag, ipSummary, cnamePart, httpPart, originPart, strings.Join(r.Sources, ","))
	}
	if originExposedCount > 0 {
		warning(fmt.Sprintf("⚠️ %d subdomain(s) resolve to non-Cloudflare / Direct IPs!", originExposedCount))
	} else if len(results) > 0 {
		success("All resolved subdomains are behind Cloudflare edge IPs.")
	}
}
