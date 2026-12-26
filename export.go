package main

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"html"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// FullTestReport aggregates metrics, port scan results, subdomain/DNS results, and event logs for export.
type FullTestReport struct {
	GeneratedAt       time.Time         `json:"generated_at"`
	ScopeGuardEnabled bool              `json:"scope_guard_enabled"`
	MultiThread       bool              `json:"multi_thread_enabled"`
	ThreadCount       int               `json:"thread_count"`
	ServerSpecs       *ServerSpecs      `json:"server_specs,omitempty"`
	Metrics           *MetricsSnapshot  `json:"metrics,omitempty"`
	PortScans         []PortScanResult  `json:"port_scans,omitempty"`
	Subdomains        []SubdomainResult `json:"subdomains,omitempty"`
	DNSRecords        []DNSRecordResult `json:"dns_records,omitempty"`
	Stack             *StackReport      `json:"stack,omitempty"`
	Logs              []string          `json:"logs,omitempty"`
}

func buildFullReport() FullTestReport {
	reportMu.Lock()
	var mCopy *MetricsSnapshot
	if lastReport != nil {
		cp := *lastReport
		mCopy = &cp
	}
	reportMu.Unlock()

	scanResultsMu.Lock()
	scans := make([]PortScanResult, len(lastScanResults))
	copy(scans, lastScanResults)
	scanResultsMu.Unlock()

	subResultsMu.Lock()
	subs := make([]SubdomainResult, len(lastSubdomainResults))
	copy(subs, lastSubdomainResults)
	dnsRecs := make([]DNSRecordResult, len(lastDNSRecords))
	copy(dnsRecs, lastDNSRecords)
	subResultsMu.Unlock()

	resultMutex.Lock()
	logs := make([]string, len(results))
	copy(logs, results)
	resultMutex.Unlock()

	specs := getServerSpecs()
	return FullTestReport{
		GeneratedAt:       time.Now(),
		ScopeGuardEnabled: config.ScopeGuardEnabled,
		MultiThread:       config.MultiThreadEnabled,
		ThreadCount:       getWorkerCount(),
		ServerSpecs:       &specs,
		Metrics:           mCopy,
		PortScans:         scans,
		Subdomains:        subs,
		DNSRecords:        dnsRecs,
		Stack:             lastStackReport,
		Logs:              logs,
	}
}

// exportReport writes the current report as JSON, CSV, Markdown, or plain text based on extension.
func exportReport(filename string) error {
	ext := strings.ToLower(filepath.Ext(filename))
	report := buildFullReport()

	switch ext {
	case ".json":
		data, err := json.MarshalIndent(report, "", "  ")
		if err != nil {
			return fmt.Errorf("failed to marshal JSON report: %w", err)
		}
		if err := os.WriteFile(filename, data, 0644); err != nil {
			return fmt.Errorf("failed to write JSON report: %w", err)
		}

	case ".csv":
		f, err := os.Create(filename)
		if err != nil {
			return fmt.Errorf("failed to create CSV report: %w", err)
		}
		defer f.Close()

		w := csv.NewWriter(f)
		_ = w.Write([]string{"Section", "Key", "Value", "Extra"})
		_ = w.Write([]string{"Meta", "GeneratedAt", report.GeneratedAt.Format(time.RFC3339), ""})
		_ = w.Write([]string{"Meta", "ScopeGuardEnabled", strconv.FormatBool(report.ScopeGuardEnabled), ""})
		if report.Metrics != nil {
			m := report.Metrics
			_ = w.Write([]string{"Metrics", "Target", m.Target, m.Method})
			_ = w.Write([]string{"Metrics", "DurationSec", fmt.Sprintf("%.2f", m.DurationSec), ""})
			_ = w.Write([]string{"Metrics", "PacketsSent", strconv.FormatInt(m.PacketsSent, 10), ""})
			_ = w.Write([]string{"Metrics", "BytesSent", strconv.FormatInt(m.BytesSent, 10), ""})
			_ = w.Write([]string{"Metrics", "Errors", strconv.FormatInt(m.Errors, 10), ""})
			_ = w.Write([]string{"Metrics", "RPS", fmt.Sprintf("%.2f", m.RPS), ""})
			_ = w.Write([]string{"Metrics", "LatencyP50Ms", fmt.Sprintf("%.2f", m.Latency.P50Ms), ""})
			_ = w.Write([]string{"Metrics", "LatencyP95Ms", fmt.Sprintf("%.2f", m.Latency.P95Ms), ""})
			_ = w.Write([]string{"Metrics", "LatencyP99Ms", fmt.Sprintf("%.2f", m.Latency.P99Ms), ""})
		}
		for _, ps := range report.PortScans {
			_ = w.Write([]string{"PortScan", fmt.Sprintf("%s:%d", ps.Target, ps.Port), ps.Service, ps.Banner})
		}
		for _, sub := range report.Subdomains {
			_ = w.Write([]string{"Subdomain", sub.Subdomain, strings.Join(sub.IPs, ";"), strings.Join(sub.Sources, ",")})
		}
		for _, rec := range report.DNSRecords {
			_ = w.Write([]string{"DNSRecord", fmt.Sprintf("%s (%s)", rec.Name, rec.Type), rec.Value, strconv.FormatUint(uint64(rec.TTL), 10)})
		}
		for _, line := range report.Logs {
			_ = w.Write([]string{"Log", line, "", ""})
		}
		w.Flush()
		if err := w.Error(); err != nil {
			return fmt.Errorf("failed to flush CSV report: %w", err)
		}

	case ".md":
		var sb strings.Builder
		sb.WriteString("# Network Test Report\n\n")
		sb.WriteString(fmt.Sprintf("- **Generated:** %s\n", report.GeneratedAt.Format("2006-01-02 15:04:05")))
		sb.WriteString(fmt.Sprintf("- **Scope Guard:** %t\n\n", report.ScopeGuardEnabled))

		if report.Metrics != nil {
			m := report.Metrics
			sb.WriteString("## Test Metrics\n\n")
			sb.WriteString("| Metric | Value |\n| --- | --- |\n")
			sb.WriteString(fmt.Sprintf("| Target | `%s` |\n", m.Target))
			sb.WriteString(fmt.Sprintf("| Method | `%s` |\n", m.Method))
			sb.WriteString(fmt.Sprintf("| Duration | %.2fs |\n", m.DurationSec))
			sb.WriteString(fmt.Sprintf("| Packets/Requests Sent | %d |\n", m.PacketsSent))
			sb.WriteString(fmt.Sprintf("| Data Sent | %.2f MB |\n", float64(m.BytesSent)/1024/1024))
			sb.WriteString(fmt.Sprintf("| Rate | %.2f/s (%.2f Mbps) |\n", m.RPS, m.Mbps))
			sb.WriteString(fmt.Sprintf("| Errors / Timeouts | %d / %d |\n", m.Errors, m.Timeouts))
			if m.Latency.Count > 0 {
				sb.WriteString(fmt.Sprintf("| Latency (min/avg/p50/p95/p99/max) | %.2f / %.2f / %.2f / %.2f / %.2f / %.2f ms |\n",
					m.Latency.MinMs, m.Latency.AvgMs, m.Latency.P50Ms, m.Latency.P95Ms, m.Latency.P99Ms, m.Latency.MaxMs))
			}
			sb.WriteString("\n")
		}

		if len(report.PortScans) > 0 {
			sb.WriteString("## Open Ports\n\n")
			sb.WriteString("| Target | Port | Service | Banner |\n| --- | --- | --- | --- |\n")
			for _, ps := range report.PortScans {
				escapedBanner := strings.ReplaceAll(ps.Banner, "|", "\\|")
				sb.WriteString(fmt.Sprintf("| %s | %d | %s | %s |\n", ps.Target, ps.Port, ps.Service, escapedBanner))
			}
			sb.WriteString("\n")
		}

		if len(report.Subdomains) > 0 {
			sb.WriteString("## Discovered Subdomains\n\n")
			sb.WriteString("| Subdomain | IPs | Origin IPs | CNAMEs | Sources |\n| --- | --- | --- | --- | --- |\n")
			for _, sub := range report.Subdomains {
				sb.WriteString(fmt.Sprintf("| %s | %s | %s | %s | %s |\n",
					sub.Subdomain, strings.Join(sub.IPs, ", "), strings.Join(sub.OriginIPs, ", "),
					strings.Join(sub.CNAMEs, ", "), strings.Join(sub.Sources, ", ")))
			}
			sb.WriteString("\n")
		}

		if len(report.DNSRecords) > 0 {
			sb.WriteString("## DNS Records\n\n")
			sb.WriteString("| Type | Name | TTL | Value |\n| --- | --- | --- | --- |\n")
			for _, rec := range report.DNSRecords {
				escapedVal := strings.ReplaceAll(rec.Value, "|", "\\|")
				sb.WriteString(fmt.Sprintf("| %s | %s | %d | %s |\n", rec.Type, rec.Name, rec.TTL, escapedVal))
			}
			sb.WriteString("\n")
		}

		if len(report.Logs) > 0 {
			sb.WriteString("## Activity Logs\n\n```\n")
			for _, l := range report.Logs {
				sb.WriteString(l + "\n")
			}
			sb.WriteString("```\n")
		}

		if err := os.WriteFile(filename, []byte(sb.String()), 0644); err != nil {
			return fmt.Errorf("failed to write Markdown report: %w", err)
		}

	case ".html", ".htm":
		var sb strings.Builder
		sb.WriteString("<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>Network Test Report</title>")
		sb.WriteString("<style>body{font-family:system-ui,sans-serif;max-width:900px;margin:2rem auto;padding:0 1rem;color:#1f2937}table{border-collapse:collapse;width:100%;margin:1rem 0}th,td{border:1px solid #d1d5db;padding:8px 12px;text-align:left}th{background:#f3f4f6}pre{background:#111827;color:#e5e7eb;padding:1rem;border-radius:6px;overflow-x:auto}</style></head><body>")
		sb.WriteString("<h1>Network Test Report</h1>")
		sb.WriteString(fmt.Sprintf("<p><strong>Generated:</strong> %s | <strong>Scope Guard:</strong> %t</p>",
			html.EscapeString(report.GeneratedAt.Format("2006-01-02 15:04:05")), report.ScopeGuardEnabled))
		if report.Metrics != nil {
			m := report.Metrics
			sb.WriteString("<h2>Test Metrics</h2><table><tr><th>Metric</th><th>Value</th></tr>")
			rows := [][2]string{
				{"Target", m.Target},
				{"Method", m.Method},
				{"Duration", fmt.Sprintf("%.2fs", m.DurationSec)},
				{"Packets / Requests Sent", strconv.FormatInt(m.PacketsSent, 10)},
				{"Throughput", fmt.Sprintf("%.2f/s (%.2f Mbps)", m.RPS, m.Mbps)},
				{"Errors / Timeouts", fmt.Sprintf("%d / %d", m.Errors, m.Timeouts)},
				{"HTTP 2xx / 403 / 429 / 5xx", fmt.Sprintf("%d / %d / %d / %d", m.Status2xx, m.Status403, m.Status429, m.Status5xx)},
				{"Latency (min/avg/p50/p95/p99/max ms)", fmt.Sprintf("%.2f / %.2f / %.2f / %.2f / %.2f / %.2f", m.Latency.MinMs, m.Latency.AvgMs, m.Latency.P50Ms, m.Latency.P95Ms, m.Latency.P99Ms, m.Latency.MaxMs)},
			}
			for _, r := range rows {
				sb.WriteString(fmt.Sprintf("<tr><td>%s</td><td>%s</td></tr>", html.EscapeString(r[0]), html.EscapeString(r[1])))
			}
			sb.WriteString("</table>")
		}
		if len(report.PortScans) > 0 {
			sb.WriteString("<h2>Open Ports</h2><table><tr><th>Target</th><th>Port</th><th>Service</th><th>Banner</th></tr>")
			for _, ps := range report.PortScans {
				sb.WriteString(fmt.Sprintf("<tr><td>%s</td><td>%d</td><td>%s</td><td>%s</td></tr>",
					html.EscapeString(ps.Target), ps.Port, html.EscapeString(ps.Service), html.EscapeString(ps.Banner)))
			}
			sb.WriteString("</table>")
		}
		if len(report.Subdomains) > 0 {
			sb.WriteString("<h2>Discovered Subdomains</h2><table><tr><th>Subdomain</th><th>IPs</th><th>Origin IPs</th><th>CNAMEs</th><th>Sources</th></tr>")
			for _, sub := range report.Subdomains {
				sb.WriteString(fmt.Sprintf("<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>",
					html.EscapeString(sub.Subdomain), html.EscapeString(strings.Join(sub.IPs, ", ")),
					html.EscapeString(strings.Join(sub.OriginIPs, ", ")), html.EscapeString(strings.Join(sub.CNAMEs, ", ")),
					html.EscapeString(strings.Join(sub.Sources, ", "))))
			}
			sb.WriteString("</table>")
		}
		if len(report.DNSRecords) > 0 {
			sb.WriteString("<h2>DNS Records</h2><table><tr><th>Type</th><th>Name</th><th>TTL</th><th>Value</th></tr>")
			for _, rec := range report.DNSRecords {
				sb.WriteString(fmt.Sprintf("<tr><td>%s</td><td>%s</td><td>%d</td><td>%s</td></tr>",
					html.EscapeString(rec.Type), html.EscapeString(rec.Name), rec.TTL, html.EscapeString(rec.Value)))
			}
			sb.WriteString("</table>")
		}
		if len(report.Logs) > 0 {
			sb.WriteString("<h2>Activity Logs</h2><pre>")
			for _, l := range report.Logs {
				sb.WriteString(html.EscapeString(l) + "\n")
			}
			sb.WriteString("</pre>")
		}
		sb.WriteString("</body></html>")
		if err := os.WriteFile(filename, []byte(sb.String()), 0644); err != nil {
			return fmt.Errorf("failed to write HTML report: %w", err)
		}

	default:
		return saveResults(filename)
	}

	success(fmt.Sprintf("Report exported to '%s'", filename))
	return nil
}

// diffReports compares two JSON test reports and prints deltas for RPS, latency, and HTTP statuses.
func diffReports(oldPath, newPath string) error {
	load := func(p string) (FullTestReport, error) {
		var r FullTestReport
		data, err := os.ReadFile(p)
		if err != nil {
			return r, err
		}
		if err := json.Unmarshal(data, &r); err != nil {
			return r, err
		}
		if r.Metrics == nil {
			return r, fmt.Errorf("report %s contains no metrics", p)
		}
		return r, nil
	}

	oldR, err := load(oldPath)
	if err != nil {
		return fmt.Errorf("failed to load %s: %w", oldPath, err)
	}
	newR, err := load(newPath)
	if err != nil {
		return fmt.Errorf("failed to load %s: %w", newPath, err)
	}

	om, nm := oldR.Metrics, newR.Metrics
	printColor(colorCyan, fmt.Sprintf("\n📊 Report Comparison: %s -> %s\n", oldPath, newPath))
	fmt.Printf("%-24s %-14s %-14s %s\n", "METRIC", "OLD", "NEW", "DELTA")
	fmt.Println(strings.Repeat("-", 68))
	fmt.Printf("%-24s %-14.2f %-14.2f %+.2f\n", "RPS / PPS", om.RPS, nm.RPS, nm.RPS-om.RPS)
	fmt.Printf("%-24s %-14.2f %-14.2f %+.2f ms\n", "Latency p50 (ms)", om.Latency.P50Ms, nm.Latency.P50Ms, nm.Latency.P50Ms-om.Latency.P50Ms)
	fmt.Printf("%-24s %-14.2f %-14.2f %+.2f ms\n", "Latency p95 (ms)", om.Latency.P95Ms, nm.Latency.P95Ms, nm.Latency.P95Ms-om.Latency.P95Ms)
	fmt.Printf("%-24s %-14.2f %-14.2f %+.2f ms\n", "Latency p99 (ms)", om.Latency.P99Ms, nm.Latency.P99Ms, nm.Latency.P99Ms-om.Latency.P99Ms)
	fmt.Printf("%-24s %-14d %-14d %+d\n", "Errors", om.Errors, nm.Errors, nm.Errors-om.Errors)
	fmt.Printf("%-24s %-14d %-14d %+d\n", "HTTP 2xx", om.Status2xx, nm.Status2xx, nm.Status2xx-om.Status2xx)
	fmt.Printf("%-24s %-14d %-14d %+d\n", "HTTP 403", om.Status403, nm.Status403, nm.Status403-om.Status403)
	fmt.Printf("%-24s %-14d %-14d %+d\n", "HTTP 429", om.Status429, nm.Status429, nm.Status429-om.Status429)
	return nil
}

// diffSubdomains compares two subenum JSON reports and highlights added, removed, and newly exposed Origin IPs.
func diffSubdomains(oldPath, newPath string) error {
	load := func(p string) (FullTestReport, error) {
		var r FullTestReport
		data, err := os.ReadFile(p)
		if err != nil {
			return r, err
		}
		if err := json.Unmarshal(data, &r); err != nil {
			return r, err
		}
		return r, nil
	}
	oldR, err := load(oldPath)
	if err != nil {
		return fmt.Errorf("failed to load %s: %w", oldPath, err)
	}
	newR, err := load(newPath)
	if err != nil {
		return fmt.Errorf("failed to load %s: %w", newPath, err)
	}

	oldMap := make(map[string]SubdomainResult, len(oldR.Subdomains))
	for _, s := range oldR.Subdomains {
		oldMap[s.Subdomain] = s
	}
	newMap := make(map[string]SubdomainResult, len(newR.Subdomains))
	for _, s := range newR.Subdomains {
		newMap[s.Subdomain] = s
	}

	var added, removed, newOrigin []SubdomainResult
	for name, s := range newMap {
		prev, ok := oldMap[name]
		if !ok {
			added = append(added, s)
			if len(s.OriginIPs) > 0 {
				newOrigin = append(newOrigin, s)
			}
		} else if len(prev.OriginIPs) == 0 && len(s.OriginIPs) > 0 {
			newOrigin = append(newOrigin, s)
		}
	}
	for name, s := range oldMap {
		if _, ok := newMap[name]; !ok {
			removed = append(removed, s)
		}
	}

	printColor(colorCyan, fmt.Sprintf("\n🔍 Subdomain Diff: %s (%d) -> %s (%d)\n",
		oldPath, len(oldR.Subdomains), newPath, len(newR.Subdomains)))
	fmt.Printf("  Added: %d | Removed: %d | Newly Exposed Origin IPs: %d\n", len(added), len(removed), len(newOrigin))
	for _, s := range added {
		fmt.Printf("  %s[+]%s %s (IPs: %v)\n", colorGreen, colorReset, s.Subdomain, s.IPs)
	}
	for _, s := range removed {
		fmt.Printf("  %s[-]%s %s\n", colorYellow, colorReset, s.Subdomain)
	}
	for _, s := range newOrigin {
		warning(fmt.Sprintf("  ⚠️ New Direct/Origin IP on %s: %v", s.Subdomain, s.OriginIPs))
	}
	return nil
}

func exportResultsMenu() {
	printColor(colorYellow, "\n💾 Save / Export Results:\n")
	printColor(colorYellow, "1. Plain Text (attack_results.txt)\n")
	printColor(colorYellow, "2. JSON Report (report.json)\n")
	printColor(colorYellow, "3. CSV Report (report.csv)\n")
	printColor(colorYellow, "4. Markdown Report (report.md)\n")
	printColor(colorYellow, "5. HTML Report (report.html)\n")
	printColor(colorYellow, "6. Compare Two JSON Reports\n")
	printColor(colorYellow, "7. Custom Filename\n")

	choice := validateInt("Choice (1-7): ", 1, 7)
	var filename string
	switch choice {
	case 1:
		filename = "attack_results.txt"
	case 2:
		filename = "report.json"
	case 3:
		filename = "report.csv"
	case 4:
		filename = "report.md"
	case 5:
		filename = "report.html"
	case 6:
		oldP := readLine("Old JSON report path: ")
		newP := readLine("New JSON report path: ")
		if err := diffReports(oldP, newP); err != nil {
			errorMsg(err.Error())
		}
		return
	case 7:
		filename = readLine("Filename (.txt/.json/.csv/.md/.html): ")
	}
	if strings.TrimSpace(filename) == "" {
		errorMsg("Empty filename")
		return
	}
	if err := exportReport(filename); err != nil {
		errorMsg(err.Error())
	}
}
