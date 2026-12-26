package main

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
)

const (
	linuxSysctlPersistPath = "/etc/sysctl.d/99-ddos-tool.conf"
	linuxOptBackupPath     = "/etc/ddos-tool-opt-backup.json"
)

// OptParam describes a single kernel/server tuning parameter with current vs recommended state.
type OptParam struct {
	Name        string `json:"name"`
	Category    string `json:"category"` // process, kernel, swap
	Current     string `json:"current"`
	Recommended string `json:"recommended"`
	Status      string `json:"status"` // "OPTIMAL", "NEEDS_TUNING", "APPLIED", "MANUAL_SUDO"
	ApplyCmd    string `json:"apply_cmd,omitempty"`
	Note        string `json:"note,omitempty"`
}

// OptimizationReport summarizes current specs, swap status, and kernel/process tuning items.
type OptimizationReport struct {
	Specs         ServerSpecs `json:"specs"`
	SwapTotalMB   int64       `json:"swap_total_mb"`
	SwapUsedMB    int64       `json:"swap_used_mb"`
	RecommendedSwapMB int64   `json:"recommended_swap_mb"`
	IsRoot        bool        `json:"is_root"`
	Params        []OptParam  `json:"params"`
	AppliedCount  int         `json:"applied_count"`
	PendingCount  int         `json:"pending_count"`
	OptimalCount  int         `json:"optimal_count"`
	Summary       string      `json:"summary"`
}

func detectSwapMB() (totalMB int64, usedMB int64) {
	switch runtime.GOOS {
	case "linux":
		data, err := os.ReadFile("/proc/meminfo")
		if err != nil {
			return 0, 0
		}
		var freeMB int64
		for _, line := range strings.Split(string(data), "\n") {
			fields := strings.Fields(line)
			if len(fields) < 2 {
				continue
			}
			valKB, err := strconv.ParseInt(fields[1], 10, 64)
			if err != nil {
				continue
			}
			switch fields[0] {
			case "SwapTotal:":
				totalMB = valKB / 1024
			case "SwapFree:":
				freeMB = valKB / 1024
			}
		}
		if totalMB > freeMB {
			usedMB = totalMB - freeMB
		}
	case "darwin":
		// Example: "total = 2048.00M  used = 1024.00M  free = 1024.00M  (encrypted)"
		if raw := runQuickCmd("sysctl", "-n", "vm.swapusage"); raw != "" {
			fields := strings.Fields(raw)
			for i := 0; i+2 < len(fields); i++ {
				if fields[i+1] != "=" {
					continue
				}
				val := parseSizeMB(fields[i+2])
				switch fields[i] {
				case "total":
					totalMB = val
				case "used":
					usedMB = val
				}
			}
		}
	}
	return totalMB, usedMB
}

func parseSizeMB(s string) int64 {
	s = strings.TrimSpace(s)
	mult := 1.0
	if strings.HasSuffix(s, "G") {
		mult = 1024.0
		s = strings.TrimSuffix(s, "G")
	} else if strings.HasSuffix(s, "M") {
		s = strings.TrimSuffix(s, "M")
	} else if strings.HasSuffix(s, "K") {
		mult = 1.0 / 1024.0
		s = strings.TrimSuffix(s, "K")
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return 0
	}
	return int64(f * mult)
}

func recommendedSwapSizeMB(totalRAMMB int64) int64 {
	if totalRAMMB <= 0 {
		return 2048
	}
	if totalRAMMB <= 2048 {
		return totalRAMMB * 2
	}
	if totalRAMMB <= 8192 {
		return totalRAMMB
	}
	return 4096
}

func readSysctlVal(key string) string {
	if runtime.GOOS == "linux" {
		path := "/proc/sys/" + strings.ReplaceAll(key, ".", "/")
		if raw, err := os.ReadFile(path); err == nil {
			return strings.Join(strings.Fields(string(raw)), " ")
		}
	}
	return runQuickCmd("sysctl", "-n", key)
}

// buildOptimizationReport inspects current specs, swap, and kernel parameters against recommended values.
func buildOptimizationReport() OptimizationReport {
	specs := getServerSpecs()
	swapTotal, swapUsed := detectSwapMB()
	recSwap := recommendedSwapSizeMB(specs.TotalRAMMB)
	root := isRootUser()

	var params []OptParam

	// 1. Process File Descriptor Limit (RLIMIT_NOFILE)
	if runtime.GOOS != "windows" {
		curFD, maxFD := getFDLimits()
		targetFD := uint64(65535)
		if maxFD > 0 && maxFD < targetFD {
			targetFD = maxFD
		}
		st := "OPTIMAL"
		note := "Sufficient for high-concurrency sockets"
		if curFD < targetFD {
			st = "NEEDS_TUNING"
			note = fmt.Sprintf("Can raise soft limit in-process up to %d (hard max: %d)", targetFD, maxFD)
		}
		params = append(params, OptParam{
			Name:        "RLIMIT_NOFILE (soft/hard)",
			Category:    "process",
			Current:     fmt.Sprintf("%d / %d", curFD, maxFD),
			Recommended: fmt.Sprintf(">= %d", targetFD),
			Status:      st,
			Note:        note,
		})
	}

	// 2. Swap Space
	if runtime.GOOS == "linux" || runtime.GOOS == "darwin" {
		swapStatus := "OPTIMAL"
		swapNote := "Swap space is configured"
		swapCmd := ""
		if swapTotal == 0 {
			swapStatus = "NEEDS_TUNING"
			if runtime.GOOS == "linux" {
				swapNote = "No swap active (risk of OOM under high thread load)"
				swapCmd = fmt.Sprintf("sudo fallocate -l %dM /swapfile && sudo chmod 600 /swapfile && sudo mkswap /swapfile && sudo swapon /swapfile", recSwap)
			} else {
				swapNote = "macOS manages dynamic swap automatically"
				swapStatus = "OPTIMAL"
			}
		}
		params = append(params, OptParam{
			Name:        "Swap Space",
			Category:    "swap",
			Current:     fmt.Sprintf("%d MB total (%d MB used)", swapTotal, swapUsed),
			Recommended: fmt.Sprintf(">= %d MB (based on %d MB RAM)", recSwap, specs.TotalRAMMB),
			Status:      swapStatus,
			ApplyCmd:    swapCmd,
			Note:        swapNote,
		})
	}

	// 3. OS-specific Kernel Networking & VM Sysctl Parameters
	if runtime.GOOS == "linux" {
		addLinuxIntParam := func(key, cat string, minRec int, recStr string, cmdVal string) {
			curRaw := readSysctlVal(key)
			curInt, err := strconv.Atoi(strings.TrimSpace(curRaw))
			st := "NEEDS_TUNING"
			if err == nil && curInt >= minRec {
				st = "OPTIMAL"
			}
			params = append(params, OptParam{
				Name:        key,
				Category:    cat,
				Current:     valueOrNA(curRaw),
				Recommended: recStr,
				Status:      st,
				ApplyCmd:    fmt.Sprintf("sysctl -w %s=%s", key, cmdVal),
			})
		}

		addLinuxIntParam("net.core.somaxconn", "kernel", 4096, ">= 4096", "4096")
		addLinuxIntParam("net.core.netdev_max_backlog", "kernel", 4096, ">= 4096", "4096")
		addLinuxIntParam("net.ipv4.tcp_max_syn_backlog", "kernel", 4096, ">= 4096", "4096")
		addLinuxIntParam("net.core.rmem_max", "kernel", 16777216, ">= 16777216", "16777216")
		addLinuxIntParam("net.core.wmem_max", "kernel", 16777216, ">= 16777216", "16777216")
		addLinuxIntParam("fs.file-max", "kernel", 2097152, ">= 2097152", "2097152")

		finTimeout := readSysctlVal("net.ipv4.tcp_fin_timeout")
		finInt, ferr := strconv.Atoi(strings.TrimSpace(finTimeout))
		finStatus := "NEEDS_TUNING"
		if ferr == nil && finInt > 0 && finInt <= 15 {
			finStatus = "OPTIMAL"
		}
		params = append(params, OptParam{
			Name:        "net.ipv4.tcp_fin_timeout",
			Category:    "kernel",
			Current:     valueOrNA(finTimeout),
			Recommended: "<= 15",
			Status:      finStatus,
			ApplyCmd:    "sysctl -w net.ipv4.tcp_fin_timeout=15",
		})

		portRange := readSysctlVal("net.ipv4.ip_local_port_range")
		portStatus := "NEEDS_TUNING"
		if fields := strings.Fields(portRange); len(fields) == 2 {
			lo, _ := strconv.Atoi(fields[0])
			hi, _ := strconv.Atoi(fields[1])
			if lo <= 15000 && hi >= 65000 {
				portStatus = "OPTIMAL"
			}
		}
		params = append(params, OptParam{
			Name:        "net.ipv4.ip_local_port_range",
			Category:    "kernel",
			Current:     valueOrNA(strings.ReplaceAll(portRange, " ", "-")),
			Recommended: "10240-65535",
			Status:      portStatus,
			ApplyCmd:    "sysctl -w net.ipv4.ip_local_port_range='10240 65535'",
		})

		twReuse := readSysctlVal("net.ipv4.tcp_tw_reuse")
		twStatus := "NEEDS_TUNING"
		if twReuse == "1" || twReuse == "2" {
			twStatus = "OPTIMAL"
		}
		params = append(params, OptParam{
			Name:        "net.ipv4.tcp_tw_reuse",
			Category:    "kernel",
			Current:     valueOrNA(twReuse),
			Recommended: "1",
			Status:      twStatus,
			ApplyCmd:    "sysctl -w net.ipv4.tcp_tw_reuse=1",
		})

		swappiness := readSysctlVal("vm.swappiness")
		swInt, serr := strconv.Atoi(strings.TrimSpace(swappiness))
		swStatus := "NEEDS_TUNING"
		if serr == nil && swInt <= 20 {
			swStatus = "OPTIMAL"
		}
		params = append(params, OptParam{
			Name:        "vm.swappiness",
			Category:    "swap",
			Current:     valueOrNA(swappiness),
			Recommended: "<= 20 (10 preferred)",
			Status:      swStatus,
			ApplyCmd:    "sysctl -w vm.swappiness=10",
		})
	} else if runtime.GOOS == "darwin" {
		curSomax := readSysctlVal("kern.ipc.somaxconn")
		sInt, serr := strconv.Atoi(strings.TrimSpace(curSomax))
		sStatus := "NEEDS_TUNING"
		if serr == nil && sInt >= 1024 {
			sStatus = "OPTIMAL"
		}
		params = append(params, OptParam{
			Name:        "kern.ipc.somaxconn",
			Category:    "kernel",
			Current:     valueOrNA(curSomax),
			Recommended: ">= 1024",
			Status:      sStatus,
			ApplyCmd:    "sysctl -w kern.ipc.somaxconn=2048",
		})

		lo := readSysctlVal("net.inet.ip.portrange.first")
		hi := readSysctlVal("net.inet.ip.portrange.last")
		loInt, _ := strconv.Atoi(lo)
		hiInt, _ := strconv.Atoi(hi)
		pStatus := "NEEDS_TUNING"
		if loInt > 0 && loInt <= 32768 && hiInt >= 65000 {
			pStatus = "OPTIMAL"
		}
		params = append(params, OptParam{
			Name:        "net.inet.ip.portrange.first",
			Category:    "kernel",
			Current:     fmt.Sprintf("%s (last=%s)", valueOrNA(lo), valueOrNA(hi)),
			Recommended: "<= 32768 (32768..65535)",
			Status:      pStatus,
			ApplyCmd:    "sysctl -w net.inet.ip.portrange.first=32768",
		})
	}

	rep := OptimizationReport{
		Specs:             specs,
		SwapTotalMB:       swapTotal,
		SwapUsedMB:        swapUsed,
		RecommendedSwapMB: recSwap,
		IsRoot:            root,
		Params:            params,
	}
	for _, p := range params {
		if p.Status == "OPTIMAL" {
			rep.OptimalCount++
		} else {
			rep.PendingCount++
		}
	}
	if rep.PendingCount == 0 {
		rep.Summary = "All inspected server/kernel parameters are already optimal."
	} else {
		rep.Summary = fmt.Sprintf("%d parameter(s) can be optimized (%d already optimal).", rep.PendingCount, rep.OptimalCount)
	}
	return rep
}

// applyServerOptimizations applies all safe in-process and (if root) kernel/swap optimizations.
func applyServerOptimizations() OptimizationReport {
	rep := buildOptimizationReport()
	if rep.PendingCount == 0 {
		rep.Summary = "Already optimal — no changes needed."
		return rep
	}

	rep.OptimalCount = 0
	rep.PendingCount = 0
	rep.AppliedCount = 0

	for i := range rep.Params {
		p := &rep.Params[i]
		if p.Status == "OPTIMAL" {
			rep.OptimalCount++
			continue
		}

		if p.Category == "process" && strings.HasPrefix(p.Name, "RLIMIT_NOFILE") {
			before, after, err := raiseProcessFDLimit(65535)
			if err == nil && after > before {
				p.Current = fmt.Sprintf("%d (was %d)", after, before)
				p.Status = "APPLIED"
				p.Note = "Raised in-process soft FD limit"
				rep.AppliedCount++
				continue
			}
			if err == nil && after == before {
				p.Status = "OPTIMAL"
				rep.OptimalCount++
				continue
			}
			p.Note = fmt.Sprintf("Failed to raise FD limit: %v", err)
			rep.PendingCount++
			continue
		}

		if p.Category == "swap" && p.Name == "Swap Space" && runtime.GOOS == "linux" {
			if !rep.IsRoot {
				p.Status = "MANUAL_SUDO"
				p.Note = "Requires root/sudo to create & enable swapfile"
				rep.PendingCount++
				continue
			}
			// Create swapfile safely if /swapfile does not exist
			if !Exists("/swapfile") {
				cmdStr := fmt.Sprintf("fallocate -l %dM /swapfile && chmod 600 /swapfile && mkswap /swapfile && swapon /swapfile", rep.RecommendedSwapMB)
				if out, err := exec.Command("sh", "-c", cmdStr).CombinedOutput(); err != nil {
					p.Status = "MANUAL_SUDO"
					p.Note = fmt.Sprintf("Swap setup failed: %v (%s)", err, strings.TrimSpace(string(out)))
					rep.PendingCount++
					continue
				}
				p.Current = fmt.Sprintf("%d MB (/swapfile enabled)", rep.RecommendedSwapMB)
				p.Status = "APPLIED"
				rep.AppliedCount++
				continue
			}
			p.Status = "MANUAL_SUDO"
			p.Note = "/swapfile already exists; enable manually with: swapon /swapfile"
			rep.PendingCount++
			continue
		}

		// Kernel / vm sysctl parameters
		if p.ApplyCmd != "" {
			if !rep.IsRoot {
				p.Status = "MANUAL_SUDO"
				p.Note = "Run with sudo to apply kernel sysctl"
				rep.PendingCount++
				continue
			}
			if out, err := exec.Command("sh", "-c", p.ApplyCmd).CombinedOutput(); err != nil {
				p.Status = "MANUAL_SUDO"
				p.Note = fmt.Sprintf("sysctl failed: %v (%s)", err, strings.TrimSpace(string(out)))
				rep.PendingCount++
				continue
			}
			p.Current = p.Recommended + " (applied)"
			p.Status = "APPLIED"
			rep.AppliedCount++
			continue
		}

		rep.PendingCount++
	}

	// Refresh specs after any changes (e.g., RLIMIT_NOFILE raised)
	rep.Specs = getServerSpecs()
	if rep.AppliedCount > 0 && rep.PendingCount == 0 {
		rep.Summary = fmt.Sprintf("Applied %d optimization(s); server is now fully optimized.", rep.AppliedCount)
	} else if rep.AppliedCount > 0 {
		rep.Summary = fmt.Sprintf("Applied %d optimization(s); %d require sudo/root.", rep.AppliedCount, rep.PendingCount)
	} else if rep.PendingCount > 0 {
		rep.Summary = fmt.Sprintf("%d optimization(s) require sudo/root privileges.", rep.PendingCount)
	} else {
		rep.Summary = "Already optimal — no changes needed."
	}
	return rep
}

func printOptimizationReport(rep OptimizationReport) {
	printServerSpecs(rep.Specs)
	printColor(colorCyan, "\n⚡ Kernel, Swap & Server Optimization Status:\n")
	if rep.SwapTotalMB > 0 || runtime.GOOS == "linux" || runtime.GOOS == "darwin" {
		fmt.Printf("  Swap: %d MB total (%d MB used) | Recommended: %d MB | Root: %t\n",
			rep.SwapTotalMB, rep.SwapUsedMB, rep.RecommendedSwapMB, rep.IsRoot)
	}
	for _, p := range rep.Params {
		badge := "[OK]"
		col := colorGreen
		switch p.Status {
		case "APPLIED":
			badge = "[APPLIED]"
			col = colorGreen
		case "NEEDS_TUNING":
			badge = "[TUNE]"
			col = colorYellow
		case "MANUAL_SUDO":
			badge = "[SUDO]"
			col = colorYellow
		}
		printColor(col, fmt.Sprintf("  %-10s %-30s current: %-22s rec: %s\n",
			badge, p.Name, p.Current, p.Recommended))
		if p.Note != "" {
			fmt.Printf("             note: %s\n", p.Note)
		}
		if (p.Status == "NEEDS_TUNING" || p.Status == "MANUAL_SUDO") && p.ApplyCmd != "" {
			fmt.Printf("             cmd:  sudo %s\n", strings.TrimPrefix(p.ApplyCmd, "sudo "))
		}
	}
	if rep.PendingCount == 0 {
		success(rep.Summary)
	} else {
		info(rep.Summary)
	}
}

// persistLinuxOptimizations writes applied Linux sysctl settings to /etc/sysctl.d/99-ddos-tool.conf
// and backs up original values for rollback.
func persistLinuxOptimizations() (string, error) {
	if runtime.GOOS != "linux" {
		return "", fmt.Errorf("persistent sysctl config is only supported on Linux (current OS: %s)", runtime.GOOS)
	}
	if !isRootUser() {
		return "", fmt.Errorf("root/sudo privileges required to write %s", linuxSysctlPersistPath)
	}

	keys := []string{
		"net.core.somaxconn",
		"net.core.netdev_max_backlog",
		"net.ipv4.tcp_max_syn_backlog",
		"net.core.rmem_max",
		"net.core.wmem_max",
		"fs.file-max",
		"net.ipv4.ip_local_port_range",
		"net.ipv4.tcp_tw_reuse",
		"net.ipv4.tcp_fin_timeout",
		"vm.swappiness",
	}
	if !Exists(linuxOptBackupPath) {
		backup := make(map[string]string, len(keys))
		for _, k := range keys {
			if v := readSysctlVal(k); v != "" {
				backup[k] = v
			}
		}
		if data, err := json.MarshalIndent(backup, "", "  "); err == nil {
			_ = os.WriteFile(linuxOptBackupPath, data, 0600)
		}
	}

	confContent := strings.Join([]string{
		"# Generated by ddos-tool -optimize-persist",
		"net.core.somaxconn = 4096",
		"net.core.netdev_max_backlog = 4096",
		"net.ipv4.tcp_max_syn_backlog = 4096",
		"net.core.rmem_max = 16777216",
		"net.core.wmem_max = 16777216",
		"fs.file-max = 2097152",
		"net.ipv4.ip_local_port_range = 10240 65535",
		"net.ipv4.tcp_tw_reuse = 1",
		"net.ipv4.tcp_fin_timeout = 15",
		"vm.swappiness = 10",
		"",
	}, "\n")
	if err := os.WriteFile(linuxSysctlPersistPath, []byte(confContent), 0644); err != nil {
		return "", fmt.Errorf("failed to write %s: %w", linuxSysctlPersistPath, err)
	}
	_, _ = exec.Command("sysctl", "--system").CombinedOutput()

	if Exists("/swapfile") {
		if fstab, err := os.ReadFile("/etc/fstab"); err == nil && !strings.Contains(string(fstab), "/swapfile") {
			f, ferr := os.OpenFile("/etc/fstab", os.O_APPEND|os.O_WRONLY, 0644)
			if ferr == nil {
				_, _ = f.WriteString("\n/swapfile none swap sw 0 0\n")
				_ = f.Close()
			}
		}
	}
	return fmt.Sprintf("Persisted kernel optimizations to %s (backup: %s)", linuxSysctlPersistPath, linuxOptBackupPath), nil
}

// rollbackServerOptimizations restores backed-up Linux sysctl values and removes 99-ddos-tool.conf.
func rollbackServerOptimizations() (string, error) {
	if runtime.GOOS != "linux" {
		return "", fmt.Errorf("sysctl rollback is only supported on Linux (current OS: %s)", runtime.GOOS)
	}
	if !isRootUser() {
		return "", fmt.Errorf("root/sudo privileges required for rollback")
	}

	restored := 0
	if Exists(linuxOptBackupPath) {
		data, err := os.ReadFile(linuxOptBackupPath)
		if err != nil {
			return "", fmt.Errorf("failed to read backup %s: %w", linuxOptBackupPath, err)
		}
		var backup map[string]string
		if err := json.Unmarshal(data, &backup); err != nil {
			return "", fmt.Errorf("invalid backup JSON: %w", err)
		}
		for k, v := range backup {
			if err := exec.Command("sysctl", "-w", fmt.Sprintf("%s=%s", k, v)).Run(); err == nil {
				restored++
			}
		}
		_ = os.Remove(linuxOptBackupPath)
	}
	if Exists(linuxSysctlPersistPath) {
		_ = os.Remove(linuxSysctlPersistPath)
	}
	return fmt.Sprintf("Rolled back %d sysctl parameter(s) and removed %s", restored, linuxSysctlPersistPath), nil
}
