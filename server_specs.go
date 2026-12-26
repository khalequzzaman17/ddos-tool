package main

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// NICInfo describes a local network interface and its detected capacity.
type NICInfo struct {
	Name      string   `json:"name"`
	Up        bool     `json:"up"`
	MTU       int      `json:"mtu"`
	SpeedMbps int      `json:"speed_mbps,omitempty"`
	Media     string   `json:"media,omitempty"`
	Addresses []string `json:"addresses,omitempty"`
}

// KernelNetInfo captures relevant kernel networking stack parameters.
type KernelNetInfo struct {
	Somaxconn          string `json:"somaxconn,omitempty"`
	EphemeralPortRange string `json:"ephemeral_port_range,omitempty"`
	TCPTwReuse         string `json:"tcp_tw_reuse,omitempty"`
}

// ServerSpecs holds detected hardware, OS, kernel, and thread-capacity limits for the source server.
type ServerSpecs struct {
	OS                 string        `json:"os"`
	Arch               string        `json:"arch"`
	GoVersion          string        `json:"go_version"`
	CPUCores           int           `json:"cpu_cores"`
	GOMAXPROCS         int           `json:"gomaxprocs"`
	TotalRAMMB         int64         `json:"total_ram_mb"`
	AvailableRAMMB     int64         `json:"available_ram_mb,omitempty"`
	FileDescriptorCap  uint64        `json:"file_descriptor_limit"`
	ThreadArch         string        `json:"thread_architecture"`
	NICs               []NICInfo     `json:"nics,omitempty"`
	KernelNet          KernelNetInfo `json:"kernel_net"`
	RecommendedThreads int           `json:"recommended_threads"`
	MaxSafeThreads     int           `json:"max_safe_threads"`
	BottleneckReason   string        `json:"bottleneck_reason"`
}

func runQuickCmd(name string, args ...string) string {
	out, err := exec.Command(name, args...).Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func detectRAMMB() (totalMB int64, availMB int64) {
	switch runtime.GOOS {
	case "linux":
		data, err := os.ReadFile("/proc/meminfo")
		if err != nil {
			return 0, 0
		}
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
			case "MemTotal:":
				totalMB = valKB / 1024
			case "MemAvailable:":
				availMB = valKB / 1024
			case "MemFree:":
				if availMB == 0 {
					availMB = valKB / 1024
				}
			}
		}
	case "darwin":
		if raw := runQuickCmd("sysctl", "-n", "hw.memsize"); raw != "" {
			if bytes, err := strconv.ParseInt(raw, 10, 64); err == nil {
				totalMB = bytes / (1024 * 1024)
			}
		}
		if vmOut := runQuickCmd("vm_stat"); vmOut != "" {
			var pageSize int64 = 4096
			var freePages, inactivePages int64
			for _, line := range strings.Split(vmOut, "\n") {
				if strings.Contains(line, "page size of") {
					parts := strings.Fields(line)
					for i, p := range parts {
						if p == "of" && i+1 < len(parts) {
							if ps, err := strconv.ParseInt(parts[i+1], 10, 64); err == nil && ps > 0 {
								pageSize = ps
							}
						}
					}
				} else if strings.HasPrefix(line, "Pages free:") {
					val := strings.TrimSuffix(strings.TrimSpace(strings.TrimPrefix(line, "Pages free:")), ".")
					freePages, _ = strconv.ParseInt(val, 10, 64)
				} else if strings.HasPrefix(line, "Pages inactive:") {
					val := strings.TrimSuffix(strings.TrimSpace(strings.TrimPrefix(line, "Pages inactive:")), ".")
					inactivePages, _ = strconv.ParseInt(val, 10, 64)
				}
			}
			availMB = ((freePages + inactivePages) * pageSize) / (1024 * 1024)
		}
	}
	return totalMB, availMB
}

func hasRoutableIP(addrs []net.Addr) bool {
	for _, a := range addrs {
		var ip net.IP
		switch v := a.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		}
		if ip != nil && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() && !ip.IsLinkLocalMulticast() {
			return true
		}
	}
	return false
}

func detectNICs() []NICInfo {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var primary, fallback []NICInfo
	for _, iface := range ifaces {
		if iface.Flags&net.FlagLoopback != 0 || iface.Flags&net.FlagUp == 0 {
			continue
		}
		info := NICInfo{
			Name: iface.Name,
			Up:   true,
			MTU:  iface.MTU,
		}
		addrs, _ := iface.Addrs()
		for _, a := range addrs {
			info.Addresses = append(info.Addresses, a.String())
		}
		if runtime.GOOS == "linux" {
			if raw, err := os.ReadFile(fmt.Sprintf("/sys/class/net/%s/speed", iface.Name)); err == nil {
				if sp, err := strconv.Atoi(strings.TrimSpace(string(raw))); err == nil && sp > 0 {
					info.SpeedMbps = sp
				}
			}
		} else if runtime.GOOS == "darwin" {
			if ifOut := runQuickCmd("ifconfig", iface.Name); ifOut != "" {
				for _, line := range strings.Split(ifOut, "\n") {
					trimmed := strings.TrimSpace(line)
					if strings.HasPrefix(trimmed, "media:") {
						info.Media = strings.TrimSpace(strings.TrimPrefix(trimmed, "media:"))
						break
					}
				}
			}
		}
		if hasRoutableIP(addrs) || info.SpeedMbps > 0 {
			primary = append(primary, info)
		} else if len(info.Addresses) > 0 {
			fallback = append(fallback, info)
		}
	}
	if len(primary) > 0 {
		return primary
	}
	return fallback
}

// getPrimaryNICSpeedMbps returns the highest detected NIC link speed in Mbps (0 if unknown).
func getPrimaryNICSpeedMbps() int {
	best := 0
	for _, nic := range detectNICs() {
		if nic.SpeedMbps > best {
			best = nic.SpeedMbps
		}
	}
	return best
}

var (
	socketExhaustionCount    int64
	lastSocketWarnUnix       int64
	lastSocketExhaustionUnix int64
)

// checkSocketExhaustionErr detects OS-level socket/FD/port exhaustion errors,
// triggers adaptive backoff, and logs a rate-limited warning.
func checkSocketExhaustionErr(err error) {
	if err == nil {
		return
	}
	msg := strings.ToLower(err.Error())
	if !strings.Contains(msg, "too many open files") &&
		!strings.Contains(msg, "can't assign requested address") &&
		!strings.Contains(msg, "no buffer space available") &&
		!strings.Contains(msg, "resource temporarily unavailable") {
		return
	}
	atomic.AddInt64(&socketExhaustionCount, 1)
	now := time.Now().Unix()
	atomic.StoreInt64(&lastSocketExhaustionUnix, now)
	prev := atomic.LoadInt64(&lastSocketWarnUnix)
	if now-prev >= 5 && atomic.CompareAndSwapInt64(&lastSocketWarnUnix, prev, now) {
		warning(fmt.Sprintf("Kernel/socket resource limit hit (%v) — throttling & consider lowering -threads or raising ulimit -n", err))
	}
}

func detectKernelNet() KernelNetInfo {
	var kn KernelNetInfo
	switch runtime.GOOS {
	case "linux":
		if raw, err := os.ReadFile("/proc/sys/net/core/somaxconn"); err == nil {
			kn.Somaxconn = strings.TrimSpace(string(raw))
		}
		if raw, err := os.ReadFile("/proc/sys/net/ipv4/ip_local_port_range"); err == nil {
			kn.EphemeralPortRange = strings.Join(strings.Fields(string(raw)), "-")
		}
		if raw, err := os.ReadFile("/proc/sys/net/ipv4/tcp_tw_reuse"); err == nil {
			kn.TCPTwReuse = strings.TrimSpace(string(raw))
		}
	case "darwin":
		kn.Somaxconn = runQuickCmd("sysctl", "-n", "kern.ipc.somaxconn")
		lo := runQuickCmd("sysctl", "-n", "net.inet.ip.portrange.first")
		hi := runQuickCmd("sysctl", "-n", "net.inet.ip.portrange.last")
		if lo != "" && hi != "" {
			kn.EphemeralPortRange = lo + "-" + hi
		}
	}
	return kn
}

func computeThreadCapacity(cpuCores int, totalRAMMB int64, fdLimit uint64) (recommended int, maxSafe int, bottleneck string) {
	if cpuCores <= 0 {
		cpuCores = 1
	}

	cpuRec := cpuCores * 16
	if cpuRec < 4 {
		cpuRec = 4
	}
	cpuMax := cpuCores * 64
	if cpuMax < 16 {
		cpuMax = 16
	}

	maxSafe = cpuMax
	bottleneck = fmt.Sprintf("CPU cores (%d cores)", cpuCores)

	if totalRAMMB > 0 {
		ramCap := int((totalRAMMB - 256) / 2)
		if ramCap < 8 {
			ramCap = 8
		}
		if ramCap < maxSafe {
			maxSafe = ramCap
			bottleneck = fmt.Sprintf("RAM (%d MB total)", totalRAMMB)
		}
	}

	if fdLimit > 0 {
		var fdCap int
		if fdLimit > 64 {
			fdCap = int((fdLimit - 64) / 2)
		} else {
			fdCap = 4
		}
		if fdCap < 4 {
			fdCap = 4
		}
		if fdCap < maxSafe {
			maxSafe = fdCap
			bottleneck = fmt.Sprintf("File Descriptor limit (ulimit -n = %d)", fdLimit)
		}
	}

	if maxSafe < 2 {
		maxSafe = 2
	}
	recommended = cpuRec
	if recommended > maxSafe {
		recommended = maxSafe
	}
	if recommended < 2 {
		recommended = 2
	}
	return recommended, maxSafe, bottleneck
}

// getServerSpecs inspects the current source server's CPU, RAM, NICs, kernel stack, and thread limits.
func getServerSpecs() ServerSpecs {
	cores := runtime.NumCPU()
	totalRAM, availRAM := detectRAMMB()
	fdLimit := getFDLimit()
	rec, maxSafe, bottleneck := computeThreadCapacity(cores, totalRAM, fdLimit)

	return ServerSpecs{
		OS:                 runtime.GOOS,
		Arch:               runtime.GOARCH,
		GoVersion:          runtime.Version(),
		CPUCores:           cores,
		GOMAXPROCS:         runtime.GOMAXPROCS(0),
		TotalRAMMB:         totalRAM,
		AvailableRAMMB:     availRAM,
		FileDescriptorCap:  fdLimit,
		ThreadArch:         "Go M:N Goroutine Scheduler (lightweight user-space threads)",
		NICs:               detectNICs(),
		KernelNet:          detectKernelNet(),
		RecommendedThreads: rec,
		MaxSafeThreads:     maxSafe,
		BottleneckReason:   bottleneck,
	}
}

// printServerSpecs displays the source server hardware, network, kernel, and thread capacity summary.
func printServerSpecs(s ServerSpecs) {
	printColor(colorCyan, "\n🖥️  Source Server (Traffic Generator) Specs & Capacity:\n")
	fmt.Printf("  OS / Arch:           %s/%s (%s)\n", s.OS, s.Arch, s.GoVersion)
	fmt.Printf("  CPU Cores / MaxProcs:%d cores (GOMAXPROCS=%d)\n", s.CPUCores, s.GOMAXPROCS)
	if s.TotalRAMMB > 0 {
		if s.AvailableRAMMB > 0 {
			fmt.Printf("  RAM:                 %d MB total (~%d MB available)\n", s.TotalRAMMB, s.AvailableRAMMB)
		} else {
			fmt.Printf("  RAM:                 %d MB total\n", s.TotalRAMMB)
		}
	} else {
		fmt.Println("  RAM:                 unknown")
	}
	fmt.Printf("  Thread Architecture: %s\n", s.ThreadArch)
	if s.FileDescriptorCap > 0 {
		fmt.Printf("  Kernel FD Limit:     %d (RLIMIT_NOFILE)\n", s.FileDescriptorCap)
	}
	if s.KernelNet.Somaxconn != "" || s.KernelNet.EphemeralPortRange != "" {
		fmt.Printf("  Kernel Net Stack:    somaxconn=%s, ephemeral_ports=%s",
			valueOrNA(s.KernelNet.Somaxconn), valueOrNA(s.KernelNet.EphemeralPortRange))
		if s.KernelNet.TCPTwReuse != "" {
			fmt.Printf(", tcp_tw_reuse=%s", s.KernelNet.TCPTwReuse)
		}
		fmt.Println()
	}
	if len(s.NICs) > 0 {
		for _, nic := range s.NICs {
			extra := fmt.Sprintf("MTU %d", nic.MTU)
			if nic.SpeedMbps > 0 {
				extra += fmt.Sprintf(", %d Mbps", nic.SpeedMbps)
			} else if nic.Media != "" {
				extra += ", " + nic.Media
			}
			fmt.Printf("  Active NIC [%s]:   %s (IPs: %s)\n", nic.Name, extra, strings.Join(nic.Addresses, ", "))
		}
	}
	printColor(colorGreen, fmt.Sprintf("  Recommended Threads: %d | Max Safe Threads: %d (Limiting factor: %s)\n",
		s.RecommendedThreads, s.MaxSafeThreads, s.BottleneckReason))
}

func valueOrNA(v string) string {
	if strings.TrimSpace(v) == "" {
		return "n/a"
	}
	return v
}
