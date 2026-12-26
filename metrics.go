package main

import (
	"context"
	"fmt"
	"math"
	"net/http"
	"os"
	"os/signal"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const maxLatencySamples = 100000

// LatencySummary holds computed latency percentiles in milliseconds.
type LatencySummary struct {
	Count int     `json:"count"`
	MinMs float64 `json:"min_ms"`
	AvgMs float64 `json:"avg_ms"`
	P50Ms float64 `json:"p50_ms"`
	P95Ms float64 `json:"p95_ms"`
	P99Ms float64 `json:"p99_ms"`
	MaxMs float64 `json:"max_ms"`
}

// MetricsSnapshot is a serializable summary of a test run.
type MetricsSnapshot struct {
	Target      string         `json:"target"`
	Method      string         `json:"method"`
	StartTime   time.Time      `json:"start_time"`
	EndTime     time.Time      `json:"end_time"`
	DurationSec float64        `json:"duration_sec"`
	PacketsSent int64          `json:"packets_sent"`
	BytesSent   int64          `json:"bytes_sent"`
	Errors      int64          `json:"errors"`
	RPS         float64        `json:"rps"`
	Mbps        float64        `json:"mbps"`
	Status2xx      int64          `json:"status_2xx,omitempty"`
	Status3xx      int64          `json:"status_3xx,omitempty"`
	Status4xx      int64          `json:"status_4xx,omitempty"`
	Status5xx      int64          `json:"status_5xx,omitempty"`
	Status403      int64          `json:"status_403,omitempty"`
	Status429      int64          `json:"status_429,omitempty"`
	Status503      int64          `json:"status_503,omitempty"`
	CFMitigated    int64          `json:"cf_mitigated,omitempty"`
	CloudflareHits int64          `json:"cloudflare_hits,omitempty"`
	Timeouts       int64          `json:"timeouts,omitempty"`
	WAFTriggerSec  float64        `json:"waf_trigger_sec,omitempty"`
	WAFTriggerRPS  float64        `json:"waf_trigger_rps,omitempty"`
	WAFTriggerCode int            `json:"waf_trigger_code,omitempty"`
	WAFRetryAfter  string         `json:"waf_retry_after,omitempty"`
	Latency        LatencySummary `json:"latency"`
}

// TestMetrics tracks live counters and latency samples for an active or completed run.
type TestMetrics struct {
	mu             sync.Mutex
	Target         string
	Method         string
	StartTime      time.Time
	EndTime        time.Time
	PacketsSent    int64
	BytesSent      int64
	Errors         int64
	Status2xx      int64
	Status3xx      int64
	Status4xx      int64
	Status5xx      int64
	Status403      int64
	Status429      int64
	Status503      int64
	CFMitigated    int64
	CloudflareHits int64
	Timeouts       int64
	wafTriggerSec  float64
	wafTriggerRPS  float64
	wafTriggerCode int
	wafRetryAfter  string
	latenciesMs    []float64
	totalSeen      int64
}

var (
	liveMetrics = &TestMetrics{}
	lastReport  *MetricsSnapshot
	reportMu    sync.Mutex
	slaBreached int32
)

func isSLABreached() bool {
	return atomic.LoadInt32(&slaBreached) == 1
}

// resetLiveMetrics initializes counters for a new test run.
func resetLiveMetrics(target, method string) {
	liveMetrics.mu.Lock()
	liveMetrics.Target = target
	liveMetrics.Method = method
	liveMetrics.StartTime = time.Now()
	liveMetrics.EndTime = time.Time{}
	liveMetrics.latenciesMs = nil
	liveMetrics.totalSeen = 0
	liveMetrics.wafTriggerSec = 0
	liveMetrics.wafTriggerRPS = 0
	liveMetrics.wafTriggerCode = 0
	liveMetrics.wafRetryAfter = ""
	liveMetrics.mu.Unlock()

	atomic.StoreInt32(&slaBreached, 0)
	atomic.StoreInt64(&liveMetrics.PacketsSent, 0)
	atomic.StoreInt64(&liveMetrics.BytesSent, 0)
	atomic.StoreInt64(&liveMetrics.Errors, 0)
	atomic.StoreInt64(&liveMetrics.Status2xx, 0)
	atomic.StoreInt64(&liveMetrics.Status3xx, 0)
	atomic.StoreInt64(&liveMetrics.Status4xx, 0)
	atomic.StoreInt64(&liveMetrics.Status5xx, 0)
	atomic.StoreInt64(&liveMetrics.Status403, 0)
	atomic.StoreInt64(&liveMetrics.Status429, 0)
	atomic.StoreInt64(&liveMetrics.Status503, 0)
	atomic.StoreInt64(&liveMetrics.CFMitigated, 0)
	atomic.StoreInt64(&liveMetrics.CloudflareHits, 0)
	atomic.StoreInt64(&liveMetrics.Timeouts, 0)

	statsMutex.Lock()
	attackStats = AttackStats{StartTime: time.Now()}
	statsMutex.Unlock()
}

// recordLatency adds a latency observation in milliseconds (bounded reservoir).
func recordLatency(d time.Duration) {
	ms := float64(d.Microseconds()) / 1000.0
	liveMetrics.mu.Lock()
	defer liveMetrics.mu.Unlock()
	liveMetrics.totalSeen++
	if len(liveMetrics.latenciesMs) < maxLatencySamples {
		liveMetrics.latenciesMs = append(liveMetrics.latenciesMs, ms)
	} else {
		idx := int(liveMetrics.totalSeen % maxLatencySamples)
		liveMetrics.latenciesMs[idx] = ms
	}
}

// recordHTTPStatus increments status bucket counters.
func recordHTTPStatus(code int) {
	switch {
	case code >= 200 && code < 300:
		atomic.AddInt64(&liveMetrics.Status2xx, 1)
	case code >= 300 && code < 400:
		atomic.AddInt64(&liveMetrics.Status3xx, 1)
	case code >= 400 && code < 500:
		atomic.AddInt64(&liveMetrics.Status4xx, 1)
	case code >= 500:
		atomic.AddInt64(&liveMetrics.Status5xx, 1)
	}
	switch code {
	case 403:
		atomic.AddInt64(&liveMetrics.Status403, 1)
	case 429:
		atomic.AddInt64(&liveMetrics.Status429, 1)
	case 503:
		atomic.AddInt64(&liveMetrics.Status503, 1)
	}
}

// recordHTTPResponse records status code and WAF/Cloudflare/rate-limit response headers + breaking point.
func recordHTTPResponse(resp *http.Response) {
	if resp == nil {
		return
	}
	recordHTTPStatus(resp.StatusCode)
	if resp.Header.Get("Cf-Ray") != "" || strings.EqualFold(resp.Header.Get("Server"), "cloudflare") {
		atomic.AddInt64(&liveMetrics.CloudflareHits, 1)
	}
	cfMitigated := resp.Header.Get("Cf-Mitigated") != ""
	if cfMitigated {
		atomic.AddInt64(&liveMetrics.CFMitigated, 1)
	}
	if resp.StatusCode == 429 || resp.StatusCode == 403 || cfMitigated {
		liveMetrics.mu.Lock()
		if liveMetrics.wafTriggerCode == 0 {
			dur := time.Since(liveMetrics.StartTime).Seconds()
			if dur < 0.01 {
				dur = 0.01
			}
			sent := atomic.LoadInt64(&liveMetrics.PacketsSent)
			liveMetrics.wafTriggerSec = dur
			liveMetrics.wafTriggerRPS = float64(sent) / dur
			liveMetrics.wafTriggerCode = resp.StatusCode
			liveMetrics.wafRetryAfter = resp.Header.Get("Retry-After")
		}
		liveMetrics.mu.Unlock()
	}
}

// computeLatencySummary calculates min/avg/p50/p95/p99/max from a slice of latencies.
func computeLatencySummary(samples []float64) LatencySummary {
	if len(samples) == 0 {
		return LatencySummary{}
	}
	cp := make([]float64, len(samples))
	copy(cp, samples)
	sort.Float64s(cp)

	var sum float64
	for _, v := range cp {
		sum += v
	}

	percentile := func(p float64) float64 {
		if len(cp) == 1 {
			return cp[0]
		}
		idx := int(math.Ceil(p*float64(len(cp)))) - 1
		if idx < 0 {
			idx = 0
		}
		if idx >= len(cp) {
			idx = len(cp) - 1
		}
		return cp[idx]
	}

	return LatencySummary{
		Count: len(cp),
		MinMs: cp[0],
		AvgMs: sum / float64(len(cp)),
		P50Ms: percentile(0.50),
		P95Ms: percentile(0.95),
		P99Ms: percentile(0.99),
		MaxMs: cp[len(cp)-1],
	}
}

// snapshotLiveMetrics captures a point-in-time snapshot of liveMetrics.
func snapshotLiveMetrics() MetricsSnapshot {
	liveMetrics.mu.Lock()
	target := liveMetrics.Target
	method := liveMetrics.Method
	start := liveMetrics.StartTime
	end := liveMetrics.EndTime
	if end.IsZero() {
		end = time.Now()
	}
	latSummary := computeLatencySummary(liveMetrics.latenciesMs)
	wafSec := liveMetrics.wafTriggerSec
	wafRPS := liveMetrics.wafTriggerRPS
	wafCode := liveMetrics.wafTriggerCode
	wafRetry := liveMetrics.wafRetryAfter
	liveMetrics.mu.Unlock()

	pkts := atomic.LoadInt64(&liveMetrics.PacketsSent)
	bytes := atomic.LoadInt64(&liveMetrics.BytesSent)
	errs := atomic.LoadInt64(&liveMetrics.Errors)
	elapsed := end.Sub(start).Seconds()
	if elapsed <= 0 {
		elapsed = 0.001
	}

	return MetricsSnapshot{
		Target:      target,
		Method:      method,
		StartTime:   start,
		EndTime:     end,
		DurationSec: elapsed,
		PacketsSent: pkts,
		BytesSent:   bytes,
		Errors:      errs,
		RPS:         float64(pkts) / elapsed,
		Mbps:        (float64(bytes) * 8) / elapsed / 1_000_000,
		Status2xx:      atomic.LoadInt64(&liveMetrics.Status2xx),
		Status3xx:      atomic.LoadInt64(&liveMetrics.Status3xx),
		Status4xx:      atomic.LoadInt64(&liveMetrics.Status4xx),
		Status5xx:      atomic.LoadInt64(&liveMetrics.Status5xx),
		Status403:      atomic.LoadInt64(&liveMetrics.Status403),
		Status429:      atomic.LoadInt64(&liveMetrics.Status429),
		Status503:      atomic.LoadInt64(&liveMetrics.Status503),
		CFMitigated:    atomic.LoadInt64(&liveMetrics.CFMitigated),
		CloudflareHits: atomic.LoadInt64(&liveMetrics.CloudflareHits),
		Timeouts:       atomic.LoadInt64(&liveMetrics.Timeouts),
		WAFTriggerSec:  wafSec,
		WAFTriggerRPS:  wafRPS,
		WAFTriggerCode: wafCode,
		WAFRetryAfter:  wafRetry,
		Latency:     latSummary,
	}
}

// finishLiveMetrics marks the end time and saves the snapshot as lastReport.
func finishLiveMetrics() MetricsSnapshot {
	liveMetrics.mu.Lock()
	liveMetrics.EndTime = time.Now()
	liveMetrics.mu.Unlock()

	snap := snapshotLiveMetrics()
	reportMu.Lock()
	lastReport = &snap
	reportMu.Unlock()
	return snap
}

// printMetricsSummary displays a formatted metrics summary.
func printMetricsSummary(snap MetricsSnapshot) {
	fmt.Println("\n" + "------------------------------------------------------------")
	printColor(colorCyan, fmt.Sprintf("📊 Test Summary [%s -> %s]\n", snap.Method, snap.Target))
	fmt.Printf("Duration: %.2fs | Sent: %d | Errors: %d (Timeouts: %d)\n",
		snap.DurationSec, snap.PacketsSent, snap.Errors, snap.Timeouts)
	fmt.Printf("Throughput: %.2f req/pkt/s | %.2f Mbps (%.2f MB)\n",
		snap.RPS, snap.Mbps, float64(snap.BytesSent)/1024/1024)
	if nicMbps := getPrimaryNICSpeedMbps(); nicMbps > 0 {
		pct := (snap.Mbps / float64(nicMbps)) * 100.0
		fmt.Printf("NIC Utilization: %.2f%% of %d Mbps link\n", pct, nicMbps)
	}
	if exhausted := atomic.LoadInt64(&socketExhaustionCount); exhausted > 0 {
		warning(fmt.Sprintf("Socket/FD exhaustion errors observed: %d (consider lowering -threads or raising ulimit -n)", exhausted))
	}
	if snap.Status2xx+snap.Status3xx+snap.Status4xx+snap.Status5xx > 0 {
		fmt.Printf("HTTP Statuses: 2xx=%d  3xx=%d  4xx=%d  5xx=%d\n",
			snap.Status2xx, snap.Status3xx, snap.Status4xx, snap.Status5xx)
		fmt.Printf("WAF/RateLimit Signals: 403=%d  429=%d  503=%d  CF-Mitigated=%d  Cloudflare=%d\n",
			snap.Status403, snap.Status429, snap.Status503, snap.CFMitigated, snap.CloudflareHits)
		if snap.Status403+snap.Status429+snap.CFMitigated > 0 {
			success("WAF / Rate-Limit / Challenge protection TRIGGERED during test.")
			if snap.WAFTriggerCode > 0 {
				retryPart := ""
				if snap.WAFRetryAfter != "" {
					retryPart = fmt.Sprintf(" | Retry-After: %s", snap.WAFRetryAfter)
				}
				fmt.Printf("  First WAF/RateLimit Trigger: HTTP %d at %.2fs (~%.1f RPS)%s\n",
					snap.WAFTriggerCode, snap.WAFTriggerSec, snap.WAFTriggerRPS, retryPart)
			}
		} else {
			warning("No 403/429/CF-Mitigated responses observed (requests passed through).")
		}
		if snap.CloudflareHits == 0 {
			warning("No Cloudflare headers (Cf-Ray / Server: cloudflare) detected — traffic may be hitting origin directly.")
		}
	}
	if snap.Latency.Count > 0 {
		fmt.Printf("Latency (ms): min=%.2f  avg=%.2f  p50=%.2f  p95=%.2f  p99=%.2f  max=%.2f\n",
			snap.Latency.MinMs, snap.Latency.AvgMs, snap.Latency.P50Ms,
			snap.Latency.P95Ms, snap.Latency.P99Ms, snap.Latency.MaxMs)
	}
	fmt.Println("------------------------------------------------------------")
}

// RateLimiter enforces optional RPS/PPS limits, gradual ramp-up, step-load, and burst/spike cycles.
type RateLimiter struct {
	mu               sync.Mutex
	maxRPS           int
	rampSeconds      int
	stepRPS          int
	stepIntervalSec  int
	burstEnabled     bool
	burstWindowSec   int
	burstCooldownSec int
	startTime        time.Time
	lastGrant        time.Time
}

// NewRateLimiter creates a RateLimiter. maxRPS <= 0 means unlimited (unless burstEnabled or stepRPS is set).
func NewRateLimiter(maxRPS, rampSeconds int) *RateLimiter {
	now := time.Now()
	bw := config.BurstWindowSec
	if bw <= 0 {
		bw = 5
	}
	bc := config.BurstCooldownSec
	if bc <= 0 {
		bc = 10
	}
	si := config.StepIntervalSec
	if config.StepRPS > 0 && si <= 0 {
		si = 10
	}
	return &RateLimiter{
		maxRPS:           maxRPS,
		rampSeconds:      rampSeconds,
		stepRPS:          config.StepRPS,
		stepIntervalSec:  si,
		burstEnabled:     config.BurstEnabled,
		burstWindowSec:   bw,
		burstCooldownSec: bc,
		startTime:        now,
		lastGrant:        now,
	}
}

// currentTargetRPS computes the effective rate at the current point in ramp-up, step-load, and burst cycle.
func (rl *RateLimiter) currentTargetRPS() float64 {
	rate := float64(rl.maxRPS)
	if rl.stepRPS > 0 && rl.stepIntervalSec > 0 {
		steps := int(time.Since(rl.startTime).Seconds()) / rl.stepIntervalSec
		base := rl.maxRPS
		if base <= 0 {
			base = rl.stepRPS
		}
		rate = float64(base + steps*rl.stepRPS)
	} else if rl.maxRPS > 0 && rl.rampSeconds > 0 {
		elapsed := time.Since(rl.startTime).Seconds()
		if elapsed < float64(rl.rampSeconds) {
			factor := 0.10 + 0.90*(elapsed/float64(rl.rampSeconds))
			rate = float64(rl.maxRPS) * factor
			if rate < 1 {
				rate = 1
			}
		}
	}

	if rl.burstEnabled {
		cycle := rl.burstWindowSec + rl.burstCooldownSec
		if cycle > 0 {
			pos := int(time.Since(rl.startTime).Seconds()) % cycle
			if pos >= rl.burstWindowSec {
				if rate <= 0 {
					return 20 // Cooldown throttle when maxRPS was unlimited
				}
				cooled := rate * 0.20
				if cooled < 1 {
					cooled = 1
				}
				return cooled
			}
		}
	}

	if rl.maxRPS <= 0 && rl.stepRPS <= 0 {
		return 0
	}
	return rate
}

// Wait blocks until the next token is available or ctx is cancelled.
func (rl *RateLimiter) Wait(ctx context.Context) bool {
	if lastEx := atomic.LoadInt64(&lastSocketExhaustionUnix); lastEx > 0 && time.Now().Unix()-lastEx < 3 {
		select {
		case <-ctx.Done():
			return false
		case <-time.After(50 * time.Millisecond):
		}
	}
	if rl == nil {
		return ctx.Err() == nil
	}

	rl.mu.Lock()
	rate := rl.currentTargetRPS()
	if rate <= 0 {
		rl.mu.Unlock()
		return ctx.Err() == nil
	}
	interval := time.Duration(float64(time.Second) / rate)
	next := rl.lastGrant.Add(interval)
	now := time.Now()
	if next.Before(now) {
		next = now
	}
	rl.lastGrant = next
	waitDur := next.Sub(now)
	rl.mu.Unlock()

	if waitDur <= 0 {
		return ctx.Err() == nil
	}

	timer := time.NewTimer(waitDur)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

// startTestContext creates a cancellable context that stops on duration or Ctrl+C,
// and optionally runs the 1-second live dashboard.
var activeTestRunning int32

func isTestActive() bool {
	return atomic.LoadInt32(&activeTestRunning) == 1
}

func startTestContext(target, method string, durationSec int) (context.Context, context.CancelFunc) {
	if durationSec <= 0 {
		durationSec = 1
	}
	if getWorkerCount() > 1 {
		_, _, _ = raiseProcessFDLimit(65535)
	}
	resetLiveMetrics(target, method)
	setStopped(false)
	atomic.StoreInt32(&activeTestRunning, 1)

	baseCtx, cancel := context.WithTimeout(context.Background(), time.Duration(durationSec)*time.Second)

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)

	doneCh := make(chan struct{})
	go func() {
		defer signal.Stop(sigCh)
		defer atomic.StoreInt32(&activeTestRunning, 0)
		select {
		case <-sigCh:
			warning("\n[!] Ctrl+C received — stopping test gracefully...")
			setStopped(true)
			cancel()
		case <-baseCtx.Done():
		case <-doneCh:
		}
	}()

	// Live dashboard (1s \r) or periodic CLI progress (5s newline)
	if config.AutoRefresh {
		go func() {
			ticker := time.NewTicker(1 * time.Second)
			defer ticker.Stop()
			for {
				select {
				case <-baseCtx.Done():
					return
				case <-doneCh:
					return
				case <-ticker.C:
					snap := snapshotLiveMetrics()
					var ms runtime.MemStats
					runtime.ReadMemStats(&ms)
					heapMB := float64(ms.HeapAlloc) / (1024 * 1024)
					sockWarn := atomic.LoadInt64(&socketExhaustionCount)
					if sockWarn > 0 {
						fmt.Printf("\r%s[LIVE]%s %.0fs | Sent: %d | Rate: %.1f/s | Err: %d | p95: %.1fms | G:%d Heap:%.1fMB SockWarn:%d   ",
							colorCyan, colorReset, snap.DurationSec, snap.PacketsSent, snap.RPS, snap.Errors, snap.Latency.P95Ms,
							runtime.NumGoroutine(), heapMB, sockWarn)
					} else {
						fmt.Printf("\r%s[LIVE]%s %.0fs | Sent: %d | Rate: %.1f/s | Err: %d | p95: %.1fms | G:%d Heap:%.1fMB   ",
							colorCyan, colorReset, snap.DurationSec, snap.PacketsSent, snap.RPS, snap.Errors, snap.Latency.P95Ms,
							runtime.NumGoroutine(), heapMB)
					}
				}
			}
		}()
	} else {
		go func() {
			ticker := time.NewTicker(5 * time.Second)
			defer ticker.Stop()
			for {
				select {
				case <-baseCtx.Done():
					return
				case <-doneCh:
					return
				case <-ticker.C:
					snap := snapshotLiveMetrics()
					fmt.Printf("%s[%.0fs]%s Sent: %d | RPS: %.1f | 2xx: %d | 429: %d | 5xx: %d | Err: %d | P95: %.1fms\n",
						colorCyan, snap.DurationSec, colorReset,
						snap.PacketsSent, snap.RPS, snap.Status2xx, snap.Status429, snap.Status5xx, snap.Errors, snap.Latency.P95Ms)
				}
			}
		}()
	}

	// SLA threshold monitor (auto-stop when error rate or P95 latency exceeds configured limit)
	if config.MaxErrorRate > 0 || config.MaxP95Ms > 0 {
		go func() {
			ticker := time.NewTicker(1 * time.Second)
			defer ticker.Stop()
			for {
				select {
				case <-baseCtx.Done():
					return
				case <-doneCh:
					return
				case <-ticker.C:
					snap := snapshotLiveMetrics()
					if snap.DurationSec < 3 || snap.PacketsSent < 20 {
						continue
					}
					if config.MaxErrorRate > 0 {
						bad := snap.Errors + snap.Status5xx
						errPct := (float64(bad) / float64(snap.PacketsSent)) * 100.0
						if errPct >= config.MaxErrorRate {
							warning(fmt.Sprintf("\n[!] SLA breached: error+5xx rate %.1f%% >= %.1f%% — stopping test early", errPct, config.MaxErrorRate))
							addResult(fmt.Sprintf("SLA auto-stop: error+5xx rate %.1f%% >= %.1f%%", errPct, config.MaxErrorRate))
							atomic.StoreInt32(&slaBreached, 1)
							setStopped(true)
							cancel()
							return
						}
					}
					if config.MaxP95Ms > 0 && snap.Latency.Count > 0 && snap.Latency.P95Ms >= config.MaxP95Ms {
						warning(fmt.Sprintf("\n[!] SLA breached: P95 latency %.1fms >= %.1fms — stopping test early", snap.Latency.P95Ms, config.MaxP95Ms))
						addResult(fmt.Sprintf("SLA auto-stop: P95 latency %.1fms >= %.1fms", snap.Latency.P95Ms, config.MaxP95Ms))
						atomic.StoreInt32(&slaBreached, 1)
						setStopped(true)
						cancel()
						return
					}
				}
			}
		}()
	}

	wrappedCancel := func() {
		close(doneCh)
		cancel()
		if config.AutoRefresh {
			fmt.Println()
		}
	}

	return baseCtx, wrappedCancel
}
