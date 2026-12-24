package main

import (
	"bufio"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// WeightedStep represents a weighted route+method entry for scenario load testing.
type WeightedStep struct {
	Weight int
	Method string
	Path   string
}

// parseWeightedScenario parses specs like "60:GET:/,30:GET:/api/items,10:POST:/login".
func parseWeightedScenario(spec string) ([]WeightedStep, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return nil, nil
	}
	var steps []WeightedStep
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		fields := strings.SplitN(part, ":", 3)
		if len(fields) != 3 {
			return nil, fmt.Errorf("invalid scenario step %q (expected weight:METHOD:/path)", part)
		}
		w, err := strconv.Atoi(strings.TrimSpace(fields[0]))
		if err != nil || w <= 0 {
			return nil, fmt.Errorf("invalid weight in %q", part)
		}
		m := strings.ToUpper(strings.TrimSpace(fields[1]))
		if m != http.MethodGet && m != http.MethodHead && m != http.MethodPost && m != http.MethodPut && m != http.MethodPatch {
			return nil, fmt.Errorf("unsupported method %q in scenario", m)
		}
		p := strings.TrimSpace(fields[2])
		if !strings.HasPrefix(p, "/") {
			p = "/" + p
		}
		steps = append(steps, WeightedStep{Weight: w, Method: m, Path: p})
	}
	if len(steps) == 0 {
		return nil, fmt.Errorf("no valid scenario steps")
	}
	return steps, nil
}

// pickWeightedStep selects a step deterministically based on cumulative weights.
func pickWeightedStep(steps []WeightedStep, seq int) WeightedStep {
	total := 0
	for _, s := range steps {
		total += s.Weight
	}
	if total <= 0 {
		return steps[0]
	}
	pos := seq % total
	if pos < 0 {
		pos = -pos
	}
	acc := 0
	for _, s := range steps {
		acc += s.Weight
		if pos < acc {
			return s
		}
	}
	return steps[len(steps)-1]
}

// expandRequestTemplate substitutes {{rand}}, {{num}}, {{ts}}, {{uuid}}, and {{seq}} placeholders.
func expandRequestTemplate(tmpl string, seq int) string {
	if !strings.Contains(tmpl, "{{") {
		return tmpl
	}
	var b [16]byte
	_, _ = rand.Read(b[:])
	randHex := fmt.Sprintf("%x", b[:4])
	uuid := fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], (b[6:8]), b[8:10], b[10:16])
	num := int(binary.BigEndian.Uint32(b[:4]) % 1000000)
	ts := strconv.FormatInt(time.Now().UnixMilli(), 10)

	r := strings.NewReplacer(
		"{{rand}}", randHex,
		"{{uuid}}", uuid,
		"{{num}}", strconv.Itoa(num),
		"{{ts}}", ts,
		"{{seq}}", strconv.Itoa(seq),
	)
	return r.Replace(tmpl)
}

// buildDNSQuery constructs a standard RFC 1035 UDP DNS query packet.
func buildDNSQuery(domain string, qtype uint16, id uint16) []byte {
	domain = strings.TrimSuffix(strings.TrimSpace(domain), ".")
	buf := make([]byte, 0, 64)
	// Header: ID, Flags (RD=1 -> 0x0100), QDCOUNT=1, ANCOUNT=0, NSCOUNT=0, ARCOUNT=0
	hdr := make([]byte, 12)
	binary.BigEndian.PutUint16(hdr[0:2], id)
	binary.BigEndian.PutUint16(hdr[2:4], 0x0100)
	binary.BigEndian.PutUint16(hdr[4:6], 1)
	buf = append(buf, hdr...)

	for _, label := range strings.Split(domain, ".") {
		if len(label) == 0 || len(label) > 63 {
			continue
		}
		buf = append(buf, byte(len(label)))
		buf = append(buf, label...)
	}
	buf = append(buf, 0) // root terminator

	tail := make([]byte, 4)
	binary.BigEndian.PutUint16(tail[0:2], qtype)
	binary.BigEndian.PutUint16(tail[2:4], 1) // IN class
	buf = append(buf, tail...)
	return buf
}

func parseDNSQType(qtypeStr string) uint16 {
	switch strings.ToUpper(strings.TrimSpace(qtypeStr)) {
	case "AAAA":
		return 28
	case "MX":
		return 15
	case "TXT":
		return 16
	case "NS":
		return 2
	default:
		return 1 // A
	}
}

// dnsQueryLoadTest sends concurrent DNS queries to a target DNS server (e.g. ns1/ns2 or local resolver).
func dnsQueryLoadTest(server string, port int, queryDomain string, qtypeStr string, duration int) {
	if ok, reason := isTargetAllowed(server); !ok {
		errorMsg(fmt.Sprintf("Scope Guard blocked %s: %s", server, reason))
		return
	}
	ip, err := resolveTargetToIP(server)
	if err != nil {
		errorMsg(err.Error())
		return
	}
	if port <= 0 {
		port = 53
	}
	if strings.TrimSpace(queryDomain) == "" {
		queryDomain = "example.com"
	}
	qtype := parseDNSQType(qtypeStr)
	addr := net.JoinHostPort(ip, strconv.Itoa(port))

	ctx, cancel := startTestContext(addr, "dns-"+strings.ToLower(qtypeStr), duration)
	defer cancel()
	rl := NewRateLimiter(config.RateLimitRPS, config.RampUpSeconds)

	info(fmt.Sprintf("📡 DNS Load Test started -> %s (query: %s %s, threads: %d, duration: %ds)",
		addr, queryDomain, strings.ToUpper(qtypeStr), config.ThreadCount, duration))
	addResult(fmt.Sprintf("DNS Load Test started: %s (%s %s)", addr, queryDomain, qtypeStr))

	workerCount := config.ThreadCount
	if workerCount <= 0 {
		workerCount = 1
	}

	var wg sync.WaitGroup
	var seq uint32
	for i := 0; i < workerCount; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			conn, err := net.DialTimeout("udp", addr, 3*time.Second)
			if err != nil {
				atomic.AddInt64(&liveMetrics.Errors, 1)
				return
			}
			defer conn.Close()
			respBuf := make([]byte, 512)

			for ctx.Err() == nil && !isStopped() {
				pauseMutex.Lock()
				if pauseAttack {
					pauseMutex.Unlock()
					time.Sleep(500 * time.Millisecond)
					continue
				}
				pauseMutex.Unlock()

				if !rl.Wait(ctx) {
					break
				}

				id := uint16(atomic.AddUint32(&seq, 1))
				pkt := buildDNSQuery(queryDomain, qtype, id)

				t0 := time.Now()
				_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
				_, werr := conn.Write(pkt)
				if werr == nil {
					_, rerr := conn.Read(respBuf)
					recordLatency(time.Since(t0))
					if rerr != nil {
						atomic.AddInt64(&attackStats.Errors, 1)
						atomic.AddInt64(&liveMetrics.Errors, 1)
						if nerr, ok := rerr.(net.Error); ok && nerr.Timeout() {
							atomic.AddInt64(&liveMetrics.Timeouts, 1)
						}
					}
				} else {
					atomic.AddInt64(&attackStats.Errors, 1)
					atomic.AddInt64(&liveMetrics.Errors, 1)
				}
				updateStats(1, int64(len(pkt)))
			}
		}()
	}

	wg.Wait()
	snap := finishLiveMetrics()
	success(fmt.Sprintf("DNS Load Test finished! Total queries: %d", snap.PacketsSent))
	printMetricsSummary(snap)
	addResult(fmt.Sprintf("DNS Load Test finished: %d queries", snap.PacketsSent))
}

// buildWSMaskedTextFrame encodes a masked RFC 6455 text frame (opcode 0x1).
func buildWSMaskedTextFrame(payload []byte) []byte {
	var mask [4]byte
	_, _ = rand.Read(mask[:])

	frame := make([]byte, 0, 2+4+len(payload))
	frame = append(frame, 0x81) // FIN=1, opcode=1 (text)
	n := len(payload)
	if n < 126 {
		frame = append(frame, 0x80|byte(n))
	} else {
		frame = append(frame, 0x80|126, byte(n>>8), byte(n))
	}
	frame = append(frame, mask[:]...)
	for i, b := range payload {
		frame = append(frame, b^mask[i%4])
	}
	return frame
}

// dialWebSocket performs a lightweight RFC 6455 handshake over TCP or TLS.
func dialWebSocket(wsURL string, timeout time.Duration) (net.Conn, error) {
	u, err := url.Parse(wsURL)
	if err != nil {
		return nil, err
	}
	host := u.Hostname()
	port := u.Port()
	if port == "" {
		if u.Scheme == "wss" {
			port = "443"
		} else {
			port = "80"
		}
	}
	addr := net.JoinHostPort(host, port)
	dialer := &net.Dialer{Timeout: timeout}

	var conn net.Conn
	if u.Scheme == "wss" {
		conn, err = tls.DialWithDialer(dialer, "tcp", addr, &tls.Config{
			InsecureSkipVerify: true,
			ServerName:         host,
		})
	} else {
		conn, err = dialer.Dial("tcp", addr)
	}
	if err != nil {
		return nil, err
	}

	var keyBytes [16]byte
	_, _ = rand.Read(keyBytes[:])
	secKey := base64.StdEncoding.EncodeToString(keyBytes[:])

	path := u.RequestURI()
	if path == "" {
		path = "/"
	}
	req := fmt.Sprintf("GET %s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n",
		path, u.Host, secKey)
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write([]byte(req)); err != nil {
		conn.Close()
		return nil, err
	}

	reader := bufio.NewReader(conn)
	statusLine, err := reader.ReadString('\n')
	if err != nil || !strings.Contains(statusLine, "101") {
		conn.Close()
		return nil, fmt.Errorf("websocket upgrade failed: %q (%v)", strings.TrimSpace(statusLine), err)
	}
	for {
		line, err := reader.ReadString('\n')
		if err != nil || strings.TrimSpace(line) == "" {
			break
		}
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

// webSocketLoadTest opens concurrent WebSocket connections and sends masked message frames.
func webSocketLoadTest(wsURL string, duration int) {
	if ok, reason := isTargetAllowed(wsURL); !ok {
		errorMsg(fmt.Sprintf("Scope Guard blocked %s: %s", wsURL, reason))
		return
	}

	ctx, cancel := startTestContext(wsURL, "websocket", duration)
	defer cancel()
	rl := NewRateLimiter(config.RateLimitRPS, config.RampUpSeconds)

	info(fmt.Sprintf("🔌 WebSocket Load Test started -> %s (threads: %d, duration: %ds)",
		wsURL, config.ThreadCount, duration))
	addResult(fmt.Sprintf("WebSocket Load Test started: %s", wsURL))

	workerCount := config.ThreadCount
	if workerCount <= 0 {
		workerCount = 1
	}

	var wg sync.WaitGroup
	var seq int64
	for i := 0; i < workerCount; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			conn, err := dialWebSocket(wsURL, 5*time.Second)
			if err != nil {
				atomic.AddInt64(&attackStats.Errors, 1)
				atomic.AddInt64(&liveMetrics.Errors, 1)
				return
			}
			defer conn.Close()

			for ctx.Err() == nil && !isStopped() {
				pauseMutex.Lock()
				if pauseAttack {
					pauseMutex.Unlock()
					time.Sleep(500 * time.Millisecond)
					continue
				}
				pauseMutex.Unlock()

				if !rl.Wait(ctx) {
					break
				}

				n := atomic.AddInt64(&seq, 1)
				msg := []byte(fmt.Sprintf(`{"ping":true,"seq":%d}`, n))
				frame := buildWSMaskedTextFrame(msg)

				t0 := time.Now()
				_ = conn.SetWriteDeadline(time.Now().Add(3 * time.Second))
				_, werr := conn.Write(frame)
				recordLatency(time.Since(t0))
				if werr != nil {
					atomic.AddInt64(&attackStats.Errors, 1)
					atomic.AddInt64(&liveMetrics.Errors, 1)
					break
				}
				updateStats(1, int64(len(frame)))
			}
		}()
	}

	wg.Wait()
	snap := finishLiveMetrics()
	success(fmt.Sprintf("WebSocket Load Test finished! Total frames: %d", snap.PacketsSent))
	printMetricsSummary(snap)
	addResult(fmt.Sprintf("WebSocket Load Test finished: %d frames", snap.PacketsSent))
}

// http2StreamLoadTest tests HTTP/2 multiplexing with few TCP connections and high concurrent streams.
func http2StreamLoadTest(urlStr string, duration int) {
	if ok, reason := isTargetAllowed(urlStr); !ok {
		errorMsg(fmt.Sprintf("Scope Guard blocked %s: %s", urlStr, reason))
		return
	}

	ctx, cancel := startTestContext(urlStr, "http2-multiplex", duration)
	defer cancel()
	rl := NewRateLimiter(config.RateLimitRPS, config.RampUpSeconds)

	// Constrain MaxConnsPerHost to force HTTP/2 stream multiplexing over a small pool
	directH2Client := &http.Client{
		Timeout:   6 * time.Second,
		Transport: buildHTTPTransport(nil, strings.TrimSpace(config.ConnectIP), 4),
	}
	useProxyPool := hasActiveProxies()

	httpMethod := strings.ToUpper(strings.TrimSpace(config.HTTPMethod))
	if httpMethod != http.MethodGet && httpMethod != http.MethodHead && httpMethod != http.MethodPost && httpMethod != http.MethodPut && httpMethod != http.MethodPatch {
		httpMethod = http.MethodGet
	}

	info(fmt.Sprintf("⚡ HTTP/2 Multiplexed Stream Test started -> %s (method: %s, streams/workers: %d, proxies: %d, duration: %ds)",
		urlStr, httpMethod, config.ThreadCount, len(proxyList), duration))
	addResult(fmt.Sprintf("HTTP/2 Stream Test started: %s", urlStr))

	workerCount := config.ThreadCount
	if workerCount <= 0 {
		workerCount = 1
	}

	var wg sync.WaitGroup
	var seq int64
	var h2Count int64
	for i := 0; i < workerCount; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ctx.Err() == nil && !isStopped() {
				pauseMutex.Lock()
				if pauseAttack {
					pauseMutex.Unlock()
					time.Sleep(500 * time.Millisecond)
					continue
				}
				pauseMutex.Unlock()

				if !rl.Wait(ctx) {
					break
				}

				n := int(atomic.AddInt64(&seq, 1))
				targetURL := expandRequestTemplate(buildHTTPTargetURL(urlStr, config.TargetPaths, config.CacheBust, n), n)
				var bodyReader io.Reader
				if httpMethod == http.MethodPost || httpMethod == http.MethodPut || httpMethod == http.MethodPatch {
					payload := config.RequestBody
					if payload == "" {
						payload = fmt.Sprintf(`{"test":true,"seq":%d}`, n)
					} else {
						payload = expandRequestTemplate(payload, n)
					}
					bodyReader = strings.NewReader(payload)
				}
				req, err := http.NewRequestWithContext(ctx, httpMethod, targetURL, bodyReader)
				if err != nil {
					atomic.AddInt64(&liveMetrics.Errors, 1)
					continue
				}
				if bodyReader != nil {
					req.Header.Set("Content-Type", "application/json")
				}
				applyHTTPProfile(req, config.HTTPProfile, config.CustomUserAgent, n)
				for k, v := range config.CustomHeaders {
					if strings.EqualFold(k, "Host") {
						req.Host = v
					} else {
						req.Header.Set(k, v)
					}
				}

				reqClient := directH2Client
				var usedProxy *Proxy
				if useProxyPool {
					reqClient, usedProxy = getHTTPClientWithProxy()
				}

				t0 := time.Now()
				resp, err := reqClient.Do(req)
				recordLatency(time.Since(t0))

				if err == nil {
					recordProxyResult(usedProxy, true)
					if resp.ProtoMajor == 2 {
						atomic.AddInt64(&h2Count, 1)
					}
					recordHTTPResponse(resp)
					io.Copy(io.Discard, resp.Body)
					resp.Body.Close()
				} else if ctx.Err() == nil {
					recordProxyResult(usedProxy, false)
					atomic.AddInt64(&attackStats.Errors, 1)
					atomic.AddInt64(&liveMetrics.Errors, 1)
					if nerr, ok := err.(net.Error); ok && nerr.Timeout() {
						atomic.AddInt64(&liveMetrics.Timeouts, 1)
					}
				}
				updateStats(1, 512)
			}
		}()
	}

	wg.Wait()
	snap := finishLiveMetrics()
	success(fmt.Sprintf("HTTP/2 Stream Test finished! Total requests: %d (HTTP/2 negotiated: %d)",
		snap.PacketsSent, atomic.LoadInt64(&h2Count)))
	printMetricsSummary(snap)
	addResult(fmt.Sprintf("HTTP/2 Stream Test finished: %d requests (h2=%d)", snap.PacketsSent, h2Count))
}
