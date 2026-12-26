package main

import (
	"crypto/rand"
	"crypto/tls"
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

// tlsHandshakeLoadTest stresses TLS/SSL termination capacity by performing rapid concurrent TLS handshakes.
func tlsHandshakeLoadTest(target string, port int, duration int) {
	if ok, reason := isTargetAllowed(target); !ok {
		errorMsg(fmt.Sprintf("Scope Guard blocked %s: %s", target, reason))
		return
	}
	host := extractHost(target)
	if host == "" {
		errorMsg("Invalid target for TLS handshake test")
		return
	}
	if port <= 0 || port == 80 {
		port = 443
	}
	dialHost := host
	if strings.TrimSpace(config.ConnectIP) != "" {
		dialHost = strings.TrimSpace(config.ConnectIP)
	}
	addr := net.JoinHostPort(dialHost, strconv.Itoa(port))

	ctx, cancel := startTestContext(addr, "tls-handshake", duration)
	defer cancel()
	rl := NewRateLimiter(config.RateLimitRPS, config.RampUpSeconds)

	workerCount := getWorkerCount()
	if workerCount <= 0 {
		workerCount = 10
	}

	info(fmt.Sprintf("🔐 TLS Handshake Load Test started -> %s (SNI: %s, threads: %d, duration: %ds)",
		addr, host, workerCount, duration))
	addResult(fmt.Sprintf("TLS Handshake Load Test started: %s (SNI=%s)", addr, host))

	var wg sync.WaitGroup
	dialer := &net.Dialer{Timeout: 4 * time.Second}
	tlsCfg := &tls.Config{
		InsecureSkipVerify: true,
		ServerName:         host,
		NextProtos:         []string{"h2", "http/1.1"},
	}

	for i := 0; i < workerCount; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ctx.Err() == nil && !isStopped() {
				if !rl.Wait(ctx) {
					break
				}
				t0 := time.Now()
				conn, err := tls.DialWithDialer(dialer, "tcp", addr, tlsCfg)
				recordLatency(time.Since(t0))
				if err == nil {
					_ = conn.Close()
					atomic.AddInt64(&liveMetrics.Status2xx, 1)
				} else if ctx.Err() == nil {
					checkSocketExhaustionErr(err)
					atomic.AddInt64(&attackStats.Errors, 1)
					atomic.AddInt64(&liveMetrics.Errors, 1)
					if nerr, ok := err.(net.Error); ok && nerr.Timeout() {
						atomic.AddInt64(&liveMetrics.Timeouts, 1)
					}
				}
				updateStats(1, 256)
			}
		}()
	}

	wg.Wait()
	snap := finishLiveMetrics()
	success(fmt.Sprintf("TLS Handshake Load Test finished! Total handshakes: %d", snap.PacketsSent))
	printMetricsSummary(snap)
	addResult(fmt.Sprintf("TLS Handshake Load Test finished: %d handshakes", snap.PacketsSent))
}

// slowHTTPLoadTest opens concurrent connections and holds them with slow partial headers to test connection limits & timeouts.
func slowHTTPLoadTest(urlStr string, duration int) {
	if ok, reason := isTargetAllowed(urlStr); !ok {
		errorMsg(fmt.Sprintf("Scope Guard blocked %s: %s", urlStr, reason))
		return
	}
	u, err := url.Parse(urlStr)
	if err != nil || u.Hostname() == "" {
		errorMsg("Invalid URL for slow-http test")
		return
	}
	host := u.Hostname()
	port := u.Port()
	useTLS := strings.EqualFold(u.Scheme, "https")
	if port == "" {
		if useTLS {
			port = "443"
		} else {
			port = "80"
		}
	}
	dialHost := host
	if strings.TrimSpace(config.ConnectIP) != "" {
		dialHost = strings.TrimSpace(config.ConnectIP)
	}
	addr := net.JoinHostPort(dialHost, port)

	ctx, cancel := startTestContext(urlStr, "slow-http", duration)
	defer cancel()

	workerCount := getWorkerCount()
	if workerCount <= 0 {
		workerCount = 50
	}

	info(fmt.Sprintf("🐢 Slow-HTTP / Connection-Hold Test started -> %s (connections: %d, duration: %ds)",
		addr, workerCount, duration))
	addResult(fmt.Sprintf("Slow-HTTP Test started: %s (workers=%d)", addr, workerCount))

	reqPath := u.RequestURI()
	if reqPath == "" {
		reqPath = "/"
	}

	var wg sync.WaitGroup
	for i := 0; i < workerCount; i++ {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			dialer := &net.Dialer{Timeout: 5 * time.Second}
			for ctx.Err() == nil && !isStopped() {
				t0 := time.Now()
				var conn net.Conn
				var derr error
				if useTLS {
					conn, derr = tls.DialWithDialer(dialer, "tcp", addr, &tls.Config{
						InsecureSkipVerify: true,
						ServerName:         host,
					})
				} else {
					conn, derr = dialer.DialContext(ctx, "tcp", addr)
				}
				recordLatency(time.Since(t0))
				if derr != nil {
					if ctx.Err() == nil {
						checkSocketExhaustionErr(err)
						atomic.AddInt64(&attackStats.Errors, 1)
						atomic.AddInt64(&liveMetrics.Errors, 1)
					}
					time.Sleep(300 * time.Millisecond)
					continue
				}

				// Send initial partial HTTP request without final \r\n
				initHdr := fmt.Sprintf("GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: Mozilla/5.0\r\n", reqPath, host)
				if _, werr := conn.Write([]byte(initHdr)); werr != nil {
					_ = conn.Close()
					atomic.AddInt64(&liveMetrics.Errors, 1)
					continue
				}
				atomic.AddInt64(&liveMetrics.Status2xx, 1)
				updateStats(1, int64(len(initHdr)))

				// Drip keep-alive headers every 2 seconds until server closes or test ends
				ticker := time.NewTicker(2 * time.Second)
				hdrNum := 0
			holdLoop:
				for {
					select {
					case <-ctx.Done():
						break holdLoop
					case <-ticker.C:
						hdrNum++
						line := fmt.Sprintf("X-Slow-%d: %d\r\n", workerID, hdrNum)
						_ = conn.SetWriteDeadline(time.Now().Add(3 * time.Second))
						if _, werr := conn.Write([]byte(line)); werr != nil {
							break holdLoop
						}
						updateStats(1, int64(len(line)))
					}
				}
				ticker.Stop()
				_ = conn.Close()
			}
		}(i)
	}

	wg.Wait()
	snap := finishLiveMetrics()
	success(fmt.Sprintf("Slow-HTTP Test finished! Total keep-alive writes: %d", snap.PacketsSent))
	printMetricsSummary(snap)
	addResult(fmt.Sprintf("Slow-HTTP Test finished: %d writes", snap.PacketsSent))
}

// buildQUICInitialPacket constructs a minimal RFC 9000 QUIC v1 Initial packet padded to 1200 bytes.
func buildQUICInitialPacket() []byte {
	pkt := make([]byte, 1200)
	pkt[0] = 0xC0 | 0x03                         // Long header, Initial (0), 4-byte PN
	binary.BigEndian.PutUint32(pkt[1:5], 1)      // Version: QUIC v1 (0x00000001)
	pkt[5] = 8                                   // DCID len
	_, _ = rand.Read(pkt[6:14])                  // Random DCID
	pkt[14] = 8                                  // SCID len
	_, _ = rand.Read(pkt[15:23])                 // Random SCID
	pkt[23] = 0                                  // Token length = 0
	pkt[24] = 0x44                               // 2-byte varint length (~1174 bytes)
	pkt[25] = 0x96
	_, _ = rand.Read(pkt[26:64])                 // Randomised encrypted-like payload prefix
	return pkt
}

// quicInitialLoadTest sends RFC 9000 QUIC v1 Initial UDP packets to test HTTP/3 (UDP/443) endpoints.
func quicInitialLoadTest(target string, port int, duration int) {
	if ok, reason := isTargetAllowed(target); !ok {
		errorMsg(fmt.Sprintf("Scope Guard blocked %s: %s", target, reason))
		return
	}
	ip, err := resolveTargetToIP(target)
	if err != nil {
		errorMsg(err.Error())
		return
	}
	if strings.TrimSpace(config.ConnectIP) != "" {
		ip = strings.TrimSpace(config.ConnectIP)
	}
	if port <= 0 || port == 80 {
		port = 443
	}
	addr := net.JoinHostPort(ip, strconv.Itoa(port))

	ctx, cancel := startTestContext(addr, "http3-quic", duration)
	defer cancel()
	rl := NewRateLimiter(config.RateLimitRPS, config.RampUpSeconds)

	workerCount := getWorkerCount()
	if workerCount <= 0 {
		workerCount = 10
	}

	info(fmt.Sprintf("🚀 HTTP/3 (QUIC Initial) Load Test started -> %s (threads: %d, duration: %ds)",
		addr, workerCount, duration))
	addResult(fmt.Sprintf("HTTP/3 QUIC Load Test started: %s", addr))

	var wg sync.WaitGroup
	for i := 0; i < workerCount; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			conn, derr := net.Dial("udp", addr)
			if derr != nil {
				checkSocketExhaustionErr(derr)
				atomic.AddInt64(&liveMetrics.Errors, 1)
				return
			}
			defer conn.Close()

			for ctx.Err() == nil && !isStopped() {
				if !rl.Wait(ctx) {
					break
				}
				pkt := buildQUICInitialPacket()
				t0 := time.Now()
				_, werr := conn.Write(pkt)
				recordLatency(time.Since(t0))
				if werr != nil {
					if ctx.Err() == nil {
						checkSocketExhaustionErr(err)
						atomic.AddInt64(&attackStats.Errors, 1)
						atomic.AddInt64(&liveMetrics.Errors, 1)
					}
				} else {
					atomic.AddInt64(&liveMetrics.Status2xx, 1)
				}
				updateStats(1, int64(len(pkt)))
			}
		}()
	}

	wg.Wait()
	snap := finishLiveMetrics()
	success(fmt.Sprintf("HTTP/3 QUIC Load Test finished! Total packets: %d", snap.PacketsSent))
	printMetricsSummary(snap)
	addResult(fmt.Sprintf("HTTP/3 QUIC Load Test finished: %d packets", snap.PacketsSent))
}

// grpcLoadTest sends concurrent HTTP/2 POST requests with application/grpc framing to test gRPC endpoints.
func grpcLoadTest(urlStr string, duration int) {
	if ok, reason := isTargetAllowed(urlStr); !ok {
		errorMsg(fmt.Sprintf("Scope Guard blocked %s: %s", urlStr, reason))
		return
	}

	ctx, cancel := startTestContext(urlStr, "grpc-http2", duration)
	defer cancel()
	rl := NewRateLimiter(config.RateLimitRPS, config.RampUpSeconds)

	client := &http.Client{
		Timeout:   6 * time.Second,
		Transport: buildHTTPTransport(nil, strings.TrimSpace(config.ConnectIP), 4),
	}
	useProxyPool := isProxyEnabled()

	workerCount := getWorkerCount()
	if workerCount <= 0 {
		workerCount = 10
	}

	info(fmt.Sprintf("📡 gRPC (HTTP/2) Load Test started -> %s (threads: %d, duration: %ds)",
		urlStr, workerCount, duration))
	addResult(fmt.Sprintf("gRPC Load Test started: %s", urlStr))

	var wg sync.WaitGroup
	var seq int64
	for i := 0; i < workerCount; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ctx.Err() == nil && !isStopped() {
				if !rl.Wait(ctx) {
					break
				}
				n := int(atomic.AddInt64(&seq, 1))
				targetURL := expandRequestTemplate(buildHTTPTargetURL(urlStr, config.TargetPaths, false, n), n)

				// 5-byte gRPC length-prefixed frame (compressed=0, len=len(payload))
				rawPayload := []byte(config.RequestBody)
				if len(rawPayload) == 0 {
					rawPayload = []byte(fmt.Sprintf("\x08%c", byte(n%127+1)))
				}
				frame := make([]byte, 5+len(rawPayload))
				frame[0] = 0
				binary.BigEndian.PutUint32(frame[1:5], uint32(len(rawPayload)))
				copy(frame[5:], rawPayload)

				req, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, strings.NewReader(string(frame)))
				if err != nil {
					atomic.AddInt64(&liveMetrics.Errors, 1)
					continue
				}
				req.Header.Set("Content-Type", "application/grpc")
				req.Header.Set("TE", "trailers")
				for k, v := range config.CustomHeaders {
					if strings.EqualFold(k, "Host") {
						req.Host = v
					} else {
						req.Header.Set(k, v)
					}
				}

				reqClient := client
				var usedProxy *Proxy
				if useProxyPool {
					reqClient, usedProxy = getHTTPClientWithProxy()
				}

				t0 := time.Now()
				resp, err := reqClient.Do(req)
				recordLatency(time.Since(t0))
				if err == nil {
					recordProxyResult(usedProxy, true)
					recordHTTPResponse(resp)
					_, _ = io.Copy(io.Discard, resp.Body)
					_ = resp.Body.Close()
				} else if ctx.Err() == nil {
					checkSocketExhaustionErr(err)
					recordProxyResult(usedProxy, false)
					atomic.AddInt64(&attackStats.Errors, 1)
					atomic.AddInt64(&liveMetrics.Errors, 1)
				}
				updateStats(1, int64(len(frame)))
			}
		}()
	}

	wg.Wait()
	snap := finishLiveMetrics()
	success(fmt.Sprintf("gRPC Load Test finished! Total requests: %d", snap.PacketsSent))
	printMetricsSummary(snap)
	addResult(fmt.Sprintf("gRPC Load Test finished: %d requests", snap.PacketsSent))
}

func icmpChecksum(data []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(data); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(data[i : i+2]))
	}
	if len(data)%2 == 1 {
		sum += uint32(data[len(data)-1]) << 8
	}
	for (sum >> 16) > 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

// icmpLoadTest sends raw ICMP Echo Request packets (requires root/CAP_NET_RAW) to test firewall ICMP rate-limiting.
func icmpLoadTest(target string, duration int, packetSize int) {
	if ok, reason := isTargetAllowed(target); !ok {
		errorMsg(fmt.Sprintf("Scope Guard blocked %s: %s", target, reason))
		return
	}
	ip, err := resolveTargetToIP(target)
	if err != nil {
		errorMsg(err.Error())
		return
	}
	if packetSize < 8 {
		packetSize = 64
	}

	conn, err := net.Dial("ip4:icmp", ip)
	if err != nil {
		errorMsg(fmt.Sprintf("ICMP raw socket failed (run with sudo/CAP_NET_RAW): %v", err))
		return
	}
	defer conn.Close()

	ctx, cancel := startTestContext(ip, "icmp-echo", duration)
	defer cancel()
	rl := NewRateLimiter(config.RateLimitRPS, config.RampUpSeconds)

	workerCount := config.ThreadCount
	if workerCount <= 0 {
		workerCount = 4
	}

	info(fmt.Sprintf("📶 ICMP Echo Load Test started -> %s (size: %dB, threads: %d, duration: %ds)",
		ip, packetSize, workerCount, duration))
	addResult(fmt.Sprintf("ICMP Load Test started: %s", ip))

	var wg sync.WaitGroup
	var seq uint32
	for i := 0; i < workerCount; i++ {
		wg.Add(1)
		go func(id uint16) {
			defer wg.Done()
			pkt := make([]byte, packetSize)
			for ctx.Err() == nil && !isStopped() {
				if !rl.Wait(ctx) {
					break
				}
				s := uint16(atomic.AddUint32(&seq, 1))
				pkt[0] = 8 // Echo Request
				pkt[1] = 0
				pkt[2] = 0
				pkt[3] = 0
				binary.BigEndian.PutUint16(pkt[4:6], id)
				binary.BigEndian.PutUint16(pkt[6:8], s)
				binary.BigEndian.PutUint16(pkt[2:4], icmpChecksum(pkt))

				t0 := time.Now()
				_, werr := conn.Write(pkt)
				recordLatency(time.Since(t0))
				if werr != nil {
					if ctx.Err() == nil {
						checkSocketExhaustionErr(err)
						atomic.AddInt64(&attackStats.Errors, 1)
						atomic.AddInt64(&liveMetrics.Errors, 1)
					}
				} else {
					atomic.AddInt64(&liveMetrics.Status2xx, 1)
				}
				updateStats(1, int64(len(pkt)))
			}
		}(uint16(1000 + i))
	}

	wg.Wait()
	snap := finishLiveMetrics()
	success(fmt.Sprintf("ICMP Load Test finished! Total packets: %d", snap.PacketsSent))
	printMetricsSummary(snap)
	addResult(fmt.Sprintf("ICMP Load Test finished: %d packets", snap.PacketsSent))
}

// graphqlLoadTest sends concurrent GraphQL JSON POST queries (supporting -body/-body-file templates) to test GraphQL resolvers.
func graphqlLoadTest(urlStr string, duration int) {
	origMethod := config.HTTPMethod
	origBody := config.RequestBody
	defer func() {
		config.HTTPMethod = origMethod
		config.RequestBody = origBody
	}()

	config.HTTPMethod = http.MethodPost
	if strings.TrimSpace(config.RequestBody) == "" {
		config.RequestBody = `{"query":"query LoadTest { __typename }","variables":{"seq":{{seq}},"rand":"{{rand}}"}}`
	}
	httpFlood(urlStr, duration)
}

// slowReadLoadTest sends full HTTP/HTTPS requests and reads responses very slowly with tiny buffers.
func slowReadLoadTest(urlStr string, duration int) {
	if ok, reason := isTargetAllowed(urlStr); !ok {
		errorMsg(fmt.Sprintf("Scope Guard blocked %s: %s", urlStr, reason))
		return
	}
	u, err := url.Parse(urlStr)
	if err != nil || u.Hostname() == "" {
		errorMsg("Invalid URL for slow-read test")
		return
	}
	host := u.Hostname()
	port := u.Port()
	useTLS := strings.EqualFold(u.Scheme, "https")
	if port == "" {
		if useTLS {
			port = "443"
		} else {
			port = "80"
		}
	}
	dialHost := host
	if strings.TrimSpace(config.ConnectIP) != "" {
		dialHost = strings.TrimSpace(config.ConnectIP)
	}
	addr := net.JoinHostPort(dialHost, port)

	ctx, cancel := startTestContext(urlStr, "slow-read", duration)
	defer cancel()

	workerCount := getWorkerCount()
	if workerCount <= 0 {
		workerCount = 50
	}

	info(fmt.Sprintf("🐌 Slow-Read Test started -> %s (connections: %d, duration: %ds)", addr, workerCount, duration))
	addResult(fmt.Sprintf("Slow-Read Test started: %s", addr))

	reqPath := u.RequestURI()
	if reqPath == "" {
		reqPath = "/"
	}
	rawReq := fmt.Sprintf("GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: Mozilla/5.0\r\nConnection: keep-alive\r\n\r\n", reqPath, host)

	var wg sync.WaitGroup
	for i := 0; i < workerCount; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			dialer := &net.Dialer{Timeout: 5 * time.Second}
			buf := make([]byte, 16)
			for ctx.Err() == nil && !isStopped() {
				t0 := time.Now()
				rawConn, derr := dialer.DialContext(ctx, "tcp", addr)
				if derr != nil {
					checkSocketExhaustionErr(derr)
					recordLatency(time.Since(t0))
					atomic.AddInt64(&liveMetrics.Errors, 1)
					time.Sleep(300 * time.Millisecond)
					continue
				}
				if tcpConn, ok := rawConn.(*net.TCPConn); ok {
					_ = tcpConn.SetReadBuffer(64)
				}
				var conn net.Conn = rawConn
				if useTLS {
					tlsConn := tls.Client(rawConn, &tls.Config{InsecureSkipVerify: true, ServerName: host})
					if herr := tlsConn.HandshakeContext(ctx); herr != nil {
						_ = rawConn.Close()
						atomic.AddInt64(&liveMetrics.Errors, 1)
						continue
					}
					conn = tlsConn
				}
				recordLatency(time.Since(t0))

				if _, werr := conn.Write([]byte(rawReq)); werr != nil {
					_ = conn.Close()
					atomic.AddInt64(&liveMetrics.Errors, 1)
					continue
				}
				atomic.AddInt64(&liveMetrics.Status2xx, 1)
				updateStats(1, int64(len(rawReq)))

				for ctx.Err() == nil && !isStopped() {
					_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
					n, rerr := conn.Read(buf)
					if n > 0 {
						updateStats(1, int64(n))
					}
					if rerr != nil {
						break
					}
					select {
					case <-ctx.Done():
					case <-time.After(1 * time.Second):
					}
				}
				_ = conn.Close()
			}
		}()
	}
	wg.Wait()
	snap := finishLiveMetrics()
	success(fmt.Sprintf("Slow-Read Test finished! Total reads/writes: %d", snap.PacketsSent))
	printMetricsSummary(snap)
	addResult(fmt.Sprintf("Slow-Read Test finished: %d ops", snap.PacketsSent))
}

// httpRangeLoadTest sends concurrent HTTP GET requests with rotating Range: bytes=... headers.
func httpRangeLoadTest(urlStr string, duration int) {
	if ok, reason := isTargetAllowed(urlStr); !ok {
		errorMsg(fmt.Sprintf("Scope Guard blocked %s: %s", urlStr, reason))
		return
	}

	ctx, cancel := startTestContext(urlStr, "http-range", duration)
	defer cancel()
	rl := NewRateLimiter(config.RateLimitRPS, config.RampUpSeconds)

	directClient := &http.Client{
		Timeout:   6 * time.Second,
		Transport: buildHTTPTransport(nil, strings.TrimSpace(config.ConnectIP), 0),
	}
	useProxyPool := isProxyEnabled()

	workerCount := getWorkerCount()
	if workerCount <= 0 {
		workerCount = 10
	}

	info(fmt.Sprintf("📦 HTTP Byte-Range Load Test started -> %s (threads: %d, duration: %ds)", urlStr, workerCount, duration))
	addResult(fmt.Sprintf("HTTP Byte-Range Test started: %s", urlStr))

	var wg sync.WaitGroup
	var seq int64
	for i := 0; i < workerCount; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ctx.Err() == nil && !isStopped() {
				if !rl.Wait(ctx) {
					break
				}
				n := int(atomic.AddInt64(&seq, 1))
				targetURL := expandRequestTemplate(buildHTTPTargetURL(urlStr, config.TargetPaths, config.CacheBust, n), n)
				req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
				if err != nil {
					atomic.AddInt64(&liveMetrics.Errors, 1)
					continue
				}
				startByte := (n % 50) * 1024
				req.Header.Set("Range", fmt.Sprintf("bytes=%d-%d", startByte, startByte+4095))
				applyHTTPProfile(req, config.HTTPProfile, config.CustomUserAgent, n)
				for k, v := range config.CustomHeaders {
					if strings.EqualFold(k, "Host") {
						req.Host = v
					} else {
						req.Header.Set(k, v)
					}
				}

				reqClient := directClient
				var usedProxy *Proxy
				if useProxyPool {
					reqClient, usedProxy = getHTTPClientWithProxy()
				}

				t0 := time.Now()
				resp, err := reqClient.Do(req)
				recordLatency(time.Since(t0))
				if err == nil {
					recordProxyResult(usedProxy, true)
					recordHTTPResponse(resp)
					_, _ = io.Copy(io.Discard, resp.Body)
					_ = resp.Body.Close()
				} else if ctx.Err() == nil {
					checkSocketExhaustionErr(err)
					recordProxyResult(usedProxy, false)
					atomic.AddInt64(&attackStats.Errors, 1)
					atomic.AddInt64(&liveMetrics.Errors, 1)
				}
				updateStats(1, 512)
			}
		}()
	}
	wg.Wait()
	snap := finishLiveMetrics()
	success(fmt.Sprintf("HTTP Byte-Range Test finished! Total requests: %d", snap.PacketsSent))
	printMetricsSummary(snap)
	addResult(fmt.Sprintf("HTTP Byte-Range Test finished: %d requests", snap.PacketsSent))
}

// sseLoadTest holds concurrent Accept: text/event-stream connections to test Server-Sent Events concurrency.
func sseLoadTest(urlStr string, duration int) {
	if ok, reason := isTargetAllowed(urlStr); !ok {
		errorMsg(fmt.Sprintf("Scope Guard blocked %s: %s", urlStr, reason))
		return
	}

	ctx, cancel := startTestContext(urlStr, "sse-stream", duration)
	defer cancel()

	client := &http.Client{
		Timeout:   0,
		Transport: buildHTTPTransport(nil, strings.TrimSpace(config.ConnectIP), 0),
	}

	workerCount := config.ThreadCount
	if workerCount <= 0 {
		workerCount = 25
	}

	info(fmt.Sprintf("📡 SSE (EventSource) Load Test started -> %s (streams: %d, duration: %ds)", urlStr, workerCount, duration))
	addResult(fmt.Sprintf("SSE Load Test started: %s", urlStr))

	var wg sync.WaitGroup
	var seq int64
	for i := 0; i < workerCount; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			buf := make([]byte, 1024)
			for ctx.Err() == nil && !isStopped() {
				n := int(atomic.AddInt64(&seq, 1))
				targetURL := expandRequestTemplate(buildHTTPTargetURL(urlStr, config.TargetPaths, false, n), n)
				req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
				if err != nil {
					atomic.AddInt64(&liveMetrics.Errors, 1)
					return
				}
				req.Header.Set("Accept", "text/event-stream")
				req.Header.Set("Cache-Control", "no-cache")
				applyHTTPProfile(req, config.HTTPProfile, config.CustomUserAgent, n)

				t0 := time.Now()
				resp, err := client.Do(req)
				recordLatency(time.Since(t0))
				if err != nil {
					atomic.AddInt64(&liveMetrics.Errors, 1)
					time.Sleep(300 * time.Millisecond)
					continue
				}
				recordHTTPResponse(resp)
				updateStats(1, 256)

				for ctx.Err() == nil && !isStopped() {
					rn, rerr := resp.Body.Read(buf)
					if rn > 0 {
						updateStats(1, int64(rn))
					}
					if rerr != nil {
						break
					}
				}
				_ = resp.Body.Close()
			}
		}()
	}
	wg.Wait()
	snap := finishLiveMetrics()
	success(fmt.Sprintf("SSE Load Test finished! Total events/ops: %d", snap.PacketsSent))
	printMetricsSummary(snap)
	addResult(fmt.Sprintf("SSE Load Test finished: %d ops", snap.PacketsSent))
}

// smtpLoadTest tests mail server connection limits & rate-limiting using concurrent EHLO + STARTTLS probes.
func smtpLoadTest(target string, port int, duration int) {
	if ok, reason := isTargetAllowed(target); !ok {
		errorMsg(fmt.Sprintf("Scope Guard blocked %s: %s", target, reason))
		return
	}
	host := extractHost(target)
	if host == "" {
		errorMsg("Invalid target for SMTP test")
		return
	}
	if port <= 0 || port == 80 {
		port = 25
	}
	addr := net.JoinHostPort(host, strconv.Itoa(port))

	ctx, cancel := startTestContext(addr, "smtp-ehlo", duration)
	defer cancel()
	rl := NewRateLimiter(config.RateLimitRPS, config.RampUpSeconds)

	workerCount := getWorkerCount()
	if workerCount <= 0 {
		workerCount = 10
	}

	info(fmt.Sprintf("📧 SMTP Load Test started -> %s (threads: %d, duration: %ds)", addr, workerCount, duration))
	addResult(fmt.Sprintf("SMTP Load Test started: %s", addr))

	var wg sync.WaitGroup
	dialer := &net.Dialer{Timeout: 4 * time.Second}
	for i := 0; i < workerCount; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			buf := make([]byte, 512)
			for ctx.Err() == nil && !isStopped() {
				if !rl.Wait(ctx) {
					break
				}
				t0 := time.Now()
				conn, err := dialer.DialContext(ctx, "tcp", addr)
				if err != nil {
					checkSocketExhaustionErr(err)
					recordLatency(time.Since(t0))
					atomic.AddInt64(&liveMetrics.Errors, 1)
					continue
				}
				_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
				_, _ = conn.Read(buf)
				_, _ = conn.Write([]byte("EHLO loadtest.local\r\nSTARTTLS\r\nQUIT\r\n"))
				_, _ = conn.Read(buf)
				_ = conn.Close()
				recordLatency(time.Since(t0))
				atomic.AddInt64(&liveMetrics.Status2xx, 1)
				updateStats(1, 128)
			}
		}()
	}
	wg.Wait()
	snap := finishLiveMetrics()
	success(fmt.Sprintf("SMTP Load Test finished! Total sessions: %d", snap.PacketsSent))
	printMetricsSummary(snap)
	addResult(fmt.Sprintf("SMTP Load Test finished: %d sessions", snap.PacketsSent))
}

// sshKexLoadTest initiates concurrent SSH banner exchanges to test MaxStartups & SSH rate-limiting.
func sshKexLoadTest(target string, port int, duration int) {
	if ok, reason := isTargetAllowed(target); !ok {
		errorMsg(fmt.Sprintf("Scope Guard blocked %s: %s", target, reason))
		return
	}
	host := extractHost(target)
	if host == "" {
		errorMsg("Invalid target for SSH test")
		return
	}
	if port <= 0 || port == 80 {
		port = 22
	}
	addr := net.JoinHostPort(host, strconv.Itoa(port))

	ctx, cancel := startTestContext(addr, "ssh-kex", duration)
	defer cancel()
	rl := NewRateLimiter(config.RateLimitRPS, config.RampUpSeconds)

	workerCount := getWorkerCount()
	if workerCount <= 0 {
		workerCount = 10
	}

	info(fmt.Sprintf("🔑 SSH Banner/KEX Load Test started -> %s (threads: %d, duration: %ds)", addr, workerCount, duration))
	addResult(fmt.Sprintf("SSH KEX Load Test started: %s", addr))

	var wg sync.WaitGroup
	dialer := &net.Dialer{Timeout: 4 * time.Second}
	for i := 0; i < workerCount; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			buf := make([]byte, 256)
			for ctx.Err() == nil && !isStopped() {
				if !rl.Wait(ctx) {
					break
				}
				t0 := time.Now()
				conn, err := dialer.DialContext(ctx, "tcp", addr)
				if err != nil {
					recordLatency(time.Since(t0))
					if ctx.Err() == nil {
						atomic.AddInt64(&liveMetrics.Errors, 1)
					}
					continue
				}
				_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
				_, _ = conn.Read(buf)
				_, _ = conn.Write([]byte("SSH-2.0-OpenSSH_8.9\r\n"))
				_ = conn.Close()
				recordLatency(time.Since(t0))
				atomic.AddInt64(&liveMetrics.Status2xx, 1)
				updateStats(1, 64)
			}
		}()
	}
	wg.Wait()
	snap := finishLiveMetrics()
	success(fmt.Sprintf("SSH KEX Load Test finished! Total handshakes: %d", snap.PacketsSent))
	printMetricsSummary(snap)
	addResult(fmt.Sprintf("SSH KEX Load Test finished: %d handshakes", snap.PacketsSent))
}

// mixedLoadTest runs L4 (TCP data) and L7 (HTTP + TLS handshake) load tests concurrently under a shared context/metrics tracker.
func mixedLoadTest(target string, port int, duration int, packetSize int) {
	if ok, reason := isTargetAllowed(target); !ok {
		errorMsg(fmt.Sprintf("Scope Guard blocked %s: %s", target, reason))
		return
	}
	urlStr := target
	if !strings.HasPrefix(urlStr, "http://") && !strings.HasPrefix(urlStr, "https://") {
		urlStr = "https://" + target
	}
	host := extractHost(target)
	ip, err := resolveTargetToIP(target)
	if err != nil {
		errorMsg(err.Error())
		return
	}
	tlsPort := port
	if tlsPort <= 0 || tlsPort == 80 {
		tlsPort = 443
	}
	if packetSize <= 0 {
		packetSize = 1024
	}

	ctx, cancel := startTestContext(target, "mixed-l4-l7", duration)
	defer cancel()
	rl := NewRateLimiter(config.RateLimitRPS, config.RampUpSeconds)

	workersPerVector := getWorkerCount() / 3
	if workersPerVector < 1 {
		workersPerVector = 1
	}

	info(fmt.Sprintf("🌪️ Mixed Multi-Vector (L4 TCP + L7 HTTP + TLS Handshake) Test started -> %s (%d workers/vector, %ds)",
		target, workersPerVector, duration))
	addResult(fmt.Sprintf("Mixed Multi-Vector Test started: %s", target))

	var wg sync.WaitGroup
	var seq int64

	// Vector 1: HTTP/HTTPS
	for i := 0; i < workersPerVector; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ctx.Err() == nil && !isStopped() {
				if !rl.Wait(ctx) {
					break
				}
				n := int(atomic.AddInt64(&seq, 1))
				client, usedProxy := getHTTPClientWithProxy()
				req, rerr := http.NewRequestWithContext(ctx, http.MethodGet, buildHTTPTargetURL(urlStr, config.TargetPaths, config.CacheBust, n), nil)
				if rerr != nil {
					continue
				}
				applyHTTPProfile(req, config.HTTPProfile, config.CustomUserAgent, n)
				t0 := time.Now()
				resp, derr := client.Do(req)
				recordLatency(time.Since(t0))
				if derr == nil {
					recordProxyResult(usedProxy, true)
					recordHTTPResponse(resp)
					_, _ = io.Copy(io.Discard, resp.Body)
					_ = resp.Body.Close()
				} else if ctx.Err() == nil {
					checkSocketExhaustionErr(derr)
					recordProxyResult(usedProxy, false)
					atomic.AddInt64(&liveMetrics.Errors, 1)
				}
				updateStats(1, 512)
			}
		}()
	}

	// Vector 2: TLS Handshake
	tlsAddr := net.JoinHostPort(host, strconv.Itoa(tlsPort))
	if strings.TrimSpace(config.ConnectIP) != "" {
		tlsAddr = net.JoinHostPort(strings.TrimSpace(config.ConnectIP), strconv.Itoa(tlsPort))
	}
	for i := 0; i < workersPerVector; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			dialer := &net.Dialer{Timeout: 4 * time.Second}
			tlsCfg := &tls.Config{InsecureSkipVerify: true, ServerName: host}
			for ctx.Err() == nil && !isStopped() {
				if !rl.Wait(ctx) {
					break
				}
				t0 := time.Now()
				conn, derr := tls.DialWithDialer(dialer, "tcp", tlsAddr, tlsCfg)
				recordLatency(time.Since(t0))
				if derr == nil {
					_ = conn.Close()
					atomic.AddInt64(&liveMetrics.Status2xx, 1)
				} else if ctx.Err() == nil {
					atomic.AddInt64(&liveMetrics.Errors, 1)
				}
				updateStats(1, 256)
			}
		}()
	}

	// Vector 3: L4 TCP Data
	tcpAddr := net.JoinHostPort(ip, strconv.Itoa(port))
	payload := make([]byte, packetSize)
	_, _ = rand.Read(payload)
	for i := 0; i < workersPerVector; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			dialer := &net.Dialer{Timeout: 3 * time.Second}
			for ctx.Err() == nil && !isStopped() {
				if !rl.Wait(ctx) {
					break
				}
				conn, derr := dialer.DialContext(ctx, "tcp", tcpAddr)
				if derr != nil {
					if ctx.Err() == nil {
						atomic.AddInt64(&liveMetrics.Errors, 1)
					}
					continue
				}
				_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
				n, werr := conn.Write(payload)
				_ = conn.Close()
				if werr == nil {
					atomic.AddInt64(&liveMetrics.Status2xx, 1)
					updateStats(1, int64(n))
				} else if ctx.Err() == nil {
					atomic.AddInt64(&liveMetrics.Errors, 1)
				}
			}
		}()
	}

	wg.Wait()
	snap := finishLiveMetrics()
	success(fmt.Sprintf("Mixed Multi-Vector Load Test finished! Total ops: %d", snap.PacketsSent))
	printMetricsSummary(snap)
	addResult(fmt.Sprintf("Mixed Multi-Vector Test finished: %d ops", snap.PacketsSent))
}
