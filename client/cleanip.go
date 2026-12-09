package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"sort"
	"sync"
	"time"
)

// Curated Cloudflare Anycast IPs across distinct /20 prefixes
var defaultCloudflareIPs = []string{
	"104.16.132.229",
	"104.16.133.229",
	"104.17.64.10",
	"104.18.12.15",
	"104.21.16.1",
	"172.64.155.1",
	"172.67.180.1",
	"162.159.135.42",
	"162.159.138.6",
}

type ipProbeResult struct {
	ip    string
	rttMs int64
	colo  string
}

func makePinnedDialContext(targetIP, port string) func(ctx context.Context, network, addr string) (net.Conn, error) {
	dialer := &net.Dialer{
		Timeout:   6 * time.Second,
		KeepAlive: 15 * time.Second,
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		if targetIP == "" {
			return dialer.DialContext(ctx, network, addr)
		}
		_, origPort, err := net.SplitHostPort(addr)
		if err != nil || origPort == "" {
			origPort = port
		}
		return dialer.DialContext(ctx, network, net.JoinHostPort(targetIP, origPort))
	}
}

func probeCloudflareIP(host, port, ip string) (ipProbeResult, bool) {
	tr := &http.Transport{
		DialContext: makePinnedDialContext(ip, port),
		TLSClientConfig: &tls.Config{
			ServerName: host,
		},
		DisableKeepAlives: false,
	}
	defer tr.CloseIdleConnections()

	client := &http.Client{
		Transport: tr,
		Timeout:   3 * time.Second,
	}

	url := fmt.Sprintf("https://%s/ping", host)

	// Request 1: TCP + TLS handshake
	resp1, err := client.Get(url)
	if err != nil {
		return ipProbeResult{}, false
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp1.Body, 2048))
	_ = resp1.Body.Close()
	if resp1.StatusCode != 200 {
		return ipProbeResult{}, false
	}

	// Request 2: Steady-state RTT over established TLS connection
	start := time.Now()
	resp2, err := client.Get(url)
	if err != nil {
		return ipProbeResult{}, false
	}
	body, err := io.ReadAll(io.LimitReader(resp2.Body, 4096))
	_ = resp2.Body.Close()
	if err != nil || resp2.StatusCode != 200 {
		return ipProbeResult{}, false
	}
	rtt := time.Since(start).Milliseconds()
	if rtt < 1 {
		rtt = 1
	}

	var info WorkerInfo
	_ = json.Unmarshal(body, &info)
	if !info.OK {
		return ipProbeResult{}, false
	}

	return ipProbeResult{
		ip:    ip,
		rttMs: rtt,
		colo:  info.Colo,
	}, true
}

func scanCleanCloudflareIPs(host, port string) []ipProbeResult {
	candidates := make([]string, 0, len(defaultCloudflareIPs)+2)
	seen := make(map[string]bool)

	if addrs, err := net.LookupHost(host); err == nil {
		for _, a := range addrs {
			if ip := net.ParseIP(a); ip != nil && ip.To4() != nil && !seen[a] {
				seen[a] = true
				candidates = append(candidates, a)
			}
		}
	}
	for _, a := range defaultCloudflareIPs {
		if !seen[a] {
			seen[a] = true
			candidates = append(candidates, a)
		}
	}

	var mu sync.Mutex
	var results []ipProbeResult
	var wg sync.WaitGroup

	for _, ip := range candidates {
		wg.Add(1)
		go func(candidate string) {
			defer wg.Done()
			if res, ok := probeCloudflareIP(host, port, candidate); ok {
				mu.Lock()
				results = append(results, res)
				mu.Unlock()
			}
		}(ip)
	}
	wg.Wait()

	sort.Slice(results, func(i, j int) bool {
		return results[i].rttMs < results[j].rttMs
	})
	return results
}
