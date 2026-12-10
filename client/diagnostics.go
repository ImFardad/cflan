package main

import (
	"bytes"
	"fmt"
	"runtime"
	"sort"
	"time"
)

const maxFullLogs = 300

type endpointStat struct {
	connects  int
	fails     int
	drops     int
	totalLife time.Duration
	lastErr   string
}

func (s *AppState) initTelemetry(handoverSec int, tlsMode string, ports []int) {
	now := time.Now()
	s.mu.Lock()
	s.startedAt = now
	s.lastStateChange = now
	s.isOnline = true
	s.handoverSec = handoverSec
	s.tlsMode = tlsMode
	s.portPool = append([]int(nil), ports...)
	s.portStats = make(map[int]*endpointStat)
	s.ipStats = make(map[string]*endpointStat)
	s.mu.Unlock()
}

func (s *AppState) setOnlineState(online bool) {
	now := time.Now()
	s.mu.Lock()
	if !s.lastStateChange.IsZero() {
		elapsed := now.Sub(s.lastStateChange)
		if s.isOnline {
			s.totalOnline += elapsed
		} else {
			s.totalOffline += elapsed
		}
	}
	s.isOnline = online
	s.lastStateChange = now
	s.mu.Unlock()
}

func (s *AppState) recordDialResult(port int, ip string, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.portStats == nil {
		s.portStats = make(map[int]*endpointStat)
	}
	if s.ipStats == nil {
		s.ipStats = make(map[string]*endpointStat)
	}
	ps := s.portStats[port]
	if ps == nil {
		ps = &endpointStat{}
		s.portStats[port] = ps
	}
	var is *endpointStat
	if ip != "" {
		is = s.ipStats[ip]
		if is == nil {
			is = &endpointStat{}
			s.ipStats[ip] = is
		}
	}

	if err == nil {
		ps.connects++
		if is != nil {
			is.connects++
		}
	} else {
		ps.fails++
		ps.lastErr = err.Error()
		if is != nil {
			is.fails++
			is.lastErr = err.Error()
		}
	}
}

func (s *AppState) recordLaneDrop(port int, ip string, life time.Duration, reason string, intentional bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.portStats == nil {
		s.portStats = make(map[int]*endpointStat)
	}
	if s.ipStats == nil {
		s.ipStats = make(map[string]*endpointStat)
	}
	ps := s.portStats[port]
	if ps == nil {
		ps = &endpointStat{}
		s.portStats[port] = ps
	}
	ps.totalLife += life
	if !intentional {
		ps.drops++
		if reason != "" {
			ps.lastErr = reason
		}
	}
	if ip != "" {
		is := s.ipStats[ip]
		if is == nil {
			is = &endpointStat{}
			s.ipStats[ip] = is
		}
		is.totalLife += life
		if !intentional {
			is.drops++
			if reason != "" {
				is.lastErr = reason
			}
		}
	}
}

func (s *AppState) buildDiagnosticReport() string {
	snaps, bestRTT, online := s.snapshotLanes()
	now := time.Now()

	s.mu.RLock()
	startedAt := s.startedAt
	totalOnline := s.totalOnline
	totalOffline := s.totalOffline
	if !s.lastStateChange.IsZero() {
		delta := now.Sub(s.lastStateChange)
		if s.isOnline {
			totalOnline += delta
		} else {
			totalOffline += delta
		}
	}
	totalSession := totalOnline + totalOffline
	if !startedAt.IsZero() && totalSession == 0 {
		totalSession = now.Sub(startedAt)
	}
	availPct := 0.0
	if totalSession > 0 {
		availPct = float64(totalOnline) * 100.0 / float64(totalSession)
	}

	workerURL := s.workerURL
	colo := s.colo
	selfName := s.selfName
	selfIP := s.selfIP
	targetLanes := s.targetLanes
	handoverSec := s.handoverSec
	tlsMode := s.tlsMode
	portPool := append([]int(nil), s.portPool...)
	connAt := s.connectedAt
	peers := append([]PeerMeta(nil), s.peers...)
	peerRTT := make(map[string]int64, len(s.peerRTT))
	for k, v := range s.peerRTT {
		peerRTT[k] = v
	}

	portKeys := make([]int, 0, len(s.portStats))
	portCopy := make(map[int]endpointStat, len(s.portStats))
	for k, v := range s.portStats {
		portKeys = append(portKeys, k)
		portCopy[k] = *v
	}
	sort.Ints(portKeys)

	ipKeys := make([]string, 0, len(s.ipStats))
	ipCopy := make(map[string]endpointStat, len(s.ipStats))
	for k, v := range s.ipStats {
		ipKeys = append(ipKeys, k)
		ipCopy[k] = *v
	}
	sort.Strings(ipKeys)

	allLogs := append([]string(nil), s.allLogs...)
	s.mu.RUnlock()

	var b bytes.Buffer
	b.WriteString("=== cflan Diagnostic Report ===\n")
	b.WriteString(fmt.Sprintf("GeneratedAt   : %s\n", now.Format("2006-01-02 15:04:05 -0700")))
	b.WriteString(fmt.Sprintf("Version       : v%s (%s/%s)\n", appVersion, runtime.GOOS, runtime.GOARCH))
	b.WriteString(fmt.Sprintf("WorkerURL     : %s (Edge: %s)\n", workerURL, colo))
	b.WriteString(fmt.Sprintf("Device        : %s | VirtualIP: %s | Adapter: %s\n", selfName, selfIP, tunName))
	b.WriteString(fmt.Sprintf("Config        : targetLanes=%d | handoverSec=%d | tls=%s | ports=%v\n", targetLanes, handoverSec, tlsMode, portPool))
	b.WriteString(fmt.Sprintf("OnlineNow     : %v | BestWorkerRTT: %d ms\n", online, bestRTT))
	if !connAt.IsZero() && online {
		b.WriteString(fmt.Sprintf("CurrentStreak : %s\n", formatDuration(now.Sub(connAt))))
	}
	b.WriteString(fmt.Sprintf("SessionTotal  : %s | Online: %s | Offline: %s | Availability: %.1f%%\n",
		formatDuration(totalSession), formatDuration(totalOnline), formatDuration(totalOffline), availPct))
	b.WriteString(fmt.Sprintf("Counters      : HandoversOK=%d | HandoversFail=%d | LaneDrops=%d | FullBlackouts=%d\n",
		s.handovers.Load(), s.handoverFails.Load(), s.laneDrops.Load(), s.reconnects.Load()))
	b.WriteString(fmt.Sprintf("Traffic       : TX=%s (%d pkts, dropped=%d) | RX=%s (%d pkts)\n",
		formatBytes(s.txBytes.Load()), s.txPackets.Load(), s.droppedTx.Load(),
		formatBytes(s.rxBytes.Load()), s.rxPackets.Load()))

	b.WriteString("\n--- Active Lanes ---\n")
	if len(snaps) == 0 {
		b.WriteString("(none)\n")
	} else {
		for _, sn := range snaps {
			b.WriteString(fmt.Sprintf("port=%-5d ip=%-16s rtt=%-4dms healthy=%-5v age=%ds\n",
				sn.port, sn.remoteIP, sn.rttMs, sn.healthy, sn.ageSec))
		}
	}

	b.WriteString("\n--- Per-Port Reliability ---\n")
	for _, p := range portKeys {
		st := portCopy[p]
		avgLife := time.Duration(0)
		totalClosed := st.connects
		if totalClosed > 0 {
			avgLife = st.totalLife / time.Duration(totalClosed)
		}
		b.WriteString(fmt.Sprintf(":%-5d ok=%-3d fail=%-3d drops=%-3d avgLife=%-7s lastErr=%s\n",
			p, st.connects, st.fails, st.drops, avgLife.Round(time.Second), st.lastErr))
	}

	b.WriteString("\n--- Per-IP Reliability ---\n")
	for _, ip := range ipKeys {
		st := ipCopy[ip]
		avgLife := time.Duration(0)
		if st.connects > 0 {
			avgLife = st.totalLife / time.Duration(st.connects)
		}
		b.WriteString(fmt.Sprintf("%-16s ok=%-3d fail=%-3d drops=%-3d avgLife=%-7s lastErr=%s\n",
			ip, st.connects, st.fails, st.drops, avgLife.Round(time.Second), st.lastErr))
	}

	b.WriteString("\n--- Peers ---\n")
	for _, p := range peers {
		if p.IP == selfIP {
			b.WriteString(fmt.Sprintf("%s (%s) [local]\n", p.Name, p.IP))
		} else {
			b.WriteString(fmt.Sprintf("%s (%s) rtt=%d ms\n", p.Name, p.IP, peerRTT[p.IP]))
		}
	}

	b.WriteString(fmt.Sprintf("\n--- Event Log (%d entries) ---\n", len(allLogs)))
	for _, l := range allLogs {
		b.WriteString(l + "\n")
	}
	return b.String()
}
