package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	_ "embed"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/gorilla/websocket"
	"golang.zx2c4.com/wireguard/tun"
)

//go:embed wintun.dll
var wintunDLL []byte

const (
	appVersion = "1.5.2"

	msgPacket   = 0x01
	msgPeers    = 0x02
	msgPing     = 0x03
	msgPong     = 0x04
	msgPeerPing = 0x06
	msgPeerPong = 0x07

	tunName = "cflan0"
	tunMTU  = 1420

	laneReadDeadline  = 6 * time.Second
	laneWriteDeadline = 5 * time.Second
	lanePingBase      = 1800 * time.Millisecond

	ansiReset  = "\033[0m"
	ansiBold   = "\033[1m"
	ansiDim    = "\033[2m"
	ansiCyan   = "\033[36m"
	ansiGreen  = "\033[32m"
	ansiYellow = "\033[33m"
	ansiRed    = "\033[31m"
	ansiWhite  = "\033[97m"
)

var defaultMultiPorts = []int{443, 8443, 2053, 2083, 2087, 2096}

type PeerMeta struct {
	IP       string `json:"ip"`
	Name     string `json:"name"`
	JoinedAt int64  `json:"joinedAt"`
}

type PeersPayload struct {
	SelfIP string     `json:"selfIp"`
	Peers  []PeerMeta `json:"peers"`
}

type WorkerInfo struct {
	OK   bool   `json:"ok"`
	Colo string `json:"colo"`
}

type wsLane struct {
	id           int
	port         int
	remoteIP     string
	connID       string
	conn         *websocket.Conn
	ctrlCh       chan []byte
	txCh         chan []byte
	done         chan struct{}
	closeOnce    sync.Once
	createdAt    time.Time
	lastPongNano     atomic.Int64
	rttMs            atomic.Int64
	closed           atomic.Bool
	intentionalClose atomic.Bool
}

func newWSLane(id, port int, remoteIP, connID string, conn *websocket.Conn) *wsLane {
	l := &wsLane{
		id:        id,
		port:      port,
		remoteIP:  remoteIP,
		connID:    connID,
		conn:      conn,
		ctrlCh:    make(chan []byte, 32),
		txCh:      make(chan []byte, 256),
		done:      make(chan struct{}),
		createdAt: time.Now(),
	}
	l.lastPongNano.Store(time.Now().UnixNano())
	go l.writerLoop()
	return l
}

func (l *wsLane) writerLoop() {
	for {
		select {
		case <-l.done:
			return
		case msg := <-l.ctrlCh:
			if err := l.writeRaw(msg); err != nil {
				l.close()
				return
			}
			continue
		default:
		}

		select {
		case <-l.done:
			return
		case msg := <-l.ctrlCh:
			if err := l.writeRaw(msg); err != nil {
				l.close()
				return
			}
		case msg := <-l.txCh:
			if err := l.writeRaw(msg); err != nil {
				l.close()
				return
			}
		}
	}
}

func (l *wsLane) writeRaw(data []byte) error {
	_ = l.conn.SetWriteDeadline(time.Now().Add(laneWriteDeadline))
	return l.conn.WriteMessage(websocket.BinaryMessage, data)
}

func (l *wsLane) sendControl(data []byte) bool {
	if l.closed.Load() {
		return false
	}
	select {
	case <-l.done:
		return false
	case l.ctrlCh <- data:
		return true
	default:
		return false
	}
}

func (l *wsLane) sendPacket(data []byte) bool {
	if l.closed.Load() {
		return false
	}
	select {
	case <-l.done:
		return false
	case l.txCh <- data:
		return true
	default:
		return false
	}
}

func (l *wsLane) isHealthy(nowNano int64) bool {
	if l.closed.Load() {
		return false
	}
	return nowNano-l.lastPongNano.Load() <= int64(5*time.Second)
}

func (l *wsLane) close() {
	l.closeOnce.Do(func() {
		l.closed.Store(true)
		close(l.done)
		_ = l.conn.Close()
	})
}

type burstTracker struct {
	mu      sync.Mutex
	active  bool
	replies map[int64]int64
}

type laneSnapshot struct {
	port     int
	remoteIP string
	rttMs    int64
	healthy  bool
	ageSec   int
}

type AppState struct {
	mu              sync.RWMutex
	lanesMu         sync.RWMutex
	renderMu        sync.Mutex
	workerURL       string
	colo            string
	selfIP          string
	selfIP4         [4]byte
	selfName        string
	peers           []PeerMeta
	peerRTT         map[string]int64
	statusText      string
	startedAt       time.Time
	lastStateChange time.Time
	totalOnline     time.Duration
	totalOffline    time.Duration
	isOnline        bool
	connectedAt     time.Time
	handoverSec     int
	tlsMode         string
	portPool        []int
	handovers       atomic.Uint64
	handoverFails   atomic.Uint64
	laneDrops       atomic.Uint64
	reconnects      atomic.Uint64
	logs            []string
	allLogs         []string
	portStats       map[int]*endpointStat
	ipStats         map[string]*endpointStat
	txPackets       atomic.Uint64
	rxPackets       atomic.Uint64
	txBytes         atomic.Uint64
	rxBytes         atomic.Uint64
	droppedTx       atomic.Uint64
	lanes           []*wsLane
	targetLanes     int
	burst           burstTracker
}

func newAppState(workerURL, selfName string, targetLanes int) *AppState {
	return &AppState{
		workerURL:   workerURL,
		selfName:    selfName,
		peerRTT:     make(map[string]int64),
		statusText:  "Connecting...",
		targetLanes: targetLanes,
	}
}

func (s *AppState) setSelfIP(ipStr string) {
	s.mu.Lock()
	s.selfIP = ipStr
	if ip4 := net.ParseIP(ipStr).To4(); ip4 != nil {
		copy(s.selfIP4[:], ip4)
	}
	s.mu.Unlock()
}

func (s *AppState) addLog(line string) {
	ts := time.Now().Format("15:04:05")
	entry := fmt.Sprintf("[%s] %s", ts, line)
	s.mu.Lock()
	s.logs = append(s.logs, entry)
	if len(s.logs) > 5 {
		s.logs = s.logs[len(s.logs)-5:]
	}
	s.allLogs = append(s.allLogs, entry)
	if len(s.allLogs) > maxFullLogs {
		s.allLogs = s.allLogs[len(s.allLogs)-maxFullLogs:]
	}
	s.mu.Unlock()
}

func (s *AppState) addLane(l *wsLane) {
	s.lanesMu.Lock()
	wasZero := len(s.lanes) == 0
	s.lanes = append(s.lanes, l)
	s.lanesMu.Unlock()
	if wasZero {
		s.setOnlineState(true)
	}
}

func (s *AppState) removeLane(l *wsLane) {
	s.lanesMu.Lock()
	filtered := s.lanes[:0]
	for _, cur := range s.lanes {
		if cur != l {
			filtered = append(filtered, cur)
		}
	}
	s.lanes = filtered
	nowZero := len(s.lanes) == 0
	s.lanesMu.Unlock()
	if nowZero {
		s.setOnlineState(false)
	}
}

func (s *AppState) laneCount() int {
	s.lanesMu.RLock()
	n := len(s.lanes)
	s.lanesMu.RUnlock()
	return n
}

func (s *AppState) activePortsSet() map[int]bool {
	s.lanesMu.RLock()
	m := make(map[int]bool, len(s.lanes))
	for _, l := range s.lanes {
		if !l.closed.Load() {
			m[l.port] = true
		}
	}
	s.lanesMu.RUnlock()
	return m
}

func (s *AppState) activeIPsSet() map[string]bool {
	s.lanesMu.RLock()
	m := make(map[string]bool, len(s.lanes))
	for _, l := range s.lanes {
		if !l.closed.Load() && l.remoteIP != "" {
			m[l.remoteIP] = true
		}
	}
	s.lanesMu.RUnlock()
	return m
}

func (s *AppState) oldestLane() *wsLane {
	s.lanesMu.RLock()
	defer s.lanesMu.RUnlock()
	var oldest *wsLane
	for _, l := range s.lanes {
		if l.closed.Load() {
			continue
		}
		if oldest == nil || l.createdAt.Before(oldest.createdAt) {
			oldest = l
		}
	}
	return oldest
}

func (s *AppState) pickBestLane() *wsLane {
	now := time.Now().UnixNano()
	s.lanesMu.RLock()
	defer s.lanesMu.RUnlock()

	var bestFresh *wsLane
	var bestFreshScore int64 = 1<<62 - 1
	var bestHealthy *wsLane
	var bestHealthyRTT int64 = 1<<62 - 1
	var fallbackOpen *wsLane

	for _, l := range s.lanes {
		if l.closed.Load() {
			continue
		}
		if fallbackOpen == nil {
			fallbackOpen = l
		}
		if !l.isHealthy(now) {
			continue
		}
		rtt := l.rttMs.Load()
		base := rtt
		if base <= 0 {
			base = 500
		}
		if bestHealthy == nil || base < bestHealthyRTT {
			bestHealthy = l
			bestHealthyRTT = base
		}

		// Prefer lanes that replied within 3s and are younger than 12s
		pongAge := now - l.lastPongNano.Load()
		if pongAge <= int64(3*time.Second) {
			score := base
			if time.Since(l.createdAt) >= 12*time.Second {
				score += 150
			}
			if len(l.txCh) > 200 {
				score += 200
			}
			if bestFresh == nil || score < bestFreshScore {
				bestFresh = l
				bestFreshScore = score
			}
		}
	}
	if bestFresh != nil {
		return bestFresh
	}
	if bestHealthy != nil {
		return bestHealthy
	}
	return fallbackOpen
}

func (s *AppState) closeAllLanes() {
	s.lanesMu.Lock()
	lanes := make([]*wsLane, len(s.lanes))
	copy(lanes, s.lanes)
	s.lanes = nil
	s.lanesMu.Unlock()
	for _, l := range lanes {
		l.close()
	}
}

func (s *AppState) snapshotLanes() (snaps []laneSnapshot, bestRTT int64, online bool) {
	now := time.Now().UnixNano()
	s.lanesMu.RLock()
	snaps = make([]laneSnapshot, 0, len(s.lanes))
	for _, l := range s.lanes {
		if l.closed.Load() {
			continue
		}
		h := l.isHealthy(now)
		rtt := l.rttMs.Load()
		if h {
			online = true
			if rtt > 0 && (bestRTT == 0 || rtt < bestRTT) {
				bestRTT = rtt
			}
		}
		snaps = append(snaps, laneSnapshot{
			port:     l.port,
			remoteIP: l.remoteIP,
			rttMs:    rtt,
			healthy:  h,
			ageSec:   int(time.Since(l.createdAt).Seconds()),
		})
	}
	s.lanesMu.RUnlock()
	sort.Slice(snaps, func(i, j int) bool {
		return snaps[i].port < snaps[j].port
	})
	return snaps, bestRTT, online
}

func randomHex(nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func isAdmin() bool {
	cmd := exec.Command("net", "session")
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	return cmd.Run() == nil
}

func pauseBeforeExit() {
	fmt.Print("\nPress Enter to exit...")
	_, _ = bufio.NewReader(os.Stdin).ReadString('\n')
}

func ensureWintunDLL() error {
	exePath, err := os.Executable()
	if err != nil {
		return err
	}
	dllPath := filepath.Join(filepath.Dir(exePath), "wintun.dll")
	if _, err := os.Stat(dllPath); err == nil {
		return nil
	}
	return os.WriteFile(dllPath, wintunDLL, 0644)
}

func getOrCreateClientID() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return randomHex(8)
	}
	dir := filepath.Join(home, ".cflan")
	idFile := filepath.Join(dir, "client_id")
	if data, err := os.ReadFile(idFile); err == nil {
		id := strings.TrimSpace(string(data))
		if len(id) >= 8 {
			return id
		}
	}
	id := randomHex(12)
	_ = os.MkdirAll(dir, 0700)
	_ = os.WriteFile(idFile, []byte(id), 0600)
	return id
}

func configureWindowsIP(ifaceName, ip string) error {
	cmd := exec.Command("netsh", "interface", "ip", "set", "address",
		fmt.Sprintf("name=%s", ifaceName), "static", ip, "255.255.255.0")
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("netsh failed: %v (%s)", err, strings.TrimSpace(string(out)))
	}

	metricCmd := exec.Command("netsh", "interface", "ipv4", "set", "interface", ifaceName, "metric=5")
	metricCmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	_ = metricCmd.Run()

	profCmd := exec.Command("powershell", "-NoProfile", "-NonInteractive", "-Command",
		fmt.Sprintf("Set-NetConnectionProfile -InterfaceAlias '%s' -NetworkCategory Private -ErrorAction SilentlyContinue", ifaceName))
	profCmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	_ = profCmd.Run()

	return nil
}

type urlBase struct {
	wsScheme   string
	httpScheme string
	hostname   string
	path       string
	deviceName string
	clientID   string
	prefIP     string
}

func parseTargetBase(raw, deviceName, clientID, preferredIP string) (urlBase, int, error) {
	raw = strings.TrimSpace(raw)
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return urlBase{}, 0, err
	}
	var wsScheme, httpScheme string
	defaultPort := 443
	switch u.Scheme {
	case "https", "wss":
		wsScheme = "wss"
		httpScheme = "https"
		defaultPort = 443
	case "http", "ws":
		wsScheme = "ws"
		httpScheme = "http"
		defaultPort = 80
	default:
		return urlBase{}, 0, fmt.Errorf("unsupported URL scheme: %s", u.Scheme)
	}
	explicitPort := 0
	if p := u.Port(); p != "" {
		parsed, err := strconv.Atoi(p)
		if err != nil || parsed <= 0 || parsed > 65535 {
			return urlBase{}, 0, fmt.Errorf("invalid port: %s", p)
		}
		explicitPort = parsed
	} else {
		explicitPort = 0
		_ = defaultPort
	}
	path := u.Path
	if path == "" || path == "/" {
		path = "/ws"
	}
	return urlBase{
		wsScheme:   wsScheme,
		httpScheme: httpScheme,
		hostname:   u.Hostname(),
		path:       path,
		deviceName: deviceName,
		clientID:   clientID,
		prefIP:     preferredIP,
	}, explicitPort, nil
}

func (b urlBase) wsURLForPort(port int, connID string) string {
	hostPort := b.hostname
	if (b.wsScheme == "wss" && port != 443) || (b.wsScheme == "ws" && port != 80) {
		hostPort = net.JoinHostPort(b.hostname, strconv.Itoa(port))
	}
	q := url.Values{}
	q.Set("name", b.deviceName)
	q.Set("clientId", b.clientID)
	q.Set("connId", connID)
	if b.prefIP != "" {
		q.Set("ip", b.prefIP)
	}
	u := url.URL{
		Scheme:   b.wsScheme,
		Host:     hostPort,
		Path:     b.path,
		RawQuery: q.Encode(),
	}
	return u.String()
}

func (b urlBase) httpBaseForPort(port int) string {
	hostPort := b.hostname
	if (b.httpScheme == "https" && port != 443) || (b.httpScheme == "http" && port != 80) {
		hostPort = net.JoinHostPort(b.hostname, strconv.Itoa(port))
	}
	return fmt.Sprintf("%s://%s", b.httpScheme, hostPort)
}

func parsePortList(raw string, fallback []int) []int {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return fallback
	}
	parts := strings.Split(raw, ",")
	out := make([]int, 0, len(parts))
	seen := make(map[int]bool)
	for _, p := range parts {
		n, err := strconv.Atoi(strings.TrimSpace(p))
		if err == nil && n > 0 && n <= 65535 && !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	if len(out) == 0 {
		return fallback
	}
	return out
}

func fetchWorkerColo(httpBase string) string {
	client := &http.Client{Timeout: 4 * time.Second}
	resp, err := client.Get(httpBase + "/ping")
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		return ""
	}
	var info WorkerInfo
	if err := json.Unmarshal(body, &info); err != nil {
		return ""
	}
	return info.Colo
}

func resetWorkerRoom(httpBase, password string) error {
	req, err := http.NewRequest("POST", httpBase+"/reset", nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+password)
	client := &http.Client{Timeout: 6 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return nil
}

func promptIfEmpty(val, label string) string {
	if strings.TrimSpace(val) != "" {
		return strings.TrimSpace(val)
	}
	reader := bufio.NewReader(os.Stdin)
	for {
		fmt.Printf("%s%s:%s ", ansiCyan, label, ansiReset)
		line, _ := reader.ReadString('\n')
		line = strings.TrimSpace(line)
		if line != "" {
			return line
		}
	}
}

func formatBytes(b uint64) string {
	const unit = 1024
	if b < unit {
		return fmt.Sprintf("%d B", b)
	}
	div, exp := uint64(unit), 0
	for n := b / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %cB", float64(b)/float64(div), "KMGTPE"[exp])
}

func formatDuration(d time.Duration) string {
	d = d.Round(time.Second)
	h := d / time.Hour
	d -= h * time.Hour
	m := d / time.Minute
	d -= m * time.Minute
	s := d / time.Second
	if h > 0 {
		return fmt.Sprintf("%02dh %02dm %02ds", h, m, s)
	}
	return fmt.Sprintf("%02dm %02ds", m, s)
}

func colorPingPadded(ms int64, width int) string {
	if ms <= 0 {
		return ansiDim + padRight("--", width) + ansiReset
	}
	plain := fmt.Sprintf("%d ms", ms)
	color := ansiGreen
	if ms >= 160 {
		color = ansiRed
	} else if ms >= 90 {
		color = ansiYellow
	}
	return color + padRight(plain, width) + ansiReset
}

func padRight(s string, width int) string {
	if len(s) >= width {
		return s[:width]
	}
	return s + strings.Repeat(" ", width-len(s))
}

func shouldForwardIPv4(pkt []byte, selfIP4 [4]byte) bool {
	if len(pkt) < 20 || pkt[0]>>4 != 4 {
		return false
	}
	if pkt[12] != selfIP4[0] || pkt[13] != selfIP4[1] || pkt[14] != selfIP4[2] || pkt[15] != selfIP4[3] {
		return false
	}
	if pkt[9] == 2 {
		return false
	}
	d0, d1, d2, d3 := pkt[16], pkt[17], pkt[18], pkt[19]
	if d0 == 10 && d1 == 66 && d2 == 0 {
		return true
	}
	if d0 == 255 && d1 == 255 && d2 == 255 && d3 == 255 {
		return true
	}
	return false
}

func renderUI(state *AppState) {
	state.renderMu.Lock()
	defer state.renderMu.Unlock()

	snaps, bestRTT, online := state.snapshotLanes()

	state.mu.RLock()
	selfIP := state.selfIP
	selfName := state.selfName
	workerURL := state.workerURL
	colo := state.colo
	statusText := state.statusText
	connAt := state.connectedAt
	targetLanes := state.targetLanes
	peers := make([]PeerMeta, len(state.peers))
	copy(peers, state.peers)
	peerRTT := make(map[string]int64, len(state.peerRTT))
	for k, v := range state.peerRTT {
		peerRTT[k] = v
	}
	logs := make([]string, len(state.logs))
	copy(logs, state.logs)
	state.mu.RUnlock()

	var badge string
	uptime := "--"
	if online {
		badge = ansiGreen + ansiBold + "● ONLINE" + ansiReset
		if !connAt.IsZero() {
			uptime = formatDuration(time.Since(connAt))
		}
	} else {
		badge = ansiYellow + ansiBold + "◌ " + statusText + ansiReset
	}

	coloInfo := ""
	if colo != "" {
		coloInfo = fmt.Sprintf(" %s(Edge: %s)%s", ansiDim, colo, ansiReset)
	}

	var estPeer string
	if bestRTT > 0 {
		estPeer = fmt.Sprintf("  %s(est. P2P: ~%d ms)%s", ansiDim, bestRTT*2, ansiReset)
	}

	laneChips := make([]string, 0, len(snaps))
	healthyCount := 0
	for _, sn := range snaps {
		if sn.healthy {
			healthyCount++
			ms := "--"
			if sn.rttMs > 0 {
				ms = fmt.Sprintf("%dms", sn.rttMs)
			}
			laneChips = append(laneChips, fmt.Sprintf("%s●%s :%d %s(%s)%s", ansiGreen, ansiReset, sn.port, ansiDim, ms, ansiReset))
		} else {
			laneChips = append(laneChips, fmt.Sprintf("%s◌%s :%d", ansiYellow, ansiReset, sn.port))
		}
	}
	lanesLine := ansiDim + "none" + ansiReset
	if len(laneChips) > 0 {
		lanesLine = strings.Join(laneChips, "  │  ")
	}

	var out bytes.Buffer
	out.WriteString("\033[H\033[2J")
	out.WriteString(fmt.Sprintf("%s╭────────────────────────────────────────────────────────────────────╮%s\n", ansiCyan, ansiReset))
	out.WriteString(fmt.Sprintf("  %s⚡ cflan v%s%s  ─  Multi-Port Virtual LAN         [%s]\n",
		ansiBold+ansiWhite, appVersion, ansiReset, badge))
	out.WriteString(fmt.Sprintf("%s├────────────────────────────────────────────────────────────────────┤%s\n", ansiCyan, ansiReset))
	out.WriteString(fmt.Sprintf("  %sWorker      :%s %s%s\n", ansiDim, ansiReset, workerURL, coloInfo))
	out.WriteString(fmt.Sprintf("  %sLanes (%d/%d) :%s %s\n", ansiDim, healthyCount, targetLanes, ansiReset, lanesLine))
	out.WriteString(fmt.Sprintf("  %sDevice      :%s %s  %s│%s  %sAdapter:%s %s (%s/24)\n",
		ansiDim, ansiReset, selfName, ansiDim, ansiReset, ansiDim, ansiReset, tunName, selfIP))
	out.WriteString(fmt.Sprintf("  %sYour LAN IP :%s %s%s%s  %s│%s  %sUptime:%s %s  %s│%s  %sHandovers:%s %d  %s│%s %sDrops:%s %d\n",
		ansiDim, ansiReset, ansiBold+ansiGreen, selfIP, ansiReset,
		ansiDim, ansiReset, ansiDim, ansiReset, uptime,
		ansiDim, ansiReset, ansiDim, ansiReset, state.handovers.Load(),
		ansiDim, ansiReset, ansiDim, ansiReset, state.reconnects.Load()))
	out.WriteString(fmt.Sprintf("  %sBest Ping   :%s %s%s\n", ansiDim, ansiReset, colorPingPadded(bestRTT, 10), estPeer))
	out.WriteString(fmt.Sprintf("  %sTraffic     :%s TX %s (%d pkts)  %s│%s  RX %s (%d pkts)\n",
		ansiDim, ansiReset,
		formatBytes(state.txBytes.Load()), state.txPackets.Load(),
		ansiDim, ansiReset,
		formatBytes(state.rxBytes.Load()), state.rxPackets.Load()))
	out.WriteString(fmt.Sprintf("%s├────────────────────────────────────────────────────────────────────┤%s\n", ansiCyan, ansiReset))
	out.WriteString(fmt.Sprintf("  %s%-3s %-22s %-16s %-13s %s%s\n",
		ansiBold, "#", "DEVICE", "VIRTUAL IP", "PING", "ROLE", ansiReset))
	out.WriteString(fmt.Sprintf("  %s──────────────────────────────────────────────────────────────────%s\n", ansiDim, ansiReset))

	for i, p := range peers {
		idx := fmt.Sprintf("%d", i+1)
		name := padRight(p.Name, 22)
		ip := padRight(p.IP, 16)
		if p.IP == selfIP {
			out.WriteString(fmt.Sprintf("  %s%-3s %s %s %-13s %s%s\n",
				ansiCyan, idx, name, ip, "local", "You", ansiReset))
		} else {
			ms := peerRTT[p.IP]
			pingStr := colorPingPadded(ms, 13)
			out.WriteString(fmt.Sprintf("  %-3s %s %s %s %sPeer%s\n",
				idx, name, ip, pingStr, ansiDim, ansiReset))
		}
	}

	out.WriteString(fmt.Sprintf("%s├────────────────────────────────────────────────────────────────────┤%s\n", ansiCyan, ansiReset))
	out.WriteString(fmt.Sprintf("  %sHotkeys:%s %s[P]%s Ping All  %s[1-9]%s Ping #  %s[C]%s Copy IP  %s[L]%s Copy Logs  %s[R]%s Rotate  %s[Q]%s Quit\n",
		ansiDim, ansiReset,
		ansiBold+ansiCyan, ansiReset,
		ansiBold+ansiCyan, ansiReset,
		ansiBold+ansiCyan, ansiReset,
		ansiBold+ansiCyan, ansiReset,
		ansiBold+ansiCyan, ansiReset,
		ansiBold+ansiRed, ansiReset))

	if len(logs) > 0 {
		out.WriteString(fmt.Sprintf("%s├────────────────────────────────────────────────────────────────────┤%s\n", ansiCyan, ansiReset))
		for _, l := range logs {
			out.WriteString(fmt.Sprintf("  %s%s%s\n", ansiDim, l, ansiReset))
		}
	}
	out.WriteString(fmt.Sprintf("%s╰────────────────────────────────────────────────────────────────────╯%s\n", ansiCyan, ansiReset))

	fmt.Print(out.String())
}

func buildPeerPingFrame(msgType byte, dstIPStr, srcIPStr string, ts int64) ([]byte, bool) {
	dst := net.ParseIP(dstIPStr).To4()
	src := net.ParseIP(srcIPStr).To4()
	if dst == nil || src == nil {
		return nil, false
	}
	frame := make([]byte, 17)
	frame[0] = msgType
	copy(frame[1:5], dst)
	copy(frame[5:9], src)
	binary.BigEndian.PutUint64(frame[9:17], uint64(ts))
	return frame, true
}

func pingAllPeers(state *AppState) {
	lane := state.pickBestLane()
	if lane == nil {
		return
	}
	state.mu.RLock()
	selfIP := state.selfIP
	peers := make([]PeerMeta, len(state.peers))
	copy(peers, state.peers)
	state.mu.RUnlock()

	for _, p := range peers {
		if p.IP == selfIP {
			continue
		}
		if frame, ok := buildPeerPingFrame(msgPeerPing, p.IP, selfIP, time.Now().UnixNano()); ok {
			lane.sendControl(frame)
		}
	}
}

func pingSpecificPeer(state *AppState, index int) {
	if state.pickBestLane() == nil {
		state.addLog("Cannot ping: no active lanes")
		renderUI(state)
		return
	}
	state.mu.RLock()
	selfIP := state.selfIP
	if index < 0 || index >= len(state.peers) {
		state.mu.RUnlock()
		return
	}
	target := state.peers[index]
	state.mu.RUnlock()

	if target.IP == selfIP {
		state.addLog(fmt.Sprintf("Device #%d (%s) is your local adapter (%s).", index+1, target.Name, selfIP))
		renderUI(state)
		return
	}

	state.addLog(fmt.Sprintf("Pinging %s (%s) x4...", target.Name, target.IP))
	renderUI(state)

	go func() {
		const count = 4
		sentTokens := make([]int64, 0, count)

		state.burst.mu.Lock()
		state.burst.active = true
		state.burst.replies = make(map[int64]int64, count)
		state.burst.mu.Unlock()

		for i := 0; i < count; i++ {
			l := state.pickBestLane()
			if l == nil {
				break
			}
			ts := time.Now().UnixNano()
			sentTokens = append(sentTokens, ts)
			if frame, ok := buildPeerPingFrame(msgPeerPing, target.IP, selfIP, ts); ok {
				l.sendControl(frame)
			}
			time.Sleep(250 * time.Millisecond)
		}

		time.Sleep(1200 * time.Millisecond)

		state.burst.mu.Lock()
		state.burst.active = false
		replies := state.burst.replies
		state.burst.replies = nil
		state.burst.mu.Unlock()

		var recv int
		var minMs, maxMs, sumMs int64
		minMs = 999999
		for _, tok := range sentTokens {
			if rtt, ok := replies[tok]; ok {
				recv++
				sumMs += rtt
				if rtt < minMs {
					minMs = rtt
				}
				if rtt > maxMs {
					maxMs = rtt
				}
			}
		}

		if recv > 0 {
			avg := sumMs / int64(recv)
			loss := (count - recv) * 100 / count
			state.addLog(fmt.Sprintf("Ping %s: %d/%d (%d%% loss) min=%dms avg=%dms max=%dms",
				target.IP, recv, count, loss, minMs, avg, maxMs))
		} else {
			state.addLog(fmt.Sprintf("Ping %s: 0/%d replies (100%% loss / timeout)", target.IP, count))
		}
		renderUI(state)
	}()
}

func main() {
	enableVirtualTerminal()

	urlFlag := flag.String("url", "", "Cloudflare Worker URL or Custom Domain")
	passFlag := flag.String("password", "", "Virtual LAN room password")
	nameFlag := flag.String("name", "", "Device name shown to peers")
	ipFlag := flag.String("ip", "", "Optional static LAN IP (e.g. 10.66.0.10)")
	portsFlag := flag.String("ports", "", "Comma-separated HTTPS ports (default 443,8443,2053,2083,2087,2096)")
	lanesFlag := flag.Int("lanes", 3, "Concurrent WebSocket lanes across ports & DNS IPs (1-5)")
	handoverFlag := flag.Int("handover", 12, "Seamless port handover interval in seconds (0 to disable)")
	tlsFlag := flag.String("tls", "utls", "TLS mode: utls (Chrome fingerprint) or std (Go default)")
	resetFlag := flag.Bool("reset", false, "Clear stale sessions in the room before connecting")
	flag.Parse()

	if !isAdmin() {
		fmt.Fprintf(os.Stderr, "%s[!] Administrator privileges required to create the virtual network adapter.%s\n", ansiRed, ansiReset)
		fmt.Fprintln(os.Stderr, "    Right-click PowerShell/Terminal -> Run as Administrator, then run cflan again.")
		pauseBeforeExit()
		os.Exit(1)
	}

	if err := ensureWintunDLL(); err != nil {
		fmt.Fprintf(os.Stderr, "%s[!] Failed to extract wintun.dll: %v%s\n", ansiRed, err, ansiReset)
		pauseBeforeExit()
		os.Exit(1)
	}

	targetLanes := *lanesFlag
	if targetLanes < 1 {
		targetLanes = 1
	} else if targetLanes > 5 {
		targetLanes = 5
	}
	handoverSec := *handoverFlag
	tlsMode := strings.ToLower(strings.TrimSpace(*tlsFlag))
	if tlsMode != "std" {
		tlsMode = "utls"
	}

	hostname, _ := os.Hostname()
	if hostname == "" {
		hostname = "Windows-PC"
	}
	deviceName := strings.TrimSpace(*nameFlag)
	if deviceName == "" {
		deviceName = hostname
	}
	clientID := getOrCreateClientID()

	rawURL := promptIfEmpty(*urlFlag, "Worker URL (e.g. https://lan.yourdomain.com)")
	password := promptIfEmpty(*passFlag, "Room Password")

	targetBase, explicitPort, err := parseTargetBase(rawURL, deviceName, clientID, strings.TrimSpace(*ipFlag))
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s[!] Invalid Worker URL: %v%s\n", ansiRed, err, ansiReset)
		pauseBeforeExit()
		os.Exit(1)
	}

	var portPool []int
	if explicitPort > 0 {
		portPool = []int{explicitPort}
	} else if targetBase.wsScheme == "ws" {
		portPool = []int{80}
	} else {
		portPool = parsePortList(*portsFlag, defaultMultiPorts)
	}

	var dnsMu sync.Mutex
	var cachedDNSIPs []string
	var lastDNSFetch time.Time
	var dnsCursor int

	resolveDNSIPs := func(force bool) []string {
		dnsMu.Lock()
		defer dnsMu.Unlock()
		if !force && len(cachedDNSIPs) > 0 && time.Since(lastDNSFetch) < 60*time.Second {
			return append([]string(nil), cachedDNSIPs...)
		}
		if addrs, err := net.LookupHost(targetBase.hostname); err == nil {
			ips := make([]string, 0, len(addrs))
			seen := make(map[string]bool)
			for _, a := range addrs {
				if ip := net.ParseIP(a); ip != nil && ip.To4() != nil && !seen[a] {
					seen[a] = true
					ips = append(ips, a)
				}
			}
			if len(ips) > 0 {
				cachedDNSIPs = ips
				lastDNSFetch = time.Now()
			}
		}
		return append([]string(nil), cachedDNSIPs...)
	}

	pickNextDNSIP := func(avoid map[string]bool) string {
		ips := resolveDNSIPs(false)
		if len(ips) == 0 {
			return ""
		}
		dnsMu.Lock()
		defer dnsMu.Unlock()
		for i := 0; i < len(ips); i++ {
			ip := ips[(dnsCursor+i)%len(ips)]
			if !avoid[ip] {
				dnsCursor = (dnsCursor + i + 1) % len(ips)
				return ip
			}
		}
		ip := ips[dnsCursor%len(ips)]
		dnsCursor = (dnsCursor + 1) % len(ips)
		return ip
	}

	var portIdxMu sync.Mutex
	var portCursor int
	pickNextPort := func(avoid map[int]bool) int {
		portIdxMu.Lock()
		defer portIdxMu.Unlock()
		for i := 0; i < len(portPool); i++ {
			p := portPool[(portCursor+i)%len(portPool)]
			if !avoid[p] {
				portCursor = (portCursor + i + 1) % len(portPool)
				return p
			}
		}
		p := portPool[portCursor%len(portPool)]
		portCursor = (portCursor + 1) % len(portPool)
		return p
	}

	httpBase := targetBase.httpBaseForPort(portPool[0])
	if *resetFlag {
		fmt.Println("[*] Resetting room sessions...")
		_ = resetWorkerRoom(httpBase, password)
	}

	state := newAppState(httpBase, deviceName, targetLanes)
	state.colo = fetchWorkerColo(httpBase)

	dialHeaders := http.Header{}
	dialHeaders.Set("Authorization", "Bearer "+password)

	var laneSeq atomic.Int64

	dialLane := func(port int, targetIP string) (*wsLane, PeersPayload, int, error) {
		connID := randomHex(6)
		wsURL := targetBase.wsURLForPort(port, connID)

		netDialer := &net.Dialer{
			Timeout:   4 * time.Second,
			KeepAlive: 15 * time.Second,
		}
		dialTCP := func(ctx context.Context, network, addr string) (net.Conn, error) {
			if targetIP == "" {
				return netDialer.DialContext(ctx, network, addr)
			}
			_, origPort, err := net.SplitHostPort(addr)
			if err != nil || origPort == "" {
				origPort = strconv.Itoa(port)
			}
			return netDialer.DialContext(ctx, network, net.JoinHostPort(targetIP, origPort))
		}
		dialer := websocket.Dialer{
			HandshakeTimeout: 6 * time.Second,
			NetDialContext:   dialTCP,
		}
		if targetBase.wsScheme == "wss" {
			dialer.NetDialTLSContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
				rawConn, err := dialTCP(ctx, network, addr)
				if err != nil {
					return nil, err
				}
				return dialTLSWithMode(ctx, rawConn, targetBase.hostname, tlsMode)
			}
		}

		conn, resp, err := dialer.Dial(wsURL, dialHeaders)
		if err != nil {
			code := 0
			if resp != nil {
				code = resp.StatusCode
			}
			state.recordDialResult(port, targetIP, err)
			return nil, PeersPayload{}, code, err
		}
		_ = conn.SetReadDeadline(time.Now().Add(laneReadDeadline))

		for {
			msgType, data, err := conn.ReadMessage()
			if err != nil {
				_ = conn.Close()
				state.recordDialResult(port, targetIP, err)
				return nil, PeersPayload{}, 0, err
			}
			if msgType == websocket.BinaryMessage && len(data) > 1 && data[0] == msgPeers {
				var initPayload PeersPayload
				if err := json.Unmarshal(data[1:], &initPayload); err != nil {
					_ = conn.Close()
					state.recordDialResult(port, targetIP, err)
					return nil, PeersPayload{}, 0, err
				}
				id := int(laneSeq.Add(1))
				remoteIP := targetIP
				if remoteIP == "" && conn.RemoteAddr() != nil {
					if h, _, e := net.SplitHostPort(conn.RemoteAddr().String()); e == nil {
						remoteIP = h
					}
				}
				state.recordDialResult(port, remoteIP, nil)
				lane := newWSLane(id, port, remoteIP, connID, conn)
				return lane, initPayload, 200, nil
			}
		}
	}

	// Connect initial primary lane (try resolved DNS A records & ports)
	fmt.Printf("[*] Connecting to %s ...\n", httpBase)
	initialIPs := resolveDNSIPs(true)
	if len(initialIPs) == 0 {
		initialIPs = []string{""}
	}
	var firstLane *wsLane
	var initPayload PeersPayload
	var firstCode int
	var firstErr error
	for _, p := range portPool {
		for _, ip := range initialIPs {
			firstLane, initPayload, firstCode, firstErr = dialLane(p, ip)
			if firstErr == nil || firstCode == 401 || firstCode == 403 {
				break
			}
		}
		if firstErr == nil || firstCode == 401 || firstCode == 403 {
			break
		}
	}
	if firstErr != nil {
		if firstCode == 401 || firstCode == 403 {
			fmt.Fprintf(os.Stderr, "%s[!] Authentication failed (HTTP %d): invalid room password.%s\n", ansiRed, firstCode, ansiReset)
		} else {
			fmt.Fprintf(os.Stderr, "%s[!] Connection failed: %v%s\n", ansiRed, firstErr, ansiReset)
		}
		pauseBeforeExit()
		os.Exit(1)
	}

	fmt.Printf("[*] Assigned static virtual IP: %s. Initializing Wintun adapter %s...\n", initPayload.SelfIP, tunName)
	dev, err := tun.CreateTUN(tunName, tunMTU)
	if err != nil {
		firstLane.close()
		fmt.Fprintf(os.Stderr, "%s[!] Failed to create Wintun adapter: %v%s\n", ansiRed, err, ansiReset)
		pauseBeforeExit()
		os.Exit(1)
	}

	if err := configureWindowsIP(tunName, initPayload.SelfIP); err != nil {
		firstLane.close()
		_ = dev.Close()
		fmt.Fprintf(os.Stderr, "%s[!] %v%s\n", ansiRed, err, ansiReset)
		pauseBeforeExit()
		os.Exit(1)
	}

	state.setSelfIP(initPayload.SelfIP)
	state.peers = initPayload.Peers
	state.connectedAt = time.Now()
	state.statusText = "ONLINE"
	state.initTelemetry(handoverSec, tlsMode, portPool)
	state.addLane(firstLane)
	state.addLog(fmt.Sprintf("Connected on :%d (%s) as %s (%s)", firstLane.port, firstLane.remoteIP, deviceName, initPayload.SelfIP))

	stopCh := make(chan struct{})
	var stopOnce sync.Once
	shutdown := func() {
		stopOnce.Do(func() {
			state.closeAllLanes()
			close(stopCh)
			_ = dev.Close()
		})
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sigCh
		shutdown()
	}()

	var authFatal atomic.Bool

	// Start read + heartbeat loops for a lane
	startLane := func(lane *wsLane) {
		const offset = 16
		writeBuf := make([]byte, offset+tunMTU+128)
		laneDone := make(chan struct{})

		// Per-lane jittered heartbeat (1.8s-2.5s)
		go func() {
			pf0 := make([]byte, 9)
			pf0[0] = msgPing
			binary.BigEndian.PutUint64(pf0[1:9], uint64(time.Now().UnixNano()))
			lane.sendControl(pf0)

			for {
				wait := lanePingBase + time.Duration(randInt(700))*time.Millisecond
				select {
				case <-stopCh:
					return
				case <-laneDone:
					return
				case <-time.After(wait):
					pf := make([]byte, 9)
					pf[0] = msgPing
					binary.BigEndian.PutUint64(pf[1:9], uint64(time.Now().UnixNano()))
					if !lane.sendControl(pf) {
						lane.close()
						return
					}
				}
			}
		}()

		// Per-lane reader
		go func() {
			var readErr error
			defer func() {
				close(laneDone)
				lane.close()
				state.removeLane(lane)
				intentional := lane.intentionalClose.Load()
				life := time.Since(lane.createdAt)
				errStr := ""
				if readErr != nil {
					errStr = readErr.Error()
				}
				state.recordLaneDrop(lane.port, lane.remoteIP, life, errStr, intentional)
				if !intentional {
					state.laneDrops.Add(1)
					select {
					case <-stopCh:
					default:
						state.addLog(fmt.Sprintf("Lane :%d (%s) dropped after %s (%s)",
							lane.port, lane.remoteIP, life.Round(time.Second), errStr))
					}
				}
				if state.laneCount() == 0 {
					select {
					case <-stopCh:
					default:
						state.reconnects.Add(1)
						state.mu.Lock()
						state.statusText = "RECONNECTING..."
						state.mu.Unlock()
						state.addLog(fmt.Sprintf("All lanes dropped (last :%d). Reconnecting...", lane.port))
						renderUI(state)
					}
				}
			}()

			for {
				_ = lane.conn.SetReadDeadline(time.Now().Add(laneReadDeadline))
				msgType, data, err := lane.conn.ReadMessage()
				if err != nil {
					readErr = err
					return
				}
				lane.lastPongNano.Store(time.Now().UnixNano())

				if msgType != websocket.BinaryMessage || len(data) < 2 {
					continue
				}
				switch data[0] {
				case msgPacket:
					pkt := data[1:]
					if len(pkt) > tunMTU+64 {
						continue
					}
					copy(writeBuf[offset:], pkt)
					if _, err := dev.Write([][]byte{writeBuf[:offset+len(pkt)]}, offset); err != nil {
						shutdown()
						return
					}
					state.rxPackets.Add(1)
					state.rxBytes.Add(uint64(len(pkt)))
				case msgPeers:
					var payload PeersPayload
					if err := json.Unmarshal(data[1:], &payload); err == nil {
						state.mu.Lock()
						prevIP := state.selfIP
						prevCount := len(state.peers)
						state.selfIP = payload.SelfIP
						if ip4 := net.ParseIP(payload.SelfIP).To4(); ip4 != nil {
							copy(state.selfIP4[:], ip4)
						}
						state.peers = payload.Peers
						state.mu.Unlock()

						if payload.SelfIP != prevIP && payload.SelfIP != "" {
							_ = configureWindowsIP(tunName, payload.SelfIP)
							state.addLog(fmt.Sprintf("Virtual IP updated to %s", payload.SelfIP))
						} else if len(payload.Peers) != prevCount {
							state.addLog(fmt.Sprintf("Peers online: %d", len(payload.Peers)))
						}
						renderUI(state)
					}
				case msgPong:
					if len(data) == 9 {
						sentNs := int64(binary.BigEndian.Uint64(data[1:9]))
						rtt := time.Since(time.Unix(0, sentNs)).Milliseconds()
						if rtt < 1 {
							rtt = 1
						}
						lane.rttMs.Store(rtt)
					}
				case msgPeerPing:
					if len(data) == 17 {
						reply := make([]byte, 17)
						reply[0] = msgPeerPong
						copy(reply[1:5], data[5:9])
						copy(reply[5:9], data[1:5])
						copy(reply[9:17], data[9:17])
						lane.sendControl(reply)
					}
				case msgPeerPong:
					if len(data) == 17 {
						responderIP := net.IPv4(data[5], data[6], data[7], data[8]).String()
						sentNs := int64(binary.BigEndian.Uint64(data[9:17]))
						rtt := time.Since(time.Unix(0, sentNs)).Milliseconds()
						if rtt < 1 {
							rtt = 1
						}
						state.mu.Lock()
						state.peerRTT[responderIP] = rtt
						state.mu.Unlock()

						state.burst.mu.Lock()
						if state.burst.active && state.burst.replies != nil {
							state.burst.replies[sentNs] = rtt
						}
						state.burst.mu.Unlock()
					}
				}
			}
		}()
	}

	startLane(firstLane)

	performHandover := func(reason string) {
		avoidPorts := state.activePortsSet()
		avoidIPs := state.activeIPsSet()
		newPort := pickNextPort(avoidPorts)
		newIP := pickNextDNSIP(avoidIPs)
		old := state.oldestLane()

		newLane, payload, code, err := dialLane(newPort, newIP)
		if err != nil {
			if code == 401 || code == 403 {
				authFatal.Store(true)
				shutdown()
				return
			}
			// Fallback to another DNS IP if available
			altIP := pickNextDNSIP(map[string]bool{newIP: true})
			if altIP != "" && altIP != newIP {
				newLane, payload, code, err = dialLane(newPort, altIP)
			}
		}
		if err != nil {
			if code == 401 || code == 403 {
				authFatal.Store(true)
				shutdown()
				return
			}
			state.handoverFails.Add(1)
			state.addLog(fmt.Sprintf("Handover to :%d failed (%v)", newPort, err))
			return
		}

		if payload.SelfIP != "" && payload.SelfIP != state.selfIP {
			state.setSelfIP(payload.SelfIP)
			_ = configureWindowsIP(tunName, payload.SelfIP)
		}

		state.addLane(newLane)
		startLane(newLane)

		// Let new lane send initial ping & verify before retiring old lane
		time.Sleep(400 * time.Millisecond)
		if old != nil && state.laneCount() > 1 {
			oldPort := old.port
			old.intentionalClose.Store(true)
			old.close()
			state.removeLane(old)
			state.handovers.Add(1)
			state.addLog(fmt.Sprintf("%s: :%d -> :%d (%s) (seamless)", reason, oldPort, newPort, newLane.remoteIP))
		}
	}

	// Lane Maintainer: keeps targetLanes active at all times across distinct ports & DNS IPs
	var dialMu sync.Mutex
	go func() {
		ticker := time.NewTicker(1200 * time.Millisecond)
		defer ticker.Stop()

		// Fill remaining initial lanes immediately
		for i := 1; i < targetLanes; i++ {
			select {
			case <-stopCh:
				return
			default:
			}
			p := pickNextPort(state.activePortsSet())
			ip := pickNextDNSIP(state.activeIPsSet())
			if lane, payload, code, err := dialLane(p, ip); err == nil {
				state.mu.Lock()
				state.peers = payload.Peers
				state.mu.Unlock()
				state.addLane(lane)
				startLane(lane)
			} else if code == 401 || code == 403 {
				authFatal.Store(true)
				shutdown()
				return
			}
		}

		for {
			select {
			case <-stopCh:
				return
			case <-ticker.C:
				if state.laneCount() >= targetLanes {
					continue
				}
				dialMu.Lock()
				for state.laneCount() < targetLanes {
					select {
					case <-stopCh:
						dialMu.Unlock()
						return
					default:
					}
					wasEmpty := state.laneCount() == 0
					if wasEmpty {
						resolveDNSIPs(true)
					}
					p := pickNextPort(state.activePortsSet())
					ip := pickNextDNSIP(state.activeIPsSet())
					lane, payload, code, err := dialLane(p, ip)
					if err != nil && wasEmpty {
						// Immediately try another DNS A record before giving up this cycle
						altIP := pickNextDNSIP(map[string]bool{ip: true})
						if altIP != "" && altIP != ip {
							lane, payload, code, err = dialLane(p, altIP)
						}
					}
					if err != nil {
						if code == 401 || code == 403 {
							authFatal.Store(true)
							dialMu.Unlock()
							shutdown()
							return
						}
						state.addLog(fmt.Sprintf("Reconnect :%d (%s) failed: %v", p, ip, err))
						renderUI(state)
						break
					}
					state.mu.Lock()
					state.peers = payload.Peers
					if wasEmpty {
						state.connectedAt = time.Now()
						state.statusText = "ONLINE"
					}
					state.mu.Unlock()
					state.addLane(lane)
					startLane(lane)
					if wasEmpty {
						state.addLog(fmt.Sprintf("Restored on :%d (%s)", lane.port, lane.remoteIP))
					} else {
						state.addLog(fmt.Sprintf("Added backup lane on :%d (%s)", lane.port, lane.remoteIP))
					}
				}
				dialMu.Unlock()
			}
		}
	}()

	// Seamless Handover Loop: proactively rotates oldest lane onto a fresh port
	manualRotateCh := make(chan struct{}, 1)
	if handoverSec > 0 {
		go func() {
			checkEvery := time.Duration(handoverSec) * time.Second / 2
			if checkEvery > 6*time.Second {
				checkEvery = 6 * time.Second
			}
			if checkEvery < 3*time.Second {
				checkEvery = 3 * time.Second
			}
			ticker := time.NewTicker(checkEvery)
			defer ticker.Stop()
			for {
				select {
				case <-stopCh:
					return
				case <-manualRotateCh:
					dialMu.Lock()
					performHandover("Manual rotate")
					dialMu.Unlock()
					renderUI(state)
				case <-ticker.C:
					if state.laneCount() < targetLanes {
						continue
					}
					old := state.oldestLane()
					if old == nil || time.Since(old.createdAt) < time.Duration(handoverSec)*time.Second {
						continue
					}
					dialMu.Lock()
					performHandover("Handover")
					dialMu.Unlock()
				}
			}
		}()
	} else {
		go func() {
			for {
				select {
				case <-stopCh:
					return
				case <-manualRotateCh:
					dialMu.Lock()
					performHandover("Manual rotate")
					dialMu.Unlock()
					renderUI(state)
				}
			}
		}()
	}

	// Peer ping + UI refresh loop
	go func() {
		uiTicker := time.NewTicker(2 * time.Second)
		peerTicker := time.NewTicker(3 * time.Second)
		defer uiTicker.Stop()
		defer peerTicker.Stop()
		for {
			select {
			case <-stopCh:
				return
			case <-uiTicker.C:
				renderUI(state)
			case <-peerTicker.C:
				pingAllPeers(state)
			}
		}
	}()

	// Interactive hotkeys
	restoreConsole := enableSingleKeyInput()
	defer restoreConsole()
	go func() {
		buf := make([]byte, 1)
		for {
			n, err := os.Stdin.Read(buf)
			if err != nil || n == 0 {
				return
			}
			select {
			case <-stopCh:
				return
			default:
			}
			ch := buf[0]
			switch {
			case ch == 'q' || ch == 'Q' || ch == 3:
				shutdown()
				return
			case ch == 'p' || ch == 'P':
				state.addLog("Pinging all connected peers...")
				pingAllPeers(state)
				renderUI(state)
			case ch == 'c' || ch == 'C':
				state.mu.RLock()
				ip := state.selfIP
				state.mu.RUnlock()
				if err := copyToClipboard(ip); err == nil {
					state.addLog(fmt.Sprintf("Copied %s to clipboard", ip))
				} else {
					state.addLog(fmt.Sprintf("Clipboard copy failed: %v", err))
				}
				renderUI(state)
			case ch == 'l' || ch == 'L':
				report := state.buildDiagnosticReport()
				if err := copyToClipboard(report); err == nil {
					state.mu.RLock()
					nLogs := len(state.allLogs)
					state.mu.RUnlock()
					state.addLog(fmt.Sprintf("Copied diagnostic report (%d events) to clipboard!", nLogs))
				} else {
					state.addLog(fmt.Sprintf("Copy logs failed: %v", err))
				}
				renderUI(state)
			case ch == 'r' || ch == 'R':
				state.addLog("Rotating oldest lane onto fresh port...")
				select {
				case manualRotateCh <- struct{}{}:
				default:
				}
				renderUI(state)
			case ch >= '1' && ch <= '9':
				pingSpecificPeer(state, int(ch-'1'))
			}
		}
	}()

	// Wintun packet reader -> sends via healthiest active lane
	go func() {
		const offset = 16
		bufs := [][]byte{make([]byte, offset+tunMTU+64)}
		sizes := []int{0}
		for {
			select {
			case <-stopCh:
				return
			default:
			}
			n, err := dev.Read(bufs, sizes, offset)
			if err != nil {
				if !errors.Is(err, os.ErrClosed) {
					state.addLog(fmt.Sprintf("Adapter read closed: %v", err))
				}
				shutdown()
				return
			}
			lane := state.pickBestLane()
			if lane == nil {
				continue
			}
			state.mu.RLock()
			selfIP4 := state.selfIP4
			state.mu.RUnlock()

			for i := 0; i < n; i++ {
				pktLen := sizes[i]
				if pktLen < 20 {
					continue
				}
				pkt := bufs[i][offset : offset+pktLen]
				if !shouldForwardIPv4(pkt, selfIP4) {
					continue
				}
				frame := make([]byte, 1+pktLen)
				frame[0] = msgPacket
				copy(frame[1:], pkt)
				if lane.sendPacket(frame) {
					state.txPackets.Add(1)
					state.txBytes.Add(uint64(pktLen))
				} else {
					state.droppedTx.Add(1)
				}
			}
		}
	}()

	renderUI(state)
	<-stopCh
	if authFatal.Load() {
		fmt.Println("\n[!] Authentication rejected (invalid password).")
		pauseBeforeExit()
		return
	}
	fmt.Println("\n[*] Disconnected. Virtual adapter closed.")
}
