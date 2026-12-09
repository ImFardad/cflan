package main

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/tls"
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
	appVersion = "1.3.1"

	msgPacket   = 0x01
	msgPeers    = 0x02
	msgPing     = 0x03
	msgPong     = 0x04
	msgPeerPing = 0x06
	msgPeerPong = 0x07

	tunName = "cflan0"
	tunMTU  = 1420

	readDeadWindow  = 12 * time.Second
	writeDeadWindow = 8 * time.Second

	ansiReset  = "\033[0m"
	ansiBold   = "\033[1m"
	ansiDim    = "\033[2m"
	ansiCyan   = "\033[36m"
	ansiGreen  = "\033[32m"
	ansiYellow = "\033[33m"
	ansiRed    = "\033[31m"
	ansiWhite  = "\033[97m"
)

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

type wsSession struct {
	conn      *websocket.Conn
	ctrlCh    chan []byte
	txCh      chan []byte
	done      chan struct{}
	closeOnce sync.Once
}

func newWSSession(conn *websocket.Conn) *wsSession {
	s := &wsSession{
		conn:   conn,
		ctrlCh: make(chan []byte, 32),
		txCh:   make(chan []byte, 256),
		done:   make(chan struct{}),
	}
	go s.writerLoop()
	return s
}

func (s *wsSession) writerLoop() {
	for {
		select {
		case <-s.done:
			return
		case msg := <-s.ctrlCh:
			if err := s.writeRaw(msg); err != nil {
				s.close()
				return
			}
			continue
		default:
		}

		select {
		case <-s.done:
			return
		case msg := <-s.ctrlCh:
			if err := s.writeRaw(msg); err != nil {
				s.close()
				return
			}
		case msg := <-s.txCh:
			if err := s.writeRaw(msg); err != nil {
				s.close()
				return
			}
		}
	}
}

func (s *wsSession) writeRaw(data []byte) error {
	_ = s.conn.SetWriteDeadline(time.Now().Add(writeDeadWindow))
	return s.conn.WriteMessage(websocket.BinaryMessage, data)
}

func (s *wsSession) sendControl(data []byte) bool {
	select {
	case <-s.done:
		return false
	case s.ctrlCh <- data:
		return true
	default:
		return false
	}
}

func (s *wsSession) sendPacket(data []byte) bool {
	select {
	case <-s.done:
		return false
	case s.txCh <- data:
		return true
	default:
		return false
	}
}

func (s *wsSession) close() {
	s.closeOnce.Do(func() {
		close(s.done)
		_ = s.conn.Close()
	})
}

type burstTracker struct {
	mu      sync.Mutex
	active  bool
	replies map[int64]int64
}

type AppState struct {
	mu          sync.RWMutex
	renderMu    sync.Mutex
	workerURL   string
	colo        string
	edgeIP      string
	selfIP      string
	selfIP4     [4]byte
	selfName    string
	peers       []PeerMeta
	peerRTT     map[string]int64
	rttMs       int64
	statusText  string
	connectedAt time.Time
	reconnects  atomic.Uint64
	logs        []string
	txPackets   atomic.Uint64
	rxPackets   atomic.Uint64
	txBytes     atomic.Uint64
	rxBytes     atomic.Uint64
	droppedTx   atomic.Uint64
	connected   atomic.Bool
	activeWS    atomic.Pointer[wsSession]
	burst       burstTracker
}

func newAppState(workerURL, selfName string) *AppState {
	return &AppState{
		workerURL:  workerURL,
		selfName:   selfName,
		peerRTT:    make(map[string]int64),
		statusText: "Connecting...",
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
	s.mu.Unlock()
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
		b := make([]byte, 8)
		_, _ = rand.Read(b)
		return hex.EncodeToString(b)
	}
	dir := filepath.Join(home, ".cflan")
	idFile := filepath.Join(dir, "client_id")
	if data, err := os.ReadFile(idFile); err == nil {
		id := strings.TrimSpace(string(data))
		if len(id) >= 8 {
			return id
		}
	}
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	id := hex.EncodeToString(b)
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

func normalizeURLs(raw, deviceName, clientID, preferredIP string) (wsURL string, httpBase string, host string, port string, isTLS bool, err error) {
	raw = strings.TrimSpace(raw)
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", "", "", "", false, err
	}
	switch u.Scheme {
	case "https", "wss":
		httpBase = "https://" + u.Host
		u.Scheme = "wss"
		isTLS = true
		port = "443"
	case "http", "ws":
		httpBase = "http://" + u.Host
		u.Scheme = "ws"
		isTLS = false
		port = "80"
	default:
		return "", "", "", "", false, fmt.Errorf("unsupported URL scheme: %s", u.Scheme)
	}
	host = u.Hostname()
	if p := u.Port(); p != "" {
		port = p
	}
	if u.Path == "" || u.Path == "/" {
		u.Path = "/ws"
	}
	q := u.Query()
	q.Set("name", deviceName)
	q.Set("clientId", clientID)
	if preferredIP != "" {
		q.Set("ip", preferredIP)
	}
	u.RawQuery = q.Encode()
	return u.String(), httpBase, host, port, isTLS, nil
}

func fetchWorkerColo(httpBase, host, port, edgeIP string) string {
	tr := &http.Transport{
		DialContext: makePinnedDialContext(edgeIP, port),
	}
	if strings.HasPrefix(httpBase, "https://") {
		tr.TLSClientConfig = &tls.Config{ServerName: host}
	}
	defer tr.CloseIdleConnections()

	client := &http.Client{Transport: tr, Timeout: 4 * time.Second}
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

func resetWorkerRoom(httpBase, host, port, edgeIP, password string) error {
	tr := &http.Transport{
		DialContext: makePinnedDialContext(edgeIP, port),
	}
	if strings.HasPrefix(httpBase, "https://") {
		tr.TLSClientConfig = &tls.Config{ServerName: host}
	}
	defer tr.CloseIdleConnections()

	req, err := http.NewRequest("POST", httpBase+"/reset", nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+password)
	client := &http.Client{Transport: tr, Timeout: 6 * time.Second}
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

	state.mu.RLock()
	selfIP := state.selfIP
	selfName := state.selfName
	workerURL := state.workerURL
	colo := state.colo
	edgeIP := state.edgeIP
	rtt := state.rttMs
	statusText := state.statusText
	connAt := state.connectedAt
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
	if state.connected.Load() {
		badge = ansiGreen + ansiBold + "● ONLINE" + ansiReset
		if !connAt.IsZero() {
			uptime = formatDuration(time.Since(connAt))
		}
	} else {
		badge = ansiYellow + ansiBold + "◌ " + statusText + ansiReset
	}

	edgeMeta := ""
	if colo != "" || edgeIP != "" {
		parts := make([]string, 0, 2)
		if colo != "" {
			parts = append(parts, colo)
		}
		if edgeIP != "" {
			parts = append(parts, edgeIP)
		}
		edgeMeta = fmt.Sprintf(" %s(%s)%s", ansiDim, strings.Join(parts, " @ "), ansiReset)
	}

	var estPeer string
	if rtt > 0 {
		estPeer = fmt.Sprintf("  %s(est. P2P: ~%d ms)%s", ansiDim, rtt*2, ansiReset)
	}

	var out bytes.Buffer
	out.WriteString("\033[H\033[2J")
	out.WriteString(fmt.Sprintf("%s╭────────────────────────────────────────────────────────────────────╮%s\n", ansiCyan, ansiReset))
	out.WriteString(fmt.Sprintf("  %s⚡ cflan v%s%s  ─  Cloudflare Workers Virtual LAN   [%s]\n",
		ansiBold+ansiWhite, appVersion, ansiReset, badge))
	out.WriteString(fmt.Sprintf("%s├────────────────────────────────────────────────────────────────────┤%s\n", ansiCyan, ansiReset))
	out.WriteString(fmt.Sprintf("  %sWorker      :%s %s%s\n", ansiDim, ansiReset, workerURL, edgeMeta))
	out.WriteString(fmt.Sprintf("  %sDevice      :%s %s  %s│%s  %sAdapter:%s %s (%s/24)\n",
		ansiDim, ansiReset, selfName, ansiDim, ansiReset, ansiDim, ansiReset, tunName, selfIP))
	out.WriteString(fmt.Sprintf("  %sYour LAN IP :%s %s%s%s  %s│%s  %sUptime:%s %s  %s│%s  %sReconnects:%s %d\n",
		ansiDim, ansiReset, ansiBold+ansiGreen, selfIP, ansiReset,
		ansiDim, ansiReset, ansiDim, ansiReset, uptime,
		ansiDim, ansiReset, ansiDim, ansiReset, state.reconnects.Load()))
	out.WriteString(fmt.Sprintf("  %sWorker Ping :%s %s%s\n", ansiDim, ansiReset, colorPingPadded(rtt, 10), estPeer))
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
	out.WriteString(fmt.Sprintf("  %sHotkeys:%s %s[P]%s Ping All  %s[1-9]%s Ping #  %s[C]%s Copy IP  %s[R]%s Switch IP  %s[Q]%s Quit\n",
		ansiDim, ansiReset,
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
	sess := state.activeWS.Load()
	if sess == nil {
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
			sess.sendControl(frame)
		}
	}
}

func pingSpecificPeer(state *AppState, index int) {
	sess := state.activeWS.Load()
	if sess == nil {
		state.addLog("Cannot ping: not connected")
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
			s := state.activeWS.Load()
			if s == nil {
				break
			}
			ts := time.Now().UnixNano()
			sentTokens = append(sentTokens, ts)
			if frame, ok := buildPeerPingFrame(msgPeerPing, target.IP, selfIP, ts); ok {
				s.sendControl(frame)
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
	cfIPFlag := flag.String("cf-ip", "", "Optional clean Cloudflare IP to connect through")
	scanFlag := flag.Bool("scan", false, "Scan clean Cloudflare IPs on startup (opt-in)")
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

	hostname, _ := os.Hostname()
	if hostname == "" {
		hostname = "Windows-PC"
	}
	deviceName := strings.TrimSpace(*nameFlag)
	if deviceName == "" {
		deviceName = hostname
	}
	clientID := getOrCreateClientID()

	rawURL := promptIfEmpty(*urlFlag, "Worker URL (e.g. https://cflan-switch.xxx.workers.dev)")
	password := promptIfEmpty(*passFlag, "Room Password")

	wsURL, httpBase, host, port, isTLS, err := normalizeURLs(rawURL, deviceName, clientID, strings.TrimSpace(*ipFlag))
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s[!] Invalid Worker URL: %v%s\n", ansiRed, err, ansiReset)
		pauseBeforeExit()
		os.Exit(1)
	}

	// Build candidate Clean Cloudflare IP list
	var edgeIPs []string
	var edgeIdx int
	if pinned := strings.TrimSpace(*cfIPFlag); pinned != "" {
		edgeIPs = []string{pinned}
		fmt.Printf("[*] Using pinned Cloudflare IP: %s\n", pinned)
	} else if isTLS && *scanFlag {
		fmt.Printf("[*] Scanning clean Cloudflare edge IPs for %s ...\n", host)
		results := scanCleanCloudflareIPs(host, port)
		for _, r := range results {
			edgeIPs = append(edgeIPs, r.ip)
		}
		if len(results) > 0 {
			fmt.Printf("[*] Found %d clean edge IPs. Best: %s (%d ms, Edge: %s)\n",
				len(results), results[0].ip, results[0].rttMs, results[0].colo)
		} else {
			fmt.Println("[!] Clean IP scan returned no results; falling back to system DNS.")
		}
	}

	currentEdgeIP := func() string {
		if len(edgeIPs) == 0 {
			return ""
		}
		return edgeIPs[edgeIdx%len(edgeIPs)]
	}
	rotateEdgeIP := func() string {
		if len(edgeIPs) <= 1 {
			return currentEdgeIP()
		}
		edgeIdx = (edgeIdx + 1) % len(edgeIPs)
		return edgeIPs[edgeIdx]
	}

	if *resetFlag {
		fmt.Println("[*] Resetting room sessions...")
		_ = resetWorkerRoom(httpBase, host, port, currentEdgeIP(), password)
	}

	state := newAppState(httpBase, deviceName)
	state.edgeIP = currentEdgeIP()
	state.colo = fetchWorkerColo(httpBase, host, port, state.edgeIP)

	dialHeaders := http.Header{}
	dialHeaders.Set("Authorization", "Bearer "+password)

	connectOnce := func(edgeIP string) (*wsSession, PeersPayload, int, error) {
	dialer := websocket.Dialer{
		HandshakeTimeout: 8 * time.Second,
		NetDialContext:   makePinnedDialContext(edgeIP, port),
	}
		if isTLS {
			dialer.TLSClientConfig = &tls.Config{ServerName: host}
		}

		conn, resp, err := dialer.Dial(wsURL, dialHeaders)
		if err != nil {
			code := 0
			if resp != nil {
				code = resp.StatusCode
			}
			return nil, PeersPayload{}, code, err
		}
		_ = conn.SetReadDeadline(time.Now().Add(readDeadWindow))

		for {
			msgType, data, err := conn.ReadMessage()
			if err != nil {
				_ = conn.Close()
				return nil, PeersPayload{}, 0, err
			}
			if msgType == websocket.BinaryMessage && len(data) > 1 && data[0] == msgPeers {
				var initPayload PeersPayload
				if err := json.Unmarshal(data[1:], &initPayload); err != nil {
					_ = conn.Close()
					return nil, PeersPayload{}, 0, err
				}
				return newWSSession(conn), initPayload, 200, nil
			}
		}
	}

	fmt.Printf("[*] Connecting to %s ...\n", httpBase)
	firstSess, initPayload, statusCode, err := connectOnce(state.edgeIP)
	if err != nil && len(edgeIPs) > 1 {
		// Try next clean IP immediately if first one failed
		state.edgeIP = rotateEdgeIP()
		firstSess, initPayload, statusCode, err = connectOnce(state.edgeIP)
	}
	if err != nil {
		if statusCode == 401 || statusCode == 403 {
			fmt.Fprintf(os.Stderr, "%s[!] Authentication failed (HTTP %d): invalid room password.%s\n", ansiRed, statusCode, ansiReset)
		} else {
			fmt.Fprintf(os.Stderr, "%s[!] Connection failed: %v%s\n", ansiRed, err, ansiReset)
		}
		pauseBeforeExit()
		os.Exit(1)
	}

	fmt.Printf("[*] Assigned static virtual IP: %s. Initializing Wintun adapter %s...\n", initPayload.SelfIP, tunName)
	dev, err := tun.CreateTUN(tunName, tunMTU)
	if err != nil {
		firstSess.close()
		fmt.Fprintf(os.Stderr, "%s[!] Failed to create Wintun adapter: %v%s\n", ansiRed, err, ansiReset)
		pauseBeforeExit()
		os.Exit(1)
	}

	if err := configureWindowsIP(tunName, initPayload.SelfIP); err != nil {
		firstSess.close()
		_ = dev.Close()
		fmt.Fprintf(os.Stderr, "%s[!] %v%s\n", ansiRed, err, ansiReset)
		pauseBeforeExit()
		os.Exit(1)
	}

	state.setSelfIP(initPayload.SelfIP)
	state.peers = initPayload.Peers
	state.connectedAt = time.Now()
	state.connected.Store(true)
	state.activeWS.Store(firstSess)
	state.addLog(fmt.Sprintf("Connected as %s (%s)", deviceName, initPayload.SelfIP))

	stopCh := make(chan struct{})
	var stopOnce sync.Once
	shutdown := func() {
		stopOnce.Do(func() {
			state.connected.Store(false)
			if s := state.activeWS.Swap(nil); s != nil {
				s.close()
			}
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

	forceReconnectCh := make(chan struct{}, 1)
	triggerReconnect := func() {
		select {
		case forceReconnectCh <- struct{}{}:
		default:
		}
	}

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
			case ch == 'r' || ch == 'R':
				state.addLog("Switching edge IP & reconnecting...")
				if s := state.activeWS.Load(); s != nil {
					s.close()
				}
				triggerReconnect()
				renderUI(state)
			case ch >= '1' && ch <= '9':
				pingSpecificPeer(state, int(ch-'1'))
			}
		}
	}()

	// Goroutine 1: Read IP packets from Wintun -> queue to active WebSocket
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
			sess := state.activeWS.Load()
			if sess == nil {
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
				if sess.sendPacket(frame) {
					state.txPackets.Add(1)
					state.txBytes.Add(uint64(pktLen))
				} else {
					state.droppedTx.Add(1)
				}
			}
		}
	}()

	runSessionLoop := func(sess *wsSession) error {
		const offset = 16
		writeBuf := make([]byte, offset+tunMTU+128)
		sessionDone := make(chan struct{})
		defer close(sessionDone)

		go func() {
			hbTicker := time.NewTicker(2 * time.Second)
			peerTicker := time.NewTicker(3 * time.Second)
			defer hbTicker.Stop()
			defer peerTicker.Stop()

			pf0 := make([]byte, 9)
			pf0[0] = msgPing
			binary.BigEndian.PutUint64(pf0[1:9], uint64(time.Now().UnixNano()))
			sess.sendControl(pf0)
			pingAllPeers(state)

			for {
				select {
				case <-stopCh:
					return
				case <-sessionDone:
					return
				case <-forceReconnectCh:
					sess.close()
					return
				case <-hbTicker.C:
					pf := make([]byte, 9)
					pf[0] = msgPing
					binary.BigEndian.PutUint64(pf[1:9], uint64(time.Now().UnixNano()))
					if !sess.sendControl(pf) {
						sess.close()
						return
					}
					renderUI(state)
				case <-peerTicker.C:
					pingAllPeers(state)
				}
			}
		}()

		for {
			_ = sess.conn.SetReadDeadline(time.Now().Add(readDeadWindow))
			msgType, data, err := sess.conn.ReadMessage()
			if err != nil {
				return err
			}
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
					return fmt.Errorf("adapter write failed: %w", err)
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
					state.mu.Lock()
					state.rttMs = rtt
					state.mu.Unlock()
				}
			case msgPeerPing:
				if len(data) == 17 {
					reply := make([]byte, 17)
					reply[0] = msgPeerPong
					copy(reply[1:5], data[5:9])
					copy(reply[5:9], data[1:5])
					copy(reply[9:17], data[9:17])
					sess.sendControl(reply)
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
	}

	currentSess := firstSess
	backoff := 500 * time.Millisecond

	for {
		renderUI(state)
		err := runSessionLoop(currentSess)
		currentSess.close()
		state.activeWS.Store(nil)
		state.connected.Store(false)

		select {
		case <-stopCh:
			fmt.Println("\n[*] Disconnected. Virtual adapter closed.")
			return
		default:
		}

		state.reconnects.Add(1)
		nextIP := rotateEdgeIP()
		state.mu.Lock()
		state.edgeIP = nextIP
		state.statusText = fmt.Sprintf("RECONNECTING (%v)", backoff)
		state.mu.Unlock()
		state.addLog(fmt.Sprintf("Link stalled/dropped (%v). Switching IP...", err))
		renderUI(state)

		for {
			select {
			case <-stopCh:
				fmt.Println("\n[*] Disconnected. Virtual adapter closed.")
				return
			case <-time.After(backoff):
			}

			sess, payload, code, dialErr := connectOnce(nextIP)
			if dialErr != nil {
				if code == 401 || code == 403 {
					state.addLog("Auth rejected (invalid password). Exiting.")
					renderUI(state)
					shutdown()
					pauseBeforeExit()
					return
				}
				nextIP = rotateEdgeIP()
				if backoff < 3*time.Second {
					backoff += 500 * time.Millisecond
				}
				state.mu.Lock()
				state.edgeIP = nextIP
				state.statusText = fmt.Sprintf("RETRY IN %v", backoff)
				state.mu.Unlock()
				state.addLog(fmt.Sprintf("Reconnect failed (%v), trying next IP...", dialErr))
				renderUI(state)
				continue
			}

			backoff = 500 * time.Millisecond
			state.mu.Lock()
			prevIP := state.selfIP
			state.selfIP = payload.SelfIP
			if ip4 := net.ParseIP(payload.SelfIP).To4(); ip4 != nil {
				copy(state.selfIP4[:], ip4)
			}
			state.peers = payload.Peers
			state.connectedAt = time.Now()
			state.statusText = "ONLINE"
			state.mu.Unlock()

			if payload.SelfIP != prevIP && payload.SelfIP != "" {
				_ = configureWindowsIP(tunName, payload.SelfIP)
			}

			state.connected.Store(true)
			state.activeWS.Store(sess)
			if nextIP != "" {
				state.addLog(fmt.Sprintf("Reconnected (%s via %s)", payload.SelfIP, nextIP))
			} else {
				state.addLog(fmt.Sprintf("Reconnected (%s)", payload.SelfIP))
			}
			currentSess = sess
			break
		}
	}
}
