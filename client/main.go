package main

import (
	"bufio"
	"bytes"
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
	appVersion = "1.1.0"

	msgPacket   = 0x01
	msgPeers    = 0x02
	msgPing     = 0x03
	msgPong     = 0x04
	msgPeerPing = 0x06
	msgPeerPong = 0x07

	tunName = "cflan0"
	tunMTU  = 1420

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
	conn    *websocket.Conn
	writeMu sync.Mutex
}

func (s *wsSession) writeBinary(data []byte) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	_ = s.conn.SetWriteDeadline(time.Now().Add(8 * time.Second))
	return s.conn.WriteMessage(websocket.BinaryMessage, data)
}

func (s *wsSession) writePingControl() error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	return s.conn.WriteControl(websocket.PingMessage, []byte("hb"), time.Now().Add(5*time.Second))
}

func (s *wsSession) close() {
	_ = s.conn.Close()
}

type AppState struct {
	mu          sync.RWMutex
	workerURL   string
	colo        string
	selfIP      string
	selfName    string
	peers       []PeerMeta
	peerRTT     map[string]int64
	rttMs       int64
	statusText  string
	connectedAt time.Time
	logs        []string
	txPackets   atomic.Uint64
	rxPackets   atomic.Uint64
	txBytes     atomic.Uint64
	rxBytes     atomic.Uint64
	connected   atomic.Bool
	activeWS    atomic.Pointer[wsSession]
}

func newAppState(workerURL, selfName string) *AppState {
	return &AppState{
		workerURL:  workerURL,
		selfName:   selfName,
		peerRTT:    make(map[string]int64),
		statusText: "Connecting...",
	}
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
	return nil
}

func normalizeURLs(raw, deviceName, clientID string) (wsURL string, httpBase string, err error) {
	raw = strings.TrimSpace(raw)
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", "", err
	}
	switch u.Scheme {
	case "https", "wss":
		httpBase = "https://" + u.Host
		u.Scheme = "wss"
	case "http", "ws":
		httpBase = "http://" + u.Host
		u.Scheme = "ws"
	default:
		return "", "", fmt.Errorf("unsupported URL scheme: %s", u.Scheme)
	}
	if u.Path == "" || u.Path == "/" {
		u.Path = "/ws"
	}
	q := u.Query()
	q.Set("name", deviceName)
	q.Set("clientId", clientID)
	u.RawQuery = q.Encode()
	return u.String(), httpBase, nil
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

func renderUI(state *AppState) {
	state.mu.RLock()
	selfIP := state.selfIP
	selfName := state.selfName
	workerURL := state.workerURL
	colo := state.colo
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

	coloInfo := ""
	if colo != "" {
		coloInfo = fmt.Sprintf(" %s(Edge: %s)%s", ansiDim, colo, ansiReset)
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
	out.WriteString(fmt.Sprintf("  %sWorker      :%s %s%s\n", ansiDim, ansiReset, workerURL, coloInfo))
	out.WriteString(fmt.Sprintf("  %sDevice      :%s %s  %s│%s  %sAdapter:%s %s (%s/24)\n",
		ansiDim, ansiReset, selfName, ansiDim, ansiReset, ansiDim, ansiReset, tunName, selfIP))
	out.WriteString(fmt.Sprintf("  %sYour LAN IP :%s %s%s%s  %s│%s  %sUptime:%s %s\n",
		ansiDim, ansiReset, ansiBold+ansiGreen, selfIP, ansiReset, ansiDim, ansiReset, ansiDim, ansiReset, uptime))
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
	out.WriteString(fmt.Sprintf("  %sHotkeys:%s %s[P]%s Ping All  %s[1-9]%s Ping Device  %s[C]%s Copy IP  %s[R]%s Reconnect  %s[Q]%s Quit\n",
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
		state.addLog("Cannot ping: not connected")
		return
	}
	state.mu.RLock()
	selfIP := state.selfIP
	peers := make([]PeerMeta, len(state.peers))
	copy(peers, state.peers)
	state.mu.RUnlock()

	count := 0
	for _, p := range peers {
		if p.IP == selfIP {
			continue
		}
		if frame, ok := buildPeerPingFrame(msgPeerPing, p.IP, selfIP, time.Now().UnixNano()); ok {
			_ = sess.writeBinary(frame)
			count++
		}
	}
	if count == 0 {
		state.addLog("No other peers connected to ping.")
	}
}

func pingSpecificPeer(state *AppState, index int) {
	sess := state.activeWS.Load()
	if sess == nil {
		state.addLog("Cannot ping: not connected")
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
		return
	}

	state.addLog(fmt.Sprintf("Pinging %s (%s) x4...", target.Name, target.IP))
	renderUI(state)

	go func() {
		for i := 0; i < 4; i++ {
			s := state.activeWS.Load()
			if s == nil {
				break
			}
			if frame, ok := buildPeerPingFrame(msgPeerPing, target.IP, selfIP, time.Now().UnixNano()); ok {
				_ = s.writeBinary(frame)
			}
			time.Sleep(250 * time.Millisecond)
		}
		time.Sleep(350 * time.Millisecond)
		state.mu.RLock()
		ms := state.peerRTT[target.IP]
		state.mu.RUnlock()
		if ms > 0 {
			state.addLog(fmt.Sprintf("Result %s (%s): %d ms E2E", target.Name, target.IP, ms))
		} else {
			state.addLog(fmt.Sprintf("No reply from %s (%s)", target.Name, target.IP))
		}
		renderUI(state)
	}()
}

func main() {
	enableVirtualTerminal()

	urlFlag := flag.String("url", "", "Cloudflare Worker URL (e.g. https://cflan-switch.xxx.workers.dev)")
	passFlag := flag.String("password", "", "Virtual LAN room password")
	nameFlag := flag.String("name", "", "Device name shown to peers")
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

	wsURL, httpBase, err := normalizeURLs(rawURL, deviceName, clientID)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s[!] Invalid Worker URL: %v%s\n", ansiRed, err, ansiReset)
		pauseBeforeExit()
		os.Exit(1)
	}

	state := newAppState(httpBase, deviceName)
	state.colo = fetchWorkerColo(httpBase)

	dialHeaders := http.Header{}
	dialHeaders.Set("Authorization", "Bearer "+password)
	dialer := websocket.Dialer{
		HandshakeTimeout: 15 * time.Second,
	}

	connectOnce := func() (*wsSession, PeersPayload, int, error) {
		conn, resp, err := dialer.Dial(wsURL, dialHeaders)
		if err != nil {
			code := 0
			if resp != nil {
				code = resp.StatusCode
			}
			return nil, PeersPayload{}, code, err
		}
		_ = conn.SetReadDeadline(time.Now().Add(20 * time.Second))
		conn.SetPongHandler(func(string) error {
			_ = conn.SetReadDeadline(time.Now().Add(20 * time.Second))
			return nil
		})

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
				return &wsSession{conn: conn}, initPayload, 200, nil
			}
		}
	}

	fmt.Printf("[*] Connecting to %s ...\n", httpBase)
	firstSess, initPayload, statusCode, err := connectOnce()
	if err != nil {
		if statusCode == 401 || statusCode == 403 {
			fmt.Fprintf(os.Stderr, "%s[!] Authentication failed (HTTP %d): invalid room password.%s\n", ansiRed, statusCode, ansiReset)
		} else {
			fmt.Fprintf(os.Stderr, "%s[!] Connection failed: %v%s\n", ansiRed, err, ansiReset)
		}
		pauseBeforeExit()
		os.Exit(1)
	}

	fmt.Printf("[*] Assigned virtual IP: %s. Initializing Wintun adapter %s...\n", initPayload.SelfIP, tunName)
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

	state.selfIP = initPayload.SelfIP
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

	// Single-key interactive hotkeys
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
				state.addLog("Manual reconnect requested...")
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

	// Goroutine 1: Read IP packets from Wintun -> forward over active WebSocket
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
			for i := 0; i < n; i++ {
				pktLen := sizes[i]
				if pktLen < 20 {
					continue
				}
				pkt := bufs[i][offset : offset+pktLen]
				if pkt[0]>>4 != 4 {
					continue
				}
				frame := make([]byte, 1+pktLen)
				frame[0] = msgPacket
				copy(frame[1:], pkt)
				if err := sess.writeBinary(frame); err == nil {
					state.txPackets.Add(1)
					state.txBytes.Add(uint64(pktLen))
				}
			}
		}
	}()

	// Helper to run read loop on an active session until disconnect
	runSessionLoop := func(sess *wsSession) error {
		const offset = 16
		writeBuf := make([]byte, offset+tunMTU+128)
		sessionDone := make(chan struct{})
		defer close(sessionDone)

		// Per-session heartbeat (2s app ping + WS control ping + 3s peer ping)
		go func() {
			pingFrame := make([]byte, 9)
			pingFrame[0] = msgPing
			hbTicker := time.NewTicker(2 * time.Second)
			peerTicker := time.NewTicker(3 * time.Second)
			defer hbTicker.Stop()
			defer peerTicker.Stop()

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
					binary.BigEndian.PutUint64(pingFrame[1:9], uint64(time.Now().UnixNano()))
					if err := sess.writeBinary(pingFrame); err != nil {
						sess.close()
						return
					}
					if err := sess.writePingControl(); err != nil {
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
			_ = sess.conn.SetReadDeadline(time.Now().Add(20 * time.Second))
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
					state.peers = payload.Peers
					state.mu.Unlock()

					if payload.SelfIP != prevIP && payload.SelfIP != "" {
						_ = configureWindowsIP(tunName, payload.SelfIP)
						state.addLog(fmt.Sprintf("Virtual IP updated to %s", payload.SelfIP))
					} else if len(payload.Peers) != prevCount {
						state.addLog(fmt.Sprintf("Peers online: %d", len(payload.Peers)))
					}
					pingAllPeers(state)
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
					// Swap dst/src and reply with MSG_PEER_PONG keeping original timestamp
					reply := make([]byte, 17)
					reply[0] = msgPeerPong
					copy(reply[1:5], data[5:9])
					copy(reply[5:9], data[1:5])
					copy(reply[9:17], data[9:17])
					_ = sess.writeBinary(reply)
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
				}
			}
		}
	}

	// Main resilient connection loop (auto-reconnects forever until user quits)
	currentSess := firstSess
	backoff := time.Second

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

		state.mu.Lock()
		state.statusText = fmt.Sprintf("RECONNECTING (%v)", backoff)
		state.mu.Unlock()
		state.addLog(fmt.Sprintf("Disconnected (%v). Reconnecting...", err))
		renderUI(state)

		for {
			select {
			case <-stopCh:
				fmt.Println("\n[*] Disconnected. Virtual adapter closed.")
				return
			case <-time.After(backoff):
			}

			sess, payload, code, dialErr := connectOnce()
			if dialErr != nil {
				if code == 401 || code == 403 {
					state.addLog("Auth rejected (invalid password). Exiting.")
					renderUI(state)
					shutdown()
					pauseBeforeExit()
					return
				}
				if backoff < 5*time.Second {
					backoff += time.Second
				}
				state.mu.Lock()
				state.statusText = fmt.Sprintf("RETRY IN %v", backoff)
				state.mu.Unlock()
				state.addLog(fmt.Sprintf("Reconnect failed: %v", dialErr))
				renderUI(state)
				continue
			}

			backoff = time.Second
			state.mu.Lock()
			prevIP := state.selfIP
			state.selfIP = payload.SelfIP
			state.peers = payload.Peers
			state.connectedAt = time.Now()
			state.statusText = "ONLINE"
			state.mu.Unlock()

			if payload.SelfIP != prevIP && payload.SelfIP != "" {
				_ = configureWindowsIP(tunName, payload.SelfIP)
			}

			state.connected.Store(true)
			state.activeWS.Store(sess)
			state.addLog(fmt.Sprintf("Reconnected (%s)", payload.SelfIP))
			currentSess = sess
			break
		}
	}
}
