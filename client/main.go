package main

import (
	"bufio"
	_ "embed"
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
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
	msgPacket = 0x01
	msgPeers  = 0x02
	msgPing   = 0x03
	msgPong   = 0x04

	tunName = "cflan0"
	tunMTU  = 1420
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

type AppState struct {
	mu        sync.RWMutex
	workerURL string
	selfIP    string
	selfName  string
	peers     []PeerMeta
	rttMs     int64
	txPackets atomic.Uint64
	rxPackets atomic.Uint64
	connected atomic.Bool
}

func isAdmin() bool {
	cmd := exec.Command("net", "session")
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	return cmd.Run() == nil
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

func normalizeWSURL(raw, deviceName string) (string, error) {
	raw = strings.TrimSpace(raw)
	if !strings.Contains(raw, "://") {
		raw = "wss://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", err
	}
	switch u.Scheme {
	case "https":
		u.Scheme = "wss"
	case "http":
		u.Scheme = "ws"
	case "wss", "ws":
	default:
		return "", fmt.Errorf("unsupported URL scheme: %s", u.Scheme)
	}
	if u.Path == "" || u.Path == "/" {
		u.Path = "/ws"
	}
	q := u.Query()
	q.Set("name", deviceName)
	u.RawQuery = q.Encode()
	return u.String(), nil
}

func promptIfEmpty(val, label string) string {
	if strings.TrimSpace(val) != "" {
		return strings.TrimSpace(val)
	}
	reader := bufio.NewReader(os.Stdin)
	for {
		fmt.Printf("%s: ", label)
		line, _ := reader.ReadString('\n')
		line = strings.TrimSpace(line)
		if line != "" {
			return line
		}
	}
}

func renderUI(state *AppState) {
	state.mu.RLock()
	selfIP := state.selfIP
	selfName := state.selfName
	workerURL := state.workerURL
	rtt := state.rttMs
	peers := make([]PeerMeta, len(state.peers))
	copy(peers, state.peers)
	state.mu.RUnlock()

	status := "DISCONNECTED"
	if state.connected.Load() {
		status = "CONNECTED"
	}

	// Clear screen and move cursor home (works in Windows Terminal & modern PowerShell)
	fmt.Print("\033[H\033[2J")
	fmt.Println("============================================================")
	fmt.Println("  cflan - Cloudflare Workers Virtual LAN")
	fmt.Println("============================================================")
	fmt.Printf("  Status       : %s\n", status)
	fmt.Printf("  Worker       : %s\n", workerURL)
	fmt.Printf("  Device Name  : %s\n", selfName)
	fmt.Printf("  Your LAN IP  : %s\n", selfIP)
	if rtt > 0 {
		fmt.Printf("  Worker Ping  : %d ms (est. peer-to-peer: ~%d ms)\n", rtt, rtt*2)
	} else {
		fmt.Printf("  Worker Ping  : measuring...\n")
	}
	fmt.Printf("  Packets      : TX %d | RX %d\n", state.txPackets.Load(), state.rxPackets.Load())
	fmt.Println("------------------------------------------------------------")
	fmt.Printf("  %-4s %-24s %-16s %s\n", "#", "DEVICE", "VIRTUAL IP", "ROLE")
	fmt.Println("  --------------------------------------------------------")
	for i, p := range peers {
		role := "Peer"
		if p.IP == selfIP {
			role = "You"
		}
		fmt.Printf("  %-4d %-24s %-16s %s\n", i+1, p.Name, p.IP, role)
	}
	fmt.Println("------------------------------------------------------------")
	fmt.Println("  Press Ctrl+C to disconnect and remove virtual adapter.")
}

func main() {
	urlFlag := flag.String("url", "", "Cloudflare Worker URL (e.g. https://cflan-switch.xxx.workers.dev)")
	passFlag := flag.String("password", "", "Virtual LAN room password")
	nameFlag := flag.String("name", "", "Device name shown to peers")
	flag.Parse()

	if !isAdmin() {
		fmt.Fprintln(os.Stderr, "[!] Administrator privileges required to create the virtual network adapter.")
		fmt.Fprintln(os.Stderr, "    Please open PowerShell/Terminal as Administrator and run cflan again.")
		os.Exit(1)
	}

	if err := ensureWintunDLL(); err != nil {
		fmt.Fprintf(os.Stderr, "[!] Failed to extract wintun.dll: %v\n", err)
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

	rawURL := promptIfEmpty(*urlFlag, "Worker URL (e.g. https://cflan-switch.xxx.workers.dev)")
	password := promptIfEmpty(*passFlag, "Room Password")

	wsURL, err := normalizeWSURL(rawURL, deviceName)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[!] Invalid Worker URL: %v\n", err)
		os.Exit(1)
	}

	fmt.Printf("[*] Connecting to %s ...\n", rawURL)
	headers := http.Header{}
	headers.Set("Authorization", "Bearer "+password)

	dialer := websocket.Dialer{
		HandshakeTimeout: 15 * time.Second,
	}
	conn, resp, err := dialer.Dial(wsURL, headers)
	if err != nil {
		if resp != nil {
			fmt.Fprintf(os.Stderr, "[!] Connection rejected (HTTP %d): %v\n", resp.StatusCode, err)
		} else {
			fmt.Fprintf(os.Stderr, "[!] Connection failed: %v\n", err)
		}
		os.Exit(1)
	}
	defer conn.Close()

	// Wait for initial peer assignment frame to learn our assigned IP
	var initPayload PeersPayload
	for {
		msgType, data, err := conn.ReadMessage()
		if err != nil {
			fmt.Fprintf(os.Stderr, "[!] Failed reading initial assignment: %v\n", err)
			os.Exit(1)
		}
		if msgType == websocket.BinaryMessage && len(data) > 1 && data[0] == msgPeers {
			if err := json.Unmarshal(data[1:], &initPayload); err != nil {
				fmt.Fprintf(os.Stderr, "[!] Invalid peer list payload: %v\n", err)
				os.Exit(1)
			}
			break
		}
	}

	fmt.Printf("[*] Assigned virtual IP: %s. Creating adapter %s...\n", initPayload.SelfIP, tunName)
	dev, err := tun.CreateTUN(tunName, tunMTU)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[!] Failed to create Wintun adapter: %v\n", err)
		os.Exit(1)
	}
	defer dev.Close()

	if err := configureWindowsIP(tunName, initPayload.SelfIP); err != nil {
		fmt.Fprintf(os.Stderr, "[!] %v\n", err)
		os.Exit(1)
	}

	state := &AppState{
		workerURL: rawURL,
		selfIP:    initPayload.SelfIP,
		selfName:  deviceName,
		peers:     initPayload.Peers,
	}
	state.connected.Store(true)

	var wsWriteMu sync.Mutex
	writeWS := func(data []byte) error {
		wsWriteMu.Lock()
		defer wsWriteMu.Unlock()
		return conn.WriteMessage(websocket.BinaryMessage, data)
	}

	stopCh := make(chan struct{})
	var stopOnce sync.Once
	shutdown := func() {
		stopOnce.Do(func() {
			state.connected.Store(false)
			close(stopCh)
			_ = conn.Close()
			_ = dev.Close()
		})
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sigCh
		shutdown()
	}()

	// Goroutine 1: Read IP packets from Wintun -> send over WebSocket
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
				shutdown()
				return
			}
			for i := 0; i < n; i++ {
				pktLen := sizes[i]
				if pktLen < 20 {
					continue
				}
				pkt := bufs[i][offset : offset+pktLen]
				// Only forward IPv4 packets
				if pkt[0]>>4 != 4 {
					continue
				}
				frame := make([]byte, 1+pktLen)
				frame[0] = msgPacket
				copy(frame[1:], pkt)
				if err := writeWS(frame); err != nil {
					shutdown()
					return
				}
				state.txPackets.Add(1)
			}
		}
	}()

	// Goroutine 2: Read WebSocket frames -> inject into Wintun or update UI
	go func() {
		const offset = 16
		writeBuf := make([]byte, offset+tunMTU+128)
		for {
			msgType, data, err := conn.ReadMessage()
			if err != nil {
				shutdown()
				return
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
					shutdown()
					return
				}
				state.rxPackets.Add(1)
			case msgPeers:
				var payload PeersPayload
				if err := json.Unmarshal(data[1:], &payload); err == nil {
					state.mu.Lock()
					state.selfIP = payload.SelfIP
					state.peers = payload.Peers
					state.mu.Unlock()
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
			}
		}
	}()

	// Goroutine 3: Periodic ping + UI refresh
	go func() {
		pingFrame := make([]byte, 9)
		pingFrame[0] = msgPing
		ticker := time.NewTicker(2 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-stopCh:
				return
			case <-ticker.C:
				binary.BigEndian.PutUint64(pingFrame[1:9], uint64(time.Now().UnixNano()))
				if err := writeWS(pingFrame); err != nil {
					shutdown()
					return
				}
				renderUI(state)
			}
		}
	}()

	renderUI(state)
	<-stopCh
	fmt.Println("\n[*] Disconnected. Virtual adapter closed.")
}
