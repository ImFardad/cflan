package main

import (
	"net"
	"strings"
	"testing"
	"time"
)

func TestShouldForwardIPv4(t *testing.T) {
	self := [4]byte{10, 66, 0, 3}

	makePkt := func(src, dst string, proto byte) []byte {
		pkt := make([]byte, 20)
		pkt[0] = 0x45
		pkt[9] = proto
		copy(pkt[12:16], net.ParseIP(src).To4())
		copy(pkt[16:20], net.ParseIP(dst).To4())
		return pkt
	}

	cases := []struct {
		name string
		pkt  []byte
		want bool
	}{
		{"unicast to peer", makePkt("10.66.0.3", "10.66.0.1", 17), true},
		{"subnet broadcast", makePkt("10.66.0.3", "10.66.0.255", 17), true},
		{"global broadcast", makePkt("10.66.0.3", "255.255.255.255", 17), true},
		{"igmp noise", makePkt("10.66.0.3", "224.0.0.22", 2), false},
		{"mdns noise", makePkt("10.66.0.3", "224.0.0.251", 17), false},
		{"ssdp noise", makePkt("10.66.0.3", "239.255.255.250", 17), false},
		{"dhcp zero src", makePkt("0.0.0.0", "255.255.255.255", 17), false},
		{"wrong src ip", makePkt("10.66.0.99", "10.66.0.1", 17), false},
	}

	for _, tc := range cases {
		if got := shouldForwardIPv4(tc.pkt, self); got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestParseTargetBaseAndURLs(t *testing.T) {
	base, explicitPort, err := parseTargetBase("https://lan.imfardad.ir", "MyPC", "cid123", "10.66.0.10")
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if explicitPort != 0 {
		t.Fatalf("expected explicitPort 0, got %d", explicitPort)
	}
	ws443 := base.wsURLForPort(443, "connA")
	if !strings.HasPrefix(ws443, "wss://lan.imfardad.ir/ws?") || !strings.Contains(ws443, "connId=connA") {
		t.Fatalf("unexpected 443 URL: %s", ws443)
	}
	ws8443 := base.wsURLForPort(8443, "connB")
	if !strings.HasPrefix(ws8443, "wss://lan.imfardad.ir:8443/ws?") || !strings.Contains(ws8443, "connId=connB") {
		t.Fatalf("unexpected 8443 URL: %s", ws8443)
	}
}

func TestDiagnosticReport(t *testing.T) {
	s := newAppState("https://lan.imfardad.ir", "TestPC", 2)
	s.setSelfIP("10.66.0.174")
	s.initTelemetry(12, "utls", []int{443, 8443})
	s.recordDialResult(443, "172.67.183.101", nil)
	s.recordDialResult(8443, "104.21.18.218", nil)
	s.addLog("Connected on :443")
	report := s.buildDiagnosticReport()
	if !strings.Contains(report, "=== cflan Diagnostic Report ===") {
		t.Fatalf("missing report header")
	}
	if !strings.Contains(report, "172.67.183.101") || !strings.Contains(report, "Per-Port Reliability") {
		t.Fatalf("missing reliability breakdown in report:\n%s", report)
	}
}

func TestPickBestLanePrefersFreshAndYoung(t *testing.T) {
	s := newAppState("https://lan.imfardad.ir", "TestPC", 3)
	now := time.Now()

	stale := &wsLane{id: 1, port: 443, createdAt: now.Add(-15 * time.Second), done: make(chan struct{}), txCh: make(chan []byte, 256)}
	stale.rttMs.Store(100)
	stale.lastPongNano.Store(now.Add(-4 * time.Second).UnixNano()) // stalled 4s ago

	fresh := &wsLane{id: 2, port: 8443, createdAt: now.Add(-3 * time.Second), done: make(chan struct{}), txCh: make(chan []byte, 256)}
	fresh.rttMs.Store(135)
	fresh.lastPongNano.Store(now.Add(-200 * time.Millisecond).UnixNano())

	s.lanes = []*wsLane{stale, fresh}
	picked := s.pickBestLane()
	if picked == nil || picked.id != 2 {
		t.Fatalf("expected fresh lane 2, got %+v", picked)
	}
}
