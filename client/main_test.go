package main

import (
	"net"
	"strings"
	"testing"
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
	s.initTelemetry(12, "utls-frag", []int{443, 8443})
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

func TestFragmentConn(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	fc := &fragmentConn{Conn: c1}
	payload := make([]byte, 100)
	for i := range payload {
		payload[i] = byte(i)
	}

	var chunks int
	done := make(chan []byte, 1)
	go func() {
		var got []byte
		buf := make([]byte, 256)
		for len(got) < len(payload) {
			n, err := c2.Read(buf)
			if err != nil {
				break
			}
			chunks++
			got = append(got, buf[:n]...)
		}
		done <- got
	}()

	n, err := fc.Write(payload)
	if err != nil || n != len(payload) {
		t.Fatalf("Write failed: n=%d err=%v", n, err)
	}
	got := <-done
	if len(got) != len(payload) {
		t.Fatalf("got %d bytes, want %d", len(got), len(payload))
	}
	if chunks < 3 {
		t.Fatalf("expected fragmented first write (>=3 chunks), got %d", chunks)
	}
}
