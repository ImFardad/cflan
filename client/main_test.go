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
