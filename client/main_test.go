package main

import (
	"net"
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

func TestNormalizeURLs(t *testing.T) {
	ws, base, host, port, isTLS, err := normalizeURLs("https://cflan-switch.example.workers.dev", "MyPC", "cid123", "10.66.0.10")
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if base != "https://cflan-switch.example.workers.dev" {
		t.Fatalf("unexpected base: %s", base)
	}
	if host != "cflan-switch.example.workers.dev" || port != "443" || !isTLS {
		t.Fatalf("unexpected host/port/tls: %s %s %v", host, port, isTLS)
	}
	expectedWS := "wss://cflan-switch.example.workers.dev/ws?clientId=cid123&ip=10.66.0.10&name=MyPC"
	if ws != expectedWS {
		t.Fatalf("got ws=%s, want %s", ws, expectedWS)
	}
}
