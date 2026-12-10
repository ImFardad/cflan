package main

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"math/big"
	"net"

	utls "github.com/refraction-networking/utls"
)

func randInt(max int) int {
	if max <= 1 {
		return 0
	}
	n, err := rand.Int(rand.Reader, big.NewInt(int64(max)))
	if err != nil {
		return max / 2
	}
	return int(n.Int64())
}

func dialTLSWithMode(ctx context.Context, rawConn net.Conn, serverName, mode string) (net.Conn, error) {
	if mode == "std" {
		tlsConn := tls.Client(rawConn, &tls.Config{
			ServerName: serverName,
			NextProtos: []string{"http/1.1"},
		})
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			_ = rawConn.Close()
			return nil, err
		}
		return tlsConn, nil
	}

	spec, err := utls.UTLSIdToSpec(utls.HelloChrome_Auto)
	if err != nil {
		_ = rawConn.Close()
		return nil, err
	}
	for _, ext := range spec.Extensions {
		if alpn, ok := ext.(*utls.ALPNExtension); ok {
			alpn.AlpnProtocols = []string{"http/1.1"}
		}
	}

	uConn := utls.UClient(rawConn, &utls.Config{
		ServerName: serverName,
	}, utls.HelloCustom)
	if err := uConn.ApplyPreset(&spec); err != nil {
		_ = rawConn.Close()
		return nil, err
	}
	if err := uConn.HandshakeContext(ctx); err != nil {
		_ = rawConn.Close()
		return nil, err
	}
	return uConn, nil
}
