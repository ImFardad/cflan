package main

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"math/big"
	"net"
	"time"

	utls "github.com/refraction-networking/utls"
)

// fragmentConn splits only the initial TLS ClientHello write into small TCP segments
// to evade stateless/linear SNI DPI inspection, then passes all subsequent writes directly.
type fragmentConn struct {
	net.Conn
	fragmented bool
}

func (f *fragmentConn) Write(b []byte) (int, error) {
	if f.fragmented || len(b) <= 24 {
		return f.Conn.Write(b)
	}
	f.fragmented = true

	total := 0
	offset := 0
	for offset < len(b) {
		chunkSize := 16 + randInt(13) // 16..28 bytes per TCP segment
		if offset+chunkSize > len(b) {
			chunkSize = len(b) - offset
		}
		n, err := f.Conn.Write(b[offset : offset+chunkSize])
		total += n
		if err != nil {
			return total, err
		}
		offset += chunkSize
		if offset < len(b) {
			time.Sleep(time.Duration(1+randInt(3)) * time.Millisecond)
		}
	}
	return total, nil
}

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
	useFrag := mode == "utls-frag" || mode == "std-frag"
	useUTLS := mode == "utls-frag" || mode == "utls"

	transportConn := rawConn
	if useFrag {
		transportConn = &fragmentConn{Conn: rawConn}
	}

	if !useUTLS {
		tlsConn := tls.Client(transportConn, &tls.Config{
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

	uConn := utls.UClient(transportConn, &utls.Config{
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
