// Test-only TLS 1.3 server for PostQuantumKexTest (CONTRACT.md §6.2 required tests).
//
// It accepts exactly ONE key-exchange group — X25519MLKEM768 ("hybrid"), X25519
// ("x25519") or SecP256r1MLKEM768 ("p256hybrid") — so a handshake with it proves which group the client offered. Built
// and started by the test itself; needs Go >= 1.24 (tls.X25519MLKEM768). Accepting
// SecP256r1MLKEM768 takes Go >= 1.26 with GODEBUG=tlssecpmlkem=1 (set by the test);
// an older Go fails every handshake in that mode.
//
// The certificate is a self-signed ECDSA P-256 CA generated in memory at start-up.
// Only the certificate is written out (to the -cert path, for the client's customCa);
// the private key never leaves this process.
//
// stdout protocol, one line each:
//
//	PORT <n>          once listening on 127.0.0.1
//	HANDSHAKE OK      per connection whose TLS handshake completed
//	HANDSHAKE FAIL    per connection whose TLS handshake failed
//
// After a successful handshake it reads the request (an HTTP request, or the
// 8-byte AMQP protocol header) and answers a minimal HTTP/1.1 200 "ok", then closes.
// It exits when its stdin is closed.
package main

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"sync"
	"time"
)

var out = struct {
	sync.Mutex
	w *bufio.Writer
}{w: bufio.NewWriter(os.Stdout)}

func say(line string) {
	out.Lock()
	defer out.Unlock()
	fmt.Fprintln(out.w, line)
	out.w.Flush()
}

func main() {
	group := flag.String("group", "hybrid", "hybrid | x25519 | p256hybrid")
	certPath := flag.String("cert", "", "where to write the PEM certificate")
	flag.Parse()

	var curve tls.CurveID
	switch *group {
	case "hybrid":
		curve = tls.X25519MLKEM768
	case "x25519":
		curve = tls.X25519
	case "p256hybrid":
		curve = tls.CurveID(0x11EB) // tls.SecP256r1MLKEM768, named from Go 1.26
	default:
		fmt.Fprintln(os.Stderr, "unknown -group", *group)
		os.Exit(2)
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(err)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: "AXIAM PQ test server"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	check(err)
	check(os.WriteFile(*certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600))

	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{curve},
		Certificates:     []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
	})
	check(err)
	say(fmt.Sprintf("PORT %d", ln.Addr().(*net.TCPAddr).Port))

	go func() {
		_, _ = io.Copy(io.Discard, os.Stdin)
		os.Exit(0)
	}()

	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go serve(c.(*tls.Conn))
	}
}

func serve(c *tls.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	if err := c.Handshake(); err != nil {
		say("HANDSHAKE FAIL")
		return
	}
	say("HANDSHAKE OK")
	var req []byte
	buf := make([]byte, 4096)
	for {
		n, err := c.Read(buf)
		req = append(req, buf[:n]...)
		if bytes.Contains(req, []byte("\r\n\r\n")) || (bytes.HasPrefix(req, []byte("AMQP")) && len(req) >= 8) || err != nil {
			break
		}
	}
	_, _ = c.Write([]byte("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"))
}

func check(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
