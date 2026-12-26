package split

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestInterceptedWebSocketCarriesDataAndCloses(t *testing.T) {
	upstreamCA, err := LoadOrCreateInterceptor(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := upstreamCA.ServerConfig("example.com")
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		br := bufio.NewReader(conn)
		if _, err := http.ReadRequest(br); err != nil {
			return
		}
		// The first frame arrives with the headers, as servers often send it.
		_, _ = io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\nhello")
		buf := make([]byte, 4)
		if _, err := io.ReadFull(br, buf); err == nil {
			_, _ = conn.Write(buf)
		}
	}()

	ca, err := LoadOrCreateInterceptor(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	p := NewProxy("test-net", t.TempDir(), "127.0.0.1:0", "", "", "", log.New(io.Discard, "", 0))
	p.probe = func(context.Context, string, ProbeOptions) ProbeResult { return ProbeResult{State: StateAllowed} }
	p.dial = func(context.Context, string, string) (net.Conn, error) { return net.Dial("tcp", ln.Addr().String()) }
	p.upstreamRoots = x509.NewCertPool()
	p.upstreamRoots.AddCert(upstreamCA.cert)
	p.SetInterceptor(ca)
	srv := httptest.NewServer(p.handler())
	defer srv.Close()

	raw, err := net.Dial("tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = io.WriteString(raw, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
	const established = "HTTP/1.1 200 Connection established\r\n\r\n"
	if _, err := io.ReadFull(raw, make([]byte, len(established))); err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca.cert)
	client := tls.Client(raw, &tls.Config{ServerName: "example.com", RootCAs: roots})
	_, _ = io.WriteString(client, "GET /socket HTTP/1.1\r\nHost: example.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")

	br := bufio.NewReader(client)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatalf("the upgrade never completed: %v", err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	if _, err := io.WriteString(client, "ping"); err != nil {
		t.Fatal(err)
	}
	// ReadAll returning also proves the server closing reaches the browser.
	got, err := io.ReadAll(br)
	if err != nil || string(got) != "helloping" {
		t.Fatalf("data = %q, err = %v", got, err)
	}
}
