package wgtunnel

import (
	"context"
	"log"
	"net"
	"net/http/httptest"
	"net/url"
	"os"
	"testing"
	"time"

	"egress/internal/core"
)

func TestFrameRoundTrip(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()

	payloads := [][]byte{[]byte("wireguard datagram"), nil, make([]byte, 1400)}
	go func() {
		for _, p := range payloads {
			if err := WriteFrame(client, p); err != nil {
				t.Error(err)
				return
			}
		}
	}()
	buf := make([]byte, MaxDatagram)
	for i, want := range payloads {
		got, err := ReadFrame(server, buf)
		if err != nil {
			t.Fatalf("frame %d: %v", i, err)
		}
		if len(got) != len(want) {
			t.Fatalf("frame %d: %d bytes, want %d", i, len(got), len(want))
		}
	}
}

// udpEcho answers every datagram with the same payload.
func udpEcho(t *testing.T) (string, func()) {
	t.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		buf := make([]byte, MaxDatagram)
		for {
			n, addr, rerr := conn.ReadFromUDP(buf)
			if rerr != nil {
				return
			}
			_, _ = conn.WriteToUDP(buf[:n], addr)
		}
	}()
	return conn.LocalAddr().String(), func() { conn.Close() }
}

// The upgrade path has to carry a real datagram end to end: client UDP socket,
// framed over a TCP upgrade, server, UDP echo, and back. This is the path
// WireGuard uses, minus the TLS wrapper that production adds.
// A tunnel drop takes the DoH listener with it, because that listener needs
// the tunnel to reach the public resolver. The control relay must still find
// the seeded Aegis address instead of failing forever.
func TestResolveFallsBackToSeededControlAddress(t *testing.T) {
	logger := log.New(os.Stderr, "test: ", 0)
	// Port 1 is not a DNS server, so the lookup must fail and take the fallback.
	tun := NewWithOptions(Options{
		Host:           "dns.invalid",
		Fallback:       core.AegisIPv4,
		DoH:            "127.0.0.1:1",
		ResolveTimeout: 100 * time.Millisecond,
	}, logger)

	got, err := tun.resolve(context.Background())
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if got != core.AegisIPv4 {
		t.Fatalf("fallback address = %q, want %q", got, core.AegisIPv4)
	}
}

func TestResolveDoesNotPinAnUnknownHost(t *testing.T) {
	dead, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer dead.Close()

	logger := log.New(os.Stderr, "test: ", 0)
	tun := NewWithOptions(Options{
		Host:           "exit.example",
		DoH:            dead.LocalAddr().String(),
		ResolveTimeout: 100 * time.Millisecond,
	}, logger)

	if got, err := tun.resolve(context.Background()); err == nil {
		t.Fatalf("resolve returned %q for a non-control host, want an error", got)
	}
}

func TestTunnelCarriesDatagrams(t *testing.T) {
	echoAddr, stopEcho := udpEcho(t)
	defer stopEcho()

	srv := httptest.NewServer(Handler(echoAddr, "/wg-tunnel"))
	defer srv.Close()
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}

	logger := log.New(os.Stderr, "test: ", 0)
	tun := NewWithOptions(Options{
		Local: "127.0.0.1:0",
		Host:  "127.0.0.1",
		Port:  u.Port(),
		Path:  "/wg-tunnel/test",
		Plain: true,
	}, logger)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := tun.Ensure(ctx); err != nil {
		t.Fatal(err)
	}
	defer tun.Stop()

	local, err := net.ResolveUDPAddr("udp", tun.LocalAddr())
	if err != nil {
		t.Fatal(err)
	}
	client, err := net.DialUDP("udp", nil, local)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	payload := []byte("a wireguard handshake initiation")
	if _, err := client.Write(payload); err != nil {
		t.Fatal(err)
	}
	_ = client.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, MaxDatagram)
	n, err := client.Read(buf)
	if err != nil {
		t.Fatalf("no datagram came back through the relay: %v", err)
	}
	if string(buf[:n]) != string(payload) {
		t.Fatalf("got %q, want %q", buf[:n], payload)
	}
}
