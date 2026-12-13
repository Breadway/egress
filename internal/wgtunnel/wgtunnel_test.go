package wgtunnel

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"log"
	"net"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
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

func TestDialUpgradeTimeoutAndCancel(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	var connsMu sync.Mutex
	var conns []net.Conn
	defer func() {
		connsMu.Lock()
		for _, c := range conns {
			_ = c.Close()
		}
		connsMu.Unlock()
	}()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			connsMu.Lock()
			conns = append(conns, c)
			connsMu.Unlock()
			// Drain request bytes and deliberately never answer the upgrade.
			go func(conn net.Conn) {
				buf := make([]byte, 512)
				_, _ = conn.Read(buf)
			}(c)
		}
	}()

	_, port, _ := net.SplitHostPort(ln.Addr().String())
	logger := log.New(io.Discard, "", 0)

	t.Run("upgrade timeout", func(t *testing.T) {
		tun := NewWithOptions(Options{
			Host:           "127.0.0.1",
			Port:           port,
			UpgradeTimeout: 80 * time.Millisecond,
			Plain:          true,
		}, logger)
		start := time.Now()
		_, _, err := tun.dial(context.Background())
		if err == nil {
			t.Fatal("expected upgrade timeout error")
		}
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("dial took %v on stalled upgrade, want ~80ms", elapsed)
		}
	})

	t.Run("context cancel", func(t *testing.T) {
		tun := NewWithOptions(Options{
			Host:           "127.0.0.1",
			Port:           port,
			UpgradeTimeout: 10 * time.Second,
			Plain:          true,
		}, logger)
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
		defer cancel()
		start := time.Now()
		_, _, err := tun.dial(ctx)
		if err == nil {
			t.Fatal("expected context cancel error")
		}
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("dial took %v after cancel, want ~60ms", elapsed)
		}
	})
}

func TestTunnelRecoversFromStalledUpgradeAndRetiresOldWriter(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	var attempt atomic.Int32
	conn2Ready := make(chan struct{})
	conn3Ready := make(chan struct{})
	var conn2Closed sync.Once
	var conn3FramesMu sync.Mutex
	var conn3Frames []string

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			n := attempt.Add(1)
			go func(conn net.Conn, id int32) {
				br := bufio.NewReader(conn)
				for {
					line, err := br.ReadString('\n')
					if err != nil {
						_ = conn.Close()
						return
					}
					if line == "\r\n" {
						break
					}
				}
				if id == 1 {
					// Stall upgrade on attempt 1 so UpgradeTimeout forces a retry.
					time.Sleep(500 * time.Millisecond)
					_ = conn.Close()
					return
				}
				resp := "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"
				if _, err := conn.Write([]byte(resp)); err != nil {
					_ = conn.Close()
					return
				}
				if id == 2 {
					close(conn2Ready)
					// Drop session 2 right after handshake so readSession fails
					// while writeSession is blocked on t.out, then attempt 3 starts.
					time.Sleep(30 * time.Millisecond)
					conn2Closed.Do(func() { _ = conn.Close() })
					return
				}
				// Attempt 3: echo every datagram frame received and record it.
				close(conn3Ready)
				buf := make([]byte, MaxDatagram)
				for {
					p, err := ReadFrame(br, buf)
					if err != nil {
						_ = conn.Close()
						return
					}
					if len(p) == 0 {
						continue
					}
					conn3FramesMu.Lock()
					conn3Frames = append(conn3Frames, string(p))
					conn3FramesMu.Unlock()
					_ = WriteFrame(conn, p)
				}
			}(c, n)
		}
	}()

	_, port, _ := net.SplitHostPort(ln.Addr().String())
	tun := NewWithOptions(Options{
		Local:          "127.0.0.1:0",
		Host:           "127.0.0.1",
		Port:           port,
		Path:           "/wg-tunnel/test",
		UpgradeTimeout: 80 * time.Millisecond,
		ReconnectDelay: 20 * time.Millisecond,
		Plain:          true,
	}, log.New(io.Discard, "", 0))

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := tun.Ensure(ctx); err != nil {
		t.Fatal(err)
	}
	defer tun.Stop()

	select {
	case <-conn2Ready:
	case <-time.After(3 * time.Second):
		t.Fatal("attempt 2 did not connect after stalled attempt 1 timed out")
	}
	select {
	case <-conn3Ready:
	case <-time.After(3 * time.Second):
		t.Fatal("attempt 3 did not connect after session 2 dropped")
	}

	local, err := net.ResolveUDPAddr("udp", tun.LocalAddr())
	if err != nil {
		t.Fatal(err)
	}
	client, err := net.DialUDP("udp", nil, local)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	const count = 15
	_ = client.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, MaxDatagram)
	for i := 0; i < count; i++ {
		msg := fmt.Sprintf("pkt-%02d", i)
		if _, err := client.Write([]byte(msg)); err != nil {
			t.Fatal(err)
		}
		n, err := client.Read(buf)
		if err != nil {
			t.Fatalf("packet %d lost or timed out: %v", i, err)
		}
		if string(buf[:n]) != msg {
			t.Fatalf("packet %d = %q, want %q", i, buf[:n], msg)
		}
	}

	conn3FramesMu.Lock()
	gotCount := len(conn3Frames)
	gotJoined := strings.Join(conn3Frames, ",")
	conn3FramesMu.Unlock()
	if gotCount != count {
		t.Fatalf("session 3 received %d frames (%s), want all %d (retired writer stole packets)", gotCount, gotJoined, count)
	}
}
