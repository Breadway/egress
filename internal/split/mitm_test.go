package split

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"sync/atomic"
	"testing"
	"time"
)

func TestInterceptorCAAndLeaf(t *testing.T) {
	dir := t.TempDir()
	first, err := LoadOrCreateInterceptor(dir)
	if err != nil {
		t.Fatal(err)
	}
	second, err := LoadOrCreateInterceptor(dir)
	if err != nil {
		t.Fatal(err)
	}
	if first.Fingerprint() != second.Fingerprint() {
		t.Fatal("CA changed between loads")
	}
	if !first.cert.IsCA {
		t.Fatal("certificate is not a CA")
	}

	roots := x509.NewCertPool()
	roots.AddCert(first.cert)
	for _, host := range []string{"example.com", "203.0.113.9"} {
		cfg, err := first.ServerConfig(host)
		if err != nil {
			t.Fatalf("%s: %v", host, err)
		}
		if len(cfg.Certificates) != 1 || cfg.Certificates[0].Leaf == nil {
			t.Fatalf("%s: no leaf certificate", host)
		}
		leaf := cfg.Certificates[0].Leaf
		if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots}); err != nil {
			t.Fatalf("%s: chain: %v", host, err)
		}
		if err := leaf.VerifyHostname(host); err != nil {
			t.Fatalf("%s: hostname: %v", host, err)
		}
	}
}

func TestResponseBlockSignature(t *testing.T) {
	if got := responseBlockSignature(200, "Web Filter Violation", []byte(fortigateBlockPage), ""); got != "fortigate" {
		t.Fatalf("body signature = %q, want fortigate", got)
	}
	if got := responseBlockSignature(302, "", nil, "https://blocked.fortinet.com/blocked"); got != "fortigate" {
		t.Fatalf("location signature = %q, want fortigate", got)
	}
	if got := responseBlockSignature(200, "Example", []byte("<html>hello</html>"), ""); got != "" {
		t.Fatalf("ordinary signature = %q, want empty", got)
	}
}

// A blocked request is retried through the exit and the user gets the real
// page, while the host is recorded as blocked for the next connection.
func TestForwardMITMRetriesBlockPage(t *testing.T) {
	upstreamCA, err := LoadOrCreateInterceptor(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	upstreamCfg, err := upstreamCA.ServerConfig("example.com")
	if err != nil {
		t.Fatal(err)
	}
	upstreamPool := x509.NewCertPool()
	upstreamPool.AddCert(upstreamCA.cert)

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tlsListener := tls.NewListener(listener, upstreamCfg)
	t.Cleanup(func() { _ = tlsListener.Close() })
	var requests int32
	go func() {
		for {
			conn, err := tlsListener.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				br := bufio.NewReader(conn)
				req, err := http.ReadRequest(br)
				if err != nil {
					return
				}
				_ = req.Body.Close()
				n := atomic.AddInt32(&requests, 1)
				body := "<html><body>the real page</body></html>"
				if n == 1 {
					body = fortigateBlockPage
				}
				fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
			}(conn)
		}
	}()

	ca, err := LoadOrCreateInterceptor(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	serverCfg, err := ca.ServerConfig("example.com")
	if err != nil {
		t.Fatal(err)
	}
	clientRaw, serverRaw := net.Pipe()
	tlsServer := tls.Server(serverRaw, serverCfg)
	roots := x509.NewCertPool()
	roots.AddCert(ca.cert)
	tlsClient := tls.Client(clientRaw, &tls.Config{
		ServerName: "example.com",
		RootCAs:    roots,
		NextProtos: []string{"http/1.1"},
		MinVersion: tls.VersionTLS12,
	})
	errc := make(chan error, 2)
	go func() { errc <- tlsServer.Handshake() }()
	go func() { errc <- tlsClient.Handshake() }()
	for i := 0; i < 2; i++ {
		if err := <-errc; err != nil {
			t.Fatal(err)
		}
	}

	profileDir := t.TempDir()
	p := NewProxy("test-net", profileDir, "127.0.0.1:0", "", "", "", log.New(io.Discard, "", 0))
	p.probe = func(context.Context, string, ProbeOptions) ProbeResult {
		return ProbeResult{State: StateAllowed}
	}
	p.tunnelUp = func() bool { return false }
	p.upstreamRoots = upstreamPool
	dialUpstream := func(context.Context, string, string) (net.Conn, error) {
		return net.Dial("tcp", listener.Addr().String())
	}
	p.dial = dialUpstream
	p.socksDial = func(context.Context, string, string, string, string) (net.Conn, error) {
		return net.Dial("tcp", listener.Addr().String())
	}
	p.SetInterceptor(ca)
	var blockedHost, blockedEvidence string
	p.SetBlockCallback(func(obs BlockObservation) {
		blockedHost, blockedEvidence = obs.Host, obs.Evidence
	})

	req := &http.Request{
		Method:     http.MethodGet,
		URL:        &url.URL{Path: "/naruto-x-boruto-ultimate-ninja-storm-connections-free-download/"},
		Host:       "example.com",
		Header:     http.Header{},
		Proto:      "HTTP/1.1",
		ProtoMajor: 1,
		ProtoMinor: 1,
		Body:       http.NoBody,
	}
	_ = tlsClient.SetDeadline(time.Now().Add(10 * time.Second))
	done := make(chan error, 1)
	go func() {
		_, err := p.forwardMITM(tlsServer, req, "example.com", listener.Addr().String())
		done <- err
	}()
	resp, err := http.ReadResponse(bufio.NewReader(tlsClient), req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "<html><body>the real page</body></html>" {
		t.Fatalf("body = %q, want the retried page", body)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if got := atomic.LoadInt32(&requests); got != 2 {
		t.Fatalf("upstream requests = %d, want the block page then the retry", got)
	}
	p.mu.Lock()
	entry := p.profile.Entries["example.com"]
	p.mu.Unlock()
	if entry.State != StateBlocked {
		t.Fatalf("example.com state = %q, want blocked", entry.State)
	}
	if blockedHost != "example.com" || blockedEvidence == "" {
		t.Fatalf("block callback = %q %q, want the host and evidence", blockedHost, blockedEvidence)
	}
}

// An empty POST can still have a side effect, so only idempotent methods are
// replayed after a block page.
func TestRetrySafeOnlyForIdempotentMethods(t *testing.T) {
	cases := []struct {
		method string
		body   []byte
		want   bool
	}{
		{"GET", nil, true},
		{"HEAD", []byte("x"), true},
		{"OPTIONS", nil, true},
		{"POST", nil, false},
		{"PATCH", nil, false},
		{"DELETE", nil, false},
		{"PUT", []byte("x"), false},
	}
	for _, tc := range cases {
		req, _ := http.NewRequest(tc.method, "https://example.com/", nil)
		if got := retrySafe(req, tc.body); got != tc.want {
			t.Errorf("%s body=%d: %v, want %v", tc.method, len(tc.body), got, tc.want)
		}
	}
}

func TestPathBlockCacheIsBoundedAndExpires(t *testing.T) {
	p := &Proxy{pathBlocks: map[string]time.Time{}}
	p.recordPathBlock("example.com", "/blocked")
	if !p.pathIsBlocked("example.com", "/blocked") {
		t.Fatal("recorded path not blocked")
	}
	if p.pathIsBlocked("example.com", "/other") {
		t.Fatal("other path blocked")
	}
	p.mu.Lock()
	p.pathBlocks[pathKey("example.com", "/blocked")] = time.Now().Add(-time.Second)
	p.mu.Unlock()
	if p.pathIsBlocked("example.com", "/blocked") {
		t.Fatal("expired path still blocked")
	}
	for i := 0; i < maxPathBlocks+10; i++ {
		p.recordPathBlock("h", fmt.Sprintf("/%d", i))
	}
	p.mu.Lock()
	n := len(p.pathBlocks)
	p.mu.Unlock()
	if n > maxPathBlocks {
		t.Fatalf("cache grew to %d, want at most %d", n, maxPathBlocks)
	}
}
