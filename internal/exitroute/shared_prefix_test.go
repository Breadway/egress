package exitroute

import (
	"context"
	"crypto/x509"
	"net"
	"testing"
	"time"
)

func TestReleaseKeepsAPrefixAnotherSiteNeeds(t *testing.T) {
	h := newHarness(t, Exit{ID: "hestia", PubKey: "k1", Enabled: true})
	const shared, own = "151.101.1.0/24", "151.101.2.0/24"
	h.l.assign([]string{shared, own}, "hestia")
	h.l.state.Sites["needs-exit.example"] = Site{Prefixes: []string{shared}, State: SiteExit, Exit: "hestia"}

	site := h.l.decide(context.Background(), resolved{
		domain: "cloud.example", prefixes: []string{shared, own}, cloud: ProbeResult{Handshake: true},
	}, nil, time.Now())
	if site.State != SiteCloud {
		t.Fatalf("state = %s", site.State)
	}
	if h.l.state.Assignments[shared] != "hestia" || !h.routes[shared] {
		t.Fatal("the shared prefix was taken from the site that needs it")
	}
	if _, ok := h.l.state.Assignments[own]; ok {
		t.Fatal("the unshared prefix was not released")
	}
}

func TestProbeGivesUpOnASilentServer(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	h := newHarness(t)
	h.l.opts.Timeout = 50 * time.Millisecond
	done := make(chan struct{})
	go func() {
		h.l.probeConn(context.Background(), client, "example.com")
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("the probe never returned")
	}
}

func TestUntrustedIssuerIsNotProofOfThePath(t *testing.T) {
	if nameMismatch(x509.UnknownAuthorityError{}) {
		t.Fatal("an intercepted handshake counted as reaching the site")
	}
	if !nameMismatch(x509.HostnameError{Certificate: &x509.Certificate{}}) {
		t.Fatal("a certificate for another name still proves the path")
	}
}
