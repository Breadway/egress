package supervisor

import (
	"context"
	"egress/internal/core"
	"egress/internal/doh"
	"egress/internal/platform"
	"egress/internal/wstunnel"
	"log"
	"os"
	"sync"
	"testing"
	"time"
)

// repinFake lets a test change the default-route set underneath the loop, the
// way a suspend/resume or a Wi-Fi to Ethernet switch does, and records what the
// supervisor did in response.
type repinFake struct {
	mu      sync.Mutex
	routes  []platform.Route
	repins  [][2]string
	applies int
	ensures int
}

func (f *repinFake) setRoutes(routes []platform.Route) {
	f.mu.Lock()
	f.routes = routes
	f.mu.Unlock()
}

func (f *repinFake) RequirePrivilege() error { return nil }
func (f *repinFake) DefaultRoute() (string, string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.routes) == 0 {
		return "", "", nil
	}
	return f.routes[0].Iface, f.routes[0].Gateway, nil
}
func (f *repinFake) DefaultRoutes() ([]platform.Route, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]platform.Route(nil), f.routes...), nil
}
func (f *repinFake) InstallTools() error                               { return nil }
func (f *repinFake) WriteTunnelConfig(core.TunnelConfig) (bool, error) { return false, nil }
func (f *repinFake) StartTunnel() error                                { return nil }
func (f *repinFake) StopTunnel() error                                 { return nil }
func (f *repinFake) TunnelUp() bool                                    { return true }
func (f *repinFake) TunnelConfigured() bool                            { return true }
func (f *repinFake) EnsureEndpoint(string) error                       { return nil }
func (f *repinFake) RepinEndpoint(gw, iface string) error {
	f.mu.Lock()
	f.repins = append(f.repins, [2]string{gw, iface})
	f.mu.Unlock()
	return nil
}
func (f *repinFake) ApplyDNS(string, string) error {
	f.mu.Lock()
	f.applies++
	f.mu.Unlock()
	return nil
}
func (f *repinFake) EnsureDNS(string, string) error {
	f.mu.Lock()
	f.ensures++
	f.mu.Unlock()
	return nil
}
func (f *repinFake) SecureInstallDir() error               { return nil }
func (f *repinFake) InstallService(string, []string) error { return nil }
func (f *repinFake) StartService() error                   { return nil }
func (f *repinFake) StopService() error                    { return nil }
func (f *repinFake) ServiceActive() bool                   { return true }
func (f *repinFake) LivePublicKey() (string, error)        { return "", nil }
func (f *repinFake) Enable() error                         { return nil }
func (f *repinFake) Disable() error                        { return nil }
func (f *repinFake) Remove() error                         { return nil }
func (f *repinFake) Ping(string) bool                      { return true }
func (f *repinFake) WstunnelPath() (string, error)         { return "", nil }
func (f *repinFake) InstallWstunnel() (string, error)      { return "", nil }

// TestInterfaceChangeRepinsEndpoint is the sleep/resume and network-switch
// contract: when the best default route changes, the loop must re-pin the
// endpoint, re-apply DNS and reset the route index, without a service restart.
//
// A real suspend is not reproducible on the CI runner, so this simulates the
// observable effect (the route set changes under a running loop) and the
// remaining gap is recorded on the issue: an actual suspend/resume cycle and a
// real link drop still need a machine to verify.
func TestInterfaceChangeRepinsEndpoint(t *testing.T) {
	// Isolate the shared report spool so a concurrent internal/egress test
	// cannot drop a pending report into this test's temp directory.
	t.Setenv("EGRESS_SPOOL_DIR", t.TempDir())
	fake := &repinFake{routes: []platform.Route{{Iface: "wlan0", Gateway: "192.168.1.1"}}}
	resolver := doh.New("", log.New(os.Stderr, "test: ", 0))
	wst := wstunnel.NewProc("", log.New(os.Stderr, "test: ", 0))
	s := New(fake, resolver, wst, log.New(os.Stderr, "test: ", 0), true, true)
	s.Iface, s.Gateway = "wlan0", "192.168.1.1"
	s.routes = []platform.Route{{Iface: "wlan0", Gateway: "192.168.1.1"}}
	s.pinIdx = 1

	// The link comes back on a different interface and gateway, as after a
	// resume or a switch from Wi-Fi to a dock.
	fake.setRoutes([]platform.Route{{Iface: "eth0", Gateway: "192.168.2.1"}})

	ctx, cancel := context.WithTimeout(context.Background(), core.ProbeInterval+500*time.Millisecond)
	defer cancel()
	done := make(chan struct{})
	go func() { s.loop(ctx); close(done) }()
	<-ctx.Done()

	// The loop notices cancellation at the top of its select, so it can still
	// be inside a tick when the context expires. The spool is isolated and
	// FlushPendingReport is non-blocking, so the synchronous tick work here is
	// only the fake platform calls and one stat. Poll for exit with a monotonic
	// deadline scaled to that work rather than a fixed 500ms grace or a network
	// timeout bound, while still failing if the loop ignores cancellation.
	deadline := time.Now().Add(5 * time.Second)
	poll := time.NewTicker(10 * time.Millisecond)
	defer poll.Stop()
wait:
	for {
		select {
		case <-done:
			break wait
		case <-poll.C:
			if time.Now().After(deadline) {
				t.Fatal("loop did not stop within 5s after the context expired")
			}
		}
	}

	fake.mu.Lock()
	repins, applies := append([][2]string(nil), fake.repins...), fake.applies
	fake.mu.Unlock()

	want := [2]string{"192.168.2.1", "eth0"}
	found := false
	for _, r := range repins {
		if r == want {
			found = true
		}
	}
	if !found {
		t.Fatalf("endpoint was not re-pinned to %v on the interface change; repins = %v", want, repins)
	}
	if applies == 0 {
		t.Error("DNS was not re-applied after the interface change")
	}
	if s.pinIdx != 0 {
		t.Errorf("pinIdx = %d, want 0 after the route reset", s.pinIdx)
	}
	if s.Iface != "eth0" || s.Gateway != "192.168.2.1" {
		t.Errorf("interface = %s, gateway = %s, want eth0 / 192.168.2.1", s.Iface, s.Gateway)
	}
}
