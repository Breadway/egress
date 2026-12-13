package supervisor

import (
	"context"
	"io"
	"log"
	"net"
	"sync"
	"testing"

	"egress/internal/core"
	"egress/internal/doh"
	"egress/internal/platform"
	"egress/internal/split"
	"egress/internal/wstunnel"
)

type identityFakePlat struct {
	routes []platform.Route
}

func (f *identityFakePlat) RequirePrivilege() error                           { return nil }
func (f *identityFakePlat) DefaultRoute() (string, string, error)             { return "wlan0", "192.168.1.1", nil }
func (f *identityFakePlat) DefaultRoutes() ([]platform.Route, error)          { return f.routes, nil }
func (f *identityFakePlat) InstallTools() error                               { return nil }
func (f *identityFakePlat) WriteTunnelConfig(core.TunnelConfig) (bool, error) { return false, nil }
func (f *identityFakePlat) StartTunnel() error                                { return nil }
func (f *identityFakePlat) StopTunnel() error                                 { return nil }
func (f *identityFakePlat) TunnelUp() bool                                    { return true }
func (f *identityFakePlat) TunnelConfigured() bool                            { return true }
func (f *identityFakePlat) EnsureEndpoint(string) error                       { return nil }
func (f *identityFakePlat) RepinEndpoint(string, string) error                { return nil }
func (f *identityFakePlat) ApplyDNS(string, string) error                     { return nil }
func (f *identityFakePlat) EnsureDNS(string, string) error                    { return nil }
func (f *identityFakePlat) SecureInstallDir() error                           { return nil }
func (f *identityFakePlat) InstallService(string, []string) error             { return nil }
func (f *identityFakePlat) StartService() error                               { return nil }
func (f *identityFakePlat) StopService() error                                { return nil }
func (f *identityFakePlat) ServiceActive() bool                               { return true }
func (f *identityFakePlat) LivePublicKey() (string, error)                    { return "", nil }
func (f *identityFakePlat) Enable() error                                     { return nil }
func (f *identityFakePlat) Disable() error                                    { return nil }
func (f *identityFakePlat) Remove() error                                     { return nil }
func (f *identityFakePlat) Ping(string) bool                                  { return true }
func (f *identityFakePlat) WstunnelPath() (string, error)                     { return "", nil }
func (f *identityFakePlat) InstallWstunnel() (string, error)                  { return "", nil }

// TestSupervisorRefreshesSplitIdentityWithoutRouteChange verifies EGRESS-325:
// when the active interface and gateway IP stay identical (e.g. wlan0 /
// 192.168.1.1) across a Wi-Fi change, refreshIdentity switches the split
// controller to the new network's profile instead of keeping the old profile
// and routes active.
func TestSupervisorRefreshesSplitIdentityWithoutRouteChange(t *testing.T) {
	dir := t.TempDir()
	logger := log.New(io.Discard, "", 0)
	splitter := split.NewTestController(dir, "net-alpha", "wlan0", nil, logger)
	t.Cleanup(splitter.WaitProbesForTest)

	fake := &identityFakePlat{routes: []platform.Route{{Iface: "wlan0", Gateway: "192.168.1.1"}}}
	resolver := doh.New("192.168.1.1", logger)
	wst := wstunnel.NewProc("", logger)

	var mu sync.Mutex
	activeID := "net-alpha"
	activeAliases := []string{"unknown|192.168.1.1", "Alpha|192.168.1.1"}

	s := New(fake, resolver, wst, logger, true, true)
	s.Iface, s.Gateway = "wlan0", "192.168.1.1"
	s.routes = append([]platform.Route(nil), fake.routes...)
	s.Split = splitter
	s.splitNetwork = "net-alpha"
	s.NetworkID = func(iface, gateway string) (string, []string) {
		mu.Lock()
		defer mu.Unlock()
		return activeID, append([]string(nil), activeAliases...)
	}

	splitter.SetResolveForTest(func(context.Context, string) ([]net.IP, error) {
		return []net.IP{net.IPv4(198, 51, 100, 10)}, nil
	})
	splitter.MarkBlocked("alpha-only.example", "ip-rejected")
	if s.refreshIdentity() {
		t.Fatal("refreshIdentity switched while network stayed net-alpha")
	}
	if _, domains := splitter.StatusSnapshot(); len(domains) != 1 || domains[0].Name != "alpha-only.example" {
		t.Fatalf("net-alpha snapshot = %+v, want [alpha-only.example]", domains)
	}

	// Switch to net-beta while wlan0 and 192.168.1.1 stay unchanged.
	mu.Lock()
	activeID = "net-beta"
	activeAliases = []string{"unknown|192.168.1.1", "Beta|192.168.1.1"}
	mu.Unlock()

	if !s.refreshIdentity() {
		t.Fatal("refreshIdentity did not detect the network identity change on unchanged iface/gateway")
	}
	if splitter.Network() != "net-beta" {
		t.Fatalf("splitter network = %q, want net-beta", splitter.Network())
	}
	if _, domains := splitter.StatusSnapshot(); len(domains) != 0 {
		t.Fatalf("net-beta inherited net-alpha domains: %+v", domains)
	}

	// Switching back to net-alpha restores net-alpha's saved profile.
	mu.Lock()
	activeID = "net-alpha"
	activeAliases = []string{"unknown|192.168.1.1", "Alpha|192.168.1.1"}
	mu.Unlock()
	if !s.refreshIdentity() {
		t.Fatal("refreshIdentity did not switch back to net-alpha")
	}
	if _, domains := splitter.StatusSnapshot(); len(domains) != 1 || domains[0].Name != "alpha-only.example" {
		t.Fatalf("net-alpha did not retain its own profile: %+v", domains)
	}
}
