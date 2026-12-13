package egress

import (
	"testing"
	"time"

	"egress/internal/netid"
	sysplatform "egress/internal/platform"
	"egress/internal/split"
)

// TestCurrentNetworkRefreshesOnSameIfaceAndGateway verifies EGRESS-325:
// moving between networks that reuse the same interface and gateway IP must
// invalidate the cache and resolve separate network profiles when strong link
// signals (SSID or gateway MAC) change, or when the cache TTL expires.
func TestCurrentNetworkRefreshesOnSameIfaceAndGateway(t *testing.T) {
	dir := t.TempDir()
	oldDir := networkProfileDir
	oldLink := readLinkSignals
	oldNet := readNetworkSignals
	oldNow := networkNow
	oldTTL := networkCacheTTL
	t.Cleanup(func() {
		networkProfileDir = oldDir
		readLinkSignals = oldLink
		readNetworkSignals = oldNet
		networkNow = oldNow
		networkCacheTTL = oldTTL
		resetNetworkCache()
	})
	resetNetworkCache()
	networkProfileDir = func() string { return dir }
	networkCacheTTL = time.Minute

	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	networkNow = func() time.Time { return now }

	current := sysplatform.NetworkSignals{
		SSID:       "CoffeeShopA",
		GatewayIP:  "192.168.1.1",
		GatewayMAC: "aa:bb:cc:dd:ee:01",
		Subnet:     "192.168.1.0/24",
	}
	fullCalls := 0
	readLinkSignals = func(iface, gateway string) sysplatform.LinkSignals {
		return sysplatform.LinkSignals{SSID: current.SSID, GatewayMAC: current.GatewayMAC}
	}
	readNetworkSignals = func(iface, gateway string) sysplatform.NetworkSignals {
		fullCalls++
		return current
	}

	idA, recA := currentNetwork("wlan0", "192.168.1.1")
	if idA == "" || recA.Name != "CoffeeShopA" {
		t.Fatalf("first network = (%q, %q), want CoffeeShopA", idA, recA.Name)
	}
	if fullCalls != 1 {
		t.Fatalf("fullCalls = %d, want 1", fullCalls)
	}

	// Within TTL with identical signals, cache serves without re-probing.
	now = now.Add(10 * time.Second)
	idA2, _ := currentNetwork("wlan0", "192.168.1.1")
	if idA2 != idA || fullCalls != 1 {
		t.Fatalf("cached call got id=%q fullCalls=%d, want %q / 1", idA2, fullCalls, idA)
	}

	// Move to another Wi-Fi network on the exact same interface and gateway IP.
	current = sysplatform.NetworkSignals{
		SSID:       "CoffeeShopB",
		GatewayIP:  "192.168.1.1",
		GatewayMAC: "aa:bb:cc:dd:ee:02",
		Subnet:     "192.168.1.0/24",
	}
	idB, recB := currentNetwork("wlan0", "192.168.1.1")
	if idB == "" || idB == idA {
		t.Fatalf("switched Wi-Fi kept old network id %q (got %q)", idA, idB)
	}
	if recB.Name != "CoffeeShopB" {
		t.Fatalf("switched label = %q, want CoffeeShopB", recB.Name)
	}
	if fullCalls != 2 {
		t.Fatalf("fullCalls = %d, want 2 after link signal change", fullCalls)
	}

	// Same SSID at a different venue with a different gateway MAC on the same
	// interface and gateway IP must also get its own profile.
	current = sysplatform.NetworkSignals{
		SSID:       "CoffeeShopB",
		GatewayIP:  "192.168.1.1",
		GatewayMAC: "aa:bb:cc:dd:ee:03",
		Subnet:     "192.168.1.0/24",
	}
	idC, _ := currentNetwork("wlan0", "192.168.1.1")
	if idC == "" || idC == idB || idC == idA {
		t.Fatalf("different venue with same SSID/iface/gateway reused id %q (B=%q A=%q)", idC, idB, idA)
	}

	// Ensure each profile path is distinct.
	if split.ProfilePathIn(dir, idA) == split.ProfilePathIn(dir, idB) ||
		split.ProfilePathIn(dir, idB) == split.ProfilePathIn(dir, idC) {
		t.Fatal("distinct networks collided on profile path")
	}

	// Bounded TTL forces a full refresh even if link signals appear unchanged.
	now = now.Add(networkCacheTTL + time.Second)
	_, _ = currentNetwork("wlan0", "192.168.1.1")
	if fullCalls != 4 {
		t.Fatalf("fullCalls = %d, want 4 after cache TTL expiry", fullCalls)
	}
	if store, err := netid.Open(dir); err != nil || len(store.Records()) != 3 {
		t.Fatalf("expected 3 distinct saved network identities, err=%v records=%d", err, len(store.Records()))
	}
}
