package exitroute

import (
	"strings"
	"testing"
)

func TestRenderRelayNATFromAssignments(t *testing.T) {
	got := RenderRelayNAT(
		map[string]string{
			"104.21.2.0/24":    "hestia",
			"199.232.137.0/24": "hestia",
			"203.0.113.0/24":   "cloud-only",
		},
		map[string]string{"hestia": "10.99.0.2", "charon": "10.88.0.1"},
		RelayNATOptions{Dev: "wg0", Subnet: "10.88.0.0/24", FakeIP: "10.88.0.254", RelayPort: 7106},
	)
	for _, want := range []string{
		`iifname "wg0" ip saddr 10.88.0.0/24 ip daddr 10.88.0.254 tcp dport 443 counter dnat to 10.99.0.2:7106`,
		`ip daddr { 104.21.2.0/24, 199.232.137.0/24 } tcp dport 443 counter dnat to 10.99.0.2:7106`,
		`ip daddr { 10.88.0.254, 104.21.2.0/24, 199.232.137.0/24 } udp dport 443 counter reject`,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing rule %q in:\n%s", want, got)
		}
	}
	// An exit with no tunnel address is the cloud exit and gets no DNAT.
	if strings.Contains(got, "203.0.113.0/24") {
		t.Errorf("cloud-assigned prefix leaked into the relay rules:\n%s", got)
	}
}

func TestRenderRelayNATWithoutExits(t *testing.T) {
	got := RenderRelayNAT(nil, nil, RelayNATOptions{})
	if strings.Contains(got, "dnat") || strings.Contains(got, "reject") {
		t.Fatalf("no exits must render no traffic rules:\n%s", got)
	}
	if !strings.Contains(got, "chain prerouting") {
		t.Fatalf("table skeleton missing:\n%s", got)
	}
}

func TestRenderRelayNATIsDeterministic(t *testing.T) {
	assignments := map[string]string{"b.0.0.0/8": "hestia", "a.0.0.0/8": "hestia"}
	addrs := map[string]string{"hestia": "10.99.0.2"}
	first := RenderRelayNAT(assignments, addrs, RelayNATOptions{FakeIP: "10.88.0.254"})
	second := RenderRelayNAT(assignments, addrs, RelayNATOptions{FakeIP: "10.88.0.254"})
	if first != second {
		t.Fatal("render is not deterministic")
	}
	if !strings.Contains(first, "{ a.0.0.0/8, b.0.0.0/8 }") {
		t.Fatalf("prefixes are not sorted:\n%s", first)
	}
}
