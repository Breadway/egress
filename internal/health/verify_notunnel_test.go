package health

import (
	"egress/internal/core"
	"testing"
)

// TestShouldConvergeSkipsWithoutATunnel is the EGRESS-311 regression: a
// --no-tunnel install with a private key still set (enrollment sets one) used
// to report a down tunnel and wait the full 60s window for nothing.
func TestShouldConvergeSkipsWithoutATunnel(t *testing.T) {
	down := Results{Tunnel: "down", Probe: "failed"}
	settled := Results{Tunnel: "up", Probe: "ok"}
	cases := []struct {
		name string
		r    Results
		tcfg core.TunnelConfig
		goos string
		want bool
	}{
		{"tunnel managed", down, core.TunnelConfig{PrivateKey: "key"}, "linux", true},
		{"no-tunnel install with a key", down, core.TunnelConfig{PrivateKey: "key", NoTunnel: true}, "linux", false},
		{"no-tunnel verify without a key", down, core.TunnelConfig{NoTunnel: true}, "linux", false},
		{"windows split still waits", down, core.TunnelConfig{PrivateKey: "key", NoTunnel: true, Split: true}, "windows", true},
		{"windows no-tunnel non-split skips", down, core.TunnelConfig{PrivateKey: "key", NoTunnel: true}, "windows", false},
		{"settled tunnel", settled, core.TunnelConfig{PrivateKey: "key"}, "linux", false},
	}
	for _, c := range cases {
		if got := shouldConverge(c.r, c.tcfg, c.goos); got != c.want {
			t.Errorf("%s: shouldConverge = %v, want %v", c.name, got, c.want)
		}
	}
}
