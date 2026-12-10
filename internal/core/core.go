// Package core holds the constants and value types shared by every other
// package in egress. It exists so the packages above it can depend on
// something instead of each other.
package core

import "time"

// KnownAddrs are the public addresses that serve the DoH, relay and control
// hosts, most useful first. A restrictive network can block one address and
// allow another, so every client tries them in order instead of trusting a
// single seed or a possibly stale DNS answer.
var KnownAddrs = []string{AegisIPv4, "152.69.174.7"}

const (
	DoHURL  = "https://dns.breadway.dev/dns-query"
	DoHHost = "dns.breadway.dev"
	// DoHFallbackBootstrap maps public DoH servers to an address that works
	// without the system resolver. Order matters: the first healthy one answers.
	DoHFallbackBootstrap = "cloudflare-dns.com=1.1.1.1,dns.quad9.net=9.9.9.9"
	DoHListenAddr        = "127.0.0.1:7103"

	// AegisIPv4 is the known public address for the DoH, relay and control
	// hosts. It is Charon now: the school permits Charon on 443 and blocks
	// the old Aegis address.
	AegisIPv4 = "140.238.198.192"
	// PortalListenAddr is the local page that explains blocked sites. It is
	// loopback only and answers even when the tunnel is down.
	PortalListenAddr = "127.0.0.1:7280"
	AegisWGPort      = "7105"
	AegisTunnelIP    = "10.88.0.1"
	AegisPublicKey   = "MsU+DNi9YLMpLfsHifP2+nMLAiblNs0uvPsQs/U2ZUA="
	WGInterface      = "wg0"
	TunnelSubnet     = "10.88.0.0/24"

	WstunnelPrefix  = "wg-tunnel"
	RelayHost       = "127.0.0.1"
	RelayPort       = "7108"
	DefaultClientIP = "10.88.0.4"

	ReportURL  = "https://bypass.breadway.dev/api/report"
	ReportHost = "bypass.breadway.dev"

	ProbeInterval = 15 * time.Second
	TrialInterval = 10 * time.Minute

	RelayProbeWindow   = 5 * time.Second
	RelayFailThreshold = 2
	DNSCheckEvery      = 60 * time.Second

	DoHResetAfterFailures = 3
	DoHRecoverEvery       = 60 * time.Second
	DoHWedgeRestartAfter  = 5 * time.Minute
)

// TunnelConfig is everything needed to write a WireGuard configuration.
type TunnelConfig struct {
	PrivateKey string
	ClientIP   string
	Endpoint   string
	// Split keeps the default route off the tunnel: only host routes added by
	// the split controller send destinations into wg0.
	Split bool
	// ReportPubkey identifies the device in install reports when the
	// invocation has no private key.
	ReportPubkey string
	// AllowedIPs overrides the peer's AllowedIPs. Empty means 0.0.0.0/0.
	// WireGuard for Windows turns AllowedIPs into routes and blocks what is
	// not listed while the tunnel is up, so a split install that inherits the
	// default blackholes the LAN, including the host it enrolled with.
	AllowedIPs string
	// NoTunnel means this install runs without a WireGuard interface at all:
	// Windows split mode serves DNS and relays blocked destinations through
	// the proxy instead. Verification must not ask for a tunnel then.
	NoTunnel bool
}

func (c TunnelConfig) DirectEndpoint() string { return AegisIPv4 + ":" + AegisWGPort }
func (c TunnelConfig) RelayEndpoint() string  { return RelayHost + ":" + RelayPort }
