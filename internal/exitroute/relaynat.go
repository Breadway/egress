package exitroute

import (
	"fmt"
	"sort"
	"strings"
)

// RelayNATOptions describes the hub's relay DNAT.
type RelayNATOptions struct {
	// Dev is the hub interface the clients arrive on.
	Dev string
	// Subnet is the client subnet allowed to use the relay.
	Subnet string
	// FakeIP is the address the resolver answers for intercepted names.
	FakeIP string
	// RelayPort is the port the exit relay listens on.
	RelayPort int
}

// RenderRelayNAT builds the nftables table that sends a client's blocked
// traffic to the exit Charon assigned it. Assignments map a destination prefix
// to an exit id; addrs map an exit id to its tunnel address. An exit without an
// address is the cloud exit and gets no rule, because its traffic already
// leaves through the hub.
//
// The list is derived, not hand-edited: an anycast move that changes an
// assignment changes the rules on the next render instead of silently
// bypassing the exit.
func RenderRelayNAT(assignments map[string]string, addrs map[string]string, opts RelayNATOptions) string {
	dev := opts.Dev
	if dev == "" {
		dev = "wg0"
	}
	subnet := opts.Subnet
	if subnet == "" {
		subnet = "10.88.0.0/24"
	}
	port := opts.RelayPort
	if port == 0 {
		port = 7106
	}

	byExit := map[string][]string{}
	for prefix, exit := range assignments {
		if strings.TrimSpace(prefix) == "" || strings.TrimSpace(exit) == "" {
			continue
		}
		if strings.TrimSpace(addrs[exit]) == "" {
			continue
		}
		byExit[exit] = append(byExit[exit], prefix)
	}
	for _, list := range byExit {
		sort.Strings(list)
	}
	exits := make([]string, 0, len(byExit))
	for exit := range byExit {
		exits = append(exits, exit)
	}
	sort.Strings(exits)

	var all []string
	for _, exit := range exits {
		all = append(all, byExit[exit]...)
	}
	sort.Strings(all)

	var b strings.Builder
	b.WriteString("table ip egress_relay {\n\tchain prerouting {\n")
	b.WriteString("\t\ttype nat hook prerouting priority dstnat; policy accept;\n")
	if target := exitTarget(exits, addrs, port); opts.FakeIP != "" && target != "" {
		fmt.Fprintf(&b, "\t\tiifname %q ip saddr %s ip daddr %s tcp dport 443 counter dnat to %s\n",
			dev, subnet, opts.FakeIP, target)
	}
	for _, exit := range exits {
		fmt.Fprintf(&b, "\t\tiifname %q ip saddr %s ip daddr { %s } tcp dport 443 counter dnat to %s:%d\n",
			dev, subnet, strings.Join(byExit[exit], ", "), addrs[exit], port)
	}
	reject := append([]string(nil), all...)
	if opts.FakeIP != "" {
		reject = append([]string{opts.FakeIP}, reject...)
	}
	if len(reject) > 0 {
		fmt.Fprintf(&b, "\t\tiifname %q ip saddr %s ip daddr { %s } udp dport 443 counter reject\n",
			dev, subnet, strings.Join(reject, ", "))
	}
	b.WriteString("\t}\n}\n")
	return b.String()
}

// exitTarget picks where the fake-IP traffic goes. Hestia is the residential
// exit the resolver's intercepted names are meant for, so it wins when it is
// the only exit; with several, the first by address keeps the output stable.
func exitTarget(exits []string, addrs map[string]string, port int) string {
	if len(exits) == 0 {
		return ""
	}
	for _, exit := range exits {
		if exit == "hestia" {
			return fmt.Sprintf("%s:%d", addrs[exit], port)
		}
	}
	return fmt.Sprintf("%s:%d", addrs[exits[0]], port)
}
